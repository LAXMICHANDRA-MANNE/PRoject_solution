"""AST query rewriter producing dialect-compatible masked SQL across SQLite, PostgreSQL, and MySQL."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import sqlglot
from sqlglot import exp

from config.settings import settings
from src.db.connector import TableMetadata
from src.engine.guard import _select_local_aliases, resolve_column_table
from src.engine.validator import ValidatedQuery
from src.policy.registry import MaskingDecision, PolicyEngine
from src.privacy.generalizer import build_generalize_sql


@dataclass
class RewriteResult:
    """Rewritten SQL and metadata describing applied masking decisions."""

    rewritten_sql: str
    dialect: str
    decisions: List[MaskingDecision] = field(default_factory=list)
    scrub_columns: Dict[str, str] = field(default_factory=dict)


def _rfc2104_pads_hex(secret: bytes) -> Tuple[str, str]:
    """Precompute RFC 2104 inner/outer pad hex strings for native SQL HMAC-SHA256."""
    block_size = 64
    key = hashlib.sha256(secret).digest() if len(secret) > block_size else secret
    key = key.ljust(block_size, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return ipad.hex(), opad.hex()


def _sql_col_ref(col_node: exp.Column, dialect: str) -> str:
    return col_node.sql(dialect=dialect, identify=True)


def _build_hash_sql(col_sql: str, dialect: str, hmac_key: bytes) -> str:
    """Build native SQL HMAC-SHA256 expression yielding identical tok_<16hex> across dialects."""
    if dialect == "sqlite":
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE hmac_mask({col_sql}) END"

    ipad_hex, opad_hex = _rfc2104_pads_hex(hmac_key)
    if dialect == "postgres":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE "
            f"'tok_' || SUBSTR(ENCODE(SHA256("
            f"DECODE('{opad_hex}', 'hex') || "
            f"SHA256(DECODE('{ipad_hex}', 'hex') || CONVERT_TO(CAST({col_sql} AS TEXT), 'UTF8'))"
            f"), 'hex'), 1, 16) END"
        )
    if dialect == "mysql":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE "
            f"CONCAT('tok_', LEFT(SHA2(CONCAT(UNHEX('{opad_hex}'), "
            f"UNHEX(SHA2(CONCAT(UNHEX('{ipad_hex}'), CAST({col_sql} AS CHAR)), 256))), 256), 16)) END"
        )
    raise ValueError(f"Unsupported dialect for HASH rewrite: {dialect}")


def _cast_text_sql(col_sql: str, dialect: str) -> str:
    if dialect == "mysql":
        return f"CAST({col_sql} AS CHAR)"
    return f"CAST({col_sql} AS TEXT)"


def _concat_sql(parts: List[str], dialect: str) -> str:
    if dialect == "mysql":
        return f"CONCAT({', '.join(parts)})"
    return " || ".join(parts)


def _build_partial_sql(
    col_sql: str,
    dialect: str,
    partial_spec: Optional[Dict[str, object]],
) -> str:
    """Build portable SQL expression for partial masking (cards, IDs, phones, emails)."""
    spec = partial_spec or {}
    fmt = spec.get("format")
    keep_first = int(spec.get("keep_first", 0))
    keep_last = int(spec.get("keep_last", 4))
    mask_char = str(spec.get("mask_char", "X"))

    text_expr = _cast_text_sql(col_sql, dialect)
    # Strip spaces and dashes before slicing so spaced & compact values mask uniformly.
    clean_expr = f"REPLACE(REPLACE({text_expr}, ' ', ''), '-', '')"
    len_expr = f"CHAR_LENGTH({clean_expr})" if dialect == "mysql" else f"LENGTH({clean_expr})"

    if fmt == "card_4_4":
        prefix = f"SUBSTR({clean_expr}, 1, 4)"
        suffix = f"SUBSTR({clean_expr}, {len_expr} - 3, 4)"
        masked_card = _concat_sql([prefix, "'-XXXX-XXXX-'", suffix], dialect)
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"WHEN {len_expr} < 8 THEN 'XXXX' "
            f"ELSE {masked_card} END"
        )

    parts: List[str] = []
    if keep_first > 0:
        parts.append(f"SUBSTR({clean_expr}, 1, {keep_first})")
    parts.append(f"'{mask_char * 4}'")
    if keep_last > 0:
        parts.append(f"SUBSTR({clean_expr}, {len_expr} - {keep_last - 1}, {keep_last})")
    combined = _concat_sql(parts, dialect)

    min_len = keep_first + keep_last
    return (
        f"CASE WHEN {col_sql} IS NULL THEN NULL "
        f"WHEN {len_expr} <= {min_len} THEN '{mask_char * 4}' "
        f"ELSE {combined} END"
    )


def _quote_literal(text_val: str) -> str:
    escaped = text_val.replace("'", "''")
    return f"'{escaped}'"


def _rewrite_projection_expr(
    decision: MaskingDecision,
    col_node: exp.Column,
    dialect: str,
    hmac_key: bytes,
) -> Optional[exp.Expression]:
    """Return replacement AST expression for a column projection, or None if kept RAW."""
    col_sql = _sql_col_ref(col_node, dialect)
    if decision.action in ("RAW", "SCRUB_TEXT"):
        return None
    if decision.action == "HASH":
        sql_expr = _build_hash_sql(col_sql, dialect, hmac_key)
        return sqlglot.parse_one(sql_expr, read=dialect)
    if decision.action == "PARTIAL":
        sql_expr = _build_partial_sql(col_sql, dialect, decision.partial_spec)
        return sqlglot.parse_one(sql_expr, read=dialect)
    if decision.action == "GENERALIZE":
        sql_expr = build_generalize_sql(
            col_sql,
            dialect,
            decision.generalize_spec,
            column_name=decision.column,
        )
        return sqlglot.parse_one(sql_expr, read=dialect)
    if decision.action in ("REDACT", "DENY"):
        return exp.Literal.string(decision.redact_label)
    return exp.Literal.string(decision.redact_label)


def rewrite_query_ast(
    validated: ValidatedQuery,
    role: str,
    policy_engine: PolicyEngine,
    schema: Dict[str, TableMetadata],
    hmac_key: Optional[str] = None,
) -> RewriteResult:
    """
    Rewrite validated SQL AST projections, safe GROUP BY/JOIN HASH references,
    and COUNT(col) aggregations for the given role and target SQL dialect.
    """
    dialect = validated.dialect
    secret_bytes = (hmac_key or settings.hmac_key).encode("utf-8")
    decisions: List[MaskingDecision] = []
    scrub_columns: Dict[str, str] = {}

    for select_node in validated.ast.find_all(exp.Select):
        is_root_select = select_node is validated.ast
        local_aliases = _select_local_aliases(select_node, validated.alias_map, schema)
        new_projections: List[exp.Expression] = []

        for proj in select_node.expressions:
            alias_name: Optional[str] = None
            target = proj
            if isinstance(proj, exp.Alias):
                alias_name = proj.alias
                target = proj.this

            # Case 1: Direct column projection (with or without explicit alias).
            if isinstance(target, exp.Column):
                resolved = resolve_column_table(target, local_aliases, schema)
                if not resolved:
                    new_projections.append(proj)
                    continue
                table_name, col_name = resolved
                decision = policy_engine.resolve_column_action(role, table_name, col_name)
                decisions.append(decision)

                output_name = alias_name or col_name
                if decision.action == "SCRUB_TEXT" and is_root_select:
                    scrub_columns[output_name] = decision.tag

                rewritten = _rewrite_projection_expr(decision, target, dialect, secret_bytes)
                if rewritten is None:
                    new_projections.append(proj)
                else:
                    new_projections.append(
                        exp.Alias(
                            this=rewritten,
                            alias=exp.to_identifier(output_name, quoted=True),
                        )
                    )
                continue

            # Case 2: COUNT(col) or COUNT(DISTINCT col) on a HASH column -> COUNT(hmac_mask(col))
            if isinstance(target, exp.Count):
                inner = target.this
                col_in_count: Optional[exp.Column] = None
                is_distinct = False
                if isinstance(inner, exp.Distinct) and len(inner.expressions) == 1:
                    if isinstance(inner.expressions[0], exp.Column):
                        col_in_count = inner.expressions[0]
                        is_distinct = True
                elif isinstance(inner, exp.Column):
                    col_in_count = inner

                if col_in_count is not None:
                    resolved = resolve_column_table(col_in_count, local_aliases, schema)
                    if resolved:
                        table_name, col_name = resolved
                        decision = policy_engine.resolve_column_action(role, table_name, col_name)
                        decisions.append(decision)
                        if decision.action == "HASH":
                            hash_expr = sqlglot.parse_one(
                                _build_hash_sql(_sql_col_ref(col_in_count, dialect), dialect, secret_bytes),
                                read=dialect,
                            )
                            new_inner: exp.Expression = (
                                exp.Distinct(expressions=[hash_expr]) if is_distinct else hash_expr
                            )
                            target.set("this", new_inner)

            new_projections.append(proj)

        select_node.set("expressions", new_projections)

    rewritten_sql = validated.ast.sql(dialect=dialect, identify=True)
    return RewriteResult(
        rewritten_sql=rewritten_sql,
        dialect=dialect,
        decisions=decisions,
        scrub_columns=scrub_columns,
    )
