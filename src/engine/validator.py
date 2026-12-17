"""SQLGlot AST validator, system-catalog blocker, and wildcard (*) expander."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Set

import sqlglot
from sqlglot import exp

from src.db.connector import TableMetadata
from src.engine.exceptions import QueryValidationError

FORBIDDEN_AST_TYPES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Pragma,
    exp.Attach,
    exp.Detach,
    exp.Merge,
    exp.Commit,
    exp.Rollback,
    exp.Transaction,
    exp.Grant,
    exp.Revoke,
)

FORBIDDEN_FUNCTIONS: Set[str] = {
    "load_extension",
    "sqlite_version",
    "randomblob",
    "zeroblob",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_sleep",
    "lo_import",
    "lo_export",
    "dblink",
    "sleep",
    "benchmark",
    "load_file",
}

FORBIDDEN_TABLE_PREFIXES = (
    "sqlite_",
    "pg_",
    "information_schema",
    "mysql",
    "performance_schema",
    "sys",
)


@dataclass
class ValidatedQuery:
    """Validated AST paired with resolved table-name and column-case mappings."""

    ast: exp.Expression
    dialect: str
    referenced_tables: List[str]
    alias_map: Dict[str, str]


def _resolve_exact_table_name(
    raw_name: str,
    schema: Dict[str, TableMetadata],
) -> str:
    lowered = raw_name.lower()
    for prefix in FORBIDDEN_TABLE_PREFIXES:
        if lowered.startswith(prefix):
            raise QueryValidationError(
                f"Access to system table '{raw_name}' is not permitted.",
                code="FORBIDDEN_SYSTEM_TABLE",
            )
    for table_name in schema:
        if table_name.lower() == lowered:
            return table_name
    raise QueryValidationError(
        f"Unknown table referenced in query: '{raw_name}'.",
        code="UNKNOWN_TABLE",
    )


def _resolve_exact_column_name(
    table_name: str,
    col_name: str,
    schema: Dict[str, TableMetadata],
) -> str:
    lowered = col_name.lower()
    for col in schema[table_name].columns:
        if col.name.lower() == lowered:
            return col.name
    raise QueryValidationError(
        f"Unknown column '{col_name}' on table '{table_name}'.",
        code="UNKNOWN_COLUMN",
    )


def _collect_cte_names(ast: exp.Expression) -> Set[str]:
    cte_names: Set[str] = set()
    for cte in ast.find_all(exp.CTE):
        alias = cte.alias_or_name
        if alias:
            cte_names.add(alias.lower())
    return cte_names


def _validate_ast_safety(ast: exp.Expression) -> None:
    if isinstance(ast, FORBIDDEN_AST_TYPES) or not isinstance(ast, (exp.Select, exp.Union)):
        raise QueryValidationError(
            "Only read-only SELECT queries are permitted.",
            code="NON_SELECT_FORBIDDEN",
        )

    for node in ast.walk():
        if isinstance(node, FORBIDDEN_AST_TYPES):
            raise QueryValidationError(
                f"Forbidden SQL operation detected: {type(node).__name__}.",
                code="FORBIDDEN_OPERATION",
            )
        if isinstance(node, exp.Into):
            raise QueryValidationError(
                "SELECT ... INTO statements are not permitted.",
                code="FORBIDDEN_INTO",
            )
        if isinstance(node, (exp.Func, exp.Anonymous)):
            candidates = []
            if getattr(node, "name", None):
                candidates.append(str(node.name).lower())
            if hasattr(node, "sql_name"):
                candidates.append(str(node.sql_name()).lower())
            if any(name in FORBIDDEN_FUNCTIONS for name in candidates):
                blocked_name = next(n for n in candidates if n in FORBIDDEN_FUNCTIONS)
                raise QueryValidationError(
                    f"Forbidden SQL function '{blocked_name}' is blocked.",
                    code="FORBIDDEN_FUNCTION",
                )


def _build_select_alias_map(
    select_node: exp.Select,
    schema: Dict[str, TableMetadata],
    cte_names: Set[str],
) -> Dict[str, str]:
    alias_map: Dict[str, str] = {}
    for tbl in select_node.find_all(exp.Table):
        # Ignore tables belonging strictly to deeper subqueries.
        parent_select = tbl.find_ancestor(exp.Select)
        if parent_select is not select_node:
            continue
        raw_name = tbl.name
        if not raw_name:
            continue
        if tbl.db:
            raise QueryValidationError(
                f"Cross-schema reference '{tbl.db}.{raw_name}' is not permitted.",
                code="CROSS_SCHEMA_FORBIDDEN",
            )
        if raw_name.lower() in cte_names:
            continue
        exact_table = _resolve_exact_table_name(raw_name, schema)
        tbl.set("this", exp.to_identifier(exact_table, quoted=True))
        alias = tbl.alias
        alias_map[exact_table.lower()] = exact_table
        if alias:
            alias_map[alias.lower()] = exact_table
    return alias_map


def _expand_wildcards_in_select(
    select_node: exp.Select,
    alias_map: Dict[str, str],
    schema: Dict[str, TableMetadata],
) -> None:
    """Expand SELECT * and SELECT alias.* into explicit policy-checked columns."""
    new_expressions: List[exp.Expression] = []
    ordered_tables = list(dict.fromkeys(alias_map.values()))

    for expr in select_node.expressions:
        if isinstance(expr, exp.Star):
            if not ordered_tables:
                new_expressions.append(expr)
                continue
            for table_name in ordered_tables:
                qualifier = next(
                    (k for k, v in alias_map.items() if v == table_name and k != table_name.lower()),
                    table_name,
                )
                for col in schema[table_name].columns:
                    new_expressions.append(
                        exp.Column(
                            this=exp.to_identifier(col.name, quoted=True),
                            table=exp.to_identifier(qualifier, quoted=True),
                        )
                    )
        elif isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
            tbl_ref = expr.table
            if not tbl_ref or tbl_ref.lower() not in alias_map:
                raise QueryValidationError(
                    f"Cannot expand wildcard for unknown table alias '{tbl_ref}'.",
                    code="UNKNOWN_WILDCARD_ALIAS",
                )
            table_name = alias_map[tbl_ref.lower()]
            for col in schema[table_name].columns:
                new_expressions.append(
                    exp.Column(
                        this=exp.to_identifier(col.name, quoted=True),
                        table=exp.to_identifier(tbl_ref, quoted=True),
                    )
                )
        else:
            new_expressions.append(expr)

    select_node.set("expressions", new_expressions)


def validate_and_normalize_sql(
    sql: str,
    schema: Dict[str, TableMetadata],
    dialect: str = "sqlite",
) -> ValidatedQuery:
    """
    Parse SQL into a sqlglot AST, verify read-only invariants, validate table/column
    references against database metadata, and expand wildcards.
    """
    if not sql or not sql.strip():
        raise QueryValidationError("SQL query cannot be empty.", code="EMPTY_SQL")

    try:
        statements = sqlglot.parse(sql, read=dialect)
    except sqlglot.errors.ParseError as exc:
        raise QueryValidationError(f"Invalid SQL syntax: {exc}", code="SYNTAX_ERROR") from exc

    statements = [stmt for stmt in statements if stmt is not None]
    if len(statements) != 1:
        raise QueryValidationError(
            "Exactly one SQL statement is allowed per request (stacked queries blocked).",
            code="STACKED_QUERY_FORBIDDEN",
        )

    ast = statements[0]
    _validate_ast_safety(ast)

    cte_names = _collect_cte_names(ast)
    global_alias_map: Dict[str, str] = {}
    referenced_tables: List[str] = []

    for select_node in ast.find_all(exp.Select):
        local_aliases = _build_select_alias_map(select_node, schema, cte_names)
        for k, v in local_aliases.items():
            global_alias_map[k] = v
            if v not in referenced_tables:
                referenced_tables.append(v)

        _expand_wildcards_in_select(select_node, local_aliases, schema)

        # Normalize case on explicit column references where unambiguously resolvable.
        unique_tables = list(dict.fromkeys(local_aliases.values()))
        for col_node in select_node.find_all(exp.Column):
            if col_node.find_ancestor(exp.Select) is not select_node:
                continue
            if isinstance(col_node.this, exp.Star):
                continue
            col_name = col_node.name
            if not col_name:
                continue
            if col_node.table:
                tbl_key = col_node.table.lower()
                if tbl_key in local_aliases:
                    exact_table = local_aliases[tbl_key]
                    exact_col = _resolve_exact_column_name(exact_table, col_name, schema)
                    col_node.set("this", exp.to_identifier(exact_col, quoted=True))
            elif len(unique_tables) == 1:
                exact_table = unique_tables[0]
                exact_col = _resolve_exact_column_name(exact_table, col_name, schema)
                col_node.set("this", exp.to_identifier(exact_col, quoted=True))

    return ValidatedQuery(
        ast=ast,
        dialect=dialect,
        referenced_tables=referenced_tables,
        alias_map=global_alias_map,
    )
