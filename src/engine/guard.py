"""Inference and masking-bypass attack guard built over the validated SQL AST."""

from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from sqlglot import exp

from src.db.connector import TableMetadata
from src.engine.exceptions import PolicyViolationError
from src.engine.validator import ValidatedQuery
from src.policy.registry import MaskingDecision, PolicyEngine


def resolve_column_table(
    col_node: exp.Column,
    local_aliases: Dict[str, str],
    schema: Dict[str, TableMetadata],
) -> Optional[Tuple[str, str]]:
    """Resolve a Column AST node to (exact_table_name, exact_column_name)."""
    col_name = col_node.name
    if not col_name:
        return None

    if col_node.table:
        tbl_key = col_node.table.lower()
        if tbl_key in local_aliases:
            table_name = local_aliases[tbl_key]
            for col in schema[table_name].columns:
                if col.name.lower() == col_name.lower():
                    return table_name, col.name
        return None

    matches: List[Tuple[str, str]] = []
    for table_name in dict.fromkeys(local_aliases.values()):
        for col in schema[table_name].columns:
            if col.name.lower() == col_name.lower():
                matches.append((table_name, col.name))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise PolicyViolationError(
            f"Ambiguous column '{col_name}' must be qualified with a table alias.",
            code="AMBIGUOUS_COLUMN",
        )
    return None


def _select_local_aliases(
    select_node: exp.Select,
    global_alias_map: Dict[str, str],
    schema: Dict[str, TableMetadata],
) -> Dict[str, str]:
    local: Dict[str, str] = {}
    for tbl in select_node.find_all(exp.Table):
        if tbl.find_ancestor(exp.Select) is not select_node:
            continue
        raw_name = tbl.name
        if not raw_name:
            continue
        exact_table = next((t for t in schema if t.lower() == raw_name.lower()), None)
        if exact_table:
            local[exact_table.lower()] = exact_table
            if tbl.alias:
                local[tbl.alias.lower()] = exact_table
    return local


def _is_safe_col_join_equality(col_node: exp.Column) -> bool:
    """Allow direct column-to-column equality joins (a.customer_id = b.customer_id)."""
    parent = col_node.parent
    if not isinstance(parent, exp.EQ):
        return False
    return isinstance(parent.left, exp.Column) and isinstance(parent.right, exp.Column)


def _is_direct_column_or_alias(expr: exp.Expression) -> Optional[exp.Column]:
    if isinstance(expr, exp.Column):
        return expr
    if isinstance(expr, exp.Alias) and isinstance(expr.this, exp.Column):
        return expr.this
    return None


def _is_safe_count_projection(expr: exp.Expression) -> Optional[exp.Column]:
    target = expr.this if isinstance(expr, exp.Alias) else expr
    if not isinstance(target, exp.Count):
        return None
    inner = target.this
    if isinstance(inner, exp.Distinct):
        inner_exprs = inner.expressions
        if len(inner_exprs) == 1 and isinstance(inner_exprs[0], exp.Column):
            return inner_exprs[0]
        return None
    if isinstance(inner, exp.Column):
        return inner
    return None


def _collect_tainted_cte_columns(
    ast: exp.Expression,
    role: str,
    policy_engine: PolicyEngine,
    schema: Dict[str, TableMetadata],
    global_alias_map: Dict[str, str],
) -> Dict[str, Dict[str, str]]:
    """
    Track non-RAW projected column actions produced by CTEs and derived subqueries
    so outer queries respect the same guard rules as base tables.
    """
    tainted: Dict[str, Dict[str, str]] = {}

    def _inspect_select_outputs(sel: exp.Select) -> Dict[str, str]:
        col_actions: Dict[str, str] = {}
        aliases = _select_local_aliases(sel, global_alias_map, schema)
        for proj in sel.expressions:
            out_name = proj.alias_or_name
            for col_node in proj.find_all(exp.Column):
                resolved = resolve_column_table(col_node, aliases, schema)
                if resolved:
                    t_name, c_name = resolved
                    dec = policy_engine.resolve_column_action(role, t_name, c_name)
                    if dec.action != "RAW":
                        col_actions[out_name.lower()] = dec.action
                        col_actions[c_name.lower()] = dec.action
                elif col_node.name and col_node.table and col_node.table.lower() in tainted:
                    act = tainted[col_node.table.lower()].get(col_node.name.lower())
                    if act:
                        col_actions[out_name.lower()] = act
        return col_actions

    for cte in ast.find_all(exp.CTE):
        cte_name = (cte.alias_or_name or "").lower()
        if cte_name and isinstance(cte.this, exp.Select):
            tainted[cte_name] = _inspect_select_outputs(cte.this)

    for sub in ast.find_all(exp.Subquery):
        sub_alias = (sub.alias or "").lower()
        if sub_alias and isinstance(sub.this, exp.Select):
            tainted[sub_alias] = _inspect_select_outputs(sub.this)

    return tainted


def _lookup_tainted_action(
    col_node: exp.Column,
    select_node: exp.Select,
    tainted_virtual: Dict[str, Dict[str, str]],
) -> Optional[str]:
    col_lower = (col_node.name or "").lower()
    if not col_lower:
        return None
    if col_node.table and col_node.table.lower() in tainted_virtual:
        if col_lower in tainted_virtual[col_node.table.lower()]:
            return tainted_virtual[col_node.table.lower()][col_lower]
    for tbl in select_node.find_all(exp.Table):
        if tbl.find_ancestor(exp.Select) is not select_node:
            continue
        t_ref = (tbl.alias_or_name or tbl.name or "").lower()
        if t_ref in tainted_virtual and col_lower in tainted_virtual[t_ref]:
            return tainted_virtual[t_ref][col_lower]
    return None


def _check_tainted_reference(
    col_node: exp.Column,
    select_node: exp.Select,
    tainted_virtual: Dict[str, Dict[str, str]],
    reason_code: str,
    allow_hash: bool = False,
) -> None:
    action = _lookup_tainted_action(col_node, select_node, tainted_virtual)
    if not action:
        return
    if allow_hash and action == "HASH":
        return
    raise PolicyViolationError(
        f"Cannot filter, sort, or transform masked CTE/subquery column '{col_node.name}' (action={action}).",
        code=reason_code,
    )


def _expression_contains_restricted_column(
    expr: exp.Expression,
    select_node: exp.Select,
    local_aliases: Dict[str, str],
    schema: Dict[str, TableMetadata],
    role: str,
    policy_engine: PolicyEngine,
    tainted_virtual: Dict[str, Dict[str, str]],
) -> Optional[str]:
    """Return 'table.col' if an expression references any non-RAW column (including subqueries)."""
    for col_node in expr.find_all(exp.Column):
        owner_select = col_node.find_ancestor(exp.Select) or select_node
        owner_aliases = (
            local_aliases
            if owner_select is select_node
            else _select_local_aliases(owner_select, local_aliases, schema)
        )
        resolved = resolve_column_table(col_node, owner_aliases, schema)
        if resolved:
            table_name, col_name = resolved
            decision = policy_engine.resolve_column_action(role, table_name, col_name)
            if decision.action != "RAW":
                return f"{table_name}.{col_name} (action={decision.action})"
        elif col_node.name:
            _check_tainted_reference(col_node, owner_select, tainted_virtual, "EXPRESSION_BYPASS_FORBIDDEN")
    return None


def enforce_inference_guard(
    validated: ValidatedQuery,
    role: str,
    policy_engine: PolicyEngine,
    schema: Dict[str, TableMetadata],
) -> None:
    """
    Prevent non-Admin roles from inferring masked column values via WHERE filters,
    HAVING/ORDER BY clauses (including positional ORDER BY 1), scalar subqueries,
    CTE propagation, LIKE probes, arithmetic, or substring projections.
    """
    if policy_engine.allow_filter_on_masked(role):
        return

    tainted_virtual = _collect_tainted_cte_columns(
        validated.ast, role, policy_engine, schema, validated.alias_map
    )

    for select_node in validated.ast.find_all(exp.Select):
        local_aliases = _select_local_aliases(select_node, validated.alias_map, schema)

        # 1. Inspect WHERE / HAVING / ORDER BY / QUALIFY clauses for restricted columns.
        clause_nodes: List[Optional[exp.Expression]] = [
            select_node.args.get("where"),
            select_node.args.get("having"),
            select_node.args.get("order"),
            select_node.args.get("qualify"),
        ]
        for clause in clause_nodes:
            if clause is None:
                continue

            # Block positional ORDER BY k (e.g., ORDER BY 1) when projection k is masked.
            if isinstance(clause, exp.Order):
                for ordered in clause.expressions:
                    inner = ordered.this
                    if isinstance(inner, exp.Literal) and inner.is_int:
                        pos = int(inner.this)
                        if 1 <= pos <= len(select_node.expressions):
                            proj_expr = select_node.expressions[pos - 1]
                            restricted = _expression_contains_restricted_column(
                                proj_expr,
                                select_node,
                                local_aliases,
                                schema,
                                role,
                                policy_engine,
                                tainted_virtual,
                            )
                            if restricted:
                                raise PolicyViolationError(
                                    f"Role '{role}' cannot sort by positional masked column #{pos}: {restricted}.",
                                    code="ORDER_ON_MASKED_FORBIDDEN",
                                )

            for col_node in clause.find_all(exp.Column):
                if col_node.find_ancestor(exp.Select) is not select_node:
                    continue
                resolved = resolve_column_table(col_node, local_aliases, schema)
                if resolved:
                    table_name, col_name = resolved
                    decision: MaskingDecision = policy_engine.resolve_column_action(
                        role, table_name, col_name
                    )
                    if decision.action != "RAW":
                        raise PolicyViolationError(
                            f"Role '{role}' cannot filter or sort on restricted column "
                            f"'{table_name}.{col_name}' (action={decision.action}).",
                            code="FILTER_ON_MASKED_FORBIDDEN",
                        )
                else:
                    _check_tainted_reference(
                        col_node, select_node, tainted_virtual, "FILTER_ON_MASKED_FORBIDDEN"
                    )

        # 2. Inspect GROUP BY: allow RAW and direct HASH columns, block others.
        group_clause = select_node.args.get("group")
        if group_clause is not None:
            for col_node in group_clause.find_all(exp.Column):
                if col_node.find_ancestor(exp.Select) is not select_node:
                    continue
                resolved = resolve_column_table(col_node, local_aliases, schema)
                if not resolved:
                    _check_tainted_reference(
                        col_node,
                        select_node,
                        tainted_virtual,
                        "GROUP_ON_MASKED_FORBIDDEN",
                        allow_hash=isinstance(col_node.parent, exp.Group),
                    )
                    continue
                table_name, col_name = resolved
                decision = policy_engine.resolve_column_action(role, table_name, col_name)
                if decision.action == "RAW":
                    continue
                if decision.action == "HASH" and isinstance(col_node.parent, exp.Group):
                    continue
                raise PolicyViolationError(
                    f"Role '{role}' cannot group by restricted column "
                    f"'{table_name}.{col_name}' (action={decision.action}).",
                    code="GROUP_ON_MASKED_FORBIDDEN",
                )

        # 3. Inspect JOIN ON conditions: allow RAW, or direct column-to-column equality
        #    joins on INTERNAL_REF / HASH keys (e.g. customer_id, account_no, LINKED_ACCT).
        for join_node in select_node.args.get("joins") or []:
            on_expr = join_node.args.get("on")
            if on_expr is None:
                continue
            for col_node in on_expr.find_all(exp.Column):
                resolved = resolve_column_table(col_node, local_aliases, schema)
                if not resolved:
                    continue
                table_name, col_name = resolved
                decision = policy_engine.resolve_column_action(role, table_name, col_name)
                if decision.action == "RAW":
                    continue
                if (
                    decision.action in ("HASH", "PARTIAL")
                    and decision.tag == "INTERNAL_REF"
                    and _is_safe_col_join_equality(col_node)
                ):
                    continue
                raise PolicyViolationError(
                    f"Role '{role}' cannot join using restricted column "
                    f"'{table_name}.{col_name}' (action={decision.action}).",
                    code="JOIN_ON_MASKED_FORBIDDEN",
                )

        # 4. Inspect SELECT projections: block arithmetic/substring/CASE/subquery wrappers.
        for proj in select_node.expressions:
            direct_col = _is_direct_column_or_alias(proj)
            count_col = _is_safe_count_projection(proj)
            if direct_col is not None or count_col is not None:
                continue

            restricted = _expression_contains_restricted_column(
                proj,
                select_node,
                local_aliases,
                schema,
                role,
                policy_engine,
                tainted_virtual,
            )
            if restricted:
                raise PolicyViolationError(
                    f"Role '{role}' cannot wrap restricted column {restricted} in functions or expressions.",
                    code="EXPRESSION_BYPASS_FORBIDDEN",
                )
