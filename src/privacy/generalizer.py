"""Hierarchical generalization (DGH) for SQL AST pushdown and Python-level equivalence prep."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def _cast_text_sql(col_sql: str, dialect: str) -> str:
    return f"CAST({col_sql} AS CHAR)" if dialect == "mysql" else f"CAST({col_sql} AS TEXT)"


def _concat_sql(parts: List[str], dialect: str) -> str:
    return f"CONCAT({', '.join(parts)})" if dialect == "mysql" else " || ".join(parts)


def build_generalize_sql(
    col_sql: str,
    dialect: str,
    generalize_spec: Optional[Dict[str, Any]] = None,
    column_name: str = "",
) -> str:
    """
    Generate dialect-portable SQL implementing hierarchical domain generalization.

    Supports:
    - `year_only`: truncates ISO/date strings to `YYYY`
    - `prefix_3`: retains 3-char geo/pincode prefix (`560***`)
    - `numeric_band`: brackets balances/income/amounts into configurable tiers
    """
    spec = generalize_spec or {}
    strategy = str(spec.get("strategy", "")).lower()
    col_lower = column_name.lower()

    if not strategy:
        if any(k in col_lower for k in ("dob", "date", "dt")):
            strategy = "year_only"
        elif any(k in col_lower for k in ("pin", "zip", "addr")):
            strategy = "prefix_3"
        elif any(k in col_lower for k in ("bal", "amt", "income", "limit", "score")):
            strategy = "numeric_band"
        else:
            strategy = "prefix_3"

    text_expr = _cast_text_sql(col_sql, dialect)

    if strategy == "year_only":
        return (
            f"CASE WHEN {col_sql} IS NULL THEN NULL "
            f"ELSE SUBSTR({text_expr}, 1, 4) END"
        )

    if strategy == "prefix_3":
        masked = _concat_sql([f"SUBSTR({text_expr}, 1, 3)", "'***'"], dialect)
        return f"CASE WHEN {col_sql} IS NULL THEN NULL ELSE {masked} END"

    if strategy == "numeric_band":
        bands = spec.get("bands") or [
            {"max": 100000, "label": "<1L"},
            {"max": 500000, "label": "1L-5L"},
            {"max": 2500000, "label": "5L-25L"},
            {"label": "25L+"},
        ]
        clauses: List[str] = [f"WHEN {col_sql} IS NULL THEN NULL"]
        for band in bands:
            label = str(band.get("label", "BAND")).replace("'", "''")
            if "max" in band and band["max"] is not None:
                threshold = float(band["max"])
                clauses.append(f"WHEN CAST({col_sql} AS REAL) < {threshold} THEN '{label}'")
            else:
                clauses.append(f"ELSE '{label}'")
        if not any(c.startswith("ELSE ") for c in clauses):
            clauses.append("ELSE 'OTHER'")
        return f"CASE {' '.join(clauses)} END"

    return col_sql


def generalize_value(
    value: Any,
    strategy: str = "prefix_3",
    bands: Optional[List[Dict[str, Any]]] = None,
) -> Any:
    """In-memory hierarchical generalization helper for equivalence-partitioning pipelines."""
    if value is None:
        return None
    if strategy == "year_only":
        s = str(value).strip()
        return s[:4] if len(s) >= 4 else s
    if strategy == "prefix_3":
        s = str(value).strip()
        return f"{s[:3]}***" if len(s) >= 3 else "***"
    if strategy == "numeric_band":
        try:
            num = float(value)
        except (TypeError, ValueError):
            return "[BANDED]"
        active_bands = bands or [
            {"max": 100000, "label": "<1L"},
            {"max": 500000, "label": "1L-5L"},
            {"max": 2500000, "label": "5L-25L"},
            {"label": "25L+"},
        ]
        for b in active_bands:
            if "max" in b and b["max"] is not None and num < float(b["max"]):
                return str(b["label"])
        return str(active_bands[-1].get("label", "25L+"))
    return value
