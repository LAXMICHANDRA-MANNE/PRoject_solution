"""End-to-end dynamic masking engine orchestrating validation, guard, rewrite, and execution."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List

from src.db.connector import DatabaseConnector
from src.engine.exceptions import MaskingEngineError, PolicyViolationError, QueryValidationError
from src.engine.guard import enforce_inference_guard
from src.engine.rewriter import RewriteResult, rewrite_query_ast
from src.engine.text_scrubber import scrub_result_rows
from src.engine.validator import validate_and_normalize_sql
from src.policy.registry import MaskingDecision, PolicyEngine


@dataclass
class QueryExecutionResult:
    """Structured response returned after executing a masked SQL query."""

    role: str
    backend: str
    original_sql: str
    rewritten_sql: str
    columns: List[str]
    rows: List[Dict[str, Any]]
    row_count: int
    decisions: List[MaskingDecision] = field(default_factory=list)
    validate_ms: float = 0.0
    guard_ms: float = 0.0
    rewrite_ms: float = 0.0
    db_ms: float = 0.0
    total_ms: float = 0.0


class MaskingEngine:
    """Stateless SQL masking proxy coordinating AST checks and DB execution."""

    def __init__(
        self,
        connector: DatabaseConnector,
        policy_engine: PolicyEngine,
    ) -> None:
        self.connector = connector
        self.policy_engine = policy_engine

    def prepare_query(self, sql: str, role: str) -> RewriteResult:
        """Validate SQL, run inference guard, and produce masked SQL without executing."""
        res, _, _, _ = self._prepare_with_timings(sql=sql, role=role)
        return res

    def _prepare_with_timings(
        self, sql: str, role: str
    ) -> tuple[RewriteResult, float, float, float]:
        schema = self.connector.get_schema()
        t_val = time.perf_counter()
        validated = validate_and_normalize_sql(
            sql=sql,
            schema=schema,
            dialect=self.connector.sqlglot_dialect,
        )
        validate_ms = (time.perf_counter() - t_val) * 1000.0

        t_grd = time.perf_counter()
        enforce_inference_guard(
            validated=validated,
            role=role,
            policy_engine=self.policy_engine,
            schema=schema,
        )
        guard_ms = (time.perf_counter() - t_grd) * 1000.0

        t_rew = time.perf_counter()
        rewrite_res = rewrite_query_ast(
            validated=validated,
            role=role,
            policy_engine=self.policy_engine,
            schema=schema,
        )
        ast_rewrite_ms = (time.perf_counter() - t_rew) * 1000.0
        return rewrite_res, validate_ms, guard_ms, ast_rewrite_ms

    def execute_query(self, sql: str, role: str) -> QueryExecutionResult:
        """Validate, rewrite, execute read-only, and scrub unstructured PII fields."""
        t0 = time.perf_counter()
        rewrite_res, validate_ms, guard_ms, ast_rewrite_ms = self._prepare_with_timings(
            sql=sql, role=role
        )
        rewrite_ms = (time.perf_counter() - t0) * 1000.0

        columns, rows, db_ms = self.connector.execute_query(rewrite_res.rewritten_sql)
        rows = scrub_result_rows(rows, rewrite_res.scrub_columns, role=role)
        total_ms = (time.perf_counter() - t0) * 1000.0

        return QueryExecutionResult(
            role=role,
            backend=self.connector.backend,
            original_sql=sql,
            rewritten_sql=rewrite_res.rewritten_sql,
            columns=columns,
            rows=rows,
            row_count=len(rows),
            decisions=rewrite_res.decisions,
            validate_ms=round(validate_ms, 3),
            guard_ms=round(guard_ms, 3),
            rewrite_ms=round(rewrite_ms if rewrite_ms > 0 else ast_rewrite_ms, 3),
            db_ms=round(db_ms, 3),
            total_ms=round(total_ms, 3),
        )


__all__ = [
    "MaskingEngine",
    "MaskingEngineError",
    "PolicyViolationError",
    "QueryExecutionResult",
    "QueryValidationError",
    "RewriteResult",
]
