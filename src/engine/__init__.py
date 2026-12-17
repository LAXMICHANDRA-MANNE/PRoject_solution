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
        schema = self.connector.get_schema()
        validated = validate_and_normalize_sql(
            sql=sql,
            schema=schema,
            dialect=self.connector.sqlglot_dialect,
        )
        enforce_inference_guard(
            validated=validated,
            role=role,
            policy_engine=self.policy_engine,
            schema=schema,
        )
        return rewrite_query_ast(
            validated=validated,
            role=role,
            policy_engine=self.policy_engine,
            schema=schema,
        )

    def execute_query(self, sql: str, role: str) -> QueryExecutionResult:
        """Validate, rewrite, execute read-only, and scrub unstructured PII fields."""
        t0 = time.perf_counter()
        rewrite_res = self.prepare_query(sql=sql, role=role)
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
            rewrite_ms=round(rewrite_ms, 3),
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
