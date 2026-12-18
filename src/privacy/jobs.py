"""Equivalence partitioning & PII discovery job runner persisted to jobs.db."""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from config.settings import JOBS_DB_PATH
from src.db.connector import DatabaseConnector
from src.privacy.risk_metrics import evaluate_privacy_risk
from src.scanner.detector import PIIScanner


@dataclass
class EquivalenceJobRecord:
    """Persisted result of a PII scan + k-anonymity / l-diversity equivalence job."""

    job_id: str
    target_name: str
    table_name: str
    created_by: str
    created_at: str
    duration_ms: float
    privacy_grade: str
    min_k: int
    target_k: int
    min_l_diversity: Optional[int]
    prosecutor_risk_pct: float
    pii_columns_found: int
    report: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EquivalenceJobRunner:
    """Executes and persists read-only PII + equivalence partitioning jobs."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or JOBS_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS equivalence_jobs (
                    job_id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    table_name TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    duration_ms REAL NOT NULL,
                    privacy_grade TEXT NOT NULL,
                    min_k INTEGER NOT NULL,
                    target_k INTEGER NOT NULL,
                    min_l_diversity INTEGER,
                    prosecutor_risk_pct REAL NOT NULL,
                    pii_columns_found INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def run_job(
        self,
        connector: DatabaseConnector,
        *,
        target_name: str,
        table_name: str,
        quasi_identifiers: Sequence[str],
        sensitive_column: Optional[str],
        target_k: int,
        generalize_map: Optional[Dict[str, str]],
        created_by: str,
        sample_limit: int = 2000,
    ) -> EquivalenceJobRecord:
        t0 = time.perf_counter()
        schema = connector.get_schema()
        exact_table = next((t for t in schema if t.lower() == table_name.strip().lower()), None)
        if not exact_table:
            raise ValueError(f"Unknown table '{table_name}' in target database '{target_name}'.")

        valid_cols = {c.name.lower(): c.name for c in schema[exact_table].columns}
        qi_resolved = [valid_cols[c.lower()] for c in quasi_identifiers if c.lower() in valid_cols]
        if not qi_resolved:
            # Auto-pick up to 3 non-PK columns if none matched
            qi_resolved = [c.name for c in schema[exact_table].columns if not c.primary_key][:3]

        sens_resolved = (
            valid_cols[sensitive_column.lower()]
            if sensitive_column and sensitive_column.lower() in valid_cols
            else None
        )

        # Fetch bounded read-only sample for equivalence partitioning
        selected_cols = list(dict.fromkeys([*qi_resolved, *([sens_resolved] if sens_resolved else [])]))
        col_sql = ", ".join(f'"{c}"' if connector.backend != "mysql" else f"`{c}`" for c in selected_cols)
        tbl_sql = f'"{exact_table}"' if connector.backend != "mysql" else f"`{exact_table}`"
        _, rows, _ = connector.execute_query(
            f"SELECT {col_sql} FROM {tbl_sql} LIMIT {int(max(1, min(10000, sample_limit)))}"
        )

        risk = evaluate_privacy_risk(
            rows=rows,
            quasi_identifiers=qi_resolved,
            sensitive_column=sens_resolved,
            target_k=target_k,
            generalize_map=generalize_map,
        )

        scanner = PIIScanner()
        siblings = tuple(c.name for c in schema[exact_table].columns)
        findings = [
            scanner.classify_column(connector, exact_table, col, sibling_columns=siblings)
            for col in schema[exact_table].columns
        ]
        pii_count = sum(1 for f in findings if f.tag != "PUBLIC_NON_PII")

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        job_id = f"job_{uuid.uuid4().hex[:10]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        report_payload = {
            "risk_metrics": risk.to_dict(),
            "generalize_map": generalize_map or {},
            "table_pii_findings": [f.to_dict() for f in findings],
        }

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO equivalence_jobs (
                    job_id, target_name, table_name, created_by, created_at,
                    duration_ms, privacy_grade, min_k, target_k, min_l_diversity,
                    prosecutor_risk_pct, pii_columns_found, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    target_name,
                    exact_table,
                    created_by,
                    now_iso,
                    duration_ms,
                    risk.privacy_grade,
                    risk.min_k,
                    risk.target_k,
                    risk.min_l_diversity,
                    risk.prosecutor_risk_pct,
                    pii_count,
                    json.dumps(report_payload),
                ),
            )
            conn.commit()

        return EquivalenceJobRecord(
            job_id=job_id,
            target_name=target_name,
            table_name=exact_table,
            created_by=created_by,
            created_at=now_iso,
            duration_ms=duration_ms,
            privacy_grade=risk.privacy_grade,
            min_k=risk.min_k,
            target_k=risk.target_k,
            min_l_diversity=risk.min_l_diversity,
            prosecutor_risk_pct=risk.prosecutor_risk_pct,
            pii_columns_found=pii_count,
            report=report_payload,
        )

    def list_jobs(self, limit: int = 50) -> List[EquivalenceJobRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM equivalence_jobs ORDER BY created_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [
            EquivalenceJobRecord(
                job_id=r["job_id"],
                target_name=r["target_name"],
                table_name=r["table_name"],
                created_by=r["created_by"],
                created_at=r["created_at"],
                duration_ms=float(r["duration_ms"]),
                privacy_grade=r["privacy_grade"],
                min_k=int(r["min_k"]),
                target_k=int(r["target_k"]),
                min_l_diversity=r["min_l_diversity"],
                prosecutor_risk_pct=float(r["prosecutor_risk_pct"]),
                pii_columns_found=int(r["pii_columns_found"]),
                report=json.loads(r["report_json"]),
            )
            for r in rows
        ]
