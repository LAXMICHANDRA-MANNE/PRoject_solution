"""Separate SQLite audit logger with inline PII scrubbing, Who/Why/What/When context, and hash chaining."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config.settings import AUDIT_DB_PATH
from src.engine.text_scrubber import scrub_text_value


@dataclass
class AuditEntry:
    """Single query execution, AI interaction, auth, or policy block audit record."""

    ts_utc: str
    username: str
    role: str
    backend: str
    status: str
    original_sql: str
    rewritten_sql: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    tags_triggered: List[str] | None = None
    row_count: int = 0
    latency_ms: float = 0.0
    department: str = ""
    manager_username: str = ""
    purpose: str = ""
    event_category: str = "SQL_QUERY"
    risk_score: float = 0.0
    client_ip: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuditLogger:
    """
    Persists query access, AI bot actions, and admin events in an isolated SQLite database.

    Scrubs embedded PII literals before storing query/prompt text and links records
    with a tamper-evident SHA-256 hash chain.
    """

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or AUDIT_DB_PATH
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
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error_code TEXT,
                    error_message TEXT,
                    sql_sha256 TEXT NOT NULL DEFAULT '',
                    original_sql TEXT NOT NULL,
                    rewritten_sql TEXT,
                    tags_triggered TEXT NOT NULL,
                    row_count INTEGER NOT NULL DEFAULT 0,
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    department TEXT NOT NULL DEFAULT '',
                    manager_username TEXT NOT NULL DEFAULT '',
                    purpose TEXT NOT NULL DEFAULT '',
                    event_category TEXT NOT NULL DEFAULT 'SQL_QUERY',
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    client_ip TEXT NOT NULL DEFAULT '',
                    prev_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT ''
                );
                """
            )
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(audit_events)").fetchall()
            }
            for col_name, col_def in (
                ("sql_sha256", "TEXT NOT NULL DEFAULT ''"),
                ("department", "TEXT NOT NULL DEFAULT ''"),
                ("manager_username", "TEXT NOT NULL DEFAULT ''"),
                ("purpose", "TEXT NOT NULL DEFAULT ''"),
                ("event_category", "TEXT NOT NULL DEFAULT 'SQL_QUERY'"),
                ("risk_score", "REAL NOT NULL DEFAULT 0.0"),
                ("client_ip", "TEXT NOT NULL DEFAULT ''"),
                ("prev_hash", "TEXT NOT NULL DEFAULT ''"),
                ("entry_hash", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE audit_events ADD COLUMN {col_name} {col_def};")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_utc DESC);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_events(username);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_cat ON audit_events(event_category);"
            )
            conn.commit()

    @staticmethod
    def _compute_entry_hash(
        prev_hash: str,
        ts_utc: str,
        username: str,
        role: str,
        backend: str,
        status: str,
        sql_sha256: str,
        scrubbed_sql: str,
    ) -> str:
        payload = json.dumps(
            {
                "prev_hash": prev_hash,
                "ts_utc": ts_utc,
                "username": username,
                "role": role,
                "backend": backend,
                "status": status,
                "sql_sha256": sql_sha256,
                "scrubbed_sql": scrubbed_sql,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def log_event(self, entry: AuditEntry) -> int:
        """Scrub embedded PII literals, compute hash-chain link, and insert an audit record."""
        ts_utc = entry.ts_utc or datetime.now(timezone.utc).isoformat()
        sql_sha256 = hashlib.sha256(entry.original_sql.encode("utf-8")).hexdigest()
        scrubbed_sql = str(scrub_text_value(entry.original_sql, role="Support"))
        scrubbed_purpose = str(scrub_text_value(entry.purpose or "", role="Support"))
        tags_json = json.dumps(sorted(set(entry.tags_triggered or [])))

        with self._connect() as conn:
            last_row = conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last_row["entry_hash"]) if last_row else "GENESIS"
            entry_hash = self._compute_entry_hash(
                prev_hash=prev_hash,
                ts_utc=ts_utc,
                username=entry.username,
                role=entry.role,
                backend=entry.backend,
                status=entry.status,
                sql_sha256=sql_sha256,
                scrubbed_sql=scrubbed_sql,
            )

            cursor = conn.execute(
                """
                INSERT INTO audit_events (
                    ts_utc, username, role, backend, status, error_code,
                    error_message, sql_sha256, original_sql, rewritten_sql,
                    tags_triggered, row_count, latency_ms, department,
                    manager_username, purpose, event_category, risk_score,
                    client_ip, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts_utc,
                    entry.username,
                    entry.role,
                    entry.backend,
                    entry.status,
                    entry.error_code,
                    entry.error_message,
                    sql_sha256,
                    scrubbed_sql,
                    entry.rewritten_sql,
                    tags_json,
                    entry.row_count,
                    round(entry.latency_ms, 3),
                    entry.department,
                    entry.manager_username,
                    scrubbed_purpose,
                    entry.event_category,
                    round(float(entry.risk_score), 3),
                    entry.client_ip,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def verify_hash_chain(self) -> Tuple[bool, int]:
        """Verify tamper-evident SHA-256 chain across all recorded audit events."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()

        expected_prev = "GENESIS"
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, int(row["id"])
            recomputed = self._compute_entry_hash(
                prev_hash=row["prev_hash"],
                ts_utc=row["ts_utc"],
                username=row["username"],
                role=row["role"],
                backend=row["backend"],
                status=row["status"],
                sql_sha256=row["sql_sha256"],
                scrubbed_sql=row["original_sql"],
            )
            if row["entry_hash"] != recomputed:
                return False, int(row["id"])
            expected_prev = row["entry_hash"]
        return True, len(rows)

    def get_recent_events(
        self,
        limit: int = 100,
        status: Optional[str] = None,
        role: Optional[str] = None,
        username: Optional[str] = None,
        event_category: Optional[str] = None,
        search_text: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query recent audit records with optional status, role, user, category, and search filters."""
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if role:
            clauses.append("role = ?")
            params.append(role)
        if username:
            clauses.append("username = ?")
            params.append(username)
        if event_category:
            clauses.append("event_category = ?")
            params.append(event_category.upper())
        if search_text and search_text.strip():
            like_val = f"%{search_text.strip()}%"
            clauses.append(
                "(username LIKE ? OR original_sql LIKE ? OR purpose LIKE ? OR department LIKE ?)"
            )
            params.extend([like_val, like_val, like_val, like_val])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_events {where_sql} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["tags_triggered"] = json.loads(item["tags_triggered"])
            results.append(item)
        return results

    def get_summary(self) -> Dict[str, Any]:
        """Return aggregate audit counters and average query latency."""
        chain_ok, chain_len = self.verify_hash_chain()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN status = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed_count,
                    SUM(CASE WHEN status IN ('BLOCKED', 'AI_BLOCKED') THEN 1 ELSE 0 END) AS blocked_count,
                    SUM(CASE WHEN status = 'AI_BLOCKED' THEN 1 ELSE 0 END) AS ai_blocked_count,
                    AVG(CASE WHEN status = 'ALLOWED' THEN latency_ms END) AS avg_allowed_ms
                FROM audit_events
                """
            ).fetchone()
        return {
            "total_events": int(row["total_events"] or 0),
            "allowed_count": int(row["allowed_count"] or 0),
            "blocked_count": int(row["blocked_count"] or 0),
            "ai_blocked_count": int(row["ai_blocked_count"] or 0),
            "avg_allowed_ms": round(float(row["avg_allowed_ms"] or 0.0), 3),
            "hash_chain_valid": chain_ok,
            "hash_chain_length": chain_len,
        }

    def get_admin_statistics(self) -> Dict[str, Any]:
        """Compute full-page Admin live statistics, percentiles, breakdowns, and Who/Why/What/When telemetry."""
        summary = self.get_summary()
        with self._connect() as conn:
            lat_rows = conn.execute(
                "SELECT latency_ms FROM audit_events WHERE status = 'ALLOWED' AND latency_ms > 0 ORDER BY latency_ms ASC"
            ).fetchall()
            role_rows = conn.execute(
                "SELECT role, status, COUNT(*) AS cnt FROM audit_events GROUP BY role, status"
            ).fetchall()
            cat_rows = conn.execute(
                "SELECT event_category, COUNT(*) AS cnt FROM audit_events GROUP BY event_category"
            ).fetchall()
            dept_rows = conn.execute(
                "SELECT COALESCE(NULLIF(department, ''), 'Unassigned') AS dept, COUNT(*) AS cnt FROM audit_events GROUP BY dept"
            ).fetchall()
            user_rows = conn.execute(
                """
                SELECT
                    username,
                    role,
                    COUNT(*) AS total_requests,
                    SUM(CASE WHEN status = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed_requests,
                    SUM(CASE WHEN status IN ('BLOCKED', 'AI_BLOCKED') THEN 1 ELSE 0 END) AS blocked_requests,
                    SUM(CASE WHEN event_category = 'AUTH' AND status = 'ALLOWED' THEN 1 ELSE 0 END) AS logins,
                    ROUND(AVG(CASE WHEN latency_ms > 0 THEN latency_ms END), 2) AS avg_latency_ms,
                    MAX(ts_utc) AS last_seen
                FROM audit_events
                GROUP BY username, role
                ORDER BY total_requests DESC
                LIMIT 20
                """
            ).fetchall()
            auth_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN event_category = 'AUTH' AND status = 'ALLOWED' THEN 1 ELSE 0 END) AS login_success_count,
                    SUM(CASE WHEN event_category = 'AUTH' AND status = 'BLOCKED' THEN 1 ELSE 0 END) AS login_failed_count,
                    COUNT(DISTINCT CASE WHEN status = 'ALLOWED' THEN username END) AS active_unique_users
                FROM audit_events
                """
            ).fetchone()
            tag_rows = conn.execute(
                "SELECT id, ts_utc, username, role, status, latency_ms, risk_score, event_category, original_sql, tags_triggered "
                "FROM audit_events ORDER BY id DESC LIMIT 500"
            ).fetchall()

        latencies = [float(r["latency_ms"]) for r in lat_rows]
        p50_ms = 0.0
        p95_ms = 0.0
        under_50ms_pct = 100.0
        if latencies:
            p50_ms = latencies[int(0.50 * (len(latencies) - 1))]
            p95_ms = latencies[int(0.95 * (len(latencies) - 1))]
            under_50ms_pct = round(
                100.0 * sum(1 for x in latencies if x < 50.0) / len(latencies), 1
            )

        tag_counts: Dict[str, int] = {}
        timeline_buckets: Dict[str, Dict[str, int]] = {}
        ml_features: List[List[float]] = []
        ml_meta: List[Dict[str, Any]] = []
        for r in tag_rows:
            parsed_tags = json.loads(r["tags_triggered"])
            for tag in parsed_tags:
                tag_counts[tag] = tag_counts.get(tag, 0) + 1
            bucket = str(r["ts_utc"])[:16]  # YYYY-MM-DDTHH:MM
            entry = timeline_buckets.setdefault(bucket, {"allowed": 0, "blocked": 0, "logins": 0})
            if r["status"] == "ALLOWED":
                entry["allowed"] += 1
            else:
                entry["blocked"] += 1
            if r["event_category"] == "AUTH":
                entry["logins"] += 1

            is_blk = 1.0 if r["status"] in ("BLOCKED", "AI_BLOCKED") else 0.0
            lat_val = float(r["latency_ms"] or 0.0)
            risk_val = float(r["risk_score"] or 0.0)
            ml_features.append([lat_val, risk_val, is_blk, float(len(parsed_tags))])
            ml_meta.append(
                {
                    "id": int(r["id"]),
                    "ts_utc": str(r["ts_utc"]),
                    "username": str(r["username"]),
                    "role": str(r["role"]),
                    "status": str(r["status"]),
                    "event_category": str(r["event_category"]),
                    "latency_ms": round(lat_val, 2),
                    "risk_score": round(risk_val, 1),
                    "summary": str(r["original_sql"])[:90],
                }
            )

        ml_anomalies: List[Dict[str, Any]] = []
        ml_status = f"Collecting baseline ({len(ml_features)}/5 real events)"
        if len(ml_features) >= 5:
            try:
                from sklearn.ensemble import IsolationForest

                clf = IsolationForest(contamination=0.15, random_state=42, n_estimators=50)
                preds = clf.fit_predict(ml_features)
                scores = clf.decision_function(ml_features)
                ml_status = f"Active (IsolationForest on {len(ml_features)} real events)"
                for idx, pred in enumerate(preds):
                    if int(pred) == -1 or ml_meta[idx]["risk_score"] >= 60.0:
                        item = dict(ml_meta[idx])
                        item["anomaly_score"] = round(float(-scores[idx]), 3)
                        ml_anomalies.append(item)
                ml_anomalies.sort(key=lambda x: (x["anomaly_score"], x["risk_score"]), reverse=True)
                ml_anomalies = ml_anomalies[:10]
            except Exception as exc:
                ml_status = f"Statistical fallback ({exc})"

        timeline = [
            {
                "minute": k,
                "allowed": v["allowed"],
                "blocked": v["blocked"],
                "logins": v["logins"],
            }
            for k, v in sorted(timeline_buckets.items())[-20:]
        ]

        return {
            **summary,
            "p50_latency_ms": round(p50_ms, 3),
            "p95_latency_ms": round(p95_ms, 3),
            "under_50ms_pct": under_50ms_pct,
            "login_success_count": int(auth_row["login_success_count"] or 0),
            "login_failed_count": int(auth_row["login_failed_count"] or 0),
            "active_unique_users": int(auth_row["active_unique_users"] or 0),
            "by_role": [
                {"role": r["role"], "status": r["status"], "count": int(r["cnt"])}
                for r in role_rows
            ],
            "by_category": [
                {"category": r["event_category"], "count": int(r["cnt"])}
                for r in cat_rows
            ],
            "by_department": [
                {"department": r["dept"], "count": int(r["cnt"])}
                for r in dept_rows
            ],
            "by_user": [
                {
                    "username": r["username"],
                    "role": r["role"],
                    "total_requests": int(r["total_requests"]),
                    "allowed_requests": int(r["allowed_requests"] or 0),
                    "blocked_requests": int(r["blocked_requests"] or 0),
                    "logins": int(r["logins"] or 0),
                    "avg_latency_ms": float(r["avg_latency_ms"] or 0.0),
                    "last_seen": r["last_seen"],
                }
                for r in user_rows
            ],
            "top_tags": [
                {"tag": k, "count": v}
                for k, v in sorted(tag_counts.items(), key=lambda kv: kv[1], reverse=True)
            ],
            "timeline": timeline,
            "ml_telemetry": {
                "status": ml_status,
                "anomaly_count": len(ml_anomalies),
                "anomalies": ml_anomalies,
            },
        }
