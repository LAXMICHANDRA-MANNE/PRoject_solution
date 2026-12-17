"""Deterministic database integrity checksums to prove zero source mutations."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from sqlalchemy import text

from config.settings import SQLITE_DB_PATH
from src.db.connector import DatabaseConnector


@dataclass(frozen=True)
class DatabaseSnapshot:
    """Immutable snapshot of table row counts, per-table digests, and file hash."""

    backend: str
    table_counts: Dict[str, int]
    table_digests: Dict[str, str]
    overall_digest: str
    file_sha256: Optional[str] = None

    @property
    def total_rows(self) -> int:
        return sum(self.table_counts.values())

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def compute_file_sha256(path: Path) -> Optional[str]:
    """Compute SHA-256 hex digest of an on-disk database file when applicable."""
    if not path.exists() or not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_database_snapshot(
    connector: DatabaseConnector,
    sqlite_file: Optional[Path] = None,
) -> DatabaseSnapshot:
    """
    Compute deterministic row counts and ordered content digests for every table.

    Uses primary-key ordering (or first column ordering) so snapshots remain
    reproducible across runs and backends.
    """
    schema = connector.get_schema()
    table_counts: Dict[str, int] = {}
    table_digests: Dict[str, str] = {}

    with connector.engine.connect() as conn:
        for table_name, meta in sorted(schema.items()):
            q_table = connector.quote_identifier(table_name)
            count = int(conn.execute(text(f"SELECT COUNT(*) FROM {q_table}")).scalar_one())
            table_counts[table_name] = count

            pk_cols = [c.name for c in meta.columns if c.primary_key]
            order_cols = pk_cols if pk_cols else [meta.columns[0].name]
            order_clause = ", ".join(connector.quote_identifier(c) for c in order_cols)
            col_clause = ", ".join(connector.quote_identifier(c.name) for c in meta.columns)

            hasher = hashlib.sha256()
            result = conn.execute(
                text(f"SELECT {col_clause} FROM {q_table} ORDER BY {order_clause}")
            )
            while True:
                batch = result.fetchmany(2000)
                if not batch:
                    break
                for row in batch:
                    normalized = "|".join("" if v is None else str(v) for v in row)
                    hasher.update(normalized.encode("utf-8"))
                    hasher.update(b"\n")
            table_digests[table_name] = hasher.hexdigest()

    overall_payload = json.dumps(
        {"counts": table_counts, "digests": table_digests},
        sort_keys=True,
    ).encode("utf-8")
    overall_digest = hashlib.sha256(overall_payload).hexdigest()

    file_hash = None
    if connector.backend == "sqlite":
        target_path = sqlite_file or SQLITE_DB_PATH
        file_hash = compute_file_sha256(target_path)

    return DatabaseSnapshot(
        backend=connector.backend,
        table_counts=table_counts,
        table_digests=table_digests,
        overall_digest=overall_digest,
        file_sha256=file_hash,
    )


def verify_snapshot_match(
    before: DatabaseSnapshot,
    after: DatabaseSnapshot,
) -> Tuple[bool, List[str]]:
    """Compare two database snapshots and return (is_unchanged, list_of_diffs)."""
    diffs: List[str] = []
    if before.overall_digest != after.overall_digest:
        diffs.append("overall_digest changed")
    if before.file_sha256 and after.file_sha256 and before.file_sha256 != after.file_sha256:
        diffs.append("sqlite file_sha256 changed")
    for table_name in sorted(set(before.table_counts) | set(after.table_counts)):
        if before.table_counts.get(table_name) != after.table_counts.get(table_name):
            diffs.append(
                f"row count mismatch on {table_name}: "
                f"{before.table_counts.get(table_name)} -> {after.table_counts.get(table_name)}"
            )
        if before.table_digests.get(table_name) != after.table_digests.get(table_name):
            diffs.append(f"content digest mismatch on {table_name}")
    return (len(diffs) == 0), diffs
