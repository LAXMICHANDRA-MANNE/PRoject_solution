"""Verify connectivity, schema introspection, and baseline checksums across DB backends."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.checksum import compute_database_snapshot
from src.db.connector import DatabaseConnector


def verify_backend(backend: str) -> bool:
    """Connect to a backend, print table counts, and compute integrity snapshot."""
    print(f"\n=== Verifying backend: {backend} ===")
    try:
        connector = DatabaseConnector(backend=backend)
        connector.ping()
        schema = connector.get_schema()
        snapshot = compute_database_snapshot(connector)
        print(f"Tables discovered: {len(schema)}")
        for table_name, count in snapshot.table_counts.items():
            cols = len(schema[table_name].columns)
            print(f"  - {table_name:<25} rows={count:<7} cols={cols}")
        print(f"Total rows: {snapshot.total_rows}")
        print(f"Overall content SHA-256: {snapshot.overall_digest}")
        if snapshot.file_sha256:
            print(f"SQLite file SHA-256:     {snapshot.file_sha256}")
        connector.close()
        return True
    except Exception as exc:
        print(f"[SKIPPED / ERROR] {backend}: {exc}")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Saffron Bank database backends.")
    parser.add_argument(
        "--backends",
        nargs="+",
        default=["sqlite"],
        help="Backends to check (e.g. sqlite postgres mysql)",
    )
    args = parser.parse_args()

    results = [verify_backend(b) for b in args.backends]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
