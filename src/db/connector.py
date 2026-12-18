"""Database-agnostic read-only connector supporting SQLite, PostgreSQL, and MySQL."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine

from config.settings import SQLITE_DB_PATH, settings


@dataclass(frozen=True)
class ColumnMetadata:
    """Normalized metadata for a single database column."""

    name: str
    data_type: str
    nullable: bool
    primary_key: bool = False


@dataclass(frozen=True)
class TableMetadata:
    """Normalized metadata for a database table."""

    name: str
    columns: List[ColumnMetadata]

    @property
    def column_names(self) -> List[str]:
        return [col.name for col in self.columns]


class DatabaseConnector:
    """
    Read-only SQLAlchemy abstraction layer across SQLite, PostgreSQL, and MySQL.

    Enforces read-only session modes at connection time so no masked query or
    scanner routine can mutate underlying bank tables.
    """

    def __init__(
        self,
        backend: str = "sqlite",
        db_url: Optional[str] = None,
        hmac_key: Optional[str] = None,
    ) -> None:
        self.backend = self._normalize_backend(backend)
        self.db_url = db_url or settings.get_db_url(self.backend)
        self.hmac_key = (hmac_key or settings.hmac_key).encode("utf-8")
        self.engine: Engine = self._build_engine()
        self._schema_cache: Optional[Dict[str, TableMetadata]] = None
        self.last_query_truncated: bool = False

    @staticmethod
    def _normalize_postgres_url(db_url: str) -> str:
        """Map bare postgres:// or postgresql:// schemes to an installed DBAPI driver."""
        scheme, sep, rest = db_url.partition("://")
        if not sep:
            return db_url
        if scheme.lower() in {"postgres", "postgresql"}:
            driver = "psycopg2" if importlib.util.find_spec("psycopg2") is not None else "psycopg"
            return f"postgresql+{driver}://{rest}"
        return db_url

    @staticmethod
    def _normalize_backend(backend: str) -> str:
        name = backend.strip().lower()
        if name == "postgresql":
            return "postgres"
        if name not in {"sqlite", "postgres", "mysql"}:
            raise ValueError(f"Unsupported database backend: {backend}")
        return name

    @property
    def sqlglot_dialect(self) -> str:
        """Return the matching sqlglot dialect identifier for this backend."""
        return self.backend

    def _hmac_mask(self, value: Any) -> Optional[str]:
        """Compute deterministic 16-hex-char HMAC-SHA256 pseudonym token."""
        if value is None:
            return None
        digest = hmac.new(self.hmac_key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()
        return f"tok_{digest[:16]}"

    def _build_engine(self) -> Engine:
        if self.backend == "sqlite":
            # Prefer URI mode=ro when pointing at an on-disk SQLite database file.
            sqlite_path = self.db_url.replace("sqlite:///", "", 1)
            if sqlite_path and sqlite_path != ":memory:":
                resolved = Path(sqlite_path).resolve()
                uri = f"file:{quote(str(resolved))}?mode=ro"
                engine = create_engine(
                    "sqlite://",
                    creator=lambda: sqlite3.connect(uri, uri=True, check_same_thread=False),
                    future=True,
                )
            else:
                engine = create_engine(
                    self.db_url,
                    connect_args={"check_same_thread": False},
                    future=True,
                )

            @event.listens_for(engine, "connect")
            def _configure_sqlite(dbapi_conn: sqlite3.Connection, _record: Any) -> None:
                dbapi_conn.execute("PRAGMA query_only = ON;")
                dbapi_conn.create_function("hmac_mask", 1, self._hmac_mask)

            return engine

        if self.backend == "postgres":
            engine = create_engine(
                self._normalize_postgres_url(self.db_url),
                pool_pre_ping=True,
                pool_size=5,
                max_overflow=5,
                pool_recycle=300,
                pool_timeout=10,
                connect_args={"options": "-c default_transaction_read_only=on -c statement_timeout=8000"},
                future=True,
            )
            return engine

        # MySQL read-only session setup
        engine = create_engine(
            self.db_url,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=5,
            pool_recycle=300,
            pool_timeout=10,
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _configure_mysql(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("SET SESSION TRANSACTION READ ONLY;")
            finally:
                cursor.close()

        return engine

    def ping(self) -> bool:
        """Verify database reachability with a lightweight read-only check."""
        with self.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True

    def get_schema(self, refresh: bool = False) -> Dict[str, TableMetadata]:
        """Inspect and cache all tables and columns preserving exact identifier case."""
        if self._schema_cache is not None and not refresh:
            return self._schema_cache

        inspector = inspect(self.engine)
        tables: Dict[str, TableMetadata] = {}
        for table_name in sorted(inspector.get_table_names()):
            pk_info = inspector.get_pk_constraint(table_name) or {}
            pk_cols = set(pk_info.get("constrained_columns") or [])
            cols: List[ColumnMetadata] = []
            for col in inspector.get_columns(table_name):
                cols.append(
                    ColumnMetadata(
                        name=col["name"],
                        data_type=str(col["type"]),
                        nullable=bool(col.get("nullable", True)),
                        primary_key=col["name"] in pk_cols,
                    )
                )
            tables[table_name] = TableMetadata(name=table_name, columns=cols)

        self._schema_cache = tables
        return tables

    def quote_identifier(self, identifier: str) -> str:
        """Quote table or column identifier safely for the active SQL dialect."""
        if self.backend == "mysql":
            escaped = identifier.replace("`", "``")
            return f"`{escaped}`"
        escaped = identifier.replace('"', '""')
        return f'"{escaped}"'

    def execute_query(
        self,
        sql: str,
        params: Optional[Dict[str, Any]] = None,
        max_rows: Optional[int] = None,
    ) -> Tuple[List[str], List[Dict[str, Any]], float]:
        """
        Execute a validated read-only SQL query and return (columns, rows, elapsed_ms).
        Uses fetchmany(max_rows + 1) when max_rows is set to prevent large-table OOMs.
        """
        started = time.perf_counter()
        self.last_query_truncated = False
        with self.engine.connect() as conn:
            result = conn.execute(text(sql), params or {})
            columns = list(result.keys())
            if max_rows is not None and max_rows > 0:
                fetched = result.fetchmany(int(max_rows) + 1)
                if len(fetched) > int(max_rows):
                    self.last_query_truncated = True
                    fetched = fetched[: int(max_rows)]
            else:
                fetched = result.fetchall()
            rows = [dict(zip(columns, row)) for row in fetched]
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return columns, rows, elapsed_ms

    def sample_table_columns(
        self,
        table: str,
        columns: Sequence[str],
        limit: int = 200,
        batch_size: int = 25,
    ) -> Dict[str, List[Any]]:
        """Sample all columns of a table in batched queries to avoid per-column round-trips."""
        schema = self.get_schema()
        if table not in schema:
            raise KeyError(f"Unknown table: {table}")
        valid_cols = {c.name for c in schema[table].columns}
        ordered = [c for c in columns if c in valid_cols]
        out: Dict[str, List[Any]] = {c: [] for c in ordered}
        if not ordered:
            return out

        q_table = self.quote_identifier(table)
        with self.engine.connect() as conn:
            for start in range(0, len(ordered), max(1, batch_size)):
                chunk = ordered[start : start + max(1, batch_size)]
                select_list = ", ".join(self.quote_identifier(c) for c in chunk)
                rows = conn.execute(
                    text(f"SELECT {select_list} FROM {q_table} LIMIT :limit"),
                    {"limit": int(limit)},
                ).fetchall()
                for row in rows:
                    for idx, col_name in enumerate(chunk):
                        val = row[idx]
                        if val is not None and str(val).strip() != "":
                            out[col_name].append(val)
        return out

    def sample_non_null_values(
        self,
        table: str,
        column: str,
        limit: int = 200,
    ) -> List[Any]:
        """
        Sample non-null values from a column so sparse columns like col_7 are
        evaluated accurately without scanning empty rows.
        """
        schema = self.get_schema()
        if table not in schema:
            raise KeyError(f"Unknown table: {table}")
        valid_cols = {c.name for c in schema[table].columns}
        if column not in valid_cols:
            raise KeyError(f"Unknown column: {table}.{column}")

        q_table = self.quote_identifier(table)
        q_col = self.quote_identifier(column)
        sql = (
            f"SELECT {q_col} FROM {q_table} "
            f"WHERE {q_col} IS NOT NULL "
            f"LIMIT :limit"
        )
        with self.engine.connect() as conn:
            rows = conn.execute(text(sql), {"limit": int(limit)}).fetchall()
        return [row[0] for row in rows if row[0] is not None and str(row[0]).strip() != ""]

    def get_table_row_counts(self, approx_postgres_threshold: int = 100_000) -> Dict[str, int]:
        """Return row counts for every table, using pg_class estimates for huge Postgres tables."""
        counts: Dict[str, int] = {}
        schema = self.get_schema()
        pg_estimates: Dict[str, int] = {}
        with self.engine.connect() as conn:
            if self.backend == "postgres":
                try:
                    est_rows = conn.execute(
                        text(
                            "SELECT relname, GREATEST(reltuples::bigint, 0) "
                            "FROM pg_class WHERE relkind = 'r'"
                        )
                    ).fetchall()
                    pg_estimates = {str(r[0]): int(r[1]) for r in est_rows}
                except Exception:
                    pg_estimates = {}

            for table_name in schema:
                est = pg_estimates.get(table_name)
                if est is not None and est >= approx_postgres_threshold:
                    counts[table_name] = est
                else:
                    q_table = self.quote_identifier(table_name)
                    count = conn.execute(text(f"SELECT COUNT(*) FROM {q_table}")).scalar_one()
                    counts[table_name] = int(count)
        return counts

    def close(self) -> None:
        """Dispose underlying SQLAlchemy connection pool."""
        self.engine.dispose()


def default_sqlite_exists() -> bool:
    """Check whether the packaged Saffron Bank SQLite database is present."""
    return SQLITE_DB_PATH.exists()
