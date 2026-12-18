"""Encrypted external company database connection registry with read-only enforcement."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from config.settings import AUTH_DB_PATH, settings
from src.api.crypto import decrypt_secret, encrypt_secret, redact_dsn
from src.db.connector import DatabaseConnector


@dataclass(frozen=True)
class CompanyDBConnection:
    """Registered external database profile (DSN stored encrypted at rest)."""

    conn_id: str
    name: str
    backend: str
    redacted_dsn: str
    created_by: str
    created_at: str
    last_tested_at: Optional[str] = None
    last_status: str = "PENDING"
    table_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


_ALLOWED_DSN_SCHEMES = {
    "sqlite": {"sqlite"},
    "postgres": {"postgres", "postgresql", "postgresql+psycopg2", "postgresql+psycopg"},
    "mysql": {"mysql", "mysql+pymysql"},
}


_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
    "fd00:ec2::254",
}

_PRIVATE_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".corp")


def _resolve_host_ips(hostname: str) -> List[str]:
    """Resolve hostname to unique IP strings without raising on offline DNS."""
    clean = hostname.strip().strip("[]").lower()
    if not clean:
        return []
    try:
        return [str(ipaddress.ip_address(clean))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
        seen: List[str] = []
        for info in infos:
            addr = info[4][0].split("%")[0]
            if addr not in seen:
                seen.append(addr)
        return seen
    except OSError:
        return []


def classify_target_host_ssrf(hostname: str) -> Dict[str, Any]:
    """Classify hostname/resolved IPs for SSRF, cloud metadata, and private-network status."""
    clean = hostname.strip().strip("[]").lower()
    resolved = _resolve_host_ips(clean)
    is_metadata = clean in _METADATA_HOSTS
    is_private = clean in {"localhost", "localhost.localdomain"} or any(
        clean.endswith(sfx) for sfx in _PRIVATE_HOST_SUFFIXES
    )

    for raw_ip in resolved:
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if ip_obj.is_link_local or raw_ip in _METADATA_HOSTS:
            is_metadata = True
            is_private = True
        elif ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast:
            is_private = True

    return {
        "hostname": clean,
        "resolved_ips": resolved,
        "is_metadata_host": is_metadata,
        "is_private_network": is_private,
    }


def _validate_dsn_safety(
    backend: str,
    dsn: str,
    *,
    allow_private: Optional[bool] = None,
) -> Dict[str, Any]:
    parsed = urlparse(dsn.strip())
    scheme = parsed.scheme.lower()
    if not scheme:
        raise ValueError("Database connection string must include a valid URL scheme.")
    allowed = _ALLOWED_DSN_SCHEMES.get(backend, set())
    if scheme not in allowed:
        raise ValueError(
            f"DSN scheme '{parsed.scheme}' is not permitted for backend '{backend}'."
        )
    if backend in {"postgres", "mysql"} and not parsed.hostname:
        raise ValueError(f"DSN for '{backend}' must include a target hostname.")
    if backend in {"postgres", "mysql"} and parsed.netloc.count("@") > 1:
        raise ValueError(
            "DSN credentials contain an unencoded '@'; replace '@' in the password with '%40'."
        )
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    if app_env == "production" and backend == "sqlite":
        raise ValueError("Arbitrary SQLite file DSNs are disallowed in production mode.")

    if backend in {"postgres", "mysql"} and parsed.hostname:
        ssrf = classify_target_host_ssrf(parsed.hostname)
        if ssrf["is_metadata_host"]:
            raise ValueError(
                f"Target host '{parsed.hostname}' is a blocked cloud metadata / link-local endpoint (SSRF protection)."
            )
        if allow_private is None:
            env_allow = os.getenv("ALLOW_PRIVATE_DB_URLS", "").strip().lower()
            effective_allow_private = env_allow in {"1", "true", "yes"} or app_env != "production"
        else:
            effective_allow_private = bool(allow_private)
        if ssrf["is_private_network"] and not effective_allow_private:
            raise ValueError(
                f"Private/internal host '{parsed.hostname}' is blocked by SSRF policy. "
                "Enable Private URL Testing allowlist to probe internal endpoints."
            )
        return ssrf
    return {"hostname": "local_sqlite", "resolved_ips": [], "is_metadata_host": False, "is_private_network": True}


class CompanyConnectionRegistry:
    """Stores encrypted company DB DSNs and tests read-only connectivity."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        encryption_key: Optional[str] = None,
    ) -> None:
        self.db_path = db_path or AUTH_DB_PATH
        self.encryption_key = encryption_key or settings.data_encryption_key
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
                CREATE TABLE IF NOT EXISTS company_connections (
                    conn_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    backend TEXT NOT NULL,
                    dsn_enc TEXT NOT NULL,
                    redacted_dsn TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_tested_at TEXT,
                    last_status TEXT NOT NULL DEFAULT 'PENDING',
                    table_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.commit()

    def register_connection(
        self,
        *,
        name: str,
        backend: str,
        dsn: str,
        created_by: str,
        allow_private: Optional[bool] = None,
    ) -> CompanyDBConnection:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Connection name cannot be empty.")
        norm_backend = DatabaseConnector._normalize_backend(backend)
        _validate_dsn_safety(norm_backend, dsn, allow_private=allow_private)

        conn_id = f"db_{uuid.uuid4().hex[:12]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        dsn_enc = encrypt_secret(dsn.strip(), self.encryption_key)
        safe_dsn = redact_dsn(dsn.strip())

        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO company_connections (
                        conn_id, name, backend, dsn_enc, redacted_dsn,
                        created_by, created_at, last_status, table_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 0)
                    """,
                    (conn_id, clean_name, norm_backend, dsn_enc, safe_dsn, created_by, now_iso),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Connection named '{clean_name}' already exists.") from exc

        res = self.get_connection(conn_id)
        assert res is not None
        return res

    def list_connections(self) -> List[CompanyDBConnection]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM company_connections ORDER BY created_at DESC"
            ).fetchall()
        return [
            CompanyDBConnection(
                conn_id=r["conn_id"],
                name=r["name"],
                backend=r["backend"],
                redacted_dsn=r["redacted_dsn"],
                created_by=r["created_by"],
                created_at=r["created_at"],
                last_tested_at=r["last_tested_at"],
                last_status=r["last_status"],
                table_count=int(r["table_count"]),
            )
            for r in rows
        ]

    def get_connection(self, conn_id: str) -> Optional[CompanyDBConnection]:
        with self._connect() as conn:
            r = conn.execute(
                "SELECT * FROM company_connections WHERE conn_id = ?",
                (conn_id,),
            ).fetchone()
        if not r:
            return None
        return CompanyDBConnection(
            conn_id=r["conn_id"],
            name=r["name"],
            backend=r["backend"],
            redacted_dsn=r["redacted_dsn"],
            created_by=r["created_by"],
            created_at=r["created_at"],
            last_tested_at=r["last_tested_at"],
            last_status=r["last_status"],
            table_count=int(r["table_count"]),
        )

    def build_connector(self, conn_id: str) -> DatabaseConnector:
        """Decrypt the stored DSN and instantiate a read-only DatabaseConnector."""
        with self._connect() as conn:
            r = conn.execute(
                "SELECT backend, dsn_enc FROM company_connections WHERE conn_id = ?",
                (conn_id,),
            ).fetchone()
        if not r:
            raise ValueError(f"Unknown company database connection '{conn_id}'.")
        dsn = decrypt_secret(r["dsn_enc"], self.encryption_key)
        return DatabaseConnector(backend=r["backend"], db_url=dsn)

    def test_connection(self, conn_id: str) -> CompanyDBConnection:
        """Test read-only connectivity and cache schema table count."""
        now_iso = datetime.now(timezone.utc).isoformat()
        connector: Optional[DatabaseConnector] = None
        try:
            connector = self.build_connector(conn_id)
            connector.ping()
            schema = connector.get_schema(refresh=True)
            status_val = "CONNECTED_RO"
            tbl_cnt = len(schema)
        except Exception as exc:
            raw_err = " ".join(str(exc).split())
            safe_err = re.sub(r"://([^:@/\s]+):([^@/\s]+)@", r"://\1:***@", raw_err)
            status_val = f"ERROR: {safe_err[:350]}"
            tbl_cnt = 0
        finally:
            if connector is not None:
                connector.close()

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE company_connections
                SET last_tested_at = ?, last_status = ?, table_count = ?
                WHERE conn_id = ?
                """,
                (now_iso, status_val, tbl_cnt, conn_id),
            )
            conn.commit()
        updated = self.get_connection(conn_id)
        assert updated is not None
        return updated

    def delete_connection(self, conn_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM company_connections WHERE conn_id = ?",
                (conn_id,),
            )
            conn.commit()
            return cur.rowcount > 0

    def probe_url_security(
        self,
        *,
        backend: str,
        dsn: str,
        allow_private: bool = False,
        execute_ping: bool = True,
    ) -> Dict[str, Any]:
        """Validate URL SSRF posture, TLS flags, and optional read-only ping without storing it."""
        started = time.perf_counter()
        norm_backend = DatabaseConnector._normalize_backend(backend)
        parsed = urlparse(dsn.strip())
        tls_enforced = (
            norm_backend == "sqlite"
            or "sslmode=require" in (parsed.query or "").lower()
            or "ssl=true" in (parsed.query or "").lower()
        )
        try:
            ssrf = _validate_dsn_safety(norm_backend, dsn, allow_private=allow_private)
        except ValueError as exc:
            ssrf = classify_target_host_ssrf(parsed.hostname or "")
            return {
                "backend": norm_backend,
                "redacted_dsn": redact_dsn(dsn.strip()),
                "ssrf_verdict": "BLOCKED",
                "is_private_network": ssrf["is_private_network"],
                "is_metadata_host": ssrf["is_metadata_host"],
                "resolved_ips": ssrf["resolved_ips"],
                "tls_enforced": tls_enforced,
                "ping_ok": False,
                "table_count": 0,
                "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
                "detail": str(exc),
            }

        ping_ok = False
        table_count = 0
        detail = "SSRF validation passed (dry-run; ping skipped)."
        if execute_ping:
            connector: Optional[DatabaseConnector] = None
            try:
                connector = DatabaseConnector(backend=norm_backend, db_url=dsn.strip())
                connector.ping()
                table_count = len(connector.get_schema(refresh=True))
                ping_ok = True
                detail = f"Read-only ping succeeded ({table_count} tables discovered)."
            except Exception as exc:
                raw_err = " ".join(str(exc).split())
                safe_err = re.sub(r"://([^:@/\s]+):([^@/\s]+)@", r"://\1:***@", raw_err)
                detail = safe_err[:300]
            finally:
                if connector is not None:
                    connector.close()

        return {
            "backend": norm_backend,
            "redacted_dsn": redact_dsn(dsn.strip()),
            "ssrf_verdict": "PRIVATE_ALLOWLISTED" if ssrf["is_private_network"] else "PUBLIC_SAFE",
            "is_private_network": ssrf["is_private_network"],
            "is_metadata_host": ssrf["is_metadata_host"],
            "resolved_ips": ssrf["resolved_ips"],
            "tls_enforced": tls_enforced,
            "ping_ok": ping_ok,
            "table_count": table_count,
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "detail": detail,
        }
