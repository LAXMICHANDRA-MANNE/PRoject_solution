"""Persistent encrypted user, organizational hierarchy, and JWT session store."""

from __future__ import annotations

import csv
import hashlib
import hmac
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import AUTH_DB_PATH, USERS_CSV_PATH, settings
from src.api.crypto import decrypt_secret, encrypt_secret

_PBKDF2_ITERATIONS = 100_000


@dataclass(frozen=True)
class UserAccount:
    """Authenticated user identity, organizational hierarchy, and assigned RBAC role."""

    username: str
    display_name: str
    role: str
    email: str = ""
    department: str = "General"
    manager_username: Optional[str] = None
    clearance_level: int = 1
    purpose_scope: str = "Standard BFSI Operations"
    is_active: bool = True
    created_by: str = "system"


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a 16-byte cryptographic salt."""
    salt_bytes = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, _PBKDF2_ITERATIONS)
    return f"{salt_bytes.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time PBKDF2-HMAC-SHA256 verification."""
    if "$" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return hmac.compare_digest(dk.hex(), expected_hex)


def _infer_hierarchy_defaults(role: str, admin_username: str) -> tuple[str, Optional[str], int, str]:
    normalized = role.strip()
    if normalized == "Admin":
        return "Security & Governance", None, 3, "Platform Administration & Compliance Audit"
    if normalized == "Support":
        return "Customer Operations", admin_username, 1, "Customer Verification & Ticket Resolution"
    if normalized == "Analyst":
        return "Risk & Analytics", admin_username, 2, "Aggregated Portfolio & Credit Risk Analytics"
    return "General", admin_username, 1, "Scoped BFSI Data Access"


class UserStore:
    """SQLite repository for Admin-managed employees, reporting hierarchy, and JWT revocations."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        encryption_key: Optional[str] = None,
        seed_csv_path: Optional[Path] = None,
    ) -> None:
        self.db_path = db_path or AUTH_DB_PATH
        self.encryption_key = encryption_key or settings.data_encryption_key
        self.seed_csv_path = seed_csv_path or USERS_CSV_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self.bootstrap_initial_accounts()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    email_enc TEXT NOT NULL,
                    role TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'General',
                    manager_username TEXT,
                    clearance_level INTEGER NOT NULL DEFAULT 1,
                    purpose_scope TEXT NOT NULL DEFAULT 'Standard BFSI Operations',
                    password_hash TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL DEFAULT 'system',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    jti TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    revoked_at TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT 'logout'
                );
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_users_mgr ON users(manager_username);")
            conn.commit()

    def _row_to_user(self, row: sqlite3.Row) -> UserAccount:
        email = ""
        if row["email_enc"]:
            try:
                email = decrypt_secret(row["email_enc"], self.encryption_key)
            except ValueError:
                email = "[UNDECRYPTABLE]"
        return UserAccount(
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],
            email=email,
            department=row["department"],
            manager_username=row["manager_username"],
            clearance_level=int(row["clearance_level"]),
            purpose_scope=row["purpose_scope"],
            is_active=bool(row["is_active"]),
            created_by=row["created_by"],
        )

    def count_users(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"] if row else 0)

    def bootstrap_initial_accounts(self) -> None:
        """
        Seed initial admin/employee accounts once when the auth database is empty,
        and sync explicit STRICT_BOOTSTRAP_ONLY / ADMIN_BOOTSTRAP_PASSWORD updates
        onto previously seeded `system_bootstrap` accounts.
        """
        app_env = os.getenv("APP_ENV", "development").strip().lower()
        strict_admin_only = os.getenv("STRICT_BOOTSTRAP_ONLY", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        admin_username = os.getenv("ADMIN_BOOTSTRAP_USERNAME", "admin_anita").strip() or "admin_anita"
        admin_pw = os.getenv("ADMIN_BOOTSTRAP_PASSWORD", "").strip()

        if self.count_users() > 0:
            if admin_pw and len(admin_pw) >= 8:
                now_iso = datetime.now(timezone.utc).isoformat()
                pw_hash = hash_password(admin_pw)
                with self._connect() as conn:
                    cur = conn.execute(
                        """
                        UPDATE users
                        SET password_hash = ?, is_active = 1, updated_at = ?
                        WHERE username = ? AND created_by = 'system_bootstrap'
                        """,
                        (pw_hash, now_iso, admin_username),
                    )
                    if strict_admin_only:
                        conn.execute(
                            """
                            UPDATE users
                            SET is_active = 0, updated_at = ?
                            WHERE created_by = 'system_bootstrap' AND username != ?
                            """,
                            (now_iso, admin_username),
                        )
                    conn.commit()
                if strict_admin_only and cur.rowcount == 0 and self.get_user(admin_username) is None:
                    self.create_user(
                        username=admin_username,
                        display_name="Root Security Admin",
                        email=os.getenv("ADMIN_BOOTSTRAP_EMAIL", "admin@saffronbank.local"),
                        password=admin_pw,
                        role="Admin",
                        department="Security & Governance",
                        manager_username=None,
                        clearance_level=3,
                        purpose_scope="Platform Administration & Compliance Audit",
                        created_by="system_bootstrap",
                    )
            return

        if not strict_admin_only and self.seed_csv_path.exists():
            rows: List[Dict[str, str]] = []
            with self.seed_csv_path.open("r", encoding="utf-8", newline="") as handle:
                for raw in csv.DictReader(handle):
                    rows.append({k: v.strip() for k, v in raw.items()})

            admin_row = next((r for r in rows if r.get("role") == "Admin"), None)
            root_admin = admin_row["username"] if admin_row else admin_username
            for r in rows:
                uname = r["username"]
                env_pw = os.getenv(f"DEMO_PW_{uname.upper()}", "").strip()
                if app_env == "production" and not env_pw:
                    raise RuntimeError(
                        f"APP_ENV=production requires a unique DEMO_PW_{uname.upper()} secret."
                    )
                pw = env_pw or settings.demo_user_password
                dept, mgr, clearance, purpose = _infer_hierarchy_defaults(r["role"], root_admin)
                self.create_user(
                    username=uname,
                    display_name=r["display_name"],
                    email=r.get("email", ""),
                    password=pw,
                    role=r["role"],
                    department=dept,
                    manager_username=mgr if uname != root_admin else None,
                    clearance_level=clearance,
                    purpose_scope=purpose,
                    created_by="system_bootstrap",
                )
            return

        if app_env == "production" and not admin_pw:
            raise RuntimeError(
                "APP_ENV=production with STRICT_BOOTSTRAP_ONLY requires ADMIN_BOOTSTRAP_PASSWORD."
            )
        self.create_user(
            username=admin_username,
            display_name="Root Security Admin",
            email=os.getenv("ADMIN_BOOTSTRAP_EMAIL", "admin@saffronbank.local"),
            password=admin_pw or settings.demo_user_password,
            role="Admin",
            department="Security & Governance",
            manager_username=None,
            clearance_level=3,
            purpose_scope="Platform Administration & Compliance Audit",
            created_by="system_bootstrap",
        )

    def create_user(
        self,
        *,
        username: str,
        display_name: str,
        email: str,
        password: str,
        role: str,
        department: str = "General",
        manager_username: Optional[str] = None,
        clearance_level: int = 1,
        purpose_scope: str = "Standard BFSI Operations",
        created_by: str = "admin",
        is_active: bool = True,
    ) -> UserAccount:
        """Create a new employee or data-accessing user (enforced unique username)."""
        clean_username = username.strip()
        if not clean_username:
            raise ValueError("Username cannot be empty.")
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if manager_username:
            mgr_clean = manager_username.strip()
            if mgr_clean == clean_username:
                raise ValueError("A user cannot be their own manager.")
            if self.get_user(mgr_clean) is None:
                raise ValueError(f"Assigned manager '{mgr_clean}' does not exist.")
            manager_username = mgr_clean

        now_iso = datetime.now(timezone.utc).isoformat()
        pw_hash = hash_password(password)
        email_enc = encrypt_secret(email.strip(), self.encryption_key)

        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO users (
                        username, display_name, email_enc, role, department,
                        manager_username, clearance_level, purpose_scope,
                        password_hash, is_active, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        clean_username,
                        display_name.strip(),
                        email_enc,
                        role.strip(),
                        department.strip() or "General",
                        manager_username,
                        int(clearance_level),
                        purpose_scope.strip() or "Standard BFSI Operations",
                        pw_hash,
                        1 if is_active else 0,
                        created_by,
                        now_iso,
                        now_iso,
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"User '{clean_username}' already exists.") from exc

        created = self.get_user(clean_username)
        assert created is not None
        return created

    def get_user(self, username: str) -> Optional[UserAccount]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def list_users(self, include_inactive: bool = True) -> List[UserAccount]:
        query = "SELECT * FROM users"
        if not include_inactive:
            query += " WHERE is_active = 1"
        query += " ORDER BY clearance_level DESC, role ASC, username ASC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [self._row_to_user(r) for r in rows]

    def authenticate(self, username: str, password: str) -> Optional[UserAccount]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            if not row or not bool(row["is_active"]):
                return None
            if not verify_password(password, row["password_hash"]):
                return None
            conn.execute(
                "UPDATE users SET last_login_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), row["username"]),
            )
            conn.commit()
        return self._row_to_user(row)

    def update_user(
        self,
        username: str,
        *,
        display_name: Optional[str] = None,
        email: Optional[str] = None,
        role: Optional[str] = None,
        department: Optional[str] = None,
        manager_username: Optional[str] = "__UNCHANGED__",
        clearance_level: Optional[int] = None,
        purpose_scope: Optional[str] = None,
        is_active: Optional[bool] = None,
        new_password: Optional[str] = None,
    ) -> UserAccount:
        existing = self.get_user(username)
        if not existing:
            raise ValueError(f"User '{username}' not found.")

        updates: List[str] = []
        params: List[Any] = []
        if display_name is not None:
            updates.append("display_name = ?")
            params.append(display_name.strip())
        if email is not None:
            updates.append("email_enc = ?")
            params.append(encrypt_secret(email.strip(), self.encryption_key))
        if role is not None:
            updates.append("role = ?")
            params.append(role.strip())
        if department is not None:
            updates.append("department = ?")
            params.append(department.strip())
        if manager_username != "__UNCHANGED__":
            if manager_username:
                mgr_clean = manager_username.strip()
                if mgr_clean == username.strip():
                    raise ValueError("A user cannot be their own manager.")
                if self.get_user(mgr_clean) is None:
                    raise ValueError(f"Assigned manager '{mgr_clean}' does not exist.")
                updates.append("manager_username = ?")
                params.append(mgr_clean)
            else:
                updates.append("manager_username = NULL")
        if clearance_level is not None:
            updates.append("clearance_level = ?")
            params.append(int(clearance_level))
        if purpose_scope is not None:
            updates.append("purpose_scope = ?")
            params.append(purpose_scope.strip())
        if is_active is not None:
            updates.append("is_active = ?")
            params.append(1 if is_active else 0)
        if new_password is not None:
            if len(new_password) < 8:
                raise ValueError("Password must be at least 8 characters long.")
            updates.append("password_hash = ?")
            params.append(hash_password(new_password))

        if updates:
            updates.append("updated_at = ?")
            params.append(datetime.now(timezone.utc).isoformat())
            params.append(username.strip())
            with self._connect() as conn:
                conn.execute(
                    f"UPDATE users SET {', '.join(updates)} WHERE username = ?",
                    params,
                )
                conn.commit()

        updated = self.get_user(username)
        assert updated is not None
        return updated

    def get_hierarchy_tree(self) -> List[Dict[str, Any]]:
        """Return flattened organizational hierarchy with reporting depth and direct reports count."""
        users = self.list_users(include_inactive=True)
        by_name = {u.username: u for u in users}
        children_count: Dict[str, int] = {u.username: 0 for u in users}
        for u in users:
            if u.manager_username and u.manager_username in children_count:
                children_count[u.manager_username] += 1

        def _depth(u: UserAccount) -> int:
            seen = {u.username}
            curr = u.manager_username
            d = 0
            while curr and curr in by_name and curr not in seen:
                seen.add(curr)
                d += 1
                curr = by_name[curr].manager_username
            return d

        tree: List[Dict[str, Any]] = []
        for u in users:
            tree.append(
                {
                    "username": u.username,
                    "display_name": u.display_name,
                    "role": u.role,
                    "department": u.department,
                    "manager_username": u.manager_username or "ROOT",
                    "clearance_level": u.clearance_level,
                    "purpose_scope": u.purpose_scope,
                    "is_active": u.is_active,
                    "direct_reports": children_count[u.username],
                    "hierarchy_depth": _depth(u),
                    "created_by": u.created_by,
                }
            )
        tree.sort(key=lambda item: (item["hierarchy_depth"], -item["clearance_level"], item["username"]))
        return tree

    def revoke_token(self, jti: str, username: str, reason: str = "logout") -> None:
        if not jti:
            return
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO revoked_tokens (jti, username, revoked_at, reason)
                VALUES (?, ?, ?, ?)
                """,
                (jti, username, datetime.now(timezone.utc).isoformat(), reason),
            )
            conn.commit()

    def is_token_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?",
                (jti,),
            ).fetchone()
        return row is not None
