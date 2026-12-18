"""JWT authentication and PBKDF2-verified demo user registry backed by B1 data/users.csv."""

from __future__ import annotations

import csv
import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from config.settings import USERS_CSV_PATH, settings

_bearer_scheme = HTTPBearer(auto_error=False)
_PBKDF2_ITERATIONS = 100_000


@dataclass(frozen=True)
class UserAccount:
    """Authenticated user identity and assigned RBAC role."""

    username: str
    display_name: str
    role: str
    email: str


def _hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"{salt.hex()}${dk.hex()}"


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


def load_demo_users(csv_path: Optional[Path] = None) -> Dict[str, UserAccount]:
    """Load sample application users from the organiser-provided users.csv."""
    target = csv_path or USERS_CSV_PATH
    users: Dict[str, UserAccount] = {}
    if not target.exists():
        return users
    with target.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            uname = row["username"].strip()
            users[uname] = UserAccount(
                username=uname,
                display_name=row["display_name"].strip(),
                role=row["role"].strip(),
                email=row["email"].strip(),
            )
    return users


def build_demo_credential_store(csv_path: Optional[Path] = None) -> Dict[str, str]:
    """
    Build salted PBKDF2 password hashes for loaded demo users.

    Note: In production, credentials must come from an enterprise IdP/SSO or
    directory service rather than a seeded demo CSV.
    """
    users = load_demo_users(csv_path)
    default_pw = settings.demo_user_password
    production = os.getenv("APP_ENV", "development").strip().lower() == "production"
    creds: Dict[str, str] = {}
    for uname in users:
        env_override = os.getenv(f"DEMO_PW_{uname.upper()}")
        if production and not env_override:
            raise RuntimeError(
                f"APP_ENV=production requires a unique DEMO_PW_{uname.upper()} secret for every demo account."
            )
        raw_pw = env_override if env_override else default_pw
        creds[uname] = _hash_password(raw_pw, os.urandom(16))
    return creds


def create_access_token(user: UserAccount) -> str:
    """Issue a signed HS256 JWT carrying user identity and role claims."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role,
        "display_name": user.display_name,
        "email": user.email,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_exp_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> UserAccount:
    """Validate JWT signature and expiry and reconstruct UserAccount."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        return UserAccount(
            username=str(payload["sub"]),
            role=str(payload["role"]),
            display_name=str(payload.get("display_name", payload["sub"])),
            email=str(payload.get("email", "")),
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> UserAccount:
    """FastAPI dependency extracting the authenticated user from Bearer JWT."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token.",
        )
    return decode_access_token(credentials.credentials)


def require_admin(user: UserAccount = Depends(get_current_user)) -> UserAccount:
    """Restrict administrative endpoints to the Admin role."""
    if user.role != "Admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required for this operation.",
        )
    return user


def list_demo_users_sorted() -> List[UserAccount]:
    return list(load_demo_users().values())
