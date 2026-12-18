"""JWT authentication, hierarchical employee claims, and PBKDF2-verified user store."""

from __future__ import annotations

import csv
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from config.settings import USERS_CSV_PATH, settings
from src.api.user_store import UserAccount, UserStore, hash_password, verify_password

_bearer_scheme = HTTPBearer(auto_error=False)


def load_demo_users(csv_path: Optional[Path] = None) -> Dict[str, UserAccount]:
    """Load sample application users from the organiser-provided users.csv (bootstrap helper)."""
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

    Retained for backward-compatible bootstrap validation; production mode
    requires unique per-account password secrets.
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
        creds[uname] = hash_password(raw_pw, os.urandom(16))
    return creds


def _build_token_payload(
    user: UserAccount,
    token_type: str,
    exp_minutes: int,
    jti: Optional[str] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "sub": user.username,
        "role": user.role,
        "display_name": user.display_name,
        "email": user.email,
        "department": user.department,
        "manager_username": user.manager_username,
        "clearance_level": user.clearance_level,
        "purpose_scope": user.purpose_scope,
        "token_type": token_type,
        "jti": jti or secrets.token_hex(16),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=exp_minutes)).timestamp()),
    }


def create_access_token(user: UserAccount, jti: Optional[str] = None) -> str:
    """Issue a signed HS256 JWT carrying user identity, role, and hierarchy claims."""
    payload = _build_token_payload(
        user=user,
        token_type="access",
        exp_minutes=settings.jwt_exp_minutes,
        jti=jti,
    )
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_refresh_token(user: UserAccount, jti: Optional[str] = None) -> str:
    """Issue a signed HS256 JWT refresh token."""
    payload = _build_token_payload(
        user=user,
        token_type="refresh",
        exp_minutes=settings.jwt_refresh_exp_minutes,
        jti=jti,
    )
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token_claims(
    token: str,
    *,
    expected_type: str = "access",
    user_store: Optional[UserStore] = None,
) -> tuple[UserAccount, Dict[str, Any]]:
    """Validate JWT signature, token_type, expiry, revocation status, and active account."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        token_type = str(payload.get("token_type", "access"))
        if token_type != expected_type:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid token type '{token_type}'; expected '{expected_type}'.",
            )
        jti = str(payload.get("jti", ""))
        username = str(payload["sub"])
        if user_store is not None:
            if jti and user_store.is_token_revoked(jti):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token has been revoked. Please sign in again.",
                )
            stored_user = user_store.get_user(username)
            if stored_user is not None:
                if not stored_user.is_active:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Account has been deactivated by an administrator.",
                    )
                return stored_user, payload

        account = UserAccount(
            username=username,
            role=str(payload["role"]),
            display_name=str(payload.get("display_name", username)),
            email=str(payload.get("email", "")),
            department=str(payload.get("department", "General")),
            manager_username=payload.get("manager_username"),
            clearance_level=int(payload.get("clearance_level", 1)),
            purpose_scope=str(payload.get("purpose_scope", "Standard BFSI Operations")),
        )
        return account, payload
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc


def decode_access_token(token: str, user_store: Optional[UserStore] = None) -> UserAccount:
    """Validate JWT signature and expiry and reconstruct UserAccount."""
    account, _ = decode_token_claims(token, expected_type="access", user_store=user_store)
    return account


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> UserAccount:
    """FastAPI dependency extracting the authenticated user from Bearer JWT."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization Bearer token.",
        )
    state = getattr(request.app.state, "masking_state", None)
    user_store = getattr(state, "user_store", None) if state else None
    account, claims = decode_token_claims(
        credentials.credentials,
        expected_type="access",
        user_store=user_store,
    )
    request.state.jwt_claims = claims
    return account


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
