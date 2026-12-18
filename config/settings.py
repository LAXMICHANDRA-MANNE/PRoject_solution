"""Central configuration for database connections, policy files, and runtime secrets."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple


PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = PROJECT_ROOT.parent
BUNDLED_DATA_DIR = PROJECT_ROOT / "data"
EXTERNAL_DATASET_ROOT = WORKSPACE_ROOT / "Problem_statement_requirement" / "B1_Smart_Data_Masking_PII"
DATASET_ROOT = Path(
    os.getenv(
        "DATASET_ROOT",
        str(EXTERNAL_DATASET_ROOT if EXTERNAL_DATASET_ROOT.exists() else BUNDLED_DATA_DIR),
    )
)

_default_sqlite = DATASET_ROOT / "sql" / "sqlite" / "saffron_bank.db"
if not _default_sqlite.exists():
    _default_sqlite = BUNDLED_DATA_DIR / "saffron_bank.db"

_default_users = DATASET_ROOT / "data" / "users.csv"
if not _default_users.exists():
    _default_users = BUNDLED_DATA_DIR / "users.csv"

SQLITE_DB_PATH = Path(os.getenv("SQLITE_DB_PATH", str(_default_sqlite)))
USERS_CSV_PATH = Path(os.getenv("USERS_CSV_PATH", str(_default_users)))

CONFIG_DIR = PROJECT_ROOT / "config"
PII_RULES_PATH = Path(os.getenv("PII_RULES_PATH", str(CONFIG_DIR / "pii_rules.yaml")))
MASKING_POLICY_PATH = Path(
    os.getenv("MASKING_POLICY_PATH", str(CONFIG_DIR / "masking_policy.yaml"))
)

AUDIT_DATA_DIR = Path(os.getenv("AUDIT_DATA_DIR", str(PROJECT_ROOT / "audit_data")))
AUDIT_DB_PATH = Path(os.getenv("AUDIT_DB_PATH", str(AUDIT_DATA_DIR / "audit.db")))
AUTH_DB_PATH = Path(os.getenv("AUTH_DB_PATH", str(AUDIT_DATA_DIR / "auth.db")))
JOBS_DB_PATH = Path(os.getenv("JOBS_DB_PATH", str(AUDIT_DATA_DIR / "jobs.db")))
TAG_OVERRIDES_PATH = Path(
    os.getenv("TAG_OVERRIDES_PATH", str(AUDIT_DATA_DIR / "tag_overrides.json"))
)
ROLE_POLICIES_PATH = Path(
    os.getenv("ROLE_POLICIES_PATH", str(AUDIT_DATA_DIR / "role_policies.json"))
)
TICKET_ARTIFACTS_DIR = Path(
    os.getenv("TICKET_ARTIFACTS_DIR", str(PROJECT_ROOT / "analytics" / "artifacts"))
)
TICKET_MODEL_PATH = Path(
    os.getenv("TICKET_MODEL_PATH", str(TICKET_ARTIFACTS_DIR / "ticket_category.joblib"))
)
TICKET_METRICS_PATH = Path(
    os.getenv("TICKET_METRICS_PATH", str(TICKET_ARTIFACTS_DIR / "ticket_category_metrics.json"))
)
TICKET_EXAMPLES_PATH = Path(
    os.getenv("TICKET_EXAMPLES_PATH", str(PROJECT_ROOT / "analytics" / "category_examples.json"))
)
TICKET_INDEPENDENT_EVAL_PATH = Path(
    os.getenv(
        "TICKET_INDEPENDENT_EVAL_PATH",
        str(PROJECT_ROOT / "analytics" / "independent_ticket_eval.json"),
    )
)
DEV_SECRETS_PATH = AUDIT_DATA_DIR / ".dev_secrets.json"


def _resolve_runtime_secrets() -> Tuple[str, str]:
    """
    Resolve JWT_SECRET and MASKING_HMAC_KEY from environment variables.

    In production (APP_ENV=production), missing secrets fail fast.
    In local development, random 256-bit secrets are generated once outside
    version control (audit_data/.dev_secrets.json) so no static secret lives in code.
    """
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    env_jwt = os.getenv("JWT_SECRET", "").strip()
    env_hmac = os.getenv("MASKING_HMAC_KEY", "").strip()

    if env_jwt and env_hmac:
        return env_jwt, env_hmac

    if app_env == "production":
        raise RuntimeError(
            "APP_ENV=production requires JWT_SECRET and MASKING_HMAC_KEY environment variables."
        )

    if DEV_SECRETS_PATH.exists():
        with DEV_SECRETS_PATH.open("r", encoding="utf-8") as handle:
            stored = json.load(handle)
        jwt_sec = env_jwt or stored.get("jwt_secret", "")
        hmac_sec = env_hmac or stored.get("hmac_key", "")
        if jwt_sec and hmac_sec:
            return jwt_sec, hmac_sec

    AUDIT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    jwt_sec = env_jwt or secrets.token_hex(32)
    hmac_sec = env_hmac or secrets.token_hex(32)
    with DEV_SECRETS_PATH.open("w", encoding="utf-8") as handle:
        json.dump({"jwt_secret": jwt_sec, "hmac_key": hmac_sec}, handle, indent=2)
    try:
        os.chmod(DEV_SECRETS_PATH, 0o600)
    except OSError:
        pass
    return jwt_sec, hmac_sec


_JWT_SECRET, _HMAC_KEY = _resolve_runtime_secrets()


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings resolved from environment variables."""

    app_env: str = os.getenv("APP_ENV", "development")
    default_backend: str = os.getenv("DEFAULT_DB_BACKEND", "sqlite")
    sqlite_url: str = f"sqlite:///{SQLITE_DB_PATH}"
    postgres_url: str = os.getenv(
        "POSTGRES_URL",
        "postgresql+psycopg2://saffron:saffron_local_only@127.0.0.1:55432/saffron_bank",
    )
    mysql_url: str = os.getenv(
        "MYSQL_URL",
        "mysql+pymysql://saffron:saffron_local_only@127.0.0.1:53306/saffron_bank?charset=utf8mb4",
    )
    jwt_secret: str = _JWT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_exp_minutes: int = int(os.getenv("JWT_EXP_MINUTES", "60"))
    jwt_refresh_exp_minutes: int = int(os.getenv("JWT_REFRESH_EXP_MINUTES", "1440"))
    hmac_key: str = _HMAC_KEY
    data_encryption_key: str = os.getenv("DATA_ENCRYPTION_KEY", "") or _HMAC_KEY
    demo_user_password: str = os.getenv("DEMO_USER_PASSWORD", "SaffronDemo#2026")
    api_base_url: str = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
    llm_provider: str = os.getenv("LLM_PROVIDER", "gemini")
    llm_model: str = os.getenv("LLM_MODEL", "")
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    anthropic_api_key: str = os.getenv("ANTHROPIC_API_KEY", "")

    def get_db_url(self, backend: str) -> str:
        """Return SQLAlchemy connection URL for the requested database backend."""
        normalized = backend.strip().lower()
        mapping = {
            "sqlite": self.sqlite_url,
            "postgres": self.postgres_url,
            "postgresql": self.postgres_url,
            "mysql": self.mysql_url,
        }
        if normalized not in mapping:
            raise ValueError(f"Unsupported database backend: {backend}")
        return mapping[normalized]


settings = Settings()
