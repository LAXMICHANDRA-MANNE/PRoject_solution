# `config/` — Externalized Rules, RBAC Policies & Environment Settings

## Aim & Role in Architecture
Keeps PII regex/validator rules, role-based masking policies, and environment/database settings decoupled from engine logic so policies and thresholds can evolve cleanly via YAML and environment secrets.

## Files in This Folder
- **`pii_rules.yaml`**: Declarative taxonomy rules (`PII_CARD`, `PII_GOV_ID`, `PII_CONTACT`, `PII_IDENTITY`, `FINANCIAL_CONFIDENTIAL`, `TEXT_EMBEDDED_PII`, `INTERNAL_REF`, `PUBLIC_NON_PII`), column-name patterns (including Hinglish and obscured hints), and value validator configs.
- **`masking_policy.yaml`**: Per-role (`Admin`, `Support`, `Analyst`) action mappings (`RAW`, `PARTIAL`, `HASH`, `REDACT`, `SCRUB_TEXT`, `DENY`), partial mask patterns, inference flags, and global `default_action: DENY`.
- **`settings.py`**: Resolves SQLite/Postgres/MySQL URLs, auth/audit/job DB paths, ticket ML & independent OOD benchmark paths, runtime secrets (`JWT_SECRET`, `MASKING_HMAC_KEY`, `DATA_ENCRYPTION_KEY`), and external LLM keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`).

## Links to Other Folders
- Loaded by [`../src/scanner/`](../src/scanner/README.md), [`../src/policy/`](../src/policy/README.md), [`../src/analytics/`](../src/analytics/README.md), [`../src/ai/`](../src/ai/README.md), and [`../src/api/`](../src/api/README.md).
