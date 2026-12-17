# `config/` — Externalized Rules, RBAC Policies & Environment Settings

## Aim & Role in Architecture
Keeps detection patterns, role-based masking policies, and database connection parameters out of Python source code. This satisfies modular engineering guidelines and allows new roles, sensitivity tags, or masking rules introduced during mentor validation or hackathon day to be activated by editing YAML without modifying engine logic.

## Files in This Folder
- **`pii_rules.yaml`**: Declarative rulebook defining sensitivity tags (`PII_CARD`, `PII_GOV_ID`, `PII_CONTACT`, `PII_IDENTITY`, `FINANCIAL_CONFIDENTIAL`, `TEXT_EMBEDDED_PII`, `INTERNAL_REF`, `PUBLIC_NON_PII`), column-name regex hints (including abbreviations and Hinglish names like `pita_nm`), and data-value validation rules (Luhn check, PAN, Aadhaar, SSN, IFSC, UPI, mobile, email).
- **`masking_policy.yaml`**: Role-based access matrix mapping `(role, sensitivity_tag)` to concrete masking operations (`RAW`, `PARTIAL`, `HASH`, `REDACT`, `SCRUB_TEXT`, `DENY`), plus partial-mask format specs and the global `default_action: DENY` fallback.
- **`settings.py`**: Central typed configuration loader resolving paths to the read-only Saffron Bank SQLite DB, PostgreSQL/MySQL credentials, `users.csv`, the separate `audit.db` path, and the `MASKING_HMAC_KEY` secret.

## Links to Other Folders
- Read by [`../src/scanner/`](../src/scanner/README.md) (`pii_rules.yaml`) to auto-classify table columns.
- Read by [`../src/policy/`](../src/policy/README.md) (`masking_policy.yaml`) to resolve column-level masking strategies per role.
- Imported by [`../src/db/`](../src/db/README.md), [`../src/audit/`](../src/audit/README.md), [`../src/api/`](../src/api/README.md), and [`../scripts/`](../scripts/README.md) (`settings.py`) for backend connections and secrets.
