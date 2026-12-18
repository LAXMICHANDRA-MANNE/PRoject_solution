# `src/api/` — FastAPI, Hierarchical IAM & JWT Gateway

## Aim & Role in Architecture
Exposes the masking engine, PII scanner, Company DB registry, AI Agent, health probes, and ticket analytics over FastAPI with HS256 JWT tokens, sliding-window login brute-force throttling (`429`), strict CORS/CSP security headers, and encrypted PBKDF2 user storage.

## Files in This Folder
- **`crypto.py`**: Encrypt-then-MAC (`SHA256-CTR + HMAC-SHA256`) symmetric encryption for user emails and Company DB DSNs, plus credential redaction (`redact_dsn`).
- **`user_store.py`**: SQLite `UserStore` managing hierarchical users (`Admin`, `Support`, `Analyst`), `STRICT_BOOTSTRAP_ONLY` + `ADMIN_BOOTSTRAP_PASSWORD` sync, manager assignments, clearance levels, and `revoked_tokens` (`jti`) persistence.
- **`auth.py`**: JWT creation/revocation verification (`get_current_user`, `require_admin`) and legacy demo helpers.
- **`app.py`**: FastAPI routes including:
  - `GET /health` & `GET /health/detailed` — DB ping latency, audit hash chain, Ticket ML readiness, Company DB status, and 10-lakh scale guardrails
  - `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `GET /auth/users`, `GET /admin/hierarchy`, `POST/PATCH /admin/users`, `POST /admin/tokens/revoke`
  - `POST /scan`, `GET /policies`, `PUT/DELETE /policies/override`, `PUT /admin/policies/role`
  - `POST /query` — Executes masked SQL via `MaskingEngine` (supports `connection_id` and returns `truncated` / `applied_limit`)
  - `GET /audit`, `GET /audit/stats`, `GET /integrity`
  - `GET/POST/DELETE /admin/connections`, `POST /admin/connections/{conn_id}/test`, `POST /admin/connections/probe` (SSRF check)
  - `POST/GET /jobs/equivalence`, `POST /nlp/sentiment`, `POST /ai/chat`, `POST /ai/assist`
- **`tickets_router.py`**: Routes under `/analytics/tickets/*` for predict, batch predict, evaluation (held-out + OOD), Admin retrain, trends, recent triage, and reports.

## Links to Other Folders
- Coordinates [`../scanner/`](../scanner/README.md), [`../policy/`](../policy/README.md), [`../engine/`](../engine/README.md), [`../db/`](../db/README.md), [`../privacy/`](../privacy/README.md), [`../ai/`](../ai/README.md), [`../analytics/`](../analytics/README.md), and [`../audit/`](../audit/README.md).
