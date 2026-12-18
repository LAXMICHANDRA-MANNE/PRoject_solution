# `src/api/` — FastAPI + JWT Gateway

## Aim & Role in Architecture
Exposes the masking engine over a REST interface with JWT role claims (`Admin`, `Support`, `Analyst`). API-mode requests pass through authentication, query validation, rewriting, and audit logging. The Streamlit app also has a local demo fallback that bypasses the API authentication path; do not enable that fallback for a public production deployment.

## Files in This Folder
- **`__init__.py`**: Package marker.
- **`auth.py`**: Loads sample users from `B1_Smart_Data_Masking_PII/data/users.csv`, issues signed JWT tokens containing `sub` (username) and `role`, and provides FastAPI dependency guards (`get_current_user`, `require_admin`).
- **`app.py`**: FastAPI application exposing:
  - `GET /health` — DB connectivity and policy status
  - `GET /auth/users` — Admin-only sample user listing
  - `POST /auth/login` — Token issuance for demo roles
  - `GET /auth/me` — Validate token and return the authenticated identity and role
  - `POST /scan` — Runs/returns automated PII classification report
  - `GET /policies` & `PUT /policies/override` — Inspect RBAC rules and apply manual column tag overrides
  - `POST /query` — Validates, rewrites, executes masked SQL, and logs audit event
  - `GET /audit` — Fetches recent audit events for authenticated users
  - `GET /integrity` — Computes a source database integrity snapshot
- **`tickets_router.py`**: FastAPI router mounted under `/analytics/tickets`:
  - `POST /analytics/tickets/predict` & `POST /analytics/tickets/predict/batch` — PII-scrubbed category prediction
  - `GET /analytics/tickets/model/evaluation` & `POST /analytics/tickets/model/retrain` — Held-out metrics and Admin-only retraining
  - `GET /analytics/tickets/trends` — RBAC-compliant volume, backlog, resolution latency, and time-series trends
  - `GET /analytics/tickets/recent` — Masked recent tickets enriched with predicted category and sentiment
  - `GET /analytics/tickets/report` — Combined analytics report in `json`, `markdown`, or `csv` format

## How It Helps & Links to Other Folders
- Orchestrates [`../scanner/`](../scanner/README.md), [`../policy/`](../policy/README.md), [`../engine/`](../engine/README.md), [`../db/`](../db/README.md), and [`../audit/`](../audit/README.md).
- Primary backend consumed by [`../../ui/`](../../ui/README.md) and [`../../tests/`](../../tests/README.md).
