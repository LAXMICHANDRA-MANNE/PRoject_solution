# `ui/` — Authenticated Evaluator Site (Streamlit)

## Aim & Role in Architecture
Provides the evaluator interface for role-based query masking. When the FastAPI gateway is available, users sign in with a username and password and the role comes from the signed API response. Query execution, scan reports, policy inspection/overrides, audit history, and integrity checks use authenticated API endpoints. The selectable role picker is limited to local evaluator fallback mode, where it is explicitly labeled as a demo shortcut.

## Files in This Folder
- **`app.py`**: Multi-tab Streamlit evaluator interface. In API mode requests use `src/api/`; for offline demos it can fall back to direct local engine execution. That fallback and the role selector are demonstration conveniences, not production authorization:
  1. **Authenticated Query Console:** Sign in through the API, run preset or custom banking queries, and inspect rewritten SQL, masking decisions, and latency.
  2. **Evaluator Role Comparison:** Compare seeded roles only in local demo mode, or when `ENABLE_DEMO_ROLE_COMPARISON=true` is explicitly enabled for a controlled API demo.
  3. **PII Discovery & Tag Overrides:** Trigger schema scan across all 9 Saffron Bank tables, filter detected tags (including `col_7`, `pita_nm`, `ticket_text`), and adjust overrides as Admin.
  4. **Security & Audit Trail:** View blocked query attempts, allowed queries, and source DB checksum verification.

## How It Helps & Links to Other Folders
- Authenticates and submits queries to [`../src/api/`](../src/api/README.md).
- Uses demo user profiles from `B1_Smart_Data_Masking_PII/data/users.csv` via `config/settings.py`.
- Demo users and RBAC roles are seeded configuration; account creation and role creation are not yet available in the site.
