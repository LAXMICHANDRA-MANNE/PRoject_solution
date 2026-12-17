# `ui/` — Interactive Role-Switcher Dashboard (Streamlit)

## Aim & Role in Architecture
Fulfills the **Demonstration Mechanism** expected outcome: gives mentors and jury evaluators a clear, real-time interface to switch between `Admin`, `Support`, and `Analyst` roles, run preset or custom banking SQL queries, inspect the rewritten SQL alongside masked rows, review auto-detected PII tags (with manual override controls), and inspect live audit logs and latency metrics.

## Files in This Folder
- **`app.py`**: Multi-tab Streamlit evaluator interface. In API mode requests use `src/api/`; for offline demos it can fall back to direct local engine execution. That fallback and the role selector are demonstration conveniences, not production authorization:
  1. **Role-Switcher Query Console:** Run identical queries as Admin vs. Support vs. Analyst side by side; inspect original vs. rewritten SQL AST output and latency breakdown.
  2. **PII Discovery & Tag Overrides:** Trigger schema scan across all 9 Saffron Bank tables, filter detected tags (including `col_7`, `pita_nm`, `ticket_text`), and adjust overrides.
  3. **Security & Audit Trail:** View blocked SQLi / inference attempts, allowed queries, and source DB checksum verification.

## How It Helps & Links to Other Folders
- Authenticates and submits queries to [`../src/api/`](../src/api/README.md).
- Uses demo user profiles from `B1_Smart_Data_Masking_PII/data/users.csv` via `config/settings.py`.
