# `data/` — Bundled Synthetic Saffron Bank Dataset

## Aim & Role in Architecture
Bundles the read-only synthetic Saffron Bank SQLite database and demo user roster directly inside the repository so standalone deployments (including Streamlit Community Cloud) run out of the box when the external dataset pack path is absent.

## Files in This Folder
- **`saffron_bank.db`**: Official synthetic Saffron Bank SQLite database (`9` tables, `129,260` rows, `29.5 MB`). Opened strictly in read-only mode (`mode=ro`, `PRAGMA query_only = ON`).
- **`users.csv`**: Sample application user directory (`9` users across `Admin`, `Support`, and `Analyst`).

## Links to Other Folders
- Resolved automatically as fallback by [`../config/settings.py`](../config/settings.py).
- Queried read-only by [`../src/db/connector.py`](../src/db/connector.py) and loaded for JWT demo auth by [`../src/api/auth.py`](../src/api/auth.py).
