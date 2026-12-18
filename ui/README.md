# `ui/` — Royal Blue & Crisp White Streamlit Application

## Aim & Role in Architecture
Provides the 10-page role-scoped Streamlit frontend (`st.navigation` + `st.Page` + Royal Blue `#2563EB` theme in `.streamlit/config.toml`) alongside the floating **AI Agent** dock. Supports both authenticated FastAPI gateway mode (`REQUIRE_API=true` fail-closed) and standalone embedded mode (for Streamlit Community Cloud with `st.secrets` synchronization).

## Pages & Components
- **`app.py` / `shared.py`**: Strict JWT login gate, sidebar DB dialect selector (`sqlite`, `postgres`, `mysql`), live `st.secrets` sync on login, and unified Company DB (`connection_id`) routing.
- **`app_pages/home.py`**: Live audited KPIs (zero hardcoded latency), moving-light pipeline tracker, and workspace quick links.
- **`app_pages/query_console.py`**: Target DB selector (including registered Company DBs), live PII column search, preset/custom SQL execution, row-cap safeguard banners (`1,000` rows), rewritten SQL diff, and pending AI SQL prefill.
- **`app_pages/ticket_analytics.py`**: Target DB selector, PII-scrubbed ticket category predictor, date/channel/status trend charts, CSV/Markdown report exports, masked triage table, held-out & 85-sample unseen OOD evaluation metrics, and Admin retraining.
- **`app_pages/support_pii.py`**: Masked entity lookup (`accounts`, `loan_applications`, `cards`, `kyc_records`) and PII-scrubbed escalation triage (`Support` & `Admin`).
- **`app_pages/analyst_privacy.py`**: Portfolio cohort charts, `k`-anonymity / `l`-diversity risk simulator, and contextual NER inspector (`Analyst` & `Admin`).
- **`app_pages/company_dbs.py`**: Encrypted external DB registration, **Private URL & SSRF security probe**, read-only ping diagnostics, and equivalence partitioning jobs (`Analyst` & `Admin`).
- **`app_pages/admin_stats.py`**: Real-time login/query telemetry, `IsolationForest` anomaly table, Who/Why/What/When audit explorer, integrity checksum verification, and live **System health checks** (`Admin`).
- **`app_pages/admin_iam.py`**: Hierarchical employee provisioning, token revocation, role policy editor, and tag overrides (`Admin`).
- **`app_pages/roadmap.py` & `app_pages/about.py`**: Interactive SQL & Ticket ML pipeline simulator, RBAC masking matrix, and full website architecture table.
- **`components/ai_bot_dock.py`**: Floating bottom-right **AI Agent** popover (`App guider`, `SQL writer`, `Cleaner`, `Summarizer`) with Gemini, OpenAI, and Claude provider support and one-click page/SQL navigation.
- **`components/roadmap.py`**: Animated moving-light SVG/HTML pipeline visualizer.

## Links to Other Folders
- Calls FastAPI routes in [`../src/api/`](../src/api/README.md) or embedded modules in [`../src/`](../src/README.md).
- Styled via `.streamlit/config.toml` and verified end-to-end with `AppTest` in [`../tests/test_ui.py`](../tests/test_ui.py).
