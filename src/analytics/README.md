# `src/analytics/` — Support Ticket Analytics & Generalization Suite

## Aim & Role in Architecture
Provides the support ticket analytics engine consumed by the FastAPI gateway (`src/api/tickets_router.py`) and Streamlit UI (`ui/app_pages/ticket_analytics.py`), combining PII-scrubbed multi-feature TF-IDF + Logistic Regression classification, held-out + 5-fold CV + 85-sample independent unseen OOD evaluation, RBAC-masked trend pushdown, and Markdown/CSV exports.

## Files in This Folder
- **`__init__.py`**: Exports `TicketAnalyticsService`, exception types, and `format_report_markdown` / `format_report_csv` (with CWE-1236 spreadsheet formula neutralization).
- **`ticket_service.py`**:
  - `_build_ticket_pipeline`: PII-scrubbed `FeatureUnion` (`word (1,2)` + `char_wb (3,5)`) + balanced `LogisticRegression`.
  - `predict_category` / `predict_batch`: PII-scrubs messages per RBAC role before returning top-k category probabilities.
  - `evaluate_independent_ood`: Evaluates zero-leakage generalization against `analytics/independent_ticket_eval.json` (85 varied unseen Hinglish, typo, and formal banking conversations), capturing per-category accuracy and misclassified examples.
  - `get_model_evaluation` / `retrain_model`: Reports held-out (`600` rows, `100.0%`), 5-fold stratified group CV, and unseen OOD (`89.4%`, `0.896` F1) metrics cleanly, or retrains from CSV/database.
  - `summarize_trends`: Pushes ISO `start_date`/`end_date` filters and `ORDER BY created_ts DESC` safely through `MaskingEngine` (overriding the interactive `1,000`-row cap up to `max_rows=20000` for complete historical trends).
  - `get_recent_tickets_enriched` & `generate_report`: Fetches RBAC-masked recent tickets with predicted categories + sentiment/urgency and builds downloadable reports.
