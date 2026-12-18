# `src/analytics/` — Support Ticket Analytics Backend

## Aim & Role in Architecture
Provides the server-side support ticket analytics engine consumed by the FastAPI gateway (`src/api/tickets_router.py`), combining TF-IDF + Logistic Regression category prediction, held-out model evaluation and Admin-only retraining, RBAC-masked volume/resolution trend aggregation, and JSON/Markdown/CSV reporting.

## Files in This Folder
- **`__init__.py`**: Exports `TicketAnalyticsService`, exception types, and report formatters (`format_report_markdown`, `format_report_csv`).
- **`ticket_service.py`**:
  - `predict_category` / `predict_batch`: PII-scrubs ticket text for non-Admin callers and scores categories using `analytics/artifacts/ticket_category.joblib`.
  - `get_model_evaluation` / `retrain_model`: Reads `analytics/artifacts/ticket_category_metrics.json` or retrains from CSV/database using a 5-fold stratified group split by normalized text.
  - `summarize_trends`: Executes read-only queries through `MaskingEngine` on `support_tickets` and aggregates category, channel, priority, status, backlog, time-series buckets (`day` / `week` / `month`), and elapsed resolution hours (`median_hours`, `p90_hours`).
  - `get_recent_tickets_enriched`: Fetches RBAC-masked `support_tickets` rows enriched with predicted categories, confidence, and PII-scrubbed sentiment/urgency.
  - `generate_report` / `format_report_markdown` / `format_report_csv`: Combines trends, model evaluation, and sample triage into a unified report.
