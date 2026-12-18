# Support Ticket Category Model

## What we built

The model reads a ticket message and suggests one of the 17 categories in the source CSV. For example, a message about a pending loan application can be suggested as `Loan Query`. A support employee can review the suggestion.

This model predicts issue categories. It does not predict sentiment or make loan decisions.

## The plan in plain language

1. Read the ticket text and its existing category from the source CSV.
2. Reserve a group of tickets for evaluation. Identical messages stay together so they cannot appear in both training and evaluation.
3. Convert words and short word pairs into numbers using TF-IDF. This gives more weight to words that help distinguish messages.
4. Train a logistic regression classifier to associate those numbers with the category labels.
5. Measure predictions on the reserved tickets and compare them with a majority-category baseline.
6. Save the trained pipeline and evaluation results. The Streamlit view loads the pipeline and predicts a category for a new message.

## Architecture

```text
Source support_tickets.csv
        |
        v
Training script
  split by normalized message
  fit TF-IDF + logistic regression
  evaluate on held-out tickets
        |
        +--> ticket_category.joblib
        +--> ticket_category_metrics.json
                   |
                   v
          Streamlit analytics view
          message -> category scores -> suggestion
```

The training script also uses 68 hand-written example messages, four per category, to help the model handle natural wording. These examples receive additional training weight. They are stored in `analytics/category_examples.json` and are separate from the held-out source rows.

## Results and interpretation

The recorded run used 2,400 source tickets for training and 600 for evaluation. Held-out accuracy and macro F1 were both 1.000. The majority-category baseline accuracy was 10.8%. Full category scores and the confusion matrix are in `analytics/artifacts/ticket_category_metrics.json`.

These results apply to the synthetic source CSV. Its wording is highly regular, so the score does not establish performance on real customer messages. A small number of hand-written examples improves some demo phrasings, but independent, representative tickets are needed to measure generalization. Model scores shown in the interface may be poorly calibrated.

## Run the view

From the project directory, install the dependencies and start the standalone analytics view.

```bash
python -m pip install -r requirements.txt
streamlit run ticket_analytics_app.py
```

To retrain using the original source file, run the following. Supply `--source` if the CSV is in another location.

```bash
python analytics/train_ticket_classifier.py
python analytics/train_ticket_classifier.py --source /path/to/support_tickets.csv
```

## Files

| File | Purpose |
|---|---|
| `analytics/train_ticket_classifier.py` | Loads data, splits, trains, evaluates and saves the pipeline. |
| `analytics/category_examples.json` | Hand-written training examples for natural ticket wording. |
| `analytics/artifacts/ticket_category.joblib` | Saved TF-IDF and logistic regression pipeline. |
| `analytics/artifacts/ticket_category_metrics.json` | Recorded evaluation metrics, class labels, split details and source digest. |
| `src/analytics/ticket_service.py` | Backend service for category prediction, trend summaries, evaluation, retraining, and reporting. |
| `src/api/tickets_router.py` | Authenticated FastAPI endpoints under `/analytics/tickets`. |
| `ticket_analytics_app.py` | Standalone prediction and evaluation view. |

## Backend API Endpoints

All endpoints require a valid JWT bearer token (`POST /auth/login`) and log activity to `audit_data/audit.db`. Database reads pass through `MaskingEngine` so `ticket_id`, `customer_id`, `ticket_text`, and `notes` follow the caller's RBAC policy.

- `POST /analytics/tickets/predict` and `POST /analytics/tickets/predict/batch`: Predict top-$k$ issue categories with inline PII scrubbing on the message text.
- `GET /analytics/tickets/model/evaluation`: Return held-out accuracy, macro F1, majority baseline lift, per-category metrics, lowest-support categories, and optional confusion matrix.
- `POST /analytics/tickets/model/retrain`: Admin-only endpoint to retrain from the database or default CSV and reload artifacts.
- `GET /analytics/tickets/trends`: Summarize ticket volumes by category, channel, priority, status, open/in-progress backlog, time-series buckets (`day`, `week`, `month`), and elapsed resolution hours (`median_hours`, `p90_hours`), with optional date and dimension filters.
- `GET /analytics/tickets/recent`: Return RBAC-masked recent tickets enriched with predicted categories, confidence, category agreement, and PII-scrubbed sentiment/urgency.
- `GET /analytics/tickets/report`: Return a combined executive report (trends + model evaluation + sample triage) in `json`, `markdown`, or `csv` format (`?format=json|markdown|csv`).

## Demo

Enter “My loan application is still pending” and select **Predict category**. The view shows the suggested category and three highest scores. Try a different message and explain how the text becomes numerical features before the classifier assigns scores.
