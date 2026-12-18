# `analytics/` — Support Ticket Classifier, Artifacts & Unseen OOD Benchmark

## Aim & Role in Architecture
Stores training scripts, weighted seed examples, the **85-sample independent unseen real-world banking benchmark**, and trained model/metrics artifacts consumed by `src/analytics/`.

## Files in This Folder
- **`train_ticket_classifier.py`**: CLI entrypoint delegating cleanly to `TicketAnalyticsService.retrain_model()` to fit the PII-scrubbed word `(1,2)` + subword char `(3,5)` TF-IDF + LogisticRegression classifier and emit held-out, 5-fold CV, and unseen OOD evaluations.
- **`category_examples.json`**: 68 weighted canonical seed phrases (`17` categories × `4` examples).
- **`independent_ticket_eval.json`**: **85 independent unseen banking conversations** (Hinglish chats, typos/shorthand, formal emails, and multi-intent edge phrasing across all 17 categories) used strictly for zero-leakage OOD generalization testing (`89.4%` accuracy, `0.896` macro F1).
- **`artifacts/ticket_category.joblib`**: Serialized scikit-learn pipeline.
- **`artifacts/ticket_category_metrics.json`**: Held-out (`600` rows, `100.0%`), 5-fold CV, confusion matrix, and independent 85-sample OOD evaluation metrics with misclassified sample details.
