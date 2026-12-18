"""Train and evaluate a support ticket category classifier from the source CSV."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CSV = ROOT.parent / "Problem_statement_requirement/B1_Smart_Data_Masking_PII/data/csv/support_tickets.csv"
DEFAULT_OUTPUT = ROOT / "analytics/artifacts"
SEED = 42
EXAMPLES = Path(__file__).with_name("category_examples.json")


def train(source: Path, output: Path) -> dict:
    """Fit on training tickets and report results on held-out text groups."""
    frame = pd.read_csv(source, usecols=["ticket_text", "category"]).dropna()
    frame = frame[frame["ticket_text"].str.strip().ne("") & frame["category"].str.strip().ne("")].reset_index(drop=True)
    texts = frame["ticket_text"].astype(str)
    labels = frame["category"].astype(str)
    groups = texts.str.casefold().str.split().str.join(" ")
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    train_idx, test_idx = next(splitter.split(texts, labels, groups))
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("classifier", LogisticRegression(max_iter=1500, C=4, class_weight="balanced", random_state=SEED)),
    ])
    examples = json.loads(EXAMPLES.read_text(encoding="utf-8"))
    if set(examples) != set(labels.unique()):
        raise ValueError("Example categories must match the source categories.")
    extra_texts = [text for category in examples for text in examples[category]]
    extra_labels = [category for category in examples for _ in examples[category]]
    training_texts = pd.concat([texts.iloc[train_idx], pd.Series(extra_texts)], ignore_index=True)
    training_labels = pd.concat([labels.iloc[train_idx], pd.Series(extra_labels)], ignore_index=True)
    weights = [1.0] * len(train_idx) + [10.0] * len(extra_texts)
    model.fit(training_texts, training_labels, classifier__sample_weight=weights)
    predictions = model.predict(texts.iloc[test_idx])
    baseline = DummyClassifier(strategy="most_frequent")
    baseline.fit(train_idx.reshape(-1, 1), labels.iloc[train_idx])
    baseline_predictions = baseline.predict(test_idx.reshape(-1, 1))
    classes = list(model.classes_)
    truth = labels.iloc[test_idx]
    report = {
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "sklearn_version": sklearn.__version__,
        "seed": SEED,
        "split": "first fold of 5-fold stratified group split by normalized text",
        "training_examples_added": len(extra_texts),
        "example_weight": 10.0,
        "rows": len(frame),
        "train_rows": len(train_idx),
        "held_out_rows": len(test_idx),
        "classes": classes,
        "accuracy": accuracy_score(truth, predictions),
        "macro_f1": f1_score(truth, predictions, average="macro", zero_division=0),
        "baseline_accuracy": accuracy_score(truth, baseline_predictions),
        "baseline_macro_f1": f1_score(truth, baseline_predictions, average="macro", zero_division=0),
        "per_category": classification_report(truth, predictions, labels=classes, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(truth, predictions, labels=classes).tolist(),
    }
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output / "ticket_category.joblib")
    (output / "ticket_category_metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    report = train(args.source, args.output)
    print(f"Held-out accuracy {report['accuracy']:.3f}, macro F1 {report['macro_f1']:.3f}")
    print(f"Majority baseline accuracy {report['baseline_accuracy']:.3f}")
    print(f"Artifacts saved to {args.output}")


if __name__ == "__main__":
    main()
