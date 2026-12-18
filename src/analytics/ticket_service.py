"""Support ticket analytics backend: category prediction, trend aggregation, model evaluation, and reporting."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import joblib
import pandas as pd
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

from config.settings import (
    PROJECT_ROOT,
    TICKET_EXAMPLES_PATH,
    TICKET_INDEPENDENT_EVAL_PATH,
    TICKET_METRICS_PATH,
    TICKET_MODEL_PATH,
)
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine
from src.engine.text_scrubber import scrub_text_value
from src.nlp.analyzer import analyze_text_sentiment
from src.policy.registry import PolicyEngine

_DEFAULT_SOURCE_CSV = (
    PROJECT_ROOT.parent
    / "Problem_statement_requirement"
    / "B1_Smart_Data_Masking_PII"
    / "data"
    / "csv"
    / "support_tickets.csv"
)
_SEED = 42
_OPEN_STATUSES = {"OPEN", "IN PROGRESS"}
_CLOSED_STATUSES = {"CLOSED", "RESOLVED"}
_VALID_BUCKETS = {"day", "week", "month"}


class TicketAnalyticsError(Exception):
    """Base error raised by the support ticket analytics backend."""


class TicketModelUnavailableError(TicketAnalyticsError):
    """Raised when trained ticket classifier artifacts are missing or unreadable."""


def _parse_iso_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = f"{raw[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    """Linear-interpolated percentile matching standard pandas/numpy default."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    low = int(pos)
    high = min(low + 1, len(sorted_vals) - 1)
    frac = pos - low
    return float(sorted_vals[low] + frac * (sorted_vals[high] - sorted_vals[low]))


def _bucket_label(dt: datetime, bucket: str) -> str:
    if bucket == "day":
        return dt.strftime("%Y-%m-%d")
    if bucket == "week":
        iso_year, iso_week, _ = dt.isocalendar()
        return f"{iso_year}-W{iso_week:02d}"
    return dt.strftime("%Y-%m")


def _build_distribution(counts: Counter[str], total: int) -> List[Dict[str, Any]]:
    return [
        {
            "name": name,
            "count": count,
            "share_pct": round((count / total) * 100.0, 2) if total else 0.0,
        }
        for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]


def _safe_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula prefixes to prevent CSV injection (CWE-1236)."""
    if value is None or isinstance(value, (int, float)):
        return value
    text = str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def _build_ticket_pipeline(seed: int = _SEED) -> Pipeline:
    """Build PII-scrubbed word + subword character TF-IDF + balanced LogisticRegression pipeline."""
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                min_df=3,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1500,
                    C=3.0,
                    class_weight="balanced",
                    random_state=seed,
                ),
            ),
        ]
    )


def evaluate_independent_ood(model: Any, eval_path: Path) -> Optional[Dict[str, Any]]:
    """Measure zero-leakage generalization on varied, unseen real-world banking conversations."""
    if not eval_path.exists():
        return None
    raw = json.loads(eval_path.read_text(encoding="utf-8"))
    texts: List[str] = []
    truth: List[str] = []
    for category, items in raw.items():
        for msg in items:
            texts.append(str(scrub_text_value(str(msg), role="Support")))
            truth.append(str(category))
    if not texts:
        return None

    preds = [str(p) for p in model.predict(texts)]
    probs = model.predict_proba(texts)
    classes = [str(c) for c in model.classes_]
    class_idx = {c: idx for idx, c in enumerate(classes)}

    misclassified: List[Dict[str, Any]] = []
    per_cat_hits: Dict[str, List[int]] = defaultdict(list)
    confs: List[float] = []
    for raw_text, expected, predicted, prob_row in zip(texts, truth, preds, probs):
        p_idx = class_idx.get(predicted, 0)
        conf = round(float(prob_row[p_idx]), 4)
        confs.append(conf)
        hit = 1 if expected == predicted else 0
        per_cat_hits[expected].append(hit)
        if not hit:
            misclassified.append(
                {
                    "text": raw_text[:140],
                    "expected": expected,
                    "predicted": predicted,
                    "confidence": conf,
                }
            )

    per_category = [
        {
            "category": cat,
            "samples": len(hits),
            "correct": sum(hits),
            "accuracy": round(sum(hits) / len(hits), 4),
        }
        for cat, hits in sorted(per_cat_hits.items())
    ]

    return {
        "benchmark_file": eval_path.name,
        "samples": len(texts),
        "categories": len(per_cat_hits),
        "accuracy": round(float(accuracy_score(truth, preds)), 4),
        "macro_f1": round(float(f1_score(truth, preds, average="macro", zero_division=0)), 4),
        "mean_confidence": round(sum(confs) / len(confs), 4),
        "error_count": len(misclassified),
        "per_category": per_category,
        "misclassified": misclassified[:15],
    }


class TicketAnalyticsService:
    """Coordinates category prediction, evaluation metrics, retraining, trend summaries, and reporting."""

    def __init__(
        self,
        model_path: Optional[Path] = None,
        metrics_path: Optional[Path] = None,
        examples_path: Optional[Path] = None,
        independent_eval_path: Optional[Path] = None,
    ) -> None:
        self.model_path = model_path or TICKET_MODEL_PATH
        self.metrics_path = metrics_path or TICKET_METRICS_PATH
        self.examples_path = examples_path or TICKET_EXAMPLES_PATH
        self.independent_eval_path = independent_eval_path or TICKET_INDEPENDENT_EVAL_PATH
        self._cached_model: Any = None
        self._cached_model_mtime: Optional[float] = None
        self._cached_metrics: Optional[Dict[str, Any]] = None
        self._cached_metrics_mtime: Optional[float] = None

    def invalidate_cache(self) -> None:
        self._cached_model = None
        self._cached_model_mtime = None
        self._cached_metrics = None
        self._cached_metrics_mtime = None

    def _load_model(self) -> Any:
        if not self.model_path.exists():
            raise TicketModelUnavailableError(
                f"Trained ticket model not found at {self.model_path}. "
                "Run python analytics/train_ticket_classifier.py or POST /analytics/tickets/model/retrain."
            )
        mtime = self.model_path.stat().st_mtime
        if self._cached_model is None or self._cached_model_mtime != mtime:
            try:
                self._cached_model = joblib.load(self.model_path)
            except Exception as exc:
                raise TicketModelUnavailableError(
                    f"Unable to load ticket classifier artifact: {exc}"
                ) from exc
            self._cached_model_mtime = mtime
        return self._cached_model

    def _load_metrics(self) -> Dict[str, Any]:
        if not self.metrics_path.exists():
            raise TicketModelUnavailableError(
                f"Ticket model metrics not found at {self.metrics_path}. "
                "Run python analytics/train_ticket_classifier.py or POST /analytics/tickets/model/retrain."
            )
        mtime = self.metrics_path.stat().st_mtime
        if self._cached_metrics is None or self._cached_metrics_mtime != mtime:
            try:
                self._cached_metrics = json.loads(self.metrics_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise TicketModelUnavailableError(
                    f"Unable to read ticket model metrics: {exc}"
                ) from exc
            self._cached_metrics_mtime = mtime
        return self._cached_metrics

    def _try_load_metrics(self) -> Dict[str, Any]:
        try:
            return self._load_metrics()
        except TicketModelUnavailableError:
            return {}

    def predict_category(
        self,
        text: str,
        *,
        top_k: int = 3,
        role: str = "Support",
    ) -> Dict[str, Any]:
        """Predict ticket category probabilities for a single support message."""
        if not text or not str(text).strip():
            raise ValueError("Ticket message cannot be empty.")
        if top_k < 1:
            raise ValueError("top_k must be at least 1.")

        batch = self.predict_batch([text], top_k=top_k, role=role)
        result = dict(batch["predictions"][0])
        result["model_metadata"] = batch["model_metadata"]
        result["caveats"] = batch["caveats"]
        return result

    def predict_batch(
        self,
        messages: Sequence[str],
        *,
        top_k: int = 3,
        role: str = "Support",
    ) -> Dict[str, Any]:
        """Predict ticket categories for a batch of messages with PII scrubbing."""
        if not messages:
            raise ValueError("At least one ticket message is required.")
        if top_k < 1:
            raise ValueError("top_k must be at least 1.")

        cleaned_inputs: List[str] = []
        for idx, msg in enumerate(messages):
            if msg is None or not str(msg).strip():
                raise ValueError(f"Ticket message at index {idx} cannot be empty.")
            scrubbed = str(scrub_text_value(str(msg), role=role))
            cleaned_inputs.append(scrubbed)

        model = self._load_model()
        metrics = self._try_load_metrics()
        classes = [str(c) for c in model.classes_]
        prob_matrix = model.predict_proba(cleaned_inputs)

        predictions: List[Dict[str, Any]] = []
        category_counts: Counter[str] = Counter()
        for scrubbed, probs in zip(cleaned_inputs, prob_matrix):
            ranked = sorted(zip(classes, probs), key=lambda pair: float(pair[1]), reverse=True)
            top_category, top_score = ranked[0]
            category_counts[top_category] += 1
            predictions.append(
                {
                    "suggested_category": top_category,
                    "confidence": round(float(top_score), 4),
                    "top_k": [
                        {"category": cat, "score": round(float(score), 4)}
                        for cat, score in ranked[:top_k]
                    ],
                    "scrubbed_text": scrubbed,
                }
            )

        return {
            "count": len(predictions),
            "predictions": predictions,
            "category_counts": dict(sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))),
            "model_metadata": {
                "classes_count": len(classes),
                "sklearn_version": metrics.get("sklearn_version"),
                "source_sha256": metrics.get("source_sha256"),
            },
            "caveats": [
                "Model predicts issue category only; it does not predict sentiment or loan decisions.",
                "Scores come from a synthetic source dataset and may be poorly calibrated on unseen wording.",
            ],
        }

    def get_model_evaluation(self, *, include_confusion_matrix: bool = True) -> Dict[str, Any]:
        """Return held-out evaluation metrics, baseline lift, and per-category breakdown."""
        raw = self._load_metrics()
        classes = list(raw.get("classes", []))
        per_cat_raw = raw.get("per_category", {})
        per_category: List[Dict[str, Any]] = []
        for cat in classes:
            stats = per_cat_raw.get(cat, {})
            per_category.append(
                {
                    "category": cat,
                    "precision": round(float(stats.get("precision", 0.0)), 4),
                    "recall": round(float(stats.get("recall", 0.0)), 4),
                    "f1_score": round(float(stats.get("f1-score", 0.0)), 4),
                    "support": int(stats.get("support", 0)),
                }
            )

        accuracy = float(raw.get("accuracy", 0.0))
        macro_f1 = float(raw.get("macro_f1", 0.0))
        baseline_acc = float(raw.get("baseline_accuracy", 0.0))
        baseline_f1 = float(raw.get("baseline_macro_f1", 0.0))
        lowest_support = sorted(per_category, key=lambda item: (item["support"], item["category"]))[:3]

        payload: Dict[str, Any] = {
            "accuracy": round(accuracy, 4),
            "macro_f1": round(macro_f1, 4),
            "baseline_accuracy": round(baseline_acc, 4),
            "baseline_macro_f1": round(baseline_f1, 4),
            "accuracy_lift": round(accuracy - baseline_acc, 4),
            "macro_f1_lift": round(macro_f1 - baseline_f1, 4),
            "rows": int(raw.get("rows", 0)),
            "train_rows": int(raw.get("train_rows", 0)),
            "held_out_rows": int(raw.get("held_out_rows", 0)),
            "classes_count": len(classes),
            "classes": classes,
            "split": raw.get("split", ""),
            "training_examples_added": int(raw.get("training_examples_added", 0)),
            "example_weight": float(raw.get("example_weight", 1.0)),
            "sklearn_version": raw.get("sklearn_version", ""),
            "source_sha256": raw.get("source_sha256", ""),
            "macro_avg": per_cat_raw.get("macro avg", {}),
            "weighted_avg": per_cat_raw.get("weighted avg", {}),
            "lowest_support_categories": lowest_support,
            "per_category": per_category,
            "caveats": [
                "Synthetic source wording is highly regular (100% held-out reflects template consistency inside the 3,000-row dataset).",
                "Independent unseen banking conversations (OOD suite) measure realistic paraphrase, Hinglish, and typo generalization.",
                "Model probabilities should be treated as triage suggestions rather than deterministic rules.",
            ],
            "cv_5fold": raw.get("cv_5fold"),
            "independent_ood_eval": raw.get("independent_ood_eval"),
        }
        if include_confusion_matrix:
            payload["confusion_matrix"] = raw.get("confusion_matrix", [])
        return payload

    def retrain_model(
        self,
        *,
        connector: Optional[DatabaseConnector] = None,
        source_csv: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Retrain the TF-IDF + LogisticRegression classifier from CSV or database and persist artifacts."""
        source_digest = ""
        source_label = ""
        if source_csv is not None:
            if not source_csv.exists():
                raise TicketAnalyticsError(f"Training source CSV not found: {source_csv}")
            frame = pd.read_csv(source_csv, usecols=["ticket_text", "category"]).dropna()
            source_digest = hashlib.sha256(source_csv.read_bytes()).hexdigest()
            source_label = str(source_csv)
        elif connector is not None:
            _cols, rows, _elapsed = connector.execute_query(
                "SELECT ticket_text, category FROM support_tickets "
                "WHERE ticket_text IS NOT NULL AND category IS NOT NULL"
            )
            frame = pd.DataFrame(rows)
            canonical = "|".join(
                f"{r.get('ticket_text', '')}\t{r.get('category', '')}" for r in rows
            ).encode("utf-8")
            source_digest = hashlib.sha256(canonical).hexdigest()
            source_label = f"db:{connector.backend}:support_tickets"
        elif _DEFAULT_SOURCE_CSV.exists():
            frame = pd.read_csv(_DEFAULT_SOURCE_CSV, usecols=["ticket_text", "category"]).dropna()
            source_digest = hashlib.sha256(_DEFAULT_SOURCE_CSV.read_bytes()).hexdigest()
            source_label = str(_DEFAULT_SOURCE_CSV)
        else:
            raise TicketAnalyticsError("No training source CSV or database connector available.")

        frame = frame[
            frame["ticket_text"].astype(str).str.strip().ne("")
            & frame["category"].astype(str).str.strip().ne("")
        ].reset_index(drop=True)
        if len(frame) < 20:
            raise TicketAnalyticsError("At least 20 valid ticket rows are required for retraining.")

        raw_texts = frame["ticket_text"].astype(str)
        texts = raw_texts.map(lambda val: str(scrub_text_value(val, role="Support")))
        labels = frame["category"].astype(str)
        groups = raw_texts.str.casefold().str.split().str.join(" ")
        splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=_SEED)
        splits = list(splitter.split(texts, labels, groups))
        train_idx, test_idx = splits[0]

        extra_texts: List[str] = []
        extra_labels: List[str] = []
        if self.examples_path.exists():
            examples = json.loads(self.examples_path.read_text(encoding="utf-8"))
            if set(examples) == set(labels.unique()):
                extra_texts = [text for category in examples for text in examples[category]]
                extra_labels = [category for category in examples for _ in examples[category]]

        model = _build_ticket_pipeline(_SEED)
        training_texts = pd.concat([texts.iloc[train_idx], pd.Series(extra_texts)], ignore_index=True)
        training_labels = pd.concat([labels.iloc[train_idx], pd.Series(extra_labels)], ignore_index=True)
        weights = [1.0] * len(train_idx) + [10.0] * len(extra_texts)
        model.fit(training_texts, training_labels, classifier__sample_weight=weights)

        predictions = model.predict(texts.iloc[test_idx])
        baseline = DummyClassifier(strategy="most_frequent")
        baseline.fit(train_idx.reshape(-1, 1), labels.iloc[train_idx])
        baseline_predictions = baseline.predict(test_idx.reshape(-1, 1))

        # Full 5-fold cross-validation across all folds (no extra examples in CV validation)
        cv_accs: List[float] = []
        cv_f1s: List[float] = []
        for cv_tr, cv_te in splits:
            cv_model = _build_ticket_pipeline(_SEED)
            cv_model.fit(texts.iloc[cv_tr], labels.iloc[cv_tr])
            cv_pred = cv_model.predict(texts.iloc[cv_te])
            cv_accs.append(float(accuracy_score(labels.iloc[cv_te], cv_pred)))
            cv_f1s.append(float(f1_score(labels.iloc[cv_te], cv_pred, average="macro", zero_division=0)))

        ood_eval = evaluate_independent_ood(model, self.independent_eval_path)

        classes = [str(c) for c in model.classes_]
        truth = labels.iloc[test_idx]
        report = {
            "source": source_label,
            "source_sha256": source_digest,
            "sklearn_version": sklearn.__version__,
            "seed": _SEED,
            "split": "first fold of 5-fold stratified group split by PII-scrubbed normalized text",
            "training_examples_added": len(extra_texts),
            "example_weight": 10.0 if extra_texts else 0.0,
            "rows": len(frame),
            "train_rows": len(train_idx),
            "held_out_rows": len(test_idx),
            "classes": classes,
            "accuracy": float(accuracy_score(truth, predictions)),
            "macro_f1": float(f1_score(truth, predictions, average="macro", zero_division=0)),
            "baseline_accuracy": float(accuracy_score(truth, baseline_predictions)),
            "baseline_macro_f1": float(
                f1_score(truth, baseline_predictions, average="macro", zero_division=0)
            ),
            "cv_5fold": {
                "folds": len(splits),
                "accuracy_mean": round(sum(cv_accs) / len(cv_accs), 4),
                "accuracy_min": round(min(cv_accs), 4),
                "macro_f1_mean": round(sum(cv_f1s) / len(cv_f1s), 4),
            },
            "independent_ood_eval": ood_eval,
            "per_category": classification_report(
                truth, predictions, labels=classes, output_dict=True, zero_division=0
            ),
            "confusion_matrix": confusion_matrix(truth, predictions, labels=classes).tolist(),
        }

        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, self.model_path)
        self.metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        self.invalidate_cache()
        return self.get_model_evaluation(include_confusion_matrix=False)

    def summarize_trends(
        self,
        connector: DatabaseConnector,
        policy_engine: PolicyEngine,
        *,
        role: str = "Admin",
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        channel: Optional[str] = None,
        priority: Optional[str] = None,
        status: Optional[str] = None,
        category: Optional[str] = None,
        bucket: str = "month",
        max_rows: int = 20000,
    ) -> Dict[str, Any]:
        """Compute RBAC-compliant volume, backlog, resolution latency, and time-series trends."""
        norm_bucket = bucket.strip().lower()
        if norm_bucket not in _VALID_BUCKETS:
            raise ValueError(f"Unsupported bucket '{bucket}'. Expected one of: day, week, month.")

        start_dt = _parse_iso_datetime(start_date) if start_date else None
        if start_date and start_dt is None:
            raise ValueError(f"Invalid start_date '{start_date}'. Expected ISO-8601 date or timestamp.")
        end_dt = _parse_iso_datetime(end_date) if end_date else None
        if end_date and end_dt is None:
            raise ValueError(f"Invalid end_date '{end_date}'. Expected ISO-8601 date or timestamp.")
        if end_dt is not None and len(str(end_date).strip()) == 10:
            end_dt = end_dt.replace(hour=23, minute=59, second=59, microsecond=999999)

        engine = MaskingEngine(connector=connector, policy_engine=policy_engine)
        date_clauses: List[str] = []
        if start_dt is not None:
            # Space separator is <= 'T' in ASCII (safe lower bound for SQLite & native TIMESTAMP in Postgres/MySQL)
            date_clauses.append(f"created_ts >= '{start_dt.strftime('%Y-%m-%d %H:%M:%S')}'")
        if end_dt is not None:
            sep = "T" if connector.backend == "sqlite" else " "
            date_clauses.append(f"created_ts <= '{end_dt.strftime(f'%Y-%m-%d{sep}%H:%M:%S')}'")
        where_sql = f" WHERE {' AND '.join(date_clauses)}" if date_clauses else ""
        sql = (
            "SELECT ticket_id, created_ts, channel, category, priority, status, resolved_ts "
            f"FROM support_tickets{where_sql} ORDER BY created_ts DESC LIMIT {int(max_rows)}"
        )
        res = engine.execute_query(sql=sql, role=role, max_rows=int(max_rows))

        channel_f = channel.strip().casefold() if channel and channel.strip() else None
        priority_f = priority.strip().casefold() if priority and priority.strip() else None
        status_f = status.strip().casefold() if status and status.strip() else None
        category_f = category.strip().casefold() if category and category.strip() else None

        filtered: List[Tuple[Dict[str, Any], Optional[datetime]]] = []
        for row in res.rows:
            created_dt = _parse_iso_datetime(row.get("created_ts"))
            if start_dt and (created_dt is None or created_dt < start_dt):
                continue
            if end_dt and (created_dt is None or created_dt > end_dt):
                continue
            if channel_f and str(row.get("channel") or "").strip().casefold() != channel_f:
                continue
            if priority_f and str(row.get("priority") or "").strip().casefold() != priority_f:
                continue
            if status_f and str(row.get("status") or "").strip().casefold() != status_f:
                continue
            if category_f and str(row.get("category") or "").strip().casefold() != category_f:
                continue
            filtered.append((row, created_dt))

        total = len(filtered)
        category_counts: Counter[str] = Counter()
        channel_counts: Counter[str] = Counter()
        priority_counts: Counter[str] = Counter()
        status_counts: Counter[str] = Counter()
        backlog_by_cat: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {"open_or_in_progress": 0, "high_priority": 0}
        )
        bucket_stats: Dict[str, Dict[str, Any]] = {}
        resolution_hours: List[float] = []
        created_dates: List[datetime] = []
        open_or_in_progress = 0
        closed_or_resolved = 0

        for row, created_dt in filtered:
            cat = str(row.get("category") or "Unknown")
            chn = str(row.get("channel") or "Unknown")
            prio = str(row.get("priority") or "Unknown")
            stat = str(row.get("status") or "Unknown")
            stat_upper = stat.strip().upper()
            prio_upper = prio.strip().upper()

            category_counts[cat] += 1
            channel_counts[chn] += 1
            priority_counts[prio] += 1
            status_counts[stat] += 1

            is_open = stat_upper in _OPEN_STATUSES
            is_closed = stat_upper in _CLOSED_STATUSES
            if is_open:
                open_or_in_progress += 1
                backlog_by_cat[cat]["open_or_in_progress"] += 1
                if prio_upper == "HIGH":
                    backlog_by_cat[cat]["high_priority"] += 1
            elif is_closed:
                closed_or_resolved += 1

            if created_dt is not None:
                created_dates.append(created_dt)
                period = _bucket_label(created_dt, norm_bucket)
                if period not in bucket_stats:
                    bucket_stats[period] = {
                        "period": period,
                        "total": 0,
                        "open_or_in_progress": 0,
                        "closed_or_resolved": 0,
                        "_cats": Counter(),
                    }
                b = bucket_stats[period]
                b["total"] += 1
                if is_open:
                    b["open_or_in_progress"] += 1
                elif is_closed:
                    b["closed_or_resolved"] += 1
                b["_cats"][cat] += 1

            resolved_dt = _parse_iso_datetime(row.get("resolved_ts"))
            if created_dt is not None and resolved_dt is not None:
                delta_hours = (resolved_dt - created_dt).total_seconds() / 3600.0
                if delta_hours >= 0.0:
                    resolution_hours.append(delta_hours)

        resolution_hours.sort()
        time_series = []
        for period in sorted(bucket_stats):
            entry = bucket_stats[period]
            top_cat = entry["_cats"].most_common(1)[0][0] if entry["_cats"] else None
            time_series.append(
                {
                    "period": period,
                    "total": entry["total"],
                    "open_or_in_progress": entry["open_or_in_progress"],
                    "closed_or_resolved": entry["closed_or_resolved"],
                    "top_category": top_cat,
                }
            )

        backlog_summary = [
            {
                "category": cat,
                "open_or_in_progress": vals["open_or_in_progress"],
                "high_priority": vals["high_priority"],
            }
            for cat, vals in sorted(
                backlog_by_cat.items(),
                key=lambda item: (-item[1]["open_or_in_progress"], -item[1]["high_priority"], item[0]),
            )
        ]

        res_summary = {
            "parsed_count": len(resolution_hours),
            "median_hours": round(_percentile(resolution_hours, 0.50), 2) if resolution_hours else None,
            "p90_hours": round(_percentile(resolution_hours, 0.90), 2) if resolution_hours else None,
            "mean_hours": round(sum(resolution_hours) / len(resolution_hours), 2) if resolution_hours else None,
            "min_hours": round(resolution_hours[0], 2) if resolution_hours else None,
            "max_hours": round(resolution_hours[-1], 2) if resolution_hours else None,
            "note": (
                "Elapsed creation-to-resolution timestamp differences. "
                "Source records do not define SLA targets or time zones."
            ),
        }

        return {
            "backend": res.backend,
            "role": res.role,
            "filters": {
                "start_date": start_date,
                "end_date": end_date,
                "channel": channel,
                "priority": priority,
                "status": status,
                "category": category,
                "bucket": norm_bucket,
            },
            "total_tickets": total,
            "distinct_categories": len(category_counts),
            "open_or_in_progress_count": open_or_in_progress,
            "closed_or_resolved_count": closed_or_resolved,
            "resolution_rate_pct": round((closed_or_resolved / total) * 100.0, 2) if total else 0.0,
            "date_range": {
                "min_created_ts": min(created_dates).isoformat() if created_dates else None,
                "max_created_ts": max(created_dates).isoformat() if created_dates else None,
            },
            "resolution_time_hours": res_summary,
            "by_category": _build_distribution(category_counts, total),
            "by_channel": _build_distribution(channel_counts, total),
            "by_priority": _build_distribution(priority_counts, total),
            "by_status": _build_distribution(status_counts, total),
            "time_series": time_series,
            "backlog_by_category": backlog_summary,
            "truncated": len(res.rows) >= max_rows,
            "masking_metrics": {
                "total_ms": res.total_ms,
                "db_ms": res.db_ms,
                "rewritten_sql": res.rewritten_sql,
            },
        }

    def get_recent_tickets_enriched(
        self,
        connector: DatabaseConnector,
        policy_engine: PolicyEngine,
        *,
        role: str = "Support",
        limit: int = 20,
        status: Optional[str] = None,
        category: Optional[str] = None,
        priority: Optional[str] = None,
        channel: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fetch masked support tickets and enrich them with predicted categories and sentiment."""
        has_filters = any(
            val and val.strip() for val in (status, category, priority, channel)
        )
        fetch_limit = 20000 if has_filters else int(limit)
        sql = (
            "SELECT ticket_id, customer_id, created_ts, channel, category, priority, "
            "status, ticket_text, notes FROM support_tickets "
            f"ORDER BY created_ts DESC LIMIT {fetch_limit}"
        )

        engine = MaskingEngine(connector=connector, policy_engine=policy_engine)
        res = engine.execute_query(sql=sql, role=role, max_rows=fetch_limit)

        status_f = status.strip().casefold() if status and status.strip() else None
        category_f = category.strip().casefold() if category and category.strip() else None
        priority_f = priority.strip().casefold() if priority and priority.strip() else None
        channel_f = channel.strip().casefold() if channel and channel.strip() else None

        rows: List[Dict[str, Any]] = []
        for row in res.rows:
            if status_f and str(row.get("status") or "").strip().casefold() != status_f:
                continue
            if category_f and str(row.get("category") or "").strip().casefold() != category_f:
                continue
            if priority_f and str(row.get("priority") or "").strip().casefold() != priority_f:
                continue
            if channel_f and str(row.get("channel") or "").strip().casefold() != channel_f:
                continue
            rows.append(row)
            if len(rows) >= int(limit):
                break
        if not rows:
            return {
                "backend": res.backend,
                "role": res.role,
                "count": 0,
                "category_agreement_rate": None,
                "sentiment_distribution": {"Urgent / Negative": 0, "Negative": 0, "Neutral": 0, "Positive": 0},
                "tickets": [],
                "masking_metrics": {"total_ms": res.total_ms, "rewritten_sql": res.rewritten_sql},
            }

        texts = [str(r.get("ticket_text") or "").strip() or "[EMPTY]" for r in rows]
        pred_batch = self.predict_batch(texts, top_k=3, role=role)

        sentiment_counts: Dict[str, int] = {
            "Urgent / Negative": 0,
            "Negative": 0,
            "Neutral": 0,
            "Positive": 0,
        }
        matches = 0
        comparable = 0
        enriched: List[Dict[str, Any]] = []

        for row, pred in zip(rows, pred_batch["predictions"]):
            sent = analyze_text_sentiment(row.get("ticket_text", ""))
            sentiment_counts[sent.sentiment] = sentiment_counts.get(sent.sentiment, 0) + 1
            actual_cat = row.get("category")
            agreed: Optional[bool] = None
            if actual_cat:
                comparable += 1
                agreed = pred["suggested_category"] == actual_cat
                if agreed:
                    matches += 1
            enriched.append(
                {
                    "ticket_id": row.get("ticket_id"),
                    "customer_id": row.get("customer_id"),
                    "created_ts": row.get("created_ts"),
                    "channel": row.get("channel"),
                    "priority": row.get("priority"),
                    "status": row.get("status"),
                    "actual_category": actual_cat,
                    "predicted_category": pred["suggested_category"],
                    "prediction_confidence": pred["confidence"],
                    "top_k_predictions": pred["top_k"],
                    "category_match": agreed,
                    "sentiment": sent.sentiment,
                    "polarity": sent.polarity,
                    "urgency_score": sent.urgency_score,
                    "ticket_text": row.get("ticket_text"),
                    "notes": row.get("notes"),
                }
            )

        return {
            "backend": res.backend,
            "role": res.role,
            "count": len(enriched),
            "category_agreement_rate": round(matches / comparable, 4) if comparable else None,
            "sentiment_distribution": sentiment_counts,
            "tickets": enriched,
            "masking_metrics": {"total_ms": res.total_ms, "rewritten_sql": res.rewritten_sql},
        }

    def generate_report(
        self,
        connector: DatabaseConnector,
        policy_engine: PolicyEngine,
        *,
        role: str = "Admin",
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        channel: Optional[str] = None,
        priority: Optional[str] = None,
        status: Optional[str] = None,
        category: Optional[str] = None,
        bucket: str = "month",
        sample_limit: int = 15,
        include_confusion_matrix: bool = False,
    ) -> Dict[str, Any]:
        """Build a unified support ticket analytics report combining trends, evaluation, and sample triage."""
        trends = self.summarize_trends(
            connector,
            policy_engine,
            role=role,
            start_date=start_date,
            end_date=end_date,
            channel=channel,
            priority=priority,
            status=status,
            category=category,
            bucket=bucket,
        )
        evaluation = self.get_model_evaluation(include_confusion_matrix=include_confusion_matrix)
        sample_triage = self.get_recent_tickets_enriched(
            connector,
            policy_engine,
            role=role,
            limit=sample_limit,
            status=status,
            category=category,
            priority=priority,
            channel=channel,
        )

        return {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "role": role,
            "backend": trends["backend"],
            "filters": trends["filters"],
            "executive_summary": {
                "total_tickets": trends["total_tickets"],
                "open_or_in_progress_count": trends["open_or_in_progress_count"],
                "resolution_rate_pct": trends["resolution_rate_pct"],
                "median_resolution_hours": trends["resolution_time_hours"]["median_hours"],
                "p90_resolution_hours": trends["resolution_time_hours"]["p90_hours"],
                "top_category": trends["by_category"][0] if trends["by_category"] else None,
                "top_channel": trends["by_channel"][0] if trends["by_channel"] else None,
                "model_accuracy": evaluation["accuracy"],
                "model_macro_f1": evaluation["macro_f1"],
                "sample_agreement_rate": sample_triage["category_agreement_rate"],
            },
            "trends": trends,
            "model_evaluation": evaluation,
            "sample_triage": sample_triage,
        }


def format_report_markdown(report: Dict[str, Any]) -> str:
    """Render a structured support ticket analytics report as Markdown."""
    summary = report["executive_summary"]
    trends = report["trends"]
    eval_data = report["model_evaluation"]
    res_time = trends["resolution_time_hours"]

    lines = [
        "# Support Ticket Analytics Report",
        "",
        f"- **Generated (UTC):** {report['generated_at_utc']}",
        f"- **RBAC Role:** {report['role']}",
        f"- **Backend:** {report['backend']}",
        f"- **Total Tickets:** {summary['total_tickets']}",
        f"- **Open / In Progress:** {summary['open_or_in_progress_count']}",
        f"- **Resolution Rate:** {summary['resolution_rate_pct']}%",
        f"- **Median / P90 Resolution Hours:** {res_time['median_hours']}h / {res_time['p90_hours']}h",
        "",
        "## Model Evaluation Snapshot",
        "",
        f"- **Held-out Accuracy:** {eval_data['accuracy']:.4f} (Baseline: {eval_data['baseline_accuracy']:.4f})",
        f"- **Held-out Macro F1:** {eval_data['macro_f1']:.4f} (Baseline: {eval_data['baseline_macro_f1']:.4f})",
        f"- **Training / Held-out Rows:** {eval_data['train_rows']} / {eval_data['held_out_rows']}",
        "",
        "## Category Volume Breakdown",
        "",
        "| Category | Tickets | Share (%) |",
        "|---|---:|---:|",
    ]
    for item in trends["by_category"]:
        lines.append(f"| {item['name']} | {item['count']} | {item['share_pct']:.2f}% |")

    lines.extend(
        [
            "",
            "## Channel & Priority Breakdown",
            "",
            "| Dimension | Value | Tickets | Share (%) |",
            "|---|---|---:|---:|",
        ]
    )
    for item in trends["by_channel"]:
        lines.append(f"| Channel | {item['name']} | {item['count']} | {item['share_pct']:.2f}% |")
    for item in trends["by_priority"]:
        lines.append(f"| Priority | {item['name']} | {item['count']} | {item['share_pct']:.2f}% |")
    for item in trends["by_status"]:
        lines.append(f"| Status | {item['name']} | {item['count']} | {item['share_pct']:.2f}% |")

    lines.extend(
        [
            "",
            "## Period Trend Summary",
            "",
            "| Period | Total | Open / In Progress | Closed / Resolved | Top Category |",
            "|---|---:|---:|---:|---|",
        ]
    )
    for row in trends["time_series"]:
        lines.append(
            f"| {row['period']} | {row['total']} | {row['open_or_in_progress']} | "
            f"{row['closed_or_resolved']} | {row['top_category'] or ''} |"
        )
    return "\n".join(lines)


def format_report_csv(report: Dict[str, Any]) -> str:
    """Render category and period trend rows from a report as CSV."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["section", "name", "total", "share_pct", "open_or_in_progress", "closed_or_resolved", "extra"])

    trends = report["trends"]
    for item in trends["by_category"]:
        writer.writerow(["category", _safe_csv_cell(item["name"]), item["count"], item["share_pct"], "", "", ""])
    for item in trends["by_channel"]:
        writer.writerow(["channel", _safe_csv_cell(item["name"]), item["count"], item["share_pct"], "", "", ""])
    for item in trends["by_priority"]:
        writer.writerow(["priority", _safe_csv_cell(item["name"]), item["count"], item["share_pct"], "", "", ""])
    for item in trends["by_status"]:
        writer.writerow(["status", _safe_csv_cell(item["name"]), item["count"], item["share_pct"], "", "", ""])
    for row in trends["time_series"]:
        writer.writerow(
            [
                "time_series",
                _safe_csv_cell(row["period"]),
                row["total"],
                "",
                row["open_or_in_progress"],
                row["closed_or_resolved"],
                _safe_csv_cell(row["top_category"] or ""),
            ]
        )
    return output.getvalue()
