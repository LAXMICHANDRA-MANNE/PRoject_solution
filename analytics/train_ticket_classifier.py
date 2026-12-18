"""Train and evaluate the support ticket category classifier via TicketAnalyticsService."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config.settings import TICKET_EXAMPLES_PATH, TICKET_INDEPENDENT_EVAL_PATH
from src.analytics.ticket_service import TicketAnalyticsService

DEFAULT_CSV = (
    ROOT.parent
    / "Problem_statement_requirement"
    / "B1_Smart_Data_Masking_PII"
    / "data"
    / "csv"
    / "support_tickets.csv"
)
DEFAULT_OUTPUT = ROOT / "analytics/artifacts"


def train(source: Path, output: Path) -> dict:
    """Fit on training tickets and record held-out, 5-fold CV, and independent OOD metrics."""
    svc = TicketAnalyticsService(
        model_path=output / "ticket_category.joblib",
        metrics_path=output / "ticket_category_metrics.json",
        examples_path=TICKET_EXAMPLES_PATH,
        independent_eval_path=TICKET_INDEPENDENT_EVAL_PATH,
    )
    return svc.retrain_model(source_csv=source)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    report = train(args.source, args.output)
    print(f"Held-out accuracy {report['accuracy']:.3f}, macro F1 {report['macro_f1']:.3f}")
    if report.get("cv_5fold"):
        cv = report["cv_5fold"]
        print(f"5-fold CV accuracy {cv['accuracy_mean']:.3f}, macro F1 {cv['macro_f1_mean']:.3f}")
    if report.get("independent_ood_eval"):
        ood = report["independent_ood_eval"]
        print(
            f"Independent OOD ({ood['samples']} unseen conversations): "
            f"accuracy {ood['accuracy']:.3f}, macro F1 {ood['macro_f1']:.3f}"
        )
    print(f"Majority baseline accuracy {report['baseline_accuracy']:.3f}")
    print(f"Artifacts saved to {args.output}")


if __name__ == "__main__":
    main()
