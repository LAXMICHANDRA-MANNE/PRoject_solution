"""Run reproducible verification suite, confusion matrix, and benchmark, saving captured evidence."""

from __future__ import annotations

import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.exc import OperationalError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.checksum import compute_database_snapshot
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner
from tests.test_scanner import SENSITIVE_GROUND_TRUTH

EVIDENCE_PATH = PROJECT_ROOT / "docs" / "VERIFICATION_EVIDENCE.md"


def build_confusion_matrix_markdown() -> str:
    connector = DatabaseConnector("sqlite")
    try:
        report = PIIScanner().scan_database(connector)
    finally:
        connector.close()

    predicted = {(f.table, f.column): f.tag for f in report.findings}
    sensitive_tags = sorted(set(SENSITIVE_GROUND_TRUTH.values()))
    per_tag = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})

    for key, pred_tag in predicted.items():
        gt_tag = SENSITIVE_GROUND_TRUTH.get(key)
        if gt_tag == pred_tag and gt_tag is not None:
            per_tag[gt_tag]["tp"] += 1
        elif gt_tag is not None:
            per_tag[gt_tag]["fn"] += 1
            if pred_tag in sensitive_tags:
                per_tag[pred_tag]["fp"] += 1
        elif pred_tag in sensitive_tags:
            per_tag[pred_tag]["fp"] += 1

    lines = [
        "| Sensitivity Tag | TP | FP | FN | Precision | Recall | F1 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    tot_tp = tot_fp = tot_fn = 0
    for tag in sensitive_tags:
        tp = per_tag[tag]["tp"]
        fp = per_tag[tag]["fp"]
        fn = per_tag[tag]["fn"]
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
        p = tp / (tp + fp) if (tp + fp) else 0.0
        r = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * p * r / (p + r) if (p + r) else 0.0
        lines.append(f"| `{tag}` | {tp} | {fp} | {fn} | {p:.3f} | {r:.3f} | {f1:.3f} |")

    ov_p = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) else 0.0
    ov_r = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) else 0.0
    ov_f1 = 2 * ov_p * ov_r / (ov_p + ov_r) if (ov_p + ov_r) else 0.0
    lines.append(f"| **TOTAL (45 sensitive / 120 total cols)** | **{tot_tp}** | **{tot_fp}** | **{tot_fn}** | **{ov_p:.3f}** | **{ov_r:.3f}** | **{ov_f1:.3f}** |")
    return "\n".join(lines)


def run_live_masking_smoke() -> tuple[str, bool]:
    """Run one Support masking query on each configured live backend."""
    lines = ["Queries: card + credit limit as Support; balance as Analyst"]
    all_ok = True
    for backend in ("sqlite", "postgres", "mysql"):
        connector = None
        try:
            connector = DatabaseConnector(backend)
            tags = PIIScanner().scan_database(connector).to_tag_map()
            policy = PolicyEngine()
            policy.load_scan_tags(tags)
            result = MaskingEngine(connector, policy).execute_query(
                "SELECT CARD_NO, CREDIT_LIMIT FROM cards LIMIT 1", role="Support"
            )
            analyst_result = MaskingEngine(connector, policy).execute_query(
                "SELECT curr_bal FROM accounts LIMIT 1", role="Analyst"
            )
            card = str(result.rows[0]["CARD_NO"])
            limit = str(result.rows[0]["CREDIT_LIMIT"])
            balance = str(analyst_result.rows[0]["curr_bal"])
            if "-XXXX-XXXX-" not in card or limit != "[RESTRICTED]" or balance != "[RESTRICTED]":
                raise AssertionError(f"Unexpected masking output: {card!r}, {limit!r}, {balance!r}")
            lines.append(f"- `{backend}`: PASS — Support card partial/credit redaction; Analyst balance redaction.")
        except OperationalError as exc:
            lines.append(f"- `{backend}`: UNAVAILABLE — {exc}")
        except Exception as exc:
            all_ok = False
            lines.append(f"- `{backend}`: FAIL — {type(exc).__name__}: {exc}")
        finally:
            if connector is not None:
                connector.close()
    return "\n".join(lines), all_ok


def main() -> int:
    EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    py_bin = sys.executable

    pytest_out = subprocess.run(
        [py_bin, "-m", "pytest", "-v", "tests"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    bench_out = subprocess.run(
        [py_bin, "scripts/benchmark_latency.py"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    db_out = subprocess.run(
        [py_bin, "scripts/verify_dbs.py", "--backends", "sqlite", "postgres", "mysql"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
    )
    smoke_md, smoke_ok = run_live_masking_smoke()

    connector = DatabaseConnector("sqlite")
    snap = compute_database_snapshot(connector)
    connector.close()

    matrix_md = build_confusion_matrix_markdown()
    ts = datetime.now(timezone.utc).isoformat()

    report_md = f"""# Reproducible Verification Evidence

Generated at: `{ts}`

## 1. PII Scanner Confusion Matrix (Saffron Bank — 120 Columns)

{matrix_md}

*(Unseen-schema generalization is also verified in `tests/test_scanner.py::test_scanner_generalizes_to_unseen_schema`.)*

---

## 2. Automated Test Suite (`pytest -v tests`)

```text
{pytest_out.stdout.strip()}
```

---

## 3. 100,000-Row Transactions Latency Benchmark (`scripts/benchmark_latency.py`)

```text
{bench_out.stdout.strip()}
```

---

## 4. Multi-Database Connectivity & Integrity Snapshot (`scripts/verify_dbs.py`)

```text
{db_out.stdout.strip()}
```

- **SQLite Total Rows Verified:** `{snap.total_rows}`
- **SQLite Content SHA-256:** `{snap.overall_digest}`
- **SQLite File SHA-256:** `{snap.file_sha256}`

---

## 5. Live Cross-Backend Masking Smoke Query

{smoke_md}

---

## 6. Disclosed Scope & Limits

- **Authentication:** Seeded demo credentials in `src/api/auth.py` use PBKDF2-HMAC-SHA256 for controlled demonstration; production deployment requires enterprise IdP/SSO integration.
- **Unstructured Text Scrubbing:** `src/engine/text_scrubber.py` uses compiled regex + JSON key rules and is explicitly best-effort; novel free-text phrasing should be reviewed alongside manual tag overrides.
- **Live Multi-DB Execution:** The smoke query above records PASS, UNAVAILABLE, or FAIL per configured backend. The 20-query parity suite transpiles across dialects and executes on SQLite only.
"""
    EVIDENCE_PATH.write_text(report_md, encoding="utf-8")
    print(f"Evidence report written to {EVIDENCE_PATH}")
    # PostgreSQL/MySQL are optional local services; report their current state,
    # but fail this script only for the required test/benchmark/smoke failures.
    return 0 if smoke_ok and pytest_out.returncode == 0 and bench_out.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
