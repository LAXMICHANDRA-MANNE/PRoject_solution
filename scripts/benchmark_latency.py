"""Benchmark AST query rewriting and execution latency on the 100,000-row transactions table."""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db.connector import DatabaseConnector
from src.engine import MaskingEngine
from src.policy.registry import PolicyEngine
from src.scanner.detector import PIIScanner

BENCHMARK_QUERIES = [
    (
        "transactions_point_scan_500",
        "SELECT txn_id, account_no, txn_ts, amount_inr, dr_cr, channel, counterparty, narration, bal_after "
        "FROM transactions WHERE txn_status = 'SUCCESS' LIMIT 500",
    ),
    (
        "transactions_full_scan_aggregate",
        "SELECT channel, dr_cr, COUNT(*) AS tx_count, SUM(amount_inr) AS total_amt "
        "FROM transactions GROUP BY channel, dr_cr",
    ),
]


def main() -> int:
    connector = DatabaseConnector(backend="sqlite")
    scanner = PIIScanner()
    report = scanner.scan_database(connector)
    policy = PolicyEngine()
    policy.load_scan_tags(report.to_tag_map())
    engine = MaskingEngine(connector=connector, policy_engine=policy)

    print("=== Latency Benchmark on 100,000-row transactions table ===")
    all_overheads = []

    for label, sql in BENCHMARK_QUERIES:
        raw_times = []
        proxy_times = []
        rewrite_only_times = []

        # Warmup
        connector.execute_query(sql)
        engine.execute_query(sql, role="Analyst")

        for _ in range(10):
            t0 = time.perf_counter()
            connector.execute_query(sql)
            raw_times.append((time.perf_counter() - t0) * 1000.0)

            res = engine.execute_query(sql, role="Analyst")
            proxy_times.append(res.total_ms)
            rewrite_only_times.append(res.rewrite_ms)

        raw_med = statistics.median(raw_times)
        proxy_med = statistics.median(proxy_times)
        rewrite_med = statistics.median(rewrite_only_times)
        added_overhead = max(0.0, proxy_med - raw_med)
        all_overheads.append(added_overhead)

        print(f"\nQuery: {label}")
        print(f"  Raw DB median:       {raw_med:6.2f} ms")
        print(f"  Masked proxy median: {proxy_med:6.2f} ms")
        print(f"  AST rewrite median:  {rewrite_med:6.2f} ms")
        print(f"  Added overhead:      {added_overhead:6.2f} ms (target < 50.00 ms)")

    connector.close()
    max_overhead = max(all_overheads)
    print(f"\nMax median overhead: {max_overhead:.2f} ms -> {'PASS' if max_overhead < 50.0 else 'FAIL'}")
    return 0 if max_overhead < 50.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
