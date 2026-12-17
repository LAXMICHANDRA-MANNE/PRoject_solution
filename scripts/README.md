# `scripts/` — Setup, Verification & Benchmarking Utilities

## Aim & Role in Architecture
Operational helper scripts used during development, mentor demos, and evaluation to verify multi-database health, compute source integrity checksums, and measure query proxy latency against the 100,000-row `transactions` table.

## Files in This Folder
- **`verify_dbs.py`**: Tests connectivity to SQLite (and PostgreSQL/MySQL when Docker containers are running), prints table row counts across all 9 tables, and computes the baseline DB checksum.
- **`benchmark_latency.py`**: Executes repeated queries against the 100,000-row `transactions` table (raw baseline vs. AST-rewritten proxy) and reports p50/p95 added overhead against the `< 50 ms` target.
- **`run_evidence_report.py`**: Runs `pytest`, builds the per-tag PII scanner confusion matrix, captures latency benchmarks and DB connectivity checks, and writes `../docs/VERIFICATION_EVIDENCE.md`.
- **`generate_video.py`**: Renders the 1080p animated cinematic explainer video (`../media/saffron_masking_explainer.mp4`) using Pillow, NumPy ambient audio synthesis, macOS TTS narration, and FFmpeg H.264 encoding.

## How It Helps & Links to Other Folders
- Imports [`../config/settings.py`](../config/settings.py) and [`../src/db/`](../src/db/README.md) / [`../src/engine/`](../src/engine/README.md).
- Supports end-to-end verification alongside [`../tests/`](../tests/README.md).
