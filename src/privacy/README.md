# `src/privacy/` — k-Anonymity, l-Diversity & Hierarchical Generalization

## Aim & Role in Architecture
Evaluates quasi-identifier re-identification risk on bounded (`<= 2,000`-row) read-only samples, applies hierarchical generalization (`prefix_3`, `year_only`, `numeric_band`), and persists Admin/Analyst equivalence job reports to `audit_data/jobs.db`.

## Files in This Folder
- **`__init__.py`**: Exports generalization, risk evaluation, and job-runner classes.
- **`generalizer.py`**: Compiles privacy-preserving generalization expressions across SQL dialects.
- **`risk_metrics.py`**: Computes minimum group size (`min_k`), distinct sensitive values (`min_l_diversity`), prosecutor risk percentage, privacy grade, and `apply_equivalence_suppression`.
- **`jobs.py`**: Runs and persists combined `PIIScanner` + equivalence evaluation jobs (`EquivalenceJobRunner`) across workspace backends or registered external Company DBs (`connection_id`).
