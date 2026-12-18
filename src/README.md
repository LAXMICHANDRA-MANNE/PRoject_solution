# `src/` — Core Data Masking Engine, AI Agent & Gateway

## Aim & Role in Architecture
Contains the complete server-side data protection, privacy analytics, AI guardrail, and API gateway codebase. Each subpackage isolates one responsibility so dialect rules, detection heuristics, ML models, and transport layers stay clean and testable.

## Dependency & Execution Flow
```text
src/api/ (FastAPI + JWT + Rate Limiting + Tickets Router)
   ├──► src/policy/     (Resolves column tags & RBAC actions from config/)
   ├──► src/scanner/    (Batched PII discovery & contextual NER via src/db/)
   ├──► src/engine/     (sqlglot AST validator, inference guard, rewriter & text scrubber)
   ├──► src/db/         (Pooled read-only SQLite/Postgres/MySQL, encrypted Company DBs & SSRF guard)
   ├──► src/privacy/    (k-anonymity, l-diversity & bounded equivalence jobs)
   ├──► src/nlp/        (PII-scrubbed sentiment, urgency & NL intent helpers)
   ├──► src/analytics/  (Word+Char ticket classifier, 5-fold CV, unseen OOD eval & reports)
   ├──► src/ai/         (Guardrailed App Guider, SQL Writer, Cleaner Dashboard & LLM Summarizer)
   └──► src/audit/      (SHA256 hash-chained audit trail & IsolationForest anomaly detection)
```

## Subpackages
- [`db/`](db/README.md): Read-only SQLAlchemy pools, `fetchmany` row caps, `CompanyConnectionRegistry` (encrypted DSNs + SSRF probe), and table integrity checksumming.
- [`scanner/`](scanner/README.md): Batched column sampling PII scanner, format validators, and contextual NER scorer.
- [`policy/`](policy/README.md): YAML RBAC loader, tag override registry, custom role policy store, and Deny-by-Default resolver.
- [`engine/`](engine/README.md): `sqlglot` AST validator, inference guard, 1,000-row cap, dialect rewriter, and inline PII scrubber.
- [`audit/`](audit/README.md): Hash-chained `audit_events` store, per-user login/query leaderboards, and live `IsolationForest` anomaly telemetry.
- [`analytics/`](analytics/README.md): Support ticket prediction, trend pushdown, 85-sample unseen OOD evaluation, and CSV/Markdown reporting.
- [`ai/`](ai/README.md): Read-only App Guider, schema SQL Writer, Cleaner Dashboard, and Gemini/OpenAI/Claude Summarizer with prompt-injection blocking.
- [`nlp/`](nlp/README.md): PII-scrubbed ticket sentiment scoring and NL SQL intent parsing.
- [`privacy/`](privacy/README.md): `k`-anonymity, `l`-diversity, hierarchical generalization, and persisted equivalence jobs.
- [`api/`](api/README.md): FastAPI gateway, PBKDF2 `UserStore`, HS256 JWT auth/revocation, SSRF probe, health checks, and ticket routes.

## Links to Other Folders
- Reads policies and runtime settings from [`../config/`](../config/README.md).
- Consumed by [`../ui/`](../ui/README.md) over HTTP/JSON or embedded service mode.
- Verified by [`../tests/`](../tests/README.md) and [`../scripts/`](../scripts/README.md).
