# `src/` — Core Data Masking Engine & Gateway

## Aim & Role in Architecture
Contains the complete server-side data protection pipeline. Each subpackage owns one isolated responsibility so changes in SQL dialects, detection heuristics, or API transport stay localized and testable.

## Dependency & Execution Flow
```
src/api/ (FastAPI + JWT)
   ├──► src/policy/   (Resolves column tags & RBAC actions from config/)
   ├──► src/scanner/  (Discovers & tags PII columns via src/db/)
   ├──► src/engine/   (Validates SQL, blocks inference, rewrites AST via sqlglot)
   ├──► src/db/       (Executes read-only SQL against SQLite / Postgres / MySQL)
   └──► src/audit/    (Writes immutable logs to separate audit.db)
```

## Subpackages
- [`db/`](db/README.md): Database-agnostic SQLAlchemy connector, catalog introspector, and integrity checksummer.
- [`scanner/`](scanner/README.md): Automated metadata + non-null value PII discovery engine.
- [`policy/`](policy/README.md): YAML RBAC loader, manual tag override store, and Deny-by-Default resolver.
- [`engine/`](engine/README.md): `sqlglot` AST validator, inference guard, dialect-aware masking rewriter, and inline text/JSON scrubber.
- [`audit/`](audit/README.md): Isolated audit database writer and query telemetry store.
- [`analytics/`](analytics/README.md): Support ticket category prediction, trend aggregation, model evaluation, and reporting service.
- [`api/`](api/README.md): FastAPI endpoints and JWT role authentication.

## Links to Other Folders
- Reads policies and rules from [`../config/`](../config/README.md).
- Consumed by [`../ui/`](../ui/README.md) over HTTP/JSON (or direct service imports in standalone mode).
- Verified by [`../tests/`](../tests/README.md) and [`../scripts/`](../scripts/README.md).
