# `src/policy/` — RBAC Policy Engine & Tag Registry

## Aim & Role in Architecture
Solves Root Cause **P1** (lack of role-based column access control). Acts as the single source of truth deciding what masking action applies to any `(role, table, column)` tuple, strictly enforcing **Deny by Default** whenever a column is unclassified or unknown.

## Files in This Folder
- **`__init__.py`**: Exposes `PolicyEngine` and `MaskingRule` data structures.
- **`registry.py`**: Loads `config/masking_policy.yaml`, merges automated classifications from `src/scanner/` with any admin manual tag overrides (persisted cleanly outside the bank DB), and exposes `resolve_column_action(role, table, column)` for the SQL rewriter.

## How It Helps & Links to Other Folders
- Reads role mappings and default deny behavior from [`../../config/masking_policy.yaml`](../../config/masking_policy.yaml).
- Accepts scan output and manual corrections from [`../scanner/`](../scanner/README.md) and [`../api/`](../api/README.md).
- Queried on every SQL request by [`../engine/`](../engine/README.md).
