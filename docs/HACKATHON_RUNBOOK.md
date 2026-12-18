# Hackathon Build and Evaluator Runbook

Prepared from the supplied Dec 18–19 itinerary and the current verified project state.

## Current build status

- SQLite exposes the expected 9 tables and 129,260 rows; PostgreSQL/MySQL were unavailable in the latest evidence run. A prior smoke run connected to all three.
- The Support card masking query and Analyst financial redaction passed on SQLite in the latest evidence run; prior smoke run passed on PostgreSQL and MySQL too.
- Automated suite: latest evidence report records 42 passed; one Starlette deprecation warning.
- Scanner labeled-set result: 45 TP, 0 FP, 0 FN across 120 columns (F1 1.00 on this dataset).
- Latest latency run: 7.82 ms maximum median added overhead against a 50 ms target.
- The 20-query parity suite transpiles across all three dialects and executes on SQLite; do not describe that suite as 20 live queries on all three databases.

## Dec 18: Functional evaluation day

| Time | Event | Team focus |
|---|---|---|
| 8:00–9:30 AM | Participant check-in | Bring charged laptops, adapter, hotspot, and a local copy of the project and synthetic data. |
| 9:30–10:15 AM | Inaugural ceremony | No project changes. |
| 10:15–10:30 AM | Transition | Open the app and verify SQLite. |
| 10:30 AM–1:20 PM | Hackathon Phase 1 | Rehearse one end-to-end story. Verify login, role assignment from the signed token, scan, masked query, blocked inference, audit row, and source integrity. Keep a stable SQLite fallback. |
| 1:20–2:20 PM | Lunch | Save a working checkpoint and rest. |
| 2:20–3:00 PM | Transition | Restart API/UI from a clean terminal and confirm demo credentials. |
| 3:00–6:00 PM | Functional evaluation | Lead with the problem, show the same query for Admin/Support/Analyst, then demonstrate one blocked inference query and the audit entry. |
| 6:00–9:00 PM | Hackathon Phase 2 | Address mentor feedback. Prioritize bugs that affect masking correctness, role access, startup, or data integrity. |
| 9:00–10:00 PM | Dinner | Save and back up the known-good state. |
| 10:00–11:30 PM | Hackathon Phase 3, Part 1 | Implement only high-value changes; rerun tests after each change. |
| 11:30 PM–12:30 AM | Night campfire | Rest and reset. |
| 12:30–6:00 AM | Hackathon Phase 3, Part 2 | Final stability pass, demo script, and presentation. Avoid risky architectural changes. |

## Dec 19: Evaluation and finals

| Time | Event | Team focus |
|---|---|---|
| 6:00–9:00 AM | Codebase evaluation and elimination | Keep code stable. Prepare to explain data flow, policy choices, limits, and evidence. |
| 9:00–9:30 AM | Finalist orientation | Confirm presentation format and time limits. |
| 9:30–11:00 AM | Grand finale | Keep the runnable demo ready; assign one speaker and one operator. |
| 11:00 AM–1:10 PM | Jury evaluation | Deliver the problem-to-impact narrative and show live role-based results. |
| 1:10–2:10 PM | Lunch | No changes unless evaluation feedback requires them. |
| 2:10–2:30 PM | Top finalist briefing | Prepare a concise value proposition and differentiator. |
| 2:30–3:10 PM | Final evaluation by HR & jury | Discuss team ownership, design tradeoffs, security limitations, and next steps honestly. |
| 3:10–4:10 PM | Valedictory and prize distribution | Close out and preserve project materials. |

## Five-minute demo sequence

1. State the risk: shared database access can expose customer PII to users who need only limited visibility.
2. Run the PII scan and show the hidden `loan_applications.col_7` detection.
3. Run one customer/card/account query as Admin, Support, and Analyst; call out raw, partially masked/redacted, and pseudonymized values (Analyst financial fields are redacted).
4. Attempt a filter on a protected balance or PAN and show the policy block.
5. Open the audit view and show the decision, then show the source database integrity check.

## Evaluator claims to keep precise

- Say “F1 1.00 on the included 120-column labeled dataset,” not “100% accurate for banking data.”
- Say “20 representative queries transpile for all three dialects and execute on SQLite; a representative masked query was also executed live on SQLite, PostgreSQL, and MySQL.”
- Describe free-text PII scrubbing as best-effort regex coverage.
- Describe seeded credentials as controlled demo authentication; production requires enterprise identity integration.
- Mention the single dependency deprecation warning only if asked about test output.

## Parked follow-up

### TODO-1 AC — Access control model extensions

- Current implementation: RBAC. Authenticated roles (Admin, Support, Analyst) map to masking policies for sensitivity-tagged columns.
- Do not describe the current design as MAC, DAC, or ABAC.
- Future exploration: MAC clearance and classification labels; DAC resource-owner grants; ABAC rules using user, data, action, and context attributes.
- Revisit after the hackathon demo; keep the current prototype focused on RBAC unless evaluation feedback prioritizes an extension.

## Demo recovery checklist

- If PostgreSQL/MySQL are unavailable, select SQLite and continue; the core flow is identical.
- If the API is unavailable, use the UI's embedded engine fallback only for the local evaluator demo and state that authentication and audit behavior differ.
- If a custom query is blocked, return to the known-good preset rather than editing SQL live.
- Keep the evaluator path read-only; use the integrity view to demonstrate source data remains unchanged.
