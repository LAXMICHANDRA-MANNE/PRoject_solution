"""Minimalist hairline moving-light roadmap component for application flow & resolution tracking."""

from __future__ import annotations

import html
from dataclasses import dataclass
from typing import List, Sequence

import streamlit as st

from ui.components.theme_ui import resolve_active_theme


@dataclass(frozen=True)
class RoadmapStage:
    step_num: str
    short_title: str
    title: str
    problem_resolved: str
    mechanism: str
    outcome_label: str
    outcome_value: str
    before_example: str
    after_example: str
    module_ref: str


SQL_PIPELINE_STAGES: List[RoadmapStage] = [
    RoadmapStage(
        step_num="01",
        short_title="Identity & scope",
        title="Hierarchical JWT & read-only boundary",
        problem_resolved="Prevents unauthenticated access, privilege escalation, and source-DB writes (P1).",
        mechanism=(
            "PBKDF2-HMAC-SHA256 login issues HS256 JWTs with role, department, and clearance claims. "
            "Database connectors enforce read-only sessions at connection time."
        ),
        outcome_label="Source mutations",
        outcome_value="0",
        before_example="Shared DB credentials expose raw PAN, Aadhaar, and balances to all staff.",
        after_example="Signed JWT (role=Support, L1) + read-only DB session.",
        module_ref="src/api/auth.py · src/db/connector.py",
    ),
    RoadmapStage(
        step_num="02",
        short_title="PII discovery",
        title="Metadata + non-null value scanner",
        problem_resolved="Detects obfuscated columns (loan_applications.col_7, pita_nm) and free-text PII (P2).",
        mechanism=(
            "Combines column heuristics with non-null sampling and domain validators "
            "(Luhn card, PAN, Aadhaar, SSN, email, mobile, UPI ID) plus Admin overrides."
        ),
        outcome_label="Detection F1",
        outcome_value="1.00",
        before_example="loan_applications.col_7 missed by column-name-only scanners.",
        after_example="Value sampling validates PAN format -> tagged PII_GOV_ID.",
        module_ref="src/scanner/detector.py · config/pii_rules.yaml",
    ),
    RoadmapStage(
        step_num="03",
        short_title="AST guard",
        title="SQLGlot validator & inference shield",
        problem_resolved="Blocks SQLi, stacked DDL/DML, system tables, and inference probes on masked columns.",
        mechanism=(
            "Parses SQL into a single-statement AST, expands SELECT *, and blocks WHERE, LIKE, "
            "SUBSTR, HAVING, and positional ORDER BY probes against restricted columns."
        ),
        outcome_label="Tested probes blocked",
        outcome_value="100%",
        before_example="SELECT customer_id FROM kyc_records WHERE pan_no LIKE 'OFSP%'",
        after_example="403 FILTER_ON_MASKED_FORBIDDEN — raw PAN scrubbed in audit log.",
        module_ref="src/engine/validator.py · src/engine/guard.py",
    ),
    RoadmapStage(
        step_num="04",
        short_title="Dynamic masking",
        title="Dialect-aware AST rewriting & scrubbing",
        problem_resolved="Eliminates per-app masking drift across SQLite, PostgreSQL, and MySQL (P3).",
        mechanism=(
            "Rewrites AST projections to partial masks (Support), deterministic HMAC-SHA256 tokens "
            "(Analyst), redaction/bands, or inline free-text and JSON scrubbing."
        ),
        outcome_label="Median added overhead",
        outcome_value="7.82 ms",
        before_example="mob_no: 9876543210 | card_no: 4111222233331111 | curr_bal: 485000",
        after_example="Support: XXXXXX3210 / 4111-XXXX-XXXX-1111 / [REDACTED]",
        module_ref="src/engine/rewriter.py · src/engine/text_scrubber.py",
    ),
    RoadmapStage(
        step_num="05",
        short_title="Ticket ML & audit",
        title="Category prediction, trends & hash-chained audit",
        problem_resolved="Automates 17-queue support triage and records a tamper-evident Who/Why/What/When log.",
        mechanism=(
            "TF-IDF + Logistic Regression scores PII-scrubbed ticket text; MaskingEngine drives trend "
            "reporting; AuditLogger links every event in a SHA-256 hash chain."
        ),
        outcome_label="Held-out accuracy",
        outcome_value="100.0%",
        before_example="3,000 unprioritized tickets and unlogged ad-hoc queries.",
        after_example="Suggested queue + trend metrics + SHA-256 verified audit.db.",
        module_ref="src/analytics/ticket_service.py · src/audit/logger.py",
    ),
]

TICKET_PIPELINE_STAGES: List[RoadmapStage] = [
    RoadmapStage(
        step_num="01",
        short_title="Source split",
        title="3,000 tickets grouped by normalized text",
        problem_resolved="Prevents duplicate-text train/test leakage across 17 BFSI support queues.",
        mechanism=(
            "Uses 5-fold StratifiedGroupKFold grouped by normalized ticket_text so identical wording "
            "stays in a single split."
        ),
        outcome_label="Dataset size",
        outcome_value="3,000 rows",
        before_example="2,984 unique messages across 3,000 rows.",
        after_example="2,400 train / 600 held-out evaluation split.",
        module_ref="analytics/train_ticket_classifier.py",
    ),
    RoadmapStage(
        step_num="02",
        short_title="PII scrubbing",
        title="Inline redaction before scoring",
        problem_resolved="Stops embedded PAN, card, and mobile numbers from leaking into responses or logs.",
        mechanism="Runs role-aware scrub_text_value() before TF-IDF feature extraction.",
        outcome_label="Leaked PII",
        outcome_value="0 fields",
        before_example="'My card 4111-2222-3333-1111 was stolen, call 9876543210'",
        after_example="'My card 4111-XXXX-XXXX-1111 was stolen, call XXXXXX3210'",
        module_ref="src/analytics/ticket_service.py",
    ),
    RoadmapStage(
        step_num="03",
        short_title="Classifier",
        title="TF-IDF (1–2 grams) + Logistic Regression",
        problem_resolved="Separates low-support queues like NRI/FATCA alongside high-volume UPI/KYC queues.",
        mechanism=(
            "Sublinear TF-IDF with balanced class weights and 68 weighted phrasing examples."
        ),
        outcome_label="Macro F1",
        outcome_value="1.000",
        before_example="Majority baseline: 10.8% accuracy.",
        after_example="Held-out accuracy 100.0%, macro F1 1.000.",
        module_ref="analytics/category_examples.json",
    ),
    RoadmapStage(
        step_num="04",
        short_title="Trends",
        title="RBAC-safe volume & latency summaries",
        problem_resolved="Tracks open backlog (181) and resolution intervals (113.30h median) safely.",
        mechanism=(
            "Executes read-only SQL through MaskingEngine and aggregates day/week/month buckets."
        ),
        outcome_label="Median elapsed",
        outcome_value="113.30 h",
        before_example="Static CSV summary with no live date or channel filtering.",
        after_example="GET /analytics/tickets/trends across all dialects.",
        module_ref="src/analytics/ticket_service.py",
    ),
    RoadmapStage(
        step_num="05",
        short_title="Reporting",
        title="Triage, evaluation & safe exports",
        problem_resolved="Delivers JSON, Markdown, and formula-safe CSV reports behind JWT auth.",
        mechanism="Combines trends, model metrics, and sentiment triage with CWE-1236 CSV protection.",
        outcome_label="Formats",
        outcome_value="JSON · MD · CSV",
        before_example="Standalone notebook outputs with no RBAC.",
        after_example="GET /analytics/tickets/report?format=json|markdown|csv",
        module_ref="src/api/tickets_router.py",
    ),
]


def _render_moving_light_track(
    stages: Sequence[RoadmapStage],
    active_idx: int,
    track_id: str,
) -> None:
    """Render a restrained, minimalist 2px hairline track with a subtle gliding light pulse."""
    is_dark = resolve_active_theme() == "dark"
    progress_pct = (active_idx / max(1, len(stages) - 1)) * 100.0

    if is_dark:
        surface = "#111114"
        border = "#27272A"
        rail_bg = "#27272A"
        rail_fill = "#E4E4E7"
        light_beam = "linear-gradient(90deg, transparent, rgba(96,165,250,0.75), #FFFFFF, transparent)"
        active_bg = "#FAFAFA"
        active_fg = "#09090B"
        done_bg = "#27272A"
        done_fg = "#FAFAFA"
        idle_bg = "#09090B"
        idle_fg = "#71717A"
        text_primary = "#FAFAFA"
        text_muted = "#A1A1AA"
    else:
        surface = "#FAFAFA"
        border = "#E4E4E7"
        rail_bg = "#E4E4E7"
        rail_fill = "#18181B"
        light_beam = "linear-gradient(90deg, transparent, rgba(37,99,235,0.65), #18181B, transparent)"
        active_bg = "#18181B"
        active_fg = "#FFFFFF"
        done_bg = "#F4F4F5"
        done_fg = "#18181B"
        idle_bg = "#FFFFFF"
        idle_fg = "#A1A1AA"
        text_primary = "#09090B"
        text_muted = "#71717A"

    nodes_html: List[str] = []
    for idx, stg in enumerate(stages):
        is_done = idx < active_idx
        is_active = idx == active_idx
        if is_active:
            circle = f"background:{active_bg};color:{active_fg};border:1px solid {active_bg};"
            lbl_col = text_primary
            lbl_wt = "600"
        elif is_done:
            circle = f"background:{done_bg};color:{done_fg};border:1px solid {rail_fill};"
            lbl_col = text_primary
            lbl_wt = "500"
        else:
            circle = f"background:{idle_bg};color:{idle_fg};border:1px solid {border};"
            lbl_col = text_muted
            lbl_wt = "400"

        mark = "✓" if is_done else html.escape(stg.step_num)
        nodes_html.append(
            f"""
            <div style="display:flex;flex-direction:column;align-items:center;flex:1;min-width:96px;position:relative;z-index:2;">
                <div style="width:28px;height:28px;border-radius:999px;display:flex;align-items:center;justify-content:center;
                            font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:600;{circle}">
                    {mark}
                </div>
                <div style="margin-top:8px;font-size:12px;font-weight:{lbl_wt};color:{lbl_col};text-align:center;line-height:1.3;">
                    {html.escape(stg.short_title)}
                </div>
                <div style="font-size:11px;color:{text_muted};text-align:center;margin-top:2px;">
                    {html.escape(stg.outcome_value)}
                </div>
            </div>
            """
        )

    st.html(
        f"""
        <style>
        @keyframes glideLight_{track_id} {{
            0%   {{ left: 0%; opacity: 0; }}
            15%  {{ opacity: 1; }}
            85%  {{ opacity: 1; }}
            100% {{ left: calc(100% - 64px); opacity: 0; }}
        }}
        </style>
        <div style="background:{surface};border:1px solid {border};border-radius:8px;padding:18px 14px 14px 14px;margin-bottom:6px;">
            <div style="position:relative;display:flex;justify-content:space-between;align-items:flex-start;gap:6px;overflow-x:auto;">
                <div style="position:absolute;top:14px;left:10%;right:10%;height:2px;background:{rail_bg};border-radius:999px;z-index:1;overflow:hidden;">
                    <div style="width:{progress_pct:.1f}%;height:100%;background:{rail_fill};transition:width 0.3s ease;"></div>
                    <div style="position:absolute;top:0;width:64px;height:2px;background:{light_beam};
                                animation:glideLight_{track_id} 3.2s linear infinite;"></div>
                </div>
                {''.join(nodes_html)}
            </div>
        </div>
        """
    )


def render_moving_light_roadmap(
    *,
    stages: Sequence[RoadmapStage] = SQL_PIPELINE_STAGES,
    key_prefix: str = "home_roadmap",
    compact: bool = False,
) -> None:
    """Render minimalist stage selector, hairline moving-light track, and stage detail."""
    options = [f"{s.step_num} · {s.short_title}" for s in stages]
    selected_label = st.segmented_control(
        "Stage",
        options=options,
        default=options[0],
        required=True,
        label_visibility="collapsed",
        key=f"{key_prefix}_stage",
    )
    active_idx = options.index(selected_label) if selected_label in options else 0
    stage = stages[active_idx]

    _render_moving_light_track(stages=stages, active_idx=active_idx, track_id=key_prefix)

    left, right = st.columns([1.6, 1], vertical_alignment="top")
    with left:
        with st.container(border=True, height="stretch"):
            st.markdown(f"**{stage.step_num} · {stage.title}**")
            st.write(stage.problem_resolved)
            if not compact:
                st.caption(stage.mechanism)
            st.caption(f"`{stage.module_ref}`")
    with right:
        with st.container(border=True, height="stretch"):
            st.metric(stage.outcome_label, stage.outcome_value, border=False)
            st.code(f"Before: {stage.before_example}\nAfter:  {stage.after_example}", language="text")
