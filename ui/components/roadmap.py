"""Interactive moving-light roadmap component tracking application architecture & problem resolution."""

from __future__ import annotations

import html
from dataclasses import dataclass
from typing import Dict, List, Sequence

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
        short_title="Identity & Threat",
        title="Hierarchical JWT & Read-Only Boundary",
        problem_resolved=(
            "Stops unauthenticated access, privilege escalation, and source-DB mutations "
            "(P1: shared operational DB exposure across Support, Analyst, and Admin)."
        ),
        mechanism=(
            "PBKDF2-HMAC-SHA256 authentication issues HS256 JWTs carrying role, department, "
            "manager, and clearance claims. Connectors enforce read-only sessions at connect time."
        ),
        outcome_label="Source DB mutations",
        outcome_value="0 (Read-Only)",
        before_example="Direct DB login -> raw PAN, Aadhaar, card numbers, and balances exposed to every user.",
        after_example="Signed JWT (role=Support, clearance=L1) + PRAGMA query_only / READ ONLY session.",
        module_ref="src/api/auth.py · src/db/connector.py",
    ),
    RoadmapStage(
        step_num="02",
        short_title="PII Discovery",
        title="Automated Metadata + Value PII Scanner",
        problem_resolved=(
            "Catches obfuscated and unstructured PII such as loan_applications.col_7 (PAN), "
            "customers.pita_nm (parentage), and inline PII inside support_tickets (P2)."
        ),
        mechanism=(
            "Combines regex column heuristics with non-null value sampling and domain validators "
            "(Luhn card, Indian PAN, Aadhaar, US SSN, email, mobile, UPI ID) plus manual overrides."
        ),
        outcome_label="Detection F1 score",
        outcome_value="1.00 (120 cols)",
        before_example="loan_applications.col_7 -> ambiguous name, missed by naive schema-name scanners.",
        after_example="Non-null sampler validates PAN pattern -> tagged PII_GOV_ID (confidence 1.00).",
        module_ref="src/scanner/detector.py · config/pii_rules.yaml",
    ),
    RoadmapStage(
        step_num="03",
        short_title="AST Guard",
        title="SQLGlot AST Validator & Inference Shield",
        problem_resolved=(
            "Blocks SQL injection, stacked queries, DDL/DML, system catalog probing, and indirect "
            "inference attacks (WHERE curr_bal > 100000, LIKE 'A%', SUBSTR, positional ORDER BY 1)."
        ),
        mechanism=(
            "Parses SQL into a single-statement AST, expands SELECT * explicitly, and walks CTEs, "
            "subqueries, HAVING, ORDER BY, JOIN, and expressions against Deny-by-Default RBAC rules."
        ),
        outcome_label="Attack cases blocked",
        outcome_value="100% tested",
        before_example="SELECT customer_id FROM kyc_records WHERE pan_no LIKE 'OFSP%'",
        after_example="403 FILTER_ON_MASKED_FORBIDDEN — raw PAN literal scrubbed before audit storage.",
        module_ref="src/engine/validator.py · src/engine/guard.py",
    ),
    RoadmapStage(
        step_num="04",
        short_title="Dynamic Masking",
        title="Dialect-Aware AST Rewriting & Text Scrubbing",
        problem_resolved=(
            "Eliminates hardcoded per-app masking drift (P3) while preserving join/group parity "
            "for Analysts and troubleshooting suffixes for Support across SQLite, Postgres, and MySQL."
        ),
        mechanism=(
            "Rewrites AST projections to PARTIAL masks (Support), deterministic HMAC-SHA256 tokens "
            "(Analyst), REDACT/GENERALIZE bands, or inline JSON/free-text regex scrubbing."
        ),
        outcome_label="Median added overhead",
        outcome_value="7.82 ms (<50ms)",
        before_example="mob_no: 9876543210 | card_no: 4111222233331111 | curr_bal: 485000",
        after_example="Support: XXXXXX3210 / 4111-XXXX-XXXX-1111 / [REDACTED] | Analyst: tok_a91f...",
        module_ref="src/engine/rewriter.py · src/engine/text_scrubber.py",
    ),
    RoadmapStage(
        step_num="05",
        short_title="Ticket ML & Audit",
        title="Ticket Classification, Trends & Hash-Chained Audit",
        problem_resolved=(
            "Resolves manual support ticket categorization across 17 BFSI queues while guaranteeing "
            "every query, prediction, and AI interaction leaves a tamper-evident Who/Why/What/When trail."
        ),
        mechanism=(
            "TF-IDF + Logistic Regression predicts ticket categories on PII-scrubbed text; "
            "MaskingEngine powers trend/backlog analytics; AuditLogger chains records with SHA-256."
        ),
        outcome_label="Ticket model accuracy",
        outcome_value="100.0% (600 held-out)",
        before_example="3,000 unprioritized tickets + unlogged ad-hoc queries.",
        after_example="Predicted category + urgency triage + SHA-256 verified audit_data/audit.db.",
        module_ref="src/analytics/ticket_service.py · src/audit/logger.py",
    ),
]

TICKET_PIPELINE_STAGES: List[RoadmapStage] = [
    RoadmapStage(
        step_num="01",
        short_title="CSV & DB Source",
        title="3,000 Synthetic BFSI Support Tickets",
        problem_resolved=(
            "Handles 17 distinct banking queues, 6 contact channels, and 181 open/in-progress tickets "
            "that contain embedded PAN, card, phone, and account PII inside free-text notes."
        ),
        mechanism=(
            "Deduplicates normalized message groups using 5-fold StratifiedGroupKFold so identical "
            "texts never leak across training and held-out evaluation splits."
        ),
        outcome_label="Source rows",
        outcome_value="3,000 tickets",
        before_example="2,984 unique texts across 3,000 rows risking train/test leakage.",
        after_example="2,400 train / 600 held-out grouped by normalized ticket_text.",
        module_ref="analytics/train_ticket_classifier.py · docs/SUPPORT_TICKET_ANALYSIS.md",
    ),
    RoadmapStage(
        step_num="02",
        short_title="PII Scrubbing",
        title="Zero-Leakage Inline Scrubbing Before Scoring",
        problem_resolved=(
            "Prevents customer mobile numbers, PANs, or card numbers inside ticket messages from "
            "leaking into prediction responses, sentiment tables, or audit trails."
        ),
        mechanism=(
            "Applies role-aware scrub_text_value() before vectorizing and scoring, keeping domain "
            "intent tokens intact while masking embedded financial/gov IDs."
        ),
        outcome_label="Raw PII exposed",
        outcome_value="0 fields",
        before_example="'My card 4111-2222-3333-1111 was stolen, call 9876543210'",
        after_example="'My card 4111-XXXX-XXXX-1111 was stolen, call XXXXXX3210'",
        module_ref="src/analytics/ticket_service.py · src/engine/text_scrubber.py",
    ),
    RoadmapStage(
        step_num="03",
        short_title="TF-IDF + LR",
        title="N-Gram Vectorization & Balanced Classifier",
        problem_resolved=(
            "Accurately separates rare queues like NRI/FATCA (36 tickets) alongside high-volume "
            "queues like UPI - Failed Transaction (327) and KYC - Update (315)."
        ),
        mechanism=(
            "TF-IDF (1–2 n-grams, sublinear TF) + balanced LogisticRegression augmented with 68 "
            "weighted natural-language examples in analytics/category_examples.json."
        ),
        outcome_label="Macro F1 vs baseline",
        outcome_value="1.000 (vs 0.011)",
        before_example="Majority baseline achieves 10.8% accuracy and ignores minority queues.",
        after_example="1.000 held-out accuracy and 1.000 macro F1 across all 17 categories.",
        module_ref="analytics/category_examples.json · analytics/artifacts/",
    ),
    RoadmapStage(
        step_num="04",
        short_title="Trends & Backlog",
        title="RBAC-Protected Volume & Resolution Latency",
        problem_resolved=(
            "Surfaces backlog bottlenecks (181 open/in-progress) and resolution time intervals "
            "(113.30h median, 214.91h p90) without exposing raw customer identifiers."
        ),
        mechanism=(
            "Executes read-only queries via MaskingEngine, filtering by date, channel, priority, "
            "status, and category across day/week/month time-series buckets."
        ),
        outcome_label="Median resolution",
        outcome_value="113.30 hrs",
        before_example="Static CSV counts with no live date-bucket or RBAC filtering.",
        after_example="Live /analytics/tickets/trends across SQLite, Postgres, and MySQL.",
        module_ref="src/analytics/ticket_service.py · src/api/tickets_router.py",
    ),
    RoadmapStage(
        step_num="05",
        short_title="Reporting APIs",
        title="Triage, Evaluation & CSV-Safe Executive Reports",
        problem_resolved=(
            "Delivers unified JSON, Markdown, and formula-injection-safe CSV reports plus Admin-only "
            "model retraining over authenticated REST endpoints."
        ),
        mechanism=(
            "Combines trend aggregations, model evaluation lift, and sentiment-enriched sample triage "
            "with CWE-1236 formula neutralization and audit logging."
        ),
        outcome_label="Export formats",
        outcome_value="JSON · MD · CSV",
        before_example="Manual notebook scripts disconnected from gateway RBAC.",
        after_example="GET /analytics/tickets/report?format=json|markdown|csv",
        module_ref="src/api/tickets_router.py · tests/test_ticket_analytics.py",
    ),
]


def render_hero_banner(
    *,
    eyebrow: str,
    headline: str,
    subheadline: str,
    badges: Sequence[str] = (),
) -> None:
    """Render a crisp Light/Dark adaptive hero banner via st.html."""
    is_dark = resolve_active_theme() == "dark"
    if is_dark:
        bg = "linear-gradient(135deg, rgba(94,92,230,0.18) 0%, rgba(20,160,140,0.12) 100%)"
        border = "rgba(163,166,255,0.24)"
        eyebrow_col = "#A3A6FF"
        title_col = "#F3F4FA"
        sub_col = "#B7B9CC"
        pill_bg = "rgba(255,255,255,0.07)"
        pill_border = "rgba(255,255,255,0.14)"
        pill_txt = "#E4E6F4"
    else:
        bg = "linear-gradient(135deg, rgba(91,91,214,0.09) 0%, rgba(15,157,138,0.08) 100%)"
        border = "rgba(91,91,214,0.22)"
        eyebrow_col = "#4A49BE"
        title_col = "#14151C"
        sub_col = "#4B4D5C"
        pill_bg = "rgba(255,255,255,0.85)"
        pill_border = "rgba(91,91,214,0.20)"
        pill_txt = "#26283A"

    pills_html = "".join(
        f'<span style="display:inline-flex;align-items:center;padding:4px 10px;'
        f'border-radius:999px;font-size:12px;font-weight:500;'
        f'background:{pill_bg};border:1px solid {pill_border};color:{pill_txt};">'
        f"{html.escape(b)}</span>"
        for b in badges
    )

    st.html(
        f"""
        <div style="
            background:{bg};
            border:1px solid {border};
            border-radius:16px;
            padding:22px 26px;
            margin-bottom:8px;
        ">
            <div style="font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{eyebrow_col};margin-bottom:6px;">
                {html.escape(eyebrow)}
            </div>
            <div style="font-size:26px;font-weight:700;line-height:1.25;color:{title_col};margin-bottom:8px;">
                {html.escape(headline)}
            </div>
            <div style="font-size:14px;line-height:1.55;color:{sub_col};max-width:860px;margin-bottom:{'14px' if pills_html else '0'};">
                {html.escape(subheadline)}
            </div>
            {f'<div style="display:flex;flex-wrap:wrap;gap:8px;">{pills_html}</div>' if pills_html else ''}
        </div>
        """
    )


def _render_moving_light_track(
    stages: Sequence[RoadmapStage],
    active_idx: int,
    track_id: str,
) -> None:
    """Render pure-CSS animated moving-light pipeline track adapting to Light/Dark mode."""
    is_dark = resolve_active_theme() == "dark"
    progress_pct = (active_idx / max(1, len(stages) - 1)) * 100.0

    if is_dark:
        card_bg = "#13141C"
        card_border = "#262836"
        rail_bg = "#272A3A"
        accent = "#6E6AE8"
        glow = "#34D399"
        title_col = "#ECEEF8"
        muted_col = "#8E92A8"
        done_bg = "#14A08C"
        idle_bg = "#1E202E"
        idle_border = "#33364B"
    else:
        card_bg = "#F9F9FC"
        card_border = "#E2E3EE"
        rail_bg = "#DFE1EE"
        accent = "#5B5BD6"
        glow = "#0F9D8A"
        title_col = "#14151C"
        muted_col = "#5A5B6B"
        done_bg = "#0F9D8A"
        idle_bg = "#FFFFFF"
        idle_border = "#C9CCE0"

    nodes_html: List[str] = []
    for idx, stg in enumerate(stages):
        is_done = idx < active_idx
        is_active = idx == active_idx
        if is_active:
            circle_style = (
                f"background:{accent};color:#FFFFFF;border:2px solid {glow};"
                f"box-shadow:0 0 0 5px rgba(91,91,214,0.22), 0 0 18px {glow};"
                f"animation:roadmapPulse_{track_id} 2.2s ease-in-out infinite;"
            )
            label_col = title_col
            label_weight = "700"
        elif is_done:
            circle_style = f"background:{done_bg};color:#FFFFFF;border:2px solid {done_bg};"
            label_col = title_col
            label_weight = "600"
        else:
            circle_style = f"background:{idle_bg};color:{muted_col};border:2px solid {idle_border};"
            label_col = muted_col
            label_weight = "500"

        badge_txt = "✓" if is_done else html.escape(stg.step_num)
        nodes_html.append(
            f"""
            <div style="display:flex;flex-direction:column;align-items:center;flex:1;min-width:110px;position:relative;z-index:2;">
                <div style="width:38px;height:38px;border-radius:999px;display:flex;align-items:center;justify-content:center;
                            font-size:13px;font-weight:700;transition:all 0.25s ease;{circle_style}">
                    {badge_txt}
                </div>
                <div style="margin-top:8px;font-size:12px;font-weight:{label_weight};color:{label_col};text-align:center;line-height:1.3;">
                    {html.escape(stg.short_title)}
                </div>
                <div style="font-size:11px;color:{muted_col};text-align:center;margin-top:2px;">
                    {html.escape(stg.outcome_value)}
                </div>
            </div>
            """
        )

    st.html(
        f"""
        <style>
        @keyframes travelLight_{track_id} {{
            0%   {{ left: 0%; opacity: 0.15; }}
            12%  {{ opacity: 1; }}
            88%  {{ opacity: 1; }}
            100% {{ left: calc(100% - 76px); opacity: 0.15; }}
        }}
        @keyframes roadmapPulse_{track_id} {{
            0%, 100% {{ transform: scale(1); }}
            50%      {{ transform: scale(1.09); }}
        }}
        </style>
        <div style="background:{card_bg};border:1px solid {card_border};border-radius:16px;padding:22px 18px 18px 18px;margin-bottom:8px;">
            <div style="position:relative;display:flex;justify-content:space-between;align-items:flex-start;gap:8px;overflow-x:auto;padding-top:4px;">
                <div style="position:absolute;top:22px;left:10%;right:10%;height:4px;background:{rail_bg};border-radius:999px;z-index:1;overflow:hidden;">
                    <div style="width:{progress_pct:.1f}%;height:100%;background:linear-gradient(90deg,{done_bg},{accent});border-radius:999px;transition:width 0.35s ease;"></div>
                    <div style="position:absolute;top:-2px;width:76px;height:8px;border-radius:999px;
                                background:linear-gradient(90deg,transparent,{glow},#FFFFFF,{accent},transparent);
                                filter:drop-shadow(0 0 8px {glow});
                                animation:travelLight_{track_id} 3.4s linear infinite;"></div>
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
    """Render interactive stage selector + animated moving-light track + problem resolution detail."""
    options = [f"{s.step_num} · {s.short_title}" for s in stages]
    selected_label = st.segmented_control(
        "Inspect pipeline stage",
        options=options,
        default=options[0],
        required=True,
        key=f"{key_prefix}_stage",
    )
    active_idx = options.index(selected_label) if selected_label in options else 0
    stage = stages[active_idx]

    _render_moving_light_track(stages=stages, active_idx=active_idx, track_id=key_prefix)

    left, right = st.columns([1.6, 1], vertical_alignment="top")
    with left:
        with st.container(border=True, height="stretch"):
            st.markdown(f"**Stage {stage.step_num}: {stage.title}**")
            st.markdown(f":blue-badge[Resolving] {stage.problem_resolved}")
            st.write(stage.mechanism)
            st.caption(f"Modules: `{stage.module_ref}`")
    with right:
        with st.container(border=True, height="stretch"):
            st.metric(stage.outcome_label, stage.outcome_value, border=False)
            if not compact:
                st.caption("Before -> After")
            st.code(f"Before: {stage.before_example}\nAfter:  {stage.after_example}", language="text")
