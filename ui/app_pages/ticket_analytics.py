"""Support ticket analytics workspace: predictions, trends, masked triage, evaluation, and exports."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ui.shared import (
    fetch_recent_tickets_ui,
    fetch_ticket_evaluation_ui,
    fetch_ticket_report_ui,
    fetch_ticket_trends_ui,
    get_current_authenticated_user,
    predict_ticket_category_ui,
    render_target_db_selector,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

st.caption(
    "TF-IDF + Logistic Regression category predictions with inline PII scrubbing, "
    "RBAC-protected trend summaries, masked triage, and downloadable reports."
)

selected_conn_id = render_target_db_selector("tkt_target_connection")

tab_view = st.segmented_control(
    "Ticket analytics section",
    options=["Category predictor", "Trends & reporting", "Masked triage", "Model evaluation"],
    default="Category predictor",
    required=True,
    key="tkt_section_tab",
)

if tab_view == "Category predictor":
    with st.container(border=True):
        st.subheader("Predict ticket category (PII-scrubbed)", icon=":material/psychology:")
        preset_msg = st.selectbox(
            "Sample customer messages",
            options=[
                "(Custom message)",
                "My loan application is still pending, please call 9876543210.",
                "I lost my debit card 4111-2222-3333-1111 during travel and need to block it.",
                "My UPI payment failed but money was debited from my account.",
                "Please update my PAN ABCDE1234F for TDS verification.",
            ],
            key="tkt_sample_msg",
        )
        default_text = "" if preset_msg == "(Custom message)" else preset_msg
        with st.form("tkt_predict_form"):
            ticket_msg = st.text_area(
                "Support ticket message",
                value=default_text,
                placeholder="Enter a customer support message to classify...",
                height=110,
                key="tkt_input_msg",
            )
            top_k = st.slider("Top category suggestions", min_value=1, max_value=5, value=3, key="tkt_top_k")
            submit_pred = st.form_submit_button("Predict category", type="primary", icon=":material/auto_awesome:")

        if submit_pred:
            if not ticket_msg.strip():
                st.info("Enter a ticket message first.")
            else:
                try:
                    pred = predict_ticket_category_ui(ticket_msg, top_k=top_k)
                    st.success(
                        f"Suggested category: **{pred['suggested_category']}** (confidence {pred['confidence']:.1%})",
                        icon=":material/check_circle:",
                    )
                    c1, c2 = st.columns([1.2, 1])
                    with c1:
                        scores_df = pd.DataFrame(pred["top_k"])
                        st.dataframe(
                            scores_df,
                            hide_index=True,
                            alt="Top ranked category probability scores from ticket classifier",
                        )
                    with c2:
                        st.markdown("**PII-scrubbed message preview**")
                        st.code(pred["scrubbed_text"], language="text")
                        st.caption(
                            "Scores come from a synthetic training dataset and may be poorly calibrated."
                        )
                except Exception as exc:
                    st.error(f"Prediction failed: {exc}", title="Ticket classifier error")

elif tab_view == "Trends & reporting":
    f1, f2, f3, f4 = st.columns(4)
    bucket = f1.segmented_control(
        "Time bucket",
        options=["month", "week", "day"],
        default="month",
        required=True,
        key="tkt_trend_bucket",
    )
    channel_filter = f2.selectbox(
        "Channel",
        options=["All", "App Chat", "Email", "Phone", "Web Form", "Social Media", "Branch"],
        key="tkt_trend_channel",
    )
    priority_filter = f3.selectbox(
        "Priority",
        options=["All", "HIGH", "MEDIUM", "LOW"],
        key="tkt_trend_priority",
    )
    status_filter = f4.selectbox(
        "Status",
        options=["All", "OPEN", "IN PROGRESS", "RESOLVED", "CLOSED"],
        key="tkt_trend_status",
    )

    trends = fetch_ticket_trends_ui(
        channel=None if channel_filter == "All" else channel_filter,
        priority=None if priority_filter == "All" else priority_filter,
        status=None if status_filter == "All" else status_filter,
        bucket=bucket,
        connection_id=selected_conn_id,
    )

    res_hours = trends["resolution_time_hours"]
    with st.grid(4):
        st.metric("Filtered tickets", f"{trends['total_tickets']:,}", border=True, height="stretch")
        st.metric("Open / In progress", f"{trends['open_or_in_progress_count']:,}", border=True, height="stretch")
        st.metric("Resolution rate", f"{trends['resolution_rate_pct']:.1f}%", border=True, height="stretch")
        med_txt = f"{res_hours['median_hours']:.1f}h" if res_hours["median_hours"] is not None else "N/A"
        p90_txt = f"P90 {res_hours['p90_hours']:.1f}h" if res_hours["p90_hours"] is not None else "No closed rows"
        st.metric("Median resolution", med_txt, delta=p90_txt, border=True, height="stretch")

    ch1, ch2 = st.columns(2)
    with ch1:
        with st.container(border=True):
            st.markdown("**Volume over time**")
            ts_df = pd.DataFrame(trends["time_series"])
            if ts_df.empty:
                st.info("No tickets match the selected filters.")
            else:
                st.echarts_chart(
                    {
                        "legend": {},
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": ts_df},
                        "xAxis": {"type": "category"},
                        "yAxis": {"type": "value"},
                        "series": [
                            {"type": "line", "name": "Total", "smooth": True, "encode": {"x": "period", "y": "total"}},
                            {"type": "bar", "name": "Open / In progress", "encode": {"x": "period", "y": "open_or_in_progress"}},
                        ],
                    },
                    height=270,
                    alt="Support ticket volume and open backlog over time",
                )
    with ch2:
        with st.container(border=True):
            st.markdown("**Top categories**")
            cat_df = pd.DataFrame(trends["by_category"][:10])
            if cat_df.empty:
                st.info("No categories to display.")
            else:
                st.echarts_chart(
                    {
                        "tooltip": {"trigger": "axis"},
                        "dataset": {"source": cat_df},
                        "xAxis": {"type": "value"},
                        "yAxis": {"type": "category", "inverse": True},
                        "series": [{"type": "bar", "encode": {"x": "count", "y": "name"}}],
                    },
                    height=270,
                    alt="Top 10 support ticket categories by volume",
                )

    with st.container(border=True):
        st.markdown("**Download executive ticket report**")
        st.caption("Generates an RBAC-scoped summary combining trends, model metrics, and sample triage.")
        rep_bundle = fetch_ticket_report_ui(
            channel=None if channel_filter == "All" else channel_filter,
            priority=None if priority_filter == "All" else priority_filter,
            status=None if status_filter == "All" else status_filter,
            bucket=bucket,
            connection_id=selected_conn_id,
        )
        dl1, dl2 = st.columns(2)
        dl1.download_button(
            "Download Markdown report",
            data=rep_bundle["markdown"],
            file_name="support_ticket_report.md",
            mime="text/markdown",
            icon=":material/download:",
            width="stretch",
        )
        dl2.download_button(
            "Download CSV summary",
            data=rep_bundle["csv"],
            file_name="support_ticket_report.csv",
            mime="text/csv",
            icon=":material/table_chart:",
            width="stretch",
        )

elif tab_view == "Masked triage":
    t_col1, t_col2 = st.columns([2, 1])
    t_status = t_col1.segmented_control(
        "Ticket status filter",
        options=["All", "OPEN", "IN PROGRESS", "RESOLVED", "CLOSED"],
        default="OPEN",
        required=True,
        key="tkt_triage_status",
    )
    t_limit = t_col2.number_input("Rows", min_value=5, max_value=50, value=15, step=5, key="tkt_triage_limit")

    triage = fetch_recent_tickets_ui(
        limit=int(t_limit),
        status=None if t_status == "All" else t_status,
        connection_id=selected_conn_id,
    )
    with st.grid(3):
        st.metric("Masked tickets loaded", triage["count"], border=True, height="stretch")
        agree = triage["category_agreement_rate"]
        st.metric("Classifier agreement", f"{agree:.1%}" if agree is not None else "N/A", border=True, height="stretch")
        st.metric("Active RBAC view", triage["role"], border=True, height="stretch")

    if triage["tickets"]:
        t_df = pd.DataFrame(triage["tickets"])[
            [
                "ticket_id",
                "customer_id",
                "channel",
                "priority",
                "status",
                "actual_category",
                "predicted_category",
                "prediction_confidence",
                "sentiment",
                "urgency_score",
                "ticket_text",
            ]
        ]
        st.dataframe(
            t_df,
            hide_index=True,
            alt="RBAC-masked support tickets enriched with predicted category and PII-scrubbed sentiment",
        )
    else:
        st.info("No tickets found for the selected filter.")

else:
    eval_data = fetch_ticket_evaluation_ui(include_confusion_matrix=False)
    with st.grid(4):
        st.metric("Held-out accuracy", f"{eval_data['accuracy']:.1%}", delta=f"+{eval_data['accuracy_lift']:.1%} vs baseline", border=True, height="stretch")
        st.metric("Macro F1", f"{eval_data['macro_f1']:.3f}", delta=f"Baseline {eval_data['baseline_macro_f1']:.3f}", border=True, height="stretch")
        st.metric("Held-out rows", f"{eval_data['held_out_rows']:,}", delta=f"Train {eval_data['train_rows']:,}", border=True, height="stretch")
        st.metric("Categories", eval_data["classes_count"], border=True, height="stretch")

    per_cat_df = pd.DataFrame(eval_data["per_category"]).sort_values("support", ascending=False)
    st.echarts_chart(
        {
            "tooltip": {"trigger": "axis"},
            "dataset": {"source": per_cat_df},
            "xAxis": {"type": "category", "axisLabel": {"rotate": 35}},
            "yAxis": {"type": "value", "max": 1.05},
            "series": [{"type": "bar", "name": "F1 score", "encode": {"x": "category", "y": "f1_score"}}],
        },
        height=300,
        alt="Held-out F1 score across all 17 support ticket categories",
    )
    st.dataframe(
        per_cat_df,
        hide_index=True,
        alt="Per-category precision, recall, F1 score, and held-out support counts",
    )
    st.caption(
        f"Split: {eval_data['split']} · Extra weighted examples: {eval_data['training_examples_added']}"
    )

    ood = eval_data.get("independent_ood_eval")
    cv = eval_data.get("cv_5fold")
    if ood or cv:
        st.subheader("Real-world generalization & error analysis")
        st.info(
            "Held-out 100.0% comes from the 3,000-row synthetic banking dataset whose templates share regular phrasing. "
            "To measure realistic generalization on unseen customer wording (Hinglish, typos, multi-intent complaints), "
            "the classifier is evaluated separately on 85 completely independent banking conversations never seen during training.",
            title="Generalization & evaluation transparency",
            icon=":material/analytics:",
        )
        with st.grid(4):
            if ood:
                st.metric("Unseen OOD accuracy", f"{ood['accuracy']:.1%}", delta=f"{ood['samples']} unseen chats", border=True, height="stretch")
                st.metric("Unseen OOD macro F1", f"{ood['macro_f1']:.3f}", delta=f"Errors: {ood['error_count']} / {ood['samples']}", border=True, height="stretch")
            if cv:
                st.metric("5-fold group CV mean", f"{cv['accuracy_mean']:.1%}", delta=f"Min fold {cv['accuracy_min']:.1%}", border=True, height="stretch")
                st.metric("5-fold CV macro F1", f"{cv['macro_f1_mean']:.3f}", border=True, height="stretch")

        if ood and ood.get("per_category"):
            st.dataframe(
                pd.DataFrame(ood["per_category"]),
                hide_index=True,
                alt="Per-category accuracy across 85 independent unseen banking conversations",
            )
        if ood and ood.get("misclassified"):
            with st.expander(f"Inspect {len(ood['misclassified'])} unseen edge-case misclassifications", icon=":material/troubleshoot:"):
                st.dataframe(
                    pd.DataFrame(ood["misclassified"]),
                    hide_index=True,
                    alt="Independent unseen messages where the classifier erred alongside confidence scores",
                )
