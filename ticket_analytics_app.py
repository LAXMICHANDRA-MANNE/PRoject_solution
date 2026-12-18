"""Standalone support ticket analytics and category prediction demo."""

import json
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

ARTIFACTS = Path(__file__).resolve().parent / "analytics/artifacts"


@st.cache_resource
def load_model():
    return joblib.load(ARTIFACTS / "ticket_category.joblib")


def main():
    st.set_page_config(page_title="50.ms ticket analytics", layout="wide")
    st.title("Support ticket analytics")
    st.caption("50.ms BFSI · Category suggestions from a trained text classifier")
    metrics_file = ARTIFACTS / "ticket_category_metrics.json"
    if not metrics_file.exists() or not (ARTIFACTS / "ticket_category.joblib").exists():
        st.error("Train the model first with python analytics/train_ticket_classifier.py.")
        return
    metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
    a, b, c = st.columns(3)
    a.metric("Held-out accuracy", f"{metrics['accuracy']:.1%}")
    b.metric("Macro F1", f"{metrics['macro_f1']:.3f}")
    c.metric("Held-out tickets", metrics["held_out_rows"])
    st.caption("Results are from the synthetic source CSV. Macro F1 gives each category equal weight.")
    st.subheader("Try a category prediction")
    with st.form("prediction"):
        message = st.text_area("Ticket message", placeholder="My loan application is still pending.")
        submitted = st.form_submit_button("Predict category")
    if submitted:
        if not message.strip():
            st.info("Enter a ticket message first.")
        else:
            model = load_model()
            probabilities = model.predict_proba([message])[0]
            ranked = sorted(zip(model.classes_, probabilities), key=lambda pair: pair[1], reverse=True)
            st.success(f"Suggested category: {ranked[0][0]}")
            st.caption("Scores are model probabilities and may be poorly calibrated.")
            st.dataframe(pd.DataFrame(ranked[:3], columns=["Category", "Score"]), hide_index=True, alt="Three most likely categories")
    st.subheader("Model evaluation")
    scores = pd.DataFrame([
        {"Category": name, "F1": metrics["per_category"][name]["f1-score"]}
        for name in metrics["classes"]
    ]).sort_values("F1", ascending=False)
    st.bar_chart(scores, x="Category", y="F1", alt="Held-out F1 by ticket category")
    with st.expander("Evaluation details"):
        st.write(f"Majority baseline accuracy {metrics['baseline_accuracy']:.1%}")
        st.write(f"Training tickets {metrics['train_rows']}, held-out tickets {metrics['held_out_rows']}")
        st.write("The split keeps identical normalized ticket messages together.")


if __name__ == "__main__":
    main()
