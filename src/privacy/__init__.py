"""Privacy preservation algorithms: hierarchical generalization, equivalence partitioning, and diversity metrics."""

from src.privacy.generalizer import build_generalize_sql, generalize_value
from src.privacy.risk_metrics import PrivacyRiskReport, apply_equivalence_suppression, evaluate_privacy_risk

__all__ = [
    "PrivacyRiskReport",
    "apply_equivalence_suppression",
    "build_generalize_sql",
    "evaluate_privacy_risk",
    "generalize_value",
]
