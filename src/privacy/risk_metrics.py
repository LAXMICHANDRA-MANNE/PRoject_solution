"""Equivalence partitioning (k-anonymity), attribute diversity (l-diversity), and re-identification risk."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from src.privacy.generalizer import generalize_value


@dataclass
class PrivacyRiskReport:
    """Summary of k-anonymity equivalence partitioning and l-diversity risk metrics."""

    total_rows: int
    quasi_identifiers: List[str]
    sensitive_column: Optional[str]
    target_k: int
    equivalence_classes: int
    min_k: int
    median_k: float
    avg_k: float
    suppressed_rows: int
    suppression_rate_pct: float
    min_l_diversity: Optional[int]
    avg_entropy_l: Optional[float]
    prosecutor_risk_pct: float
    max_reid_risk_pct: float
    privacy_grade: str
    smallest_classes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _shannon_diversity(values: Sequence[Any]) -> tuple[int, float]:
    clean = [str(v) for v in values if v is not None]
    if not clean:
        return 0, 0.0
    counts = Counter(clean)
    total = len(clean)
    entropy = -sum((c / total) * math.log(c / total) for c in counts.values() if c > 0)
    return len(counts), round(math.exp(entropy), 3)


def evaluate_privacy_risk(
    rows: Sequence[Dict[str, Any]],
    quasi_identifiers: Sequence[str],
    sensitive_column: Optional[str] = None,
    target_k: int = 5,
    generalize_map: Optional[Dict[str, str]] = None,
) -> PrivacyRiskReport:
    """
    Partition rows into equivalence classes over quasi-identifiers and compute
    k-anonymity, l-diversity, entropy diversity, and prosecutor re-identification risk.
    """
    qi_cols = [c for c in quasi_identifiers if c]
    if not rows or not qi_cols:
        return PrivacyRiskReport(
            total_rows=len(rows),
            quasi_identifiers=qi_cols,
            sensitive_column=sensitive_column,
            target_k=target_k,
            equivalence_classes=0,
            min_k=0,
            median_k=0.0,
            avg_k=0.0,
            suppressed_rows=0,
            suppression_rate_pct=0.0,
            min_l_diversity=None,
            avg_entropy_l=None,
            prosecutor_risk_pct=0.0,
            max_reid_risk_pct=0.0,
            privacy_grade="N/A",
        )

    gen_map = generalize_map or {}
    groups: Dict[tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key_parts = []
        for col in qi_cols:
            val = row.get(col)
            if col in gen_map:
                val = generalize_value(val, strategy=gen_map[col])
            key_parts.append(str(val) if val is not None else "<NULL>")
        groups[tuple(key_parts)].append(dict(row))

    sizes = sorted(len(grp) for grp in groups.values())
    total_rows = len(rows)
    num_classes = len(sizes)
    min_k = sizes[0]
    mid = num_classes // 2
    median_k = float(sizes[mid]) if num_classes % 2 == 1 else (sizes[mid - 1] + sizes[mid]) / 2.0
    avg_k = total_rows / num_classes
    suppressed_rows = sum(s for s in sizes if s < target_k)
    suppression_pct = round(100.0 * suppressed_rows / total_rows, 2)

    prosecutor_risk = round(100.0 * (num_classes / total_rows), 2)
    max_reid_risk = round(100.0 / max(1, min_k), 2)

    min_l: Optional[int] = None
    avg_entropy_l: Optional[float] = None
    if sensitive_column:
        l_vals: List[int] = []
        ent_vals: List[float] = []
        for grp in groups.values():
            distinct_cnt, ent_l = _shannon_diversity([r.get(sensitive_column) for r in grp])
            l_vals.append(distinct_cnt)
            ent_vals.append(ent_l)
        min_l = min(l_vals) if l_vals else 0
        avg_entropy_l = round(sum(ent_vals) / len(ent_vals), 3) if ent_vals else 0.0

    # Grade combining k-anonymity compliance & l-diversity
    if min_k >= target_k and (min_l is None or min_l >= 2):
        grade = "A"
    elif suppression_pct <= 10.0 and prosecutor_risk <= 15.0:
        grade = "B"
    elif suppression_pct <= 30.0 and prosecutor_risk <= 35.0:
        grade = "C"
    elif prosecutor_risk <= 60.0:
        grade = "D"
    else:
        grade = "F"

    smallest_classes = []
    for key, grp in sorted(groups.items(), key=lambda kv: len(kv[1]))[:10]:
        entry: Dict[str, Any] = {col: key[idx] for idx, col in enumerate(qi_cols)}
        entry["class_size_k"] = len(grp)
        if sensitive_column:
            l_cnt, ent_l = _shannon_diversity([r.get(sensitive_column) for r in grp])
            entry["distinct_l"] = l_cnt
            entry["entropy_l"] = ent_l
        smallest_classes.append(entry)

    return PrivacyRiskReport(
        total_rows=total_rows,
        quasi_identifiers=qi_cols,
        sensitive_column=sensitive_column,
        target_k=target_k,
        equivalence_classes=num_classes,
        min_k=min_k,
        median_k=round(median_k, 2),
        avg_k=round(avg_k, 2),
        suppressed_rows=suppressed_rows,
        suppression_rate_pct=suppression_pct,
        min_l_diversity=min_l,
        avg_entropy_l=avg_entropy_l,
        prosecutor_risk_pct=prosecutor_risk,
        max_reid_risk_pct=max_reid_risk,
        privacy_grade=grade,
        smallest_classes=smallest_classes,
    )


def apply_equivalence_suppression(
    rows: Sequence[Dict[str, Any]],
    quasi_identifiers: Sequence[str],
    target_k: int = 5,
    generalize_map: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Generalize quasi-identifiers and suppress equivalence classes smaller than target_k."""
    qi_cols = [c for c in quasi_identifiers if c]
    if not rows or not qi_cols:
        return [dict(r) for r in rows]

    gen_map = generalize_map or {}
    transformed: List[Dict[str, Any]] = []
    counts: Dict[tuple[Any, ...], int] = Counter()
    keys: List[tuple[Any, ...]] = []

    for row in rows:
        out = dict(row)
        key_parts = []
        for col in qi_cols:
            val = out.get(col)
            if col in gen_map:
                val = generalize_value(val, strategy=gen_map[col])
                out[col] = val
            key_parts.append(str(val) if val is not None else "<NULL>")
        t_key = tuple(key_parts)
        counts[t_key] += 1
        keys.append(t_key)
        transformed.append(out)

    suppressed_out: List[Dict[str, Any]] = []
    for idx, out in enumerate(transformed):
        if counts[keys[idx]] < target_k:
            for col in qi_cols:
                out[col] = "[SUPPRESSED_K]"
        suppressed_out.append(out)
    return suppressed_out
