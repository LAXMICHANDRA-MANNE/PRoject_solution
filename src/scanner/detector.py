"""Automated PII scanner combining schema metadata and non-null value sampling."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Tuple

import yaml

from config.settings import PII_RULES_PATH
from src.db.connector import ColumnMetadata, DatabaseConnector
from src.scanner.contextual_ner import score_column_context
from src.scanner.validators import INLINE_PII_PATTERNS, VALIDATOR_REGISTRY, is_luhn_valid


@dataclass
class ColumnScanFinding:
    """Classification output for a single database column."""

    table: str
    column: str
    data_type: str
    tag: str
    confidence: float
    matched_by: str
    sample_count: int
    evidence: List[str] = field(default_factory=list)
    contextual_precision: float = 0.0
    entropy_bits: float = 0.0
    detected_entities: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Complete schema scan summary for a database backend."""

    backend: str
    scanned_at: str
    findings: List[ColumnScanFinding]

    def to_tag_map(self) -> Dict[str, Dict[str, str]]:
        """Return nested {table: {column: tag}} mapping."""
        mapping: Dict[str, Dict[str, str]] = {}
        for item in self.findings:
            mapping.setdefault(item.table, {})[item.column] = item.tag
        return mapping

    def to_dict(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "scanned_at": self.scanned_at,
            "total_columns": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


class PIIScanner:
    """
    Rule-based PII discovery engine driven by config/pii_rules.yaml.

    Evaluates non-null value samples before falling back to column-name heuristics
    so obscured columns (such as loan_applications.col_7) are classified accurately.
    """

    def __init__(self, rules_path: Optional[Path] = None) -> None:
        self.rules_path = rules_path or PII_RULES_PATH
        with self.rules_path.open("r", encoding="utf-8") as handle:
            self.rules = yaml.safe_load(handle)

        sampling_cfg = self.rules.get("sampling", {})
        self.sample_size = int(sampling_cfg.get("sample_size", 200))
        self.min_value_match_ratio = float(sampling_cfg.get("min_value_match_ratio", 0.40))
        self.free_text_min_length = int(sampling_cfg.get("free_text_min_length", 40))
        self.free_text_hit_threshold = float(sampling_cfg.get("free_text_hit_threshold", 0.05))

        self.compiled_tags = self._compile_tag_rules()

    def _compile_tag_rules(self) -> List[Tuple[int, str, Dict[str, Any]]]:
        compiled: List[Tuple[int, str, Dict[str, Any]]] = []
        for tag_name, cfg in self.rules.get("tags", {}).items():
            patterns: List[Pattern[str]] = [
                re.compile(pat) for pat in cfg.get("column_name_patterns", [])
            ]
            compiled.append(
                (
                    int(cfg.get("priority", 0)),
                    tag_name,
                    {
                        "name_patterns": patterns,
                        "value_validators": cfg.get("value_validators", []),
                        "inline_patterns": cfg.get("inline_scrubber_patterns", []),
                    },
                )
            )
        compiled.sort(key=lambda item: item[0], reverse=True)
        return compiled

    def _match_column_name(self, column_name: str) -> Optional[Tuple[str, str]]:
        for _prio, tag_name, cfg in self.compiled_tags:
            for pat in cfg["name_patterns"]:
                if pat.search(column_name):
                    return tag_name, pat.pattern
        return None

    def _match_value_validators(
        self,
        samples: List[Any],
    ) -> Optional[Tuple[str, float, str]]:
        if not samples:
            return None

        str_samples = [str(v).strip() for v in samples if str(v).strip()]
        if not str_samples:
            return None

        best: Optional[Tuple[int, str, float, str]] = None
        for prio, tag_name, cfg in self.compiled_tags:
            validators = cfg["value_validators"]
            if not validators:
                continue
            for v_name in validators:
                fn = VALIDATOR_REGISTRY.get(v_name)
                if fn is None:
                    continue
                hits = sum(1 for val in str_samples if fn(val))
                ratio = hits / len(str_samples)
                if ratio >= self.min_value_match_ratio:
                    candidate = (prio, tag_name, ratio, v_name)
                    if best is None or (candidate[0], candidate[2]) > (best[0], best[2]):
                        best = candidate

        if best is None:
            return None
        return best[1], round(best[2], 3), best[3]

    def _detect_inline_text_pii(self, samples: List[Any]) -> Optional[Tuple[float, List[str]]]:
        if not samples:
            return None
        str_samples = [str(v) for v in samples if v is not None]
        if not str_samples:
            return None

        avg_len = sum(len(s) for s in str_samples) / len(str_samples)
        has_json = any(s.lstrip().startswith("{") and s.rstrip().endswith("}") for s in str_samples)
        if avg_len < self.free_text_min_length and not has_json:
            return None

        hit_rows = 0
        matched_kinds: set[str] = set()
        for text in str_samples:
            row_hit = False
            for kind, pat in INLINE_PII_PATTERNS.items():
                match = pat.search(text)
                if match:
                    if kind == "card_number" and not is_luhn_valid(match.group(0)):
                        continue
                    row_hit = True
                    matched_kinds.add(kind)
            if row_hit:
                hit_rows += 1

        ratio = hit_rows / len(str_samples)
        if ratio >= self.free_text_hit_threshold or (has_json and matched_kinds):
            return round(max(ratio, 0.75 if has_json else ratio), 3), sorted(matched_kinds)
        return None

    def classify_column(
        self,
        connector: DatabaseConnector,
        table: str,
        col: ColumnMetadata,
        sibling_columns: tuple[str, ...] = (),
        preloaded_samples: Optional[List[Any]] = None,
    ) -> ColumnScanFinding:
        """Classify a single column using non-null samples, metadata heuristics, and contextual entity scoring."""
        if preloaded_samples is not None and len(preloaded_samples) >= 5:
            samples = preloaded_samples
        else:
            samples = connector.sample_non_null_values(table, col.name, limit=self.sample_size)
        ctx = score_column_context(
            table=table,
            column=col.name,
            sibling_columns=sibling_columns,
            samples=samples,
        )
        name_match = self._match_column_name(col.name)
        value_match = self._match_value_validators(samples)

        def _make_finding(
            tag: str,
            confidence: float,
            matched_by: str,
            evidence: List[str],
        ) -> ColumnScanFinding:
            return ColumnScanFinding(
                table=table,
                column=col.name,
                data_type=col.data_type,
                tag=tag,
                confidence=confidence,
                matched_by=matched_by,
                sample_count=len(samples),
                evidence=evidence,
                contextual_precision=ctx.precision_score,
                entropy_bits=ctx.entropy_bits,
                detected_entities=ctx.detected_entities,
            )

        # Strong structured value match wins (catches generic names like loan_applications.col_7).
        # Avoid false-positive Aadhaar tagging on explicit bank reference IDs such as rrn.
        if value_match is not None:
            tag_name, ratio, validator_name = value_match
            if (
                validator_name == "indian_aadhaar"
                and name_match is not None
                and name_match[0] == "INTERNAL_REF"
            ):
                value_match = None

        if value_match is not None:
            tag_name, ratio, validator_name = value_match
            confidence = min(0.99, round(0.75 + 0.25 * ratio, 3))
            if name_match and name_match[0] == tag_name:
                confidence = min(0.99, round(confidence + 0.05, 3))
                matched_by = "name+value"
                evidence = [f"validator:{validator_name} ({ratio:.0%})", f"name:{name_match[1]}"]
            else:
                matched_by = "value_sampling"
                evidence = [f"validator:{validator_name} ({ratio:.0%})"]
            return _make_finding(tag_name, confidence, matched_by, evidence)

        # Free-text / JSON columns with embedded PII patterns.
        inline_match = self._detect_inline_text_pii(samples)
        if inline_match is not None:
            ratio, kinds = inline_match
            return _make_finding(
                "TEXT_EMBEDDED_PII",
                min(0.95, max(0.70, ratio)),
                "inline_text_scan",
                [f"embedded:{','.join(kinds)}"],
            )

        # Column name heuristic fallback (balances, names, DOB, public categoricals).
        if name_match is not None:
            tag_name, pattern = name_match
            return _make_finding(
                tag_name,
                0.85,
                "column_name",
                [f"name:{pattern}"],
            )

        # Unrecognized column -> UNKNOWN -> PolicyEngine enforces DENY by default.
        return _make_finding(
            "UNKNOWN",
            0.0,
            "unmatched",
            ["no_rule_matched"],
        )

    def scan_database(self, connector: DatabaseConnector) -> ScanReport:
        """Scan all tables and columns using batched table sampling with sparse-column fallback."""
        schema = connector.get_schema()
        findings: List[ColumnScanFinding] = []
        for table_name, table_meta in sorted(schema.items()):
            siblings = tuple(c.name for c in table_meta.columns)
            batched = connector.sample_table_columns(
                table_name,
                siblings,
                limit=self.sample_size,
            )
            for col in table_meta.columns:
                findings.append(
                    self.classify_column(
                        connector,
                        table_name,
                        col,
                        sibling_columns=siblings,
                        preloaded_samples=batched.get(col.name),
                    )
                )

        return ScanReport(
            backend=connector.backend,
            scanned_at=datetime.now(timezone.utc).isoformat(),
            findings=findings,
        )
