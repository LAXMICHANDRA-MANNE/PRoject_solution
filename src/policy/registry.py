"""Role-based masking policy loader, manual tag override store, runtime RBAC editor, and Deny-by-Default resolver."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from config.settings import MASKING_POLICY_PATH, ROLE_POLICIES_PATH, TAG_OVERRIDES_PATH

SUPPORTED_ACTIONS = {"RAW", "PARTIAL", "HASH", "GENERALIZE", "REDACT", "SCRUB_TEXT", "DENY"}


@dataclass(frozen=True)
class MaskingDecision:
    """Resolved masking directive for a (role, table, column) lookup."""

    table: str
    column: str
    tag: str
    action: str
    source: str
    partial_spec: Optional[Dict[str, Any]] = None
    generalize_spec: Optional[Dict[str, Any]] = None
    redact_label: str = "[REDACTED]"


class PolicyEngine:
    """
    Resolves column sensitivity tags and RBAC masking actions from YAML policy
    plus Admin-persisted role overrides.

    Enforces Deny-by-Default whenever a column has no known classification or
    an unrecognized tag.
    """

    def __init__(
        self,
        policy_path: Optional[Path] = None,
        overrides_path: Optional[Path] = None,
        role_policies_path: Optional[Path] = None,
    ) -> None:
        self.policy_path = policy_path or MASKING_POLICY_PATH
        self.overrides_path = overrides_path or TAG_OVERRIDES_PATH
        self.role_policies_path = role_policies_path or ROLE_POLICIES_PATH
        self.policy: Dict[str, Any] = {}
        self.tag_map: Dict[str, Dict[str, str]] = {}
        self.manual_overrides: Dict[str, Dict[str, str]] = {}
        self.custom_roles: Dict[str, Dict[str, Any]] = {}
        self.reload()

    def reload(self) -> None:
        """Load YAML masking policy, persisted manual tag overrides, and Admin role overrides."""
        with self.policy_path.open("r", encoding="utf-8") as handle:
            self.policy = yaml.safe_load(handle)

        self.default_action = str(self.policy.get("default_action", "DENY")).upper()
        self.unknown_tag = str(self.policy.get("unknown_tag", "UNKNOWN"))
        self.redaction_labels = self.policy.get("redaction_labels", {})
        self.partial_formats = self.policy.get("partial_formats", {})
        self.generalize_rules = self.policy.get("generalize_rules", {})
        self.roles: Dict[str, Dict[str, Any]] = dict(self.policy.get("roles", {}))

        if self.role_policies_path.exists():
            with self.role_policies_path.open("r", encoding="utf-8") as handle:
                self.custom_roles = json.load(handle)
            for role_name, role_cfg in self.custom_roles.items():
                self.roles[role_name] = role_cfg
        else:
            self.custom_roles = {}

        if self.overrides_path.exists():
            with self.overrides_path.open("r", encoding="utf-8") as handle:
                self.manual_overrides = json.load(handle)
        else:
            self.manual_overrides = {}

    def load_scan_tags(self, tag_map: Dict[str, Dict[str, str]]) -> None:
        """Register automated scanner tags (case-normalized lookup keys)."""
        normalized: Dict[str, Dict[str, str]] = {}
        for table, cols in tag_map.items():
            t_key = table.lower()
            normalized[t_key] = {col.lower(): tag for col, tag in cols.items()}
        self.tag_map = normalized

    def set_tag_override(self, table: str, column: str, tag: str) -> None:
        """Persist a manual sensitivity tag override for a table column."""
        t_key = table.lower()
        c_key = column.lower()
        self.manual_overrides.setdefault(t_key, {})[c_key] = tag
        self.overrides_path.parent.mkdir(parents=True, exist_ok=True)
        with self.overrides_path.open("w", encoding="utf-8") as handle:
            json.dump(self.manual_overrides, handle, indent=2, sort_keys=True)

    def clear_tag_override(self, table: str, column: str) -> bool:
        """Remove a previously saved manual override."""
        t_key = table.lower()
        c_key = column.lower()
        if t_key in self.manual_overrides and c_key in self.manual_overrides[t_key]:
            del self.manual_overrides[t_key][c_key]
            if not self.manual_overrides[t_key]:
                del self.manual_overrides[t_key]
            with self.overrides_path.open("w", encoding="utf-8") as handle:
                json.dump(self.manual_overrides, handle, indent=2, sort_keys=True)
            return True
        return False

    def upsert_role_policy(
        self,
        role_name: str,
        *,
        description: str,
        policies: Dict[str, str],
        allow_filter_on_masked: bool = False,
        allow_unknown_columns: bool = False,
    ) -> Dict[str, Any]:
        """Admin-only creation or update of a role's masking policy rules."""
        clean_role = role_name.strip()
        if not clean_role:
            raise ValueError("Role name cannot be empty.")
        normalized_policies: Dict[str, str] = {}
        for tag, act in policies.items():
            upper_act = str(act).strip().upper()
            if upper_act not in SUPPORTED_ACTIONS:
                raise ValueError(f"Unsupported masking action '{act}' for tag '{tag}'.")
            normalized_policies[tag] = upper_act

        cfg = {
            "description": description.strip() or f"Custom RBAC role {clean_role}",
            "allow_filter_on_masked": bool(allow_filter_on_masked),
            "allow_unknown_columns": bool(allow_unknown_columns),
            "policies": normalized_policies,
        }
        self.custom_roles[clean_role] = cfg
        self.roles[clean_role] = cfg
        self.role_policies_path.parent.mkdir(parents=True, exist_ok=True)
        with self.role_policies_path.open("w", encoding="utf-8") as handle:
            json.dump(self.custom_roles, handle, indent=2, sort_keys=True)
        return cfg

    def list_roles(self) -> List[str]:
        return list(self.roles.keys())

    def allow_filter_on_masked(self, role: str) -> bool:
        role_cfg = self.roles.get(role)
        if not role_cfg:
            return False
        return bool(role_cfg.get("allow_filter_on_masked", False))

    def resolve_column_tag(self, table: str, column: str) -> tuple[str, str]:
        """Return (tag, resolution_source) checking manual overrides before scanner tags."""
        t_key = table.lower()
        c_key = column.lower()
        if t_key in self.manual_overrides and c_key in self.manual_overrides[t_key]:
            return self.manual_overrides[t_key][c_key], "manual_override"
        if t_key in self.tag_map and c_key in self.tag_map[t_key]:
            return self.tag_map[t_key][c_key], "scanner"
        return self.unknown_tag, "default_unknown"

    def resolve_column_action(self, role: str, table: str, column: str) -> MaskingDecision:
        """Resolve the masking directive for (role, table, column)."""
        tag, source = self.resolve_column_tag(table, column)
        role_cfg = self.roles.get(role)
        if not role_cfg:
            return MaskingDecision(
                table=table,
                column=column,
                tag=tag,
                action=self.default_action,
                source="unknown_role",
                redact_label=self.redaction_labels.get("DENY", "[DENIED_BY_POLICY]"),
            )

        role_policies = role_cfg.get("policies", {})
        action = str(role_policies.get(tag, self.default_action)).upper()

        if action == "REDACT" and tag == "FINANCIAL_CONFIDENTIAL":
            label = self.redaction_labels.get("FINANCIAL_REDACT", "[RESTRICTED]")
        elif action == "DENY":
            label = self.redaction_labels.get("DENY", "[DENIED_BY_POLICY]")
        else:
            label = self.redaction_labels.get("REDACT", "[REDACTED]")

        return MaskingDecision(
            table=table,
            column=column,
            tag=tag,
            action=action,
            source=source,
            partial_spec=self.partial_formats.get(tag) if action == "PARTIAL" else None,
            generalize_spec=self.generalize_rules.get(tag) if action == "GENERALIZE" else None,
            redact_label=label,
        )
