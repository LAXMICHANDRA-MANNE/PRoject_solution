"""Admin Identity, Organizational Hierarchy & RBAC Policy Manager."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.policy.registry import SUPPORTED_ACTIONS
from ui.shared import (
    api_request,
    fetch_policies,
    get_current_authenticated_user,
    get_embedded_stores,
)

user = get_current_authenticated_user()
if user is None:
    st.stop()

if user.role != "Admin":
    st.error("Admin role required to manage users, hierarchy, and RBAC rules.", title="Access denied")
    st.stop()

st.caption(
    "Only Admin accounts can provision employees, define reporting hierarchies, "
    "revoke access, and govern RBAC masking & generalization rules."
)

use_api = bool(st.session_state.get("use_api", False))
api_url = st.session_state.get("api_url", "")
token = st.session_state.get("auth_token", "")


def _load_hierarchy() -> list[dict]:
    if use_api:
        return api_request(api_url, token, "GET", "/admin/hierarchy")["tree"]
    return get_embedded_stores()["user_store"].get_hierarchy_tree()


policies_data = fetch_policies()
available_roles = sorted(policies_data["roles"].keys())
tree_rows = _load_hierarchy()
tree_df = pd.DataFrame(tree_rows)

tab_tree, tab_create, tab_manage, tab_rbac = st.tabs(
    ["Organizational hierarchy", "Create employee", "Manage & revoke access", "RBAC policy rules"]
)

with tab_tree:
    st.subheader("Employee access & reporting hierarchy")
    if not tree_df.empty:
        st.dataframe(
            tree_df,
            hide_index=True,
            alt="Organizational employee hierarchy with manager links and clearance levels",
        )
        # ECharts tree diagram of reporting structure
        by_mgr: dict[str, list[dict]] = {}
        for r in tree_rows:
            by_mgr.setdefault(r["manager_username"], []).append(r)

        def _build_node(node_row: dict) -> dict:
            children = [
                _build_node(ch) for ch in by_mgr.get(node_row["username"], [])
            ]
            return {
                "name": f"{node_row['username']} ({node_row['role']})",
                "children": children,
            }

        roots = [_build_node(r) for r in by_mgr.get("ROOT", [])]
        if roots:
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "item"},
                    "series": [
                        {
                            "type": "tree",
                            "data": roots if len(roots) == 1 else [{"name": "Saffron Bank", "children": roots}],
                            "top": "8%",
                            "left": "12%",
                            "bottom": "8%",
                            "right": "22%",
                            "symbolSize": 10,
                            "expandAndCollapse": True,
                            "initialTreeDepth": 4,
                        }
                    ],
                },
                height=320,
                alt="Organizational hierarchy tree of authenticated employees and roles",
            )

with tab_create:
    st.subheader("Provision new employee / data-accessing user")
    existing_usernames = [r["username"] for r in tree_rows]
    with st.form("admin_create_user_form"):
        c1, c2 = st.columns(2)
        new_uname = c1.text_input("Username", placeholder="e.g. analyst_meera")
        new_dname = c2.text_input("Full name", placeholder="e.g. Meera Iyer")
        c3, c4 = st.columns(2)
        new_email = c3.text_input("Corporate email", placeholder="meera@saffronbank.in")
        new_pw = c4.text_input("Initial password (min 8 chars)", type="password")
        c5, c6, c7 = st.columns(3)
        new_role = c5.selectbox("RBAC role", options=available_roles)
        new_dept = c6.text_input("Department", value="Risk & Analytics")
        new_mgr = c7.selectbox("Reports to (manager)", options=["(None - Root)", *existing_usernames])
        c8, c9 = st.columns([1, 2])
        new_clr = c8.slider("Clearance level", min_value=1, max_value=5, value=1)
        new_purpose = c9.text_input("Authorized purpose scope", value="Scoped BFSI Data Access")
        submitted = st.form_submit_button("Create employee account", type="primary")

    if submitted:
        mgr_val = None if new_mgr == "(None - Root)" else new_mgr
        try:
            if use_api:
                api_request(
                    api_url,
                    token,
                    "POST",
                    "/admin/users",
                    json={
                        "username": new_uname,
                        "display_name": new_dname,
                        "email": new_email,
                        "password": new_pw,
                        "role": new_role,
                        "department": new_dept,
                        "manager_username": mgr_val,
                        "clearance_level": int(new_clr),
                        "purpose_scope": new_purpose,
                    },
                )
            else:
                get_embedded_stores()["user_store"].create_user(
                    username=new_uname,
                    display_name=new_dname,
                    email=new_email,
                    password=new_pw,
                    role=new_role,
                    department=new_dept,
                    manager_username=mgr_val,
                    clearance_level=int(new_clr),
                    purpose_scope=new_purpose,
                    created_by=user.username,
                )
            st.success(f"Provisioned employee `{new_uname}` under role **{new_role}**.")
            st.rerun()
        except Exception as exc:
            st.error(f"Could not create user: {exc}", title="Provisioning error")

with tab_manage:
    st.subheader("Modify employee role, hierarchy, or active status")
    target_u = st.selectbox("Select employee", options=[r["username"] for r in tree_rows], key="iam_edit_u")
    current_row = next((r for r in tree_rows if r["username"] == target_u), None)
    if current_row:
        with st.form("admin_update_user_form"):
            u1, u2, u3 = st.columns(3)
            upd_role = u1.selectbox(
                "Role",
                options=available_roles,
                index=available_roles.index(current_row["role"]) if current_row["role"] in available_roles else 0,
            )
            upd_dept = u2.text_input("Department", value=current_row["department"])
            upd_active = u3.checkbox("Account active", value=bool(current_row["is_active"]))
            upd_clr = st.slider("Clearance level", 1, 5, int(current_row["clearance_level"]))
            upd_btn = st.form_submit_button("Save employee updates", type="primary")
        if upd_btn:
            try:
                if use_api:
                    api_request(
                        api_url,
                        token,
                        "PATCH",
                        f"/admin/users/{target_u}",
                        json={
                            "role": upd_role,
                            "department": upd_dept,
                            "is_active": upd_active,
                            "clearance_level": int(upd_clr),
                        },
                    )
                else:
                    get_embedded_stores()["user_store"].update_user(
                        target_u,
                        role=upd_role,
                        department=upd_dept,
                        is_active=upd_active,
                        clearance_level=int(upd_clr),
                    )
                st.success(f"Updated employee `{target_u}`.")
                st.rerun()
            except Exception as exc:
                st.error(f"Update failed: {exc}")

with tab_rbac:
    st.subheader("Admin RBAC & generalization rule editor")
    edit_role = st.selectbox("Role to edit or create", options=[*available_roles, "+ New Role"], key="rbac_role_sel")
    if edit_role == "+ New Role":
        role_name_input = st.text_input("New role name", placeholder="e.g. Auditor", key="rbac_new_name")
        base_cfg = policies_data["roles"]["Analyst"]
    else:
        role_name_input = edit_role
        base_cfg = policies_data["roles"][edit_role]

    all_tags = sorted(policies_data["roles"]["Admin"]["policies"].keys())
    actions_sorted = sorted(SUPPORTED_ACTIONS)
    with st.form("rbac_policy_form"):
        desc = st.text_input("Role description", value=base_cfg.get("description", ""))
        allow_filt = st.checkbox(
            "Allow WHERE/ORDER BY filters on masked columns",
            value=bool(base_cfg.get("allow_filter_on_masked", False)),
        )
        new_pol_map: dict[str, str] = {}
        cols = st.columns(3)
        for idx, tag in enumerate(all_tags):
            cur_act = base_cfg.get("policies", {}).get(tag, "DENY")
            act_idx = actions_sorted.index(cur_act) if cur_act in actions_sorted else 0
            new_pol_map[tag] = cols[idx % 3].selectbox(
                tag, options=actions_sorted, index=act_idx, key=f"rbac_tag_{tag}"
            )
        save_pol = st.form_submit_button("Save RBAC policy rules", type="primary")

    if save_pol and role_name_input.strip():
        try:
            if use_api:
                api_request(
                    api_url,
                    token,
                    "PUT",
                    "/admin/policies/role",
                    json={
                        "role_name": role_name_input.strip(),
                        "description": desc,
                        "allow_filter_on_masked": allow_filt,
                        "allow_unknown_columns": False,
                        "policies": new_pol_map,
                    },
                )
            else:
                get_embedded_stores()["policy_engine"].upsert_role_policy(
                    role_name_input.strip(),
                    description=desc,
                    policies=new_pol_map,
                    allow_filter_on_masked=allow_filt,
                )
            st.success(f"Saved RBAC masking policy for role **{role_name_input.strip()}**.")
            st.rerun()
        except Exception as exc:
            st.error(f"Could not save policy: {exc}")
