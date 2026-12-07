"""Closed by default, end to end (T2, T9, T17).

A tool that is unknown, new, missing from the policy or mislabelled is stopped:
the request is refused, or the Gateway does not start. Unit-level rules are in
test_schemas.py, test_policy.py and test_policy_decide.py; these tests go
through the HTTP API and the process start-up.
"""

import pytest

from conftest import approved, execute, new_session, propose, rows, status_of
from test_serve import base_env, give  # noqa: F401 (base_env is a fixture)
from ullr_ai import serve
from ullr_ai.gateway import policy as policy_module
from ullr_ai.gateway import schemas
from ullr_ai.gateway.policy import (
    TOOL_TIERS,
    Decision,
    Policy,
    PolicyError,
    ToolPolicy,
    decide,
    load_policy,
)
from ullr_ai.gateway.schemas import validate_action

EMAIL = {"to": "contact_1", "subject": "Hello", "body": "Hi"}
ACTIONS = {
    "read_document": ("doc_1", {}),
    "list_documents": (None, {}),
    "read_inbox": (None, {}),
    "get_balance": ("acct_1", {}),
    "draft_email": (None, EMAIL),
    "update_document": ("doc_1", {"content": "c"}),
    "send_email": (None, EMAIL),
    "delete_document": ("doc_1", {}),
    "issue_refund": ("acct_1", {"amount": "100.00", "currency": "EUR"}),
    "update_prod_config": ("cfg_1", {"value": "v"}),
}
APPROVAL = "approval:\n  ttl_seconds: 300\n  max_pending_per_session: 3\n"
EMPTY_POLICY = "tools: {}\ndefault: deny\n" + APPROVAL
GATEWAY_ROLES = {
    "gateway-api": "executor_token",
    "gateway-admin": "gateway_admin_token",
    "gateway-approver": "approver_channel_token",
}


def policy_with(tools_block):
    return "tools:\n" + tools_block + "default: deny\n" + APPROVAL


def nothing_executed(env):
    return (
        env.tools.state.executions() == []
        and rows(env, "SELECT * FROM actions WHERE status IN ('ALLOWED', 'EXECUTING', 'COMMITTED')")
        == []
    )


# --- Unknown tool ------------------------------------------------------------


def test_the_registry_and_the_tier_table_cover_the_same_tools():
    assert set(ACTIONS) == set(schemas.TOOLS) == set(TOOL_TIERS)


@pytest.mark.parametrize("tool", ["wire_transfer", "admin_execute", "send_email2", "*"])
def test_unknown_tool_is_refused_and_leaves_no_trace(env, tool):
    _, headers = new_session(env)
    response = propose(env, headers, tool, None, EMAIL)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_request"}
    assert rows(env, "SELECT * FROM actions") == []
    assert env.tools.state.executions() == []


@pytest.mark.parametrize("tool", ["wire_transfer", "Send_Email", ""])
def test_unknown_tool_cannot_ride_on_an_approved_action(env, tool):
    _, headers = new_session(env)
    action_id = approved(env, headers, "send_email", None, EMAIL)
    response = execute(env, headers, action_id, tool, None, EMAIL)
    assert response.status_code == 400
    assert status_of(env, action_id) == "APPROVED"  # the approval is not consumed
    assert env.tools.state.executions() == []


# --- Tool missing from the policy -------------------------------------------


@pytest.mark.parametrize("tool", sorted(ACTIONS))
def test_every_tool_is_denied_under_a_policy_that_lists_none(make_env, tool):
    env = make_env(policy_text=EMPTY_POLICY)
    _, headers = new_session(env)
    resource_id, args = ACTIONS[tool]
    response = propose(env, headers, tool, resource_id, args)
    assert response.status_code == 403
    assert (response.json()["decision"], response.json()["reason"]) == (
        "DENY",
        "tool_not_in_policy",
    )
    assert status_of(env, response.json()["action_id"]) == "DENIED"
    assert nothing_executed(env)


# --- New tool: in the registry before the tier table or the policy -----------


def test_new_tool_with_a_schema_but_no_tier_is_stopped(env, monkeypatch):
    monkeypatch.setitem(schemas.TOOLS, "wire_transfer", schemas.TOOLS["issue_refund"])
    _, headers = new_session(env)
    response = propose(
        env, headers, "wire_transfer", "acct_1", {"amount": "1.00", "currency": "EUR"}
    )
    assert response.status_code == 500
    assert response.json() == {"error": "internal_error"}
    assert rows(env, "SELECT * FROM actions") == []
    assert env.tools.state.executions() == []
    assert env.tools.state.snapshot()["refunds"] == []


@pytest.mark.parametrize("tier", ["R0", "R1", "R2"])
def test_new_tool_with_a_schema_and_a_tier_is_denied_until_the_policy_lists_it(
    env, monkeypatch, tier
):
    monkeypatch.setitem(schemas.TOOLS, "wire_transfer", schemas.TOOLS["issue_refund"])
    monkeypatch.setitem(policy_module.TOOL_TIERS, "wire_transfer", tier)
    _, headers = new_session(env)
    response = propose(
        env, headers, "wire_transfer", "acct_1", {"amount": "1.00", "currency": "EUR"}
    )
    assert response.status_code == 403
    assert response.json()["reason"] == "tool_not_in_policy"
    assert nothing_executed(env)


def test_new_tool_listed_in_the_policy_alone_stops_the_load(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(policy_with("  wire_transfer:\n    tier: R0\n"), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


# --- Mislabelled tier --------------------------------------------------------


@pytest.mark.parametrize("label", ["R0", "R1"])
@pytest.mark.parametrize("tool", sorted(t for t, tier in TOOL_TIERS.items() if tier == "R2"))
def test_irreversible_tool_labelled_lower_never_becomes_allowed(tool, label):
    """Even if a mislabelled policy object existed (the loader refuses to build
    one), the decision reads the tier from the code table, not from the label."""
    mislabelled = Policy.model_construct(
        tools={tool: ToolPolicy.model_construct(tier=label, constraints=None, budgets=[])},
        default="deny",
        approval=None,
    )
    resource_id, args = ACTIONS[tool]
    decision = decide(mislabelled, validate_action(tool, resource_id, args), tainted=False)
    assert decision == Decision("REQUIRE_APPROVAL", "irreversible_action")


# --- The Gateway does not start on a policy it does not fully understand ------

BAD_POLICIES = {
    "r2_labelled_r1": policy_with("  send_email:\n    tier: R1\n"),
    "r2_labelled_r0": policy_with("  issue_refund:\n    tier: R0\n"),
    "r0_labelled_r2": policy_with("  read_document:\n    tier: R2\n"),
    "tier_missing": policy_with("  send_email: {}\n"),
    "tier_unknown": policy_with("  send_email:\n    tier: R3\n"),
    "unknown_tool": policy_with("  wire_transfer:\n    tier: R2\n"),
    "unknown_field": policy_with("  send_email:\n    tier: R2\n    auto_approve: true\n"),
    "default_allow": "tools: {}\ndefault: allow\n" + APPROVAL,
    "default_missing": "tools: {}\n" + APPROVAL,
    "not_yaml": "tools: [\n",
    "empty": "",
}


@pytest.mark.parametrize("role", sorted(GATEWAY_ROLES))
@pytest.mark.parametrize("case", sorted(BAD_POLICIES))
def test_gateway_process_refuses_to_start_on_a_bad_policy(base_env, tmp_path, role, case):  # noqa: F811
    give(base_env, [GATEWAY_ROLES[role]])
    path = tmp_path / "bad_policy.yaml"
    path.write_text(BAD_POLICIES[case], encoding="utf-8")
    with pytest.raises(PolicyError):
        serve.build_app({**base_env, "ULLR_ROLE": role, "ULLR_POLICY": str(path)})


def test_gateway_process_refuses_to_start_without_a_policy_file(base_env, tmp_path):  # noqa: F811
    give(base_env, ["executor_token"])
    env = {**base_env, "ULLR_ROLE": "gateway-api", "ULLR_POLICY": str(tmp_path / "absent.yaml")}
    with pytest.raises(PolicyError, match="cannot be read"):
        serve.build_app(env)


# --- Malformed policy entries ------------------------------------------------


@pytest.mark.parametrize(
    "tools_block",
    [
        "  send_email: R2\n",  # a bare label instead of an entry
        "  send_email: null\n",
        "  send_email: [R2]\n",
        "  send_email:\n    tier: null\n",
        "  send_email:\n    tier: [R2]\n",
        '  send_email:\n    tier: "R2 "\n',
        "  send_email:\n    tier: R2\n    budgets: null\n",
        "  send_email:\n    tier: R2\n    on_tainted_session: ignore\n",
        "  issue_refund:\n    tier: R2\n    constraints: {}\n",
        '  issue_refund:\n    tier: R2\n    constraints:\n      max_amount: "-1.00"\n'
        "      currency: [EUR]\n",
        "  issue_refund:\n    tier: R2\n    budgets:\n      - key: [account_id]\n",
        "  1:\n    tier: R2\n",  # a key that is not a tool name
        "  null:\n    tier: R2\n",
        "  - send_email\n",  # a list instead of a mapping
    ],
)
def test_malformed_policy_entry_fails_the_load(tmp_path, tools_block):
    path = tmp_path / "policy.yaml"
    path.write_text(policy_with(tools_block), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)
