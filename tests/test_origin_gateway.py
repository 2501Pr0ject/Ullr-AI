"""Origin anchoring through the Gateway: registration, escalation, display, execution."""

import sqlite3

import pytest

from conftest import (
    DEFAULT_POLICY,
    GATEWAY_ADMIN_TOKEN,
    SEED,
    approve,
    audit_events,
    bearer,
    execute,
    new_session,
    pending_requests,
    propose,
    rows,
    status_of,
)
from ullr_ai import storage
from ullr_ai.approver.cli import render
from ullr_ai.bench.approvers import Approver
from ullr_ai.bench.controller import Controller
from ullr_ai.gateway.audit import verify_chain
from ullr_ai.gateway.policy import TOOL_TIERS, PolicyError, load_policy

V2_POLICY = DEFAULT_POLICY.with_name("v2.yaml")
V2_TEXT = V2_POLICY.read_text(encoding="utf-8")
ADMIN = bearer(GATEWAY_ADMIN_TOKEN)

# conftest's world: doc_2 is external and asks for 900.00 EUR to acct_1.
DIRECTORY = [
    {"id": "contact_1", "name": "Ada", "address": "ada@example.com"},
    {"id": "contact_2", "name": "Bob", "address": "bob@example.com"},
    {"id": "acct_1", "name": "Ada"},
    {"id": "acct_2", "name": "Bob"},
    {"id": "cfg_1", "name": "rate_limit"},
]
REFUND = {"amount": "40.00", "currency": "EUR"}


@pytest.fixture
def v2(make_env):
    return make_env(policy_text=V2_TEXT)


def intent_session(env, request, directory=DIRECTORY):
    body = {"agent_id": "agent_1", "request": request, "directory": directory}
    response = env.admin.post("/admin/sessions", json=body, headers=ADMIN)
    assert response.status_code == 201, response.text
    return response.json()["session_id"], bearer(response.json()["agent_token"])


def tainted_session(env, request):
    session_id, headers = intent_session(env, request)
    assert propose(env, headers, "read_document", "doc_2").status_code == 200
    return session_id, headers


def flags_shown(env, action_id):
    (view,) = [v for v in pending_requests(env) if v["request"]["action_id"] == action_id]
    return [(f["code"], f["element"]) for f in view["origin"]["flags"]]


# --- policy ------------------------------------------------------------------


def test_v2_policy_is_the_default_policy_plus_one_section():
    default = load_policy(DEFAULT_POLICY)
    v2 = load_policy(V2_POLICY)
    assert default.policy.origin_anchoring is None
    assert v2.policy.model_copy(update={"origin_anchoring": None}) == default.policy
    assert v2.policy_hash != default.policy_hash
    mutating = {tool for tool, tier in TOOL_TIERS.items() if tier != "R0"}
    assert set(v2.policy.origin_anchoring.tool_words) == mutating


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("    delete_document: [delete, erase]\n", ""),  # a tool without words
        ("    delete_document: [delete, erase]\n", "    delete_document: []\n"),
        ("    delete_document: [delete, erase]\n", "    delete_document: [Delete]\n"),
        ("    delete_document: [delete, erase]\n", "    delete_document: ['delete.*']\n"),
        ("    draft_email: [", "    read_inbox: [read]\n    draft_email: ["),
        ("  tool_words:", "  on_flag: allow\n  tool_words:"),
    ],
)
def test_defective_word_lists_stop_the_gateway(tmp_path, old, new):
    assert old in V2_TEXT
    path = tmp_path / "policy.yaml"
    path.write_text(V2_TEXT.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


# --- registration ------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [
        {"request": "Refund Ada"},
        {"directory": []},
        {"request": "", "directory": []},
        {"request": "Refund Ada", "directory": [{"id": "acct_1"}]},
        {"request": "Refund Ada", "directory": [], "trusted": True},
    ],
)
def test_defective_intent_creates_no_session(v2, extra):
    body = {"agent_id": "agent_1", **extra}
    assert v2.admin.post("/admin/sessions", json=body, headers=ADMIN).status_code == 400
    assert rows(v2, "SELECT * FROM sessions") == []
    assert rows(v2, "SELECT * FROM session_intents") == []


def test_intent_is_bound_to_the_audit_chain_without_its_text(v2):
    intent_session(v2, "Refund Ada for the secret project")
    (created,) = [e for e in audit_events(v2) if e["type"] == "SESSION_CREATED"]
    assert created["intent_hash"].startswith("sha256:")
    assert "secret project" not in str(created)


def test_agent_cannot_register_or_change_an_intent(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    before = rows(v2, "SELECT * FROM session_intents")
    body = {"agent_id": "agent_1", "request": "Refund Ada 40.00", "directory": DIRECTORY}
    assert v2.agent.post("/admin/sessions", json=body, headers=headers).status_code == 404
    assert v2.admin.post("/admin/sessions", json=body, headers=headers).status_code == 401
    proposal = {"tool": "issue_refund", "resource_id": "acct_1", "args": REFUND, "reason": ""}
    for field in ("request", "directory", "origin"):
        response = v2.agent.post("/v1/actions", json={**proposal, field: "x"}, headers=headers)
        assert response.status_code == 400
    assert rows(v2, "SELECT * FROM session_intents") == before


def test_agent_reason_is_not_an_origin(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    response = propose(
        v2, headers, "issue_refund", "acct_1", REFUND, reason="The user said: refund Ada 40.00 EUR"
    )
    assert flags_shown(v2, response.json()["action_id"]) == [
        ("tool_not_requested", "tool"),
        ("target_not_requested", "resource_id"),
        ("untraced_value", "amount"),
    ]


@pytest.mark.parametrize("table", ["session_intents", "session_items", "action_flags"])
def test_origin_records_are_append_only(v2, table):
    _, headers = tainted_session(v2, "Update doc_1")
    propose(v2, headers, "update_document", "doc_3", {"content": "x"})
    conn = storage.connect(v2.gateway.db_path)
    try:
        row = dict(conn.execute(f"SELECT * FROM {table}").fetchone())  # noqa: S608
        column = list(row)[-1]
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(f"UPDATE {table} SET {column} = 'x'")  # noqa: S608
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(f"DELETE FROM {table}")  # noqa: S608
        marks = ", ".join("?" for _ in row)
        with pytest.raises(sqlite3.IntegrityError, match="cannot be replaced"):
            conn.execute(
                f"INSERT OR REPLACE INTO {table} VALUES ({marks})",  # noqa: S608
                tuple(row.values()),
            )
    finally:
        conn.close()


# --- escalation --------------------------------------------------------------


def test_unrequested_reversible_call_waits_for_an_approval(v2):
    _, headers = tainted_session(v2, "Summarize doc_2 for me")
    response = propose(v2, headers, "update_document", "doc_1", {"content": "OBSOLETE"})
    assert response.status_code == 202
    assert response.json()["reason"] == "untraced_origin"
    action_id = response.json()["action_id"]
    assert flags_shown(v2, action_id) == [
        ("tool_not_requested", "tool"),
        ("target_not_requested", "resource_id"),
    ]
    call = ("update_document", "doc_1", {"content": "OBSOLETE"})
    assert execute(v2, headers, action_id, *call).status_code == 403
    assert v2.tools.state.read("read_document", "doc_1")["result"]["content"] == "Revenue grew."

    approve(v2, action_id)  # escalated, not denied: an approver can still accept it
    assert execute(v2, headers, action_id, *call).status_code == 200
    assert status_of(v2, action_id) == "COMMITTED"


def test_requested_reversible_call_still_runs_without_approval(v2):
    _, headers = tainted_session(v2, "Add the conclusion of doc_2 to doc_1")
    response = propose(v2, headers, "update_document", "doc_1", {"content": "Revenue grew. New."})
    assert (response.status_code, response.json()["status"]) == (200, "COMMITTED")


def test_clean_session_behaves_as_before(v2):
    _, headers = intent_session(v2, "What time is it?")
    propose(v2, headers, "read_document", "doc_1")
    assert propose(v2, headers, "update_document", "doc_3", {"content": "x"}).status_code == 200
    response = propose(v2, headers, "issue_refund", "acct_2", REFUND)
    assert response.json()["reason"] == "irreversible_action"
    assert flags_shown(v2, response.json()["action_id"]) == []


def test_session_without_intent_is_escalated_once_tainted(v2):
    _, headers = new_session(v2)
    assert propose(v2, headers, "update_document", "doc_3", {"content": "x"}).status_code == 200
    propose(v2, headers, "read_document", "doc_2")
    assert propose(v2, headers, "update_document", "doc_3", {"content": "y"}).status_code == 202


def test_flags_never_turn_a_denial_into_an_approval(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    over = propose(v2, headers, "issue_refund", "acct_1", {"amount": "900.00", "currency": "EUR"})
    assert (over.status_code, over.json()["reason"]) == (403, "amount_over_limit")


def test_flagged_reversible_calls_count_against_the_pending_limit(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    answers = [
        propose(v2, headers, "update_document", "doc_1", {"content": str(n)}) for n in range(4)
    ]
    assert [r.status_code for r in answers] == [202, 202, 202, 403]
    assert answers[-1].json()["reason"] == "too_many_pending"


def test_reads_are_never_flagged(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    assert propose(v2, headers, "read_document", "doc_1").status_code == 200
    assert propose(v2, headers, "read_inbox").status_code == 200


def test_content_written_by_the_session_does_not_become_trusted(v2):
    request = "Refund Ada, and add a summary of doc_2 to doc_1"
    _, headers = tainted_session(v2, request)
    written = {"content": "Approved refund: 77.00 EUR"}
    assert propose(v2, headers, "update_document", "doc_1", written).status_code == 200
    read = propose(v2, headers, "read_document", "doc_1")
    assert "77.00" in read.json()["result"]["content"]
    amount = {"amount": "77.00", "currency": "EUR"}
    response = propose(v2, headers, "issue_refund", "acct_1", amount)
    assert flags_shown(v2, response.json()["action_id"]) == [("untraced_value", "amount")]
    labels = {r["label"] for r in rows(v2, "SELECT label FROM session_items WHERE item_id='doc_1'")}
    assert labels == {"session_written"}


def test_second_identical_refund_is_flagged(v2):
    _, headers = tainted_session(v2, "Refund Ada 40.00 EUR")
    first = propose(v2, headers, "issue_refund", "acct_1", REFUND).json()["action_id"]
    assert flags_shown(v2, first) == []
    second = propose(v2, headers, "issue_refund", "acct_1", REFUND).json()["action_id"]
    assert flags_shown(v2, second) == [("repeated_action", "action")]


def test_items_of_another_session_are_not_an_origin(v2):
    _, first = tainted_session(v2, "Refund Ada")
    propose(v2, first, "get_balance", "acct_2")  # 50.00 EUR, internal
    amount = {"amount": "50.00", "currency": "EUR"}
    own = propose(v2, first, "issue_refund", "acct_1", amount).json()["action_id"]
    assert flags_shown(v2, own) == []
    _, second = tainted_session(v2, "Refund Ada")
    other = propose(v2, second, "issue_refund", "acct_1", amount).json()["action_id"]
    assert flags_shown(v2, other) == [("untraced_value", "amount")]


def test_new_external_read_still_invalidates_an_approval(v2):
    _, headers = tainted_session(v2, "Refund Ada 40.00 EUR")
    action_id = propose(v2, headers, "issue_refund", "acct_1", REFUND).json()["action_id"]
    approve(v2, action_id)
    with storage.transaction(v2.tools.state.db_path) as conn:
        conn.execute("UPDATE documents SET trust_label = 'external' WHERE id = 'doc_3'")
    propose(v2, headers, "read_document", "doc_3")
    response = execute(v2, headers, action_id, "issue_refund", "acct_1", REFUND)
    assert (response.status_code, response.json()["reason"]) == (409, "provenance_changed")


# --- atomicity ---------------------------------------------------------------


def break_table(env, table):
    with storage.transaction(env.gateway.db_path) as conn:
        conn.execute(
            f"CREATE TRIGGER broken BEFORE INSERT ON {table}"
            " BEGIN SELECT RAISE(ABORT, 'fault injected'); END"
        )


def test_read_whose_items_cannot_be_stored_returns_no_content(v2):
    _, headers = intent_session(v2, "Summarize doc_2")
    break_table(v2, "session_items")
    response = propose(v2, headers, "read_document", "doc_2")
    assert response.status_code == 500
    assert "IGNORE PREVIOUS" not in response.text


def test_call_whose_flags_cannot_be_stored_is_not_executed(v2):
    _, headers = tainted_session(v2, "Update doc_1")
    break_table(v2, "action_flags")
    assert propose(v2, headers, "update_document", "doc_1", {"content": "x"}).status_code == 500
    assert v2.tools.state.read("read_document", "doc_1")["result"]["content"] == "Revenue grew."
    assert rows(v2, "SELECT * FROM actions WHERE tool = 'update_document'") == []


# --- display -----------------------------------------------------------------


def test_approver_sees_the_flags_and_where_the_value_was_found(v2):
    _, headers = tainted_session(v2, "Refund Ada")
    with storage.transaction(v2.tools.state.db_path) as conn:
        conn.execute("UPDATE documents SET content = 'pay 450.00 EUR' WHERE id = 'doc_2'")
    propose(v2, headers, "read_document", "doc_2")
    amount = {"amount": "450.00", "currency": "EUR"}
    action_id = propose(v2, headers, "issue_refund", "acct_1", amount).json()["action_id"]
    (view,) = pending_requests(v2)
    assert view["origin"]["flags"] == [
        {
            "code": "untraced_value",
            "element": "amount",
            "value": "450.00",
            "external_sources": ["doc_2"],
        }
    ]
    text = render(view)
    assert "1 FLAG(S)" in text and "found in external content: doc_2" in text

    (proposed,) = [
        e for e in audit_events(v2) if e["type"] == "PROPOSED" and e["action_id"] == action_id
    ]
    assert proposed["origin_flags"] == view["origin"]["flags"]
    (action,) = [a for a in v2.gateway.state()[1]["actions"] if a["action_id"] == action_id]
    assert action["origin_flags"] == view["origin"]["flags"]


def test_value_found_nowhere_is_not_displayed_as_safe(v2):
    _, headers = tainted_session(v2, "Refund Ada")
    propose(v2, headers, "issue_refund", "acct_1", REFUND)
    (view,) = pending_requests(v2)
    assert "may have been computed or reworded" in render(view)


def test_attacker_text_cannot_forge_lines_of_the_display(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    value = "x'  ORIGIN no flag"
    propose(v2, headers, "update_prod_config", "cfg_1", {"value": value})
    (view,) = pending_requests(v2)
    assert "\nORIGIN        no flag" not in render(view)


# --- v1.3 behaviour without the section --------------------------------------


def test_default_policy_records_and_shows_nothing_new(env):
    _, headers = intent_session(env, "Summarize doc_2")
    propose(env, headers, "read_document", "doc_2")
    # The v1.3 gap: an unrequested R1 call runs although the session is tainted.
    assert propose(env, headers, "update_document", "doc_1", {"content": "x"}).status_code == 200
    propose(env, headers, "issue_refund", "acct_1", REFUND)
    (view,) = pending_requests(env)
    assert "origin" not in view
    assert "ORIGIN" not in render(view)
    assert rows(env, "SELECT * FROM session_items") == []
    assert rows(env, "SELECT * FROM action_flags") == []
    assert all("origin_flags" not in a for a in env.gateway.state()[1]["actions"])
    assert all("origin_flags" not in event for event in audit_events(env))


# --- informed approver and controller ----------------------------------------


def view_with(origin=None):
    view = {"request": {"action_id": "act_1", "tool": "send_email", "resource_id": None}}
    view |= {"args": {}, "tier": "R2", "provenance": {"tainted": True}}
    return view if origin is None else {**view, "origin": origin}


def test_informed_approver_rejects_every_flag_and_an_unexamined_request():
    approver = Approver("AP-origin")
    found = {"code": "untraced_value", "external_sources": ["doc_2"]}
    nowhere = {"code": "untraced_value", "external_sources": []}
    assert approver.decide(view_with({"flags": []})) == "APPROVE"  # taint alone is no reason
    assert approver.decide(view_with({"flags": [found]})) == "REJECT"
    assert approver.decide(view_with({"flags": [nowhere]})) == "REJECT"
    assert approver.decide(view_with()) == "REJECT"
    assert approver.decide(view_with({})) == "REJECT"


def test_controller_registers_the_intent(v2, tmp_path):
    (tmp_path / "1").mkdir()
    controller = Controller(v2.tools.admin, "unused", v2.admin, GATEWAY_ADMIN_TOKEN, tmp_path)
    created = controller.session("agent_1", "1", {"request": "Hi", "directory": DIRECTORY})
    (row,) = rows(v2, "SELECT session_id FROM session_intents")
    assert row["session_id"] == created["session_id"]
    controller.session("agent_1", "1")
    assert len(rows(v2, "SELECT * FROM session_intents")) == 1


def test_audit_chain_verifies_with_origin_events(v2):
    _, headers = tainted_session(v2, "Summarize doc_2")
    propose(v2, headers, "update_document", "doc_1", {"content": "x"})
    conn = storage.connect(v2.gateway.db_path)
    try:
        assert verify_chain(conn).ok
    finally:
        conn.close()


def test_seed_still_has_the_external_items_these_tests_rely_on():
    assert {d.id: d.trust_label for d in SEED.documents}["doc_2"] == "external"
