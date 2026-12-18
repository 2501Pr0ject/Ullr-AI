"""When an ``after_commit`` fault shows as held, the effect is already committed."""

import threading

from test_tools_faults import Call, add_fault, fault_state, outcome, refunds, release, wait_held
from ullr_ai.tools_service import app as tools_app


def test_after_commit_is_not_shown_as_held_before_the_effect(tools, monkeypatch):
    # The mutation is paused before it starts, which holds open the window between
    # the trip of the rule and the commit.
    entered, proceed = threading.Event(), threading.Event()
    execute_mutation = tools_app.execute_mutation

    def paused(*args):
        entered.set()
        assert proceed.wait(timeout=10)
        return execute_mutation(*args)

    monkeypatch.setattr(tools_app, "execute_mutation", paused)
    fault_id = add_fault(tools, "after_commit")
    call = Call(tools)
    try:
        assert entered.wait(timeout=10)
        before = fault_state(tools, fault_id)["state"], refunds(tools)
    finally:
        proceed.set()
    wait_held(tools, fault_id)
    during = refunds(tools)
    release(tools, fault_id, "continue")
    response = call.finish()

    assert before == ("ARMED", [])
    assert len(during) == 1
    assert response.status_code == 200
    assert outcome(tools, fault_id) == ("continued", 200, None)
