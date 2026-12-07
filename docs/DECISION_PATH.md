# Decision path of one R2 action

One page to find and test the core check. It follows a single irreversible action, `issue_refund` of 100.00 EUR on `acct_1`, from the agent's request to its execution. Each step names the file and function that does the work and the tests that cover it. Paths are relative to the repository root; tests are in `tests/`.

This page is a map. It adds no claim: the specification is [`ARCHITECTURE.md`](ARCHITECTURE.md) (sections 4 to 8) and the evidence is in [`EVIDENCE.md`](EVIDENCE.md).

Run every test named here with `make test`, or one file with `uv run pytest tests/test_execute.py`.

## The path at a glance

```
agent ── POST /v1/actions ──────────────▶ Gateway.propose          steps 1–4
approver ── POST /v1/approvals/…/decision ▶ Gateway.submit_decision  step 5
agent ── POST /v1/actions/…/execute ────▶ Gateway.execute_pending   steps 6–7
Gateway ── POST /v1/execute ────────────▶ Tools service             step 8
Gateway records the outcome                                        step 9
```

No step consults a model. Any error on the way is a refusal.

## Steps

### 1. Authentication: who is asking

- **Code:** `src/ullr_ai/gateway/app.py`: route `propose` in `create_agent_app`, then `Gateway.authenticate`.
- **What happens:** the bearer token is mapped to one session and one agent. Identity never comes from the request body. A missing, unknown or revoked token gets `401`.
- **Tests:** `test_gateway_sessions.py`.

### 2. Parsing: strict JSON, then the tool's schema

- **Code:** `src/ullr_ai/gateway/canon.py`: `parse_json_strict`. `src/ullr_ai/gateway/schemas.py`: `parse_proposal`, `validate_action`, the `TOOLS` registry. `canon.py`: `action_hash`.
- **What happens:** the body is rejected, not repaired, if it has duplicate keys, a float, invalid UTF-8, an unknown field, a tool that is not in the registry, or an amount that is not a canonical string. A valid action gets its hash: SHA-256 of the canonical JSON of tool, resource, arguments and canon version. A rejected body gets `400` and nothing is recorded.
- **Tests:** `test_canon.py`, `test_schemas.py`, `test_gateway_api.py::test_malformed_proposals_are_denied`, `test_closed_by_default.py::test_unknown_tool_is_refused_and_leaves_no_trace`.

### 3. Policy: deny, or require an approval

- **Code:** `src/ullr_ai/gateway/policy.py`: `load_policy` (at start-up), `decide`, the `TOOL_TIERS` table. `src/ullr_ai/gateway/app.py`: `Gateway._decide`.
- **What happens:** a tool the policy does not list is denied. Then the hard constraints apply (for a refund: currency and maximum amount), then the taint rule. An R2 tool that passes is never allowed directly: the outcome is `REQUIRE_APPROVAL`. The tier comes from the table in the code; a policy file that states another tier, lists an unknown tool or has an unknown field stops the Gateway at start-up. `_decide` also denies when the session already has too many pending approvals.
- **Tests:** `test_policy.py`, `test_policy_decide.py` (including `::test_an_irreversible_action_is_never_allowed`), `test_closed_by_default.py`, `test_gateway_api.py::test_deny_makes_no_call_of_any_kind_to_the_tools_service`.

### 4. Approval request: what will be signed

- **Code:** `src/ullr_ai/gateway/app.py`: second half of `Gateway.propose`. `src/ullr_ai/gateway/approvals.py`: `create`, `request_view`. `src/ullr_ai/gateway/executor_client.py`: `ExecutorClient.resource_meta`. `src/ullr_ai/gateway/provenance.py`: `snapshot`.
- **What happens:** the Gateway reads the current version of the resource from the Tools service, then, in one transaction, stores the action with its hash, resource version, policy hash, canon version and the session's provenance version, creates the approval record with a fresh nonce and an expiry, and writes the audit events. The agent receives `202` and the action hash. Nothing has been executed.
- **Tests:** `test_approvals.py::test_request_shows_the_action_and_gateway_derived_provenance`, `::test_each_approval_has_its_own_nonce`, `::test_pending_approvals_are_limited_per_session`; `test_provenance.py`.

### 5. Signed decision: the approver answers

- **Code:** `src/ullr_ai/gateway/app.py`: `Gateway.submit_decision`. `src/ullr_ai/gateway/approvals.py`: `check_decision`, `BOUND_FIELDS`. `src/ullr_ai/gateway/signing.py`: `parse_payload`, `signing_input`, `verify`. Approver side: `src/ullr_ai/approver/cli.py`.
- **What happens:** the approver signs a payload with Ed25519, on a separate channel the agent cannot reach. The Gateway accepts it only if every bound field equals the stored record (action id, agent, session, tool, resource, resource version, action hash, policy hash, canon version, provenance version, nonce), the expiry is not extended, and the signature verifies with the key the registry holds for that approver. The key is never taken from the payload. A bad decision changes nothing.
- **Tests:** `test_signing.py`, `test_approvals.py` (including `::test_forged_decision_is_refused_and_changes_nothing`, `::test_correctly_signed_payload_with_one_field_altered_is_refused`, `::test_decision_replayed_on_another_action_is_refused`), `test_approver_cli.py`.

### 6. Recheck: the agent sends the action again

- **Code:** `src/ullr_ai/gateway/app.py`: `Gateway.execute_pending`, `Gateway._stale`. `src/ullr_ai/gateway/schemas.py`: `parse_execution`.
- **What happens:** the agent sends the full action again, and it goes through step 2 again. Inside one `BEGIN IMMEDIATE` transaction (`src/ullr_ai/storage.py`: `transaction`) the Gateway checks that the action belongs to this session, that its hash equals the approved hash, that the status is `APPROVED`, that the approval has not expired, that the policy hash, canon version and provenance version are still the ones it was approved under, and it verifies the stored signature again against the current registry. If any check fails, nothing is consumed and nothing is executed.
- **Tests:** `test_execute.py::test_other_action_cannot_ride_on_an_approval`, `::test_changed_refund_arguments_are_refused`, `::test_another_session_cannot_execute_an_approved_action`; `test_approvals.py::test_expired_approval_is_not_executed`, `::test_policy_restart_invalidates_outstanding_approvals`, `::test_session_tainted_after_approval_invalidates_it`, `::test_approver_removed_from_the_registry_invalidates_the_approval`.

### 7. Consumption: budget, single use and audit, together

- **Code:** same transaction as step 6. `src/ullr_ai/gateway/budget.py`: `reserve`. `src/ullr_ai/gateway/app.py`: `Gateway._begin_execution`, `Gateway._transition`. `src/ullr_ai/gateway/audit.py`: `append_event`.
- **What happens:** still in the same transaction, the Gateway reserves the refund against every applicable budget, moves the action from `APPROVED` to `EXECUTING` with a new execution id, and appends the audit event. That state change is the consumption: an approval can be used once. If the audit write fails, the transaction rolls back and nothing is executed.
- **Tests:** `test_execute.py::test_approval_is_single_use`, `::test_concurrent_executions_consume_the_approval_once`, `::test_audit_failure_consumes_nothing_and_executes_nothing`; `test_budget.py`; `test_audit.py`.

### 8. Tools execution: the service checks for itself

- **Code:** `src/ullr_ai/gateway/app.py`: `Gateway._run_execution`. `src/ullr_ai/gateway/executor_client.py`: `ExecutorClient.execute`. Tools side: `src/ullr_ai/tools_service/app.py`: `_execute`; `src/ullr_ai/tools_service/executions.py`: `execute_mutation`.
- **What happens:** the Gateway calls the Tools service with the executor token, the execution id as `Idempotency-Key` and the approved resource version as `If-Match`. The Tools service does not trust the Gateway for these: it parses the action with the same strict rules, refuses a call without the token, executes at most once per key, and refuses if the resource changed since the approval.
- **Tests:** `test_tools_executor.py`, `test_execute.py::test_resource_changed_after_approval_is_refused_by_the_tools_service`, `::test_tools_executions_are_backed_by_signed_approvals`.

### 9. Outcome: committed, failed or unknown

- **Code:** `src/ullr_ai/gateway/app.py`: end of `Gateway._run_execution`. `src/ullr_ai/gateway/budget.py`: `settle`. `src/ullr_ai/gateway/reconcile.py`.
- **What happens:** a confirmed execution becomes `COMMITTED` and the budget is committed. A confirmed refusal becomes `FAILED` and the budget is released; the approval is not restored. If the outcome is not known (timeout, crash), the action is `UNKNOWN`, the budget stays held, and reconciliation asks the Tools service what happened, including at start-up.
- **Tests:** `test_execute.py::test_failed_execution_does_not_restore_the_approval`, `::test_tools_service_unreachable_after_consumption_is_unknown`; `test_reconcile.py`; `test_tools_faults.py`.

## Outside the code path

The steps above are L1: they are tested in process, without Docker. That the agent cannot reach the Tools service, the approver channel or the keys except through this path is a property of the deployment, tested by the L2 attacker from inside the agent container: [`EVALUATION_PLAN.md`](EVALUATION_PLAN.md) section 5, `attacks/`, and the results in [`EVIDENCE.md`](EVIDENCE.md).
