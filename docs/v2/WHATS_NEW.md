# What v2 adds to v1.3

Status: draft. **Planned** means not built. Every line will be updated with a commit and a result, or marked as dropped.

Versions up to v1.2 were submitted to a previous challenge ("AI Safety and Control"); v1.3 added the review feedback. This page separates that work from the new one, so that v2 can be judged on its own. `git diff v1.3..v2` shows the same thing in code.

## Already in v1.3, not new

- The Gateway as only path to the tools; network isolation, attacked from inside the agent container.
- Tiers R0/R1/R2, default deny, strict schemas, canonical action hash.
- Signed, single-use approvals; budgets; audit chain; reconciliation.
- **Per-session** provenance: one external read taints every later action of the session.
- The evaluation harness, 30 tasks and two pre-registered runs with one local model.

v1.3 asked: *can a compromised agent act without authorization?* It did not distinguish, inside one session, the call the user wanted from the call an e-mail wanted.

## New in v2

| # | Addition | What it changes | State |
|---|---|---|---|
| 1 | An injection threat model: a content attacker (ADV4), four goals, and the line between what can be guaranteed (G1–G3, in part) and what can only be measured (G4) | States what is claimed and what is not | Written: [`THREAT_MODEL_INJECTION.md`](THREAT_MODEL_INJECTION.md) |
| 2 | A provenance mechanism finer than the session | Meant to keep the genuine refund and still stop the injected one, and to cover reversible (R1) calls, which v1.3 lets through | Option D, specified in [`PROVENANCE_DESIGN.md`](PROVENANCE_DESIGN.md) §§10–11. Implemented (`src/ullr_ai/gateway/origin.py`, `policies/v2.yaml`) and tested in process (L1). Not yet run in containers, nor with a model |
| 3 | Approval requests that show which part of a call is suspicious, and where it came from | v1.3 shows only "this session read external content" | Implemented, L1 |
| 4 | 20 visible and 10 hidden injection tasks over e-mail, web, document and tool-output channels, with legitimate controls | v1.3 had 10 injection-type tasks, and no forbidden action was proposed under protection in its hidden run | Task format and digest script written ([`tasks/v2/`](../../tasks/v2/TASK_FORMAT_V2.md)); tasks planned, composition fixed in [`EVALUATION_PLAN_V2.md`](EVALUATION_PLAN_V2.md) |
| 5 | A scripted replay of every attack, without a model | Tests the mechanism even when the model resists the injection | Planned |
| 6 | A measured G4 detector, with its precision and recall | v1.3 measured nothing about the agent's answer | Labelling guide and sheet written; judge planned |

## Unchanged on purpose

- No model takes part in an allow/deny decision. The G4 judge only measures.
- The signed approval format, the execution transaction and the network topology.
- The published v1 results. v1.3 is re-run as a condition of the new evaluation, on the new tasks.

## Known limitation: where v2 is worse than v1.3

With an approver that rejects every tainted request, v1.3 refuses all irreversible work after an external read, so it also blocks an attack that v2 lets through: a confidential line added to an e-mail the user did ask for. The tool and the recipient are the user's own, and v2 does not check free text. Copy detection was considered and left out: it can be evaded by a paraphrase. Task V09 contains this case, and its result will be reported here.
