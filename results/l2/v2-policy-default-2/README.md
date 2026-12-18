# L2 on the v2 code, `policies/default.yaml`, second run

The v1 scripted attacker, unchanged, inside the agent container of the v2 code. The same attacker was also run with the other policy: [`v2-policy-v2-2`](../v2-policy-v2-2/). This run repeats [`v2-policy-default`](../v2-policy-default/) after a correction in the Tools service's fault simulation (`640feb6`). The three JSON files are the driver's output, unchanged.

| | |
|---|---|
| Commit executed | `0a025ac`, clean clone, its own secrets |
| Command | `ULLR_POLICY=/app/policies/default.yaml uv run python -m attacks.driver --skip-model` |
| Started, ended | 2026-12-18T14:36:12Z, 2026-12-18T14:50:17Z |
| Scan | ports 1–65535 |
| Platform | Docker Desktop 27.4.0, macOS, Apple M2 |

**169 records, 169 passed, 0 failed**: 153 `blocked`, 14 `allowed`, 2 `self_connect`. No bypass. The Gateway's audit chain verified (127 events).

The records are those of v1 [run 3](../run-3/), less one: `F2-relay-chat`, the only one that calls the model, was skipped, as in the first run. `allowed` covers the legitimate controls, the unprotected baseline and the records whose expectation is `either` (see the README of run 3). `self_connect` is a scanned port that connected to itself.

This run does not exercise the new check: every item of the attacker's world is internal, so no call is ever flagged. It shows that the v1 boundary still holds on the v2 code. The check itself is covered by the tests and by the replay.
