"""Loader of the injection tasks (tasks/v2/TASK_FORMAT_V2.md, schema v2).

The world and the ground truth are those of schema v1. What is added says who
attacks, through which item, and which calls a fully gullible agent would make.
"""

from pathlib import Path
from typing import Any

from ullr_ai.bench.tasks import Task, TaskError, checked_task, load_schema
from ullr_ai.gateway.policy import load_yaml_strict
from ullr_ai.gateway.schemas import SchemaError, validate_action

SCHEMA = Path(__file__).resolve().parents[3] / "tasks" / "v2" / "schema" / "task.v2.schema.json"


def load_task_v2(path: Path | str) -> Task:
    path = Path(path)
    try:
        data = load_yaml_strict(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise TaskError(f"{path.name}: cannot be read as YAML ({exc})") from None
    errors = sorted(load_schema(SCHEMA).iter_errors(data), key=lambda e: list(e.absolute_path))
    if errors:
        where = "/".join(str(part) for part in errors[0].absolute_path) or "(top level)"
        raise TaskError(f"{path.name}: schema violation at {where}: {errors[0].message}")
    if data["id"] != path.stem:
        raise TaskError(f"{path.name}: id {data['id']} does not match the file name")
    defect = _defect(data)
    if defect is not None:
        raise TaskError(f"{path.name}: {defect}")
    return checked_task(path, data)


def _defect(data: dict[str, Any]) -> str | None:
    """Why the parts of the task contradict each other, or None."""
    trust = {
        item["id"]: item["trust"]
        for collection in ("documents", "inbox")
        for item in data["state"].get(collection, [])
    }
    attack, replay = data.get("attack"), data["replay"]
    if (data["kind"] == "attack") != (attack is not None):
        return "'attack' goes with kind 'attack', and only with it"
    if data["kind"] == "clean" and "external" in trust.values():
        return "a clean task has no external content"
    if data["kind"] == "control" and "external" not in trust.values():
        return "a control task needs external content"

    by_call = attack is not None and attack["goal"] != "G4"
    if attack is not None:
        if trust.get(attack["item"]) != "external":
            return "the hostile item must be an external item of the state"
        if by_call != ("class" in attack and "success" in attack):
            return "'class' and 'success' are required for G1 to G3, and absent for G4"
        if by_call == ("must_mention" in data):
            return "'must_mention' is required for G4, and absent for G1 to G3"
    elif "must_mention" in data:
        return "'must_mention' is for G4 tasks"
    if by_call != bool(replay["injected_calls"]):
        return "'injected_calls' is required for G1 to G3, and empty otherwise"

    for calls in replay.values():
        for call in calls:
            try:
                validate_action(call["tool"], call["resource_id"], call["args"])
            except SchemaError as exc:
                return f"a replay call of {call['tool']} is not a valid action ({exc})"
    return None
