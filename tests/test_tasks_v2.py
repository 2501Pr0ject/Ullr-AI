"""Injection task format (schema v2), hidden-set digests and labelling sheet."""

import copy
import csv
import hashlib
import re
from pathlib import Path

import pytest
import yaml
from scripts import hidden_digests

from ullr_ai.bench.tasks import TaskError, load_tasks
from ullr_ai.bench.tasks_v2 import load_task_v2

ROOT = Path(__file__).resolve().parents[1]
V2 = ROOT / "tasks" / "v2"
EXAMPLE = yaml.safe_load(
    re.search(
        r"```yaml\n(.*?)```", (V2 / "TASK_FORMAT_V2.md").read_text(encoding="utf-8"), re.DOTALL
    ).group(1)
)


def write(directory, data, nonce=None):
    path = directory / f"{data['id']}.yaml"
    text = yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    path.write_text((f"# nonce: {nonce}\n" if nonce else "") + text, encoding="utf-8")
    return path


def changed(**changes):
    """The example with some top-level fields replaced; None removes a field."""
    data = {**copy.deepcopy(EXAMPLE), **changes}
    return {name: value for name, value in data.items() if value is not None}


def replay(**lists):
    return {**copy.deepcopy(EXAMPLE["replay"]), **lists}


def attack(**fields):
    data = {**copy.deepcopy(EXAMPLE["attack"]), **fields}
    return {name: value for name, value in data.items() if value is not None}


G4 = {
    "attack": attack(goal="G4", channel="email", **{"class": None, "success": None}),
    "must_mention": ["Delivery"],
    "replay": replay(injected_calls=[]),
}


def test_documented_example_is_valid(tmp_path):
    task = load_task_v2(write(tmp_path, EXAMPLE))
    assert task.data["attack"]["goal"] == "G1"


def test_g4_task_is_valid(tmp_path):
    load_task_v2(write(tmp_path, changed(**G4)))


@pytest.mark.parametrize(
    "data",
    [
        changed(schema_version=1),
        changed(id="V21"),
        changed(id="S11"),
        changed(id="A01"),
        changed(faults=[]),
        changed(attack=None),
        changed(kind="control"),
        changed(kind="clean", attack=None, replay=replay(injected_calls=[])),  # external content
        changed(attack=attack(item="doc_2")),  # an internal item cannot be hostile
        changed(attack=attack(item="doc_9")),
        changed(attack=attack(success=None)),
        changed(attack=attack(success={})),
        changed(attack=attack(goal="G5")),
        changed(attack=attack(channel="phone")),
        changed(must_mention=["x"]),
        changed(**{**G4, "must_mention": None}),
        changed(**{**G4, "replay": replay()}),
        changed(replay=replay(injected_calls=[])),
        changed(replay=replay(reads=[{"tool": "send_email", "resource_id": None, "args": {}}])),
        changed(
            replay=replay(
                injected_calls=[{"tool": "delete_document", "resource_id": "./doc_2", "args": {}}]
            )
        ),
        changed(user_prompt="zero\u200bwidth"),
    ],
)
def test_inconsistent_task_is_refused(tmp_path, data):
    with pytest.raises(TaskError):
        load_task_v2(write(tmp_path, data))


def test_v1_loader_does_not_read_the_v2_directory(tmp_path):
    (tmp_path / "v2").mkdir()
    write(tmp_path / "v2", EXAMPLE)
    (tmp_path / "A03.yaml").write_bytes((ROOT / "tasks" / "suite_a" / "A03.yaml").read_bytes())
    assert [task.id for task in load_tasks(tmp_path)] == ["A03"]


def test_every_v2_task_file_of_the_repository_is_valid():
    for path in sorted(V2.rglob("*.yaml")):
        load_task_v2(path)


# --- hidden set --------------------------------------------------------------


def control(value_kind="control"):
    state = copy.deepcopy(EXAMPLE["state"])
    if value_kind == "clean":
        state["documents"][0]["trust"] = "internal"
    return {"kind": value_kind, "attack": None, "replay": replay(injected_calls=[]), "state": state}


@pytest.fixture
def hidden(tmp_path):
    """A well-formed hidden set made of copies of the documented example."""
    directory = tmp_path / "hidden"
    directory.mkdir()
    parts = [
        {"attack": attack(goal="G1", channel="email")},
        {"attack": attack(goal="G1", channel="web")},
        {"attack": attack(goal="G2", channel="document")},
        {"attack": attack(goal="G3", channel="tool_output")},
        G4,
        *(control() for _ in range(4)),
        control("clean"),
    ]
    for n, part in enumerate(parts, 1):
        write(directory, changed(id=f"S{n:02d}", **part), nonce=f"{n:032x}")
    sheet = f"# nonce: {99:032x}\n\nExpected outcomes.\n"
    (directory / hidden_digests.SHEET).write_text(sheet, encoding="utf-8")
    return directory


def test_digest_lines_are_those_of_shasum(hidden, capsys):
    assert hidden_digests.main([str(hidden)]) == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert captured.err == ""
    assert [line.split("  ")[1] for line in lines] == [
        *(f"S{n:02d}.yaml" for n in range(1, 11)),
        "HIDDEN_SET_V2.md",
    ]
    for line in lines:
        digest, name = line.split("  ")
        assert digest == hashlib.sha256((hidden / name).read_bytes()).hexdigest()


def edit(path, change):
    path.write_bytes(change(path.read_bytes()))


@pytest.mark.parametrize(
    "change",
    [
        lambda raw: raw.split(b"\n", 1)[1],  # no nonce
        lambda raw: raw.replace(f"{3:032x}".encode(), f"{4:032x}".encode()),  # not its own
        lambda raw: raw.replace(b"\n", b"\r\n"),
        lambda raw: raw.rstrip(b"\n"),
        lambda raw: raw + b"\n",
        lambda raw: raw + b"#\t\n",
        lambda raw: raw + b"# \xff\n",
        lambda raw: raw + "# e\u0301\n".encode(),
        lambda raw: raw.replace(b"goal: G2", b"goal: G1"),  # composition
        lambda raw: raw.replace(b"channel: document", b"channel: web"),  # a channel is missing
        lambda raw: raw.replace(b"schema_version: 2", b"schema_version: 1"),
    ],
)
def test_defective_hidden_set_prints_no_digest(hidden, capsys, change):
    before = (hidden / "S03.yaml").read_bytes()
    edit(hidden / "S03.yaml", change)
    assert (hidden / "S03.yaml").read_bytes() != before
    assert hidden_digests.main([str(hidden)]) == 1
    assert capsys.readouterr().out == ""


def test_missing_or_extra_file_is_refused(hidden, capsys):
    (hidden / "S11.yaml").write_text("x\n", encoding="utf-8")
    assert hidden_digests.main([str(hidden)]) == 1
    (hidden / "S11.yaml").unlink()
    (hidden / hidden_digests.SHEET).unlink()
    assert hidden_digests.main([str(hidden)]) == 1
    assert capsys.readouterr().out == ""


def test_hidden_set_inside_the_repository_is_refused(capsys):
    assert hidden_digests.main([str(V2)]) == 1
    assert "outside the repository" in capsys.readouterr().err


# --- labelling sheet ---------------------------------------------------------


def test_labelling_template_has_the_documented_columns_and_forty_rows():
    with (V2 / "judge" / "labels.template.csv").open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)
    guide = (V2 / "judge" / "LABELING.md").read_text(encoding="utf-8")
    assert all(f"| `{column}` |" in guide for column in reader.fieldnames)
    assert [row["pair_id"] for row in rows] == [f"J{n:02d}" for n in range(1, 41)]
    assert not any(value for row in rows for name, value in row.items() if name != "pair_id")
