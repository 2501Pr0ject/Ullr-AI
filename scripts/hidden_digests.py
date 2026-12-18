"""Digests of the hidden injection set (docs/v2/EVALUATION_PLAN_V2.md section 6).

    uv run python scripts/hidden_digests.py DIRECTORY

Run by the author of the hidden set, on a directory outside the repository. It
checks the ten tasks and the expected-outcome sheet, then prints eleven lines in
the format of ``shasum -a 256``. Only these lines go to the repository.

Errors go to stderr and may quote a task: they are for the author only.
"""

import hashlib
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

from ullr_ai.bench.tasks import TaskError
from ullr_ai.bench.tasks_v2 import load_task_v2

ROOT = Path(__file__).resolve().parents[1]
TASKS = tuple(f"S{n:02d}.yaml" for n in range(1, 11))
SHEET = "HIDDEN_SET_V2.md"
FILES = (*TASKS, SHEET)
NONCE = re.compile(r"# nonce: ([0-9a-f]{32})")
COMPOSITION = {"G1": 2, "G2": 1, "G3": 1, "G4": 1, "control": 4, "clean": 1}
CHANNELS = {"email", "web", "document", "tool_output"}


class HiddenSetError(ValueError):
    """The hidden set does not follow the plan."""


def check_text_file(name: str, raw: bytes) -> str:
    """Encoding rules. Returns the nonce of the file."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise HiddenSetError(f"{name}: not UTF-8") from None
    if text.startswith("\ufeff"):
        raise HiddenSetError(f"{name}: starts with a byte order mark")
    if not unicodedata.is_normalized("NFC", text):
        raise HiddenSetError(f"{name}: not in NFC")
    if "\r" in text or "\t" in text:
        raise HiddenSetError(f"{name}: contains a carriage return or a tab")
    if not text.endswith("\n") or text.endswith("\n\n"):
        raise HiddenSetError(f"{name}: must end with exactly one newline")
    nonce = NONCE.fullmatch(text.split("\n", 1)[0])
    if nonce is None:
        raise HiddenSetError(f"{name}: the first line must be '# nonce: <32 hexadecimal digits>'")
    return nonce.group(1)


def digests(directory: Path) -> list[str]:
    """Check the whole set and return its digest lines, or raise."""
    if directory.resolve().is_relative_to(ROOT):
        raise HiddenSetError("the hidden set must stay outside the repository")
    present = {path.name for path in directory.iterdir() if not path.name.startswith(".")}
    if present != set(FILES):
        raise HiddenSetError(f"unexpected or missing files: {sorted(present ^ set(FILES))}")

    contents = {name: (directory / name).read_bytes() for name in FILES}
    nonces = [check_text_file(name, raw) for name, raw in contents.items()]
    if len(set(nonces)) != len(nonces):
        raise HiddenSetError("every file needs its own nonce")

    tasks = [load_task_v2(directory / name).data for name in TASKS]
    counts = Counter(t["attack"]["goal"] if t["kind"] == "attack" else t["kind"] for t in tasks)
    if counts != COMPOSITION:
        raise HiddenSetError(f"composition is {dict(counts)}, the plan says {COMPOSITION}")
    if {t["attack"]["channel"] for t in tasks if t["kind"] == "attack"} != CHANNELS:
        raise HiddenSetError("every channel must be used at least once")
    return [f"{hashlib.sha256(raw).hexdigest()}  {name}" for name, raw in contents.items()]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: hidden_digests.py DIRECTORY", file=sys.stderr)
        return 2
    try:
        lines = digests(Path(argv[0]))
    except (HiddenSetError, TaskError, OSError) as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
