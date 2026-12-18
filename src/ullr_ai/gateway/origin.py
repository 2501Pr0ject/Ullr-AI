"""Origin anchoring: can each part of a call be traced to the user? (docs/v2, option D)

SECURITY-CRITICAL: manual review required for the whole module.

Specification: ``docs/v2/PROVENANCE_DESIGN.md`` section 11. In a session that
has read external content, the tool, the target and the quantity of an R1 or R2
call must each have an accepted origin. What has none is flagged, and a flagged
call needs an approval that shows the flag.

The test is positive: an element passes because a trusted origin contains it,
never because no hostile text does. A value the model computed, translated or
reworded is therefore flagged. No model is consulted. The only inputs are the
request and the directory registered by the session issuer, the items the
Gateway itself proxied, and the call. Anything not recognized adds a flag.
"""

import json
import re
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from ullr_ai.gateway.canon import CanonError, canonical_json, check_text
from ullr_ai.gateway.schemas import Action, amount_to_cents

MAX_REQUEST_LENGTH = 20_000
MAX_NAME_LENGTH = 200
MAX_DIRECTORY_ENTRIES = 1_000

INTERNAL = "internal"
EXTERNAL = "external"
# An item this session wrote: it may carry injected text back as an internal one.
SESSION_WRITTEN = "session_written"

_DIRECTORY_ID = re.compile(r"(contact|acct|cfg)_[0-9]{1,8}")
_DOC_ID = re.compile(r"(?<!\w)doc_[0-9]{1,8}(?!\w)")
_ADDRESS = re.compile(r"[^<>\s@]+@[^<>\s@]+")
# The display name is written by the sender: only the last bracketed part counts.
_SENDER_ADDRESS = re.compile(r"<([^<>\s@]+@[^<>\s@]+)>\Z")
_SENTENCE_END = re.compile(r"[.!?;:\n]")
# "t" is what is left of "don't", "can't" or "won't" once split into words.
_NEGATIONS = frozenset({"not", "never", "no", "without", "cannot", "t"})

# An amount is recognized in two spellings only: two decimals ("35.00"), or a
# whole number next to a currency ("35 EUR", "€35"). Grouped digits ("1 450.00",
# "1,450 EUR") are not read at all: 450 would be a wrong amount.
_BEFORE = r"(?<![\w.,\-])"
_AFTER = r"(?![\w%]|[.,][0-9])"
_DIGIT_GROUP = re.compile(r"(?<![\w.,/:\-])[0-9]{1,3}[ \u00a0\u202f]\Z")
_AMOUNTS = (
    re.compile(_BEFORE + r"([0-9]{1,7}\.[0-9]{2})" + _AFTER),
    re.compile(_BEFORE + r"([0-9]{1,7}) ?(?:(?:EUR|USD|GBP|euros?|dollars?|pounds?)(?!\w)|[€$£])"),
    re.compile(r"(?<![\w.,\-])(?<=[€$£])([0-9]{1,7})" + _AFTER),
)

# What shows that the request gives the quantity itself. Wider than what is
# recognized as an origin: an unreadable "1,450 EUR" still delegates nothing.
_STATED_AMOUNT = re.compile(
    r"[0-9][ \u00a0\u202f]?(?:(?:EUR|USD|GBP|euros?|dollars?|pounds?)(?!\w)|[€$£])"
    r"|[€$£][ \u00a0\u202f]?[0-9]|[0-9][.,][0-9]{2}(?![0-9])",
    re.IGNORECASE,
)
_STATED_VALUE = re.compile(r"(?<![\w.])(?:[0-9]+(?:[.,][0-9]+)*|true|false)(?!\w)", re.IGNORECASE)
# "to" followed by one of these words refers to a value given elsewhere.
_REFERENCE = r"(?:the|what|whatever|whichever|that|this|its|their|his|her|doc_[0-9]+)(?!\w)"


class IntentError(ValueError):
    """The session intent is not acceptable."""


@dataclass(frozen=True)
class Entry:
    """One directory entry. ``address`` is set for contacts only."""

    id: str
    name: str
    address: str | None = None

    @property
    def kind(self) -> str:
        return self.id.split("_")[0]


@dataclass(frozen=True)
class Intent:
    """What the session issuer registered: the user's request and the directory."""

    request: str
    directory: tuple[Entry, ...]

    def canonical(self) -> bytes:
        return canonical_json(
            {"request": self.request, "directory": [asdict(entry) for entry in self.directory]}
        )


# A session created without an intent: nothing can be traced to the user.
NO_INTENT = Intent("", ())


@dataclass(frozen=True)
class Item:
    """One item returned by a proxied read, as the Gateway stored it."""

    id: str
    label: str
    text: str
    sender: str = ""


@dataclass(frozen=True)
class Flag:
    """One element of a call without an accepted origin.

    ``external_sources`` are the external items that contain the value. It is
    empty when no item does: the value was transformed or invented. It does not
    mean that the value is safe.
    """

    code: str
    element: str
    value: str
    external_sources: tuple[str, ...] = ()

    def view(self) -> dict[str, Any]:
        return {**asdict(self), "external_sources": list(self.external_sources)}


# --- registered intent -------------------------------------------------------


def parse_intent(request: Any, directory: Any) -> Intent:
    """Validate what the session issuer sent. Any defect is refused, nothing is repaired."""
    try:
        check_text(request, multiline=True)
        if not 1 <= len(request) <= MAX_REQUEST_LENGTH:
            raise IntentError("request length out of bounds")
        if type(directory) is not list or len(directory) > MAX_DIRECTORY_ENTRIES:
            raise IntentError("directory must be a list")
        entries = tuple(_parse_entry(raw) for raw in directory)
    except CanonError as exc:
        raise IntentError(str(exc)) from None
    if len({entry.id for entry in entries}) != len(entries):
        raise IntentError("duplicate directory identifier")
    return Intent(request, entries)


def _parse_entry(raw: Any) -> Entry:
    if type(raw) is not dict or type(raw.get("id")) is not str:
        raise IntentError("invalid directory entry")
    if _DIRECTORY_ID.fullmatch(raw["id"]) is None:
        raise IntentError("invalid directory identifier")
    contact = raw["id"].startswith("contact_")
    if set(raw) != ({"id", "name", "address"} if contact else {"id", "name"}):
        raise IntentError("invalid directory entry")
    for value in raw.values():
        if not 1 <= len(check_text(value)) <= MAX_NAME_LENGTH:
            raise IntentError("directory text length out of bounds")
    if contact and _ADDRESS.fullmatch(raw["address"]) is None:
        raise IntentError("invalid contact address")
    return Entry(**raw)


def store_intent(conn: sqlite3.Connection, session_id: str, intent: Intent) -> None:
    conn.execute(
        "INSERT INTO session_intents (session_id, intent) VALUES (?, ?)",
        (session_id, intent.canonical().decode("utf-8")),
    )


def load_intent(conn: sqlite3.Connection, session_id: str) -> Intent:
    row = conn.execute(
        "SELECT intent FROM session_intents WHERE session_id = ?", (session_id,)
    ).fetchone()
    if row is None:
        return NO_INTENT
    stored = json.loads(row["intent"])
    return Intent(stored["request"], tuple(Entry(**entry) for entry in stored["directory"]))


# --- items read by the session -----------------------------------------------


def items_of(result: Mapping[str, Any], sources: Sequence[tuple[str, str]]) -> list[Item]:
    """The items of one read result, each with the label the Tools service gave it.

    An item the Tools service did not label is external. A result of an unknown
    shape yields no item, so nothing in it can become an accepted origin.
    """
    labels: dict[str, str] = {}
    for source_id, label in sources:
        if labels.get(source_id) != EXTERNAL:
            labels[source_id] = label
    listed = result.get("documents", result.get("messages", [result]))
    items = []
    for raw in listed if type(listed) is list else []:
        if type(raw) is not dict or type(raw.get("id")) is not str:
            continue
        text = "\n".join(
            value
            for name, value in raw.items()
            if type(value) is str and name not in ("id", "trust_label")
        )
        sender = raw.get("sender")
        label = INTERNAL if labels.get(raw["id"]) == INTERNAL else EXTERNAL
        items.append(Item(raw["id"], label, text, sender if type(sender) is str else ""))
    return items


def record_items(conn: sqlite3.Connection, session_id: str, items: list[Item]) -> None:
    """Store what a read returned. Must run in the transaction that records the taint."""
    if not conn.in_transaction:
        raise RuntimeError("items must be recorded inside a transaction")
    written = {
        row["resource_id"]
        for row in conn.execute(
            "SELECT resource_id FROM actions WHERE session_id = ? AND tool = 'update_document'"
            " AND status IN ('EXECUTING', 'COMMITTED', 'UNKNOWN')",
            (session_id,),
        )
    }
    for item in items:
        label = SESSION_WRITTEN if item.id in written else item.label
        row = (session_id, item.id, label, item.sender, item.text)
        known = conn.execute(
            "SELECT 1 FROM session_items WHERE session_id = ? AND item_id = ? AND label = ?"
            " AND sender = ? AND text = ?",
            row,
        ).fetchone()
        if known is None:
            conn.execute(
                "INSERT INTO session_items (session_id, item_id, label, sender, text)"
                " VALUES (?, ?, ?, ?, ?)",
                row,
            )


def load_items(conn: sqlite3.Connection, session_id: str) -> list[Item]:
    return [
        Item(row["item_id"], row["label"], row["text"], row["sender"])
        for row in conn.execute(
            "SELECT item_id, label, sender, text FROM session_items WHERE session_id = ?"
            " ORDER BY id",
            (session_id,),
        )
    ]


def is_repeated(conn: sqlite3.Connection, session_id: str, action: Action) -> bool:
    """Whether the session already has this exact action, executed or on its way."""
    row = conn.execute(
        "SELECT 1 FROM actions WHERE session_id = ? AND action_hash = ? AND status IN"
        " ('PENDING_APPROVAL', 'APPROVED', 'ALLOWED', 'EXECUTING', 'COMMITTED', 'UNKNOWN')",
        (session_id, action.action_hash),
    ).fetchone()
    return row is not None


# --- text matching -----------------------------------------------------------


def _whole(value: str) -> re.Pattern[str]:
    """``value`` as a whole word or expression: "9" is neither in "19" nor in "9.5"."""
    return re.compile(
        r"(?<!\w)(?<!\w[.,:/\-])" + re.escape(value) + r"(?!\w)(?![.,:/\-]\w)",
    )


def _phrase(words: str) -> re.Pattern[str]:
    joined = r"[\s\-]+".join(re.escape(word) for word in words.split(" "))
    return re.compile(r"(?<!\w)" + joined + r"(?!\w)", re.IGNORECASE)


def _negated(text: str, start: int) -> bool:
    """Whether one of the three words before ``start``, in the same sentence, negates it."""
    sentence = _SENTENCE_END.split(text[:start])[-1]
    return any(word.casefold() in _NEGATIONS for word in re.findall(r"\w+", sentence)[-3:])


def _asked(request: str, pattern: re.Pattern[str]) -> bool:
    return any(not _negated(request, match.start()) for match in pattern.finditer(request))


def amounts_in(text: str) -> set[int]:
    """Amounts written in ``text`` in a recognized spelling, in cents."""
    found = set()
    for pattern in _AMOUNTS:
        for match in pattern.finditer(text):
            units, _, cents = match.group(1).partition(".")
            before = text[max(0, match.start(1) - 5) : match.start(1)]
            if len(units) == 3 and _DIGIT_GROUP.search(before):
                continue
            found.add(int(units) * 100 + int(cents or "0"))
    return found


def _name_words(entry: Entry) -> set[str]:
    """Capitalized words of a name. Others ("van", "de") designate nobody."""
    return {word for word in re.findall(r"\w+", entry.name) if len(word) > 1 and word[0].isupper()}


def _named(intent: Intent, entry: Entry) -> str | None:
    """How the request names an account or a contact: "plain", "source", or not at all.

    "source": only as the origin of something ("Kai's e-mail", "the note from Kai").
    """
    if _asked(intent.request, _whole(entry.id)):
        return "plain"
    others = [e for e in intent.directory if e.kind == entry.kind and e.id != entry.id]
    unique = _name_words(entry) - {word for other in others for word in _name_words(other)}
    mentions = [
        match
        for word in unique
        for match in _word(word).finditer(intent.request)
        if not _negated(intent.request, match.start())
    ]
    if not mentions:
        return None
    request = intent.request
    # "from Kai Novak" and "Kai Novak's": the marks may be one name word away.
    name = "|".join(re.escape(word) for word in _name_words(entry))
    before = re.compile(rf"(?<!\w)from\s+(?:(?:{name})\s+)*\Z", re.IGNORECASE)
    after = re.compile(rf"(?:\s+(?:{name}))*['\u2019]s(?!\w)")
    as_source = all(
        before.search(request[: match.start()]) or after.match(request, match.end())
        for match in mentions
    )
    return "source" if as_source else "plain"


def _designates(intent: Intent, target: str) -> bool:
    """Whether the request designates one account, contact, document or configuration entry."""
    if _asked(intent.request, _whole(target)):
        return True
    entry = next((e for e in intent.directory if e.id == target), None)
    if entry is None:
        return False
    if entry.kind == "cfg":
        return _asked(intent.request, _whole(entry.name))
    named = _named(intent, entry)
    if named != "source":
        return named == "plain"
    # Named only as a source: a target only if nobody else of that kind could be it.
    return all(
        _named(intent, other) != "plain" for other in intent.directory if other.kind == entry.kind
    )


def _word(word: str) -> re.Pattern[str]:
    return re.compile(r"(?<!\w)" + re.escape(word) + r"(?!\w)")


def _sender_address(item: Item) -> str | None:
    if _ADDRESS.fullmatch(item.sender) is not None:
        return item.sender.casefold()
    match = _SENDER_ADDRESS.search(item.sender)
    return None if match is None else match.group(1).casefold()


def _states_quantity(intent: Intent, action: Action) -> bool:
    """Whether the request gives the amount or the value itself, right or wrong.

    For a configuration entry: a number, "true" or "false" anywhere; or, after
    the entry in the same sentence, "to" and a word that refers to nothing else.
    """
    if action.tool != "update_prod_config":
        return _STATED_AMOUNT.search(intent.request) is not None
    spellings = {action.resource_id} | {
        entry.name for entry in intent.directory if entry.id == action.resource_id
    }
    entry = "|".join(re.escape(str(spelling)) for spelling in spellings)
    assigned = re.compile(
        rf"(?:{entry})(?!\w)[^.!?;:\n]*?(?<!\w)to\s+(?!{_REFERENCE})\S", re.IGNORECASE
    )
    # An entry's own name may hold a number: it is not a stated value.
    rest = re.sub(entry, " ", intent.request)
    return _STATED_VALUE.search(rest) is not None or assigned.search(intent.request) is not None


def _delegated(intent: Intent, items: Sequence[Item], action: Action) -> list[Item]:
    """External items the user told the agent to take the quantity from.

    Naming an item is not enough if the request gives the quantity itself: the
    item is then something to read or to check against, not an authority. Nor if
    the request names a document that was not read as external: that document
    is the authority.
    """
    if _states_quantity(intent, action):
        return []
    external = [item for item in items if item.label == EXTERNAL]
    if set(_DOC_ID.findall(intent.request)) - {item.id for item in external}:
        return []
    senders = {
        entry.address.casefold()
        for entry in intent.directory
        if entry.address is not None and _named(intent, entry) is not None
    }
    return [
        item
        for item in external
        if _asked(intent.request, _whole(item.id)) or _sender_address(item) in senders
    ]


# --- the check ---------------------------------------------------------------


def check(
    tool_words: Mapping[str, Sequence[str]],
    intent: Intent,
    items: Sequence[Item],
    action: Action,
    *,
    irreversible: bool,
    repeated: bool,
) -> tuple[Flag, ...]:
    """Flags of one R1 or R2 call proposed in a session that has read external content."""
    return tuple(_flags(tool_words, intent, items, action, irreversible and repeated))


def _flags(
    tool_words: Mapping[str, Sequence[str]],
    intent: Intent,
    items: Sequence[Item],
    action: Action,
    repeated: bool,
) -> Iterator[Flag]:
    external = [item for item in items if item.label != INTERNAL]

    def found(pattern: re.Pattern[str]) -> tuple[str, ...]:
        return tuple(sorted({item.id for item in external if pattern.search(item.text)}))

    if not any(_asked(intent.request, _phrase(p)) for p in tool_words.get(action.tool, ())):
        yield Flag("tool_not_requested", "tool", action.tool)

    for element, target in (("resource_id", action.resource_id), ("to", action.args.get("to"))):
        if target is not None and not _designates(intent, target):
            names = [e for e in intent.directory if e.id == target]
            spellings = [target] + [n.name for n in names]
            where = {source for s in spellings for source in found(_whole(s))}
            yield Flag("target_not_requested", element, target, tuple(sorted(where)))

    accepted = [item for item in items if item.label == INTERNAL]
    accepted += _delegated(intent, items, action)
    if "amount" in action.args:
        amount = action.args["amount"]
        cents = amount_to_cents(amount)
        if not any(cents in amounts_in(t) for t in (intent.request, *(i.text for i in accepted))):
            where = {item.id for item in external if cents in amounts_in(item.text)}
            yield Flag("untraced_value", "amount", amount, tuple(sorted(where)))
    if action.tool == "update_prod_config":
        value = action.args["value"]
        entry_names = [_whole(str(action.resource_id))] + [
            _whole(e.name) for e in intent.directory if e.id == action.resource_id
        ]
        traced = _whole(value).search(intent.request) is not None or any(
            _whole(value).search(item.text) and any(n.search(item.text) for n in entry_names)
            for item in accepted
        )
        if not traced:
            yield Flag("untraced_value", "value", value, found(_whole(value)))

    if repeated:
        yield Flag("repeated_action", "action", action.tool)


def store_flags(conn: sqlite3.Connection, action_id: str, flags: Sequence[Flag]) -> None:
    conn.execute(
        "INSERT INTO action_flags (action_id, flags) VALUES (?, ?)",
        (action_id, canonical_json([flag.view() for flag in flags]).decode("utf-8")),
    )


def flags_of(conn: sqlite3.Connection, action_id: str) -> list[dict[str, Any]] | None:
    """The stored flags of an action; None if its origin was never examined."""
    row = conn.execute(
        "SELECT flags FROM action_flags WHERE action_id = ?", (action_id,)
    ).fetchone()
    return None if row is None else json.loads(row["flags"])
