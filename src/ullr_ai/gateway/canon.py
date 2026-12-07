"""Canon v1: strict JSON parsing, canonical JSON encoding, free-text rules, action hash.

SECURITY-CRITICAL: manual review required for any change to this module.

The rules are specified in docs/ARCHITECTURE.md section 4. Nothing here normalizes:
an input that is not already in canonical form is rejected. Any change of
behaviour requires a new CANON_VERSION, which invalidates outstanding approvals.
"""

import hashlib
import json
import unicodedata
from typing import Any

CANON_VERSION = 1

# NFC and general categories come from the interpreter's Unicode database.
# Canon v1 is defined against this exact version (Python 3.12).
UNICODE_VERSION = "15.0.0"

# Verified Unicode databases, each with the inclusive ranges of code points it
# assigns that are unassigned (Cn) in UNICODE_VERSION. Canon v1 keeps rejecting
# those code points, so it accepts and rejects the same text on every verified
# version. A version is added here only together with its complete delta and
# the tests that pin it (tests/test_canon.py): for every other code point the
# general category, the combining class and the NFC and NFD forms must be the
# same as in UNICODE_VERSION. Never widen this table without that verification.
_ASSIGNED_SINCE_BASELINE: dict[str, tuple[tuple[int, int], ...]] = {
    "15.0.0": (),
    # Python 3.13: 627 code points, no change to any code point assigned in 15.0.0.
    "15.1.0": ((0x2FFC, 0x2FFF), (0x31EF, 0x31EF), (0x2EBF0, 0x2EE5D)),
}
VERIFIED_UNICODE_VERSIONS = frozenset(_ASSIGNED_SINCE_BASELINE)


def _unassigned_in_baseline(unidata_version: str) -> tuple[tuple[int, int], ...]:
    """Delta ranges of a verified Unicode database. Any other version is refused."""
    if unidata_version not in _ASSIGNED_SINCE_BASELINE:
        raise RuntimeError(
            f"canon v1 is verified for Unicode {', '.join(sorted(VERIFIED_UNICODE_VERSIONS))};"
            f" this interpreter has Unicode {unidata_version}, which is not supported"
        )
    return _ASSIGNED_SINCE_BASELINE[unidata_version]


# Fails at import on an unverified database: the Gateway must not start on it.
_UNASSIGNED_IN_BASELINE = _unassigned_in_baseline(unicodedata.unidata_version)

MAX_INT = 2**53 - 1
MAX_DEPTH = 32
MAX_BYTES = 262_144

# Longest decimal token of an in-range integer: "-9007199254740991".
_MAX_INT_TOKEN_LEN = 17

# Control, format (zero-width, bidi), surrogate, private-use, unassigned,
# line separator, paragraph separator.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


class CanonError(ValueError):
    """Input rejected by canon v1."""


def _reject_float(token: str) -> Any:
    raise CanonError("floats are not allowed")


def _reject_constant(token: str) -> Any:
    raise CanonError(f"{token} is not allowed")


def _parse_int(token: str) -> int:
    if token == "-0":  # noqa: S105 (numeric token, not a secret)
        raise CanonError("negative zero is not allowed")
    if len(token) > _MAX_INT_TOKEN_LEN:
        raise CanonError("integer out of range")
    value = int(token)
    if not -MAX_INT <= value <= MAX_INT:
        raise CanonError("integer out of range")
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise CanonError("duplicate key")
        obj[key] = value
    return obj


_DECODER = json.JSONDecoder(
    object_pairs_hook=_unique_pairs,
    parse_float=_reject_float,
    parse_int=_parse_int,
    parse_constant=_reject_constant,
    strict=True,
)


def _check_string(value: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonError("string is not valid Unicode (lone surrogate)") from None


def _check_value(value: Any, depth: int) -> None:
    """Accept only the JSON data model of canon v1, with exact Python types."""
    kind = type(value)
    if value is None or kind is bool:
        return
    if kind is str:
        _check_string(value)
        return
    if kind is int:
        if not -MAX_INT <= value <= MAX_INT:
            raise CanonError("integer out of range")
        return
    if kind is list or kind is dict:
        if depth >= MAX_DEPTH:
            raise CanonError("nesting too deep")
        if kind is list:
            for item in value:
                _check_value(item, depth + 1)
            return
        for key, item in value.items():
            if type(key) is not str:
                raise CanonError("object keys must be strings")
            _check_string(key)
            _check_value(item, depth + 1)
        return
    raise CanonError(f"type {kind.__name__} is not allowed")


def parse_json_strict(data: bytes) -> Any:
    """Parse UTF-8 JSON bytes, rejecting everything canon v1 does not allow.

    Rejected: non-bytes input, oversized input, invalid UTF-8, BOM, duplicate
    keys at any depth, NaN/Infinity, every float, -0, out-of-range integers,
    lone surrogates, excessive nesting, trailing data.
    """
    if type(data) is not bytes:
        raise CanonError("input must be bytes")
    if len(data) > MAX_BYTES:
        raise CanonError("input too large")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise CanonError("input is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        raise CanonError("byte order mark is not allowed")
    try:
        value = _DECODER.decode(text)
    except CanonError:
        raise
    except (ValueError, RecursionError):
        raise CanonError("invalid JSON") from None
    _check_value(value, 0)
    return value


def canonical_json(value: Any) -> bytes:
    """Encode a value as canonical JSON bytes.

    UTF-8, non-ASCII not escaped, keys sorted by Unicode code point, no
    insignificant whitespace. Floats and any non-JSON type are rejected.
    """
    _check_value(value, 0)
    text = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return text.encode("utf-8")


def _is_unassigned_in_baseline(char: str) -> bool:
    """True for a code point this database assigns but UNICODE_VERSION does not."""
    code_point = ord(char)
    return any(first <= code_point <= last for first, last in _UNASSIGNED_IN_BASELINE)


def check_text(text: Any, *, multiline: bool = False) -> str:
    """Validate a free-text value and return it unchanged.

    The text must be NFC and must not contain any character from the forbidden
    categories, as defined by UNICODE_VERSION: a code point assigned only by a
    newer verified database is rejected as unassigned. U+000A is accepted only
    when ``multiline`` is true.
    """
    if type(text) is not str:
        raise CanonError("text must be a string")
    if not unicodedata.is_normalized("NFC", text):
        raise CanonError("text is not in NFC")
    for char in text:
        if multiline and char == "\n":
            continue
        if unicodedata.category(char) in _FORBIDDEN_CATEGORIES or _is_unassigned_in_baseline(char):
            raise CanonError(f"forbidden character U+{ord(char):04X}")
    return text


def action_hash(tool: str, resource_id: str | None, args: dict[str, Any]) -> str:
    """Hash of one canonical action. Callers pass already validated values."""
    preimage = canonical_json(
        {
            "args": args,
            "canon_version": CANON_VERSION,
            "resource_id": resource_id,
            "tool": tool,
        }
    )
    return "sha256:" + hashlib.sha256(preimage).hexdigest()
