"""Parse a small DNS master-file subset containing IN TXT records."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from mailauth.errors import InputError, RecordError
from mailauth.model import TxtRecord

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize_name(name: str) -> str:
    """Lowercase a DNS name and strip its trailing dot."""

    cleaned = name.strip()
    if cleaned == ".":
        return "."
    return cleaned.rstrip(".").lower()


def validate_name(name: str) -> bool:
    """Return True when ``name`` is a plausible DNS owner name."""

    if not name or len(name) > 253:
        return False
    if name == ".":
        return True
    labels = name.split(".")
    if any(not _LABEL_RE.match(label) for label in labels):
        return False
    if len(labels[-1]) > 63:
        return False
    return True


def _strip_comment(line: str) -> str:
    """Remove an unquoted ``;`` comment."""

    out: List[str] = []
    quoted = False
    escaped = False
    for char in line:
        if escaped:
            out.append(char)
            escaped = False
            continue
        if char == "\\" and quoted:
            out.append(char)
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
            out.append(char)
            continue
        if char == ";" and not quoted:
            break
        out.append(char)
    if quoted:
        raise RecordError("unterminated quoted string")
    return "".join(out)


def _parse_quoted(text: str) -> str:
    """Decode one or more quoted TXT strings and concatenate their contents."""

    parts: List[str] = []
    index = 0
    length = len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        if text[index] != '"':
            raise RecordError("TXT data must be quoted")
        index += 1
        chunk: List[str] = []
        closed = False
        while index < length:
            char = text[index]
            if char == "\\":
                if index + 1 >= length:
                    raise RecordError("dangling escape in TXT data")
                nxt = text[index + 1]
                if nxt.isdigit():
                    digits = text[index + 1 : index + 4]
                    if len(digits) != 3 or not digits.isdigit():
                        raise RecordError("invalid decimal escape in TXT data")
                    value = int(digits)
                    if value > 255:
                        raise RecordError("decimal escape out of range in TXT data")
                    chunk.append(chr(value))
                    index += 4
                else:
                    chunk.append(nxt)
                    index += 2
                continue
            if char == '"':
                closed = True
                index += 1
                break
            chunk.append(char)
            index += 1
        if not closed:
            raise RecordError("unterminated quoted string")
        parts.append("".join(chunk))
    if not parts:
        raise RecordError("TXT record has no data")
    text = "".join(parts)
    if text == "":
        raise RecordError("TXT record has no data")
    return text


def parse_line(line: str, line_number: int = 0) -> TxtRecord:
    """Parse one ``owner [TTL] [IN] TXT <quoted data>`` line."""

    try:
        cleaned = _strip_comment(line).strip()
    except RecordError as exc:
        raise RecordError("line {}: {}".format(line_number, exc)) from None
    if not cleaned:
        raise RecordError("line {}: empty record".format(line_number))
    # Split off the quoted section so whitespace inside strings is preserved.
    quote_at = cleaned.find('"')
    if quote_at < 0:
        raise RecordError("line {}: TXT record has no quoted data".format(line_number))
    head = cleaned[:quote_at].split()
    data = cleaned[quote_at:]
    if len(head) < 2:
        raise RecordError("line {}: expected owner, class, TXT and quoted data".format(line_number))
    owner = normalize_name(head[0])
    if not validate_name(owner):
        raise RecordError("line {}: invalid owner name {!r}".format(line_number, head[0]))
    rest = head[1:]
    if rest and re.match(r"^[0-9]+[smhdwSMHDW]?$", rest[0]):
        rest = rest[1:]
    if rest and rest[0].upper() in ("IN", "CH", "HS"):
        if rest[0].upper() != "IN":
            raise RecordError("line {}: only IN class is supported".format(line_number))
        rest = rest[1:]
    if not rest or rest[0].upper() != "TXT" or len(rest) != 1:
        raise RecordError("line {}: only IN TXT records are supported".format(line_number))
    try:
        text = _parse_quoted(data)
    except RecordError as exc:
        raise RecordError("line {}: {}".format(line_number, exc)) from None
    return TxtRecord(owner=owner, text=text, line=line_number)


def parse_records(text: str) -> List[TxtRecord]:
    """Parse records file text into TXT records in input order."""

    records: List[TxtRecord] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        records.append(parse_line(line, number))
    return records


def read_records_file(path: Path) -> List[TxtRecord]:
    """Read and parse a records file, reporting I/O errors as InputError."""

    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise InputError("cannot read {}: file is not valid UTF-8".format(path)) from None
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from None
    return parse_records(text)


def split_txt_groups(records: List[TxtRecord]) -> List[Tuple[str, List[TxtRecord]]]:
    """Group records by normalized owner, preserving first-seen owner order."""

    order: List[str] = []
    groups: dict = {}
    for record in records:
        if record.owner not in groups:
            groups[record.owner] = []
            order.append(record.owner)
        groups[record.owner].append(record)
    return [(owner, groups[owner]) for owner in order]
