"""Shared parser for ``tag=value; tag=value`` record syntax (DMARC and DKIM)."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

_TAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def parse_tags(
    text: str,
) -> Tuple[Dict[str, str], List[Tuple[str, str]], List[Tuple[str, str]]]:
    """Parse a semicolon-separated tag list.

    Returns ``(tags, ordered, problems)`` where ``tags`` keeps the first value
    of each lowercase tag, ``ordered`` is the sequence of parsed ``(tag, value)``
    pairs in input order, and ``problems`` contains ``("syntax"|"duplicate",
    message)`` entries.
    """

    tags: Dict[str, str] = {}
    ordered: List[Tuple[str, str]] = []
    problems: List[Tuple[str, str]] = []
    for raw in text.split(";"):
        segment = raw.strip()
        if not segment:
            continue
        if "=" not in segment:
            problems.append(("syntax", "tag specification {!r} has no '='".format(segment)))
            continue
        name, value = segment.split("=", 1)
        name = name.strip().lower()
        value = value.strip()
        if not name or not _TAG_RE.match(name):
            problems.append(("syntax", "invalid tag name {!r}".format(name)))
            continue
        if name in tags:
            problems.append(("duplicate", "duplicate tag {!r}".format(name)))
            continue
        tags[name] = value
        ordered.append((name, value))
    if not ordered and not problems:
        problems.append(("syntax", "tag list is empty"))
    return tags, ordered, problems
