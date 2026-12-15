"""Offline DNS snapshot used for SPF lookups."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from mailauth.errors import DnsError
from mailauth.records import normalize_name, validate_name


class DnsView:
    """Read-only view of TXT, A, MX and existence facts from a JSON snapshot.

    The snapshot is a JSON object mapping a domain name to an object with any of
    the optional keys ``txt`` (list of strings), ``a`` (list of IPv4/IPv6
    strings), ``mx`` (list of exchange host names) and ``exists`` (boolean).
    Missing names and missing lists mean "no answer" for offline lookups.
    """

    def __init__(self, entries: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        normalized: Dict[str, Dict[str, Any]] = {}
        for raw_name, raw_entry in (entries or {}).items():
            entry = raw_entry if isinstance(raw_entry, dict) else {}
            normalized[normalize_name(raw_name)] = {
                "txt": list(entry.get("txt", [])),
                "a": list(entry.get("a", [])),
                "mx": list(entry.get("mx", [])),
                "exists": bool(entry.get("exists", False)),
            }
        self._entries = normalized

    @classmethod
    def from_data(cls, data: Any) -> "DnsView":
        if not isinstance(data, dict):
            raise DnsError("DNS snapshot must be a JSON object")
        entries: Dict[str, Dict[str, Any]] = {}
        for raw_name, raw_entry in data.items():
            if not isinstance(raw_name, str):
                raise DnsError("DNS snapshot names must be strings")
            name = normalize_name(raw_name)
            if not validate_name(name):
                raise DnsError("DNS snapshot has invalid name {!r}".format(raw_name))
            if name in entries:
                raise DnsError("DNS snapshot lists {} more than once".format(name))
            if not isinstance(raw_entry, dict):
                raise DnsError("DNS snapshot entry {} must be an object".format(name))
            allowed = {"txt", "a", "mx", "exists"}
            unknown = sorted(set(raw_entry) - allowed)
            if unknown:
                raise DnsError(
                    "DNS snapshot entry {} has unknown key {!r}".format(name, unknown[0])
                )
            entry: Dict[str, Any] = {}
            for key in ("txt", "a", "mx"):
                values = raw_entry.get(key, [])
                if not isinstance(values, list) or any(
                    not isinstance(value, str) for value in values
                ):
                    raise DnsError(
                        "DNS snapshot entry {} field {!r} must be a list of strings".format(
                            name, key
                        )
                    )
                entry[key] = list(values)
            exists = raw_entry.get("exists", False)
            if not isinstance(exists, bool):
                raise DnsError(
                    "DNS snapshot entry {} field 'exists' must be a boolean".format(name)
                )
            entry["exists"] = exists
            entries[name] = entry
        return cls(entries)

    @classmethod
    def from_file(cls, path: Path) -> "DnsView":
        path = Path(path)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise DnsError("cannot read {}: file is not valid UTF-8".format(path)) from None
        except OSError as exc:
            raise DnsError("cannot read {}: {}".format(path, exc.strerror or exc)) from None
        try:
            data = json.loads(text)
        except (ValueError, TypeError) as exc:
            raise DnsError("DNS snapshot {} is not valid JSON: {}".format(path, exc)) from None
        return cls.from_data(data)

    def with_txt(self, extra: Dict[str, List[str]]) -> "DnsView":
        """Return a view with additional TXT answers merged in."""

        merged = {name: dict(entry) for name, entry in self._entries.items()}
        for raw_name, texts in extra.items():
            name = normalize_name(raw_name)
            entry = merged.get(name)
            if entry is None:
                merged[name] = {"txt": list(texts), "a": [], "mx": [], "exists": False}
            else:
                entry["txt"] = list(texts) + [item for item in entry["txt"] if item not in texts]
        return DnsView(merged)

    def txt(self, name: str) -> List[str]:
        entry = self._entries.get(normalize_name(name))
        return list(entry["txt"]) if entry else []

    def has_a(self, name: str) -> bool:
        entry = self._entries.get(normalize_name(name))
        return bool(entry and entry["a"])

    def has_mx(self, name: str) -> bool:
        entry = self._entries.get(normalize_name(name))
        return bool(entry and entry["mx"])

    def exists(self, name: str) -> bool:
        entry = self._entries.get(normalize_name(name))
        if not entry:
            return False
        return bool(entry["exists"] or entry["txt"] or entry["a"] or entry["mx"])


def empty_view() -> DnsView:
    return DnsView({})
