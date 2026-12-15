"""Offline DMARC (RFC 7489) record parser and linter."""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from mailauth.model import DmarcReport, Finding
from mailauth.records import normalize_name
from mailauth.tags import parse_tags

POLICIES = ("none", "quarantine", "reject")
ALIGNMENTS = ("r", "s")
FO_VALUES = ("0", "1", "d", "s")
_KNOWN_TAGS = ("v", "p", "sp", "pct", "adkim", "aspf", "rua", "ruf", "fo", "rf", "ri")
_INT_RE = re.compile(r"^[0-9]+$")
_URI_RE = re.compile(r"^mailto:([^@\s!]+)@([^@\s!]+?)(?:!([0-9]+[kmgtKMGT]?))?$")


def _valid_uri(uri: str) -> bool:
    match = _URI_RE.match(uri)
    if not match:
        return False
    local, domain, size = match.group(1), match.group(2), match.group(3)
    if not local or not domain or any(char.isspace() for char in domain):
        return False
    if "." not in domain and len(domain) < 2:
        return False
    if size is not None and size[0] == "0" and len(size) > 1 and size[1].isdigit():
        return False
    return True


def _lint_uri_list(value: str, tag: str, domain: str, findings: List[Finding]) -> None:
    items = [item.strip() for item in value.split(",")]
    if not items or any(not item for item in items):
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-invalid-uri",
                "error",
                "{} must be a comma-separated list of mailto URIs".format(tag),
            )
        )
        return
    for item in items:
        if not _valid_uri(item):
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-invalid-uri",
                    "error",
                    "{} entry {!r} is not a valid mailto URI".format(tag, item),
                )
            )


def lint_dmarc(domain: str, text: str) -> DmarcReport:
    """Lint a DMARC record published at ``_dmarc.<domain>``."""

    domain = normalize_name(domain)
    tags, ordered, problems = parse_tags(text)
    findings: List[Finding] = []
    for kind, message in problems:
        code = "dmarc-duplicate-tag" if kind == "duplicate" else "dmarc-syntax"
        findings.append(Finding("dmarc", domain, code, "error", message))

    first_tag = ordered[0][0] if ordered else None
    v = tags.get("v")
    if v is None:
        if first_tag is not None:
            findings.append(
                Finding("dmarc", domain, "dmarc-version", "error", "v tag must be DMARC1")
            )
    elif v != "DMARC1":
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-version",
                "error",
                "v tag must be DMARC1 (found {!r})".format(v),
            )
        )
    elif first_tag != "v":
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-version-order",
                "error",
                "v tag must be the first tag in the record",
            )
        )

    p = tags.get("p")
    policy: Optional[str] = None
    if p is None or p == "":
        findings.append(
            Finding("dmarc", domain, "dmarc-policy-missing", "error", "p tag is required")
        )
    elif p.lower() not in POLICIES:
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-policy-invalid",
                "error",
                "p must be none, quarantine or reject (found {!r})".format(p),
            )
        )
    else:
        policy = p.lower()

    sp = tags.get("sp")
    subdomain_policy: Optional[str] = None
    if sp is not None and sp != "":
        if sp.lower() not in POLICIES:
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-policy-invalid",
                    "error",
                    "sp must be none, quarantine or reject (found {!r})".format(sp),
                )
            )
        else:
            subdomain_policy = sp.lower()
            if subdomain_policy == "none" and policy in ("quarantine", "reject"):
                findings.append(
                    Finding(
                        "dmarc",
                        domain,
                        "dmarc-subdomain-policy-weaker",
                        "warning",
                        "sp=none leaves subdomains unprotected while the domain policy is {}".format(
                            policy
                        ),
                    )
                )

    pct_value = tags.get("pct")
    pct = 100
    if pct_value is not None:
        if not _INT_RE.match(pct_value):
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-pct-invalid",
                    "error",
                    "pct must be an integer from 0 to 100 (found {!r})".format(pct_value),
                )
            )
        else:
            parsed = int(pct_value)
            if parsed < 0 or parsed > 100:
                findings.append(
                    Finding(
                        "dmarc",
                        domain,
                        "dmarc-pct-invalid",
                        "error",
                        "pct must be an integer from 0 to 100 (found {})".format(parsed),
                    )
                )
            else:
                pct = parsed
                if parsed == 0:
                    findings.append(
                        Finding(
                            "dmarc",
                            domain,
                            "dmarc-pct-zero",
                            "warning",
                            "pct=0 disables DMARC enforcement for every message",
                        )
                    )

    alignments: Dict[str, str] = {}
    for tag in ("adkim", "aspf"):
        value = tags.get(tag)
        if value is None:
            alignments[tag] = "r"
            continue
        lowered = value.lower()
        if lowered not in ALIGNMENTS:
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-alignment-invalid",
                    "error",
                    "{} must be r or s (found {!r})".format(tag, value),
                )
            )
            alignments[tag] = lowered if lowered else "r"
        else:
            alignments[tag] = lowered

    if "rua" in tags:
        if tags["rua"] == "":
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-invalid-uri",
                    "error",
                    "rua must not be empty",
                )
            )
        else:
            _lint_uri_list(tags["rua"], "rua", domain, findings)
    else:
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-rua-missing",
                "warning",
                "no rua tag; aggregate reports will not be requested",
            )
        )
    if "ruf" in tags:
        if tags["ruf"] == "":
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-invalid-uri",
                    "error",
                    "ruf must not be empty",
                )
            )
        else:
            _lint_uri_list(tags["ruf"], "ruf", domain, findings)

    fo = tags.get("fo")
    if fo is not None:
        pieces = fo.split(":")
        if any(piece not in FO_VALUES for piece in pieces) or any(piece == "" for piece in pieces):
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-fo-invalid",
                    "error",
                    "fo must be a colon-separated list of 0, 1, d or s (found {!r})".format(fo),
                )
            )
        elif "0" in pieces and len(pieces) > 1:
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-fo-invalid",
                    "error",
                    "fo=0 cannot be combined with other failure reporting options",
                )
            )

    rf = tags.get("rf")
    if rf is not None:
        if rf == "":
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-rf-invalid",
                    "error",
                    "rf must not be empty",
                )
            )
        elif rf.lower() != "afrf":
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-rf-unknown",
                    "warning",
                    "rf={!r} is not the standard afrf format".format(rf),
                )
            )

    ri = tags.get("ri")
    if ri is not None:
        if not _INT_RE.match(ri) or int(ri) < 1:
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-ri-invalid",
                    "error",
                    "ri must be a positive integer number of seconds (found {!r})".format(ri),
                )
            )

    for tag in ordered:
        name = tag[0]
        if name not in _KNOWN_TAGS:
            findings.append(
                Finding(
                    "dmarc",
                    domain,
                    "dmarc-unknown-tag",
                    "warning",
                    "unknown tag {!r} is ignored by receivers".format(name),
                )
            )

    if policy == "none":
        findings.append(
            Finding(
                "dmarc",
                domain,
                "dmarc-policy-none",
                "warning",
                "p=none requests no action; the domain is not protected by DMARC",
            )
        )

    return DmarcReport(
        domain=domain,
        subject="_dmarc.{}".format(domain),
        policy=policy,
        subdomain_policy=subdomain_policy,
        pct=pct,
        adkim=alignments.get("adkim", "r"),
        aspf=alignments.get("aspf", "r"),
        tags=tags,
        findings=findings,
    )
