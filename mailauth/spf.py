"""Offline SPF (RFC 7208) record parser and linter."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from mailauth.dns import DnsView
from mailauth.model import Finding, SpfReport
from mailauth.records import normalize_name, validate_name

MAX_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2

_TERM_RE = re.compile(r"^([A-Za-z0-9]+)(?::(.*?))?(?:/([0-9]+))?$")
_MODIFIER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9._-]*)=(.*)$")
_MACRO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

_MECHANISMS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists")
_MODIFIERS = ("redirect", "exp")
_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists")


@dataclass(frozen=True)
class Term:
    """One SPF mechanism or modifier."""

    raw: str
    qualifier: str
    name: str
    value: Optional[str] = None
    cidr: Optional[int] = None
    modifier: bool = False


def is_spf_record(text: str) -> bool:
    """Return True when ``text`` is an SPF version 1 TXT record."""

    tokens = text.split()
    return bool(tokens) and tokens[0].lower() == "v=spf1"


def _check_macros(value: str) -> bool:
    """Validate the shape of SPF macro escapes and expansions in a value."""

    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char != "%":
            index += 1
            continue
        if index + 1 >= length:
            return False
        nxt = value[index + 1]
        if nxt in "%_-":
            index += 2
            continue
        if nxt == "{":
            close = value.find("}", index + 2)
            if close < 0:
                return False
            body = value[index + 2 : close]
            if not body or not _MACRO_NAME_RE.match(body):
                return False
            index = close + 1
            continue
        return False
    return True


def _domain_or_macro(value: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (normalized domain, None) or (None, error message)."""

    if "%" in value:
        if not _check_macros(value):
            return None, "invalid SPF macro in {!r}".format(value)
        return value, None
    name = normalize_name(value)
    if not validate_name(name):
        return None, "invalid domain {!r}".format(value)
    return name, None


def _has_macro(value: Optional[str]) -> bool:
    return value is not None and "%" in value


def _parse_spf_text(
    text: str,
) -> Tuple[List[Term], List[Tuple[str, str]], List[Tuple[str, str]]]:
    """Parse SPF terms into (terms, errors, warnings) with stable codes."""

    terms: List[Term] = []
    errors: List[Tuple[str, str]] = []
    warnings: List[Tuple[str, str]] = []
    tokens = text.split()
    if not tokens or tokens[0].lower() != "v=spf1":
        errors.append(("spf-version", "record must start with v=spf1"))
        return terms, errors, warnings
    for token in tokens[1:]:
        raw = token
        qualifier = "+"
        explicit = False
        body = token
        if body and body[0] in "+-~?":
            qualifier = body[0]
            explicit = True
            body = body[1:]
        if not body:
            errors.append(("spf-invalid-mechanism", "empty mechanism in {!r}".format(raw)))
            continue
        modifier_match = _MODIFIER_RE.match(body)
        if modifier_match:
            if explicit:
                errors.append(
                    (
                        "spf-invalid-mechanism",
                        "modifier {!r} must not have a qualifier".format(raw),
                    )
                )
                continue
            name = modifier_match.group(1).lower()
            value = modifier_match.group(2)
            if name in _MECHANISMS:
                errors.append(
                    (
                        "spf-invalid-mechanism",
                        "mechanism {!r} does not take =value".format(name),
                    )
                )
                continue
            if name in _MODIFIERS:
                if not value:
                    errors.append(
                        (
                            "spf-invalid-mechanism",
                            "modifier {!r} needs a value".format(name),
                        )
                    )
                    continue
                if name == "redirect":
                    domain, problem = _domain_or_macro(value)
                    if problem:
                        code = "spf-invalid-macro" if "%" in value else "spf-invalid-domain"
                        errors.append((code, "redirect: {}".format(problem)))
                        continue
                    terms.append(
                        Term(
                            raw=raw,
                            qualifier=qualifier,
                            name=name,
                            value=domain,
                            modifier=True,
                        )
                    )
                else:
                    terms.append(
                        Term(
                            raw=raw,
                            qualifier=qualifier,
                            name=name,
                            value=value,
                            modifier=True,
                        )
                    )
            else:
                warnings.append(
                    (
                        "spf-unknown-modifier",
                        "unknown modifier {!r} is ignored by receivers".format(name),
                    )
                )
                terms.append(
                    Term(
                        raw=raw,
                        qualifier=qualifier,
                        name=name,
                        value=value,
                        modifier=True,
                    )
                )
            continue
        match = _TERM_RE.match(body)
        if not match:
            errors.append(("spf-invalid-mechanism", "malformed mechanism {!r}".format(raw)))
            continue
        name = match.group(1).lower()
        value = match.group(2)
        cidr_text = match.group(3)
        if name not in _MECHANISMS:
            errors.append(("spf-invalid-mechanism", "unknown mechanism {!r}".format(raw)))
            continue
        cidr: Optional[int] = None
        if cidr_text is not None:
            try:
                cidr = int(cidr_text)
            except ValueError:
                errors.append(("spf-bad-cidr", "invalid CIDR in {!r}".format(raw)))
                continue
        if name == "all":
            if value is not None or cidr is not None:
                errors.append(("spf-invalid-mechanism", "'all' takes no value or CIDR"))
                continue
            terms.append(Term(raw=raw, qualifier=qualifier, name=name))
            continue
        if name in ("ip4", "ip6"):
            if value is None or value == "":
                errors.append(("spf-invalid-mechanism", "{} needs an address".format(name)))
                continue
            address_cls = ipaddress.IPv4Address if name == "ip4" else ipaddress.IPv6Address
            max_prefix = 32 if name == "ip4" else 128
            prefix = max_prefix if cidr is None else cidr
            if prefix < 0 or prefix > max_prefix:
                errors.append(
                    (
                        "spf-bad-cidr",
                        "{} prefix /{} is out of range 0-{}".format(name, prefix, max_prefix),
                    )
                )
                continue
            try:
                address_cls(value)
            except ValueError:
                errors.append(
                    ("spf-invalid-mechanism", "invalid {} address {!r}".format(name, value))
                )
                continue
            if cidr is not None:
                network = "{}/{}".format(value, prefix)
                try:
                    ipaddress.ip_network(network, strict=False)
                except ValueError:
                    errors.append(("spf-bad-cidr", "invalid CIDR {!r}".format(network)))
                    continue
            terms.append(
                Term(
                    raw=raw,
                    qualifier=qualifier,
                    name=name,
                    value=value,
                    cidr=prefix if cidr is not None else None,
                )
            )
            continue
        if name in ("include", "exists"):
            if value is None or value == "":
                errors.append(("spf-invalid-mechanism", "{} needs a domain".format(name)))
                continue
            if cidr is not None:
                errors.append(("spf-invalid-mechanism", "{} takes no CIDR".format(name)))
                continue
            domain, problem = _domain_or_macro(value)
            if problem:
                code = "spf-invalid-macro" if "%" in value else "spf-invalid-domain"
                errors.append((code, "{}: {}".format(name, problem)))
                continue
            terms.append(Term(raw=raw, qualifier=qualifier, name=name, value=domain))
            continue
        if name in ("a", "mx", "ptr"):
            if name == "ptr" and cidr is not None:
                errors.append(("spf-invalid-mechanism", "ptr takes no CIDR"))
                continue
            if name in ("a", "mx") and cidr is not None and (cidr < 0 or cidr > 32):
                errors.append(
                    (
                        "spf-bad-cidr",
                        "{} prefix /{} is out of range 0-32".format(name, cidr),
                    )
                )
                continue
            domain: Optional[str] = None
            if value is not None:
                if value == "":
                    errors.append(("spf-invalid-mechanism", "{} domain is empty".format(name)))
                    continue
                domain, problem = _domain_or_macro(value)
                if problem:
                    code = "spf-invalid-macro" if "%" in value else "spf-invalid-domain"
                    errors.append((code, "{}: {}".format(name, problem)))
                    continue
            terms.append(Term(raw=raw, qualifier=qualifier, name=name, value=domain, cidr=cidr))
            continue
    return terms, errors, warnings


def _evaluate(
    domain: str,
    terms: List[Term],
    dns: DnsView,
    stack: List[str],
    sink: List[Finding],
    report_domain: str,
) -> Tuple[int, int]:
    """Count DNS lookups and void lookups for one SPF term list."""

    has_all = any(term.name == "all" and not term.modifier for term in terms)
    lookups = 0
    voids = 0

    def handle_target(term: Term, kind: str) -> Tuple[int, int]:
        nonlocal sink
        target = term.value or domain
        if target is None:
            return 0, 0
        if _has_macro(target):
            return 1, 0
        if target in stack:
            sink.append(
                Finding(
                    "spf",
                    report_domain,
                    "spf-include-loop",
                    "error",
                    "{} target {} loops back to a domain already being evaluated".format(
                        kind, target
                    ),
                )
            )
            return 1, 0
        answers = dns.txt(target)
        if not answers:
            code = "spf-redirect-invalid" if kind == "redirect" else "spf-include-invalid"
            sink.append(
                Finding(
                    "spf",
                    report_domain,
                    code,
                    "error",
                    "{} target {} has no TXT answers".format(kind, target),
                )
            )
            return 1, 1
        spf_texts = [item for item in answers if is_spf_record(item)]
        if len(spf_texts) > 1:
            sink.append(
                Finding(
                    "spf",
                    report_domain,
                    "spf-include-multiple",
                    "warning",
                    "{} target {} publishes {} SPF records".format(kind, target, len(spf_texts)),
                )
            )
        if not spf_texts:
            code = "spf-redirect-invalid" if kind == "redirect" else "spf-include-invalid"
            sink.append(
                Finding(
                    "spf",
                    report_domain,
                    code,
                    "error",
                    "{} target {} has no SPF record".format(kind, target),
                )
            )
            return 1, 0
        nested_terms, nested_errors, _ = _parse_spf_text(spf_texts[0])
        if nested_errors:
            code = "spf-redirect-invalid" if kind == "redirect" else "spf-include-invalid"
            sink.append(
                Finding(
                    "spf",
                    report_domain,
                    code,
                    "error",
                    "{} target {} has an invalid SPF record: {}".format(
                        kind, target, nested_errors[0][1]
                    ),
                )
            )
            return 1, 0
        nested_lookups, nested_voids = _evaluate(
            target, nested_terms, dns, stack + [target], sink, report_domain
        )
        return 1 + nested_lookups, nested_voids

    for term in terms:
        if term.modifier:
            if term.name == "redirect":
                if has_all:
                    continue
                added_lookups, added_voids = handle_target(term, "redirect")
                lookups += added_lookups
                voids += added_voids
            continue
        if term.name in _LOOKUP_MECHANISMS:
            lookups += 1
            if _has_macro(term.value):
                continue
            target = term.value or domain
            if term.name == "include":
                # The include query is handled below with TXT inspection.
                lookups -= 1
                added_lookups, added_voids = handle_target(term, "include")
                lookups += added_lookups
                voids += added_voids
            elif term.name == "a":
                if target is not None and not dns.has_a(target):
                    voids += 1
            elif term.name == "mx":
                if target is not None and not dns.has_mx(target):
                    voids += 1
            elif term.name == "ptr":
                if target is not None and not dns.exists(target):
                    voids += 1
            elif term.name == "exists":
                if target is not None and not dns.has_a(target):
                    voids += 1
    return lookups, voids


def lint_spf(domain: str, text: str, dns: Optional[DnsView] = None) -> SpfReport:
    """Lint an SPF record published for ``domain`` against an offline DNS view."""

    view = dns if dns is not None else DnsView({})
    domain = normalize_name(domain)
    terms, errors, warnings = _parse_spf_text(text)
    findings: List[Finding] = [
        Finding("spf", domain, code, "error", message) for code, message in errors
    ]
    findings.extend(Finding("spf", domain, code, "warning", message) for code, message in warnings)

    all_terms = [term for term in terms if term.name == "all" and not term.modifier]
    redirects = [term for term in terms if term.modifier and term.name == "redirect"]
    exps = [term for term in terms if term.modifier and term.name == "exp"]

    if len(redirects) > 1:
        findings.append(
            Finding("spf", domain, "spf-duplicate-modifier", "error", "duplicate redirect modifier")
        )
    if len(exps) > 1:
        findings.append(
            Finding("spf", domain, "spf-duplicate-modifier", "error", "duplicate exp modifier")
        )
    if len(redirects) > 1:
        redirects = redirects[:1]

    all_qualifier: Optional[str] = None
    if all_terms:
        first_all = all_terms[0]
        all_qualifier = first_all.qualifier
        all_index = terms.index(first_all)
        if all_index != len(terms) - 1:
            findings.append(
                Finding(
                    "spf",
                    domain,
                    "spf-all-not-last",
                    "error",
                    "terms appear after the all mechanism",
                )
            )
        if first_all.qualifier == "+":
            findings.append(
                Finding(
                    "spf",
                    domain,
                    "spf-allow-all",
                    "error",
                    "all mechanism has the + qualifier and authorizes every sender",
                )
            )
        elif first_all.qualifier == "?":
            findings.append(
                Finding(
                    "spf",
                    domain,
                    "spf-all-neutral",
                    "warning",
                    "all mechanism is neutral (?all); unmatched senders are not rejected",
                )
            )
        if redirects:
            findings.append(
                Finding(
                    "spf",
                    domain,
                    "spf-redirect-with-all",
                    "warning",
                    "redirect is ignored by receivers when an all mechanism is present",
                )
            )
    elif redirects:
        pass
    else:
        findings.append(
            Finding(
                "spf",
                domain,
                "spf-all-missing",
                "warning",
                "record has no all mechanism and no redirect; unmatched senders get Neutral",
            )
        )

    if any(term.name == "ptr" and not term.modifier for term in terms):
        findings.append(
            Finding(
                "spf",
                domain,
                "spf-ptr-deprecated",
                "warning",
                "ptr mechanism is slow and discouraged by RFC 7208",
            )
        )

    lookups, voids = _evaluate(domain, terms, view, [domain], findings, domain)
    if lookups > MAX_LOOKUPS:
        findings.append(
            Finding(
                "spf",
                domain,
                "spf-lookup-limit",
                "error",
                "SPF causes {} DNS lookups; RFC 7208 allows at most {}".format(
                    lookups, MAX_LOOKUPS
                ),
            )
        )
    if voids > MAX_VOID_LOOKUPS:
        findings.append(
            Finding(
                "spf",
                domain,
                "spf-void-lookup-limit",
                "error",
                "SPF causes {} void lookups; RFC 7208 allows at most {}".format(
                    voids, MAX_VOID_LOOKUPS
                ),
            )
        )

    redirect_value = redirects[0].value if redirects else None
    return SpfReport(
        domain=domain,
        lookups=lookups,
        void_lookups=voids,
        terms=len(terms),
        all_qualifier=all_qualifier,
        redirect=redirect_value,
        findings=findings,
    )
