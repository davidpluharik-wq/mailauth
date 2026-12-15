"""Data types shared by the mailauth modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class TxtRecord:
    """One TXT record parsed from the input file."""

    owner: str
    text: str
    line: int = 0


@dataclass(frozen=True)
class Finding:
    """A single lint finding."""

    kind: str
    subject: str
    code: str
    severity: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }


@dataclass(frozen=True)
class SpfReport:
    """Result of linting one SPF record."""

    domain: str
    lookups: int
    void_lookups: int
    terms: int
    all_qualifier: Optional[str] = None
    redirect: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "domain": self.domain,
            "lookups": self.lookups,
            "void_lookups": self.void_lookups,
            "terms": self.terms,
            "findings": [finding.to_dict() for finding in self.findings],
        }
        if self.all_qualifier is not None:
            data["all_qualifier"] = self.all_qualifier
        if self.redirect is not None:
            data["redirect"] = self.redirect
        return data


@dataclass(frozen=True)
class KeyInfo:
    """Decoded DKIM public key details."""

    key_type: str
    bits: int

    def to_dict(self) -> Dict[str, Any]:
        return {"key_type": self.key_type, "bits": self.bits}


@dataclass(frozen=True)
class DkimReport:
    """Result of linting one DKIM selector record."""

    selector: str
    domain: str
    subject: str
    tags: Dict[str, str] = field(default_factory=dict)
    key: Optional[KeyInfo] = None
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "selector": self.selector,
            "domain": self.domain,
            "subject": self.subject,
            "key": self.key.to_dict() if self.key is not None else None,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class DmarcReport:
    """Result of linting one DMARC record."""

    domain: str
    subject: str
    policy: Optional[str] = None
    subdomain_policy: Optional[str] = None
    pct: int = 100
    adkim: str = "r"
    aspf: str = "r"
    tags: Dict[str, str] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "subject": self.subject,
            "policy": self.policy,
            "subdomain_policy": self.subdomain_policy,
            "pct": self.pct,
            "adkim": self.adkim,
            "aspf": self.aspf,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class LintResult:
    """Combined result of linting a records file."""

    spf: List[SpfReport] = field(default_factory=list)
    dkim: List[DkimReport] = field(default_factory=list)
    dmarc: List[DmarcReport] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def errors(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "warning")

    @property
    def ok(self) -> bool:
        return not self.findings

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": self.errors,
            "warnings": self.warnings,
            "records": {
                "spf": [report.to_dict() for report in self.spf],
                "dkim": [report.to_dict() for report in self.dkim],
                "dmarc": [report.to_dict() for report in self.dmarc],
            },
            "findings": [finding.to_dict() for finding in self.findings],
        }
