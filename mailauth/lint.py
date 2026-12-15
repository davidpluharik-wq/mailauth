"""Combine record classification with SPF, DKIM and DMARC linting."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from mailauth.dkim import lint_dkim, split_dkim_owner
from mailauth.dmarc import lint_dmarc
from mailauth.dns import DnsView
from mailauth.model import DkimReport, DmarcReport, Finding, LintResult, SpfReport, TxtRecord
from mailauth.records import read_records_file, validate_name
from mailauth.spf import is_spf_record, lint_spf


def _group_texts(records: List[TxtRecord]) -> Dict[str, List[str]]:
    grouped: Dict[str, List[str]] = {}
    for record in records:
        grouped.setdefault(record.owner, []).append(record.text)
    return grouped


def lint_txt_records(records: List[TxtRecord], dns: Optional[DnsView] = None) -> LintResult:
    """Lint a list of TXT records against an optional offline DNS snapshot."""

    grouped = _group_texts(records)
    view = (dns if dns is not None else DnsView({})).with_txt(grouped)
    spf_reports: List[SpfReport] = []
    dkim_reports: List[DkimReport] = []
    dmarc_reports: List[DmarcReport] = []

    for owner in sorted(grouped):
        texts = grouped[owner]
        if owner.startswith("_dmarc."):
            domain = owner[len("_dmarc.") :]
            if not domain or not validate_name(domain):
                continue
            report = lint_dmarc(domain, texts[0])
            if len(texts) > 1:
                report.findings.insert(
                    0,
                    Finding(
                        "dmarc",
                        domain,
                        "dmarc-multiple",
                        "error",
                        "domain publishes {} DMARC TXT records; only one is allowed".format(
                            len(texts)
                        ),
                    ),
                )
            dmarc_reports.append(report)
            continue
        dkim_parts = split_dkim_owner(owner)
        if dkim_parts is not None:
            selector, domain = dkim_parts
            report = lint_dkim(selector, domain, texts[0])
            if len(texts) > 1:
                report.findings.append(
                    Finding(
                        "dkim",
                        report.subject,
                        "dkim-multiple-records",
                        "warning",
                        "selector publishes {} TXT records; only the first was checked".format(
                            len(texts)
                        ),
                    )
                )
            dkim_reports.append(report)
            continue
        spf_texts = [text for text in texts if is_spf_record(text)]
        if not spf_texts:
            continue
        report = lint_spf(owner, spf_texts[0], view)
        if len(spf_texts) > 1:
            report.findings.insert(
                0,
                Finding(
                    "spf",
                    owner,
                    "spf-multiple",
                    "error",
                    "domain publishes {} SPF records; RFC 7208 allows only one".format(
                        len(spf_texts)
                    ),
                ),
            )
        spf_reports.append(report)

    spf_reports.sort(key=lambda report: report.domain)
    dkim_reports.sort(key=lambda report: (report.subject, report.selector, report.domain))
    dmarc_reports.sort(key=lambda report: report.domain)

    findings: List[Finding] = []
    for report in spf_reports:
        findings.extend(report.findings)
    for report in dkim_reports:
        findings.extend(report.findings)
    for report in dmarc_reports:
        findings.extend(report.findings)
    return LintResult(
        spf=spf_reports,
        dkim=dkim_reports,
        dmarc=dmarc_reports,
        findings=findings,
    )


def lint_file(records_path: Path, dns_path: Optional[Path] = None) -> LintResult:
    """Read records (and an optional DNS snapshot) and lint them."""

    records = read_records_file(Path(records_path))
    view = DnsView.from_file(Path(dns_path)) if dns_path is not None else None
    return lint_txt_records(records, view)
