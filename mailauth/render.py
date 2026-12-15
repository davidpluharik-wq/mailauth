"""Text rendering for lint results and decoded keys."""

from __future__ import annotations

from typing import List

from mailauth.model import Finding, KeyInfo, LintResult


def _plural(count: int, word: str) -> str:
    return "{} {}".format(count, word if count == 1 else word + "s")


def _finding_lines(findings: List[Finding]) -> List[str]:
    return [
        "  {} [{}] {}".format(finding.severity, finding.code, finding.message)
        for finding in findings
    ]


def render_lint(result: LintResult) -> str:
    lines: List[str] = []
    for report in result.spf:
        lines.append(
            "spf {}: {}, {}".format(
                report.domain,
                _plural(report.lookups, "lookup"),
                _plural(report.void_lookups, "void lookup"),
            )
        )
        lines.extend(_finding_lines(report.findings))
    for report in result.dkim:
        if report.key is not None:
            detail = "{} {} bits".format(report.key.key_type, report.key.bits)
        else:
            detail = "key unavailable"
        lines.append("dkim {}: {}".format(report.subject, detail))
        lines.extend(_finding_lines(report.findings))
    for report in result.dmarc:
        lines.append(
            "dmarc {}: p={} sp={} pct={} adkim={} aspf={}".format(
                report.domain,
                report.policy if report.policy is not None else "-",
                report.subdomain_policy if report.subdomain_policy is not None else "-",
                report.pct,
                report.adkim,
                report.aspf,
            )
        )
        lines.extend(_finding_lines(report.findings))
    if result.findings:
        lines.append(
            "{}: {}, {}".format(
                _plural(len(result.findings), "finding"),
                _plural(result.errors, "error"),
                _plural(result.warnings, "warning"),
            )
        )
    else:
        lines.append("no findings")
    return "\n".join(lines) + "\n"


def render_key(key: KeyInfo) -> str:
    return "{} {} bits\n".format(key.key_type, key.bits)
