"""Tests for the DMARC parser and linter."""

from __future__ import annotations

import unittest

from mailauth.dmarc import lint_dmarc


def codes(report):
    return [(finding.code, finding.severity) for finding in report.findings]


class DmarcTests(unittest.TestCase):
    def test_clean_record(self):
        report = lint_dmarc(
            "Example.TEST.",
            "v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s; aspf=r; "
            "rua=mailto:dmarc@example.test; ruf=mailto:forensic@example.test; "
            "fo=1:d:s; rf=afrf; ri=3600",
        )
        self.assertEqual(codes(report), [])
        self.assertEqual(report.domain, "example.test")
        self.assertEqual(report.subject, "_dmarc.example.test")
        self.assertEqual(report.policy, "reject")
        self.assertEqual(report.subdomain_policy, "quarantine")
        self.assertEqual(report.pct, 50)
        self.assertEqual(report.adkim, "s")
        self.assertEqual(report.aspf, "r")

    def test_defaults(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=quarantine; rua=mailto:a@example.test")
        self.assertEqual(codes(report), [])
        self.assertEqual(report.pct, 100)
        self.assertEqual(report.adkim, "r")
        self.assertEqual(report.aspf, "r")
        self.assertIsNone(report.subdomain_policy)

    def test_version_errors(self):
        report = lint_dmarc("example.test", "p=reject; v=DMARC1; rua=mailto:a@example.test")
        self.assertIn(("dmarc-version-order", "error"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC2; p=reject")
        self.assertIn(("dmarc-version", "error"), codes(report))
        report = lint_dmarc("example.test", "p=reject")
        self.assertIn(("dmarc-version", "error"), codes(report))
        report = lint_dmarc("example.test", "p=reject; rua=mailto:a@example.test")
        self.assertIn(("dmarc-version", "error"), codes(report))

    def test_policy_missing_and_invalid(self):
        report = lint_dmarc("example.test", "v=DMARC1; rua=mailto:a@example.test")
        self.assertIn(("dmarc-policy-missing", "error"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC1; p=bogus")
        self.assertIn(("dmarc-policy-invalid", "error"), codes(report))
        self.assertIsNone(report.policy)

    def test_policy_none_warning(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=none; rua=mailto:a@example.test")
        self.assertIn(("dmarc-policy-none", "warning"), codes(report))
        self.assertEqual(report.policy, "none")

    def test_subdomain_policy_weaker(self):
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; sp=none; rua=mailto:a@example.test"
        )
        self.assertIn(("dmarc-subdomain-policy-weaker", "warning"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC1; p=none; sp=none; rua=mailto:a@example.test")
        self.assertNotIn(("dmarc-subdomain-policy-weaker", "warning"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; sp=bogus")
        self.assertIn(("dmarc-policy-invalid", "error"), codes(report))

    def test_pct(self):
        for value, expected in (
            ("0", "dmarc-pct-zero"),
            ("101", "dmarc-pct-invalid"),
            ("-1", "dmarc-pct-invalid"),
            ("abc", "dmarc-pct-invalid"),
            ("", "dmarc-pct-invalid"),
        ):
            with self.subTest(value=value):
                report = lint_dmarc(
                    "example.test",
                    "v=DMARC1; p=reject; pct={}; rua=mailto:a@example.test".format(value),
                )
                self.assertIn(
                    (expected, "error" if expected != "dmarc-pct-zero" else "warning"),
                    codes(report),
                )
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; pct=100; rua=mailto:a@example.test"
        )
        self.assertEqual(codes(report), [])
        self.assertEqual(report.pct, 100)

    def test_alignment(self):
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; adkim=S; aspf=r; rua=mailto:a@example.test"
        )
        self.assertEqual(report.adkim, "s")
        self.assertEqual(codes(report), [])
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; adkim=x; aspf=; rua=mailto:a@example.test"
        )
        self.assertEqual([c for c, _ in codes(report)].count("dmarc-alignment-invalid"), 2)

    def test_rua_missing_and_invalid(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=reject")
        self.assertIn(("dmarc-rua-missing", "warning"), codes(report))
        for value in (
            "",
            "example.test",
            "mailto:a@b",
            "mailto:@b.test",
            "mailto:a@",
            "http://x.test",
            "mailto:a@example.test,,mailto:b@example.test",
        ):
            with self.subTest(value=value):
                report = lint_dmarc("example.test", "v=DMARC1; p=reject; rua=" + value)
                self.assertIn(("dmarc-invalid-uri", "error"), codes(report))
        report = lint_dmarc(
            "example.test",
            "v=DMARC1; p=reject; rua=mailto:a@example.test,mailto:b@example.test!10m",
        )
        self.assertEqual(codes(report), [])

    def test_ruf(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test; ruf=")
        self.assertIn(("dmarc-invalid-uri", "error"), codes(report))
        report = lint_dmarc(
            "example.test",
            "v=DMARC1; p=reject; rua=mailto:a@example.test; ruf=mailto:f@example.test!5m",
        )
        self.assertEqual(codes(report), [])

    def test_fo(self):
        for value in ("", "2", "0:1", "d:0", "1::d"):
            with self.subTest(value=value):
                report = lint_dmarc(
                    "example.test",
                    "v=DMARC1; p=reject; rua=mailto:a@example.test; fo=" + value,
                )
                self.assertIn(("dmarc-fo-invalid", "error"), codes(report))
        report = lint_dmarc(
            "example.test",
            "v=DMARC1; p=reject; rua=mailto:a@example.test; fo=0:1:d:s",
        )
        self.assertIn(("dmarc-fo-invalid", "error"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test; fo=0")
        self.assertEqual(codes(report), [])

    def test_rf_and_ri(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test; rf=")
        self.assertIn(("dmarc-rf-invalid", "error"), codes(report))
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test; rf=iodef"
        )
        self.assertIn(("dmarc-rf-unknown", "warning"), codes(report))
        for value in ("0", "-5", "abc", ""):
            with self.subTest(value=value):
                report = lint_dmarc(
                    "example.test",
                    "v=DMARC1; p=reject; rua=mailto:a@example.test; ri=" + value,
                )
                self.assertIn(("dmarc-ri-invalid", "error"), codes(report))

    def test_unknown_and_duplicate_tags(self):
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test; foo=bar"
        )
        self.assertIn(("dmarc-unknown-tag", "warning"), codes(report))
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; p=none; rua=mailto:a@example.test")
        self.assertIn(("dmarc-duplicate-tag", "error"), codes(report))
        self.assertEqual(report.policy, "reject")

    def test_syntax_problem(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; bogus; rua=mailto:a@example.test")
        self.assertIn(("dmarc-syntax", "error"), codes(report))
        report = lint_dmarc("example.test", "")
        self.assertIn(("dmarc-syntax", "error"), codes(report))

    def test_case_insensitive_policy_and_alignment(self):
        report = lint_dmarc(
            "example.test", "v=DMARC1; p=REJECT; sp=QUARANTINE; adkim=S; rua=mailto:a@example.test"
        )
        self.assertEqual(codes(report), [])
        self.assertEqual(
            (report.policy, report.subdomain_policy, report.adkim), ("reject", "quarantine", "s")
        )

    def test_to_dict(self):
        report = lint_dmarc("example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test")
        data = report.to_dict()
        self.assertEqual(data["domain"], "example.test")
        self.assertEqual(data["policy"], "reject")
        self.assertEqual(data["pct"], 100)
        self.assertEqual(data["findings"], [])


if __name__ == "__main__":
    unittest.main()
