"""Tests for the SPF parser and linter."""

from __future__ import annotations

import unittest

from mailauth.dns import DnsView
from mailauth.spf import _parse_spf_text, is_spf_record, lint_spf


def codes(report):
    return [(finding.code, finding.severity) for finding in report.findings]


class SpfHelpersTests(unittest.TestCase):
    def test_is_spf_record(self):
        self.assertTrue(is_spf_record("v=spf1 -all"))
        self.assertTrue(is_spf_record("  V=SPF1 ~all"))
        self.assertFalse(is_spf_record("v=spf1.2 -all"))
        self.assertFalse(is_spf_record("v=dkim1; p="))
        self.assertFalse(is_spf_record(""))

    def test_parse_empty_and_version(self):
        terms, errors, warnings = _parse_spf_text("v=spf1")
        self.assertEqual((terms, errors, warnings), ([], [], []))
        _terms, errors, _warnings = _parse_spf_text("v=spf2 -all")
        self.assertEqual(errors[0][0], "spf-version")

    def test_parse_mechanisms_and_qualifiers(self):
        terms, errors, warnings = _parse_spf_text(
            "v=spf1 +a -mx ~ptr ?exists:%{i}.example.test ip4:192.0.2.0/24 ip6:2001:db8::/32 include:x.test -all"
        )
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])
        self.assertEqual(
            [(term.qualifier, term.name) for term in terms],
            [
                ("+", "a"),
                ("-", "mx"),
                ("~", "ptr"),
                ("?", "exists"),
                ("+", "ip4"),
                ("+", "ip6"),
                ("+", "include"),
                ("-", "all"),
            ],
        )
        self.assertEqual(terms[5].cidr, 32)

    def test_modifiers(self):
        terms, errors, warnings = _parse_spf_text(
            "v=spf1 redirect=_spf.example.test exp=explain.example.test"
        )
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])
        self.assertEqual(
            [(term.name, term.value, term.modifier) for term in terms],
            [
                ("redirect", "_spf.example.test", True),
                ("exp", "explain.example.test", True),
            ],
        )

    def test_unknown_modifier_warning(self):
        terms, errors, warnings = _parse_spf_text("v=spf1 foo=bar -all")
        self.assertEqual(errors, [])
        self.assertEqual(warnings[0][0], "spf-unknown-modifier")
        self.assertTrue(terms[0].modifier)


class SpfParseErrorTests(unittest.TestCase):
    def assert_error(self, text, code):
        _terms, errors, _warnings = _parse_spf_text(text)
        self.assertTrue(errors, text)
        self.assertIn(code, [item[0] for item in errors], errors)

    def test_invalid_mechanisms(self):
        for text in (
            "v=spf1 + -all",
            "v=spf1 +redirect=x.test -all",
            "v=spf1 all=1",
            "v=spf1 a=1 -all",
            "v=spf1 redirect= -all",
            "v=spf1 foo -all",
            "v=spf1 ip4 -all",
            "v=spf1 ip4:999.1.1.1 -all",
            "v=spf1 ip6:192.0.2.1 -all",
            "v=spf1 include: -all",
            "v=spf1 exists: -all",
            "v=spf1 include:x.test/24 -all",
            "v=spf1 ptr:x.test/24 -all",
            "v=spf1 mx: -all",
            "v=spf1 all:1 -all",
        ):
            with self.subTest(text=text):
                self.assert_error(text, "spf-invalid-mechanism")

    def test_bad_cidr(self):
        for text in (
            "v=spf1 ip4:192.0.2.1/33 -all",
            "v=spf1 ip6:2001:db8::1/129 -all",
            "v=spf1 a/33 -all",
            "v=spf1 mx/99 -all",
        ):
            with self.subTest(text=text):
                self.assert_error(text, "spf-bad-cidr")

    def test_invalid_domains_and_macros(self):
        for text in (
            "v=spf1 include:bad..test -all",
            "v=spf1 a:bad..test -all",
            "v=spf1 mx:bad..test -all",
            "v=spf1 exists:bad..test -all",
            "v=spf1 redirect=bad..test",
        ):
            with self.subTest(text=text):
                self.assert_error(text, "spf-invalid-domain")
        for text in (
            "v=spf1 include:%{d.test -all",
            "v=spf1 exists:%z.example.test -all",
            "v=spf1 a:% -all",
            "v=spf1 redirect=%{ -all",
            "v=spf1 exists:%{d}.% -all",
        ):
            with self.subTest(text=text):
                self.assert_error(text, "spf-invalid-macro")

    def test_macro_forms_accepted(self):
        for text in (
            "v=spf1 exists:%{i}.%{s}.example.test -all",
            "v=spf1 a:%{d} mx:%- -all",
            "v=spf1 redirect=%{d}.%_",
        ):
            with self.subTest(text=text):
                _terms, errors, _warnings = _parse_spf_text(text)
                self.assertEqual(errors, [], text)


class SpfLintTests(unittest.TestCase):
    def test_clean_record(self):
        report = lint_spf("example.test", "v=spf1 ip4:192.0.2.0/24 -all")
        self.assertEqual(codes(report), [])
        self.assertEqual(report.lookups, 0)
        self.assertEqual(report.all_qualifier, "-")
        self.assertEqual(report.terms, 2)

    def test_allow_all_is_error(self):
        report = lint_spf("example.test", "v=spf1 +all")
        self.assertIn(("spf-allow-all", "error"), codes(report))
        report = lint_spf("example.test", "v=spf1 all")
        self.assertIn(("spf-allow-all", "error"), codes(report))

    def test_all_neutral_warning(self):
        report = lint_spf("example.test", "v=spf1 ?all")
        self.assertIn(("spf-all-neutral", "warning"), codes(report))
        self.assertEqual(report.all_qualifier, "?")

    def test_all_missing_warning(self):
        report = lint_spf("example.test", "v=spf1 ip4:192.0.2.1")
        self.assertIn(("spf-all-missing", "warning"), codes(report))

    def test_all_not_last_error(self):
        report = lint_spf("example.test", "v=spf1 -all ip4:192.0.2.1")
        self.assertIn(("spf-all-not-last", "error"), codes(report))

    def test_redirect_with_all_warning(self):
        report = lint_spf("example.test", "v=spf1 redirect=other.test -all")
        self.assertIn(("spf-redirect-with-all", "warning"), codes(report))
        self.assertEqual(report.redirect, "other.test")

    def test_ptr_deprecated_warning(self):
        report = lint_spf("example.test", "v=spf1 ptr -all")
        self.assertIn(("spf-ptr-deprecated", "warning"), codes(report))

    def test_duplicate_modifiers(self):
        report = lint_spf("example.test", "v=spf1 redirect=a.test redirect=b.test")
        self.assertEqual([c for c, _ in codes(report)].count("spf-duplicate-modifier"), 1)
        report = lint_spf("example.test", "v=spf1 exp=a.test exp=b.test -all")
        self.assertEqual([c for c, _ in codes(report)].count("spf-duplicate-modifier"), 1)

    def test_parse_error_is_reported(self):
        report = lint_spf("example.test", "v=spf1 ip4:bad -all")
        self.assertIn(("spf-invalid-mechanism", "error"), codes(report))

    def test_a_mx_exists_lookups_and_voids(self):
        dns = DnsView.from_data(
            {
                "example.test": {"a": ["192.0.2.1"]},
                "other.test": {"mx": ["mail.other.test"], "exists": True},
            }
        )
        report = lint_spf(
            "example.test",
            "v=spf1 a mx:other.test exists:missing.test a:missing2.test -all",
            dns,
        )
        self.assertEqual(report.lookups, 4)
        self.assertEqual(report.void_lookups, 2)
        self.assertEqual(codes(report), [])
        report = lint_spf(
            "example.test",
            "v=spf1 a mx:other.test exists:missing.test a:missing2.test mx:missing3.test -all",
            dns,
        )
        self.assertEqual(report.void_lookups, 3)
        self.assertEqual(codes(report), [("spf-void-lookup-limit", "error")])

    def test_void_limit_exactly_two_is_fine(self):
        dns = DnsView.from_data({"example.test": {"a": ["192.0.2.1"]}})
        report = lint_spf("example.test", "v=spf1 a mx exists:missing.test -all", dns)
        self.assertEqual(report.void_lookups, 2)
        self.assertEqual(codes(report), [])

    def test_include_recursion_counts_and_voids(self):
        dns = DnsView.from_data(
            {
                "_spf.example.test": {
                    "txt": ["v=spf1 a mx -all"],
                    "a": ["192.0.2.2"],
                    "mx": ["mail._spf.example.test"],
                },
                "example.test": {"a": ["192.0.2.1"], "mx": ["mail.example.test"]},
            }
        )
        report = lint_spf(
            "example.test", "v=spf1 include:_spf.example.test ip4:198.51.100.1 -all", dns
        )
        self.assertEqual(report.lookups, 3)
        self.assertEqual(report.void_lookups, 0)
        self.assertEqual(codes(report), [])

    def test_include_with_vertical_voids(self):
        dns = DnsView.from_data({"_spf.example.test": {"txt": ["v=spf1 a -all"]}})
        report = lint_spf("example.test", "v=spf1 include:_spf.example.test -all", dns)
        self.assertEqual(report.lookups, 2)
        self.assertEqual(report.void_lookups, 1)

    def test_include_target_missing_txt_is_void_and_invalid(self):
        report = lint_spf("example.test", "v=spf1 include:missing.test -all")
        self.assertEqual(report.lookups, 1)
        self.assertEqual(report.void_lookups, 1)
        self.assertIn(("spf-include-invalid", "error"), codes(report))

    def test_include_target_without_spf_record(self):
        dns = DnsView.from_data({"other.test": {"txt": ["hello"]}})
        report = lint_spf("example.test", "v=spf1 include:other.test -all", dns)
        self.assertEqual(report.lookups, 1)
        self.assertEqual(report.void_lookups, 0)
        self.assertIn(("spf-include-invalid", "error"), codes(report))

    def test_include_target_with_invalid_spf(self):
        dns = DnsView.from_data({"other.test": {"txt": ["v=spf1 bogus -all"]}})
        report = lint_spf("example.test", "v=spf1 include:other.test -all", dns)
        self.assertIn(("spf-include-invalid", "error"), codes(report))

    def test_include_target_with_multiple_spf_records(self):
        dns = DnsView.from_data(
            {"other.test": {"txt": ["v=spf1 -all", "v=spf1 ip4:192.0.2.1 -all"]}}
        )
        report = lint_spf("example.test", "v=spf1 include:other.test -all", dns)
        self.assertIn(("spf-include-multiple", "warning"), codes(report))

    def test_include_loop_detection(self):
        dns = DnsView.from_data(
            {
                "example.test": {"txt": ["v=spf1 include:b.test -all"]},
                "b.test": {"txt": ["v=spf1 include:example.test -all"]},
            }
        )
        report = lint_spf("example.test", "v=spf1 include:b.test -all", dns)
        self.assertIn(("spf-include-loop", "error"), codes(report))

    def test_redirect_evaluated_when_no_all(self):
        dns = DnsView.from_data(
            {
                "_spf.example.test": {"txt": ["v=spf1 a -all"], "a": ["192.0.2.2"]},
                "example.test": {"a": ["192.0.2.1"]},
            }
        )
        report = lint_spf("example.test", "v=spf1 redirect=_spf.example.test", dns)
        self.assertEqual(report.lookups, 2)
        self.assertEqual(report.void_lookups, 0)
        self.assertEqual(codes(report), [])

    def test_redirect_invalid_target(self):
        report = lint_spf("example.test", "v=spf1 redirect=missing.test")
        self.assertIn(("spf-redirect-invalid", "error"), codes(report))
        dns = DnsView.from_data({"other.test": {"txt": ["hello"]}})
        report = lint_spf("example.test", "v=spf1 redirect=other.test", dns)
        self.assertIn(("spf-redirect-invalid", "error"), codes(report))

    def test_redirect_ignored_with_all(self):
        report = lint_spf("example.test", "v=spf1 redirect=missing.test -all")
        self.assertNotIn(("spf-redirect-invalid", "error"), codes(report))

    def test_macro_lookup_counts_without_queries(self):
        dns = DnsView.from_data({})
        report = lint_spf("example.test", "v=spf1 exists:%{i}.%{d} a:%{d} mx:%{d} -all", dns)
        self.assertEqual(report.lookups, 3)
        self.assertEqual(report.void_lookups, 0)

    def test_lookup_limit_ten_ok_eleven_error(self):
        ten = "v=spf1 " + " ".join(["a"] * 10) + " -all"
        eleven = "v=spf1 " + " ".join(["a"] * 11) + " -all"
        dns = DnsView.from_data({"example.test": {"a": ["192.0.2.1"]}})
        self.assertEqual(codes(lint_spf("example.test", ten, dns)), [])
        report = lint_spf("example.test", eleven, dns)
        self.assertIn(("spf-lookup-limit", "error"), codes(report))
        self.assertEqual(report.lookups, 11)

    def test_lookup_limit_counts_nested_includes(self):
        inner = {"d{}.test".format(i): {"txt": ["v=spf1 a -all"]} for i in range(6)}
        inner["d0.test"] = {
            "txt": [
                "v=spf1 include:d1.test include:d2.test include:d3.test include:d4.test include:d5.test a -all"
            ]
        }
        dns = DnsView.from_data(inner)
        report = lint_spf(
            "example.test", "v=spf1 include:d0.test include:e.test a a a a a -all", dns
        )
        self.assertGreater(report.lookups, 10)
        self.assertIn(("spf-lookup-limit", "error"), codes(report))

    def test_void_inside_include_counts(self):
        dns = DnsView.from_data(
            {
                "_spf.example.test": {
                    "txt": ["v=spf1 a:missing1.test a:missing2.test a:missing3.test -all"]
                },
            }
        )
        report = lint_spf("example.test", "v=spf1 include:_spf.example.test -all", dns)
        self.assertEqual(report.void_lookups, 3)
        self.assertIn(("spf-void-lookup-limit", "error"), codes(report))

    def test_report_to_dict(self):
        report = lint_spf("example.test", "v=spf1 redirect=other.test")
        data = report.to_dict()
        self.assertEqual(data["domain"], "example.test")
        self.assertEqual(data["redirect"], "other.test")
        self.assertNotIn("all_qualifier", data)
        self.assertEqual(len(data["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
