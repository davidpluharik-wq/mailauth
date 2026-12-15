"""Tests for record classification and combined linting."""

from __future__ import annotations

import unittest

from mailauth.dns import DnsView
from mailauth.errors import DnsError, RecordError
from mailauth.lint import lint_file, lint_txt_records
from mailauth.model import TxtRecord
from tests.support import TempDirTestCase, ed25519_p, rsa_p


def record(owner, text, line=1):
    return TxtRecord(owner=owner, text=text, line=line)


class LintRecordsTests(unittest.TestCase):
    def test_groups_and_sorts_records(self):
        records = [
            record("z.test", "v=spf1 ?all"),
            record("a.test", "v=spf1 ~all"),
            record("s2._domainkey.z.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048)),
            record("s1._domainkey.z.test", "v=DKIM1; k=ed25519; p=" + ed25519_p()),
            record("_dmarc.z.test", "v=DMARC1; p=reject; rua=mailto:d@z.test"),
            record("_dmarc.a.test", "v=DMARC1; p=quarantine; rua=mailto:d@a.test"),
            record("other.test", "some txt"),
        ]
        result = lint_txt_records(records)
        self.assertEqual([r.domain for r in result.spf], ["a.test", "z.test"])
        self.assertEqual(
            [r.subject for r in result.dkim],
            ["s1._domainkey.z.test", "s2._domainkey.z.test"],
        )
        self.assertEqual([r.domain for r in result.dmarc], ["a.test", "z.test"])
        self.assertFalse(result.ok)
        self.assertEqual(result.errors, 0)
        self.assertEqual(result.warnings, 1)

    def test_clean_records(self):
        records = [
            record("example.test", "v=spf1 ip4:192.0.2.0/24 -all"),
            record("s1._domainkey.example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048)),
            record("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:d@example.test"),
        ]
        result = lint_txt_records(records)
        self.assertTrue(result.ok)
        self.assertEqual((result.errors, result.warnings), (0, 0))
        data = result.to_dict()
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["records"]["spf"]), 1)
        self.assertEqual(len(data["records"]["dkim"]), 1)
        self.assertEqual(len(data["records"]["dmarc"]), 1)
        self.assertEqual(data["findings"], [])

    def test_multiple_spf_records_is_error(self):
        records = [
            record("example.test", "v=spf1 -all"),
            record("example.test", "v=spf1 ip4:192.0.2.1 -all"),
            record("example.test", "not spf"),
        ]
        result = lint_txt_records(records)
        self.assertEqual(len(result.spf), 1)
        self.assertEqual(result.spf[0].findings[0].code, "spf-multiple")
        self.assertEqual(result.spf[0].findings[0].severity, "error")
        self.assertEqual(result.findings[0].code, "spf-multiple")

    def test_multiple_dkim_records_is_warning(self):
        records = [
            record("s1._domainkey.example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048)),
            record("s1._domainkey.example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048)),
        ]
        result = lint_txt_records(records)
        self.assertEqual(len(result.dkim), 1)
        self.assertEqual(result.dkim[0].findings[-1].code, "dkim-multiple-records")
        self.assertEqual(result.dkim[0].findings[-1].severity, "warning")

    def test_multiple_dmarc_records_is_error(self):
        records = [
            record("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:d@example.test"),
            record("_dmarc.example.test", "v=DMARC1; p=none"),
        ]
        result = lint_txt_records(records)
        self.assertEqual(len(result.dmarc), 1)
        self.assertEqual(result.dmarc[0].findings[0].code, "dmarc-multiple")
        self.assertEqual(result.dmarc[0].findings[0].severity, "error")

    def test_spf_dns_snapshot_and_record_txt_merge(self):
        records = [
            record("example.test", "v=spf1 include:_spf.example.test -all"),
            record("_spf.example.test", "v=spf1 a -all"),
        ]
        dns = DnsView.from_data({"_spf.example.test": {"a": ["192.0.2.1"]}})
        result = lint_txt_records(records, dns)
        self.assertEqual(len(result.spf), 2)
        main = [report for report in result.spf if report.domain == "example.test"][0]
        self.assertEqual((main.lookups, main.void_lookups), (2, 0))
        self.assertEqual(main.findings, [])

    def test_spf_lookup_uses_dns_snapshot(self):
        records = [record("example.test", "v=spf1 include:mail.example.test -all")]
        dns = DnsView.from_data({"mail.example.test": {"txt": ["v=spf1 a -all"]}})
        result = lint_txt_records(records, dns)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.spf[0].lookups, 2)

    def test_ignored_records(self):
        records = [
            record("example.test", "hello"),
            record("_dmarc.", "v=DMARC1; p=reject"),
            record("._domainkey.example.test", "v=DKIM1; p=x"),
        ]
        result = lint_txt_records(records)
        self.assertTrue(result.ok)
        self.assertEqual((result.spf, result.dkim, result.dmarc), ([], [], []))

    def test_dkim_and_dmarc_are_not_treated_as_spf(self):
        records = [
            record("s1._domainkey.example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048)),
            record("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:d@example.test"),
        ]
        result = lint_txt_records(records)
        self.assertEqual(result.spf, [])
        self.assertTrue(result.ok)


class LintFileTests(TempDirTestCase):
    def test_lint_file_without_dns(self):
        records = self.write("records.txt", 'example.test TXT "v=spf1 -all"\n')
        result = lint_file(records)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.spf), 1)

    def test_lint_file_with_dns(self):
        records = self.write("records.txt", 'example.test TXT "v=spf1 include:other.test -all"\n')
        self.write("dns.json", '{"other.test": {"txt": ["v=spf1 -all"]}}')
        result = lint_file(records, self.tmp / "dns.json")
        self.assertTrue(result.ok)
        self.assertEqual(result.spf[0].lookups, 1)

    def test_lint_file_reports_record_errors(self):
        records = self.write("records.txt", 'example.test TXT "unterminated\n')
        with self.assertRaises(RecordError):
            lint_file(records)

    def test_lint_file_reports_dns_errors(self):
        records = self.write("records.txt", 'example.test TXT "v=spf1 -all"\n')
        dns = self.write("dns.json", "[]")
        with self.assertRaises(DnsError):
            lint_file(records, dns)


if __name__ == "__main__":
    unittest.main()
