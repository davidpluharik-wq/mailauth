"""Tests for the command line interface."""

from __future__ import annotations

import json
import unittest

from mailauth import __version__
from mailauth.cli import decode_key_text, main
from mailauth.errors import InputError
from mailauth.model import KeyInfo
from tests.support import (
    TempDirTestCase,
    ed25519_p,
    ed25519_raw_p,
    rsa_p,
    run_cli,
)

CLEAN_RECORDS = (
    'example.test TXT "v=spf1 ip4:192.0.2.0/24 -all"\n'
    's1._domainkey.example.test TXT "v=DKIM1; k=rsa; p={rsa}"\n'
    '_dmarc.example.test TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"\n'
)


class KeyCommandTests(unittest.TestCase):
    def test_key_text(self):
        code, out, err = run_cli("key", "v=DKIM1; k=rsa; p=" + rsa_p(2048))
        self.assertEqual(code, 0)
        self.assertEqual(out, "rsa 2048 bits\n")
        self.assertEqual(err, "")

    def test_key_ed25519_spki_and_raw(self):
        code, out, err = run_cli("key", "v=DKIM1; k=ed25519; p=" + ed25519_p())
        self.assertEqual((code, out, err), (0, "ed25519 256 bits\n", ""))
        code, out, err = run_cli("key", "v=DKIM1; k=ed25519; p=" + ed25519_raw_p())
        self.assertEqual((code, out, err), (0, "ed25519 256 bits\n", ""))

    def test_key_defaults_to_rsa(self):
        code, out, err = run_cli("key", "p=" + rsa_p(1024))
        self.assertEqual((code, out, err), (0, "rsa 1024 bits\n", ""))

    def test_key_json(self):
        code, out, err = run_cli("key", "--json", "p=" + rsa_p(2048))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"key_type": "rsa", "bits": 2048})
        self.assertEqual(err, "")
        code, out, err = run_cli("--json", "key", "p=" + rsa_p(2048))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"key_type": "rsa", "bits": 2048})

    def test_key_errors(self):
        cases = [
            ("v=DKIM1; k=rsa", "no p tag"),
            ("v=DKIM1; k=dsa; p=abc", "k must be rsa or ed25519"),
            ("v=DKIM1; k=rsa; p=!!!", "cannot decode public key"),
            ("v=DKIM1; bogus; p=abc", "invalid DKIM record"),
        ]
        for text, fragment in cases:
            with self.subTest(text=text):
                code, out, err = run_cli("key", text)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(fragment, err)
                self.assertTrue(err.startswith("mailauth: "))
                self.assertNotIn("Traceback", err)

    def test_decode_key_text_helper(self):
        self.assertEqual(decode_key_text("k=rsa; p=" + rsa_p(512)), KeyInfo("rsa", 512))
        with self.assertRaises(InputError):
            decode_key_text("k=rsa; p=")


class LintCommandTests(TempDirTestCase):
    def clean_file(self):
        return self.write("records.txt", CLEAN_RECORDS.format(rsa=rsa_p(2048)))

    def test_clean_lint_text(self):
        path = self.clean_file()
        code, out, err = run_cli("lint", str(path))
        self.assertEqual(code, 0)
        self.assertEqual(
            out,
            "spf example.test: 0 lookups, 0 void lookups\n"
            "dkim s1._domainkey.example.test: rsa 2048 bits\n"
            "dmarc example.test: p=reject sp=- pct=100 adkim=r aspf=r\n"
            "no findings\n",
        )
        self.assertEqual(err, "")

    def test_clean_lint_json(self):
        path = self.clean_file()
        for args in (("lint", str(path), "--json"), ("--json", "lint", str(path))):
            with self.subTest(args=args):
                code, out, err = run_cli(*args)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                data = json.loads(out)
                self.assertTrue(data["ok"])
                self.assertEqual((data["errors"], data["warnings"]), (0, 0))
                self.assertEqual(data["records"]["spf"][0]["lookups"], 0)
                self.assertEqual(
                    data["records"]["dkim"][0]["key"], {"key_type": "rsa", "bits": 2048}
                )
                self.assertEqual(data["records"]["dmarc"][0]["policy"], "reject")

    def test_findings_exit_one_text_and_json(self):
        path = self.write("bad.txt", 'example.test TXT "v=spf1 +all"\n')
        code, out, err = run_cli("lint", str(path))
        self.assertEqual(code, 1)
        self.assertIn("spf-allow-all", out)
        self.assertTrue(out.endswith("1 finding: 1 error, 0 warnings\n"))
        self.assertEqual(err, "")
        code, out, err = run_cli("lint", str(path), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["ok"])
        self.assertEqual(data["findings"][0]["severity"], "error")
        self.assertEqual(data["findings"][0]["kind"], "spf")
        self.assertEqual(data["findings"][0]["subject"], "example.test")
        self.assertEqual(err, "")

    def test_dns_option(self):
        path = self.write("records.txt", 'example.test TXT "v=spf1 include:other.test -all"\n')
        dns_path = self.write("dns.json", '{"other.test": {"txt": ["v=spf1 -all"]}}')
        code, out, err = run_cli("lint", str(path), "--dns", str(dns_path))
        self.assertEqual(code, 0)
        self.assertIn("spf example.test: 1 lookup, 0 void lookups", out)
        self.assertEqual(err, "")
        code, out, err = run_cli("lint", str(path), "--dns", str(dns_path), "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["records"]["spf"][0]["lookups"], 1)
        self.assertEqual(data["findings"], [])

    def test_dns_option_reports_missing_snapshot(self):
        path = self.write("records.txt", 'example.test TXT "v=spf1 -all"\n')
        code, out, err = run_cli("lint", str(path), "--dns", str(self.tmp / "nope.json"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)
        self.assertTrue(err.startswith("mailauth: "))

    def test_invalid_record_file_exit_two(self):
        path = self.write("bad.txt", 'example.test TXT "unterminated\n')
        code, out, err = run_cli("lint", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mailauth: ", err)
        self.assertNotIn("Traceback", err)

    def test_missing_record_file_exit_two(self):
        code, out, err = run_cli("lint", str(self.tmp / "missing.txt"))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)

    def test_invalid_dns_json_exit_two(self):
        path = self.write("records.txt", 'example.test TXT "v=spf1 -all"\n')
        dns_path = self.write("dns.json", "{oops")
        code, out, err = run_cli("lint", str(path), "--dns", str(dns_path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not valid JSON", err)

    def test_empty_file_is_clean(self):
        path = self.write("empty.txt", "; nothing here\n")
        code, out, err = run_cli("lint", str(path))
        self.assertEqual(code, 0)
        self.assertEqual(out, "no findings\n")
        self.assertEqual(err, "")


class ParserTests(unittest.TestCase):
    def test_version(self):
        code, out, err = run_cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out, "mailauth 0.1.0\n")
        self.assertEqual(err, "")
        self.assertEqual(__version__, "0.1.0")

    def test_help(self):
        code, out, err = run_cli("--help")
        self.assertEqual(code, 0)
        self.assertIn("lint", out)
        self.assertIn("key", out)
        self.assertEqual(err, "")

    def test_no_command_exits_two(self):
        code, out, err = run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mailauth: a command is required", err)

    def test_unknown_command_exits_two(self):
        code, out, err = run_cli("nope")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mailauth: ", err)

    def test_lint_requires_file(self):
        code, out, err = run_cli("lint")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("mailauth: "))

    def test_main_accepts_explicit_argv(self):
        self.assertIs(main, main)
        code, out, err = run_cli("key", "p=" + rsa_p(1024))
        self.assertEqual((code, out, err), (0, "rsa 1024 bits\n", ""))


if __name__ == "__main__":
    unittest.main()
