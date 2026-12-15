"""Tests for text rendering."""

from __future__ import annotations

import unittest

from mailauth.dkim import lint_dkim
from mailauth.dmarc import lint_dmarc
from mailauth.model import Finding, KeyInfo, LintResult
from mailauth.render import render_key, render_lint
from mailauth.spf import lint_spf
from tests.support import ed25519_p, rsa_p


class RenderTests(unittest.TestCase):
    def test_render_key(self):
        self.assertEqual(render_key(KeyInfo("rsa", 2048)), "rsa 2048 bits\n")
        self.assertEqual(render_key(KeyInfo("ed25519", 256)), "ed25519 256 bits\n")

    def test_empty_result(self):
        self.assertEqual(render_lint(LintResult()), "no findings\n")

    def test_clean_records(self):
        result = LintResult(
            spf=[lint_spf("example.test", "v=spf1 a mx -all")],
            dkim=[lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048))],
            dmarc=[lint_dmarc("example.test", "v=DMARC1; p=reject; rua=mailto:a@example.test")],
        )
        self.assertEqual(
            render_lint(result),
            "spf example.test: 2 lookups, 2 void lookups\n"
            "dkim s1._domainkey.example.test: rsa 2048 bits\n"
            "dmarc example.test: p=reject sp=- pct=100 adkim=r aspf=r\n"
            "no findings\n",
        )

    def test_findings_and_summary(self):
        spf = lint_spf("example.test", "v=spf1 +all")
        dmarc = lint_dmarc("example.test", "v=DMARC1; p=none")
        result = LintResult(
            spf=[spf], dmarc=[dmarc], findings=list(spf.findings) + list(dmarc.findings)
        )
        text = render_lint(result)
        lines = text.splitlines()
        self.assertEqual(lines[0], "spf example.test: 0 lookups, 0 void lookups")
        self.assertIn("  error [spf-allow-all] ", lines[1])
        self.assertTrue(lines[-1].startswith("3 findings: 1 error, 2 warnings"))
        self.assertTrue(text.endswith("\n"))

    def test_singular_plural(self):
        one = LintResult(findings=[Finding("spf", "example.test", "spf-x", "error", "bad")])
        self.assertIn("1 finding: 1 error, 0 warnings", render_lint(one))

    def test_dkim_without_key(self):
        result = LintResult(dkim=[lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=!!!")])
        lines = render_lint(result).splitlines()
        self.assertEqual(lines[0], "dkim s1._domainkey.example.test: key unavailable")
        self.assertIn("  error [dkim-key-invalid] ", lines[1])

    def test_dkim_ed25519_line(self):
        result = LintResult(
            dkim=[lint_dkim("ed", "example.test", "v=DKIM1; k=ed25519; p=" + ed25519_p())]
        )
        self.assertTrue(
            render_lint(result).startswith("dkim ed._domainkey.example.test: ed25519 256 bits\n")
        )

    def test_dmarc_unknown_policy_renders_dash(self):
        result = LintResult(dmarc=[lint_dmarc("example.test", "v=DMARC1; p=bogus")])
        self.assertIn("dmarc example.test: p=- sp=- pct=100 adkim=r aspf=r", render_lint(result))

    def test_spf_one_lookup_one_void(self):
        result = LintResult(spf=[lint_spf("example.test", "v=spf1 a ~all")])
        self.assertEqual(
            render_lint(result).splitlines()[0],
            "spf example.test: 1 lookup, 1 void lookup",
        )


if __name__ == "__main__":
    unittest.main()
