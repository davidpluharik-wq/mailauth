"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mailauth import __version__
from mailauth.dkim import lint_dkim
from mailauth.dmarc import lint_dmarc
from mailauth.lint import lint_file
from tests.support import ROOT, ed25519_p, rsa_p

EXAMPLES = ROOT / "examples"
EXPECTED_UNIT_TESTS = 197

DEMO_FILES = ["clean.txt", "dns.json", "records.txt"]

KEY_TEXT = "v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def directory_files(directory: Path) -> list:
    return sorted(
        path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file()
    )


class ToolTestCase(unittest.TestCase):
    def run_tool(self, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )


class DemoFileTests(ToolTestCase):
    def test_make_demo_check_passes(self):
        proc = self.run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "{} is up to date (3 files)\n".format(EXAMPLES))
        self.assertEqual(proc.stderr, "")

    def test_expected_demo_files_exist(self):
        self.assertEqual(directory_files(EXAMPLES), DEMO_FILES)
        for name in DEMO_FILES:
            path = EXAMPLES / name
            self.assertLess(path.stat().st_size, 20_000, name)
            self.assertGreater(path.stat().st_size, 0, name)

    def test_example_records_content(self):
        text = (EXAMPLES / "records.txt").read_text(encoding="utf-8")
        for phrase in (
            'example.test.              300 IN TXT "v=spf1 a mx include:_spf.example.test ip4:198.51.100.0/24 -all"',
            'mail.example.test.         300 IN TXT "v=spf1 a mx ptr ?all"',
            'bounce.example.test.       300 IN TXT "v=spf1 ip4:192.0.2.0/24 +all"',
            'ed._domainkey.example.test. 300 IN TXT "v=DKIM1; k=ed25519; p=' + ed25519_p(),
            's1._domainkey.example.test. 300 IN TXT "v=DKIM1; k=rsa; p=' + rsa_p(2048),
            '_dmarc.example.test.       300 IN TXT "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.test"',
            '_dmarc.mail.example.test.  300 IN TXT "v=DMARC1; p=none"',
        ):
            self.assertIn(phrase, text, phrase)
        self.assertIn("; Deterministic example TXT records for mailauth.", text)

    def test_example_clean_content(self):
        text = (EXAMPLES / "clean.txt").read_text(encoding="utf-8")
        self.assertIn('clean.example.test. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 -all"', text)

    def test_example_dns_snapshot(self):
        data = json.loads((EXAMPLES / "dns.json").read_text(encoding="utf-8"))
        self.assertEqual(
            data,
            {
                "_spf.example.test": {"txt": ["v=spf1 ip4:203.0.113.0/24 -all"]},
                "example.test": {"a": ["192.0.2.10"], "mx": ["mail.example.test"]},
                "mail.example.test": {"a": ["192.0.2.20"]},
            },
        )

    def test_example_lint_results(self):
        result = lint_file(EXAMPLES / "records.txt", EXAMPLES / "dns.json")
        self.assertFalse(result.ok)
        self.assertEqual((result.errors, result.warnings), (1, 4))
        self.assertEqual(
            [(f.kind, f.code, f.severity) for f in result.findings],
            [
                ("spf", "spf-allow-all", "error"),
                ("spf", "spf-all-neutral", "warning"),
                ("spf", "spf-ptr-deprecated", "warning"),
                ("dmarc", "dmarc-rua-missing", "warning"),
                ("dmarc", "dmarc-policy-none", "warning"),
            ],
        )
        by_domain = {report.domain: report for report in result.spf}
        self.assertEqual(
            {domain: (report.lookups, report.void_lookups) for domain, report in by_domain.items()},
            {
                "bounce.example.test": (0, 0),
                "example.test": (3, 0),
                "mail.example.test": (3, 1),
            },
        )

    def test_example_clean_is_clean(self):
        result = lint_file(EXAMPLES / "clean.txt")
        self.assertTrue(result.ok)
        self.assertEqual(len(result.spf), 1)
        self.assertEqual(result.spf[0].domain, "clean.example.test")
        self.assertEqual(result.spf[0].lookups, 0)

    def test_example_dkim_and_dmarc_records(self):
        rsa_report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048))
        self.assertEqual((rsa_report.key.key_type, rsa_report.key.bits), ("rsa", 2048))
        self.assertEqual(rsa_report.findings, [])
        ed_report = lint_dkim("ed", "example.test", KEY_TEXT)
        self.assertEqual((ed_report.key.key_type, ed_report.key.bits), ("ed25519", 256))
        self.assertEqual(ed_report.findings, [])
        dmarc_report = lint_dmarc(
            "example.test",
            "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.test",
        )
        self.assertEqual(dmarc_report.findings, [])

    def test_make_demo_out_writes_expected_files(self):
        with tempfile.TemporaryDirectory(prefix="mailauth-demo-test-") as tmp:
            out = Path(tmp) / "examples"
            proc = self.run_tool("tools/make_demo.py", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout, "wrote {} (3 files)\n".format(out))
            self.assertEqual(proc.stderr, "")
            self.assertEqual(directory_files(out), DEMO_FILES)
            for name in DEMO_FILES:
                self.assertEqual(
                    (out / name).read_text(encoding="utf-8"),
                    (EXAMPLES / name).read_text(encoding="utf-8"),
                )

    def test_generator_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="mailauth-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="mailauth-demo-b-") as second:
                for directory in (first, second):
                    proc = self.run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                for name in DEMO_FILES:
                    self.assertEqual(
                        (Path(first) / name).read_text(encoding="utf-8"),
                        (Path(second) / name).read_text(encoding="utf-8"),
                    )

    def test_check_demo_detects_extra_missing_or_modified_files(self):
        cases = ("extra", "missing_dns", "changed_records")
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="mailauth-demo-stale-") as tmp:
                    copy = Path(tmp) / "examples"
                    shutil.copytree(str(EXAMPLES), str(copy))
                    if case == "extra":
                        (copy / "extra.txt").write_text("stray", encoding="utf-8")
                    elif case == "missing_dns":
                        (copy / "dns.json").unlink()
                    else:
                        path = copy / "records.txt"
                        path.write_text(
                            path.read_text(encoding="utf-8").replace("+all", "-all"),
                            encoding="utf-8",
                        )
                    proc = self.run_tool("tools/make_demo.py", "--out", str(copy), "--check")
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertIn("out of date", proc.stdout)
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertEqual(proc.stderr, "")

    def test_check_demo_missing_directory(self):
        with tempfile.TemporaryDirectory(prefix="mailauth-demo-missing-") as tmp:
            missing = Path(tmp) / "examples-not-here"
            proc = self.run_tool("tools/make_demo.py", "--out", str(missing), "--check")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("does not exist", proc.stdout)
        self.assertEqual(proc.stderr, "")


class DocumentationTests(ToolTestCase):
    def test_check_readme_script_matches_current_output(self):
        proc = self.run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "3 of 3 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_commands_sections_and_behavior(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "# mailauth",
            "## What it does",
            "## Quick start",
            "## Install",
            "## Commands",
            "## JSON output",
            "## Records file",
            "## DNS snapshot",
            "## Finding codes",
            "## Exit codes and errors",
            "## Development",
            "## Limitations",
            "## License",
            "mailauth lint",
            "mailauth key",
            "--dns",
            "--json",
            "--version",
            "0.1.0",
            "Python 3.9",
            "MIT",
            "IN TXT",
            "v=spf1",
            "DKIM1",
            "v=DMARC1",
            "SubjectPublicKeyInfo",
            "Ed25519",
            "RSA",
            "zero runtime dependencies",
            "without a traceback",
            "offline",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@" + "@", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_documents_finding_codes_exit_codes_and_limits(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "spf-allow-all",
            "spf-lookup-limit",
            "spf-void-lookup-limit",
            "spf-include-loop",
            "dkim-key-weak",
            "dkim-key-revoked",
            "dmarc-policy-none",
            "dmarc-rua-missing",
            "Exit codes and errors",
            "stderr",
            "stdout",
            "Nothing is queried over the network",
            "does not perform live DNS queries",
            "limit 10",
            "limit 2",
            "RSA and Ed25519",
            "only `IN TXT`",
        ):
            self.assertIn(phrase, text, phrase)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 3)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ mailauth lint examples/records.txt --dns examples/dns.json",
                "$ mailauth lint examples/clean.txt",
                '$ mailauth key "' + KEY_TEXT + '"',
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        parts = text.split("```json\n")
        self.assertEqual(len(parts), 2)
        documented = json.loads(parts[1].split("```")[0])
        proc = self.run_tool("-m", "mailauth", "lint", "examples/clean.txt", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(set(documented), {"ok", "errors", "warnings", "records", "findings"})
        self.assertTrue(documented["ok"])
        self.assertEqual(documented["findings"], [])

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Changelog\n\n## 0.1.0\n\nFirst release.\n"))
        for phrase in (
            "mailauth lint",
            "mailauth key",
            "SPF (RFC 7208)",
            "DMARC (RFC 7489)",
            "DKIM (RFC 6376 / RFC 8463)",
            "spf-allow-all",
            "spf-lookup-limit",
            "spf-void-lookup-limit",
            "dkim-key-weak",
            "dmarc-policy-none",
            "--dns",
            "--json",
            "Exit codes",
            "Python 3.9",
            "zero runtime dependencies",
            "MIT licensed",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "mailauth --version",
            "mailauth lint examples/clean.txt",
            "mailauth lint examples/records.txt --dns examples/dns.json",
            "mailauth lint examples/records.txt --dns examples/dns.json --json",
            'mailauth key "v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="',
            'mailauth key "v=DKIM1; k=rsa"',
            "mailauth lint missing.txt",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('mailauth = "mailauth.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "recursive-include examples *",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "mailauth"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/mailauth",
            "Offline SPF, DKIM and DMARC policy linter",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["mailauth"]',
            'mailauth = ["py.typed"]',
            'packages = ["mailauth"]',
            '"email"',
            '"spf"',
            '"dkim"',
            '"dmarc"',
            '"dns"',
            '"lint"',
            '"security"',
            '"cli"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies", pyproject)
        self.assertNotIn("optional-dependencies", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "base64",
            "binascii",
            "dataclasses",
            "ipaddress",
            "json",
            "pathlib",
            "re",
            "sys",
            "typing",
        }
        for path in sorted((ROOT / "mailauth").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    if name == "mailauth":
                        continue
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_tools_and_scripts_import_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "base64",
            "json",
            "pathlib",
            "subprocess",
            "sys",
            "typing",
        }
        for directory in ("tools", "scripts"):
            for path in sorted((ROOT / directory).glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_version_is_consistent(self):
        self.assertEqual(__version__, "0.1.0")
        init = (ROOT / "mailauth" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init)
        self.assertTrue((ROOT / "mailauth" / "py.typed").is_file())
        self.assertEqual((ROOT / "LICENSE").read_text(encoding="utf-8"), MIT_TEXT)

    def test_publish_script_metadata(self):
        text = (ROOT / "publish.sh").read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/mailauth"',
            "v0.1.0",
            "Offline SPF, DKIM and DMARC policy linter",
            '"cli","dkim","dmarc","dns","email","lint","security","spf"',
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(text.count('"names":'), 1)
        self.assertIn("8 topics", text)


if __name__ == "__main__":
    unittest.main()
