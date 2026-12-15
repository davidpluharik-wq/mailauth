"""Tests for the offline DNS snapshot."""

from __future__ import annotations

import json
import unittest

from mailauth.dns import DnsView, empty_view
from mailauth.errors import DnsError
from tests.support import TempDirTestCase


class DnsViewTests(TempDirTestCase):
    def test_direct_construction_normalizes_partial_entries(self):
        view = DnsView({"Example.TEST.": {"txt": ["v=spf1 -all"]}, "a.test": {}})
        self.assertEqual(view.txt("example.test"), ["v=spf1 -all"])
        self.assertFalse(view.has_a("a.test"))
        self.assertFalse(view.has_mx("a.test"))
        self.assertFalse(view.exists("a.test"))
        self.assertTrue(view.exists("example.test"))

    def test_from_data_accepts_full_entry(self):
        view = DnsView.from_data(
            {
                "example.test": {
                    "txt": ["v=spf1 a mx -all"],
                    "a": ["192.0.2.1"],
                    "mx": ["mail.example.test"],
                    "exists": True,
                }
            }
        )
        self.assertEqual(view.txt("example.test"), ["v=spf1 a mx -all"])
        self.assertTrue(view.has_a("example.test"))
        self.assertTrue(view.has_mx("example.test"))
        self.assertTrue(view.exists("example.test"))

    def test_missing_names_return_empty_answers(self):
        view = empty_view()
        self.assertEqual(view.txt("missing.test"), [])
        self.assertFalse(view.has_a("missing.test"))
        self.assertFalse(view.has_mx("missing.test"))
        self.assertFalse(view.exists("missing.test"))

    def test_txt_returns_a_copy(self):
        view = DnsView({"example.test": {"txt": ["one"]}})
        values = view.txt("example.test")
        values.append("two")
        self.assertEqual(view.txt("example.test"), ["one"])

    def test_with_txt_merges_and_does_not_mutate(self):
        base = DnsView.from_data({"example.test": {"txt": ["keep"], "a": ["192.0.2.1"]}})
        merged = base.with_txt({"Example.Test.": ["v=spf1 -all"], "new.test": ["x"]})
        self.assertEqual(merged.txt("example.test"), ["v=spf1 -all", "keep"])
        self.assertEqual(merged.txt("new.test"), ["x"])
        self.assertTrue(merged.has_a("example.test"))
        self.assertEqual(base.txt("example.test"), ["keep"])
        self.assertEqual(base.txt("new.test"), [])

    def test_with_txt_deduplicates_extra(self):
        base = DnsView.from_data({"example.test": {"txt": ["same"]}})
        merged = base.with_txt({"example.test": ["same"]})
        self.assertEqual(merged.txt("example.test"), ["same"])

    def test_from_data_rejects_non_object(self):
        for value in ([], "x", 1, None):
            with self.subTest(value=value):
                with self.assertRaises(DnsError):
                    DnsView.from_data(value)

    def test_from_data_rejects_invalid_names(self):
        with self.assertRaises(DnsError):
            DnsView.from_data({"bad..name": {}})

    def test_from_data_rejects_duplicate_normalized_names(self):
        with self.assertRaises(DnsError):
            DnsView.from_data({"example.test": {}, "Example.TEST.": {}})

    def test_from_data_rejects_non_object_entry(self):
        with self.assertRaises(DnsError):
            DnsView.from_data({"example.test": []})

    def test_from_data_rejects_unknown_keys(self):
        with self.assertRaises(DnsError) as ctx:
            DnsView.from_data({"example.test": {"cname": "x"}})
        self.assertIn("unknown key", str(ctx.exception))

    def test_from_data_rejects_bad_field_types(self):
        for entry in (
            {"txt": "not-a-list"},
            {"txt": [1]},
            {"a": "192.0.2.1"},
            {"mx": [None]},
            {"exists": "yes"},
        ):
            with self.subTest(entry=entry):
                with self.assertRaises(DnsError):
                    DnsView.from_data({"example.test": entry})

    def test_from_file(self):
        path = self.write(
            "dns.json",
            json.dumps({"example.test": {"txt": ["v=spf1 -all"], "a": ["192.0.2.1"]}}),
        )
        view = DnsView.from_file(path)
        self.assertEqual(view.txt("example.test"), ["v=spf1 -all"])
        self.assertTrue(view.has_a("example.test"))

    def test_from_file_rejects_bad_json(self):
        path = self.write("dns.json", "{not json")
        with self.assertRaises(DnsError) as ctx:
            DnsView.from_file(path)
        self.assertIn("not valid JSON", str(ctx.exception))

    def test_from_file_reports_missing_file(self):
        with self.assertRaises(DnsError) as ctx:
            DnsView.from_file(self.tmp / "missing.json")
        self.assertIn("cannot read", str(ctx.exception))

    def test_from_file_rejects_non_utf8(self):
        path = self.tmp / "dns.json"
        path.write_bytes(b"\xff\xfe")
        with self.assertRaises(DnsError) as ctx:
            DnsView.from_file(path)
        self.assertIn("UTF-8", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
