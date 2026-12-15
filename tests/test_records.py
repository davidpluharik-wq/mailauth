"""Tests for the DNS master-file TXT subset parser."""

from __future__ import annotations

import unittest

from mailauth.errors import InputError, RecordError
from mailauth.records import (
    normalize_name,
    parse_line,
    parse_records,
    read_records_file,
    split_txt_groups,
    validate_name,
)
from tests.support import TempDirTestCase


class NameTests(unittest.TestCase):
    def test_normalize_name(self):
        self.assertEqual(normalize_name(" Example.TEST. "), "example.test")
        self.assertEqual(normalize_name("_dmarc.example.test"), "_dmarc.example.test")

    def test_validate_name(self):
        for name in (
            "example.test",
            "_dmarc.example.test",
            "a",
            "a-b.example.test",
            "s1._domainkey.example.test",
        ):
            self.assertTrue(validate_name(name), name)
        for name in (
            "",
            ".test",
            "example..test",
            "-bad.test",
            "bad-.test",
            "in valid.test",
            "a" * 64 + ".test",
        ):
            self.assertFalse(validate_name(name), name)

    def test_validate_total_length(self):
        self.assertFalse(validate_name(("a" * 60 + ".") * 5 + "test"))


class ParseLineTests(unittest.TestCase):
    def test_simple_txt_record(self):
        record = parse_line('example.test. 300 IN TXT "v=spf1 -all"', 1)
        self.assertEqual(record.owner, "example.test")
        self.assertEqual(record.text, "v=spf1 -all")
        self.assertEqual(record.line, 1)

    def test_class_ttl_are_optional(self):
        self.assertEqual(parse_line('example.test TXT "hello"').owner, "example.test")
        self.assertEqual(parse_line('example.test IN TXT "hello"').owner, "example.test")
        self.assertEqual(parse_line('example.test 1h TXT "hello"').owner, "example.test")
        self.assertEqual(parse_line('example.test 60m TXT "hello"').owner, "example.test")

    def test_concatenated_quoted_chunks(self):
        record = parse_line('example.test TXT "v=DKIM1; " "k=rsa; " "p=abc"')
        self.assertEqual(record.text, "v=DKIM1; k=rsa; p=abc")

    def test_escapes_in_quoted_string(self):
        record = parse_line(r'example.test TXT "a\"b\\c\065"')
        self.assertEqual(record.text, 'a"b\\cA')

    def test_escaped_semicolon_inside_quotes_is_data(self):
        record = parse_line('example.test TXT "v=DMARC1; p=none; rua=mailto:a@b.test" ; comment')
        self.assertEqual(record.text, "v=DMARC1; p=none; rua=mailto:a@b.test")

    def test_comments_outside_quotes_removed(self):
        record = parse_line('example.test TXT "hello" ; trailing comment')
        self.assertEqual(record.text, "hello")

    def test_dot_owner(self):
        record = parse_line('. TXT "root"')
        self.assertEqual(record.owner, ".")

    def test_rejects_missing_quote(self):
        with self.assertRaises(RecordError):
            parse_line("example.test TXT v=spf1")
        with self.assertRaises(RecordError):
            parse_line("example.test TXT")

    def test_rejects_unterminated_quote(self):
        with self.assertRaises(RecordError):
            parse_line('example.test TXT "v=spf1')

    def test_rejects_bad_escapes(self):
        for data in (r'"abc\9"', r'"abc\999"', r'"abc\256"', '"abc\\'):
            with self.subTest(data=data):
                with self.assertRaises(RecordError):
                    parse_line("example.test TXT " + data)

    def test_rejects_non_in_class_and_non_txt(self):
        with self.assertRaises(RecordError):
            parse_line('example.test CH TXT "x"')
        with self.assertRaises(RecordError):
            parse_line('example.test 300 IN A "x"')
        with self.assertRaises(RecordError):
            parse_line('example.test TXT "x" extra')

    def test_rejects_invalid_owner_and_empty(self):
        with self.assertRaises(RecordError):
            parse_line('bad..name TXT "x"')
        with self.assertRaises(RecordError):
            parse_line("; only a comment")
        with self.assertRaises(RecordError):
            parse_line("example.test TXT")
        with self.assertRaises(RecordError):
            parse_line('example.test TXT ""')

    def test_errors_report_line_number(self):
        with self.assertRaises(RecordError) as ctx:
            parse_line("bad", 7)
        self.assertIn("line 7", str(ctx.exception))


class ParseRecordsTests(unittest.TestCase):
    def test_parses_blank_and_comment_lines(self):
        text = '\n; header\nexample.test TXT "one"\n\n_dmarc.example.test TXT "v=DMARC1; p=none"\n'
        records = parse_records(text)
        self.assertEqual(
            [record.owner for record in records], ["example.test", "_dmarc.example.test"]
        )
        self.assertEqual([record.line for record in records], [3, 5])

    def test_empty_file(self):
        self.assertEqual(parse_records("\n; nothing\n"), [])

    def test_owner_grouping_preserves_order(self):
        records = parse_records('b.test TXT "1"\na.test TXT "2"\nb.test TXT "3"\n')
        groups = split_txt_groups(records)
        self.assertEqual([owner for owner, _ in groups], ["b.test", "a.test"])
        self.assertEqual([record.text for record in groups[0][1]], ["1", "3"])


class ReadRecordsFileTests(TempDirTestCase):
    def test_reads_file(self):
        path = self.write("zone.txt", 'example.test TXT "v=spf1 -all"\n')
        records = read_records_file(path)
        self.assertEqual(len(records), 1)

    def test_missing_file(self):
        with self.assertRaises(InputError) as ctx:
            read_records_file(self.tmp / "nope.txt")
        self.assertIn("cannot read", str(ctx.exception))

    def test_invalid_utf8(self):
        path = self.tmp / "bad.txt"
        path.write_bytes(b"\xff\xfe")
        with self.assertRaises(InputError) as ctx:
            read_records_file(path)
        self.assertIn("UTF-8", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
