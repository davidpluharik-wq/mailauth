"""Tests for DKIM key decoding and record linting."""

from __future__ import annotations

import base64
import unittest

from mailauth.dkim import (
    decode_public_key,
    is_dkim_record,
    lint_dkim,
    looks_like_oid,
    split_dkim_owner,
)
from mailauth.errors import KeyDecodeError
from mailauth.model import KeyInfo
from mailauth.tags import parse_tags
from tests.support import (
    RSA_OID,
    der_int,
    ed25519_p,
    ed25519_raw_p,
    ed25519_spki,
    oid,
    rsa_p,
    tlv,
)


def codes(report):
    return [(finding.code, finding.severity) for finding in report.findings]


class TagsTests(unittest.TestCase):
    def test_parse_tags(self):
        tags, ordered, problems = parse_tags(" v=DKIM1; k=rsa; p=abc ")
        self.assertEqual(tags, {"v": "DKIM1", "k": "rsa", "p": "abc"})
        self.assertEqual(ordered, [("v", "DKIM1"), ("k", "rsa"), ("p", "abc")])
        self.assertEqual(problems, [])

    def test_parse_tags_duplicate_keeps_first(self):
        tags, _ordered, problems = parse_tags("p=first; p=second")
        self.assertEqual(tags["p"], "first")
        self.assertEqual(problems[0][0], "duplicate")

    def test_parse_tags_syntax_and_empty(self):
        _tags, _ordered, problems = parse_tags("p")
        self.assertEqual(problems[0][0], "syntax")
        _tags, _ordered, problems = parse_tags("")
        self.assertEqual(problems[0][0], "syntax")
        _tags, _ordered, problems = parse_tags("1bad=x")
        self.assertEqual(problems[0][0], "syntax")

    def test_parse_tags_reassembles_semicolon_data(self):
        tags, _ordered, problems = parse_tags("p=abc;")
        self.assertEqual(tags, {"p": "abc"})
        self.assertEqual(problems, [])


class DecodeRsaTests(unittest.TestCase):
    def test_decodes_1024_and_2048(self):
        self.assertEqual(decode_public_key(rsa_p(1024)), KeyInfo("rsa", 1024))
        self.assertEqual(decode_public_key(rsa_p(2048)), KeyInfo("rsa", 2048))
        self.assertEqual(decode_public_key(rsa_p(512)), KeyInfo("rsa", 512))

    def test_whitespace_in_base64_is_ignored(self):
        p = rsa_p(1024)
        wrapped = p[:20] + "\n " + p[20:]
        self.assertEqual(decode_public_key(wrapped), KeyInfo("rsa", 1024))

    def test_rsa_without_null_parameters(self):
        modulus = (1 << 1023) | 9
        rsa = tlv(0x30, der_int(modulus) + der_int(65537))
        algorithm = tlv(0x30, oid(RSA_OID))
        spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + rsa))
        p = base64.b64encode(spki).decode()
        self.assertEqual(decode_public_key(p), KeyInfo("rsa", 1024))

    def test_highest_bit_modulus_length(self):
        # 2048-bit modulus has its top bit set and needs a leading zero byte.
        p = rsa_p(2048)
        raw = base64.b64decode(p)
        self.assertIn(b"\x02\x82\x01\x01\x00\x80", raw)
        self.assertEqual(decode_public_key(p).bits, 2048)

    def test_rejects_empty_and_bad_base64(self):
        for value in ("", "   ", "not base64!", "abc", "===="):
            with self.subTest(value=value):
                with self.assertRaises(KeyDecodeError):
                    decode_public_key(value)

    def test_rejects_non_der(self):
        for raw in (
            b"\x30\x00",
            b"hello",
            b"\x31\x00",
            bytes([0x30, 0x05, 0x30, 0x00, 0x00, 0x00, 0x00]),
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(KeyDecodeError):
                    decode_public_key(base64.b64encode(raw).decode())

    def test_rejects_unsupported_oid(self):
        algorithm = tlv(0x30, oid("1.2.840.113549.1.1.2"))
        spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + bytes(10)))
        with self.assertRaises(KeyDecodeError) as ctx:
            decode_public_key(base64.b64encode(spki).decode())
        self.assertIn("unsupported", str(ctx.exception))

    def test_rejects_bad_rsa_content(self):
        def wrap(rsa: bytes) -> str:
            algorithm = tlv(0x30, oid(RSA_OID) + tlv(0x05, b""))
            spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + rsa))
            return base64.b64encode(spki).decode()

        cases = {
            "negative modulus": tlv(0x30, tlv(0x02, b"\x80" + b"\x01" * 128) + der_int(65537)),
            "non-minimal modulus": tlv(
                0x30, tlv(0x02, b"\x00\x01" + b"\x00" * 127) + der_int(65537)
            ),
            "zero exponent": tlv(0x30, der_int((1 << 1023) | 1) + der_int(0)),
            "even exponent": tlv(0x30, der_int((1 << 1023) | 1) + der_int(4)),
            "trailing data": tlv(0x30, der_int((1 << 1023) | 1) + der_int(65537) + b"\x00"),
            "not sequence": der_int(7),
            "missing exponent": tlv(0x30, der_int((1 << 1023) | 1)),
            "wrong tags": tlv(0x30, tlv(0x04, b"\x01") + der_int(65537)),
        }
        for label, rsa in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(KeyDecodeError):
                    decode_public_key(wrap(rsa))

    def test_rejects_malformed_lengths_and_bit_string(self):
        bad = [
            bytes([0x30, 0x81, 0x01, 0x00]),
            bytes([0x30, 0x80, 0x01]),
            bytes([0x30, 0xFF, 0x01]),
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(KeyDecodeError):
                    decode_public_key(base64.b64encode(raw).decode())

        algorithm = tlv(0x30, oid(RSA_OID) + tlv(0x05, b""))
        no_unused = tlv(0x30, algorithm + tlv(0x03, b"\x01" + b"\x00" * 10))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(no_unused).decode())
        trailing = tlv(
            0x30,
            algorithm + tlv(0x03, b"\x00" + tlv(0x30, der_int(3) + der_int(3))) + b"\x00",
        )
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(trailing).decode())

    def test_rejects_non_minimal_oid_arc(self):
        algorithm = tlv(0x30, tlv(0x06, b"\x2a\x80\x01"))
        spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + b"\x01"))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(spki).decode())

    def test_rejects_trailing_params_and_bad_oid(self):
        alg_with_extra = tlv(0x30, oid(RSA_OID) + tlv(0x05, b"") + tlv(0x05, b""))
        spki = tlv(0x30, alg_with_extra + tlv(0x03, b"\x00" + b"\x01"))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(spki).decode())
        alg_no_oid = tlv(0x30, tlv(0x05, b""))
        spki = tlv(0x30, alg_no_oid + tlv(0x03, b"\x00" + b"\x01"))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(spki).decode())

    def test_rsa_key_with_wrong_k_uses_oid(self):
        self.assertEqual(decode_public_key(rsa_p(1024), "ed25519").key_type, "rsa")


class DecodeEd25519Tests(unittest.TestCase):
    def test_spki(self):
        self.assertEqual(decode_public_key(ed25519_p(), "ed25519"), KeyInfo("ed25519", 256))
        self.assertEqual(decode_public_key(ed25519_p()), KeyInfo("ed25519", 256))

    def test_raw_32_bytes_only_for_ed25519(self):
        self.assertEqual(decode_public_key(ed25519_raw_p(), "ed25519"), KeyInfo("ed25519", 256))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(ed25519_raw_p(), "rsa")

    def test_wrong_length_key(self):
        with self.assertRaises(KeyDecodeError):
            decode_public_key(ed25519_raw_p(), "rsa")
        bad_spki = ed25519_spki(bytes(31))
        with self.assertRaises(KeyDecodeError):
            decode_public_key(base64.b64encode(bad_spki).decode(), "ed25519")

    def test_looks_like_oid(self):
        self.assertTrue(looks_like_oid("1.2.840.113549.1.1.1"))
        self.assertFalse(looks_like_oid("1"))
        self.assertFalse(looks_like_oid("x.y"))


class DkimRecordTests(unittest.TestCase):
    def test_record_detection_and_owner_split(self):
        self.assertTrue(is_dkim_record("v=DKIM1; p=abc"))
        self.assertTrue(is_dkim_record("k=rsa; p=abc"))
        self.assertFalse(is_dkim_record("v=spf1 -all"))
        self.assertFalse(is_dkim_record("hello"))
        self.assertEqual(split_dkim_owner("s1._domainkey.Example.TEST."), ("s1", "example.test"))
        self.assertIsNone(split_dkim_owner("example.test"))
        self.assertIsNone(split_dkim_owner("._domainkey.example.test"))
        self.assertIsNone(split_dkim_owner("s1._domainkey."))

    def test_clean_rsa_record(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(2048))
        self.assertEqual(codes(report), [])
        self.assertEqual(report.subject, "s1._domainkey.example.test")
        self.assertEqual(report.key, KeyInfo("rsa", 2048))

    def test_clean_ed25519_record(self):
        report = lint_dkim("ed", "example.test", "v=DKIM1; k=ed25519; p=" + ed25519_p())
        self.assertEqual(codes(report), [])
        self.assertEqual(report.key, KeyInfo("ed25519", 256))

    def test_weak_rsa_keys(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(1024))
        self.assertEqual(codes(report), [("dkim-key-weak", "warning")])
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(512))
        self.assertEqual(codes(report), [("dkim-key-weak", "error")])

    def test_version_tags(self):
        report = lint_dkim("s1", "example.test", "k=rsa; p=" + rsa_p(2048))
        self.assertEqual(codes(report), [("dkim-version-missing", "warning")])
        report = lint_dkim("s1", "example.test", "v=DKIM2; k=rsa; p=" + rsa_p(2048))
        self.assertIn(("dkim-version-invalid", "error"), codes(report))

    def test_key_type_invalid_and_mismatch(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=dsa; p=" + rsa_p(2048))
        self.assertIn(("dkim-key-type-invalid", "error"), codes(report))
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=ed25519; p=" + rsa_p(2048))
        self.assertIn(("dkim-key-type-mismatch", "error"), codes(report))

    def test_key_missing_revoked_invalid(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa")
        self.assertIn(("dkim-key-missing", "error"), codes(report))
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=")
        self.assertIn(("dkim-key-revoked", "error"), codes(report))
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=!!!")
        self.assertIn(("dkim-key-invalid", "error"), codes(report))
        self.assertIsNone(report.key)

    def test_hash_tags(self):
        base = "v=DKIM1; k=rsa; p=" + rsa_p(2048)
        report = lint_dkim("s1", "example.test", base + "; h=sha256")
        self.assertEqual(codes(report), [])
        report = lint_dkim("s1", "example.test", base + "; h=sha1")
        self.assertEqual(
            codes(report),
            [("dkim-weak-hash", "warning"), ("dkim-weak-hash", "warning")],
        )
        report = lint_dkim("s1", "example.test", base + "; h=md5")
        self.assertIn(("dkim-hash-invalid", "error"), codes(report))
        report = lint_dkim("s1", "example.test", base + "; h=sha1:sha256")
        self.assertEqual(codes(report), [("dkim-weak-hash", "warning")])

    def test_service_tags(self):
        base = "v=DKIM1; k=rsa; p=" + rsa_p(2048)
        self.assertEqual(codes(lint_dkim("s1", "example.test", base + "; s=email")), [])
        self.assertEqual(codes(lint_dkim("s1", "example.test", base + "; s=*")), [])
        report = lint_dkim("s1", "example.test", base + "; s=sms")
        self.assertEqual(
            codes(report),
            [("dkim-service-unknown", "warning"), ("dkim-service-not-email", "warning")],
        )
        report = lint_dkim("s1", "example.test", base + "; s=email:sms")
        self.assertEqual(codes(report), [("dkim-service-unknown", "warning")])
        report = lint_dkim("s1", "example.test", base + "; s=")
        self.assertIn(("dkim-service-invalid", "error"), codes(report))

    def test_flags_tags(self):
        base = "v=DKIM1; k=rsa; p=" + rsa_p(2048)
        self.assertEqual(codes(lint_dkim("s1", "example.test", base + "; t=s")), [])
        report = lint_dkim("s1", "example.test", base + "; t=y")
        self.assertIn(("dkim-testing", "warning"), codes(report))
        report = lint_dkim("s1", "example.test", base + "; t=x")
        self.assertIn(("dkim-flags-invalid", "error"), codes(report))

    def test_granularity_obsolete_and_unknown_tags(self):
        base = "v=DKIM1; k=rsa; p=" + rsa_p(2048)
        report = lint_dkim("s1", "example.test", base + "; g=*")
        self.assertIn(("dkim-granularity-obsolete", "warning"), codes(report))
        report = lint_dkim("s1", "example.test", base + "; n=note; x=1")
        self.assertIn(("dkim-unknown-tag", "warning"), codes(report))

    def test_syntax_and_duplicate_problems(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; bogus; p=" + rsa_p(2048))
        self.assertIn(("dkim-syntax", "error"), codes(report))
        report = lint_dkim("s1", "example.test", "v=DKIM1; p=abc; p=" + rsa_p(2048))
        self.assertIn(("dkim-duplicate-tag", "error"), codes(report))

    def test_ed25519_raw_key_in_lint(self):
        report = lint_dkim("ed", "example.test", "v=DKIM1; k=ed25519; p=" + ed25519_raw_p())
        self.assertEqual(codes(report), [])
        self.assertEqual(report.key, KeyInfo("ed25519", 256))

    def test_to_dict(self):
        report = lint_dkim("s1", "example.test", "v=DKIM1; k=rsa; p=" + rsa_p(512))
        data = report.to_dict()
        self.assertEqual(data["selector"], "s1")
        self.assertEqual(data["domain"], "example.test")
        self.assertEqual(data["key"], {"key_type": "rsa", "bits": 512})
        self.assertEqual(data["findings"][0]["code"], "dkim-key-weak")


if __name__ == "__main__":
    unittest.main()
