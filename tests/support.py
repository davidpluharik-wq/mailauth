"""Shared helpers for the mailauth test suite."""

from __future__ import annotations

import base64
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from typing import Tuple

from mailauth.cli import main

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
    except SystemExit as exc:
        value = exc.code
        code = value if isinstance(value, int) else (0 if value is None else 2)
    return code, out.getvalue(), err.getvalue()


def run_tool(*args: str) -> "object":
    import subprocess
    import sys

    return subprocess.run(
        [sys.executable, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def tlv(tag: int, body: bytes) -> bytes:
    length = len(body)
    if length < 0x80:
        prefix = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        prefix = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + prefix + body


def der_int(value: int) -> bytes:
    if value == 0:
        return tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunks = [value & 0x7F]
        value >>= 7
        while value:
            chunks.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunks))
    return tlv(0x06, bytes(out))


RSA_OID = "1.2.840.113549.1.1.1"
ED25519_OID = "1.3.101.112"


def rsa_spki(bits: int, exponent: int = 65537) -> bytes:
    modulus = (1 << (bits - 1)) | 0x123456789ABCDEF
    rsa = tlv(0x30, der_int(modulus) + der_int(exponent))
    algorithm = tlv(0x30, oid(RSA_OID) + tlv(0x05, b""))
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + rsa))


def rsa_p(bits: int, exponent: int = 65537) -> str:
    return base64.b64encode(rsa_spki(bits, exponent)).decode("ascii")


def ed25519_spki(key: bytes = bytes(range(32))) -> bytes:
    algorithm = tlv(0x30, oid(ED25519_OID))
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + key))


def ed25519_p() -> str:
    return base64.b64encode(ed25519_spki()).decode("ascii")


def ed25519_raw_p() -> str:
    return base64.b64encode(bytes(range(32))).decode("ascii")


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory(prefix="mailauth-test-")
        self.addCleanup(self._tempdir.cleanup)
        self.tmp = Path(self._tempdir.name)

    def write(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path
