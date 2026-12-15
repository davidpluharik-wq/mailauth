#!/usr/bin/env python3
"""Generate or verify the deterministic example records used by the README.

Usage:
    python tools/make_demo.py [--out DIR]
    python tools/make_demo.py --check [--out DIR]
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples"

RSA_OID = "1.2.840.113549.1.1.1"
ED25519_OID = "1.3.101.112"


def _tlv(tag: int, body: bytes) -> bytes:
    length = len(body)
    if length < 0x80:
        prefix = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        prefix = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + prefix + body


def _der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunks = [value & 0x7F]
        value >>= 7
        while value:
            chunks.append(0x80 | (value & 0x7F))
            value >>= 7
        out.extend(reversed(chunks))
    return _tlv(0x06, bytes(out))


def rsa_public_key_b64(bits: int = 2048) -> str:
    """Build a deterministic (not secret) RSA SPKI key of ``bits`` bits."""

    modulus = (1 << (bits - 1)) | 0x123456789ABCDEF
    rsa = _tlv(0x30, _der_int(modulus) + _der_int(65537))
    algorithm = _tlv(0x30, _oid(RSA_OID) + _tlv(0x05, b""))
    spki = _tlv(0x30, algorithm + _tlv(0x03, b"\x00" + rsa))
    return base64.b64encode(spki).decode("ascii")


def ed25519_public_key_b64() -> str:
    """Build a deterministic Ed25519 SPKI key from the bytes 0..31."""

    key = bytes(range(32))
    algorithm = _tlv(0x30, _oid(ED25519_OID))
    spki = _tlv(0x30, algorithm + _tlv(0x03, b"\x00" + key))
    return base64.b64encode(spki).decode("ascii")


def build_files() -> Dict[str, str]:
    records = """\
; Deterministic example TXT records for mailauth.
example.test.              300 IN TXT "v=spf1 a mx include:_spf.example.test ip4:198.51.100.0/24 -all"
mail.example.test.         300 IN TXT "v=spf1 a mx ptr ?all"
bounce.example.test.       300 IN TXT "v=spf1 ip4:192.0.2.0/24 +all"
ed._domainkey.example.test. 300 IN TXT "v=DKIM1; k=ed25519; p={ed}"
s1._domainkey.example.test. 300 IN TXT "v=DKIM1; k=rsa; p={rsa}"
_dmarc.example.test.       300 IN TXT "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.test"
_dmarc.mail.example.test.  300 IN TXT "v=DMARC1; p=none"
""".format(ed=ed25519_public_key_b64(), rsa=rsa_public_key_b64(2048))

    clean = """\
; One clean record used for a zero-findings example.
clean.example.test. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 -all"
"""

    dns = {
        "example.test": {"a": ["192.0.2.10"], "mx": ["mail.example.test"]},
        "_spf.example.test": {"txt": ["v=spf1 ip4:203.0.113.0/24 -all"]},
        "mail.example.test": {"a": ["192.0.2.20"]},
    }
    dns_text = json.dumps(dns, indent=2, sort_keys=True) + "\n"
    return {"records.txt": records, "clean.txt": clean, "dns.json": dns_text}


def existing_files(directory: Path) -> List[str]:
    if not directory.exists():
        return []
    return sorted(
        path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file()
    )


def write_files(directory: Path, files: Dict[str, str]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def check_files(directory: Path, files: Dict[str, str]) -> List[str]:
    if not directory.exists():
        return ["{} does not exist".format(directory)]
    problems: List[str] = []
    on_disk = existing_files(directory)
    expected = sorted(files)
    for name in on_disk:
        if name not in files:
            problems.append("unexpected file {}".format(name))
    for name in expected:
        if name not in on_disk:
            problems.append("missing file {}".format(name))
            continue
        if (directory / name).read_text(encoding="utf-8") != files[name]:
            problems.append("changed file {}".format(name))
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="example directory")
    parser.add_argument(
        "--check", action="store_true", help="verify the directory instead of writing it"
    )
    args = parser.parse_args(argv)
    directory = Path(args.out)
    files = build_files()
    if args.check:
        problems = check_files(directory, files)
        if problems:
            for problem in problems:
                print("out of date: {}".format(problem))
            return 1
        print("{} is up to date ({} files)".format(directory, len(files)))
        return 0
    write_files(directory, files)
    print("wrote {} ({} files)".format(directory, len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
