"""Offline DKIM key record parser, SPKI decoder and linter."""

from __future__ import annotations

import base64
import binascii
import re
from typing import List, Optional, Tuple

from mailauth.errors import KeyDecodeError
from mailauth.model import DkimReport, Finding, KeyInfo
from mailauth.records import normalize_name
from mailauth.tags import parse_tags

RSA_OID = "1.2.840.113549.1.1.1"
ED25519_OID = "1.3.101.112"
MAX_DER_DEPTH = 8

_KNOWN_TAGS = ("v", "k", "p", "h", "s", "t", "n", "g")
_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+$")


class _DerError(Exception):
    pass


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(data):
        raise _DerError("truncated DER element")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise _DerError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise _DerError("unsupported DER length encoding")
        if offset + count > len(data):
            raise _DerError("truncated DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
        if length < 0x80:
            raise _DerError("non-minimal DER length")
    if offset + length > len(data):
        raise _DerError("DER element overruns input")
    return tag, data[offset : offset + length], offset + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise _DerError("empty object identifier")
    first = raw[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    in_arc = False
    for byte in raw[1:]:
        if not in_arc and byte == 0x80:
            raise _DerError("non-minimal object identifier arc")
        value = (value << 7) | (byte & 0x7F)
        in_arc = bool(byte & 0x80)
        if not in_arc:
            arcs.append(value)
            value = 0
    if in_arc:
        raise _DerError("truncated object identifier arc")
    return ".".join(str(arc) for arc in arcs)


def _positive_integer(raw: bytes, what: str) -> int:
    if not raw:
        raise _DerError("{} integer is empty".format(what))
    if raw[0] & 0x80:
        raise _DerError("{} integer is negative".format(what))
    if len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80):
        raise _DerError("{} integer is not minimally encoded".format(what))
    return int.from_bytes(raw, "big")


def _decode_spki(raw: bytes) -> KeyInfo:
    tag, sequence, end = _read_tlv(raw, 0)
    if tag != 0x30 or end != len(raw):
        raise _DerError("public key is not a single DER SEQUENCE")
    if not sequence:
        raise _DerError("empty SubjectPublicKeyInfo")
    tag, algorithm, offset = _read_tlv(sequence, 0)
    if tag != 0x30:
        raise _DerError("AlgorithmIdentifier is not a SEQUENCE")
    tag, oid_raw, alg_end = _read_tlv(algorithm, 0)
    if tag != 0x06:
        raise _DerError("AlgorithmIdentifier does not start with an OID")
    oid = _decode_oid(oid_raw)
    if alg_end != len(algorithm):
        # Parameters are allowed after the OID (for example NULL for RSA).
        tag, _, params_end = _read_tlv(algorithm, alg_end)
        if params_end != len(algorithm):
            raise _DerError("unexpected trailing data in AlgorithmIdentifier")
    tag, bit_string, after = _read_tlv(sequence, offset)
    if tag != 0x03:
        raise _DerError("SubjectPublicKeyInfo has no BIT STRING key")
    if after != len(sequence):
        raise _DerError("unexpected trailing data in SubjectPublicKeyInfo")
    if not bit_string or bit_string[0] != 0:
        raise _DerError("BIT STRING has unused bits set")
    key_bytes = bit_string[1:]
    if oid == RSA_OID:
        tag, rsa_sequence, rsa_end = _read_tlv(key_bytes, 0)
        if tag != 0x30 or rsa_end != len(key_bytes):
            raise _DerError("RSA key is not a single DER SEQUENCE")
        tag, n_raw, off = _read_tlv(rsa_sequence, 0)
        if tag != 0x02:
            raise _DerError("RSA modulus is not an INTEGER")
        tag, e_raw, off = _read_tlv(rsa_sequence, off)
        if tag != 0x02:
            raise _DerError("RSA exponent is not an INTEGER")
        if off != len(rsa_sequence):
            raise _DerError("unexpected trailing data in RSAPublicKey")
        modulus = _positive_integer(n_raw, "RSA modulus")
        exponent = _positive_integer(e_raw, "RSA exponent")
        if modulus <= 1:
            raise _DerError("RSA modulus is too small")
        if exponent <= 1 or exponent % 2 == 0:
            raise _DerError("RSA exponent is not a valid odd integer")
        return KeyInfo(key_type="rsa", bits=modulus.bit_length())
    if oid == ED25519_OID:
        if len(key_bytes) != 32:
            raise _DerError("Ed25519 public key must be 32 bytes")
        return KeyInfo(key_type="ed25519", bits=256)
    raise KeyDecodeError("unsupported public key algorithm OID {}".format(oid))


def decode_public_key(p_value: str, key_type: str = "rsa") -> KeyInfo:
    """Decode a DKIM ``p=`` value into its key type and size in bits."""

    cleaned = "".join(p_value.split())
    if not cleaned:
        raise KeyDecodeError("public key data is empty")
    try:
        raw = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise KeyDecodeError("public key is not valid base64") from None
    if not raw:
        raise KeyDecodeError("public key data is empty")
    try:
        return _decode_spki(raw)
    except _DerError as exc:
        # RFC 8463 permits Ed25519 keys as raw 32-byte base64 values.
        if key_type == "ed25519" and len(raw) == 32:
            return KeyInfo(key_type="ed25519", bits=256)
        raise KeyDecodeError(str(exc)) from None


def is_dkim_record(text: str) -> bool:
    """Return True when a TXT value looks like a DKIM key record."""

    lowered = text.strip().lower()
    return lowered.startswith("v=dkim1") or ("p=" in lowered and not lowered.startswith("v=spf1"))


def split_dkim_owner(owner: str) -> Optional[Tuple[str, str]]:
    """Split ``selector._domainkey.domain`` into (selector, domain)."""

    owner = normalize_name(owner)
    marker = "._domainkey."
    if marker not in owner:
        return None
    selector, domain = owner.split(marker, 1)
    if not selector or not domain:
        return None
    return selector, domain


def lint_dkim(selector: str, domain: str, text: str) -> DkimReport:
    """Lint a DKIM key record and decode its public key."""

    selector = selector.strip().lower()
    domain = normalize_name(domain)
    subject = "{}._domainkey.{}".format(selector, domain)
    tags, ordered, problems = parse_tags(text)
    findings: List[Finding] = []
    for kind, message in problems:
        code = "dkim-duplicate-tag" if kind == "duplicate" else "dkim-syntax"
        findings.append(Finding("dkim", subject, code, "error", message))

    v = tags.get("v")
    if v is None:
        findings.append(
            Finding(
                "dkim",
                subject,
                "dkim-version-missing",
                "warning",
                "v tag is missing; DKIM1 is assumed",
            )
        )
    elif v != "DKIM1":
        findings.append(
            Finding(
                "dkim",
                subject,
                "dkim-version-invalid",
                "error",
                "v tag must be DKIM1 (found {!r})".format(v),
            )
        )

    key_type = tags.get("k", "rsa").lower()
    if key_type not in ("rsa", "ed25519"):
        findings.append(
            Finding(
                "dkim",
                subject,
                "dkim-key-type-invalid",
                "error",
                "k must be rsa or ed25519 (found {!r})".format(tags.get("k")),
            )
        )

    key_info: Optional[KeyInfo] = None
    p = tags.get("p")
    if p is None:
        findings.append(Finding("dkim", subject, "dkim-key-missing", "error", "p tag is required"))
    elif p == "":
        findings.append(
            Finding(
                "dkim",
                subject,
                "dkim-key-revoked",
                "error",
                "p is empty; the public key has been revoked",
            )
        )
    else:
        try:
            key_info = decode_public_key(p, key_type)
        except KeyDecodeError as exc:
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-key-invalid",
                    "error",
                    "cannot decode public key: {}".format(exc),
                )
            )
        else:
            if key_type in ("rsa", "ed25519") and key_info.key_type != key_type:
                findings.append(
                    Finding(
                        "dkim",
                        subject,
                        "dkim-key-type-mismatch",
                        "error",
                        "k={} but the public key is {}".format(key_type, key_info.key_type),
                    )
                )
            if key_info.key_type == "rsa":
                if key_info.bits < 1024:
                    findings.append(
                        Finding(
                            "dkim",
                            subject,
                            "dkim-key-weak",
                            "error",
                            "RSA key is {} bits; at least 1024 bits are required".format(
                                key_info.bits
                            ),
                        )
                    )
                elif key_info.bits < 2048:
                    findings.append(
                        Finding(
                            "dkim",
                            subject,
                            "dkim-key-weak",
                            "warning",
                            "RSA key is {} bits; use at least 2048 bits".format(key_info.bits),
                        )
                    )

    h = tags.get("h")
    if h is not None:
        hashes = [item.strip().lower() for item in h.split(":")]
        if not hashes or any(item not in ("sha1", "sha256") for item in hashes):
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-hash-invalid",
                    "error",
                    "h must be a colon-separated list of sha1 or sha256 (found {!r})".format(h),
                )
            )
        else:
            if "sha256" not in hashes:
                findings.append(
                    Finding(
                        "dkim",
                        subject,
                        "dkim-weak-hash",
                        "warning",
                        "h does not include sha256",
                    )
                )
            if "sha1" in hashes:
                findings.append(
                    Finding(
                        "dkim",
                        subject,
                        "dkim-weak-hash",
                        "warning",
                        "h allows sha1, which is deprecated",
                    )
                )

    s = tags.get("s")
    if s is not None:
        services = [item.strip().lower() for item in s.split(":") if item.strip()]
        if not services:
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-service-invalid",
                    "error",
                    "s must be a non-empty colon-separated list of service types",
                )
            )
        else:
            unknown_services = sorted({item for item in services if item not in ("email", "*")})
            if unknown_services:
                findings.append(
                    Finding(
                        "dkim",
                        subject,
                        "dkim-service-unknown",
                        "warning",
                        "s lists unknown service types: {}".format(", ".join(unknown_services)),
                    )
                )
            if "email" not in services and "*" not in services:
                findings.append(
                    Finding(
                        "dkim",
                        subject,
                        "dkim-service-not-email",
                        "warning",
                        "s does not authorize email signatures",
                    )
                )

    t = tags.get("t")
    if t is not None:
        flags = [item.strip().lower() for item in t.split(":")]
        if not flags or any(item not in ("y", "s") for item in flags):
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-flags-invalid",
                    "error",
                    "t must be a colon-separated list of y or s (found {!r})".format(t),
                )
            )
        elif "y" in flags:
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-testing",
                    "warning",
                    "t=y marks the domain as testing DKIM; receivers may ignore failures",
                )
            )

    if "g" in tags:
        findings.append(
            Finding(
                "dkim",
                subject,
                "dkim-granularity-obsolete",
                "warning",
                "g= granularity is obsolete and ignored by most receivers",
            )
        )

    for name, _value in ordered:
        if name not in _KNOWN_TAGS:
            findings.append(
                Finding(
                    "dkim",
                    subject,
                    "dkim-unknown-tag",
                    "warning",
                    "unknown tag {!r} is ignored by receivers".format(name),
                )
            )

    return DkimReport(
        selector=selector,
        domain=domain,
        subject=subject,
        tags=tags,
        key=key_info,
        findings=findings,
    )


def looks_like_oid(value: str) -> bool:
    """Expose the OID shape check for tests and callers."""

    return bool(_OID_RE.match(value))
