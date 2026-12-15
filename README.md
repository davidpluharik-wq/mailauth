# mailauth

[![CI](https://github.com/davidpluharik-wq/mailauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/mailauth/actions/workflows/ci.yml)

`mailauth` is an offline SPF, DKIM and DMARC policy linter. It reads a small
zone-style file of `IN TXT` records (optionally with a JSON DNS snapshot), checks
every SPF, DKIM selector and DMARC record it finds, and reports stable finding
codes. Nothing is queried over the network: `mailauth` parses what you give it,
counts SPF lookups across include and redirect chains, validates DMARC tags and
alignment, and decodes DKIM public keys to report key type and size.

It is a single Python package with zero runtime dependencies (standard library only), suitable for CI,
pre-deploy checks and reviewing a zone export before publishing mail policy.

## What it does

- **SPF (RFC 7208)**: parses every mechanism and modifier, validates qualifiers,
  CIDR prefixes, IP addresses, domains and macro syntax, and counts DNS lookups
  (limit 10) and void lookups (limit 2) recursively through `include` and
  `redirect`. Flags `+all`, `all` not last, `?all`, missing `all`, `ptr`,
  duplicate modifiers and include loops with stable codes.
- **DKIM (RFC 6376 / RFC 8463)**: parses selector records at
  `selector._domainkey.domain`, validates tags and flags, checks key sizes
  (`rsa` below 2048 bits warns, below 1024 bits is an error), hash lists,
  service types, testing flags and obsolete granularity. Decodes the base64 `p=`
  SubjectPublicKeyInfo DER to report key type and exact modulus size in bits,
  supporting RSA and Ed25519 (SPKI or raw 32-byte keys).
- **DMARC (RFC 7489)**: validates `v=DMARC1` first, policy tags `p`/`sp`, `pct`,
  `adkim`/`aspf`, `rua`/`ruf` `mailto:` URIs, `fo`, `rf` and `ri`, warns on
  `p=none`, weaker `sp=none`, missing `rua`, unknown or duplicate tags.
- **Standalone key decoder**: `mailauth key` decodes a DKIM record's `p=` value
  without linting the rest of the record.

## Quick start

```console
$ mailauth lint examples/records.txt --dns examples/dns.json
spf bounce.example.test: 0 lookups, 0 void lookups
  error [spf-allow-all] all mechanism has the + qualifier and authorizes every sender
spf example.test: 3 lookups, 0 void lookups
spf mail.example.test: 3 lookups, 1 void lookup
  warning [spf-all-neutral] all mechanism is neutral (?all); unmatched senders are not rejected
  warning [spf-ptr-deprecated] ptr mechanism is slow and discouraged by RFC 7208
dkim ed._domainkey.example.test: ed25519 256 bits
dkim s1._domainkey.example.test: rsa 2048 bits
dmarc example.test: p=reject sp=quarantine pct=100 adkim=r aspf=r
dmarc mail.example.test: p=none sp=- pct=100 adkim=r aspf=r
  warning [dmarc-rua-missing] no rua tag; aggregate reports will not be requested
  warning [dmarc-policy-none] p=none requests no action; the domain is not protected by DMARC
5 findings: 1 error, 4 warnings
```

The first command exits `1` because findings were reported. A clean file exits `0`:

```console
$ mailauth lint examples/clean.txt
spf clean.example.test: 0 lookups, 0 void lookups
no findings
```

The example files are reproducible: `python tools/make_demo.py --check` verifies
`examples/records.txt`, `examples/clean.txt` and `examples/dns.json`.

## Install

Requires Python 3.9 or newer. Install from the repository:

```sh
python -m pip install .
```

Or install in editable mode for development:

```sh
python -m pip install -e .
```

The console entry point is `mailauth`; `python -m mailauth` works too.

## Commands

### `mailauth lint FILE [--dns FILE] [--json]`

Lints every SPF, DKIM and DMARC record in a zone-style TXT file.

- `FILE` contains `owner [TTL] [IN] TXT "data"` lines. Multiple quoted chunks are
  concatenated, `\DDD` decimal escapes are decoded, and `;` starts a comment
  outside quotes. Only `IN TXT` records are accepted.
- `--dns FILE` loads an offline JSON DNS snapshot used to evaluate SPF
  `include`, `a`, `mx`, `ptr`, `exists` and `redirect` targets and to count void
  lookups. Without it, every lookup is treated as missing. TXT records from the
  input file are merged into the snapshot automatically, so an `include` target
  can be another record in the same file.
- `--json` may appear before or after the subcommand and prints a single JSON
  document.
- Exits `0` when no findings are reported, `1` when any error or warning is
  reported, and `2` for usage, parsing, DNS or I/O errors.

### `mailauth key TEXT [--json]`

Parses a DKIM TXT record, decodes its `p=` public key and prints the key type
and size:

```console
$ mailauth key "v=DKIM1; k=ed25519; p=MCowBQYDK2VwAyEAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
ed25519 256 bits
```

`k=` defaults to `rsa`. `--json` prints `{"key_type": "rsa", "bits": 2048}`.
Exits `0` on success and `2` when the record or key cannot be decoded.

### `mailauth --version`

Prints `mailauth 0.1.0`.

## JSON output

`mailauth lint examples/clean.txt --json` prints:

```json
{
  "ok": true,
  "errors": 0,
  "warnings": 0,
  "records": {
    "spf": [
      {
        "domain": "clean.example.test",
        "lookups": 0,
        "void_lookups": 0,
        "terms": 2,
        "findings": [],
        "all_qualifier": "-"
      }
    ],
    "dkim": [],
    "dmarc": []
  },
  "findings": []
}
```

- `records.spf` entries contain `domain`, `lookups`, `void_lookups`, `terms`,
  `findings`, and optionally `all_qualifier` and `redirect`.
- `records.dkim` entries contain `selector`, `domain`, `subject`, `key`
  (`key_type` and `bits`, or `null`) and `findings`.
- `records.dmarc` entries contain `domain`, `subject`, `policy`,
  `subdomain_policy`, `pct`, `adkim`, `aspf` and `findings`.
- Every finding has `kind` (`spf`, `dkim` or `dmarc`), `subject`, `code`,
  `severity` (`error` or `warning`) and `message`.
- `findings` collects every finding in report order: SPF domains sorted, then
  DKIM subjects sorted, then DMARC domains sorted.

## Records file

The input is a DNS master-file subset with one `IN TXT` record per line:

```text
; comments start with semicolon outside quotes
example.test.       300 IN TXT "v=spf1 a mx include:_spf.example.test -all"
s1._domainkey.example.test. 300 IN TXT "v=DKIM1; k=rsa; p=..." "continued"
_dmarc.example.test. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"
```

TTL (for example `300` or `1h`) and class `IN` are optional. Records are
classified by owner name: `_dmarc.<domain>` is DMARC, `<selector>._domainkey.<domain>`
is DKIM, and any other owner whose TXT data starts with `v=spf1` is SPF. Other
TXT records are ignored. Publishing multiple SPF or DMARC records for one owner
is an error; multiple TXT records at a DKIM selector produce a warning and only
the first is linted.

## DNS snapshot

`--dns` accepts a JSON object keyed by domain name (a trailing dot is ignored,
names are matched case-insensitively). Each value may contain:

| Key | Type | Meaning |
| --- | --- | --- |
| `txt` | list of strings | TXT answers used for `include` and `redirect` targets |
| `a` | list of strings | Presence of A/AAAA answers for `a` and `exists` |
| `mx` | list of strings | Presence of MX answers for `mx` |
| `exists` | boolean | Whether the name exists at all, for `ptr` |

Missing keys default to empty lists and `exists: false`. Unknown keys, wrong
types, invalid names and duplicate names (after normalization) are rejected.

## Finding codes

SPF codes: `spf-version`, `spf-invalid-mechanism`, `spf-invalid-domain`,
`spf-invalid-macro`, `spf-bad-cidr`, `spf-unknown-modifier`,
`spf-duplicate-modifier`, `spf-all-not-last`, `spf-allow-all`, `spf-all-neutral`,
`spf-all-missing`, `spf-redirect-with-all`, `spf-ptr-deprecated`,
`spf-include-invalid`, `spf-include-multiple`, `spf-include-loop`,
`spf-redirect-invalid`, `spf-lookup-limit`, `spf-void-lookup-limit`,
`spf-multiple`.

DKIM codes: `dkim-syntax`, `dkim-duplicate-tag`, `dkim-version-missing`,
`dkim-version-invalid`, `dkim-key-type-invalid`, `dkim-key-missing`,
`dkim-key-revoked`, `dkim-key-invalid`, `dkim-key-type-mismatch`,
`dkim-key-weak`, `dkim-hash-invalid`, `dkim-weak-hash`,
`dkim-service-invalid`, `dkim-service-unknown`, `dkim-service-not-email`,
`dkim-flags-invalid`, `dkim-testing`, `dkim-granularity-obsolete`,
`dkim-unknown-tag`, `dkim-multiple-records`.

DMARC codes: `dmarc-duplicate-tag`, `dmarc-syntax`, `dmarc-version`,
`dmarc-version-order`, `dmarc-policy-missing`, `dmarc-policy-invalid`,
`dmarc-subdomain-policy-weaker`, `dmarc-pct-invalid`, `dmarc-pct-zero`,
`dmarc-alignment-invalid`, `dmarc-invalid-uri`, `dmarc-rua-missing`,
`dmarc-fo-invalid`, `dmarc-rf-invalid`, `dmarc-rf-unknown`, `dmarc-ri-invalid`,
`dmarc-unknown-tag`, `dmarc-policy-none`, `dmarc-multiple`.

## Exit codes and errors

| Exit | Meaning |
| --- | --- |
| `0` | Success; `lint` found no findings |
| `1` | `lint` reported at least one finding (error or warning) |
| `2` | Usage, input, record, DNS snapshot, or key decoding error |

Errors are printed to stderr as `mailauth: <message>` without a traceback, and
`lint`/`key` print nothing to stdout on failure. Usage errors from the argument
parser are also prefixed with `mailauth:`.

## Limitations

- `mailauth` is a static linter. It does not perform live DNS queries, does not
  verify DKIM signatures on messages, does not check SPF against real sending
  IPs, and cannot prove that a policy is deployed or aligned in practice.
- SPF macro validation checks syntax only. Any macro-containing target counts as
  one lookup and is not expanded or queried, even if a DNS snapshot is supplied.
- Void lookups are approximated from the snapshot: a missing name or empty
  `a`/`mx` list counts as void, and a TXT answer that exists but holds no SPF
  record is reported as an invalid include target rather than a void lookup.
- DKIM key decoding parses SPKI DER for RSA and Ed25519 only; it does not
  validate the RSA modulus beyond size and structure or prove possession of the
  private key.
- DMARC alignment and policy are checked syntactically: `mailauth` does not
  combine SPF/DKIM results to evaluate alignment for a message.
- The records parser supports only `IN TXT` lines; it is a lint input subset of
  zone files, not a general DNS zone parser.

## Development

Run the tests and checks with Python 3.9+:

```sh
python -m unittest discover -s tests -t .
python tools/make_demo.py --check
python scripts/check_readme.py
```

The suite covers record parsing, DNS snapshot validation, SPF parsing and
lookup/void counting, DMARC tag validation, DER key decoding, record
classification, rendering, CLI behavior, a Python 3.9 compatibility guard and
documentation/packaging checks. CI runs the tests on Python 3.9, 3.11, 3.13 and
3.14 plus a CLI smoke test, demo and README drift checks, and ruff 0.17.7 lint
and format checks.

## License

MIT. Copyright (c) 2026 David Pluhařík. See [LICENSE](LICENSE).
