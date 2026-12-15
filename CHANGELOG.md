# Changelog

## 0.1.0

First release.

- `mailauth lint FILE [--dns FILE] [--json]`: parses a zone-style file of `IN TXT`
  records and lints every SPF, DKIM and DMARC record found.
- `mailauth key TEXT [--json]`: decodes a DKIM public key from its `p=` tag and
  reports key type and size in bits (RSA and Ed25519 SPKI or raw keys).
- SPF (RFC 7208) parsing and linting: mechanisms, qualifiers, modifiers, CIDR
  validation, macro syntax, recursive DNS lookup counting (limit 10) and void
  lookup counting (limit 2) through `include` and `redirect`, include loops,
  multiple records, `+all`, `?all`, missing or misplaced `all`, `ptr`,
  duplicate modifiers and unknown modifiers.
- DMARC (RFC 7489) linting: `v=DMARC1` ordering, `p`/`sp` policies, `pct`,
  `adkim`/`aspf`, `mailto:` URI lists for `rua`/`ruf`, `fo`, `rf`, `ri`,
  duplicate, syntax and unknown tags, `p=none` and weaker `sp=none` warnings.
- DKIM (RFC 6376 / RFC 8463) linting: version, key type, key decoding, key size
  checks (`rsa` below 2048 bits warns, below 1024 bits is an error), hash lists,
  service types, testing flags and obsolete granularity.
- Stable finding codes with `error`/`warning` severities (for example
  `spf-allow-all`, `spf-lookup-limit`, `spf-void-lookup-limit`, `dkim-key-weak`,
  `dmarc-policy-none`), deterministic report ordering and JSON output.
- Exit codes 0 (clean), 1 (findings) and 2 (usage, parsing, DNS snapshot or key
  error) with `mailauth: <message>` on stderr and no traceback.
- Python 3.9+, zero runtime dependencies, 197 unit tests; MIT licensed.
