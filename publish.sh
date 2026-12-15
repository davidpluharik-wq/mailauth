#!/usr/bin/env bash
# Publish mailauth 0.1.0 to github.com/davidpluharik-wq/mailauth.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/mailauth"
DESCRIPTION="Offline SPF, DKIM and DMARC policy linter: TXT record parsing, SPF lookup counting, DMARC tag checks and DKIM key decoding."
TOPICS='{"names":["cli","dkim","dmarc","dns","email","lint","security","spf"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "mailauth 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "mailauth 0.1.0" --notes-file - <<'NOTES'
First release. Offline SPF, DKIM and DMARC policy linter: TXT record parsing,
SPF lookup counting, DMARC tag checks and DKIM key decoding.

### What it does

- `mailauth lint FILE [--dns FILE] [--json]`: parses a zone-style file of `IN TXT`
  records and lints every SPF, DKIM and DMARC record found. Exits 1 when any
  finding is reported, 2 on usage, parsing, DNS snapshot or I/O errors.
- `mailauth key TEXT [--json]`: parses a DKIM record, decodes its `p=` public key
  and reports key type and size in bits (RSA and Ed25519).
- SPF (RFC 7208): validates mechanisms, qualifiers, modifiers, CIDR prefixes and
  macros; counts DNS lookups (limit 10) and void lookups (limit 2) recursively
  through `include` and `redirect` against an offline JSON DNS snapshot; flags
  `+all`, `all` not last, `?all`, missing `all`, `ptr`, duplicate modifiers and
  include loops.
- DKIM (RFC 6376 / RFC 8463): validates tags, key type, key size (RSA 2048-bit
  recommendation), hash lists, service types, testing flags and obsolete
  granularity; decodes SPKI DER for RSA and Ed25519 keys.
- DMARC (RFC 7489): validates `v=DMARC1` ordering, `p`/`sp`, `pct`,
  `adkim`/`aspf`, `mailto:` URI lists, `fo`, `rf` and `ri`; warns on `p=none`,
  weaker `sp=none`, missing `rua`, unknown and duplicate tags.

### Notes

- Python 3.9+, zero runtime dependencies, 197 unit tests, MIT licensed.
- `mailauth` is a static offline linter: it does not query DNS, verify message
  signatures or prove that the policy is deployed in practice. Limitations are
  documented in the README.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/mailauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/mailauth/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
