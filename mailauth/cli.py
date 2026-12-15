"""Command line interface for mailauth."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from mailauth import __version__
from mailauth.dkim import decode_public_key
from mailauth.errors import InputError, KeyDecodeError, MailAuthError
from mailauth.lint import lint_file
from mailauth.render import render_key, render_lint
from mailauth.tags import parse_tags


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("mailauth: {}\n".format(message))
        raise SystemExit(2)


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def decode_key_text(text: str) -> Any:
    tags, _ordered, problems = parse_tags(text)
    if problems:
        raise InputError("invalid DKIM record: {}".format(problems[0][1]))
    key_type = tags.get("k", "rsa").lower()
    if key_type not in ("rsa", "ed25519"):
        raise InputError("k must be rsa or ed25519 (found {!r})".format(tags.get("k")))
    if "p" not in tags:
        raise InputError("DKIM record has no p tag")
    try:
        return decode_public_key(tags["p"], key_type)
    except KeyDecodeError as exc:
        raise InputError("cannot decode public key: {}".format(exc)) from None


def build_parser() -> CliParser:
    parser = CliParser(
        prog="mailauth",
        description=(
            "Offline SPF, DKIM and DMARC policy linter: checks TXT-style records, "
            "counts SPF lookups, validates DMARC tags and decodes DKIM public keys."
        ),
    )
    parser.add_argument("--version", action="version", version="mailauth {}".format(__version__))
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="emit JSON instead of text (accepted before or after the subcommand)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    common = CliParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )

    lint = subparsers.add_parser(
        "lint",
        parents=[common],
        help="lint SPF, DKIM and DMARC TXT records from a zone-style file",
        description=(
            "Parse a small DNS master-file subset containing IN TXT records and lint "
            "every SPF, DKIM and DMARC record found. Exits 1 when any finding is reported."
        ),
    )
    lint.add_argument("records", metavar="FILE", help="zone-style file containing IN TXT records")
    lint.add_argument(
        "--dns",
        default=None,
        metavar="FILE",
        help="offline DNS snapshot JSON used for SPF lookups and void lookups",
    )
    lint.set_defaults(func=cmd_lint)

    key = subparsers.add_parser(
        "key",
        parents=[common],
        help="decode a DKIM public key and report its type and size",
        description=(
            "Parse a DKIM TXT record, decode its p= public key and report the key type "
            "and size in bits."
        ),
    )
    key.add_argument("record", metavar="TEXT", help="DKIM TXT record text")
    key.set_defaults(func=cmd_key)

    return parser


def cmd_lint(args: argparse.Namespace) -> int:
    result = lint_file(Path(args.records), Path(args.dns) if args.dns is not None else None)
    if args.json:
        dump_json(result.to_dict())
    else:
        sys.stdout.write(render_lint(result))
    return 0 if result.ok else 1


def cmd_key(args: argparse.Namespace) -> int:
    info = decode_key_text(args.record)
    if args.json:
        dump_json(info.to_dict())
    else:
        sys.stdout.write(render_key(info))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (lint, key)")
    try:
        return int(args.func(args))
    except MailAuthError as exc:
        sys.stderr.write("mailauth: {}\n".format(exc))
        return exc.exit_code
