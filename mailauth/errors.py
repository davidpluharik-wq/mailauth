"""Exceptions raised by the mailauth library."""

from __future__ import annotations


class MailAuthError(Exception):
    """Base class for errors reported without a traceback.

    ``exit_code`` is 2 for usage, input and parsing problems and 1 when a lint
    run reports findings.
    """

    exit_code = 2


class InputError(MailAuthError):
    """A file or value could not be read or parsed as the expected input."""


class RecordError(InputError):
    """A record line in the records file is malformed."""


class DnsError(InputError):
    """The DNS snapshot file is malformed."""


class KeyError_(MailAuthError):
    """A DKIM public key could not be decoded."""


# Alias with a conventional name that does not shadow the built-in.
KeyDecodeError = KeyError_
