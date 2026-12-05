"""Project-wide logging setup.

CLI / API entry points call :func:`configure_logging` once. Everything else
in the codebase uses ``logging.getLogger(__name__)`` and inherits the chosen
handler / level. Rich console output stays separate (it's the user-facing
UI), but everything that's currently a ``print`` or ``console.print`` of
diagnostic value should migrate to a logger.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime

REDACTED = "[REDACTED]"

# Key names that introduce a secret. No plural "tokens": it would hide usage
# counters such as prompt_tokens.
_HEADER_KEY = r"(?:authorization(?:[_-]token)?|cookies?)"
_KEY = (
    r"(?:passwords?|passwds?|secrets?(?:[_-](?:access[_-])?keys?)?|token|api[_-]?keys?"
    r"|private[_-]?keys?)"
)
_FLAG = r"--(?:passwords?|token|api-key|auth-token|cookies?)"
# Closing quote of a key (if any) plus the ":" / "=" separator, plain or URL-encoded.
_SEP = r"""(?:\\*["']|\\+|%22|%27)?[ \t]*(?:[:=]|%3[AD])\s*"""
# Further secret keys or flags sitting where the value should be ("secrets:\n
# password: x"). Redact through them, or the outer key eats the inner key's name
# and leaves the real value behind. A quoted key must close its quote, so that a
# quoted value which merely mentions a key is still taken whole.
_NESTED = (
    rf"""(?:(?:(?:\\*["'][\w.-]*?(?:{_KEY}|{_HEADER_KEY})\\*["']"""
    rf"""|[\w.-]*?(?:{_KEY}|{_HEADER_KEY}))[ \t]*[:=]\s*"""
    rf"""|{_FLAG}[ \t=]+))*"""
)
# A secret value. Only a closed quoted string without backslashes has a known end
# (if it spans lines, the quote may belong to a later key, so take that whole line).
# Anything else that opens a quote or a container (escaped or nested quotes, lists,
# unterminated strings) is redacted to the end of the line: guessing where it
# closes would leak the tail. Otherwise: up to the next whitespace / "&".
_VALUE = (
    _NESTED
    + r'(?:"[^"\\\n]*"'
    + r"""|'[^'\\\n]*'"""
    + r'|"[^"\\]*"[^\n]*'
    + r"""|'[^'\\]*'[^\n]*"""
    + r"""|\\*(?!\[REDACTED\])["'\[{][^\n]*"""
    + r"""|[^\s&]+)"""
)

# ponytail: pattern-based, so a secret with no recognisable key or shape (a bare
# value, a ("Header", value) tuple) is not caught. Add the shape here when one shows up.
_PATTERNS = [
    re.compile(p, re.IGNORECASE | re.MULTILINE)
    for p in (
        # URL userinfo.
        r"(://)[^/\s?#\"]*(?=@)",
        # Headers whose value contains spaces: take the quoted value or the whole line.
        rf"({_HEADER_KEY}{_SEP})"
        rf"""(?!["'\\]){_VALUE}[^\n]*""",
        rf"({_HEADER_KEY}{_SEP}){_VALUE}",
        # "Bearer <token>"; require a token-like shape so prose survives.
        r"(\bbearer(?:\s|%20)+)(?=[\w.~+/=-]*[0-9._~+/=]|[\w-]{20})[\w.~+/=-]{8,}",
        # key=value, key: value, "key": "value".
        rf"({_KEY}{_SEP}){_VALUE}",
        # Command-line flags with a space-separated value.
        rf"({_FLAG}[ \t]+){_VALUE}",
        # Bare provider keys (OpenAI / Anthropic).
        r"(\b)sk-[\w-]{16,}",
    )
]


def redact(text: str) -> str:
    """Replace secret-looking substrings of ``text`` with ``[REDACTED]``."""
    for pattern in _PATTERNS:
        text = pattern.sub(rf"\g<1>{REDACTED}", text)
    return text


class _RedactingFormatter(logging.Formatter):
    """Redact the fully rendered line: message, args, traceback and stack."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            return redact(super().format(record))
        except Exception:
            # Fail closed. Letting this reach Handler.handleError would print
            # the raw msg and args to stderr.
            return f"{record.levelname} {record.name}: {REDACTED}"


class JsonFormatter(logging.Formatter):
    """Minimal newline-delimited JSON formatter (no external deps)."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.utcfromtimestamp(record.created).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
        }
        # Redact each value before serialising so the output stays valid JSON.
        try:
            payload["msg"] = redact(record.getMessage())
            if record.exc_info:
                payload["exc"] = redact(self.formatException(record.exc_info))
            if record.stack_info:
                payload["stack"] = redact(self.formatStack(record.stack_info))
        except Exception:
            payload["msg"] = REDACTED
            payload.pop("exc", None)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO", fmt: str = "text") -> None:
    """Initialise the root logger.

    Args:
        level: any name accepted by :py:meth:`logging.Logger.setLevel`.
        fmt:   ``"text"`` (default) or ``"json"``.
    """
    root = logging.getLogger()
    # Replace any prior handlers — important when uvicorn pre-installs one.
    for h in list(root.handlers):
        root.removeHandler(h)

    handler = logging.StreamHandler(sys.stderr)
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            _RedactingFormatter(
                fmt="%(asctime)s %(levelname)s %(name)s: %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S",
            )
        )
    root.addHandler(handler)
    root.setLevel(level.upper())
