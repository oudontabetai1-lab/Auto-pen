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
# A secret value. Only a closed quoted string without backslashes has a known end
# (if it spans lines, the quote may belong to a later key, so take that whole line).
# Anything else that opens a quote or a container (escaped or nested quotes, lists,
# unterminated strings) is redacted to the end of the line: guessing where it
# closes would leak the tail. Otherwise: up to the next whitespace / "&".
_VALUE = (
    # a closed string followed by another quote (``'a''b'``, ``"""x"""``): the quotes
    # are doubled inside one value, so take the rest of the line
    r"""(?:(?:"[^"\\\n]*"|'[^'\\\n]*')(?=["'])[^\n]*"""
    # a closed string, plus any word glued to its closing quote
    r"""|(?:"[^"\\\n]*"|'[^'\\\n]*')[^\s&,)}\]"']*"""
    r'|"[^"\\]*"[^\n]*'
    r"""|'[^'\\]*'[^\n]*"""
    r"""|\\*["'\[{][^\n]*"""
    r"""|[^\s&]+)"""
)


# Bare provider keys (OpenAI / Anthropic).
_PROVIDER_KEY = re.compile(r"\bsk-[\w-]{16,}", re.IGNORECASE)


# A value starting like this may run further than the next whitespace / "&".
_OPENER = re.compile(r"""\\*["'\[{]""")


def _rule(prefix: str, value: str, header: bool = False) -> tuple[re.Pattern, re.Pattern, bool]:
    return re.compile(prefix, re.IGNORECASE), re.compile(value, re.IGNORECASE), header


# ponytail: pattern-based, so a secret with no recognisable key or shape (a bare
# value, a ("Header", value) tuple) is not caught. Add the shape here when one shows up.
# (what introduces a secret, the secret itself, is it a header)
_RULES = [
    # URL userinfo.
    _rule(r"://", r"""[^/\s?#"]*(?=@)"""),
    # Headers: their unquoted values contain spaces, so they take the whole line.
    _rule(_HEADER_KEY + _SEP, _VALUE, header=True),
    # "Bearer <token>"; require a token-like shape so prose survives.
    _rule(r"\bbearer(?:\s|%20)+", r"(?=[\w.~+/=-]*[0-9._~+/=]|[\w-]{20})[\w.~+/=-]{8,}"),
    # key=value, key: value, "key": "value".
    _rule(_KEY + _SEP, _VALUE),
    # Command-line flags with a space-separated value.
    _rule(_FLAG + r"[ \t]+", _VALUE),
]


def _secret_spans(text: str, values: str) -> list[tuple[int, int]]:
    """Locate every secret: what introduces it in ``text``, its extent in ``values``.

    All rules are matched against the same, unsubstituted text.

    Each key gets its own value even when an earlier key already took that key's
    name as *its* value (``secrets: (password: x)``). Substituting one match at a
    time would lose the inner key and leave ``x`` behind.
    """
    hits = sorted(
        (m.start(), m.end(), value, header)
        for prefix, value, header in _RULES
        # The second look is only for keys and flags (the rules taking a _VALUE).
        if values is text or value.pattern == _VALUE
        for m in prefix.finditer(text)
    )
    spans = [m.span() for m in _PROVIDER_KEY.finditer(values)]
    header_end = line_end = covered = 0  # reach of: a header, a whole-line span, any span
    for start, begin, value, header in hits:
        head = values[begin : begin + 1]
        quoted = head in ('"', "'")
        # Skip values that cannot add anything, so that long lines stay linear. Inside
        # a line already redacted to its end, only a quote closing on a later line can.
        if begin < line_end and not (quoted and values.find(head, begin + 1) > line_end):
            if header and not quoted and head != "\\":  # its nested keys still inherit
                header_end = max(header_end, line_end)
            continue
        # Likewise a bare word inside a span that already ends where words end.
        if (
            value.pattern == _VALUE
            and begin < covered
            and not (header and head != "\\")
            and not _OPENER.match(values, begin)
            and (covered == len(values) or values[covered].isspace() or values[covered] == "&")
        ):
            continue
        match = value.match(values, begin)
        if not match:
            continue
        end = match.end()
        if start < header_end or (header and not quoted and head != "\\"):
            newline = values.find("\n", end)
            end = len(values) if newline < 0 else newline
            header_end = max(header_end, end)
        if end == len(values) or values[end] == "\n":
            line_end = max(line_end, end)
        covered = max(covered, end)
        spans.append((begin, end))
    return sorted(spans)


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Join overlapping or touching spans. ``spans`` must be sorted."""
    merged: list[tuple[int, int]] = []
    for begin, end in spans:
        if merged and begin <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((begin, end))
    return merged


# A quoted string with only a glued word after it (the group is its closing quote).
_GLUED = re.compile(r"""["'][^"'\\\n]*(["'])(?=[^"']*\Z)""")


def _blank(text: str, spans: list[tuple[int, int]]) -> str:
    """Overwrite ``spans`` with filler, keeping offsets and the quotes at their edges."""
    out: list[str] = []
    done = 0
    for begin, end in spans:
        chunk = text[begin:end]
        filled = ["x"] * len(chunk)
        if chunk[:1] in ("\"", "'"):
            filled[0] = chunk[0]
            glued = _GLUED.match(chunk)
            if len(chunk) > 1 and chunk[-1] == chunk[0]:
                filled[-1] = chunk[0]
            elif glued and glued[1] == chunk[0]:
                filled[glued.start(1)] = chunk[0]
        out += (text[done:begin], "".join(filled))
        done = end
    out.append(text[done:])
    return "".join(out)


def redact(text: str) -> str:
    """Replace secret-looking substrings of ``text`` with ``[REDACTED]``."""
    spans = _merge(_secret_spans(text, text))
    # Look once more with those secrets blanked: a "&" or a stray quote inside one
    # can cut short the value of a key in front of it (``token://a&b@host``).
    spans = _merge(sorted(spans + _secret_spans(text, _blank(text, spans))))
    out: list[str] = []
    done = 0
    for begin, end in spans:
        out += (text[done:begin], REDACTED)
        done = end
    out.append(text[done:])
    return "".join(out)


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
