"""Secrets must not reach the shared log output. All values here are synthetic."""

from __future__ import annotations

import io
import json
import logging

import pytest

from autopen.logging_config import configure_logging

S = "dummyS3cretValue9f2a"

SECRET_LINES = [
    f"Bearer {S}",
    f"Authorization: Basic {S}==",
    f"Proxy-Authorization: Digest username=u, response={S}",
    f"{{'Authorization': 'Token {S}'}}",
    f"password={S}",
    f"password=ab,cd;{S}",
    f"password: '{S} with spaces'",
    f"passwd={S}",
    f"api_key={S}",
    f"X-API-Key: {S}",
    f"OPENAI_API_KEY={S}",
    f"aws_secret_access_key={S}",
    f"client_secret={S}",
    f"authorization_token=I have written permission {S}",
    f"https://user:{S}@example.invalid/path",
    f"https://{S}@example.invalid",
    f"redis://:p@ss{S}@example.invalid:6379",
    f"GET /cb?access_token={S}&page=2",
    f"Cookie: a=1; session={S}",
    f"Set-Cookie: sid={S}; HttpOnly",
    f"cookie={S}",
    f'{{"token": "{S}"}}',
    f'{{"password":"x\\"{S}"}}',
    f'{{\\"token\\": \\"x {S}\\"}}',
    f"--cookie {S}",
    f'--auth-token "I have permission {S}"',
    f"key sk-ant-{S}",
]

SAFE_LINES = [
    "Bearer authentication failed",
    "prompt_tokens=123 completion_tokens=45 max_tokens=4096",
    "Cookie header missing",
    "authorization confirmed for session 12",
    "Auth: <auth-token sha256:1a2b3c4d length:51>",
    "https://example.invalid/users/@me?page=2",
    "contact admin@example.invalid",
    "password reset requested",
    "OPENAI_API_KEY is empty",
    "using provider sk-local",
]


@pytest.fixture
def capture():
    root = logging.getLogger()
    saved, level = list(root.handlers), root.level

    def setup(fmt: str) -> io.StringIO:
        configure_logging(level="DEBUG", fmt=fmt)
        buf = io.StringIO()
        root.handlers[0].setStream(buf)
        return buf

    yield setup
    root.handlers[:] = saved
    root.setLevel(level)


def _msg(fmt: str, out: str) -> str:
    if fmt == "text":
        return out
    payload = json.loads(out)
    assert payload["level"] == "ERROR" and payload["logger"] == "autopen.test"
    return payload["msg"] + payload.get("exc", "")


log = logging.getLogger("autopen.test")


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("line", SECRET_LINES)
def test_secret_in_message(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    assert S not in buf.getvalue()
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "template,args",
    [
        ("password=%s", (S,)),
        ("Authorization: Bearer %s", (S,)),
        ("headers=%s", ({"Cookie": S},)),
        ("%(url)s", ({"url": f"https://u:{S}@example.invalid"},)),
    ],
)
def test_secret_in_args(capture, fmt, template, args):
    buf = capture(fmt)
    log.error(template, *args)
    assert S not in buf.getvalue()
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_secret_in_exception_and_traceback(capture, fmt):
    buf = capture(fmt)
    try:
        try:
            raise KeyError(f"api_key={S}")
        except KeyError as inner:
            raise ValueError(f"Authorization: Bearer {S}") from inner
    except ValueError:
        log.exception("request failed")
    out = _msg(fmt, buf.getvalue())
    assert S not in buf.getvalue()
    assert "Traceback" in out and "ValueError" in out and "request failed" in out


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_secret_in_stack_info(capture, fmt):
    buf = capture(fmt)
    log.error("password=%s", S, stack_info=True)
    assert S not in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_extra_fields_are_not_emitted(capture, fmt):
    buf = capture(fmt)
    log.error("done", extra={"api_key": S})
    assert S not in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("line", SAFE_LINES)
def test_non_secret_is_unchanged(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    out = _msg(fmt, buf.getvalue())
    assert line in out
    assert "[REDACTED]" not in out


class _Boom:
    def __str__(self) -> str:
        raise RuntimeError(S)


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("template,args", [("%d", (S,)), ("%s %s", (S,)), ("%s %s", (_Boom(), S))])
def test_formatting_failure_fails_closed(capture, capsys, fmt, template, args):
    buf = capture(fmt)
    log.error(template, *args)
    # logging's own handleError would dump msg and args to stderr.
    assert S not in buf.getvalue() + capsys.readouterr().err
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())
    assert "ERROR" in buf.getvalue() and "autopen.test" in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_redaction_failure_fails_closed(capture, monkeypatch, fmt):
    def broken(_: str) -> str:
        raise RuntimeError("redactor bug")

    buf = capture(fmt)
    monkeypatch.setattr("autopen.logging_config.redact", broken)
    log.error("password=%s", S)
    assert S not in buf.getvalue()
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())
