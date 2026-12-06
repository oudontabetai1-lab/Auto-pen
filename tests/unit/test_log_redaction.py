"""Secrets must not reach the shared log output. All values here are synthetic."""

from __future__ import annotations

import io
import json
import logging
import time

import pytest
import yaml

from autopen.logging_config import configure_logging, redact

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
    "queued task-0123456789abcdef0123",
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


def _log_tool_args(args: str) -> None:
    # Same shape as the malformed tool_call warnings in llm/openai.py and llm/ollama.py.
    log.error("Dropping malformed tool_call from %s: %s — args=%r", "m", "bad JSON", args)


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "args",
    [
        f"passwords={S}",
        f"passwords: {S}",
        f"{{'passwords': '{S}'}}",
        f'{{"passwords": "{S},other", ',
        f'{{"passwords": ["{S}"',
        f'{{"passwords": ["a", "{S}"]',
        f'{{"cookies": "{S}", ',
        f"--passwords {S}",
    ],
)
def test_plural_keys_in_tool_args(capture, fmt, args):
    buf = capture(fmt)
    _log_tool_args(args)
    assert S not in buf.getvalue()
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "args",
    [
        f'{{"cookie": "a=\\"x\\"; sid={S}", ',
        f'{{"password": "ab\\"{S}", ',
        f'{{"password": "ab\'\\"{S}", ',
        json.dumps({"b": json.dumps({"password": f'ab"{S}'})}),
        json.dumps({"b": json.dumps({"cookie": f'a="x"; sid={S}'})}),
    ],
)
def test_escaped_quotes_in_tool_args(capture, fmt, args):
    buf = capture(fmt)
    _log_tool_args(args)
    assert S not in buf.getvalue()
    assert "[REDACTED]" in _msg(fmt, buf.getvalue())


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "line",
    [
        f"https://user:p'{S}@example.invalid/",
        f"cb?next=access_token%3D{S}",
        f"q=%7B%22token%22%3A%22{S}%22%7D",
        f"h=Bearer%20{S}",
        f"password:\n  {S}",
        f"Bearer\n{S}",
        f'{{\n  "token":\n  "{S}"\n}}',
        f'password="first\n{S}"',
        f'{{"token": ["a", "{S}"]}}',
        f'{{"token": {{"value": "{S}"}}}}',
    ],
)
def test_encoded_and_multiline_secrets(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    assert S not in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "line",
    [
        '{"token": "x", "user": "bob"}',
        "{'passwords': 'x', 'target': '10.0.0.1'}",
    ],
)
def test_neighbouring_fields_survive(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    out = _msg(fmt, buf.getvalue())
    assert "bob" in out or "10.0.0.1" in out


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("via", ["message", "exception"])
@pytest.mark.parametrize(
    "line",
    [
        f"secrets:\n  password: {S}",
        f"secret:\n  api_key: {S}",
        f"token:\n  token: {S}",
        f"config:\n  secrets:\n    client_secret: {S}",
        f"password: \napi_key: {S}",
        f"password=\ntoken = {S}",
        f"secrets: password: {S}",
        f"secrets: secrets: password: {S}",
        f'secrets:\n  "password": {S}',
        f"secrets:\n  OPENAI_API_KEY={S}",
        f"secrets:\n  cookie: a=1; sid={S}",
        f"password=--password {S}",
        f"token:\n--password {S}",
        f"password=abctoken={S}",
    ],
)
def test_outer_key_does_not_swallow_inner_key(capture, fmt, via, line):
    buf = capture(fmt)
    if via == "message":
        log.error(line)
    else:
        try:
            raise ValueError(line)
        except ValueError:
            log.exception("bad config")
    assert S not in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "line",
    [
        f"token\\={S}",
        f"api_key\\: {S}",
        f'token="abc\npassword="{S}"',
        f"token='abc\npassword='{S}'",
        f'token="abc\npassword=",{S}"',
    ],
)
def test_backslash_separator_and_unterminated_quote(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    assert S not in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_quoted_value_containing_a_key_is_redacted_whole(capture, fmt):
    buf = capture(fmt)
    log.error(f'{{"password": "token: x {S}", "user": "bob"}}')
    assert S not in buf.getvalue()
    assert "bob" in buf.getvalue()


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "line,kept",
    [
        # A flag in the middle of a value word.
        (f"passwords=a--password {S} user=bob", "user=bob"),
        (f"secrets=x--password {S} user=bob", "user=bob"),
        (f"token:\na--password {S}\nuser=bob", "user=bob"),
        (f"password=a--password {S} user=bob", "user=bob"),
        (f"passwords://--password  {S} user=bob", "user=bob"),
        (f"secrets://--token {S} user=bob", "user=bob"),
        # An inner key behind characters that are not part of a plain key name.
        (f"secrets:\n  smtp/password: {S}\n  host: example.invalid", "host: example.invalid"),
        (f'secrets:\n  smtp/password: "{S} x"\n  host: example.invalid', "host: example.invalid"),
        (f"token:\n  smtp/password: {S}\n  host: example.invalid", "host: example.invalid"),
        # A quoted inner key containing a space.
        (f'secrets:\n  "db password": {S}\n  host: example.invalid', "host: example.invalid"),
        (f'secrets:\n  "db password": "{S} x", "user": "bob"', '"user": "bob"'),
        # An inner key behind punctuation.
        (f"secrets: (password: {S}) user=bob", "user=bob"),
        (f"secrets: !vault|password: {S} user=bob", "user=bob"),
        # Userinfo is removed first, so a key before it still sees one unbroken value.
        (f"token://a&b@{S} user=bob", "user=bob"),
        # A quote opened inside an already redacted line still closes on a later one.
        (f'token=[ password="a\n{S}"\nuser=bob', "user=bob"),
        # Text glued to the closing quote of a value belongs to it.
        (f'password="ab"{S} user=bob', "user=bob"),
        # A header inside another key's value still takes its whole line.
        (f"token=cookie:a b; sid={S}\nuser=bob", "user=bob"),
        # A header starting inside an already redacted line still hands its reach on.
        (f"token=[x] cookie: password:\n abc; sid={S}\nuser=bob", "user=bob"),
        (f"--password cookie:password:\n abc; sid={S}\nuser=bob", "user=bob"),
        (f'secret: "oops cookie: password:\n abc; sid={S}\nuser=bob', "user=bob"),
        # A header value keeps swallowing its line through nested keys.
        (f"cookie:\n password:\n a; sid={S}\nuser=bob", "user=bob"),
    ],
)
def test_value_shapes_that_hide_the_next_key(capture, fmt, line, kept):
    buf = capture(fmt)
    log.error(line)
    out = _msg(fmt, buf.getvalue())
    assert S not in buf.getvalue()
    assert "[REDACTED]" in out
    assert kept in out


@pytest.mark.parametrize("unit", ["token=", "token=a://", "://token=", "cookie:\\", "Bearer%20"])
def test_long_lines_stay_linear(unit):
    started = time.perf_counter()
    redact(unit * 20000 + " z")
    assert time.perf_counter() - started < 1.0  # quadratic matching takes several seconds


def _dump(**tree) -> str:
    return yaml.safe_dump(tree, default_flow_style=False)


# A quote that follows the closing quote of a value is part of that value:
# yaml doubles quotes inside single-quoted strings, Python writes triple quotes.
_DOUBLED = [
    ("yaml, authorization under secrets", _dump(secrets={"authorization": f"a: 'b {S}", "host": "example.invalid"})),
    ("yaml, cookie under token", _dump(token={"cookie": f"sid='{S}'; x", "host": "example.invalid"})),
    ("yaml, authorization under secrets, long", _dump(secrets={"authorization": f"it's '{S}'"}, host="example.invalid")),
    ("yaml, password", _dump(password=f"ab'{S}", host="example.invalid")),
    ("secrets: authorization: three quotes", f'secrets: authorization: """{S}"\nhost: example.invalid'),
    ("secrets: authorization: closed three quotes", f'secrets: authorization: """{S}"""\nhost: example.invalid'),
    ("token: cookie: three quotes", f"token: cookie: '''{S}'''\nhost: example.invalid"),
    ("password, doubled single", f"password='ab''{S}'\nhost: example.invalid"),
    ("password, doubled double", f'password="ab""{S}"\nhost: example.invalid'),
    ("password, three double", f'password="""{S}"""\nhost: example.invalid'),
]


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("name,line", _DOUBLED, ids=[n for n, _ in _DOUBLED])
def test_doubled_and_triple_quotes(capture, fmt, name, line):
    buf = capture(fmt)
    log.error(line)
    out = _msg(fmt, buf.getvalue())
    assert S not in buf.getvalue()
    assert "[REDACTED]" in out
    assert "host: example.invalid" in out  # the next line is not secret


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize(
    "line",
    [
        '{"password": "x", "user": "bob"}',
        "{'password': 'x', 'user': 'bob'}",
        'password="x" user=bob',
        'password="x"\nuser=bob',
        'name="a" id="b" token="x" user=bob',
        'msg="say ""hi""" user=bob',  # quotes elsewhere on the line are not a secret
    ],
)
def test_quotes_after_a_value_do_not_hide_neighbours(capture, fmt, line):
    buf = capture(fmt)
    log.error(line)
    out = _msg(fmt, buf.getvalue())
    assert "user" in out and "bob" in out
    assert ("say" not in line) or 'msg="say ""hi"""' in out
