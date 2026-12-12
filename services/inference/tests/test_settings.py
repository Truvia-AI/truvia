from pathlib import Path

import pytest
from pydantic import ValidationError

from truvia_inference.settings import (
    Environment,
    LogFormat,
    LogLevel,
    Settings,
    load_settings,
)

GOOD = "g" * 32
TOKEN = "TRUVIA_INFERENCE_TOKEN"
TOKEN_FILE = "TRUVIA_INFERENCE_TOKEN_FILE"


def _secret_file(tmp_path: Path, content: bytes) -> Path:
    path = tmp_path / "token"
    path.write_bytes(content)
    return path


def test_reads_the_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv("TRUVIA_INFERENCE_ENV", "development")
    monkeypatch.setenv("TRUVIA_INFERENCE_LOG_LEVEL", "debug")
    monkeypatch.setenv("TRUVIA_INFERENCE_LOG_FORMAT", "pretty")
    monkeypatch.setenv("TRUVIA_INFERENCE_PORT", "9000")
    settings = Settings()
    assert settings.token.get_secret_value() == GOOD
    assert settings.env is Environment.DEVELOPMENT
    assert settings.log_level is LogLevel.DEBUG
    assert settings.log_format is LogFormat.PRETTY
    assert settings.port == 9000


def test_defaults_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    settings = Settings()
    assert settings.env is Environment.PRODUCTION
    assert settings.log_level is LogLevel.INFO
    assert settings.log_format is LogFormat.JSON
    assert settings.port == 8000
    assert settings.token_file is None
    assert GOOD not in repr(settings)
    assert GOOD not in str(settings)


@pytest.mark.parametrize(
    ("token", "valid"),
    [
        ("x" * 31, False),
        ("x" * 32, True),
        ("é" * 16, True),  # 16 characters, 32 bytes in UTF-8
        ("é" * 15 + "x", False),  # 16 characters, 31 bytes
    ],
)
def test_token_needs_at_least_32_bytes(
    monkeypatch: pytest.MonkeyPatch, token: str, valid: bool
) -> None:
    monkeypatch.setenv(TOKEN, token)
    if valid:
        assert Settings().token.get_secret_value() == token
    else:
        with pytest.raises(ValidationError, match="TRUVIA_INFERENCE_TOKEN must be at least 32"):
            Settings()


def test_errors_never_echo_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, "short-secret-value")
    with pytest.raises(ValidationError) as excinfo:
        Settings()
    # hide_input_in_errors covers the text; errors() carries inputs unless told not to.
    assert "short-secret-value" not in str(excinfo.value)
    assert "short-secret-value" not in repr(excinfo.value)
    assert "short-secret-value" not in repr(excinfo.value.errors(include_input=False))


def test_token_must_be_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    # An undecodable byte in the environment reaches Python as a surrogate escape.
    monkeypatch.setenv(TOKEN, "x" * 40 + "\udcff")
    with pytest.raises(ValidationError, match="TRUVIA_INFERENCE_TOKEN must be valid UTF-8"):
        Settings()


def test_token_is_required() -> None:
    with pytest.raises(ValidationError, match=f"set {TOKEN} or {TOKEN_FILE}"):
        Settings()


@pytest.mark.parametrize(
    ("content", "token"),
    [
        (GOOD.encode(), GOOD),
        (GOOD.encode() + b"\n", GOOD),
        (GOOD.encode() + b"\r\n", GOOD),
        (GOOD.encode() + b"\n\n", GOOD + "\n"),  # exactly one newline is stripped
        (GOOD.encode() + b"\r\n\r\n", GOOD + "\r\n"),
        (GOOD.encode() + b" \n", GOOD + " "),  # other whitespace belongs to the token
        (GOOD.encode() + b"\r", GOOD + "\r"),  # a lone CR is not a newline
    ],
)
def test_token_file_strips_exactly_one_trailing_newline(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, content: bytes, token: str
) -> None:
    monkeypatch.setenv(TOKEN_FILE, str(_secret_file(tmp_path, content)))
    settings = Settings()
    assert settings.token.get_secret_value() == token
    assert settings.token_file == tmp_path / "token"


def test_token_and_token_file_are_mutually_exclusive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv(TOKEN_FILE, str(_secret_file(tmp_path, GOOD.encode())))
    with pytest.raises(ValidationError, match="mutually exclusive"):
        Settings()


def test_empty_variables_count_as_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(TOKEN, "")
    monkeypatch.setenv(TOKEN_FILE, str(_secret_file(tmp_path, GOOD.encode() + b"\n")))
    monkeypatch.setenv("TRUVIA_INFERENCE_LOG_LEVEL", "")
    settings = Settings()
    assert settings.token.get_secret_value() == GOOD
    assert settings.log_level is LogLevel.INFO


def test_short_token_file_is_named_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TOKEN_FILE, str(_secret_file(tmp_path, b"tiny-secret\n")))
    with pytest.raises(
        ValidationError, match="TRUVIA_INFERENCE_TOKEN_FILE must be at least 32"
    ) as excinfo:
        Settings()
    assert "tiny-secret" not in str(excinfo.value)


def test_unreadable_token_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(TOKEN_FILE, str(tmp_path / "missing"))
    with pytest.raises(ValidationError, match="cannot read TRUVIA_INFERENCE_TOKEN_FILE"):
        Settings()


def test_token_file_must_be_utf8(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(TOKEN_FILE, str(_secret_file(tmp_path, b"\xff" * 40)))
    with pytest.raises(ValidationError, match="TRUVIA_INFERENCE_TOKEN_FILE must be valid UTF-8"):
        Settings()


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("TRUVIA_INFERENCE_LOG_FORMAT", "xml"),
        ("TRUVIA_INFERENCE_LOG_LEVEL", "loud"),
        ("TRUVIA_INFERENCE_ENV", "staging"),
    ],
)
def test_unknown_enum_values_are_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        Settings()


def test_load_settings_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    assert load_settings().token.get_secret_value() == GOOD


def test_load_settings_names_the_invalid_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv("TRUVIA_INFERENCE_LOG_LEVEL", "loud")
    with pytest.raises(SystemExit) as excinfo:
        load_settings()
    assert str(excinfo.value) == (
        "invalid configuration:\n"
        "  TRUVIA_INFERENCE_LOG_LEVEL: Input should be 'debug', 'info', 'warning' or 'error'"
    )


def test_load_settings_never_echoes_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN, "short-secret-value")
    with pytest.raises(SystemExit) as excinfo:
        load_settings()
    assert str(excinfo.value) == (
        "invalid configuration:\n  TRUVIA_INFERENCE_TOKEN must be at least 32 bytes"
    )


def test_unrelated_prefixed_variables_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    # The Core API's TRUVIA_INFERENCE_URL shares the prefix and may sit in the same environment.
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv("TRUVIA_INFERENCE_URL", "http://localhost:8000")
    assert Settings().token.get_secret_value() == GOOD


@pytest.mark.parametrize(
    ("port", "message"),
    [
        ("0", "Input should be greater than or equal to 1"),
        ("65536", "Input should be less than or equal to 65535"),
        ("http", "Input should be a valid integer, unable to parse string as an integer"),
    ],
)
def test_port_must_be_a_tcp_port(monkeypatch: pytest.MonkeyPatch, port: str, message: str) -> None:
    monkeypatch.setenv(TOKEN, GOOD)
    monkeypatch.setenv("TRUVIA_INFERENCE_PORT", port)
    with pytest.raises(SystemExit) as excinfo:
        load_settings()
    assert str(excinfo.value) == f"invalid configuration:\n  TRUVIA_INFERENCE_PORT: {message}"
