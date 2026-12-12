"""Runtime configuration from ``TRUVIA_INFERENCE_*`` environment variables."""

from enum import StrEnum
from pathlib import Path
from typing import Any, Self

from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_core import PydanticCustomError
from pydantic_settings import BaseSettings, SettingsConfigDict

ENV_PREFIX = "TRUVIA_INFERENCE_"
TOKEN_VAR = f"{ENV_PREFIX}TOKEN"
TOKEN_FILE_VAR = f"{ENV_PREFIX}TOKEN_FILE"
MIN_TOKEN_BYTES = 32


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class LogLevel(StrEnum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class LogFormat(StrEnum):
    JSON = "json"
    PRETTY = "pretty"


class Settings(BaseSettings):
    """Validated settings. Built once at startup; the token is never logged."""

    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        # `TRUVIA_INFERENCE_TOKEN=` (empty) counts as unset, e.g. next to TOKEN_FILE.
        env_ignore_empty=True,
        extra="forbid",
        frozen=True,
        # Otherwise ValidationError text includes input_value='<the secret>', even for
        # SecretStr fields, and startup errors end up in container logs.
        hide_input_in_errors=True,
    )

    env: Environment = Environment.PRODUCTION
    log_level: LogLevel = LogLevel.INFO
    log_format: LogFormat = LogFormat.JSON
    # Port of the local `truvia-inference` runner (`make dev-inference`). The container
    # image runs uvicorn on 0.0.0.0:8000 directly and does not read it.
    port: int = Field(default=8000, ge=1, le=65535)
    # The service token shared with the Core API. Required: from TOKEN or TOKEN_FILE.
    token: SecretStr
    token_file: Path | None = None

    @model_validator(mode="before")
    @classmethod
    def _resolve_token(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        token, token_file = data.get("token"), data.get("token_file")
        if token is not None and token_file is not None:
            raise PydanticCustomError(
                "token_conflict",
                "{token_var} and {file_var} are mutually exclusive: set only one",
                {"token_var": TOKEN_VAR, "file_var": TOKEN_FILE_VAR},
            )
        if token_file is not None:
            return {**data, "token": _read_secret_file(Path(token_file))}
        if token is None:
            raise PydanticCustomError(
                "token_missing",
                "set {token_var} or {file_var}",
                {"token_var": TOKEN_VAR, "file_var": TOKEN_FILE_VAR},
            )
        return data

    @model_validator(mode="after")
    def _check_token_length(self) -> Self:
        source = TOKEN_FILE_VAR if self.token_file is not None else TOKEN_VAR
        try:
            # Same unit as the Core and the comparison in ServiceTokenMiddleware: bytes.
            size = len(self.token.get_secret_value().encode())
        except UnicodeEncodeError:  # undecodable bytes in the environment
            raise PydanticCustomError(
                "token_encoding", "{source} must be valid UTF-8", {"source": source}
            ) from None
        if size < MIN_TOKEN_BYTES:
            raise PydanticCustomError(
                "token_too_short",
                "{source} must be at least {min_bytes} bytes",
                {"source": source, "min_bytes": MIN_TOKEN_BYTES},
            )
        return self


def _read_secret_file(path: Path) -> str:
    """Read a Docker/Kubernetes secret file, stripping exactly one trailing newline."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        # The reason only: never the file contents.
        raise PydanticCustomError(
            "token_file_unreadable",
            "cannot read {file_var}: {reason}",
            {"file_var": TOKEN_FILE_VAR, "reason": exc.strerror or type(exc).__name__},
        ) from None
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]
    try:
        return raw.decode()
    except UnicodeDecodeError:
        raise PydanticCustomError(
            "token_encoding", "{source} must be valid UTF-8", {"source": TOKEN_FILE_VAR}
        ) from None


def load_settings() -> Settings:
    """Settings from the environment, or exit with a message that names each invalid
    variable and never echoes a value."""
    try:
        return Settings()
    except ValidationError as exc:
        lines = []
        for error in exc.errors(include_url=False, include_context=False, include_input=False):
            field = "_".join(str(part) for part in error["loc"]).upper()
            lines.append(f"  {ENV_PREFIX}{field}: {error['msg']}" if field else f"  {error['msg']}")
        raise SystemExit("invalid configuration:\n" + "\n".join(lines)) from None
