"""Secret handling, input limits and output sanitization."""

import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path

import requests

MAX_LINE_LENGTH = 512
MAX_IOCS = 1_000
MAX_INPUT_BYTES = 1_000_000
REDACTED = "[REDACTED]"

KEY_PLACEHOLDERS = dict((
    ("VT_API_KEY", "your_virustotal_api_key_here"),
    ("ABUSEIPDB_API_KEY", "your_abuseipdb_api_key_here"),
))


class InputError(ValueError):
    """An input error whose message is safe for the CLI."""


def configured_key(name: str) -> str | None:
    value = os.environ.get(name, "").strip()
    if value == KEY_PLACEHOLDERS[name] or not re.fullmatch(r"[!-~]+", value):
        return None
    return value


def mask_key(value: str) -> str:
    """Hide the entire key without exposing its length or any prefix."""
    return REDACTED if value else ""


def redact_text(text: str, secrets: Iterable[str]) -> str:
    values = sorted({value for value in secrets if value}, key=len, reverse=True)
    if values:
        pattern = "|".join(re.escape(value) for value in values)
        text = re.sub(pattern, lambda match: mask_key(match[0]), text, flags=re.I)
    return "".join(char if char.isprintable() else " " for char in text)


def contains_key(text: str, secrets: Iterable[str]) -> bool:
    return any(value and value.casefold() in text.casefold() for value in secrets)


def sanitize_request_error(error: Exception) -> str:
    """Classify errors without formatting the exception or its HTTP context."""
    if isinstance(error, requests.exceptions.Timeout):
        return "Request timed out."
    if isinstance(error, requests.exceptions.SSLError):
        return "TLS certificate verification failed."
    if isinstance(error, requests.exceptions.ConnectionError):
        return "Network connection failed."
    return "HTTP request failed."


def safe_csv_cell(value: str) -> str:
    if value.lstrip(" \t\r\n\ufeff").startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def validate_line_length(line: str) -> None:
    if len(line) > MAX_LINE_LENGTH:
        raise InputError(f"Input line exceeds {MAX_LINE_LENGTH} characters.")


def validate_file_size(size: int) -> None:
    if size > MAX_INPUT_BYTES:
        raise InputError(f"Input file exceeds {MAX_INPUT_BYTES:,} bytes.")


def validate_ioc_count(count: int) -> None:
    if count > MAX_IOCS:
        raise InputError(f"Batch exceeds {MAX_IOCS:,} IOCs.")


def require_non_dotenv_path(path: Path) -> None:
    if os.name == "nt" and (path.drive.startswith("\\\\") or ":" in path.name):
        raise InputError("Use a local file path without a network share or alternate stream.")

    def is_dotenv(name: str) -> bool:
        if os.name == "nt":
            name = name.partition(":")[0]
        name = name.casefold().rstrip(" .")
        return name == ".env" or name.startswith(".env.")

    if is_dotenv(path.name):
        raise InputError("Dotenv files cannot be used as input or output.")
    if path.is_symlink():
        raise InputError("Use a regular file without symbolic or hard links.")
    if is_dotenv(path.resolve().name):
        raise InputError("Dotenv files cannot be used as input or output.")


def require_regular_file(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
        raise InputError("Use a regular file without symbolic or hard links.")


def read_batch_bytes(path: Path) -> bytes:
    require_non_dotenv_path(path)
    before = path.lstat()
    require_regular_file(before)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        opened = os.fstat(stream.fileno())
        require_regular_file(opened)
        if not os.path.samestat(before, opened):
            raise InputError("Input file changed while opening it.")
        validate_file_size(opened.st_size)
        content = stream.read(MAX_INPUT_BYTES + 1)
    validate_file_size(len(content))
    return content
