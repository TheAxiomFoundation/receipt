"""OpenSSL preflight and time conversion for release-chain witnesses."""

import functools
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta


class TsaError(ValueError):
    """OpenSSL cannot check the release witnesses."""


#: The Unix epoch, which ``-attime`` counts whole seconds from.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _attime(gen_time: datetime) -> str:
    """The ``-attime`` argument for ``gen_time``: whole seconds, floored.

    ``int(gen_time.timestamp())`` truncated toward zero, so a fractional
    genTime before 1970 named the second after it, and the float behind
    ``timestamp()`` rounded ``9999-12-31T23:59:58.999999Z`` up a whole
    second (#90).  Integer division of the exact ``timedelta`` floors.
    """

    return str((gen_time - _EPOCH) // timedelta(seconds=1))


def _run_openssl(arguments: list[str]) -> str:
    command = ["openssl", *arguments]
    process_env = os.environ.copy()
    process_env.update({"OPENSSL_CONF": "/dev/null", "LC_ALL": "C"})
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            check=False,
            env=process_env,
        )
    except FileNotFoundError as exc:
        raise TsaError("openssl is required to verify RFC 3161 tokens") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).decode(errors="replace").strip()
        raise TsaError(f"OpenSSL command failed ({' '.join(command)}): {detail}")
    return completed.stdout.decode(errors="strict")


#: The first line of ``openssl version`` for a build this module can use.
_OPENSSL_VERSION_RE = re.compile(r"\AOpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)")

_MINIMUM_OPENSSL = (3, 0, 0)


def _supported_openssl_version(line: str) -> bool:
    match = _OPENSSL_VERSION_RE.match(line)
    if match is None:
        return False
    return tuple(int(part) for part in match.groups()) >= _MINIMUM_OPENSSL


@functools.cache
def _openssl_version_requirement() -> tuple[bool, str, str | None]:
    """Return the cached version verdict, including a command refusal."""

    try:
        banner = _run_openssl(["version"])
    except TsaError as exc:
        return False, "", str(exc)
    assert isinstance(banner, str)
    lines = banner.splitlines()
    line = lines[0].strip() if lines else ""
    return _supported_openssl_version(line), line, None


@functools.cache
def _require_supported_openssl() -> None:
    """Check the version before reading a release."""

    supported, line, command_refusal = _openssl_version_requirement()
    if command_refusal is not None:
        raise TsaError(command_refusal)
    if not supported:
        raise TsaError(
            "receipt requires OpenSSL 3.0 or newer as `openssl` on the path; "
            f"found: {line}"
        )


# Existing tests and callers clear the public preflight cache when substituting
# a version banner. Clear the successful-result cache and the cached refusal
# together, so that hook retains its original meaning.
_require_supported_openssl_cache_clear = _require_supported_openssl.cache_clear


def _clear_supported_openssl_cache() -> None:
    _require_supported_openssl_cache_clear()
    _openssl_version_requirement.cache_clear()


_require_supported_openssl.cache_clear = _clear_supported_openssl_cache
