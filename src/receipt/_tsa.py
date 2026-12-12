"""OpenSSL preflight and time conversion for release-chain witnesses."""

import functools
import os
import re
import subprocess
from datetime import UTC, datetime, timedelta, timezone


class TsaError(ValueError):
    """OpenSSL cannot check the release witnesses."""


#: The Unix epoch, which ``-attime`` counts whole seconds from.
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _utc_instant(value: datetime, label: str) -> datetime:
    """``value`` in UTC, refusing a time that names no representable instant.

    Reject a naive datetime without consulting the process time zone. An aware time whose UTC instant falls outside
    years 1 to 9999 -- ``datetime(1, 1, 1, tzinfo=+14:00)`` -- raised
    OverflowError from ``astimezone`` (0.6.2 review, found beside L2 finding
    7 by the crash-to-refusal sweep).

    The offset is read once, and the instant is the wall time less that
    reading. ``astimezone`` asks the tzinfo again, and reads a ``None`` from
    that second call as the process's local time, so a tzinfo that answered
    the aware check with an offset and ``astimezone`` with ``None`` had its
    time read in the process's time zone -- what the naive refusal exists
    to stop. An offset ``datetime`` itself rejects (a day or more, or not a
    ``timedelta``) raised ``ValueError`` or ``TypeError`` from the check and
    now refuses by name (delta review of #83, findings 7 and 10), and so
    does a tzinfo that raises ``ValueError`` or ``TypeError`` itself, which
    Python cannot tell apart from those. Any other exception a tzinfo
    raises propagates: it is the caller's code failing, not a time this
    module could decide.

    The offset and the wall time are read through ``datetime``'s own
    methods, not the value's, so a subclass that overrides ``utcoffset``
    cannot skip the offset's validation and one that overrides ``year``,
    ``date`` or another field cannot change the wall time read here. The
    tzinfo still receives the value itself, so a tzinfo that computes its
    offset from the value's attributes gets what a subclass reports for
    them. The type check asks ``type(value)``, because ``isinstance`` takes
    an object's word for its ``__class__`` (reviews of #98).

    A refusal shows the wall time, and the offset once ``datetime`` has
    accepted it, as this function read them. This function itself never
    passes the value, its ``tzinfo`` or an offset to ``repr``, ``str`` or a
    format string: those run the caller's code, which can raise anything
    (``repr(10**5000)`` raises ``ValueError``), can ask the ``tzinfo`` for
    its offset a second time, and can print an offset other than the one
    this function decided on. The offset's own methods never run either:
    ``datetime`` subtracts it, and ``timezone`` and ``isoformat`` render it,
    from its ``timedelta`` fields, whatever a subclass of ``timedelta``
    overrides.

    What this docstring says of a subclass, of ``datetime`` or of
    ``timedelta``, and of what ``datetime`` does with an offset, holds with
    the C implementation of ``datetime`` that CPython ships, which reads an
    object's stored fields. The pure-Python fallback, which ``datetime``
    loads when the C module cannot be imported, differs in at least three
    ways. It reads a ``datetime``'s fields through attributes a subclass
    can override (``hour`` and ``_year`` among them). It negates an offset
    through its own ``__neg__``. And its offset check formats an offset it
    rejects, or that offset's type, into the error it raises, which runs
    that object's ``__str__``. There a subclass can change the wall time
    read here, an offset's methods run, and a rejected offset is formatted
    (independent reviews of #98).
    """

    if not issubclass(type(value), datetime):
        raise TsaError(
            f"{label} must be a timezone-aware datetime: the value given is not "
            "a datetime"
        )
    day = datetime.date(value)
    clock = datetime.time(value)
    wall = datetime.combine(day, clock).isoformat()
    try:
        offset = datetime.utcoffset(value)
    except (TypeError, ValueError) as exc:
        raise TsaError(f"{label} has no valid UTC offset: {wall}") from exc
    if offset is None:
        raise TsaError(
            f"{label} must be a timezone-aware datetime: {wall} has no UTC offset"
        )
    try:
        return datetime.combine(day, clock, tzinfo=UTC) - offset
    except OverflowError as exc:
        local = datetime.combine(day, clock, tzinfo=timezone(offset)).isoformat()
        raise TsaError(
            f"{label} is outside the representable UTC range: {local}"
        ) from exc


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
