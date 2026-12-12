"""The release chain retains preflight checks and timestamp rounding."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, strategies as st

from receipt import _tsa as tsa_module
from receipt._tsa import TsaError


@pytest.fixture
def openssl_preflight_uncached() -> Any:
    """Run the ``openssl version`` gate afresh, and leave it that way.

    ``_require_supported_openssl`` caches its verdict for the process, so a
    test that substitutes a version banner has to clear what earlier tests
    cached, and clear its own substituted answer on the way out.
    """

    tsa_module._require_supported_openssl.cache_clear()
    yield
    tsa_module._require_supported_openssl.cache_clear()


@pytest.mark.parametrize(
    ("banner", "supported"),
    [
        ("OpenSSL 3.0.0 7 sep 2021", True),
        ("OpenSSL 3.0.13 30 Jan 2024", True),
        ("OpenSSL 3.6.3 9 Jun 2026 (Library: OpenSSL 3.6.3 9 Jun 2026)", True),
        ("OpenSSL 1.1.1w  11 Sep 2023", False),
        ("OpenSSL 1.1.0h  27 Mar 2018", False),
        ("OpenSSL 1.0.2u  20 Dec 2019", False),
        ("LibreSSL 3.3.6", False),
        ("LibreSSL 4.1.0", False),
        ("", False),
        ("openssl 3.0.13", False),
    ],
)
def test_the_openssl_version_gate_reads_the_banner(banner: str, supported: bool) -> None:
    """S4-F3: what the preflight accepts, stated one banner at a time.

    The floor is 3.0, and 3.0.0 exactly is on the accepting side of it.
    ``storeutl`` arrived earlier, in 1.1.1, so it is not what sets the floor:
    verifying a token passes ``-no-CAstore``, whose store the OpenSSL 3.0
    release notes introduce, and 1.1.1 -- the floor until this round, and the
    version the README named as the minimum -- passed the gate and then
    refused every valid witness on an unknown option. The letter suffix real
    releases carry (``1.1.1w``) is not part of the comparison, and an
    implementation that is not OpenSSL is refused on its name however high its
    own version runs: LibreSSL 4.1.0 has neither the subcommand nor the
    option.
    """

    assert tsa_module._supported_openssl_version(banner) is supported


def test_an_unsupported_openssl_is_probed_only_once_per_process(
    monkeypatch: pytest.MonkeyPatch,
    openssl_preflight_uncached: Any,
) -> None:
    """A cached refusal must not turn the preflight into one probe per call."""

    calls: list[list[str]] = []

    def unsupported(arguments: list[str], **keywords: Any) -> str:
        del keywords
        calls.append(arguments)
        return "LibreSSL 3.3.6\n"

    monkeypatch.setattr(tsa_module, "_run_openssl", unsupported)
    for _ in range(2):
        with pytest.raises(
            TsaError,
            match="receipt requires OpenSSL 3.0 or newer",
        ):
            tsa_module._require_supported_openssl()

    assert calls == [["version"]]


def test_a_missing_openssl_is_probed_only_once_per_process(
    monkeypatch: pytest.MonkeyPatch,
    openssl_preflight_uncached: Any,
) -> None:
    """The cached preflight includes the command's own refusal outcome."""

    attempts = 0

    def missing(arguments: list[str], **keywords: Any) -> str:
        nonlocal attempts
        del arguments, keywords
        attempts += 1
        raise TsaError("openssl is required to verify RFC 3161 tokens")

    monkeypatch.setattr(tsa_module, "_run_openssl", missing)
    for _ in range(2):
        with pytest.raises(TsaError) as caught:
            tsa_module._require_supported_openssl()
        assert str(caught.value) == (
            "openssl is required to verify RFC 3161 tokens"
        )

    assert attempts == 1


@given(st.datetimes())
def test_attime_floors_every_representable_instant(value: datetime) -> None:
    aware = value.replace(tzinfo=UTC)
    seconds = int(tsa_module._attime(aware))
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    assert epoch + timedelta(seconds=seconds) <= aware
    assert aware - (epoch + timedelta(seconds=seconds)) < timedelta(seconds=1)
