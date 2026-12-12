"""Private-use characters in malformed spec comments (issue #111)."""

import builtins
import pathlib
from typing import Any

import pytest

import receipt.verify as verify


def _characters(first: int, last: int) -> bytes:
    return "".join(map(chr, range(first, last + 1))).encode("utf-8")


BMP = _characters(0xE000, 0xF8FF)
PLANE_15 = _characters(0xF0000, 0xFFFFD)
PLANE_16 = _characters(0x100000, 0x10FFFD)
LAST_MARKER_FREE = BMP + PLANE_15 + _characters(0x100000, 0x10FFFC)


@pytest.mark.parametrize(
    "occupied",
    [
        pytest.param(BMP, id="bmp-full"),
        pytest.param(BMP + PLANE_15, id="bmp-and-plane-15-full"),
        pytest.param(LAST_MARKER_FREE, id="last-marker-free"),
    ],
)
def test_private_use_characters_in_a_string_are_not_replacements(occupied: bytes) -> None:
    source = b"'" + occupied + b"'\n# \xff\n"
    error = verify._utf8_error_in_comments_alone(source)

    assert isinstance(error, UnicodeDecodeError)
    assert error.start == source.index(b"\xff")


def test_comment_with_one_free_marker_still_gets_the_utf8_error() -> None:
    source = b"# " + LAST_MARKER_FREE + b"\xff\npass\n"
    error = verify._utf8_error_in_comments_alone(source)
    assert isinstance(error, UnicodeDecodeError)
    assert error.start == source.index(b"\xff")


def test_all_markers_exhausted_leaves_the_refusal_to_the_compiler() -> None:
    source = b"# " + BMP + PLANE_15 + PLANE_16 + b"\xff\npass\n"
    assert verify._utf8_error_in_comments_alone(source) is None


def test_malformed_byte_in_a_string_still_goes_to_the_compiler() -> None:
    source = b"# " + BMP + b"\xff\n'\xff'\n"
    assert verify._utf8_error_in_comments_alone(source) is None


def _compile_refusing_non_utf8_bytes(
    source: Any, *args: Any, **kwargs: Any
) -> Any:
    """Model the newer compiler's refusal for these undeclared comment bytes."""
    if isinstance(source, bytes):
        try:
            source.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise SyntaxError(
                f"Non-UTF-8 code starting with {source[exc.start:exc.start + 1]!r}"
            ) from None
    return builtins.compile(source, *args, **kwargs)


@pytest.mark.parametrize("compiler", ["running", "refuses-non-utf8-bytes"])
@pytest.mark.parametrize(
    "occupied",
    [
        pytest.param(BMP, id="bmp-full"),
        pytest.param(BMP + PLANE_15, id="bmp-and-plane-15-full"),
        pytest.param(BMP + PLANE_15 + PLANE_16, id="all-markers-used"),
    ],
)
def test_load_spec_refuses_a_malformed_comment_with_every_bmp_marker(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    occupied: bytes,
    compiler: str,
) -> None:
    if compiler == "refuses-non-utf8-bytes":
        monkeypatch.setattr(
            verify, "compile", _compile_refusing_non_utf8_bytes, raising=False
        )
    path = tmp_path / "spec.py"
    path.write_bytes(b"# " + occupied + b"\xff\npass\n")

    executed = False

    def unexpected_exec(*args: object) -> None:
        nonlocal executed
        executed = True
        raise AssertionError("load_spec tried to execute the malformed spec")

    monkeypatch.setattr(verify, "exec", unexpected_exec, raising=False)
    with pytest.raises(verify.VerifySpecError) as caught:
        verify.load_spec(path)

    assert not executed
    if occupied == BMP + PLANE_15 + PLANE_16:
        # Without a free marker, either the compiler or decoding refuses.
        assert isinstance(caught.value.__cause__, (SyntaxError, UnicodeDecodeError))
        return

    assert str(caught.value) == f"spec is not valid UTF-8: {path.resolve()}"
    assert type(caught.value.__cause__) is UnicodeDecodeError
