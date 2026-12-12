"""Private-use characters in malformed spec comments (issue #111)."""

import pathlib

import pytest

import receipt.verify as verify


def _characters(first: int, last: int) -> bytes:
    return "".join(map(chr, range(first, last + 1))).encode("utf-8")


BMP = _characters(0xE000, 0xF8FF)
PLANE_15 = _characters(0xF0000, 0xFFFFD)
PLANE_16 = _characters(0x100000, 0x10FFFD)


@pytest.mark.parametrize(
    "occupied",
    [
        pytest.param(BMP, id="bmp-full"),
        pytest.param(BMP + PLANE_15, id="bmp-and-plane-15-full"),
        pytest.param(
            BMP + PLANE_15 + _characters(0x100000, 0x10FFFC), id="last-marker-free"
        ),
    ],
)
def test_private_use_characters_in_a_string_are_not_replacements(occupied: bytes) -> None:
    source = b"'" + occupied + b"'\n# \xff\n"
    error = verify._utf8_error_in_comments_alone(source)

    assert isinstance(error, UnicodeDecodeError)
    assert error.start == source.index(b"\xff")


def test_all_markers_exhausted_leaves_the_refusal_to_the_compiler() -> None:
    source = b"# " + BMP + PLANE_15 + PLANE_16 + b"\xff\npass\n"
    assert verify._utf8_error_in_comments_alone(source) is None


def test_malformed_byte_in_a_string_still_goes_to_the_compiler() -> None:
    source = b"# " + BMP + b"\xff\n'\xff'\n"
    assert verify._utf8_error_in_comments_alone(source) is None


def test_load_spec_refuses_a_malformed_comment_with_every_bmp_marker(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "spec.py"
    path.write_bytes(b"# " + BMP + b"\xff\npass\n")

    def unexpected_exec(*args: object) -> None:
        raise AssertionError("load_spec tried to execute the malformed spec")

    monkeypatch.setattr(verify, "exec", unexpected_exec, raising=False)
    with pytest.raises(verify.VerifySpecError) as caught:
        verify.load_spec(path)

    assert str(caught.value) == f"spec is not valid UTF-8: {path.resolve()}"
    assert type(caught.value.__cause__) is UnicodeDecodeError
