from __future__ import annotations

import builtins
import hashlib
import pathlib
import sys
import types
import uuid
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

import receipt.verify as verify_module
from receipt.corpus import CorpusVerification
from receipt.release_chain import ChainVerification, ReleaseChainError, ReleaseRecord
from receipt.snapshot import ObjectStoreReport, SnapshotError
from receipt.verify import (
    LoadedSpec,
    VerifySpecError,
    load_spec,
    result_to_dict,
    run_verification,
)


SPEC_SOURCE = b'''\
import pathlib

from receipt.corpus import CorpusSpec
from receipt.release_chain import AnchorSpec, ChainSpec
from receipt.verify import VerificationSpec

SPEC = VerificationSpec(
    name="loaded-spec-test",
    chain=ChainSpec(
        manifest_relative=pathlib.PurePosixPath("releases/manifests"),
        state_relative=pathlib.PurePosixPath("receipt/journal.jsonl"),
        prefix_relative=pathlib.PurePosixPath("receipt/prefix.json"),
        anchor_relative=pathlib.PurePosixPath("releases/anchors"),
        release_root_relative=pathlib.PurePosixPath("releases"),
        schema_version="test-v1",
        producer_public_key_filename="producer.pub",
        producer_spki_sha256="a" * 64,
        anchors={
            "alpha": AnchorSpec(
                filename="alpha-root.pem",
                pem_sha256="b" * 64,
                policy_oid="1.3.6.1.4.1.99999.1.1",
                signer_certificate_sha256="c" * 64,
                signer_spki_sha256="d" * 64,
            ),
        },
    ),
    corpus=CorpusSpec(
        schema_version="test-v1",
        content_roots=(pathlib.PurePosixPath("rules"),),
        content_suffixes=(".yaml",),
        required_attested_paths=frozenset(),
        accepted_gate_tiers=frozenset({"public"}),
        required_gates=frozenset(),
    ),
)
'''


def _spec_file(
    tmp_path: pathlib.Path, source: bytes = SPEC_SOURCE
) -> pathlib.Path:
    path = tmp_path / "spec.py"
    path.write_bytes(source)
    return path


def _source_with_anchor_pin(digest: str) -> bytes:
    return SPEC_SOURCE.replace(
        b"    corpus=CorpusSpec(",
        f'    anchor_set_sha256="{digest}",\n    corpus=CorpusSpec('.encode(),
        1,
    )


def test_load_spec_returns_frozen_loader_owned_record(
    tmp_path: pathlib.Path,
) -> None:
    path = _spec_file(tmp_path)
    digest = hashlib.sha256(SPEC_SOURCE).hexdigest()

    loaded = load_spec(path, expect_sha256=digest)

    assert loaded.verification.name == "loaded-spec-test"
    assert loaded.path == path.resolve()
    assert loaded.sha256 == digest
    assert loaded.pinned is True
    with pytest.raises(FrozenInstanceError):
        loaded.pinned = False  # type: ignore[misc]
    with pytest.raises(TypeError, match="created by load_spec"):
        LoadedSpec()  # type: ignore[call-arg]


def test_load_spec_without_expectation_is_unpinned(tmp_path: pathlib.Path) -> None:
    loaded = load_spec(_spec_file(tmp_path))

    assert loaded.pinned is False
    assert not hasattr(verify_module, "_loaded_spec")


@pytest.mark.parametrize(
    "expression",
    [
        "1e400 - 1e400",
        "1e400j - 1e400j",
        "(1e400 - 1e400, (1e400j - 1e400j,))",
    ],
    ids=["float", "complex", "nested-tuple"],
)
@pytest.mark.parametrize("placement", ["module", "function"])
@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_accepts_folded_nan_constants(
    tmp_path: pathlib.Path, expression: str, placement: str, pinned: bool
) -> None:
    """Identical UTF-8 programs accept even with non-reflexive constants.

    Enumerate float/complex NaNs, tuple constants and nested code objects;
    none changes the VerificationSpec, whether or not its bytes are pinned.
    """

    prefix = (
        f"UNUSED_NAN = {expression}\n"
        if placement == "module"
        else f"def unused_nan():\n    return {expression}\n"
    )
    source = prefix.encode("ascii") + SPEC_SOURCE
    digest = hashlib.sha256(source).hexdigest()

    loaded = load_spec(
        _spec_file(tmp_path, source), expect_sha256=digest if pinned else None
    )

    assert loaded.verification.name == "loaded-spec-test"
    assert loaded.sha256 == digest
    assert loaded.pinned is pinned


@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_preserves_signed_zero_constants(
    tmp_path: pathlib.Path, pinned: bool
) -> None:
    source = (
        b"import math\n"
        b"UNUSED_ZERO = (-0.0, 0.0)\n"
        b"def unused_zero():\n    return -0.0, 0.0\n"
        b"assert [math.copysign(1.0, x) for x in UNUSED_ZERO] == [-1.0, 1.0]\n"
        b"assert [math.copysign(1.0, x) for x in unused_zero()] == [-1.0, 1.0]\n"
        + SPEC_SOURCE
    )

    loaded = load_spec(
        _spec_file(tmp_path, source),
        expect_sha256=hashlib.sha256(source).hexdigest() if pinned else None,
    )

    assert loaded.verification.name == "loaded-spec-test"


@pytest.mark.parametrize("nested", [False, True])
def test_load_spec_refuses_a_signed_zero_program_mismatch(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, nested: bool
) -> None:
    """Program identity preserves float bits, including in nested code."""

    marker = tmp_path / "spec-executed"
    prefix = (
        b"def unused_zero():\n    return -0.0\n"
        if nested
        else b"UNUSED_ZERO = -0.0\n"
    )
    source = (
        prefix + f"open({str(marker)!r}, 'w').close()\n".encode() + SPEC_SOURCE
    )
    path = _spec_file(tmp_path, source)
    original_compile = compile

    def changed_text_compile(
        source: bytes | str, *args: Any, **kwargs: Any
    ) -> types.CodeType:
        if isinstance(source, str):
            source = source.replace("-0.0", "0.0", 1)
        return original_compile(source, *args, **kwargs)

    monkeypatch.setattr(verify_module, "compile", changed_text_compile, raising=False)

    with pytest.raises(VerifySpecError) as caught:
        load_spec(path)

    assert str(caught.value) == (
        "spec does not compile to the program its UTF-8 text reads as; a source "
        f"encoding declaration changed it: {path.resolve()}"
    )
    assert not marker.exists()


@pytest.mark.parametrize("expectation", [object(), "A" * 64, "0" * 63, "g" * 64])
def test_load_spec_refuses_a_non_digest_expectation_without_comparing_it(
    tmp_path: pathlib.Path, expectation: object
) -> None:
    with pytest.raises(
        VerifySpecError,
        match="expected spec SHA-256 must be a lowercase 64-character hex digest",
    ):
        load_spec(_spec_file(tmp_path), expect_sha256=expectation)  # type: ignore[arg-type]


def test_load_spec_cannot_be_pinned_by_a_forged_equality_object(
    tmp_path: pathlib.Path,
) -> None:
    class EqualToEverything:
        def __eq__(self, other: object) -> bool:
            del other
            return True

    with pytest.raises(
        VerifySpecError,
        match="expected spec SHA-256 must be a lowercase 64-character hex digest",
    ):
        load_spec(
            _spec_file(tmp_path),
            expect_sha256=EqualToEverything(),  # type: ignore[arg-type]
        )


def test_load_spec_reads_source_bytes_once(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _spec_file(tmp_path)
    original = pathlib.Path.read_bytes
    reads = 0

    def counted(candidate: pathlib.Path) -> bytes:
        nonlocal reads
        if candidate == path.resolve():
            reads += 1
        return original(candidate)

    monkeypatch.setattr(pathlib.Path, "read_bytes", counted)

    loaded = load_spec(path)

    assert loaded.sha256 == hashlib.sha256(SPEC_SOURCE).hexdigest()
    assert reads == 1


def test_expected_digest_refuses_before_compile_or_exec(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "spec-executed"
    source = (
        "import pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text('ran')\n"
    ).encode()
    path = tmp_path / "hostile-spec.py"
    path.write_bytes(source)
    digest = hashlib.sha256(source).hexdigest()
    expected = "0" * 64
    assert digest != expected

    def compile_would_be_a_bug(*args: object, **kwargs: object) -> object:
        del args, kwargs
        pytest.fail("load_spec compiled source before refusing its digest")

    monkeypatch.setattr(builtins, "compile", compile_would_be_a_bug)

    with pytest.raises(VerifySpecError) as caught:
        load_spec(path, expect_sha256=expected)

    assert str(caught.value) == f"spec {digest} is not the expected spec {expected}"
    assert not marker.exists()


def _hidden_marker_spec(marker: pathlib.Path, *, cookie: bytes, framing: str) -> bytes:
    """A spec whose only code a UTF-8 reader sees is SPEC_SOURCE.

    Under the declared codec, what reads as a comment decodes to a second
    statement that writes ``marker``.
    """

    statement = f"open({str(marker)!r}, 'w').close()".encode("ascii")
    if framing == "escaped-newline":
        hidden = b"# Reviewed: constants only, no logic.\\u000a" + statement + b"\n"
    else:
        # UTF-7: "+AAo-" is a newline; the statement follows it in the comment.
        hidden = b"# sha: +AAo-" + statement + b"\n"
    return cookie + hidden + SPEC_SOURCE


@pytest.mark.parametrize(
    ("header", "framing", "codec"),
    [
        (b"# coding: raw_unicode_escape\n", "escaped-newline", "raw-unicode-escape"),
        (b"# -*- coding: unicode_escape -*-\n", "escaped-newline", "unicode-escape"),
        (b"# vim: set fileencoding=utf-7 :\n", "utf-7", "utf-7"),
        # A lone CR ends the shebang for the compiler. tokenize.detect_encoding
        # also finds this cookie; the pre-check normalizes CR for other layouts.
        (b"#!/usr/bin/env python\r# coding: raw_unicode_escape\n", "escaped-newline", "raw-unicode-escape"),
    ],
)
@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_refuses_a_source_encoding_other_than_utf8(
    tmp_path: pathlib.Path,
    header: bytes,
    framing: str,
    codec: str,
    pinned: bool,
) -> None:
    marker = tmp_path / "hidden-code-ran"
    source = _hidden_marker_spec(marker, cookie=header, framing=framing)
    path = tmp_path / "spec.py"
    path.write_bytes(source)
    digest = hashlib.sha256(source).hexdigest()

    with pytest.raises(VerifySpecError) as caught:
        load_spec(path, expect_sha256=digest if pinned else None)

    assert str(caught.value) == (
        f"spec declares source encoding {codec}; a spec must be UTF-8 so it "
        f"executes as the text a reviewer reads: {path.resolve()}"
    )
    assert not marker.exists()


@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_refuses_bytes_that_compile_to_another_program_than_their_text(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, pinned: bool
) -> None:
    """The backstop: a declaration the pre-check misses still cannot run code."""

    marker = tmp_path / "hidden-code-ran"
    path = tmp_path / "spec.py"
    path.write_bytes(
        _hidden_marker_spec(
            marker,
            cookie=b"# coding: raw_unicode_escape\n",
            framing="escaped-newline",
        )
    )
    monkeypatch.setattr(
        verify_module, "_declared_source_encoding", lambda source: "utf-8"
    )

    with pytest.raises(VerifySpecError) as caught:
        load_spec(
            path,
            expect_sha256=hashlib.sha256(path.read_bytes()).hexdigest() if pinned else None,
        )

    assert str(caught.value) == (
        "spec does not compile to the program its UTF-8 text reads as; a source "
        f"encoding declaration changed it: {path.resolve()}"
    )
    assert not marker.exists()


@pytest.mark.parametrize(
    "body",
    [b"raise ValueError('later refusal')\n", b"pass\n", b"SPEC = object()\n", SPEC_SOURCE],
    ids=["execution-error", "missing-SPEC", "wrong-SPEC-type", "valid-SPEC"],
)
@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_refuses_invalid_utf8_before_execution_and_spec_validation(
    tmp_path: pathlib.Path, body: bytes, pinned: bool
) -> None:
    """Invalid UTF-8 comments refuse without blaming an absent declaration."""

    marker = tmp_path / "spec-executed"
    source = (
        b"# caf\xe9\n"
        + f"open({str(marker)!r}, 'w').close()\n".encode()
        + body
    )
    path = _spec_file(tmp_path, source)
    # The comment's byte is the only fault: as UTF-8 the spec compiles.
    # Whether the compiler reads the byte itself differs by version (3.11-3.13
    # skip comment bytes, 3.14 onward refuse them), so the bytes are not
    # compiled as they stand (#109).
    compile(
        source.replace(b"caf\xe9", "café".encode()),
        str(path.resolve()),
        "exec",
        dont_inherit=True,
    )

    with pytest.raises(VerifySpecError) as caught:
        load_spec(
            path,
            expect_sha256=hashlib.sha256(source).hexdigest() if pinned else None,
        )

    assert str(caught.value) == f"spec is not valid UTF-8: {path.resolve()}"
    assert not marker.exists()


@settings(
    max_examples=40,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    invalid_byte=st.integers(min_value=0x80, max_value=0xFF),
    prefix=st.sampled_from([b"# ", b"# caf", b"# coding: utf-8\n# "]),
    pinned=st.booleans(),
    previous_present=st.booleans(),
)
def test_invalid_utf8_comments_refuse_without_execution_or_module_state_changes(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    invalid_byte: int,
    prefix: bytes,
    pinned: bool,
    previous_present: bool,
) -> None:
    """A byte compiler's ignored comment cannot bypass the UTF-8 boundary."""

    marker = tmp_path / "spec-executed"
    source = (
        prefix + bytes([invalid_byte]) + b"\n"
        + f"open({str(marker)!r}, 'w').close()\n".encode()
        + SPEC_SOURCE
    )
    path = _spec_file(tmp_path, source)
    module_name = "_receipt_consumer_spec"
    sentinel = types.ModuleType(module_name)
    with monkeypatch.context() as patch:
        if previous_present:
            patch.setitem(sys.modules, module_name, sentinel)
        else:
            patch.delitem(sys.modules, module_name, raising=False)

        with pytest.raises(VerifySpecError) as caught:
            load_spec(
                path,
                expect_sha256=hashlib.sha256(source).hexdigest() if pinned else None,
            )

        assert str(caught.value) == f"spec is not valid UTF-8: {path.resolve()}"
        assert not marker.exists()
        if previous_present:
            assert sys.modules[module_name] is sentinel
        else:
            assert module_name not in sys.modules


def _compile_refusing_non_utf8_bytes(
    source: Any, filename: Any, mode: Any, *args: Any, **kwargs: Any
) -> Any:
    """Stand in for the newer compiler's byte check in the UTF-8 comment tests.

    Those fixtures have no declaration or declare UTF-8. CPython 3.14.7
    and 3.15.2 refuse malformed bytes in those comments (#109).
    """

    if isinstance(source, bytes):
        try:
            source.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise SyntaxError(
                f"Non-UTF-8 code starting with {source[exc.start:exc.start + 1]!r}"
            ) from None
    return builtins.compile(source, filename, mode, *args, **kwargs)


def _runs(marker: pathlib.Path) -> bytes:
    return f"open({str(marker)!r}, 'w').close()\n".encode()


COMMENT_LAYOUTS = {
    "comment-line": lambda run: b"# caf\xe9\n" + run + SPEC_SOURCE,
    "trailing-comment": lambda run: run[:-1] + b"  # \xff\n" + SPEC_SOURCE,
    "shebang": lambda run: b"#!/usr/bin/env python \xff\n" + run + SPEC_SOURCE,
    "after-utf8-cookie": lambda run: b"# coding: utf-8\n# \xff\n" + run + SPEC_SOURCE,
    "bom": lambda run: b"\xef\xbb\xbf# \xff\n" + run + SPEC_SOURCE,
    "crlf": lambda run: b"# \xff\r\n" + run + SPEC_SOURCE,
    "lone-cr": lambda run: b"# \xff\r" + run + SPEC_SOURCE,
    "indented-block": lambda run: (
        run + SPEC_SOURCE + b"if True:\n    # \xc3\x28\n    pass\n"
    ),
    "several-comments": lambda run: (
        b"# \xe9\n" + run + b"# \xf0\x9f and \x80\n" + SPEC_SOURCE + b"# \xed\xa0\x80\n"
    ),
}


@pytest.mark.parametrize("layout", sorted(COMMENT_LAYOUTS))
@pytest.mark.parametrize("compiler", ["running", "refuses-non-utf8-bytes"])
def test_non_utf8_bytes_in_comments_alone_refuse_whatever_the_compiler_reads(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    layout: str,
    compiler: str,
) -> None:
    """The refusal no longer depends on how the compiler reads comments.

    A spec whose only non-UTF-8 bytes are comments compiled on 3.11-3.13 and
    was refused afterwards as not valid UTF-8; from 3.14 the compiler itself
    refused the same bytes, so the refusal was "raised on load" (#109). Each
    layout runs under the interpreter's own compiler and under one that
    refuses non-UTF-8 bytes as 3.14 onward do, and both say the same."""

    if compiler != "running":
        monkeypatch.setattr(
            verify_module, "compile", _compile_refusing_non_utf8_bytes, raising=False
        )
    marker = tmp_path / "spec-executed"
    source = COMMENT_LAYOUTS[layout](_runs(marker))
    path = _spec_file(tmp_path, source)

    with pytest.raises(VerifySpecError) as caught:
        load_spec(path, expect_sha256=hashlib.sha256(source).hexdigest())

    assert str(caught.value) == f"spec is not valid UTF-8: {path.resolve()}"
    assert type(caught.value.__cause__) is UnicodeDecodeError
    assert not marker.exists()


@pytest.mark.parametrize(
    "source",
    [
        b"'''\xff'''\n" + SPEC_SOURCE,
        SPEC_SOURCE + b"'\xff'\n",
        b"x = b'\xff'\n" + SPEC_SOURCE,
        b"x = f'\xff{1}'\n" + SPEC_SOURCE,
        b"# \xe9\n\xff\n" + SPEC_SOURCE,
        b"# \xff\nif \n",
        b"# coding: bogus\n# \xff\n" + SPEC_SOURCE,
    ],
    ids=[
        "docstring",
        "unused-string",
        "bytes-literal",
        "f-string",
        "comment-and-code",
        "comment-and-syntax-error",
        "comment-and-unknown-codec",
    ],
)
def test_non_utf8_bytes_outside_comments_keep_the_compilers_refusal(
    tmp_path: pathlib.Path, source: bytes
) -> None:
    """Only comment bytes are decided before compiling. A non-UTF-8 byte in a
    string, a docstring (even one the compiler drops) or code, or beside a
    syntax error or a codec the compiler refuses, is still the compiler's
    refusal in the compiler's words. (For the f-string, 3.13's compiler
    raises ``UnicodeDecodeError`` rather than ``SyntaxError``.)"""

    path = _spec_file(tmp_path, source)
    resolved = path.resolve()
    with pytest.raises((SyntaxError, ValueError)) as compiler_caught:
        compile(source, str(resolved), "exec", dont_inherit=True)

    with pytest.raises(VerifySpecError) as loader_caught:
        load_spec(path)

    assert str(loader_caught.value) == (
        f"spec module raised on load: {resolved}: {compiler_caught.value}"
    )
    assert type(loader_caught.value.__cause__) is type(compiler_caught.value)


@pytest.mark.parametrize(
    ("header", "codec"),
    [
        pytest.param(b"# coding: latin-1\n# caf\xe9\n", "iso8859-1", id="declaration-first"),
        pytest.param(b"# \xff\n# coding: latin-1\n", "iso8859-1", id="comment-first"),
        pytest.param(
            b"# -*- coding: latin-1 -*- \xff\n", "iso8859-1", id="malformed-coding-comment"
        ),
        pytest.param(b"# \xb0\xa1\n# coding: gbk\n", "gbk", id="gbk-comment-first"),
        pytest.param(
            b"# \x82\xa0\n# coding: shift_jis\n", "shift_jis", id="shift-jis-comment-first"
        ),
        # Replacing the first non-ASCII byte leaves a dangling lead byte.
        pytest.param(b"# \x81\xe4\xb8\xad\n# coding: gbk\n", "gbk", id="gbk-alignment"),
        pytest.param(
            b"# \x81\xe3\x81\x82\n# coding: shift_jis\n",
            "shift_jis",
            id="shift-jis-alignment",
        ),
    ],
)
def test_a_declared_codec_keeps_its_refusal_beside_non_utf8_comment_bytes(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, header: bytes, codec: str
) -> None:
    """Name the codec before execution when either header line has bad UTF-8 (#111)."""

    path = _spec_file(tmp_path, header).resolve()
    header.decode(codec, errors="strict")
    with pytest.raises(UnicodeDecodeError):
        header.decode("utf-8", errors="strict")
    compile(header, str(path), "exec", dont_inherit=True)

    def unexpected_exec(*args: object) -> None:
        pytest.fail("load_spec executed a spec with a non-UTF-8 declaration")

    monkeypatch.setattr(verify_module, "exec", unexpected_exec, raising=False)

    with pytest.raises(VerifySpecError) as caught:
        load_spec(path)

    assert str(caught.value) == (
        f"spec declares source encoding {codec}; a spec must be UTF-8 so it "
        f"executes as the text a reviewer reads: {path}"
    )


@pytest.mark.parametrize("bypass_declaration_check", [False, True])
@pytest.mark.parametrize("pinned", [False, True])
def test_load_spec_refuses_latin1_that_changes_a_string_literal(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    bypass_declaration_check: bool,
    pinned: bool,
) -> None:
    marker = tmp_path / "spec-executed"
    source = (
        b"# coding: latin-1\n"
        + f"open({str(marker)!r}, 'w').close()\n".encode()
        + SPEC_SOURCE.replace(b"loaded-spec-test", "règles".encode("utf-8"))
    )
    path = _spec_file(tmp_path, source)
    if bypass_declaration_check:
        monkeypatch.setattr(
            verify_module, "_declared_source_encoding", lambda source: "utf-8"
        )

    with pytest.raises(VerifySpecError) as caught:
        load_spec(
            path,
            expect_sha256=hashlib.sha256(source).hexdigest() if pinned else None,
        )

    expected = (
        "spec does not compile to the program its UTF-8 text reads as; "
        "a source encoding declaration changed it: "
        if bypass_declaration_check
        else "spec declares source encoding iso8859-1; a spec must be UTF-8 so "
        "it executes as the text a reviewer reads: "
    )
    assert str(caught.value) == expected + str(path.resolve())
    assert not marker.exists()


def test_no_declaration_placement_runs_a_hidden_statement(tmp_path: pathlib.Path) -> None:
    """Property, enumerated: whatever the first two lines look like, a hidden
    statement never runs. Either the spec refuses, or it executes exactly the
    UTF-8 text, where the statement is inside a comment."""

    marker = tmp_path / "hidden-code-ran"
    declarations = (
        b"coding: raw_unicode_escape",
        b"coding=unicode_escape",
        b"-*- coding: raw-unicode-escape -*-",
        b"vim: set fileencoding=utf-7 :",
        b"coding:utf-7",
    )
    leads = (b"", b" ", b"\t", b"\x0c", b"\r", b"\r\n", b"\xef\xbb\xbf")
    first_lines = (b"", b"#", b"# note", b"#!/usr/bin/env python", b"x = 0")
    breaks = (b"\n", b"\r\n", b"\r")
    statement = f"open({str(marker)!r}, 'w').close()".encode("ascii")
    hidden = {
        b"utf-7": b"# sha: +AAo-" + statement + b"\n",
        b"escape": b"# note\\u000a" + statement + b"\n",
    }
    path = tmp_path / "spec.py"
    cases = 0
    for declaration in declarations:
        body = hidden[b"utf-7" if b"utf-7" in declaration else b"escape"]
        for lead in leads:
            for line_break in breaks:
                for first in first_lines:
                    for header in (
                        lead + b"# " + declaration + line_break,
                        first + line_break + lead + b"# " + declaration + line_break,
                    ):
                        path.write_bytes(header + body + SPEC_SOURCE)
                        try:
                            load_spec(path)
                        except VerifySpecError:
                            pass
                        assert not marker.exists(), header
                        cases += 1
    assert cases == 1050


@pytest.mark.parametrize(
    "prefix",
    [
        b"",
        b"# -*- coding: utf-8 -*-\n",
        b"# coding: utf8\n",
        b"\xef\xbb\xbf",
        b"\xef\xbb\xbf# coding: utf-8\n",
    ],
)
def test_load_spec_accepts_utf8_declarations_and_a_bom(
    tmp_path: pathlib.Path, prefix: bytes
) -> None:
    source = prefix + SPEC_SOURCE.replace(b"loaded-spec-test", "règles".encode())
    path = tmp_path / "spec.py"
    path.write_bytes(source)

    loaded = load_spec(path, expect_sha256=hashlib.sha256(source).hexdigest())

    assert loaded.verification.name == "règles"


@settings(
    max_examples=80,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    prefix=st.sampled_from(
        [
            b"",
            b"# -*- coding: utf-8 -*-\n",
            b"# coding: utf8\n",
            b"\xef\xbb\xbf",
            b"\xef\xbb\xbf# coding: utf-8\n",
        ]
    ),
    annotation=st.sampled_from(
        ["int", "str", "list[int]", "dict[str, int]", "tuple[int, ...]"]
    ),
    future_annotations=st.booleans(),
    previous_present=st.booleans(),
)
def test_utf8_spec_compilation_preserves_normal_module_semantics(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    prefix: bytes,
    annotation: str,
    future_annotations: bool,
    previous_present: bool,
) -> None:
    """UTF-8 checks preserve annotations, class module lookup, and module state."""

    future = b"from __future__ import annotations\n" if future_annotations else b""
    expected = repr(annotation) if future_annotations else annotation
    source = prefix + future + SPEC_SOURCE + (
        "\nimport dataclasses, sys\n"
        "@dataclasses.dataclass(frozen=True)\n"
        "class Probe:\n"
        f"    value: {annotation}\n"
        f"assert Probe.__annotations__['value'] == {expected}\n"
        "assert sys.modules[__name__].__dict__ is globals()\n"
    ).encode()
    module_name = "_receipt_consumer_spec"
    sentinel = types.ModuleType(module_name)
    with monkeypatch.context() as patch:
        if previous_present:
            patch.setitem(sys.modules, module_name, sentinel)
        else:
            patch.delitem(sys.modules, module_name, raising=False)

        loaded = load_spec(
            _spec_file(tmp_path, source),
            expect_sha256=hashlib.sha256(source).hexdigest(),
        )

        assert loaded.verification.name == "loaded-spec-test"
        if previous_present:
            assert sys.modules[module_name] is sentinel
        else:
            assert module_name not in sys.modules


@pytest.mark.parametrize(
    "source",
    [
        b"# coding: bogus\n" + SPEC_SOURCE,
        b"x = '\xff'\n" + SPEC_SOURCE,
        b"# coding: latin-1\nif \n",
    ],
)
def test_load_spec_keeps_unknown_codec_and_invalid_utf8_refusal_details(
    tmp_path: pathlib.Path, source: bytes
) -> None:
    _assert_load_spec_keeps_compiler_refusal(tmp_path, source)


def _assert_load_spec_keeps_compiler_refusal(
    tmp_path: pathlib.Path, source: bytes
) -> None:
    path = _spec_file(tmp_path, source)
    resolved = path.resolve()
    with pytest.raises(SyntaxError) as compiler_caught:
        compile(source, str(resolved), "exec", dont_inherit=True)

    with pytest.raises(VerifySpecError) as loader_caught:
        load_spec(path)

    assert str(loader_caught.value) == (
        f"spec module raised on load: {resolved}: {compiler_caught.value}"
    )
    cause = loader_caught.value.__cause__
    assert type(cause) is type(compiler_caught.value)
    assert cause.args == compiler_caught.value.args


@settings(
    max_examples=30,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    codec=st.sampled_from(["latin-1", "cp1252", "ascii", "iso8859-1"]),
    comment=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", max_size=20),
    broken=st.sampled_from(["if ", "def missing(", "x = (", "class "]),
)
def test_non_utf8_syntax_refusals_preserve_the_compilers_diagnostic(
    tmp_path: pathlib.Path, codec: str, comment: str, broken: str,
) -> None:
    """Every syntax-invalid declared encoding keeps the compiler's first error."""

    source = f"# coding: {codec}\n# {comment}\n{broken}\n".encode("ascii")
    _assert_load_spec_keeps_compiler_refusal(tmp_path, source)


@pytest.mark.parametrize(
    "source",
    [b"(", b"\x00", b"\xff", b"# coding: no-such-encoding\n"],
    ids=["syntax", "null-byte", "invalid-utf8", "unknown-encoding"],
)
def test_load_spec_keeps_the_compilers_own_refusals(
    tmp_path: pathlib.Path, source: bytes
) -> None:
    _assert_load_spec_keeps_compiler_refusal(tmp_path, source)


@settings(
    max_examples=500,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    prefix=st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=40
    ),
    invalid_byte=st.sampled_from([*range(0x80, 0xC0), *range(0xF5, 0x100)]),
)
def test_load_spec_preserves_compiler_refusals_for_invalid_utf8(
    tmp_path: pathlib.Path, prefix: str, invalid_byte: int
) -> None:
    """Every invalid UTF-8 byte stays refused with the compiler's own message."""

    source = (
        b"# coding: utf-8\n# " + prefix.encode() + b"\n" + bytes([invalid_byte]) + b"\n"
    )
    _assert_load_spec_keeps_compiler_refusal(tmp_path, source)


@pytest.mark.parametrize(
    "body",
    [b"raise ValueError('old refusal')\n", b"pass\n", b"SPEC = object()\n"],
    ids=["execution-error", "missing-SPEC", "wrong-SPEC-type"],
)
@pytest.mark.parametrize("pinned", [False, True])
def test_non_utf8_encoding_refuses_before_execution_and_spec_validation(
    tmp_path: pathlib.Path, body: bytes, pinned: bool
) -> None:
    """Encoding replaces later loader refusals without executing the module."""

    marker = tmp_path / "spec-executed"
    source = (
        b"# coding: latin-1\n"
        + f"open({str(marker)!r}, 'w').close()\n".encode()
        + body
    )
    path = _spec_file(tmp_path, source)
    with pytest.raises(VerifySpecError) as caught:
        load_spec(
            path,
            expect_sha256=hashlib.sha256(source).hexdigest() if pinned else None,
        )

    assert str(caught.value) == (
        "spec declares source encoding iso8859-1; a spec must be UTF-8 so it "
        f"executes as the text a reviewer reads: {path.resolve()}"
    )
    assert not marker.exists()


JOURNAL_BYTES = b'{"one":"row"}\n'
PREFIX_BYTES = b'{"prefix":true}\n'
CANDIDATE_COMMIT = "c" * 40
CANDIDATE_TREE = "d" * 40
BASE_COMMIT = "b" * 40
BASE_TREE = "e" * 40
ANCHOR_DIGEST = "f" * 64


def _install_verification_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    *,
    materialized_anchor: str = ANCHOR_DIGEST,
    verified_anchor: str | None = None,
    object_failure: str | None = None,
    close_revision: str | None = None,
    close_error: BaseException | None = None,
) -> dict[str, Any]:
    """Install a recording snapshot around the spanning composition.

    These are intentionally protocol fakes rather than forged TreeSnapshots:
    this file tests which immutable-reader operations ``run_verification``
    composes and in what order. The reader's object authentication is tested
    at its own public boundary.
    """

    calls: dict[str, Any] = {
        "select": [],
        "blobs": [],
        "release": [],
        "binding": [],
        "history": [],
        "objects": [],
        "attributes": [],
        "anchor_specs": [],
    }

    class FakeMaterialization:
        def __init__(self, path: pathlib.Path) -> None:
            self.path = path
            self.entries = {
                "releases/manifest": types.SimpleNamespace(
                    mode="100644", path="releases/manifest"
                )
            }

        def __enter__(self) -> FakeMaterialization:
            return self

        def __exit__(self, *args: object) -> None:
            del args

        def anchor_set_sha256(self, chain_spec: object) -> str:
            calls["anchor_specs"].append(chain_spec)
            return materialized_anchor

    class FakeSnapshot:
        def __init__(self, revision: str) -> None:
            self.revision = revision
            self.close_errors: tuple[BaseException, ...] = ()
            if revision == "base-ref":
                self.commit = BASE_COMMIT
                self.tree = BASE_TREE
            else:
                self.commit = CANDIDATE_COMMIT
                self.tree = CANDIDATE_TREE
            self.object_format = "sha1"

        @classmethod
        def select(
            cls,
            root: pathlib.Path,
            revision: str = "HEAD",
            **kwargs: object,
        ) -> FakeSnapshot:
            calls["select"].append((root, revision, kwargs))
            if revision != "base-ref":
                expected_commit = kwargs.get("expect_commit")
                expected_tree = kwargs.get("expect_tree")
                if expected_commit not in {None, CANDIDATE_COMMIT}:
                    raise SnapshotError(
                        f"commit {CANDIDATE_COMMIT} is not the expected commit "
                        f"{expected_commit}"
                    )
                if expected_tree not in {None, CANDIDATE_TREE}:
                    raise SnapshotError(
                        f"tree {CANDIDATE_TREE} is not the expected tree "
                        f"{expected_tree}"
                    )
            return cls(revision)

        def __enter__(self) -> FakeSnapshot:
            return self

        def __exit__(
            self, _type: object, exc: BaseException | None, _tb: object
        ) -> None:
            if self.revision == close_revision:
                failure = close_error if close_error is not None else SnapshotError(
                    "repository configuration changed during verification"
                )
                self.close_errors = (failure,)
                if exc is not None:
                    exc.add_note(f"Snapshot close also failed: {failure}")
                else:
                    raise failure

        def assert_ancestor(self, base: FakeSnapshot) -> str:
            calls["ancestor"] = (self, base)
            return base.commit

        def verify_object_store(
            self, heads: tuple[str, ...]
        ) -> ObjectStoreReport:
            calls["objects"].append(heads)
            if object_failure is not None:
                raise SnapshotError(object_failure)
            return ObjectStoreReport(objects=17, store_kib=23, seconds=0.25)

        def entry(self, path: str) -> types.SimpleNamespace:
            return types.SimpleNamespace(mode="100644", path=path)

        def entries(self, prefix: str) -> types.SimpleNamespace:
            assert prefix == ""
            return types.SimpleNamespace(as_dict=lambda *, include_trees: {})

        def blob(
            self, entry: types.SimpleNamespace, *, limit: int
        ) -> bytes:
            calls["blobs"].append((entry.path, limit))
            if entry.path == "receipt/journal.jsonl":
                return JOURNAL_BYTES
            assert entry.path == "receipt/prefix.json"
            return PREFIX_BYTES

        def materialize(
            self,
            prefixes: tuple[pathlib.PurePosixPath, ...],
            destination: pathlib.Path,
            *,
            repertoire: str,
        ) -> FakeMaterialization:
            calls["materialize"] = (prefixes, destination, repertoire)
            return FakeMaterialization(destination)

        def refuse_transforming_attributes(self, entries: object) -> None:
            calls["attributes"].append(tuple(entries))

    def fake_history(chain_spec: object, **kwargs: object) -> object:
        calls["history"].append((chain_spec, kwargs))
        return BASE_COMMIT, set(), {}

    def fake_release(path: pathlib.Path, **kwargs: object) -> ChainVerification:
        calls["release"].append((path, kwargs))
        record = ReleaseRecord(
            path=pathlib.Path("0000-0123456789abcdef.json"),
            raw=b"{}",
            sha256="1" * 64,
            manifest={
                "releaseIndex": 0,
                "state": {"jsonlSha256": hashlib.sha256(JOURNAL_BYTES).hexdigest()},
            },
            receipt_paths={},
            receipt_times={"alpha": datetime(2026, 1, 1, tzinfo=timezone.utc)},
            producer_signature_path=pathlib.Path("producer.sig"),
        )
        return ChainVerification(
            (record,),
            anchor_set_sha256=(
                materialized_anchor if verified_anchor is None else verified_anchor
            ),
            anchor_file_sha256s=(("alpha-root.pem", "2" * 64),),
        )

    def fake_binding(
        snapshot: object, journal: bytes, *, spec: object
    ) -> CorpusVerification:
        calls["binding"].append((snapshot, journal, spec))
        return CorpusVerification((), (), (), (), "portable")

    monkeypatch.setattr(verify_module, "TreeSnapshot", FakeSnapshot)
    monkeypatch.setattr(
        verify_module, "verify_release_history_immutable", fake_history
    )
    monkeypatch.setattr(verify_module, "verify_release_chain", fake_release)
    monkeypatch.setattr(verify_module, "verify_corpus_binding", fake_binding)
    monkeypatch.setattr(
        verify_module, "verify_declarations", lambda verification, *, spec: ()
    )
    monkeypatch.setattr(
        verify_module, "assert_no_redirecting_git_environment", lambda: None
    )
    return calls


def test_run_verification_composes_one_normalized_tree_subject(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _install_verification_pipeline(monkeypatch)
    spec_path = _spec_file(tmp_path)
    loaded = load_spec(
        spec_path, expect_sha256=hashlib.sha256(SPEC_SOURCE).hexdigest()
    )

    result = run_verification(
        tmp_path,
        loaded,
        base_ref="base-ref",
        commit="candidate-ref",
        expect_commit=CANDIDATE_COMMIT,
        expect_tree=CANDIDATE_TREE,
        expect_anchor_set=ANCHOR_DIGEST,
        verify_objects=True,
    )

    assert result.ok
    assert result.commit == CANDIDATE_COMMIT
    assert result.tree == CANDIDATE_TREE
    assert result.object_format == "sha1"
    assert result.base_commit == BASE_COMMIT
    assert result.base_tree == BASE_TREE
    assert result.name_repertoire == "portable"
    assert result.object_store == ObjectStoreReport(17, 23, 0.25)
    assert result._spec_pinned is True
    assert result._object_store_requested is True
    assert result._anchor_set_pinned is True
    assert [item.name for item in result.passes] == [
        "history",
        "custody",
        "binding",
        "declaration",
    ]

    candidate_select, base_select = calls["select"]
    assert candidate_select == (
        tmp_path.resolve(),
        "candidate-ref",
        {
            "verify_objects": True,
            "expect_commit": CANDIDATE_COMMIT,
            "expect_tree": CANDIDATE_TREE,
        },
    )
    assert base_select == (tmp_path.resolve(), "base-ref", {})
    assert calls["objects"] == [(CANDIDATE_COMMIT, BASE_COMMIT)]
    normalized = calls["anchor_specs"][0]
    assert calls["history"][0][0] is normalized
    assert calls["release"][0][1]["spec"] is normalized
    assert calls["release"][0][1]["state_bytes"] == {
        "receipt/journal.jsonl": JOURNAL_BYTES,
        "receipt/prefix.json": PREFIX_BYTES,
    }
    assert calls["binding"][0][1] is JOURNAL_BYTES
    assert calls["binding"][0][0].commit == CANDIDATE_COMMIT

    payload = result_to_dict(result)
    assert payload["commit"] == CANDIDATE_COMMIT
    assert payload["tree"] == CANDIDATE_TREE
    assert payload["objectFormat"] == "sha1"
    assert payload["base"] == {"commit": BASE_COMMIT, "tree": BASE_TREE}
    assert payload["nameRepertoire"] == "portable"
    assert payload["objectStore"] == {
        "objects": 17,
        "storeKiB": 23,
        "seconds": 0.25,
    }
    assert payload["scope"]["established"][1] == "custody of the release chain"
    assert (
        f"binding of the witnessed journal to tree {CANDIDATE_TREE[:12]}"
        in payload["scope"]["established"]
    )
    assert (
        "that the files in any checkout equal the verified tree"
        in payload["scope"]["notEstablished"]
    )
    assert (
        "that the anchor set is one the auditor trusts"
        not in payload["scope"]["notEstablished"]
    )


def test_unpinned_anchor_narrows_custody_claim(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_verification_pipeline(monkeypatch)
    result = run_verification(tmp_path, load_spec(_spec_file(tmp_path)))

    assert result.ok
    assert result._spec_pinned is False
    assert result._anchor_set_pinned is False
    payload = result_to_dict(result)
    assert (
        f"custody under the anchor set {ANCHOR_DIGEST} the verified tree carries"
        in payload["scope"]["established"]
    )
    assert (
        "that the anchor set is one the auditor trusts"
        in payload["scope"]["notEstablished"]
    )


def test_anchor_mismatch_refuses_before_release_crypto(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    carried = "7" * 64
    calls = _install_verification_pipeline(
        monkeypatch, materialized_anchor=carried
    )
    loaded = load_spec(
        _spec_file(tmp_path),
        expect_sha256=hashlib.sha256(SPEC_SOURCE).hexdigest(),
    )

    result = run_verification(
        tmp_path,
        loaded,
        expect_anchor_set=ANCHOR_DIGEST,
    )

    assert not result.ok
    assert calls["release"] == []
    assert result.passes[0].name == "custody"
    assert result.passes[0].failure == (
        f"anchor set {carried} is not the pinned anchor set {ANCHOR_DIGEST}"
    )


def test_post_crypto_anchor_digest_must_equal_the_materialized_digest(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verified = "8" * 64
    calls = _install_verification_pipeline(
        monkeypatch,
        verified_anchor=verified,
    )

    result = run_verification(tmp_path, load_spec(_spec_file(tmp_path)))

    assert not result.ok
    assert len(calls["release"]) == 1
    assert result.passes[0].failure == (
        f"verified anchor set {verified} is not the materialized anchor set "
        f"{ANCHOR_DIGEST}"
    )


def test_candidate_expectations_refuse_commit_before_tree(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_verification_pipeline(monkeypatch)
    loaded = load_spec(_spec_file(tmp_path))
    wrong_commit = "1" * 40
    wrong_tree = "2" * 40

    commit_result = run_verification(
        tmp_path,
        loaded,
        expect_commit=wrong_commit,
        expect_tree=wrong_tree,
    )
    assert commit_result.passes[0].failure == (
        f"commit {CANDIDATE_COMMIT} is not the expected commit {wrong_commit}"
    )

    tree_result = run_verification(
        tmp_path,
        loaded,
        expect_commit=CANDIDATE_COMMIT,
        expect_tree=wrong_tree,
    )
    assert tree_result.passes[0].failure == (
        f"tree {CANDIDATE_TREE} is not the expected tree {wrong_tree}"
    )


def test_object_store_refusal_keeps_the_requested_failure_shape(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = "object database failed git's own verification: corrupt object"
    calls = _install_verification_pipeline(
        monkeypatch,
        object_failure=message,
    )

    result = run_verification(
        tmp_path,
        load_spec(_spec_file(tmp_path)),
        verify_objects=True,
    )

    assert not result.ok
    assert calls["objects"] == [(CANDIDATE_COMMIT,)]
    assert result.object_store is None
    assert result._object_store_requested is True
    assert result.passes[0].failure == message
    assert result_to_dict(result)["objectStore"] == {
        "requested": True,
        "report": None,
    }


def test_unpinned_spec_anchor_field_is_a_producer_proposal(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declared = "6" * 64
    carried = "7" * 64
    _install_verification_pipeline(monkeypatch, materialized_anchor=carried)
    source = _source_with_anchor_pin(declared)

    result = run_verification(
        tmp_path,
        load_spec(_spec_file(tmp_path, source)),
    )

    assert result.ok
    assert result.anchor_set_sha256 == carried
    assert result._anchor_set_pinned is False


def test_pinned_spec_anchor_field_is_enforced_before_release_crypto(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declared = "6" * 64
    carried = "7" * 64
    calls = _install_verification_pipeline(
        monkeypatch, materialized_anchor=carried
    )
    source = _source_with_anchor_pin(declared)
    loaded = load_spec(
        _spec_file(tmp_path, source),
        expect_sha256=hashlib.sha256(source).hexdigest(),
    )

    result = run_verification(tmp_path, loaded)

    assert not result.ok
    assert calls["release"] == []
    assert result.passes[0].failure == (
        f"anchor set {carried} is not the pinned anchor set {declared}"
    )


def test_two_anchor_pins_disagree_in_a_fail_verdict_before_snapshot_selection(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declared = "6" * 64
    expected = "7" * 64
    source = _source_with_anchor_pin(declared)
    loaded = load_spec(
        _spec_file(tmp_path, source),
        expect_sha256=hashlib.sha256(source).hexdigest(),
    )
    monkeypatch.setattr(
        verify_module.TreeSnapshot,
        "select",
        lambda *args, **kwargs: pytest.fail("snapshot selection followed pin conflict"),
    )

    result = run_verification(
        tmp_path,
        loaded,
        expect_anchor_set=expected,
    )

    assert not result.ok
    assert result.passes[0].failure == (
        f"anchor pins disagree: command expects {expected}, spec expects {declared}"
    )


def test_run_verification_requirement_rules_are_entry_refusals(
    tmp_path: pathlib.Path,
) -> None:
    unpinned = load_spec(_spec_file(tmp_path))

    with pytest.raises(ValueError) as base_caught:
        run_verification(tmp_path, unpinned, base_ref="base-ref")
    assert str(base_caught.value) == "base_ref requires expect_commit"

    with pytest.raises(ValueError) as anchor_caught:
        run_verification(
            tmp_path,
            unpinned,
            expect_anchor_set=ANCHOR_DIGEST,
        )
    assert str(anchor_caught.value) == "an anchor pin requires a pinned spec"

    mismatched_source = SPEC_SOURCE.replace(
        b'        producer_public_key_filename="producer.pub",',
        b'        name_repertoire="posix-bytes",\n'
        b'        producer_public_key_filename="producer.pub",',
    )
    mismatched = load_spec(_spec_file(tmp_path, mismatched_source))
    with pytest.raises(ValueError) as repertoire_caught:
        run_verification(tmp_path, mismatched)
    assert str(repertoire_caught.value) == "spec declares two name repertoires"


@pytest.mark.parametrize(
    "invalid",
    ["", "0" * 63, "A" * 64, 0],
    ids=["empty", "short", "uppercase", "non-string"],
)
def test_direct_anchor_pin_must_be_an_exact_lowercase_sha256(
    tmp_path: pathlib.Path,
    invalid: object,
) -> None:
    source = SPEC_SOURCE
    loaded = load_spec(
        _spec_file(tmp_path, source),
        expect_sha256=hashlib.sha256(source).hexdigest(),
    )

    with pytest.raises(ValueError) as caught:
        run_verification(
            tmp_path,
            loaded,
            expect_anchor_set=invalid,  # type: ignore[arg-type]
        )
    assert str(caught.value) == (
        "expected anchor-set SHA-256 must be a lowercase 64-character hex digest"
    )


def test_redirecting_environment_keeps_custody_failure_shape(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loaded = load_spec(_spec_file(tmp_path))

    def redirected() -> None:
        raise ReleaseChainError(
            "GIT_DIR is set in the environment and would redirect git reads; unset it"
        )

    monkeypatch.setattr(
        verify_module, "assert_no_redirecting_git_environment", redirected
    )
    monkeypatch.setattr(
        verify_module.TreeSnapshot,
        "select",
        lambda *args, **kwargs: pytest.fail("snapshot selection followed refusal"),
    )

    result = run_verification(tmp_path, loaded)

    assert result.commit is None
    assert result.tree is None
    assert [(item.name, item.ok, item.failure) for item in result.passes] == [
        (
            "custody",
            False,
            "GIT_DIR is set in the environment and would redirect git reads; unset it",
        ),
        ("binding", False, "not reached"),
    ]

    declared = "6" * 64
    source = _source_with_anchor_pin(declared)
    pinned = load_spec(
        _spec_file(tmp_path, source),
        expect_sha256=hashlib.sha256(source).hexdigest(),
    )
    conflict = run_verification(
        tmp_path,
        pinned,
        expect_anchor_set="7" * 64,
    )
    assert conflict.passes[0].failure == result.passes[0].failure


def test_attribute_verdict_is_independent_of_ignorecase(
    tmp_path: pathlib.Path,
) -> None:
    """One signed commit with all four pins refuses under either setting."""

    from corpus_fixture import _commit_fixture, _git, build_corpus
    from receipt.snapshot import TreeSnapshot

    root = tmp_path / "repo"
    root.mkdir()
    build_corpus(root, tmp_path / "keys")
    (root / ".gitattributes").write_bytes(
        b"releases/** filter=evil\nRELEASES/** -filter\n"
    )
    commit = _commit_fixture(root, "case-varied attribute reset", initialize=False)
    tree = _git(root, "rev-parse", "HEAD^{tree}")
    spec_path = root / "verification" / "spec.py"
    loaded = load_spec(
        spec_path, expect_sha256=hashlib.sha256(spec_path.read_bytes()).hexdigest()
    )
    with TreeSnapshot.select(root, commit) as snapshot:
        with snapshot.materialize(
            (loaded.verification.chain.anchor_relative,),
            tmp_path,
            repertoire="portable",
        ) as materialized:
            anchors = materialized.anchor_set_sha256(loaded.verification.chain)

    results = []
    for ignorecase in ("false", "true"):
        _git(root, "config", "core.ignorecase", ignorecase)
        result = run_verification(
            root, loaded, commit=commit, expect_commit=commit,
            expect_tree=tree, expect_anchor_set=anchors,
        )
        results.append(result_to_dict(result))
        assert _git(root, "status", "--porcelain") == ""

    assert results[0] == results[1]
    assert results[0]["verdict"] == "FAIL"
    assert results[0]["passes"][0]["failure"] == (
        "transforming attribute filter applies to protected path "
        "releases/anchors/alpha-root.pem"
    )
    assert results[0]["passesCompleted"] == []


# A failed closure never leaves an affected claim established, even when a
# binding or declaration exception is already unwinding either snapshot.
@pytest.mark.parametrize("phase", ["binding", "declaration"])
@pytest.mark.parametrize("close_revision", ["candidate-ref", "base-ref"])
def test_close_failure_invalidates_claims_during_a_failed_pass(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    close_revision: str,
) -> None:
    _install_verification_pipeline(monkeypatch, close_revision=close_revision)
    loaded = load_spec(
        _spec_file(tmp_path),
        expect_sha256=hashlib.sha256(SPEC_SOURCE).hexdigest(),
    )

    def fail_pass(*_args: object, **_kwargs: object) -> None:
        raise verify_module.CorpusError(f"{phase} failed before snapshot closure")

    operation = (
        "verify_corpus_binding" if phase == "binding" else "verify_declarations"
    )
    monkeypatch.setattr(verify_module, operation, fail_pass)
    result = run_verification(
        tmp_path,
        loaded,
        commit="candidate-ref",
        base_ref="base-ref",
        expect_commit=CANDIDATE_COMMIT,
        verify_objects=True,
    )
    payload = result_to_dict(result)

    assert payload["verdict"] == "FAIL"
    assert payload["passesCompleted"] == []
    assert payload["scope"]["established"] == []
    assert result.chain is None and result.corpus is None
    assert result.object_store is None
    assert payload["objectStore"] == {"requested": True, "report": None}
    assert [item.name for item in result.passes] == ["custody", "binding"]
    assert (
        "repository configuration changed during verification"
        in result.passes[0].failure
    )


def test_a_pinned_missing_gate_cannot_hide_concurrent_close_failure(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The declaration error is a real absent gate; only the writer is injected."""

    from corpus_fixture import _git, build_corpus

    root = tmp_path / "repo"
    root.mkdir()
    build_corpus(root, tmp_path / "keys")
    commit = _git(root, "rev-parse", "HEAD")
    spec_path = tmp_path / "auditor-spec.py"
    spec_path.write_bytes(
        (root / "verification/spec.py").read_bytes()
        + b"\nimport dataclasses\n"
        + b"SPEC = dataclasses.replace(SPEC, corpus=dataclasses.replace(\n"
        + b"    SPEC.corpus, required_gates=SPEC.corpus.required_gates | "
        + b"frozenset({'audit/missing'})))\n"
    )
    loaded = load_spec(
        spec_path,
        expect_sha256=hashlib.sha256(spec_path.read_bytes()).hexdigest(),
    )
    control = run_verification(
        root, loaded, base_ref=commit, expect_commit=commit
    )
    control_payload = result_to_dict(control)
    assert control_payload["spec"]["pinned"] is True
    assert control_payload["passesCompleted"] == ["history", "custody", "binding"]
    assert len(control_payload["scope"]["established"]) == 3
    assert "'audit/missing'" in control.passes[-1].failure

    original = verify_module.verify_declarations

    def declarations_with_concurrent_writer(
        *args: object, **kwargs: object
    ) -> object:
        with open(root / ".git" / "config", "a") as handle:
            handle.write("[receiptprobe]\n\tconcurrent = 1\n")
        return original(*args, **kwargs)

    monkeypatch.setattr(
        verify_module, "verify_declarations", declarations_with_concurrent_writer
    )
    result = run_verification(
        root, loaded, base_ref=commit, expect_commit=commit
    )
    payload = result_to_dict(result)
    assert payload["spec"]["pinned"] is True
    assert payload["verdict"] == "FAIL"
    assert payload["passesCompleted"] == []
    assert payload["scope"]["established"] == []
    assert result.chain is None and result.corpus is None
    assert (
        "repository configuration changed during verification"
        in result.passes[0].failure
    )


def test_an_unprintable_close_error_still_invalidates_claims(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class UnprintableCloseError(BaseException):
        def __str__(self) -> str:
            raise SystemExit(0)

    _install_verification_pipeline(
        monkeypatch,
        close_revision="candidate-ref",
        close_error=UnprintableCloseError(),
    )
    loaded = load_spec(_spec_file(tmp_path))

    def fail_declaration(*_args: object, **_kwargs: object) -> None:
        raise verify_module.CorpusError("declaration failed")

    monkeypatch.setattr(verify_module, "verify_declarations", fail_declaration)
    result = run_verification(tmp_path, loaded, commit="candidate-ref")
    payload = result_to_dict(result)

    assert payload["passesCompleted"] == []
    assert payload["scope"]["established"] == []
    assert result.passes[0].failure == (
        "UnprintableCloseError (its message could not be rendered)"
    )


@pytest.mark.parametrize("phase", ["custody", "binding", "declaration"])
def test_a_pass_failure_with_clean_closure_keeps_earlier_claims(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    _install_verification_pipeline(monkeypatch)
    loaded = load_spec(_spec_file(tmp_path))

    def fail_pass(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(f"{phase} failed")

    operation = {
        "custody": "verify_release_chain",
        "binding": "verify_corpus_binding",
        "declaration": "verify_declarations",
    }[phase]
    monkeypatch.setattr(verify_module, operation, fail_pass)
    result = run_verification(
        tmp_path, loaded, base_ref="base-ref", expect_commit=CANDIDATE_COMMIT
    )
    payload = result_to_dict(result)
    expected = ["history", "custody", "binding"][:
        {"custody": 1, "binding": 2, "declaration": 3}[phase]
    ]
    assert payload["passesCompleted"] == expected
    assert len(payload["scope"]["established"]) == len(expected)
    assert next(item for item in result.passes if not item.ok).name == phase


@settings(
    max_examples=20,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    phase=st.sampled_from(["custody", "binding", "declaration"]),
    close_revision=st.sampled_from(["candidate-ref", "base-ref"]),
    message=st.text(max_size=30),
)
def test_a_close_failure_revokes_all_claims_for_any_pass_failure(
    tmp_path: pathlib.Path,
    phase: str,
    close_revision: str,
    message: str,
) -> None:
    """Every tree-derived claim is revoked when either snapshot fails closure."""

    with pytest.MonkeyPatch.context() as monkeypatch:
        _install_verification_pipeline(
            monkeypatch, close_revision=close_revision,
            close_error=SnapshotError(message),
        )
        loaded = load_spec(_spec_file(tmp_path))

        def fail_pass(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError(f"{phase} failed")

        operation = {
            "custody": "verify_release_chain",
            "binding": "verify_corpus_binding",
            "declaration": "verify_declarations",
        }[phase]
        monkeypatch.setattr(verify_module, operation, fail_pass)
        result = run_verification(
            tmp_path, loaded, commit="candidate-ref", base_ref="base-ref",
            expect_commit=CANDIDATE_COMMIT, verify_objects=True,
        )
    payload = result_to_dict(result)
    assert payload["verdict"] == "FAIL"
    assert payload["passesCompleted"] == []
    assert payload["scope"]["established"] == []
    assert result.chain is None and result.corpus is None
    assert result.object_store is None


@pytest.mark.parametrize("shape", ["function", "lambda", "for-loop"])
def test_load_spec_accepts_a_set_literal_shared_by_two_scopes(
    tmp_path: pathlib.Path, shape: str
) -> None:
    """A declaration-free UTF-8 spec loads even when its two compilations
    share constants differently.

    The strings are built at runtime: literals in this test file are interned
    when it compiles, which would hide the marshal-format dependence on
    interning and object sharing.
    """

    a, b = "zq" + uuid.uuid4().hex, "zq" + uuid.uuid4().hex
    literal = f'{{"{a}", "{b}"}}'
    second = {
        "function": f"def f():\n    return 'q' in {literal}\n",
        "lambda": f"g = lambda: 'q' in {literal}\n",
        "for-loop": f"def h():\n    for _v in {literal}:\n        pass\n",
    }[shape]
    path = tmp_path / "spec.py"
    path.write_bytes(f"A = 'q' in {literal}\n{second}".encode("ascii") + SPEC_SOURCE)
    assert load_spec(path).verification.name == "loaded-spec-test"
