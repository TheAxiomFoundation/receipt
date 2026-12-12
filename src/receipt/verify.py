"""The spanning verification pass: custody, then binding, then declaration.

This is the library half of ``receipt verify``. It composes modules that were
each extracted under their own differential harness — it introduces no new
cryptography and no new trust anchors — and it enforces one rule the individual
modules cannot enforce on their own:

    A gate the command did not re-run is never reported as verified.

The three passes, in the order a skeptic should want them:

1. **Custody** (:mod:`receipt.release_chain`) — the release manifests are
   contiguous from genesis, canonically serialized, hash-linked, signed by the
   Ed25519 key selected by the loaded spec, and witnessed by the anchor set the
   verified tree carries. Those become auditor-owned pins only when the spec's
   source digest was itself pinned. The journal's historical byte prefixes
   match every manifest that ever described them.

2. **Binding** (:mod:`receipt.corpus`) — the journal the chain just proved
   custody of describes *this* tree, closed-world: every content file bound,
   every bound file present, every digest exact.

3. **Declaration** — the gates recorded in the journal are separated by
   reproducibility tier and reported as claims, per axiom-encode#1192
   requirement 6. Passing this pass means the declarations are well formed and
   cover what the consumer's spec requires. It does not mean the gates passed.

A verdict is fail-closed in the strict sense: it is ``PASS`` only if passes 1
and 2 both completed without raising and pass 3 found every required
declaration. Anything else — including an exception this module did not
anticipate, and including ``SystemExit``, which is not an ``Exception`` and
once unwound straight out of the interpreter from inside a consumer's spec —
is ``FAIL``. Only ``KeyboardInterrupt`` passes through: the operator
interrupted the run, and that is not a verdict about the corpus.
"""

from __future__ import annotations

import codecs
import hashlib
import io
import marshal
import pathlib
import sys
import tempfile
import tokenize
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from receipt import __version__, snapshot as snapshot_module
from receipt.protected_tree import POLICY_VERSION, ProtectionPlan, TreePolicy, classify_mode, attribute_error
from receipt.corpus import (
    CI_ATTESTED_TIER,
    GATE_TIERS,
    PUBLIC_TIER,
    RESTRICTED_TIER,
    CorpusError,
    CorpusSpec,
    CorpusVerification,
    MAX_JOURNAL_BYTES,
    verify_corpus_binding,
    verify_declarations,
)
from receipt.release_chain import (
    ChainSpec,
    ChainVerification,
    ReleaseChainError,
    _normalized_spec,
    _screen_protected_tree_names,
    _protected_name_error,
    _base_shape_error,
    assert_no_redirecting_git_environment,
    verify_release_chain,
    verify_release_history_immutable,
)
from receipt.snapshot import ObjectStoreReport, SnapshotError, TreeSnapshot

#: What each tier means to a third party, in the verdict's own words. Stated
#: once, here, so the CLI cannot drift into a friendlier phrasing.
TIER_MEANING = {
    PUBLIC_TIER: "you can re-run these yourself from public inputs",
    RESTRICTED_TIER: "reproducible only with restricted pinned inputs this "
    "command cannot obtain",
    CI_ATTESTED_TIER: "not reproducible; only the CI run's identity vouches",
}


class VerifySpecError(ValueError):
    """The loaded verification spec is missing, malformed, or not a spec."""


def _custody_state_error(finding) -> ReleaseChainError:
    if finding.kind == "missing":
        return ReleaseChainError(f"state file is missing or not a regular file: {finding.path}")
    if finding.kind == "symlink":
        return ReleaseChainError(f"state file is a symlink: {finding.path}")
    return ReleaseChainError(f"state file is not a regular file: {finding.path}")


def _declared_source_encoding(source: bytes) -> str | None:
    """Return the source codec reported by :func:`tokenize.detect_encoding`.

    CPython's compiler translates ``\r\n`` and a lone ``\r`` to ``\n``
    before looking for a PEP 263 declaration on the first two lines, so the
    detection reader does the same. Read the original header first because
    replacing bytes can break a valid multibyte sequence. If detection raises
    ``SyntaxError``, retry with ASCII ``?`` for each malformed UTF-8 byte that
    could hide the declaration (#111). The retry is for diagnosis only.
    Compilation and UTF-8 validation use the original bytes. Return ``None``
    if both reads raise ``SyntaxError``.
    """

    translated = source.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = io.BytesIO(translated)

    try:
        encoding, _lines = tokenize.detect_encoding(lines.readline)
    except SyntaxError:
        lines.seek(0)

        def read_replaced_line() -> bytes:
            return lines.readline().decode("utf-8", "surrogateescape").encode(
                "utf-8", "replace"
            )

        try:
            encoding, _lines = tokenize.detect_encoding(read_replaced_line)
        except SyntaxError:
            return None
    return codecs.lookup(encoding).name


#: The lone surrogates ``surrogateescape`` decodes bytes 0x80-0xFF to.
_ESCAPED_BYTES = range(0xDC80, 0xDD00)


def _utf8_error_in_comments_alone(source: bytes) -> UnicodeDecodeError | None:
    """The UTF-8 error of a spec whose only non-UTF-8 bytes are in comments.

    Up to 3.13 the compiler skipped comment bytes, so such a spec compiled
    and ``load_spec`` refused it afterwards as not valid UTF-8. From 3.14 the
    compiler refuses those bytes itself, so the same file was refused as
    "raised on load" instead (#109). This decides the case without asking how
    the running compiler reads comments: each byte that is not UTF-8 becomes
    one character the source does not otherwise hold, and that text must
    compile, under no codec declaration but UTF-8, with every such character
    inside a comment token. Anything else returns ``None`` and is left to the
    compiler, whose refusal keeps its own text: valid UTF-8; a declaration of
    another codec or of one the compiler refuses; a non-UTF-8 byte in code or
    in a string; another syntax error.
    """

    try:
        source.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        error = exc
    else:
        return None
    # Line ends as the compiler reads them (see _declared_source_encoding).
    text = (
        source.decode("utf-8-sig", "surrogateescape")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )
    present = set(text)
    private_use = (
        range(0xE000, 0xF900),
        range(0xF0000, 0xFFFFE),
        range(0x100000, 0x10FFFE),
    )
    marker = next(
        (
            char
            for plane in private_use
            for char in map(chr, plane)
            if char not in present
        ),
        None,
    )
    if marker is None:
        return None
    marked = text.translate(dict.fromkeys(_ESCAPED_BYTES, marker))
    try:
        encoding, _lines = tokenize.detect_encoding(
            io.BytesIO(marked.encode("utf-8")).readline
        )
        if codecs.lookup(encoding).name not in ("utf-8", "utf-8-sig"):
            return None
        compile(marked, "<spec>", "exec", dont_inherit=True)
        in_comments = sum(
            token.string.count(marker)
            for token in tokenize.generate_tokens(io.StringIO(marked).readline)
            if token.type == tokenize.COMMENT
        )
    except Exception:  # noqa: BLE001 - what this cannot read, the compiler refuses
        return None
    return error if in_comments == marked.count(marker) else None


def _exception_name(exc: BaseException) -> str:
    """The exception's class name, or a fixed word if reading it raises.

    A spec can define the exception it raises, and a metaclass can make even
    ``type(exc).__name__`` run spec code. Nothing read here may raise past a
    fail-closed boundary, so every failure to read it falls back.
    """

    try:
        name = type(exc).__name__
    except KeyboardInterrupt:  # the operator's interrupt, never a verdict
        raise
    except BaseException:  # noqa: BLE001 - a name that cannot be read is unnamed
        return "exception"
    return name if type(name) is str else "exception"


def _exception_message(exc: BaseException) -> str | None:
    """``str(exc)`` as an exact ``str``, or ``None`` if producing it raises.

    ``str()`` runs the exception's own ``__str__``. A spec defining
    ``__str__`` to raise ``SystemExit(0)`` turned the handler that formats a
    refusal into the exit the boundary exists to stop: the command left with
    status 0 and printed nothing (0.6.2 review, L5 finding 4). A ``str``
    subclass is refused as well, because formatting one runs its methods.
    """

    try:
        text = str(exc)
    except KeyboardInterrupt:  # the operator's interrupt, never a verdict
        raise
    except BaseException:  # noqa: BLE001 - an unprintable message is withheld
        return None
    return text if type(text) is str else None


def _described_exception(exc: BaseException) -> str:
    """``"<Name>: <message>"`` for any exception, without running away.

    Used wherever a fail-closed boundary quotes what it caught. It never
    raises (bar the operator's interrupt), so a boundary's own formatting
    cannot re-open it.
    """

    name = _exception_name(exc)
    message = _exception_message(exc)
    if message is None:
        return f"{name} (its message could not be rendered)"
    return f"{name}: {message}"


def _exception_detail(exc: BaseException) -> str:
    """Quote a failure, naming anything that is not an ordinary exception.

    ``str(SystemExit(0))`` is the bare string ``"0"``, which inside a refusal
    reads as a stray token rather than as a spec that tried to exit the
    interpreter. Ordinary exceptions already carry their own message and are
    quoted unchanged. Both reads are guarded (see :func:`_exception_message`).
    """

    if issubclass(type(exc), Exception):
        message = _exception_message(exc)
        if message is not None:
            return message
    return _described_exception(exc)


#: The passes a PASS verdict is made of. A verdict is a claim about custody,
#: binding, and declaration; a result missing any of them has no verdict to
#: report, whatever else it recorded. Named here so ``ok`` states the
#: requirement rather than inferring it from whatever happened to run.
REQUIRED_PASSES = ("custody", "binding", "declaration")

#: What each completed pass establishes, in the verdict's own words. Keyed by
#: pass name so the JSON scope block can be built from actual results.
_PASS_CLAIMS = {
    "history": "that every release object present at the given base ref is "
    "byte- and mode-identical in this tree (objects added after that ref are "
    "outside this claim)",
    "custody": "custody of the release chain",
    "binding": "binding of the witnessed journal to tree {tree}",
}


@dataclass(frozen=True)
class VerificationSpec:
    """Everything one loaded verification policy binds, in one object.

    A repository publishes exactly one of these in a short module of constants.
    It is the whole configured trust surface: there is nowhere else for an
    anchor to hide. An auditor makes it trusted by reviewing and pinning the
    module's source digest before execution.
    """

    name: str
    chain: ChainSpec
    corpus: CorpusSpec
    anchor_set_sha256: str | None = None
    # Derived, never supplied: init=False so a consumer cannot even appear to
    # set it. See __post_init__ for why it is not a choice.
    journal_relative: pathlib.PurePosixPath = field(init=False, default=None)  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name:
            raise VerifySpecError("VerificationSpec name must be a non-empty string")
        if not isinstance(self.chain, ChainSpec):
            raise VerifySpecError("VerificationSpec chain must be a ChainSpec")
        if not isinstance(self.corpus, CorpusSpec):
            raise VerifySpecError("VerificationSpec corpus must be a CorpusSpec")
        if self.anchor_set_sha256 is not None and (
            type(self.anchor_set_sha256) is not str
            or len(self.anchor_set_sha256) != 64
            or any(character not in "0123456789abcdef" for character in self.anchor_set_sha256)
        ):
            raise VerifySpecError(
                "VerificationSpec anchor_set_sha256 must be a lowercase SHA-256 "
                f"digest or None: {self.anchor_set_sha256!r}"
            )
        # The journal the corpus binds IS the state file the chain witnesses.
        # Allowing them to differ would let a repository witness one file and
        # bind another, which is precisely the substitution the chain exists to
        # prevent, so it is not configurable.
        object.__setattr__(self, "journal_relative", self.chain.state_relative)


@dataclass(frozen=True, init=False)
class LoadedSpec:
    """A validated spec together with the exact source bytes that selected it.

    Instances come only from :func:`load_spec`: accepting arbitrary caller-built
    instances would let ``pinned=True`` become an assertion instead of evidence
    that this loader compared the source digest before executing the spec.
    """

    verification: VerificationSpec
    path: pathlib.Path
    sha256: str
    pinned: bool

    def __new__(cls, *args: object, **kwargs: object) -> LoadedSpec:
        del args, kwargs
        raise TypeError("LoadedSpec instances are created by load_spec")


@dataclass(frozen=True)
class PassResult:
    name: str
    ok: bool
    detail: str
    failure: str | None = None


@dataclass(frozen=True)
class VerifyResult:
    spec_name: str
    spec_path: pathlib.Path
    spec_sha256: str
    root: pathlib.Path
    receipt_version: str
    producer_spki_sha256: str
    passes: tuple[PassResult, ...]
    chain: ChainVerification | None
    corpus: CorpusVerification | None
    #: The selected, authenticated candidate identity. Both are None only
    #: when snapshot selection itself refused before an identity existed.
    commit: str | None = None
    tree: str | None = None
    object_format: str | None = None
    #: The full object id ``--base-ref`` resolved to, or None when no base ref
    #: was supplied. A ref spelling is not evidence: "HEAD", a branch name, or
    #: a tag names whatever it points at when the command runs, and the same
    #: verdict text is reproducible at a later commit. The commit is.
    base_commit: str | None = None
    base_tree: str | None = None
    name_repertoire: str = "portable"
    object_store: ObjectStoreReport | None = None
    _spec_pinned: bool = field(default=False, repr=False)
    #: Whether the caller asked for whole-store verification. A missing report
    #: on a failed run must not be rendered as "not requested".
    _object_store_requested: bool = field(default=False, repr=False)
    #: Whether custody's anchor-set digest was compared with an auditor-owned
    #: pin. Private because it qualifies a claim rather than adding another
    #: public datum to the result contract.
    _anchor_set_pinned: bool = field(default=False, repr=False)
    #: Whether the history pass failed because ``base_ref`` does not resolve
    #: to a commit in the repository, so nothing was compared. ``receipt
    #: verify`` exits 2 for that and 1 for a history the comparison refused,
    #: which is what lets a CI job tell a base it never compared from a
    #: history the comparison refused (#36). Private for the reason
    #: ``_anchor_set_pinned`` is.
    _base_unresolved: bool = field(default=False, repr=False)

    @property
    def ok(self) -> bool:
        """Every recorded pass succeeded, and the three that make a verdict ran.

        ``all()`` on its own is vacuously true. A result carrying no passes —
        a run that fell over before reaching the first one, or a result built
        by a caller composing this library — reported PASS, and the command
        printed "ESTABLISHED OFFLINE, FROM THIS CLONE ALONE" and exited 0 over
        an empty list of passes. Absence of a failure is not the same as
        presence of a verdict, so the required passes are named and checked.
        """

        completed = {item.name for item in self.passes if item.ok}
        return all(item.ok for item in self.passes) and completed.issuperset(
            REQUIRED_PASSES
        )

    @property
    def head_name(self) -> str | None:
        if self.chain is None or self.chain.head is None:
            return None
        return self.chain.head.path.name

    @property
    def anchor_set_sha256(self) -> str | None:
        """One digest naming the anchor bytes custody consumed.

        Captured at the read sites signature and receipt verification used
        (OpenSSL is fed a snapshot of those exact bytes), under this
        command's unconditional production pins. Pin semantics differ by
        role: TSA anchor bytes are spec-bound exactly, while producer identity
        is bound by SPKI — a byte-different serialization of the
        same producer key verifies and is recorded at its own digest here.
        None unless custody completed successfully.
        """
        if self.chain is None:
            return None
        return self.chain.anchor_set_sha256

    @property
    def anchor_file_sha256s(self) -> dict[str, str]:
        """The per-file digests behind anchor_set_sha256, keyed by the
        spec's configured filename strings; empty unless custody completed
        successfully."""
        if self.chain is None:
            return {}
        return dict(self.chain.anchor_file_sha256s)

    def witness_times(self) -> dict[str, datetime]:
        if self.chain is None or self.chain.head is None:
            return {}
        return dict(self.chain.head.receipt_times)


def load_spec(
    spec_path: pathlib.Path, *, expect_sha256: str | None = None
) -> LoadedSpec:
    """Load a consumer spec, optionally requiring its exact source digest.

    The spec is Python because the package's trust anchors are Python objects;
    it is expected to be a short module of constants. Executing it is a
    deliberate part of the model — an auditor is verifying a repository they
    have already cloned, and the spec's own SHA-256 is returned so the exact
    configuration a verdict was produced under can be quoted and re-pinned.

    Trust direction, stated plainly: a spec committed in the *producer's*
    repository is the producer's proposal, not the auditor's trust root.
    Verified against a producer-shipped spec as found, a verdict is only as
    good as that spec: its code runs in this process, so it can change what
    the verdict reports and the command's exit status. For independent
    custody the auditor reads the spec once, out of band, and pins it — at
    minimum the ``spec_sha256`` this function returns — in the auditor's own
    records, after which every later verdict is against anchors the producer
    cannot silently swap. Reading the spec is part of that one-time review;
    a future inert, schema-validated spec format would remove even the need to
    execute it, and is tracked as follow-up work.

    The path's final component is required to be a regular file, not a
    symlink to one, checked as supplied rather than after resolution: a link
    can be repointed at other bytes without the path the auditor pinned
    changing at all. Parent components are not walked. An absolute path
    legitimately crosses ambient links (``/tmp`` on macOS), and the
    component walk the anchor check does runs under a resolved root, which a
    spec path does not have; a symlinked parent of the spec is therefore not
    caught here, and the same final-component rule governs every other read
    in the package.

    The source is read once and compiled from those exact bytes, deliberately
    bypassing the import system. Going through ``importlib`` would consult
    ``__pycache__``, whose staleness check is (source mtime, source size) at
    one-second granularity — so an edited spec restored within the same second,
    to a file of the same length, keeps executing the edited bytecode. The
    digest reported beside the verdict would then describe a file that was not
    the one used to verify. Compiling the hashed bytes makes the two identical
    by construction. When ``expect_sha256`` is supplied, its comparison happens
    immediately after hashing and before either compiling or executing those
    bytes; a mismatched spec therefore has no opportunity to run.

    The bytes must also be the UTF-8 text a reviewer reads: a PEP 263
    declaration of any other source encoding is refused, as are bytes that
    are not valid UTF-8. The program executed is the one that text compiles
    to, so no declaration can turn what reads as a comment into code.
    Byte-compilation errors retain their original refusal; an encoding refusal
    precedes execution errors, a missing
    SPEC, or a SPEC of the wrong type, without executing the module. One
    encoding refusal precedes compilation: a spec whose only non-UTF-8 bytes
    are in comments, and which otherwise compiles, is refused as not valid
    UTF-8 before its bytes are compiled, so it gets that refusal on every
    interpreter, whether or not the running compiler reads comment bytes.
    """

    import types

    if expect_sha256 is not None and (
        type(expect_sha256) is not str
        or len(expect_sha256) != 64
        or any(character not in "0123456789abcdef" for character in expect_sha256)
    ):
        raise VerifySpecError(
            "expected spec SHA-256 must be a lowercase 64-character hex digest"
        )

    # Before resolving, deliberately. Every other read in this package refuses
    # a symlink in the final component — manifests, receipts, anchors, the
    # witnessed journal — and the
    # spec is the trust configuration itself, so it gets the same treatment.
    # The check ran after ``resolve()``, which follows every link on the way,
    # so nothing was ever left for it to catch. A symlink also breaks the one
    # thing an auditor pins: they read the spec out of band and record its
    # digest against a path, and the link can be repointed at other bytes
    # afterwards without that path changing at all.
    # M1 record, executable-spec paragraph: physical user input is outside the Git tree.
    if spec_path.is_symlink():
        raise VerifySpecError(
            f"spec is a symlink; supply the regular file's path: {spec_path}"
        )
    spec_path = spec_path.resolve()
    if spec_path.is_symlink() or not spec_path.is_file():
        raise VerifySpecError(f"spec is missing or not a regular file: {spec_path}")
    source = spec_path.read_bytes()
    digest = hashlib.sha256(source).hexdigest()
    if expect_sha256 is not None and digest != expect_sha256:
        raise VerifySpecError(
            f"spec {digest} is not the expected spec {expect_sha256}"
        )

    # The pin binds bytes, and a reviewer reads those bytes as UTF-8 text. A
    # PEP 263 declaration naming another codec (``raw_unicode_escape``,
    # ``utf-7``) makes the compiler execute a different program than the one
    # read: an escaped newline in what reads as a comment becomes code. Such
    # a declaration is refused, and the program executed must be the one the
    # UTF-8 text compiles to, which also covers a declaration the check above
    # does not find where the compiler does.
    # Bytes that are not UTF-8 in comments alone are refused before anything
    # compiles them. Whether the compiler reads comment bytes differs by
    # version (3.11-3.13 skip them, 3.14 onward refuse them as a syntax
    # error), and the refusal must not (#109).
    comment_error = _utf8_error_in_comments_alone(source)
    if comment_error is not None:
        raise VerifySpecError(
            f"spec is not valid UTF-8: {spec_path}"
        ) from comment_error
    # Compile without executing first: even a non-UTF-8 declaration can have
    # a syntax error, whose existing refusal does not require running code.
    try:
        code = compile(source, str(spec_path), "exec", dont_inherit=True)
    except KeyboardInterrupt:
        raise
    except BaseException as exc:  # noqa: BLE001 - the same loader boundary
        raise VerifySpecError(
            f"spec module raised on load: {spec_path}: {_exception_detail(exc)}"
        ) from exc
    declared = _declared_source_encoding(source)
    if declared is not None and declared not in ("utf-8", "utf-8-sig"):
        raise VerifySpecError(
            f"spec declares source encoding {declared}; a spec must be UTF-8 so "
            f"it executes as the text a reviewer reads: {spec_path}"
        )
    try:
        text = source.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise VerifySpecError(f"spec is not valid UTF-8: {spec_path}") from exc

    # The spec runs the way Python runs the same file as a module (0.6.2
    # review, L5 finding 5). ``dont_inherit=True``: compile() otherwise
    # applies this module's own ``from __future__ import annotations`` to the
    # spec, so its annotations became strings a plain module would not have.
    # And the module is in ``sys.modules`` while it executes, because
    # ``dataclasses`` and ``pickle`` look a class's module up there: a spec
    # defining a dataclass was refused as "raised on load" for the loader's
    # own execution environment. The entry is removed afterwards and any
    # earlier holder of the name restored, so loading leaves no trace.
    module_name = "_receipt_consumer_spec"
    module = types.ModuleType(module_name)
    module.__file__ = str(spec_path)
    absent = object()
    previous = sys.modules.get(module_name, absent)
    sys.modules[module_name] = module
    try:
        # Compiling the decoded text ignores any declaration. Where the bytes
        # compiled, their UTF-8 reading must compile to the same program.
        try:
            text_code = compile(
                text, str(spec_path), "exec", dont_inherit=True
            )
        except (SyntaxError, ValueError):
            text_code = None
        # Code-object equality compares constants by value, so NaN != NaN
        # falsely rejects identical programs. Marshal preserves float bits
        # and nested code objects for both compilations in this interpreter.
        # Format 2 is pinned: formats 3+ also record object sharing and
        # interning, which differ between two compilations of one program
        # (a set literal shared by two scopes, or a string interned earlier
        # in the process), and would refuse a valid, declaration-free spec.
        if text_code is None or marshal.dumps(text_code, 2) != marshal.dumps(code, 2):
            code = None
        else:
            exec(text_code, module.__dict__)  # noqa: S102 - the audited repo's own pins
    except KeyboardInterrupt:  # the operator's interrupt, never a verdict
        raise
    except BaseException as exc:  # noqa: BLE001 - any failure here is fail-closed
        # BaseException deliberately, not Exception. A spec containing
        # ``raise SystemExit(0)`` unwound straight through an Exception-only
        # boundary, past every pass below, and out of the interpreter with
        # status 0 and no verdict printed at all — the producer's own spec
        # choosing the command's exit code. SystemExit and GeneratorExit are
        # load failures like any other; only the operator's interrupt is
        # allowed through, because it is not the spec's to report.
        raise VerifySpecError(
            f"spec module raised on load: {spec_path}: {_exception_detail(exc)}"
        ) from exc
    finally:
        if previous is absent:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = previous
    if code is None:
        raise VerifySpecError(
            "spec does not compile to the program its UTF-8 text reads as; "
            f"a source encoding declaration changed it: {spec_path}"
        )

    candidate = getattr(module, "SPEC", None)
    if candidate is None:
        raise VerifySpecError(
            f"spec module does not define SPEC: {spec_path}"
        )
    if not isinstance(candidate, VerificationSpec):
        raise VerifySpecError(
            f"SPEC is {type(candidate).__name__}, not a receipt.verify."
            f"VerificationSpec: {spec_path}"
        )
    loaded = object.__new__(LoadedSpec)
    object.__setattr__(loaded, "verification", candidate)
    object.__setattr__(loaded, "path", spec_path)
    object.__setattr__(loaded, "sha256", digest)
    object.__setattr__(loaded, "pinned", expect_sha256 is not None)
    return loaded


def _witness_time(value: datetime) -> str:
    """Render a witnessed genTime without discarding what the token signed.

    An RFC 3161 authority may sign a fractional genTime, and whole-second
    formatting printed a token witnessed at ``…:59.750000Z`` as ``…:59Z`` —
    an instant strictly earlier than the one the receipt carries, quoted in a
    verdict as though it were exact. Microseconds are printed whenever there
    are any; when there are none they are omitted, so the ordinary case reads
    as the authority wrote it.
    """

    if value.microsecond:
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _custody_detail(verification: ChainVerification, spec: VerificationSpec) -> str:
    head = verification.head
    assert head is not None
    witnesses = " · ".join(
        f"{anchor} {_witness_time(value)}"
        for anchor, value in sorted(head.receipt_times.items())
    )
    anchor_set = verification.anchor_set_sha256
    assert anchor_set is not None
    return (
        f"{len(verification.releases)} release(s), HEAD {head.path.name}; "
        # The filename carries only the first 16 hex of the head manifest's
        # digest, and that digest is exactly the value an auditor compares out
        # of band — freshness and uniqueness are the two things this command
        # states it cannot establish from one clone, and comparing head
        # digests is the remedy it names for both. A prefix is not quotable
        # evidence for that comparison, so the full digest gets its own
        # segment beside the filename an auditor can find on disk.
        f"head {head.sha256}; "
        f"producer SPKI {spec.chain.producer_spki_sha256[:16]}…; "
        # Full digest, deliberately: the anchor-set digest exists so an
        # assessment can quote it from the verdict alone, and unlike the
        # SPKI it is pinned nowhere else. A prefix would not be quotable
        # evidence.
        f"anchor set {anchor_set}; "
        f"witnesses {witnesses}"
    )


def _binding_detail(verification: CorpusVerification) -> str:
    removed = len(verification.removed_paths)
    removed_text = f", {removed} superseded-removed" if removed else ""
    return (
        f"{len(verification.content)} content file(s) and "
        f"{len(verification.attested)} attested file(s) match the witnessed "
        f"journal exactly, closed-world{removed_text}"
    )


def _declaration_detail(verification: CorpusVerification) -> str:
    if not verification.gates:
        return "no gate declarations in the journal"
    counts = []
    for tier in GATE_TIERS:
        gates = verification.gates_in_tier(tier)
        if gates:
            counts.append(f"{len(gates)} {tier}")
    return (
        f"{len(verification.gates)} gate declaration(s) well formed and complete "
        f"against the loaded spec ({', '.join(counts)}); none re-run here"
    )


# M1 record, verify row 658-709; PR3a/PR5: retain every substituted-reader facade branch.
def run_verification(
    root: pathlib.Path,
    spec: LoadedSpec,
    *,
    base_ref: str | None = None,
    commit: str = "HEAD",
    expect_commit: str | None = None,
    expect_tree: str | None = None,
    expect_anchor_set: str | None = None,
    verify_objects: bool = False,
) -> VerifyResult:
    """Verify one authenticated commit, stopping at the first failed pass.

    Verification failures are returned, never raised. Entry-contract
    violations are different: comparing history without pinning the candidate,
    presenting an anchor pin without first pinning the executable spec, or
    declaring two name repertoires raises :class:`ValueError`.

    The 0.5.2 refusal of redirecting Git environment variables is deliberately
    retained before snapshot selection. The underlying ``TreeSnapshot`` reader
    remains invariant under those variables through its frozen Git environment
    and explicit repository selection.
    """

    if not isinstance(spec, LoadedSpec):
        raise TypeError("spec must be a LoadedSpec returned by load_spec")
    if base_ref is not None and expect_commit is None:
        raise ValueError("base_ref requires expect_commit")

    verification_spec = spec.verification
    chain_repertoire = verification_spec.chain.name_repertoire
    corpus_repertoire = verification_spec.corpus.name_repertoire
    if chain_repertoire != corpus_repertoire:
        raise ValueError("spec declares two name repertoires")

    spec_anchor_pin = verification_spec.anchor_set_sha256
    if expect_anchor_set is not None and not spec.pinned:
        raise ValueError("an anchor pin requires a pinned spec")
    if expect_anchor_set is not None and (
        type(expect_anchor_set) is not str
        or len(expect_anchor_set) != 64
        or any(character not in "0123456789abcdef" for character in expect_anchor_set)
    ):
        raise ValueError(
            "expected anchor-set SHA-256 must be a lowercase 64-character hex digest"
        )
    anchor_pin_conflict = (
        expect_anchor_set is not None
        and spec_anchor_pin is not None
        and expect_anchor_set != spec_anchor_pin
    )
    anchor_pin = (
        expect_anchor_set if expect_anchor_set is not None else spec_anchor_pin
    ) if spec.pinned else None

    root = root.resolve()
    passes: list[PassResult] = []
    chain: ChainVerification | None = None
    corpus: CorpusVerification | None = None
    candidate_commit: str | None = None
    candidate_tree: str | None = None
    object_format: str | None = None
    base_commit: str | None = None
    base_tree: str | None = None
    object_store: ObjectStoreReport | None = None
    base_unresolved = False

    def result(*, incomplete: str | None = None) -> VerifyResult:
        items = list(passes)
        if incomplete is not None:
            items.append(PassResult(incomplete, False, "", "not reached"))
        return VerifyResult(
            spec_name=verification_spec.name,
            spec_path=spec.path,
            spec_sha256=spec.sha256,
            root=root,
            receipt_version=__version__,
            producer_spki_sha256=verification_spec.chain.producer_spki_sha256,
            passes=tuple(items),
            chain=chain,
            corpus=corpus,
            commit=candidate_commit,
            tree=candidate_tree,
            object_format=object_format,
            base_commit=base_commit,
            base_tree=base_tree,
            name_repertoire=chain_repertoire,
            object_store=object_store,
            _spec_pinned=spec.pinned,
            _object_store_requested=verify_objects,
            _anchor_set_pinned=anchor_pin is not None,
            _base_unresolved=base_unresolved,
        )

    # Every pass — the verification call AND the detail builder that reports
    # it — runs inside a boundary that converts *any* raise, expected or not,
    # into a failed pass. The documented contract is that a verification
    # failure is the return value and never an escaping exception (so a --json
    # consumer always receives a {"verdict": "FAIL"} object); an unforeseen
    # exception here would otherwise leave the CLI to exit 1 with no verdict at
    # all. The boundaries below catch BaseException rather than Exception,
    # because SystemExit is neither: raised anywhere under a pass it unwound
    # past an Exception-only boundary and out of the interpreter, choosing the
    # command's exit status with no verdict printed. KeyboardInterrupt alone is
    # re-raised — it is the operator's, not the verification's, to report.
    # Expected domain errors carry their own message; anything else names its
    # type so the surprise is legible.
    def failed(
        name: str,
        exc: BaseException,
        expected: type[Exception] | tuple[type[Exception], ...],
    ) -> str:
        del name
        if issubclass(type(exc), expected):
            message = _exception_message(exc)
            if message is not None:
                return message
        return _described_exception(exc)

    # Before any pass runs git: an environment that would redirect git's reads
    # is refused here rather than met by the custody pass after the optional
    # history pass has already resolved a base and printed an OID from
    # whichever repository the environment pointed at (peer review of the
    # 0.5.2 release PR). It is reported as the custody pass's refusal, in that
    # pass's own words, so the verdict reads the same with or without
    # ``--base-ref``.
    try:
        assert_no_redirecting_git_environment()
    except KeyboardInterrupt:  # the operator's interrupt, never a verdict
        raise
    except BaseException as exc:  # noqa: BLE001 - any raise is a FAIL verdict
        passes.append(
            PassResult("custody", False, "", failed("custody", exc, ReleaseChainError))
        )
        return result(incomplete="binding")

    if anchor_pin_conflict:
        passes.append(
            PassResult(
                "custody",
                False,
                "",
                "anchor pins disagree: "
                f"command expects {expect_anchor_set}, spec expects {spec_anchor_pin}",
            )
        )
        return result(incomplete="binding")

    phase = "custody"
    snapshots: list[TreeSnapshot] = []
    try:
        # A single normalized ChainSpec instance is shared by the pre-crypto
        # anchor digest and the directory verifier. Stateful PathLike values
        # cannot answer those two consumers with different spellings.
        normalized_chain = _normalized_spec(verification_spec.chain)
        selected = TreeSnapshot.select(
            root,
            commit,
            verify_objects=verify_objects,
            expect_commit=expect_commit,
            expect_tree=expect_tree,
        )
        snapshots.append(selected)
        candidate_commit = selected.commit
        candidate_tree = selected.tree
        object_format = selected.object_format

        with ExitStack() as stack:
            candidate = stack.enter_context(selected)
            base: TreeSnapshot | None = None
            if base_ref is not None:
                phase = "history"
                try:
                    selected_base = TreeSnapshot.select(root, base_ref)
                except SnapshotError as exc:
                    # Only the reader's own refusals of the revision itself,
                    # in their exact words: one that resolves to no commit,
                    # and one that is not a revision at all, such as the
                    # empty ref an unset CI variable expands to. Anything
                    # else selection refuses keeps its history failure.
                    base_unresolved = str(exc) in {
                        f"cannot resolve commit '{base_ref}'",
                        "snapshot revision must be a non-empty string without NUL",
                        "snapshot revision cannot be encoded as a command argument",
                    }
                    raise
                snapshots.append(selected_base)
                base = stack.enter_context(selected_base)
                base_commit = base.commit
                base_tree = base.tree
                candidate.assert_ancestor(base)

            # Object-store verification is about the primary store, not one
            # logical pass, and runs over exactly the already-resolved heads.
            if verify_objects:
                phase = "custody"
                heads = (
                    (candidate.commit,)
                    if base is None
                    else (candidate.commit, base.commit)
                )
                object_store = candidate.verify_object_store(heads)

            # Pass 0 (optional): history comparison consumes tree entries only.
            if base is not None:
                phase = "history"
                verify_release_history_immutable(
                    normalized_chain,
                    candidate=candidate,
                    base=base,
                )
                passes.append(
                    PassResult(
                        "history",
                        True,
                        f"every release object present at {base_ref} "
                        f"({base.commit}) is byte- and mode-identical in tree "
                        f"{candidate.tree[:12]}",
                    )
                )

            phase = "custody"

            prefixes = (
                normalized_chain.release_root_relative,
                normalized_chain.manifest_relative,
                normalized_chain.state_relative,
                normalized_chain.prefix_relative,
                normalized_chain.anchor_relative,
            )
            # Keep the existing replaceable reader protocol used by composition
            # callers. Only the concrete authenticated reader can issue views;
            # supplied mappings remain compatibility evidence, never authority.
            policy = (TreePolicy(candidate, policy_version=POLICY_VERSION, work=candidate.work)
                      if type(candidate) is snapshot_module.TreeSnapshot else None)
            custody_plan = ProtectionPlan.chain_names(
                prefixes,
                repertoire=chain_repertoire,
                release_directories=(
                    normalized_chain.release_root_relative,
                    normalized_chain.manifest_relative,
                ),
                use="custody", anchor_origin="tree",
            )
            if policy is None:
                _screen_protected_tree_names(
                    candidate.entries("").as_dict(include_trees=True), prefixes,
                    repertoire=chain_repertoire,
                    release_directories=(normalized_chain.release_root_relative,
                                         normalized_chain.manifest_relative),
                )
            else:
                names = policy.evaluate(custody_plan, stage="suffixes")
                names.require(custody_plan.use, render=_protected_name_error)

            def state_blob(relative: pathlib.PurePosixPath) -> bytes:
                display = relative.as_posix()
                try:
                    entry = candidate.entry(display)
                except SnapshotError as exc:
                    if str(exc) == f"tree entry does not exist: {display}":
                        raise ReleaseChainError(
                            f"state file is missing or not a regular file: {display}"
                        ) from exc
                    raise
                if policy is None:
                    # The legacy state protocol exposes mode only. This does
                    # not bind an object type or authorize a Git payload read.
                    finding = classify_mode(entry.mode, "blob").finding(display, "state-leaf")
                    if finding is not None:
                        raise _custody_state_error(finding)
                    return candidate.blob(entry, limit=MAX_JOURNAL_BYTES)
                policy.observe_entries((entry,))
                state_plan = replace(custody_plan, obligations=("modes",), listing_scope=(),
                                     mode_roles=((display, "state-leaf"),), phase="state")
                state = policy.evaluate(state_plan, stage="modes")
                selection = state.require(state_plan.use, render=_custody_state_error)
                selected = selection.entries_for(candidate, use=state_plan.use, plan=state_plan)
                return candidate.blob(selected[display], limit=MAX_JOURNAL_BYTES)

            journal_bytes = state_blob(verification_spec.journal_relative)
            prefix_bytes = state_blob(normalized_chain.prefix_relative)
            state_bytes = {
                verification_spec.journal_relative.as_posix(): journal_bytes,
                normalized_chain.prefix_relative.as_posix(): prefix_bytes,
            }
            with tempfile.TemporaryDirectory(
                prefix="receipt-verification-materialization-"
            ) as directory:
                with candidate.materialize(
                    prefixes,
                    pathlib.Path(directory),
                    repertoire=chain_repertoire,
                ) as materialized:
                    # Selection and its admission/refusal schedule remain in
                    # the materializer facade for PR3b. Consume its actual
                    # paths, including the effect of overlapping prefixes.
                    materialized_entries = materialized.entries
                    if policy is not None:
                        selected_paths = tuple(sorted(materialized_entries))
                        shape_plan = replace(custody_plan, obligations=("ancestors", "modes"),
                                             ancestor_paths=selected_paths,
                                             mode_roles=tuple((p, "export-leaf") for p in selected_paths))
                        shapes = policy.evaluate(shape_plan, stage="modes")
                        shapes.require(shape_plan.use, render=_base_shape_error)
                    if policy is None:
                        candidate.refuse_transforming_attributes(materialized_entries.values())
                    else:
                        attribute_plan = replace(custody_plan, obligations=("attributes",),
                            listing_scope=(), phase="attributes", attribute_target_selectors=tuple(
                                entry.path for entry in materialized_entries.values()))
                        attributes = policy.evaluate_attributes(attribute_plan)
                        attributes.require(attribute_plan.use, render=attribute_error)
                    materialized_anchor_set = materialized.anchor_set_sha256(
                        normalized_chain
                    )
                    if (
                        anchor_pin is not None
                        and materialized_anchor_set != anchor_pin
                    ):
                        raise ReleaseChainError(
                            f"anchor set {materialized_anchor_set} is not the "
                            f"pinned anchor set {anchor_pin}"
                        )
                    chain = verify_release_chain(
                        materialized.path,
                        spec=normalized_chain,
                        require_chain=True,
                        verify_state=True,
                        enforce_production_pins=True,
                        compute_anchor_set_digest=True,
                        state_bytes=state_bytes,
                    )
                    if chain.anchor_set_sha256 != materialized_anchor_set:
                        raise ReleaseChainError(
                            f"verified anchor set {chain.anchor_set_sha256} is not "
                            f"the materialized anchor set {materialized_anchor_set}"
                        )
                    custody_detail = _custody_detail(chain, verification_spec)
            passes.append(PassResult("custody", True, custody_detail))

            # Pass 2: the immutable journal blob already supplied to custody is
            # handed to binding. Its SHA-256 is repeated against the witnessed
            # value so the composition remains explicit and independently
            # reviewable even though an immutable snapshot cannot race itself.
            phase = "binding"
            head = chain.head
            assert head is not None
            witnessed_digest = head.manifest["state"]["jsonlSha256"]
            actual_digest = hashlib.sha256(journal_bytes).hexdigest()
            if actual_digest != witnessed_digest:
                raise CorpusError(
                    "journal bytes do not match the custody pass: "
                    f"{actual_digest} != witnessed {witnessed_digest}"
                )
            from receipt import corpus as corpus_module

            if policy is None or verify_corpus_binding is not corpus_module._VERIFY_CORPUS_BINDING_ORIGINAL:
                corpus = verify_corpus_binding(
                    candidate, journal_bytes, spec=verification_spec.corpus)
            else:
                corpus = corpus_module._verify_corpus_binding(
                    candidate, journal_bytes, spec=verification_spec.corpus, policy=policy)
            binding_detail = _binding_detail(corpus)
            passes.append(PassResult("binding", True, binding_detail))

            # Pass 3: declarations are claims recorded in the authenticated
            # journal, not gates this command re-runs.
            phase = "declaration"
            verify_declarations(corpus, spec=verification_spec.corpus)
            declaration_detail = _declaration_detail(corpus)
            passes.append(PassResult("declaration", True, declaration_detail))
            phase = "finalize"
    except KeyboardInterrupt:  # the operator's interrupt, never a verdict
        raise
    except BaseException as exc:  # noqa: BLE001 - every other raise is a FAIL
        close_errors = [
            error
            for snapshot in snapshots
            for error in getattr(snapshot, "close_errors", ())
        ]
        if close_errors:
            # A failed closure never leaves an affected claim established.
            # Check both snapshots independently of the active pass: closure
            # may only have added notes to an already-unwinding pass error.
            # The verdict reported is this custody failure, so an unresolved
            # base is no longer what the result says went wrong.
            base_unresolved = False
            passes.clear()
            chain = None
            corpus = None
            object_store = None
            failure = "; ".join(
                dict.fromkeys(
                    failed("custody", error, (ReleaseChainError, SnapshotError))
                    for error in close_errors
                )
            )
            passes.append(PassResult("custody", False, "", failure))
            return result(incomplete="binding")
        if phase == "history":
            passes.append(
                PassResult(
                    "history",
                    False,
                    "",
                    "release history is not immutable: "
                    f"{failed('history', exc, (ReleaseChainError, SnapshotError))}",
                )
            )
            return result(incomplete="custody")
        if phase in {"custody", "finalize"}:
            # A custody failure with clean closure leaves a completed history
            # pass standing, as before. A failure after every pass completed
            # cannot leave any of those passes established.
            passes[:] = [
                item
                for item in passes
                if item.name == "history" and phase == "custody"
            ]
            chain = None
            corpus = None
            passes.append(
                PassResult(
                    "custody",
                    False,
                    "",
                    failed("custody", exc, (ReleaseChainError, SnapshotError)),
                )
            )
            return result(incomplete="binding")
        if phase == "binding":
            corpus = None
            passes.append(
                PassResult(
                    "binding",
                    False,
                    "",
                    failed("binding", exc, (CorpusError, SnapshotError)),
                )
            )
            return result(incomplete="declaration")
        assert phase == "declaration"
        passes.append(
            PassResult(
                "declaration",
                False,
                "",
                failed("declaration", exc, CorpusError),
            )
        )
        return result()
    return result()


def result_to_dict(result: VerifyResult) -> dict[str, Any]:
    """Machine-readable verdict, including the text's three object-store states.

    ``objectStore: null`` means verification was not requested, a requested
    run that did not complete carries ``requested: true`` with a null report,
    and a completed run carries the measured report.
    """

    def established_claim(item: PassResult) -> str:
        if item.name == "binding":
            assert result.tree is not None
            return _PASS_CLAIMS["binding"].format(tree=result.tree[:12])
        if item.name == "custody" and not result._anchor_set_pinned:
            anchor_set = result.anchor_set_sha256
            assert anchor_set is not None
            return (
                f"custody under the anchor set {anchor_set} the verified tree "
                "carries"
            )
        return _PASS_CLAIMS[item.name]

    base: dict[str, str] | None = None
    if result.base_commit is not None:
        assert result.base_tree is not None
        base = {"commit": result.base_commit, "tree": result.base_tree}
    object_store: dict[str, Any] | None = None
    if result.object_store is not None:
        object_store = {
            "objects": result.object_store.objects,
            "storeKiB": result.object_store.store_kib,
            "seconds": result.object_store.seconds,
        }
    elif result._object_store_requested:
        object_store = {"requested": True, "report": None}

    not_established = [
        "that any declared gate actually passed",
        "that the encoded rules are a correct reading of the law",
        "that this clone holds the producer's newest release "
        "(--base-ref only bounds staleness against a head the auditor "
        "recorded; newest needs an out-of-band comparison)",
        "that this is the only history the producer maintains "
        "(equivocation is undetectable from a single clone; compare "
        "head digests out of band)",
        "that the files in any checkout equal the verified tree",
    ]
    if not result._anchor_set_pinned:
        not_established.append("that the anchor set is one the auditor trusts")
    if not result._spec_pinned:
        not_established.append("that the spec's code was trusted")
        not_established.append(
            "that this verdict is independent of the spec: an unpinned spec is "
            "producer code that ran in this process, so the verdict is only as "
            "good as the spec the producer committed"
        )

    payload: dict[str, Any] = {
        "verdict": "PASS" if result.ok else "FAIL",
        # Named for what it is: passes that completed. "verifiedOffline" would
        # invite a reader to hear "the gates were verified", which is the one
        # thing this command never does.
        "passesCompleted": [item.name for item in result.passes if item.ok],
        "spec": {
            "name": result.spec_name,
            "path": str(result.spec_path),
            "sha256": result.spec_sha256,
            "pinned": result._spec_pinned,
        },
        "root": str(result.root),
        "commit": result.commit,
        "tree": result.tree,
        "objectFormat": result.object_format,
        "base": base,
        "nameRepertoire": result.name_repertoire,
        "objectStore": object_store,
        "receiptVersion": result.receipt_version,
        "passes": [
            {
                "name": item.name,
                "ok": item.ok,
                "detail": item.detail,
                "failure": item.failure,
            }
            for item in result.passes
        ],
        "scope": {
            # Built from the passes that actually completed — a FAIL run must
            # not carry a field named "established" listing things it did not
            # establish (cross-family review finding).
            "established": [
                established_claim(item)
                for item in result.passes
                if item.ok and item.name in _PASS_CLAIMS
            ],
            "notEstablished": not_established,
        },
    }
    if result.base_commit is not None:
        # The object id the comparison actually ran against. The ref spelling
        # stays in the history pass detail beside it; only one of the two is
        # evidence a reader can re-check.
        payload["history"] = {
            "baseCommit": result.base_commit,
            "baseTree": result.base_tree,
        }
    if result.chain is not None and result.chain.head is not None:
        payload["chain"] = {
            "releases": len(result.chain.releases),
            "head": result.chain.head.path.name,
            "headSha256": result.chain.head.sha256,
            "producerSpkiSha256": result.producer_spki_sha256,
            # Which anchor bytes this run consumed, from the verdict alone:
            # digests captured at the verification read sites themselves,
            # with the per-file digests behind the combined one (receipt#24).
            "anchorSetSha256": result.chain.anchor_set_sha256,
            "anchorFiles": dict(result.chain.anchor_file_sha256s),
            "witnesses": {
                anchor: _witness_time(value)
                for anchor, value in sorted(result.chain.head.receipt_times.items())
            },
        }
    if result.corpus is not None:
        payload["binding"] = {
            "contentFiles": len(result.corpus.content),
            "attestedFiles": len(result.corpus.attested),
            "removedPaths": list(result.corpus.removed_paths),
        }
        payload["gateDeclarations"] = {
            "reRunByThisCommand": False,
            "byTier": {
                tier: [
                    {
                        "gateId": gate.gate_id,
                        "outcome": gate.outcome,
                        "evidence": dict(gate.evidence),
                    }
                    for gate in result.corpus.gates_in_tier(tier)
                ]
                for tier in GATE_TIERS
                if result.corpus.gates_in_tier(tier)
            },
            "tierMeaning": {
                tier: TIER_MEANING[tier]
                for tier in GATE_TIERS
                if result.corpus.gates_in_tier(tier)
            },
        }
    return payload
