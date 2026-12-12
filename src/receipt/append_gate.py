"""Gate changes to an append-only observation ledger over immutable Git objects.

What this verdict speaks for

Subject is tree T of commit C.
Every byte comes from an object rehashed against its name.
The base is a second tree.
Anchors are the verifier's.
The working tree is not read.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, replace
from functools import cached_property
from datetime import date, datetime
from typing import Any

from receipt import _bounded_json as bounded_json
from receipt.canonical import canonical_sha256
from receipt.corpus import MAX_JOURNAL_BYTES
from receipt.release_chain import (
    ChainSpec,
    ChainVerification,
    MANIFEST_RE,
    ReleaseChainError,
    _normalized_anchor_dir,
    _screen_protected_tree_names,
    assert_no_redirecting_git_environment,
    verify_base_release_chain,
    verify_release_chain,
    verify_release_history_immutable,
)
from receipt.snapshot import GitEntry, SnapshotError, TreeSnapshot


CODE_ROOT = pathlib.Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class AppendGateSpec:
    """Repo-specific gate constants pinned by the consuming repository.

    ``chain.manifest_relative`` may name a directory outside
    ``chain.release_root_relative``. The gate then treats that directory, its
    subtree and its proper ancestors as release surface, as it treats the
    release root: a gate-only proposal may not change them unless the spec
    puts them on the gate surface, and a data proposal finds the base chain,
    and the release objects it adds, in that directory. Whichever directory holds
    the manifests, keep it off ``gate_surface``. A gate-only proposal returns
    before any history or chain check, so with a gate surface over the
    manifests a proposal that leaves the ledger alone can add or change
    release objects unchecked, a whole release included, while a release
    that appends to the ledger is refused whatever surface the ledger is on.
    """

    chain: ChainSpec
    prefix_schema_version: str
    release_manifest_prefix: str
    genesis_support_files: frozenset[str]
    gate_surface: frozenset[str]
    data_surface: frozenset[str]
    assertion_content_keys: tuple[str, ...]

    def __post_init__(self) -> None:
        """Refuse a prefix schema pin that names no schema at construction,
        where the consumer can see that the fault lies in their own
        configuration. :func:`_assert_prefix_schema_pin_names_a_schema` gives
        the reason."""

        _assert_prefix_schema_pin_names_a_schema(self)


@dataclass(frozen=True)
class _CandidateTree:
    """The selected candidate snapshot and its two state paths."""

    snapshot: TreeSnapshot
    spec: AppendGateSpec
    ledger_relative: str
    prefix_relative: str

    @cached_property
    def _policy(self):
        from receipt.protected_tree import POLICY_VERSION, TreePolicy

        return TreePolicy(self.snapshot, policy_version=POLICY_VERSION, work=self.snapshot.work)

    @cached_property
    def _plan(self):
        """Compile one append schedule; each facade selects its reached barrier."""
        from receipt.protected_tree import NAME_STAGES, ProtectionPlan

        names = ProtectionPlan.chain_names(
            _materialization_prefixes(self), repertoire=self.spec.chain.name_repertoire,
            release_directories=(self.spec.chain.release_root_relative,
                                 self.spec.chain.manifest_relative),
            alias_paths=_protected_paths(self), use="append", anchor_origin="caller",
        )
        return replace(names, phase="append",
            obligations=("modes", "ancestors", *NAME_STAGES, "attributes", "export-names"),
            exact_state_paths=(self.ledger_relative, self.prefix_relative),
            ancestor_paths=_protected_paths(self),
            attribute_target_selectors=_surface_alias_paths(self),
            export_requests=names.export_prefixes)


@dataclass(frozen=True)
class _BaseCommit:
    """The entered base snapshot, resolved once for the whole verdict."""

    ref: str
    commit: str
    tree: TreeSnapshot


@dataclass(frozen=True)
class AppendGateVerdict:
    """The append result together with the immutable objects it names."""

    summary: str
    candidate_commit: str
    candidate_tree: str
    base_commit: str | None
    base_tree: str | None
    object_format: str
    name_repertoire: str


def _shown(value: Any) -> str:
    """Row-derived text as a refusal may quote it: unprintable characters
    escaped, printable text unchanged.

    Refusal texts quoted row ids verbatim, so an id holding a newline could
    put a forged ``thesis-facts append check OK: ...`` line into the log a
    reviewer reads beside the real failure (0.6.2 review, L6 finding 12).
    Printable ids -- every id the differential harness binds -- render
    exactly as before.
    """

    text = value if type(value) is str else str(value)
    if text.isprintable():
        return text
    return "".join(
        character if character.isprintable() else repr(character)[1:-1]
        for character in text
    )


class AppendError(ValueError):
    """The proposed ledger change violates an append invariant."""


def _assert_release_paths_are_subdirectories(spec: AppendGateSpec) -> None:
    """Refuse a spec whose release paths name the candidate root itself.

    ``PurePosixPath('.')`` and the empty path both report no components at
    all. Such a value cannot define a release subtree or its proper ancestors,
    so surface confinement and subtree enumeration would not describe the
    same subject. ``ChainSpec`` also refuses both spellings at construction;
    this entry check preserves the gate's own refusal for any object that did
    not come through that constructor.
    """

    for label, relative in (
        ("release root", spec.chain.release_root_relative),
        ("release manifest path", spec.chain.manifest_relative),
        ("release anchor path", spec.chain.anchor_relative),
    ):
        if not relative.parts:
            raise AppendError(f"{label} must be a subdirectory of the candidate root")


def _assert_prefix_schema_pin_names_a_schema(spec: AppendGateSpec) -> None:
    """Refuse a spec whose prefix schema pin is not a non-empty string.

    ``check_prefix`` accepts a prefix manifest whose ``schemaVersion``
    equals ``prefix_schema_version``, and it reads a missing
    ``schemaVersion`` as ``None``. Under a ``None`` pin, a manifest with no
    ``schemaVersion`` passed that check, and under an empty pin, one with an
    empty ``schemaVersion`` did. ``AppendGateSpec.__post_init__`` makes this
    refusal at construction; the gate's entry makes it again for any object
    that did not come through that constructor, and ``check_prefix`` makes it
    before it compares, for a call that did not come through the gate.
    """

    if (
        type(spec.prefix_schema_version) is not str
        or not spec.prefix_schema_version
    ):
        raise AppendError(
            "AppendGateSpec prefix_schema_version must be a string and non-empty"
        )


# M1 record, _is_protected row 149-170: append owns surface matching and confinement.
def _matches_surface(path: str, surface: frozenset[str]) -> bool:
    for pattern in surface:
        if pattern.endswith("/**"):
            if path.startswith(pattern[:-2]):
                return True
        elif path == pattern:
            return True
    return False


def _classify_surfaces(
    changed: set[str], candidate: _CandidateTree
) -> tuple[set[str], set[str], set[str]]:
    """Split authenticated tree changes into DATA, GATE, and everything else."""

    data_changes = {
        path for path in changed if _matches_surface(path, candidate.spec.data_surface)
    }
    gate_changes = {
        path for path in changed if _matches_surface(path, candidate.spec.gate_surface)
    }
    return data_changes, gate_changes, changed - data_changes - gate_changes


# M1 record, _is_protected row 149-170: compile append surface ancestors, not shape facts.
def _release_root_ancestors(candidate: _CandidateTree) -> tuple[str, ...]:
    """Every proper ancestor of the configured release root, shallowest first.

    ``data`` for a root of ``data/releases``; nothing at all for a root of one
    component, which is every consumer's. The candidate root itself is not
    among them: it is the tree, not a path inside it, and a change is always
    at some path under it.
    """

    parts = candidate.spec.chain.release_root_relative.parts
    return tuple("/".join(parts[:depth]) for depth in range(1, len(parts)))


def _outside_manifest_directory(spec: AppendGateSpec) -> pathlib.PurePosixPath | None:
    """The manifest directory, when the spec keeps it outside the release root.

    ``None`` for a manifest directory at or under the release root, which the
    release-root rules already cover. "Outside" is measured the way
    ``verify_release_history_immutable`` decides which directories it
    compares, so the gate and the history pass agree on which layout this is.
    """

    manifest = spec.chain.manifest_relative
    root = spec.chain.release_root_relative
    if manifest.parts[: len(root.parts)] == root.parts:
        return None
    return manifest


def _manifest_directory_ancestors(candidate: _CandidateTree) -> tuple[str, ...]:
    """Every proper ancestor of an outside manifest directory, shallowest first.

    Empty when the manifest directory is under the release root, and for an
    outside directory of one component.
    """

    directory = _outside_manifest_directory(candidate.spec)
    if directory is None:
        return ()
    parts = directory.parts
    return tuple("/".join(parts[:depth]) for depth in range(1, len(parts)))


# M1 record, _is_protected row 149-170: one selector feeds confinement and attributes.
def _is_protected(path: str, candidate: _CandidateTree) -> bool:
    """Whether one path lies on a surface this verdict speaks for.

    The two surfaces the spec names, plus the release root and everything
    under it, which is neither but is read by the release verification all the
    same. ``check_gate_only_confinement`` refuses an unclassified change there,
    as it does under an outside manifest directory, below.

    The release root's proper ancestors are included because their entry modes
    determine whether the configured subtree exists. For a root of
    ``data/releases``, changing ``data`` changes the release surface even
    though that shorter path matches neither configured surface pattern.

    A manifest directory the spec keeps outside the release root is release
    surface on the same terms: the directory, everything under it, and its
    proper ancestors. It holds the manifests, producer signatures and
    receipts the release verification reads, so a change there is a release
    change whichever directory holds them (#87). Under the release root the
    rule is unchanged, since that directory is already part of the root's
    subtree.
    """

    release_root = candidate.spec.chain.release_root_relative.as_posix()
    manifest_directory = _outside_manifest_directory(candidate.spec)
    return (
        _matches_surface(path, candidate.spec.data_surface)
        or _matches_surface(path, candidate.spec.gate_surface)
        or path == release_root
        or path.startswith(f"{release_root}/")
        or path in _release_root_ancestors(candidate)
        or (
            manifest_directory is not None
            and (
                path == manifest_directory.as_posix()
                or path.startswith(f"{manifest_directory.as_posix()}/")
                or path in _manifest_directory_ancestors(candidate)
            )
        )
    )


def check_surface_separation(
    base: _BaseCommit, candidate: _CandidateTree
) -> tuple[set[str], set[str], set[str]]:
    """Classify authenticated candidate-tree changes against the base tree."""

    changed = candidate.snapshot.changed_paths(base.tree)
    data_changes, gate_changes, unclassified = _classify_surfaces(changed, candidate)
    if data_changes and gate_changes:
        raise AppendError(
            "mixed data/gate proposal is forbidden: DATA_SURFACE changes="
            f"{sorted(data_changes)}; GATE_SURFACE changes="
            f"{sorted(gate_changes)}; split them into separate pull requests"
        )
    return data_changes, gate_changes, unclassified


def check_gate_only_confinement(
    changed: set[str], candidate: _CandidateTree
) -> set[str]:
    """Confine a gate-only proposal to the surfaces its verdict speaks for.

    A gate-only verdict returns before the ledger is read, so the frozen
    prefix, the append-only diff, the row bindings, and the release history
    are all skipped. Surface classification never checked that DATA and GATE
    covered the changed set, so a proposal that added a gate file AND
    rewrote an unclassified file under the release root — say
    ``releases/README.md`` — was accepted with none of those checks run.
    A changed ledger, prefix manifest or state ancestor is refused across
    every classification. An unclassified change on the release surface
    is refused here; the rest are returned for the
    caller to name in its success text, so an unclassified change riding a
    gate-only proposal is never silent.

    For the release check, the surface is ``_is_protected``'s: the root, everything
    under it, and every proper ancestor of it. The last is what a nested root
    needs: with ``data/releases`` configured, a proposal replacing ``data``
    changes whether the release root exists as a tree. A manifest directory
    kept outside the release root is on that surface too, with its subtree
    and its ancestors, because the gate-only route skips the history check
    that would otherwise compare it (#87). An unclassified change
    everywhere else is still reported
    rather than refused, because everywhere else is ground this verdict makes
    no claim about; on the release surface the verdict claims exactly this
    confinement. The two surfaces the spec names cannot appear in the
    unclassified set — a path matching either is classified — so the release
    check refuses the root, its subtree and its ancestors.
    """

    _, _, unclassified = _classify_surfaces(changed, candidate)
    # Invariant: a gate-classified path never changes ledger state. The
    # ledger, its frozen-prefix manifest and their ancestors are what the
    # skipped checks are about, regardless of DATA/GATE classification.
    # Checking only unclassified paths let a gate surface containing the
    # state paths admit row rewrites, prefix corruption and mode changes.
    on_the_state_files = sorted(changed & _state_paths(candidate))
    if on_the_state_files:
        qualifier = "unclassified " if set(on_the_state_files) <= unclassified else ""
        raise AppendError(
            f"gate-only proposal changes {qualifier}ledger state path(s): "
            f"{on_the_state_files}"
        )
    on_the_release_surface = sorted(
        path for path in unclassified if _is_protected(path, candidate)
    )
    if on_the_release_surface:
        raise AppendError(
            "gate-only proposal changes unclassified release path(s): "
            f"{on_the_release_surface}"
        )
    return set(unclassified)


def _state_paths(candidate: _CandidateTree) -> frozenset[str]:
    """The ledger, its prefix manifest, and every proper ancestor of each."""

    paths: set[str] = set()
    for relative in (
        candidate.spec.chain.state_relative,
        candidate.spec.chain.prefix_relative,
    ):
        paths.add(relative.as_posix())
        paths.update(parent.as_posix() for parent in relative.parents if parent.parts)
    return frozenset(paths)


def _as_text(payload: bytes, relative: str) -> str:
    """Decode snapshot state as UTF-8 independently of the process locale.

    Invalid UTF-8 refuses with the configured state path. Preserve the
    universal-newline translation of the extracted text policy: ``\r\n``
    and a lone ``\r`` both become ``\n``.
    """

    try:
        decoded = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AppendError(f"state file is not valid UTF-8: {relative}") from exc
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


def _lines(text: str) -> list[str]:
    return [line for line in text.split("\n") if line.strip()]


def reject_non_append_bytes(text: str) -> None:
    """Reject blank/whitespace-only lines and any non-single trailing newline.

    ``_lines`` drops blank lines so row parsing is convenient, but that means a
    blank line inserted into the frozen JSONL would normalize away and pass both
    the prefix hash and the append-only diff. A JSONL row is exactly one
    non-empty line: a blank/whitespace-only line inside the covered region is a
    byte tamper, and the file must end with exactly one trailing newline.
    """
    parts = text.split("\n")
    if parts[-1] != "":
        raise AppendError("ledger must end with exactly one trailing newline")
    for index, part in enumerate(parts[:-1], start=1):
        if not part.strip():
            raise AppendError(
                f"line {index} is blank or whitespace-only; a JSONL row is one "
                "non-empty line and a stray blank line is a tamper"
            )


def _reject_carriage_returns(ledger_bytes: bytes) -> None:
    """Refuse a carriage return anywhere in the ledger bytes.

    ``_as_text`` translates ``\r\n`` and a lone ``\r`` into row breaks, but
    the release chain frames rows by LF alone and refuses CRLF. With a CR in
    the ledger the two would disagree about what the rows are: the gate could
    validate two rows where the signed manifest counts one that no JSON
    reader can parse. Refusing the byte leaves one framing for both.
    """

    position = ledger_bytes.find(b"\r")
    if position != -1:
        line = ledger_bytes.count(b"\n", 0, position) + 1
        raise AppendError(
            f"ledger line {line} contains a carriage return; a JSONL row ends "
            "with exactly one LF, the framing the release chain verifies"
        )


def expected_assertion_version_id(row: dict[str, Any], spec: AppendGateSpec) -> str:
    """Recompute the content address the resolver must have written.

    Mirrors ``assertion_version`` in the Thesis resolver (av1 v2 spec): the ID
    commits to everything that changes what the assertion MEANS — identity,
    value, timing, population, the complete measure concept mapping, exact
    source lineage/digest, row/cell lineage, and the archived response digest —
    so an in-place edit is detectable and a correction must supersede
    explicitly. This projection must stay byte-identical to the Brier writer's
    ``assertion_version`` (both fed to the shared ``canonical_sha256``), so any
    change here is a coordinated schema migration on both sides.
    """
    measure = row.get("measure") or {}
    source = row.get("source") or {}
    archive = row.get("responseArchive") or {}
    # A falsy value reads as absent, as it always has; any other value that
    # is not an object used to reach ``.get`` and raise AttributeError.
    for label, value in (
        ("measure", measure),
        ("source", source),
        ("responseArchive", archive),
    ):
        if not isinstance(value, dict):
            raise AppendError(f"{label} is not an object")
    projection = {key: row.get(key) for key in spec.assertion_content_keys}
    projection["measure"] = {
        "concept": measure.get("concept"),
        "unit": measure.get("unit"),
        "source_concept": measure.get("source_concept"),
        "concept_relation": measure.get("concept_relation"),
        "concept_authority": measure.get("concept_authority"),
        "legal_vintage": measure.get("legal_vintage"),
    }
    projection["source"] = {
        "source_name": source.get("source_name"),
        "source_table": source.get("source_table"),
        "source_file": source.get("source_file"),
        "url": source.get("url"),
        "vintage": source.get("vintage"),
        "source_sha256": source.get("source_sha256"),
    }
    projection["lineage"] = {
        "source_row_keys": row.get("source_row_keys"),
        "source_cell_keys": row.get("source_cell_keys"),
    }
    projection["responseArchiveSha256"] = archive.get("sha256")
    try:
        digest = canonical_sha256(projection)
    except (ValueError, TypeError, RecursionError) as exc:
        # NaN, an infinity or an integer beyond the Number range has no
        # canonical encoding, so no content address; receipt.canonical says
        # so with ValueError, and the row is refused here instead.
        raise AppendError(f"assertion content is not canonical JSON: {exc}") from exc
    return f"av2:{digest}"


def _effective_assertion_id(row: dict[str, Any], spec: AppendGateSpec) -> str:
    """Return the row's effective assertion version ID.

    Post-cutover rows carry an explicit ``assertionVersion.id`` (validated
    against the recomputed content address in :func:`check_rows`); legacy
    pre-versioning rows are addressable by their recomputed content address.
    Either way every row has exactly one effective ID that a correction must
    name and that no later row may reissue.
    """
    version = row.get("assertionVersion")
    if isinstance(version, dict) and version.get("id"):
        return str(version["id"])
    return expected_assertion_version_id(row, spec)


def effective_current_rows(
    rows: list[dict[str, Any]], spec: AppendGateSpec
) -> list[dict[str, Any]]:
    """Return the latest non-superseded row per assertion identity.

    A correction names the version it replaces via
    ``assertionVersion.supersedes``; the replaced row drops out of the current
    view. Aggregate-fact validation runs on this supersede-aware view so a
    legitimate correction (same semantic key, new value) is not mistaken for a
    duplicate key.
    """
    superseded: set[str] = set()
    for row in rows:
        version = row.get("assertionVersion")
        if isinstance(version, dict) and version.get("supersedes"):
            superseded.add(str(version["supersedes"]))
    return [row for row in rows if _effective_assertion_id(row, spec) not in superseded]


def check_prefix(
    lines: list[str], prefix_text: str, candidate: _CandidateTree
) -> dict[str, Any]:
    """Check the ledger's first rows against the candidate's prefix manifest
    and return the manifest, refusing first, as the gate's entry does, a spec
    whose prefix schema pin names no schema."""

    _assert_prefix_schema_pin_names_a_schema(candidate.spec)
    # The caller supplies the selected prefix blob once, so the refusals below
    # retain their established order over authenticated bytes.
    #
    # The manifest is candidate-controlled, so each step that used to raise
    # an interpreter exception on a malformed one -- the parse, ``.get`` on a
    # non-object, ``int()``, ``len()``, indexing, a missing key -- now
    # refuses by name at the same point. The release's strict integer rule
    # also refuses coercible noninteger counts; existing parse and conversion
    # refusal reasons are retained. The decoder additionally refuses JSON
    # nested more than 128 deep.
    try:
        prefix = bounded_json.loads(prefix_text)
    except (json.JSONDecodeError, bounded_json.JsonBoundError) as exc:
        raise AppendError(f"prefix manifest is not valid JSON: {exc}") from exc
    if not isinstance(prefix, dict):
        raise AppendError("prefix manifest is not a JSON object")
    if prefix.get("schemaVersion") != candidate.spec.prefix_schema_version:
        raise AppendError(
            f"unsupported prefix manifest schema {prefix.get('schemaVersion')!r}"
        )
    count = _prefix_line_count(prefix)
    hashes = _manifest_field(prefix, "lineSha256s")
    try:
        declared = len(hashes)
    except TypeError:
        raise AppendError("prefix manifest lineSha256s is not a list") from None
    if declared != count:
        raise AppendError("prefix manifest line hashes disagree with its count")
    if len(lines) < count:
        raise AppendError(
            f"ledger has {len(lines)} rows but the immutable prefix "
            f"requires at least {count}"
        )
    for index in range(count):
        digest = hashlib.sha256(_utf8(lines[index], index + 1)).hexdigest()
        try:
            expected = hashes[index]
        except (KeyError, TypeError):
            # An object whose size matches the count: indexed by position,
            # it has no entries.
            raise AppendError("prefix manifest lineSha256s is not a list") from None
        if digest != expected:
            row_id = _row_label(lines[index])
            raise AppendError(
                f"immutable prefix line {index + 1} ({_shown(row_id)}) was rewritten"
            )
    # The release checksum always included a final LF, even for zero rows.
    joined = hashlib.sha256(
        b"".join(
            _utf8(line, number) + b"\n"
            for number, line in enumerate(lines[:count], start=1)
        ) or b"\n"
    ).hexdigest()
    if joined != _manifest_field(prefix, "prefixSha256"):
        raise AppendError("immutable prefix cumulative hash mismatch")
    return prefix


def _utf8(line: str, number: int) -> bytes:
    """A row's UTF-8 bytes, which is what its hash is taken over.

    The gate decodes the ledger as strict UTF-8, so its rows always encode;
    a direct caller's row may hold a lone surrogate, which has no UTF-8 form
    and so no hash, and was ``UnicodeEncodeError`` out of ``check_prefix``.
    """

    try:
        return line.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AppendError(f"line {number} is not valid UTF-8") from exc


def _manifest_field(prefix: dict[str, Any], field: str) -> Any:
    try:
        return prefix[field]
    except KeyError:
        raise AppendError(f"prefix manifest lacks {field}") from None


def _prefix_line_count(prefix: dict[str, Any], owner: str = "") -> int:
    """Require a JSON integer, retaining named refusals for invalid counts."""

    value = _manifest_field(prefix, "prefixLineCount")
    try:
        int(value)
    except (TypeError, ValueError, OverflowError):
        raise AppendError(
            f"prefix manifest prefixLineCount is not a line count: {value!r}"
        ) from None
    # Unconvertible values retain the crash-to-refusal reason above. Values
    # such as true, 1.0 and "1" convert, but are not JSON integer counts.
    if type(value) is not int:
        raise AppendError(
            f"{owner}immutable prefix manifest prefixLineCount is not a JSON "
            "integer"
        )
    return value


def _row_label(line: str) -> Any:
    """The ``source_record_id`` a refusal names a row by, or ``"?"``.

    Only ever called for a row that is being refused, and the row may be the
    reason: not JSON, not an object, too deep or too wide for ``json.loads``.
    Each of those used to raise from inside the refusal's own message.  The
    label is read with ``json.loads`` itself, not the bounded decoder, so a
    row ``json.loads`` could read keeps the name it was refused under before.
    """

    try:
        row = json.loads(line)
    except (ValueError, RecursionError):
        return "?"
    return row.get("source_record_id", "?") if isinstance(row, dict) else "?"


def _is_canonical_rfc3339(value: Any) -> bool:
    """Accept exactly the canonical RFC 3339 profile the ledger writer emits.

    Narrower than RFC 3339 on purpose, and stated so: uppercase ``T`` and
    ``Z``, an offset only as ``±HH:MM`` with bounded fields, an optional
    fraction, and no leap second (``:60``). The lowercase ``t``/``z`` forms
    and leap seconds the RFC permits are refused as outside the profile
    (peer review, round three). ``datetime.fromisoformat`` alone accepts a
    wider grammar — a bare date, a space separator, a missing offset — and a
    naive timestamp cannot be ordered against a witnessed genTime at all. So
    the shape is pinned by pattern first and the calendar values are then
    checked by the parser, which is what rejects a February 30th that
    matches the pattern. The offset's hour and minute are bounded in the
    pattern as well, because the parser does not refuse an overflowing
    offset: ``+01:60`` is normalised to ``+02:00`` and accepted (round one).
    """

    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
        r"(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
        value,
    ):
        return False
    try:
        return datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False


def check_rows(lines: list[str], prefix_count: int, spec: AppendGateSpec) -> None:
    """Validate every row, and the post-cutover bindings on appended rows.

    The binding values were checked for presence alone, so a response digest
    of ``"x"``, a ``ledgerRepoSha`` of ``"HEAD"``, and a ``retrievedAt`` of
    ``"yesterday"`` each satisfied a contract the row's custody claim rests
    on. Their shapes are validated by check_binding_shapes, which the gate
    runs after every check that existed before it; this function is the
    ported row validation, unchanged. What any of the values MEANS is
    untouched either way. In particular the ``assertionVersion`` projection
    stays exactly as it is — it must remain byte-identical to the Brier
    writer's, so changing it is a coordinated schema migration on both
    sides, not a gate fix.
    """

    versions: dict[str, int] = {}
    active_by_record_id: dict[str, tuple[int, str | None]] = {}
    for number, line in enumerate(lines, start=1):
        try:
            row = bounded_json.loads(line)
        except (json.JSONDecodeError, bounded_json.JsonBoundError) as exc:
            raise AppendError(f"line {number} is not valid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise AppendError(f"line {number} is not a JSON object")
        record_id = row.get("source_record_id")
        if not record_id:
            raise AppendError(f"line {number} lacks source_record_id")
        if not isinstance(row.get("value"), (int, float)):
            raise AppendError(
                f"line {number} ({_shown(record_id)}) has no numeric value"
            )
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(row.get("observed_at", ""))):
            raise AppendError(
                f"line {number} ({_shown(record_id)}) has no observed_at date"
            )
        measure = row.get("measure") or {}
        if not isinstance(measure, dict):
            raise AppendError(f"line {number} ({_shown(record_id)}) measure is not an object")
        unit = measure.get("unit")
        if not unit:
            raise AppendError(
                f"line {number} ({_shown(record_id)}) has no measure unit"
            )

        try:
            recomputed = expected_assertion_version_id(row, spec)
        except AppendError as exc:
            raise AppendError(f"line {number} ({_shown(record_id)}) {exc}") from exc
        version = row.get("assertionVersion")
        supersedes = None
        if version is not None:
            if not isinstance(version, dict):
                raise AppendError(f"line {number} assertionVersion is not an object")
            version_id = str(version.get("id", ""))
            supersedes = version.get("supersedes")
            if version_id != recomputed:
                raise AppendError(
                    f"line {number} ({_shown(record_id)}) assertionVersion.id does not "
                    f"match its content ({_shown(version_id)} != {recomputed})"
                )
            effective_id = version_id
        else:
            # Pre-versioning rows are addressable by their recomputed content
            # address; that ID is reserved just like an explicit one so a legacy
            # synthetic ID cannot be silently reissued.
            effective_id = recomputed

        # Reserve the effective ID of EVERY row. A collision means two rows
        # claim the same assertion version — a duplicate legacy ID or an
        # A->B->A chain trying to restore a superseded value.
        if effective_id in versions:
            raise AppendError(
                f"line {number} restates assertion version {_shown(effective_id)} "
                f"from line {versions[effective_id]}"
            )
        versions[effective_id] = number

        if number > prefix_count:
            for field in (
                "retrievedAt",
                "sourceVintage",
                "ledgerRepoSha",
                "responseArchive",
                "assertionVersion",
            ):
                if not row.get(field):
                    raise AppendError(
                        f"appended line {number} ({_shown(record_id)}) lacks {field}"
                    )
            archive = row["responseArchive"]
            if not isinstance(archive, dict) or not archive.get("sha256"):
                raise AppendError(
                    f"appended line {number} responseArchive lacks a digest"
                )
            # Key PRESENCE pairs the binding, and present values must be
            # shape-valid: truthiness accepted targetContentHash "" with a
            # missing (or {}) projection, silently waiving the contract
            # binding (found during the extraction review).
            has_hash = "targetContentHash" in row
            has_projection = "sourceBindingProjection" in row
            if has_hash != has_projection:
                raise AppendError(
                    f"appended line {number} ({_shown(record_id)}) must carry "
                    "targetContentHash and sourceBindingProjection together"
                )
            if has_hash:
                content_hash = row["targetContentHash"]
                if not isinstance(content_hash, str) or not re.fullmatch(
                    r"[0-9a-f]{64}", content_hash
                ):
                    raise AppendError(
                        f"appended line {number} ({_shown(record_id)}) "
                        "targetContentHash is not a SHA-256 hex digest"
                    )
                projection = row["sourceBindingProjection"]
                if not isinstance(projection, dict) or not projection:
                    raise AppendError(
                        f"appended line {number} ({_shown(record_id)}) "
                        "sourceBindingProjection must be a non-empty object"
                    )
                if projection.get("responseSha256") != archive.get("sha256"):
                    raise AppendError(
                        f"appended line {number} projection digest does not "
                        "match its archived response"
                    )
                if projection.get("unit") != unit:
                    raise AppendError(
                        f"appended line {number} projection unit "
                        f"{projection.get('unit')!r} contradicts the row unit "
                        f"{unit!r}"
                    )

        previous = active_by_record_id.get(str(record_id))
        if previous is not None:
            previous_line, previous_version = previous
            if supersedes is None:
                raise AppendError(
                    f"line {number} duplicates {_shown(record_id)} (line "
                    f"{previous_line}) without superseding an assertion "
                    "version — corrections must be explicit"
                )
            if supersedes != previous_version:
                raise AppendError(
                    f"line {number} supersedes {_shown(supersedes)} but the active "
                    f"version of {_shown(record_id)} is {_shown(previous_version)}"
                )
        elif supersedes is not None:
            raise AppendError(
                f"line {number} supersedes {_shown(supersedes)} but "
                f"{_shown(record_id)} has no earlier row"
            )
        active_by_record_id[str(record_id)] = (number, effective_id)


def check_append_only(
    base: _BaseCommit, lines: list[str], candidate: _CandidateTree
) -> int:
    entry = base.tree.entry(candidate.ledger_relative)
    base_text = _as_text(
        base.tree.blob(entry, limit=MAX_JOURNAL_BYTES), candidate.ledger_relative
    )
    base_lines = _lines(base_text)
    if len(lines) < len(base_lines):
        raise AppendError(
            f"change truncates the ledger: {len(base_lines)} -> {len(lines)} rows"
        )
    for index, line in enumerate(base_lines):
        if lines[index] != line:
            row_id = _row_label(line)
            raise AppendError(
                f"change rewrites existing line {index + 1} ({_shown(row_id)}); "
                "the ledger is append-only — supersede instead"
            )
    return len(lines) - len(base_lines)


def check_prefix_anchored_to_base(
    base: _BaseCommit,
    candidate_prefix: dict[str, Any],
    candidate: _CandidateTree,
) -> int:
    """Require the frozen prefix manifest to be unchanged from the base.

    The immutable-prefix manifest lives beside the ledger and is candidate-
    controlled, so a PR could grow ``prefixLineCount`` over its own append and
    have every post-cutover binding skipped (the appended row would count as
    "prefix"). Growing the frozen prefix is an explicit, separately reviewed
    migration — never part of the automated append path — so under a base ref
    the count, cumulative hash, and per-line hashes must match the base exactly.
    Returns the BASE prefix line count, which callers use as the post-cutover
    binding boundary so a candidate-controlled count can never move it.
    """
    entry = base.tree.entry(candidate.prefix_relative)
    base_text = _as_text(
        base.tree.blob(entry, limit=MAX_JOURNAL_BYTES), candidate.prefix_relative
    )
    # The bounded decoder, as for the candidate's manifest in check_prefix:
    # json.loads left the depth to the interpreter, so a base manifest nested
    # past its stack was refused on 3.11-3.13 and could be read, and its
    # three fields compared, where 3.14 or later had stack to spare (#109).
    # JsonBoundError is a ValueError, so a bound gets this same refusal.
    try:
        base_prefix = bounded_json.loads(base_text)
    except (ValueError, RecursionError) as exc:
        raise AppendError(
            f"base {base.ref} immutable prefix manifest is not valid JSON"
        ) from exc
    if type(base_prefix) is not dict:
        raise AppendError(
            f"base {base.ref} immutable prefix manifest is not a JSON object"
        )
    # "Exactly" means as JSON values, not as Python ones: ``!=`` let ``true``
    # and ``1.0`` stand for a base ``1``, and the success line then printed
    # "immutable prefix True" (0.6.2 review, L6 finding 10).
    for field in ("prefixLineCount", "prefixSha256", "lineSha256s"):
        if not _same_json(candidate_prefix.get(field), base_prefix.get(field)):
            raise AppendError(
                f"immutable prefix manifest {field} changed vs base {base.ref}; "
                "the frozen prefix cannot grow through the automated append path "
                "— growing it is an explicit reviewed migration"
            )
    return _prefix_line_count(base_prefix, f"base {base.ref} ")


def _same_json(left: Any, right: Any) -> bool:
    """Equality of two parsed JSON values that also compares their types."""

    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(
            _same_json(left[key], right[key]) for key in left
        )
    if type(left) is list:
        return len(left) == len(right) and all(
            _same_json(item, other) for item, other in zip(left, right)
        )
    return bool(left == right)


def _is_calendar_date(value: Any) -> bool:
    """An ASCII ``YYYY-MM-DD`` naming a day that exists."""

    if type(value) is not str or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value
    ):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


class _RepeatedKey(Exception):
    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def _object_without_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise _RepeatedKey(key)
        seen.add(key)
    return dict(pairs)


def check_appended_row_types(lines: list[str], prefix_count: int) -> None:
    """Hold appended rows to the types their refusal texts already name.

    The ported row validation reads these fields loosely, and each looseness
    let a value through that its own refusal says is refused (0.6.2 review,
    L6 findings 6-8): ``value: true`` passed "has no numeric value" because
    ``bool`` subclasses ``int``; ``observed_at`` passed "has no observed_at
    date" with fullwidth or Arabic-Indic digits (``\\d`` is Unicode) or a
    day that does not exist; and ``source_record_id`` could be any truthy
    JSON value, keyed through ``str()`` so that ``7`` and ``"7"`` were one
    record -- one could supersede the other. The rows checked are the ones
    after the frozen prefix, the post-cutover rows the binding shapes already
    cover; a prefix row is immutable and cannot be corrected, so it keeps the
    rule it was admitted under. Runs with the binding shapes, after every
    pre-existing check, so no earlier refusal is pre-empted.

    A repeated key refuses too, at any depth (L6 finding 9). ``json.loads``
    keeps the last value, so a row saying ``"value": 3.0`` and then
    ``"value": 999.0`` was accepted, and its content address bound 999.0
    while a first-wins or strict reader of the same bytes saw 3.0 or refused.
    """

    for number, line in enumerate(lines, start=1):
        if number <= prefix_count:
            continue
        try:
            row = json.loads(line, object_pairs_hook=_object_without_repeated_keys)
        except _RepeatedKey as repeated:
            raise AppendError(
                f"appended line {number} repeats the JSON key "
                f"{_shown(repeated.key)!r}"
            ) from None
        record_id = row.get("source_record_id")
        if type(record_id) is not str:
            raise AppendError(
                f"appended line {number} source_record_id is not a string"
            )
        label = _shown(record_id)
        if type(row.get("value")) not in (int, float):
            raise AppendError(
                f"appended line {number} ({label}) value is not a JSON number"
            )
        if not _is_calendar_date(row.get("observed_at")):
            raise AppendError(
                f"appended line {number} ({label}) observed_at is not an "
                "ASCII YYYY-MM-DD calendar date"
            )
        version = row.get("assertionVersion")
        supersedes = version.get("supersedes") if isinstance(version, dict) else None
        if supersedes is not None and type(supersedes) is not str:
            raise AppendError(
                f"appended line {number} ({label}) assertionVersion.supersedes "
                "is not a string"
            )


def check_binding_shapes(lines: list[str], prefix_count: int) -> None:
    """Require the post-cutover binding values to have the shape they claim.

    Presence alone was the whole check on these three. The digest is what
    binds the row to an archived response, the repo sha is what binds it to
    the code that produced it, and retrievedAt is what any chronology claim
    about the row is measured from — a placeholder in any of them satisfied
    the contract while binding nothing.

    Runs after every check that existed before it — row validation, the
    release proposal, the release history — so no pre-existing file-level
    refusal is pre-empted for an input that violates both. Two review rounds
    moved it here: first from ahead of the projection and supersession
    checks, then from ahead of the release checks. The rows were parsed and
    validated by ``check_rows`` already, so the loads below cannot fail.
    """

    for number, line in enumerate(lines, start=1):
        if number <= prefix_count:
            continue
        row = json.loads(line)
        record_id = row.get("source_record_id")
        digest = row["responseArchive"]["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise AppendError(
                f"appended line {number} ({_shown(record_id)}) "
                "responseArchive.sha256 is not a SHA-256 hex digest"
            )
        repo_sha = row["ledgerRepoSha"]
        if not isinstance(repo_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", repo_sha):
            raise AppendError(
                f"appended line {number} ({_shown(record_id)}) ledgerRepoSha is "
                "not a full 40-character commit id"
            )
        if not _is_canonical_rfc3339(row["retrievedAt"]):
            raise AppendError(
                f"appended line {number} ({_shown(record_id)}) retrievedAt is not "
                "a canonical RFC 3339 timestamp (uppercase T and Z or "
                "±HH:MM, no leap second)"
            )


def check_state_modes(
    base: _BaseCommit,
    candidate: _CandidateTree,
    *,
    entries: Mapping[str, GitEntry] | None = None,
) -> None:
    """Require both selected state entries to retain their base modes."""

    from receipt.protected_tree import classify_mode

    # M1 record, state equality row 644-661/1170-1178: history compares admitted modes.
    selected = entries or {}
    for relative in (
        candidate.spec.chain.state_relative,
        candidate.spec.chain.prefix_relative,
    ):
        path = relative.as_posix()
        candidate_entry = selected.get(path) or candidate.snapshot.entry(path)
        base_entry = base.tree.entry(path)
        # Equality remains a journal/history obligation: consume mode facts
        # without adding a regular-file refusal to this later boundary.
        candidate_mode = classify_mode(candidate_entry.mode, candidate_entry.object_type)
        base_mode = classify_mode(base_entry.mode, base_entry.object_type)
        if candidate_mode.mode != base_mode.mode:
            raise AppendError(f"state file mode changed relative to base: {path}")


def _release_triple(
    new_files: set[str],
    expected_index: int,
    *,
    candidate: _CandidateTree,
    allowed_support_files: set[str] | None = None,
) -> pathlib.PurePosixPath:
    """Require exactly one manifest, producer signature, and two receipts."""

    manifest_files = [
        relative
        for relative in new_files
        if relative.startswith(candidate.spec.release_manifest_prefix)
        and MANIFEST_RE.fullmatch(pathlib.PurePosixPath(relative).name)
    ]
    if len(manifest_files) != 1:
        raise AppendError(
            f"release proposal must add exactly one manifest for index "
            f"{expected_index}; found {sorted(manifest_files)}"
        )
    manifest_relative = manifest_files[0]
    manifest_name = pathlib.PurePosixPath(manifest_relative).name
    match = MANIFEST_RE.fullmatch(manifest_name)
    assert match is not None
    if int(match.group("index")) != expected_index:
        raise AppendError(
            f"release proposal index must be {expected_index}, not "
            f"{int(match.group('index'))}"
        )
    stem = pathlib.PurePosixPath(manifest_name).stem
    expected = {
        manifest_relative,
        *(
            f"{candidate.spec.release_manifest_prefix}{stem}.{tsa}.tsr"
            for tsa in candidate.spec.chain.anchors
        ),
        f"{candidate.spec.release_manifest_prefix}{stem}.producer.sig",
    }
    allowed = expected | (allowed_support_files or set())
    if new_files != expected and not (expected <= new_files and new_files <= allowed):
        raise AppendError(
            "release proposal must add its manifest, producer signature, and "
            f"exactly the {' and '.join(candidate.spec.chain.anchors)} receipts "
            "with no other releases/ changes; "
            f"missing={sorted(expected - new_files)}, "
            f"extra={sorted(new_files - allowed)}"
        )
    return pathlib.PurePosixPath(manifest_relative)


def _base_ledger_bytes(base: _BaseCommit, candidate: _CandidateTree) -> bytes:
    entry = base.tree.entry(candidate.ledger_relative)
    return base.tree.blob(
        entry,
        limit=MAX_JOURNAL_BYTES,
    )


def _check_exact_byte_append(base_bytes: bytes, candidate_bytes: bytes) -> bytes:
    if not candidate_bytes.startswith(base_bytes):
        raise AppendError(
            "change is not an exact byte append to the base JSONL; existing "
            "bytes, including line endings, are immutable"
        )
    return candidate_bytes[len(base_bytes) :]


def _state_snapshot_bytes(
    candidate: _CandidateTree, ledger_bytes: bytes, prefix_bytes: bytes
) -> dict[str, bytes]:
    """Pass the authenticated state blobs to the directory chain verifier.

    The semantic checks and release chain therefore consume the same selected
    object bytes; the private materialization is not reopened for state.
    """

    return {
        candidate.spec.chain.state_relative.as_posix(): ledger_bytes,
        candidate.spec.chain.prefix_relative.as_posix(): prefix_bytes,
    }


def _append_shape_error(finding):
    """Render shared ancestor/state/release facts with the retained append text."""
    if finding.stage == "ancestors":
        if finding.kind == "symlink":
            return SnapshotError(f"state path has a symlinked component: {finding.path}")
        return SnapshotError(f"tree path ancestor is not a directory: {finding.path}")
    if finding.role == "state-leaf":
        if finding.kind == "symlink":
            return AppendError(f"state file is a symlink: {finding.path}")
        return AppendError(f"state file is not a regular file: {finding.path}")
    if finding.kind == "symlink":
        return AppendError(f"release path is a symlink: {finding.path}")
    return AppendError(f"release path is not regular: {finding.path}")


def _state_entry(
    candidate: _CandidateTree,
    relative: pathlib.PurePosixPath,
) -> GitEntry:
    """Admit one exact lookup, then consume its regular-state selection."""

    display = relative.as_posix()
    try:
        entry = candidate.snapshot.entry(display)
    except SnapshotError as exc:
        if str(exc) == f"tree entry does not exist: {display}":
            raise AppendError(
                f"state file is missing or not a regular file: {display}"
            ) from exc
        raise
    plan = replace(candidate._plan, obligations=("modes",), listing_scope=(),
                   mode_roles=((display, "state-leaf"),), ancestor_paths=(), use="append-state")
    candidate._policy.observe_entries((entry,))
    view = candidate._policy.evaluate(plan, stage="modes")
    selection = view.require(plan.use, render=_append_shape_error)
    return selection.entries_for(candidate.snapshot, use=plan.use, plan=plan)[display]


def _read_state_blob(
    candidate: _CandidateTree,
    relative: pathlib.PurePosixPath,
    *,
    entry: GitEntry | None = None,
) -> tuple[GitEntry, bytes]:
    """Fetch one already-shaped state entry's authenticated payload."""

    selected = entry or _state_entry(candidate, relative)
    return selected, candidate.snapshot.blob(selected, limit=MAX_JOURNAL_BYTES)


def _materialization_prefixes(
    candidate: _CandidateTree,
) -> tuple[pathlib.PurePosixPath, ...]:
    chain = candidate.spec.chain
    return (
        chain.release_root_relative,
        chain.manifest_relative,
        chain.state_relative,
        chain.prefix_relative,
    )


# M1 record, alias row 819-851: compile configured surface forms into ordered targets.
def _surface_alias_paths(candidate: _CandidateTree) -> tuple[str, ...]:
    """Return the exact paths named by the two configured surface forms."""

    paths = set()
    for pattern in candidate.spec.gate_surface | candidate.spec.data_surface:
        named = pattern[: -len("/**")] if pattern.endswith("/**") else pattern
        if named:
            paths.add(named)
    return tuple(sorted(paths))


def _protected_paths(candidate: _CandidateTree) -> tuple[str, ...]:
    chain = candidate.spec.chain
    return tuple(
        dict.fromkeys(
            (
                chain.release_root_relative.as_posix(),
                chain.state_relative.as_posix(),
                chain.prefix_relative.as_posix(),
                chain.manifest_relative.as_posix(),
                chain.anchor_relative.as_posix(),
                *_surface_alias_paths(candidate),
            )
        )
    )


def _screen_candidate_tree_aliases(
    candidate: _CandidateTree,
) -> dict[str, GitEntry]:
    """Consume protected ancestors, complete-path folds and scoped names."""

    from receipt.protected_tree import NAME_STAGES
    from receipt.release_chain import _protected_name_error

    policy = candidate._policy
    policy.read_listing("")
    plan = replace(candidate._plan, obligations=("ancestors",), use="append-ancestors")
    ancestors = policy.evaluate(plan, stage="ancestors")
    ancestors.require(plan.use, render=_append_shape_error)
    plan = replace(candidate._plan, obligations=NAME_STAGES, use="append-names")
    view = policy.evaluate(plan, stage="suffixes")
    try:
        selection = view.require(plan.use, render=_protected_name_error)
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc
    return dict(selection.entries_for(candidate.snapshot, use=plan.use, plan=plan))


def _attribute_entries(
    candidate: _CandidateTree,
    entries: Mapping[str, GitEntry],
) -> tuple[GitEntry, ...]:
    """Select regular attribute targets using append's shared surface predicate."""

    # M1 record, attribute row 854-874: append compiles surface/export obligations here.
    paths = tuple(path for path in sorted(entries) if (
        _is_protected(path, candidate) or any(
            path == prefix or path.startswith(f"{prefix}/")
            for prefix in candidate._plan.export_prefixes)))
    from receipt.protected_tree import regular_entries

    # M1 record, attribute facade row; PR3a/PR5: metadata-only callers need no entered reader.
    evaluator = candidate.__dict__.get("_policy")
    return (evaluator.regular_entries(entries, paths) if evaluator is not None
            else regular_entries(entries, paths))


def _candidate_release_entries_regular(candidate: _CandidateTree) -> None:
    """Consume the ordered release-leaf mode selection at the push barrier."""

    release_root = candidate.spec.chain.release_root_relative.as_posix()
    manifest = candidate.spec.chain.manifest_relative.as_posix()
    entries = candidate.snapshot.entries(release_root).as_dict()
    candidate._policy.observe_entries(entries.values())
    # M1 record, release row 877-891: defer the exact manifest to its directory renderer.
    plan = replace(candidate._plan, obligations=("modes",), listing_scope=(),
        ancestor_paths=(), use="append-release",
        mode_roles=tuple((path, "release-leaf") for path in sorted(entries) if path != manifest))
    view = candidate._policy.evaluate(plan, stage="modes")
    view.require(plan.use, render=_append_shape_error)


def _screen_candidate_materialization(candidate: _CandidateTree) -> None:
    """Rehash every protected candidate blob when no chain is present."""

    with tempfile.TemporaryDirectory(prefix="receipt-append-candidate-") as directory:
        with candidate._policy.materialize(candidate._plan, pathlib.Path(directory)):
            pass


def _verify_candidate_release_chain(
    *,
    candidate: _CandidateTree,
    ledger_bytes: bytes,
    prefix_bytes: bytes,
    anchor_dir: pathlib.Path,
    enforce_production_pins: bool,
) -> ChainVerification:
    """Verify the selected candidate chain through a private materialization."""

    with tempfile.TemporaryDirectory(prefix="receipt-append-candidate-") as directory:
        with candidate._policy.materialize(candidate._plan, pathlib.Path(directory)) as materialized:
            return verify_release_chain(
                materialized.path,
                spec=candidate.spec.chain,
                anchor_dir=anchor_dir,
                require_chain=True,
                verify_state=True,
                enforce_production_pins=enforce_production_pins,
                state_bytes=_state_snapshot_bytes(
                    candidate,
                    ledger_bytes,
                    prefix_bytes,
                ),
            )


def check_release_proposal(
    base: _BaseCommit,
    *,
    candidate: _CandidateTree,
    ledger_bytes: bytes,
    prefix_bytes: bytes,
    anchor_dir: pathlib.Path,
    enforce_production_pins: bool,
) -> int | None:
    """Verify base custody and the one transition the candidate may add.

    The history pass compares an outside manifest directory but returns new
    files and base entries for the release root only, by design. So for that
    layout the directory's own entries are read here, from the same two
    snapshots (#87). A base holding anything there has a chain to verify,
    as the push path already decides, whatever ``release_manifest_prefix``
    says; and the release objects a proposal adds there are counted by the
    triple and pre-genesis rules. The triple still finds the new manifest
    by ``release_manifest_prefix``, so a prefix that does not spell the
    manifest directory refuses every release proposal. Nothing is added for
    a manifest directory under the release root, which the returned entries
    already hold.
    """

    try:
        _commit, new_files, base_release_entries = verify_release_history_immutable(
            candidate.spec.chain,
            candidate=candidate.snapshot,
            base=base.tree,
        )
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc

    outside_manifests = _outside_manifest_directory(candidate.spec)
    base_holds_outside_entries = False
    if outside_manifests is not None:
        # The history pass has just listed this directory in both trees and
        # refused any deleted or changed entry, so what the candidate holds
        # beyond the base is additions only.
        base_manifest_entries = base.tree.entries(
            outside_manifests.as_posix()
        ).as_dict()
        candidate_manifest_entries = candidate.snapshot.entries(
            outside_manifests.as_posix()
        ).as_dict()
        new_files = new_files | (
            set(candidate_manifest_entries) - set(base_manifest_entries)
        )
        # Read from the directory the chain verifier reads, so the answer
        # does not depend on ``release_manifest_prefix`` spelling the same
        # directory: nothing checks that the two agree.
        base_holds_outside_entries = bool(base_manifest_entries)

    base_has_chain = base_holds_outside_entries or any(
        relative.startswith(candidate.spec.release_manifest_prefix)
        for relative in base_release_entries
    )
    manifest_relative = candidate.spec.chain.manifest_relative.as_posix()
    manifest_children = candidate._policy.manifest_children(manifest_relative)
    # M1 record, proposal row 962-967: .json is release schema over shared regular facts.
    candidate_has_chain = any(
        name.endswith(".json") and fact.regular
        for name, fact in manifest_children.items()
    )
    base_bytes = _base_ledger_bytes(base, candidate)
    appended_bytes = _check_exact_byte_append(base_bytes, ledger_bytes)
    ledger_changed = bool(appended_bytes)

    if not base_has_chain:
        if not candidate_has_chain:
            if new_files:
                raise AppendError(
                    "legacy pre-genesis proposal must not change releases/; "
                    "add a complete genesis manifest, producer signature, and "
                    "both receipts or no release files at all "
                    f"(changed={sorted(new_files)})"
                )
            _screen_candidate_materialization(candidate)
            return None
        _release_triple(
            new_files,
            0,
            candidate=candidate,
            allowed_support_files=set(candidate.spec.genesis_support_files),
        )
        try:
            verification = _verify_candidate_release_chain(
                candidate=candidate,
                ledger_bytes=ledger_bytes,
                prefix_bytes=prefix_bytes,
                anchor_dir=anchor_dir,
                enforce_production_pins=enforce_production_pins,
            )
        except ReleaseChainError as exc:
            raise AppendError(str(exc)) from exc
        if len(verification.releases) != 1:
            raise AppendError(
                "genesis proposal must create exactly one release at index 0"
            )
        return 0

    try:
        base_verification = verify_base_release_chain(
            candidate.spec.chain,
            base=base.tree,
            anchor_dir=anchor_dir,
            enforce_production_pins=enforce_production_pins,
        )
    except ReleaseChainError as exc:
        raise AppendError(f"base release chain is invalid: {exc}") from exc
    assert base_verification.head is not None
    expected_index = base_verification.head.release_index + 1

    if ledger_changed:
        _release_triple(new_files, expected_index, candidate=candidate)
    elif new_files:
        raise AppendError(
            "release-only proposal is forbidden after genesis; a next release "
            "must witness an actual ledger byte append"
        )

    try:
        candidate_verification = _verify_candidate_release_chain(
            candidate=candidate,
            ledger_bytes=ledger_bytes,
            prefix_bytes=prefix_bytes,
            anchor_dir=anchor_dir,
            enforce_production_pins=enforce_production_pins,
        )
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc
    expected_length = len(base_verification.releases) + (1 if ledger_changed else 0)
    if len(candidate_verification.releases) != expected_length:
        raise AppendError(
            f"release chain length must be {expected_length} for this proposal; "
            f"found {len(candidate_verification.releases)}"
        )
    assert candidate_verification.head is not None
    return candidate_verification.head.release_index


def check_release_chain_without_base(
    *,
    candidate: _CandidateTree,
    ledger_bytes: bytes,
    prefix_bytes: bytes,
    anchor_dir: pathlib.Path,
    enforce_production_pins: bool,
) -> int | None:
    """Verify an initialized chain from the selected pushed commit."""

    manifest_relative = candidate.spec.chain.manifest_relative.as_posix()
    initialized = candidate._policy.manifest_initialized(manifest_relative)
    # M1 record, initialization row 1057-1068: append retains pre-genesis control flow.
    if not initialized:
        _candidate_release_entries_regular(candidate)
        _screen_candidate_materialization(candidate)
        return None
    manifest_entry = candidate.snapshot.entry(manifest_relative)
    candidate._policy.observe_entries((manifest_entry,))
    plan = replace(candidate._plan, obligations=("modes",), listing_scope=(),
        ancestor_paths=(), mode_roles=((manifest_relative, "ancestor"),), use="append-manifest")
    manifest = candidate._policy.evaluate(plan, stage="modes")
    manifest.require(plan.use, render=lambda finding: AppendError(
        "release manifest path is not a regular directory: "
        f"{candidate.snapshot.root / candidate.spec.chain.manifest_relative}"))
    _candidate_release_entries_regular(candidate)
    try:
        verification = _verify_candidate_release_chain(
            candidate=candidate,
            ledger_bytes=ledger_bytes,
            prefix_bytes=prefix_bytes,
            anchor_dir=anchor_dir,
            enforce_production_pins=enforce_production_pins,
        )
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc
    assert verification.head is not None
    return verification.head.release_index


def _verify_selected_tree(
    candidate: _CandidateTree,
    *,
    base: _BaseCommit | None,
    trusted_code_root: pathlib.Path,
    release_anchor_dir: pathlib.Path | None,
    enforce_production_pins: bool,
) -> str:
    """Run reader preflights, then retained checks, over entered snapshots."""

    spec = candidate.spec
    ledger_entry = _state_entry(candidate, spec.chain.state_relative)
    prefix_entry = _state_entry(candidate, spec.chain.prefix_relative)
    tree_entries = _screen_candidate_tree_aliases(candidate)
    from receipt.protected_tree import attribute_error

    attribute_plan = replace(candidate._plan, obligations=("attributes",), listing_scope=(),
        ancestor_paths=(), use="append-attributes", phase="attributes",
        attribute_target_selectors=tuple(
            entry.path for entry in _attribute_entries(candidate, tree_entries)))
    attributes = candidate._policy.evaluate_attributes(attribute_plan)
    attributes.require(attribute_plan.use, render=attribute_error)
    if base is not None:
        data_changes, gate_changes, unclassified = check_surface_separation(
            base,
            candidate,
        )
        if gate_changes:
            reported = check_gate_only_confinement(
                data_changes | gate_changes | unclassified, candidate
            )
            unclassified_suffix = (
                f"; unclassified changes={sorted(reported)}" if reported else ""
            )
            base_suffix = (
                f"; base {base.ref} ({base.commit})" if base.ref != base.commit else ""
            )
            return (
                "thesis-facts append check OK: gate-only proposal; "
                "DATA_SURFACE unchanged; GATE_SURFACE changes="
                f"{sorted(gate_changes)}{unclassified_suffix}{base_suffix}"
            )

    _, ledger_bytes = _read_state_blob(
        candidate,
        spec.chain.state_relative,
        entry=ledger_entry,
    )
    _, prefix_bytes = _read_state_blob(
        candidate,
        spec.chain.prefix_relative,
        entry=prefix_entry,
    )

    text = _as_text(ledger_bytes, candidate.ledger_relative)
    reject_non_append_bytes(text)
    lines = _lines(text)

    prefix = check_prefix(
        lines, _as_text(prefix_bytes, candidate.prefix_relative), candidate
    )
    binding_boundary = _prefix_line_count(prefix)
    appended = None
    if base is not None:
        binding_boundary = check_prefix_anchored_to_base(
            base,
            prefix,
            candidate,
        )
        appended = check_append_only(base, lines, candidate)
    check_rows(lines, binding_boundary, spec)
    production_pins = enforce_production_pins
    anchor_dir = (
        trusted_code_root / spec.chain.anchor_relative
        if release_anchor_dir is None
        else release_anchor_dir
    )
    release_index = (
        check_release_proposal(
            base,
            candidate=candidate,
            ledger_bytes=ledger_bytes,
            prefix_bytes=prefix_bytes,
            anchor_dir=anchor_dir,
            enforce_production_pins=production_pins,
        )
        if base is not None
        else check_release_chain_without_base(
            candidate=candidate,
            ledger_bytes=ledger_bytes,
            prefix_bytes=prefix_bytes,
            anchor_dir=anchor_dir,
            enforce_production_pins=production_pins,
        )
    )

    check_binding_shapes(lines, binding_boundary)
    check_appended_row_types(lines, binding_boundary)
    if base is not None:
        check_state_modes(
            base,
            candidate,
            entries={
                ledger_entry.path: ledger_entry,
                prefix_entry.path: prefix_entry,
            },
        )
    # Existing chain, binding and mode refusals retain their first-error
    # order; the byte screen then rejects any CR those checks accepted.
    _reject_carriage_returns(ledger_bytes)

    resolved = (
        f" {base.ref} ({base.commit})"
        if base is not None and base.ref != base.commit
        else ""
    )
    suffix = f", +{appended} appended vs base{resolved}" if appended is not None else ""
    release_suffix = f", release {release_index}" if release_index is not None else ""
    return (
        f"thesis-facts append check OK: {len(lines)} rows, immutable prefix "
        f"{prefix['prefixLineCount']}{suffix}{release_suffix}"
    )


def verify_append_gate_verdict(
    root: pathlib.Path,
    *,
    spec: AppendGateSpec,
    base_ref: str | None = None,
    commit: str = "HEAD",
    trusted_code_root: pathlib.Path = CODE_ROOT,
    release_anchor_dir: pathlib.Path | None = None,
    enforce_production_pins: bool = True,
) -> AppendGateVerdict:
    """Verify a selected commit and return its immutable object identities.

    Anchors are read from ``trusted_code_root / spec.chain.anchor_relative``,
    or from ``release_anchor_dir`` when one is named. Named paths are
    normalized to plain ``pathlib.Path`` objects; empty strings and non-path
    values refuse rather than selecting the trusted code root. Either way
    the spec's pins apply to what is read there: the producer SPKI, each
    anchor's PEM digest and policy OID, and its responder certificate and
    SPKI pairs.
    A caller whose anchor directory holds authorities of its own, such as a
    test fixture, says so with ``enforce_production_pins=False``, which is
    accepted only together with ``release_anchor_dir``; the verdict then
    speaks for that caller's trust material, not the spec's pins.
    """

    try:
        assert_no_redirecting_git_environment()
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc
    _assert_release_paths_are_subdirectories(spec)
    _assert_prefix_schema_pin_names_a_schema(spec)
    if base_ref is not None and (
        type(commit) is not str or re.fullmatch(r"[0-9a-f]{40}", commit) is None
    ):
        raise AppendError("base_ref requires a full commit OID")
    if type(enforce_production_pins) is not bool:
        raise AppendError("enforce_production_pins must be a bool")
    try:
        release_anchor_dir = _normalized_anchor_dir(
            release_anchor_dir, label="release_anchor_dir"
        )
    except ReleaseChainError as exc:
        raise AppendError(str(exc)) from exc
    if not enforce_production_pins and release_anchor_dir is None:
        raise AppendError(
            "enforce_production_pins=False requires release_anchor_dir; the "
            "anchors under the trusted code root are always checked against "
            "the spec's pins"
        )

    try:
        selected = TreeSnapshot.select(root, commit)
        with selected as snapshot:
            candidate = _CandidateTree(
                snapshot=snapshot,
                spec=spec,
                ledger_relative=spec.chain.state_relative.as_posix(),
                prefix_relative=spec.chain.prefix_relative.as_posix(),
            )
            if base_ref is None:
                summary = _verify_selected_tree(
                    candidate,
                    base=None,
                    trusted_code_root=trusted_code_root,
                    release_anchor_dir=release_anchor_dir,
                    enforce_production_pins=enforce_production_pins,
                )
                return AppendGateVerdict(
                    summary=summary,
                    candidate_commit=snapshot.commit,
                    candidate_tree=snapshot.tree,
                    base_commit=None,
                    base_tree=None,
                    object_format=snapshot.object_format,
                    name_repertoire=spec.chain.name_repertoire,
                )

            try:
                selected_base = TreeSnapshot.select(root, base_ref)
            except SnapshotError as exc:
                if str(exc) == f"cannot resolve commit {base_ref!r}":
                    raise AppendError(
                        "git rev-parse --verify --end-of-options "
                        f"{base_ref}^{{commit}} failed: fatal: Needed a single revision"
                    ) from exc
                raise
            with selected_base as base_snapshot:
                snapshot.assert_ancestor(base_snapshot)
                base = _BaseCommit(
                    ref=base_ref,
                    commit=base_snapshot.commit,
                    tree=base_snapshot,
                )
                summary = _verify_selected_tree(
                    candidate,
                    base=base,
                    trusted_code_root=trusted_code_root,
                    release_anchor_dir=release_anchor_dir,
                    enforce_production_pins=enforce_production_pins,
                )
                return AppendGateVerdict(
                    summary=summary,
                    candidate_commit=snapshot.commit,
                    candidate_tree=snapshot.tree,
                    base_commit=base_snapshot.commit,
                    base_tree=base_snapshot.tree,
                    object_format=snapshot.object_format,
                    name_repertoire=spec.chain.name_repertoire,
                )
    except AppendError:
        raise
    except (ReleaseChainError, SnapshotError) as exc:
        raise AppendError(str(exc)) from exc


def verify_append_gate(
    root: pathlib.Path,
    *,
    spec: AppendGateSpec,
    base_ref: str | None = None,
    commit: str = "HEAD",
    trusted_code_root: pathlib.Path = CODE_ROOT,
    release_anchor_dir: pathlib.Path | None = None,
    enforce_production_pins: bool = True,
) -> str:
    """Verify one selected commit and return the baseline success text.

    The anchor and pin rules are :func:`verify_append_gate_verdict`'s.
    """

    return verify_append_gate_verdict(
        root,
        spec=spec,
        base_ref=base_ref,
        commit=commit,
        trusted_code_root=trusted_code_root,
        release_anchor_dir=release_anchor_dir,
        enforce_production_pins=enforce_production_pins,
    ).summary
