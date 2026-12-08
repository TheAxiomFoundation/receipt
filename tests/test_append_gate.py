"""Unit coverage for the append policy over authenticated commit snapshots.

The production-tree differential in ``test_append_gate_equivalence.py`` binds
the extracted policy and its baseline messages. These local repositories cover
snapshot integration: candidate/base selection, tree-only surface
classification, regular state entries, release-history immutability, private
release materialization, trusted anchors, and the object identities exposed by
``AppendGateVerdict``.

Every ordinary helper commits the proposed tree and passes its full object ID.
Tests which mutate the checkout after that point call the public API directly,
so they can prove that neither the working tree nor index is a verdict subject.
"""

from __future__ import annotations

import enum
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
from collections.abc import Callable
from types import SimpleNamespace
from dataclasses import dataclass, replace
from typing import Any

import pytest

from receipt import append_gate, release_chain
from receipt.append_gate import (
    AppendError,
    AppendGateSpec,
    _assert_release_paths_are_subdirectories,
    expected_assertion_version_id,
    verify_append_gate,
    verify_append_gate_verdict,
)
from receipt.canonical import canonical_bytes
from receipt.release_chain import (
    AnchorSpec,
    ChainSpec,
    PinnedSigner,
    ReleaseChainError,
)
from receipt.snapshot import TreeSnapshot
from receipt.sign import generate_signing_keypair, sign_payload, spki_sha256

from corpus_fixture import LocalTsa, build_local_tsa, created_at

# The fixture repository carries no release manifests, so no anchor identity
# below is ever consumed: these tests exercise the gate's path up to and
# including the ledger and release-history checks, never a signature or an
# RFC 3161 receipt. The layout mirrors the pinned consumer's so the surface
# patterns under test are the real ones.
CHAIN_SPEC = ChainSpec(
    manifest_relative=pathlib.PurePosixPath("releases/manifests"),
    state_relative=pathlib.PurePosixPath("ledger/official_observations.jsonl"),
    prefix_relative=pathlib.PurePosixPath("ledger/immutable_prefix.json"),
    anchor_relative=pathlib.PurePosixPath("releases/anchors"),
    release_root_relative=pathlib.PurePosixPath("releases"),
    schema_version="receipt_fixture_release_v1",
    producer_public_key_filename="producer-ed25519.pub",
    producer_spki_sha256="0" * 64,
    anchors={
        "alpha": AnchorSpec(
            filename="alpha-root.pem",
            pem_sha256="1" * 64,
            policy_oid="1.2.3.4.1",
            signer_certificate_sha256="2" * 64,
            signer_spki_sha256="3" * 64,
        ),
        "beta": AnchorSpec(
            filename="beta-root.pem",
            pem_sha256="4" * 64,
            policy_oid="1.2.3.4.2",
            signer_certificate_sha256="5" * 64,
            signer_spki_sha256="6" * 64,
        ),
    },
)

GATE_SPEC = AppendGateSpec(
    chain=CHAIN_SPEC,
    prefix_schema_version="receipt_fixture_immutable_prefix_v1",
    release_manifest_prefix="releases/manifests/",
    genesis_support_files=frozenset({"releases/README.md"}),
    gate_surface=frozenset(
        {
            "scripts/check_append.py",
            "releases/anchors/**",
        }
    ),
    data_surface=frozenset(
        {
            "ledger/**",
            "releases/manifests/**",
        }
    ),
    assertion_content_keys=(
        "source_record_id",
        "value",
        "observed_at",
        "period",
        "geography",
        "entity",
        "aggregation",
        "filters",
        "domain",
    ),
)

PREFIX_LINE_COUNT = 1
BASE_ROW_COUNT = 2
GATE_FILE = "scripts/check_append.py"


@dataclass(frozen=True)
class Candidate:
    """One fixture repository and the commit its proposal is measured against."""

    root: pathlib.Path
    base: str


def observation_row(number: int, **overrides: Any) -> dict[str, Any]:
    """One post-cutover ledger row, self-consistent by construction.

    ``assertionVersion.id`` is recomputed from the finished row, so a test
    that malforms a binding value still gets past the content-address check
    and binds the branch it is aimed at.
    """

    row: dict[str, Any] = {
        "source_record_id": f"fixture.series.observation_{number}",
        "value": float(number),
        "observed_at": "2026-07-01",
        "period": "2026-06",
        "geography": "US",
        "entity": "national",
        "aggregation": "level",
        "filters": {},
        "domain": "fixture",
        "measure": {
            "concept": "fixture.concept",
            "unit": "percent",
            "source_concept": "FIXTURE",
            "concept_relation": "exact",
            "concept_authority": "fixture",
            "legal_vintage": "2026",
        },
        "source": {
            "source_name": "fixture",
            "source_table": "t1",
            "source_file": "t1.csv",
            "url": "https://example.invalid/t1.csv",
            "vintage": "2026-07",
            "source_sha256": hashlib.sha256(f"source-{number}".encode()).hexdigest(),
        },
        "source_row_keys": ["row", str(number)],
        "source_cell_keys": ["cell", str(number)],
        "retrievedAt": "2026-07-10T20:38:58Z",
        "sourceVintage": "2026-07",
        "ledgerRepoSha": hashlib.sha256(f"repo-{number}".encode()).hexdigest()[:40],
        "responseArchive": {
            "sha256": hashlib.sha256(f"response-{number}".encode()).hexdigest()
        },
    }
    row.update(overrides)
    row["assertionVersion"] = {"id": expected_assertion_version_id(row, GATE_SPEC)}
    return row


def jsonl_line(row: dict[str, Any]) -> str:
    return json.dumps(row, ensure_ascii=False, separators=(",", ":"))


def write_ledger(root: pathlib.Path, rows: list[dict[str, Any]]) -> None:
    path = root / CHAIN_SPEC.state_relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"{jsonl_line(row)}\n" for row in rows),
        encoding="utf-8",
    )


def write_prefix_manifest(root: pathlib.Path, rows: list[dict[str, Any]]) -> None:
    lines = [jsonl_line(row) for row in rows[:PREFIX_LINE_COUNT]]
    manifest = {
        "schemaVersion": GATE_SPEC.prefix_schema_version,
        "prefixLineCount": PREFIX_LINE_COUNT,
        "lineSha256s": [
            hashlib.sha256(line.encode("utf-8")).hexdigest() for line in lines
        ],
        "prefixSha256": hashlib.sha256(
            ("\n".join(lines) + "\n").encode("utf-8")
        ).hexdigest(),
    }
    path = root / CHAIN_SPEC.prefix_relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def git(root: pathlib.Path, *arguments: str, stdin: str | None = None) -> str:
    """Run fixture git commands with ambient user configuration isolated."""

    environment = os.environ.copy()
    environment.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    completed = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
        input=stdin,
    )
    return completed.stdout.strip()


def git_bytes(
    root: pathlib.Path,
    *arguments: str,
    stdin: bytes | None = None,
) -> bytes:
    """Run fixture Git plumbing whose input may contain arbitrary tree bytes."""

    environment = os.environ.copy()
    environment.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    completed = subprocess.run(
        ["git", "-C", os.fspath(root), *arguments],
        check=True,
        capture_output=True,
        env=environment,
        input=stdin,
    )
    return completed.stdout.strip()


def spec_with_release_root(release_root: str) -> AppendGateSpec:
    """The fixture spec with its release directory named some other way.

    Every configured path under the root moves with it, so the layout is the
    fixture's own and the only thing under test is the name — which is what a
    consumer pins in its committed code and what this package hands to git.
    """

    chain = replace(
        CHAIN_SPEC,
        release_root_relative=pathlib.PurePosixPath(release_root),
        manifest_relative=pathlib.PurePosixPath(f"{release_root}/manifests"),
        anchor_relative=pathlib.PurePosixPath(f"{release_root}/anchors"),
    )
    return replace(
        GATE_SPEC,
        chain=chain,
        release_manifest_prefix=f"{release_root}/manifests/",
        genesis_support_files=frozenset({f"{release_root}/README.md"}),
        gate_surface=frozenset({GATE_FILE, f"{release_root}/anchors/**"}),
        data_surface=frozenset({"ledger/**", f"{release_root}/manifests/**"}),
    )


def base_repository(
    tmp_path: pathlib.Path, release_root: str = "releases"
) -> Candidate:
    """A committed base: two ledger rows, a frozen prefix, a release README.

    ``release_root`` names the release directory this tree is built with, for
    the cases that pair it with ``spec_with_release_root``; the default is the
    one ``CHAIN_SPEC`` carries and every other test below takes it.
    """

    root = tmp_path / "candidate"
    root.mkdir()
    rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)]
    write_ledger(root, rows)
    write_prefix_manifest(root, rows)
    releases = root / release_root
    releases.mkdir(parents=True)
    (releases / "README.md").write_text(
        "Release journal for the fixture ledger.\n", encoding="utf-8"
    )
    git(root, "init", "--quiet")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "config", "user.name", "Append Gate Fixture")
    git(root, "add", "-A")
    git(root, "commit", "--quiet", "-m", "base ledger")
    return Candidate(root=root, base=git(root, "rev-parse", "HEAD"))


def append_one_row(candidate: Candidate, **overrides: Any) -> None:
    """Write the ordinary one-row proposal before committing its tree."""

    rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)]
    rows.append(observation_row(BASE_ROW_COUNT + 1, **overrides))
    write_ledger(candidate.root, rows)


def stage(candidate: Candidate) -> None:
    """Stage fixture changes that a later helper commits as one candidate tree."""

    git(candidate.root, "add", "-A")


def add_gate_file(candidate: Candidate) -> None:
    script = candidate.root / GATE_FILE
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("# gate fixture\n", encoding="utf-8")


def commit_candidate(candidate: Candidate, message: str = "candidate tree") -> str:
    """Commit the proposed tree and return the full candidate object ID."""

    git(candidate.root, "add", "-A")
    if git(candidate.root, "status", "--porcelain"):
        git(candidate.root, "commit", "--quiet", "-m", message)
    return git(candidate.root, "rev-parse", "HEAD")


def run_gate(
    candidate: Candidate,
    base_ref: str | None = None,
    spec: AppendGateSpec = GATE_SPEC,
    *,
    commit: str | None = None,
) -> str:
    oid = commit or commit_candidate(candidate)
    return verify_append_gate(
        candidate.root,
        spec=spec,
        base_ref=candidate.base if base_ref is None else base_ref,
        commit=oid,
    )


def run_push_gate(
    candidate: Candidate,
    spec: AppendGateSpec = GATE_SPEC,
    *,
    commit: str | None = None,
) -> str:
    """The push path: no base ref, so only the full-file invariants run.

    ``run_gate`` always names a base, so nothing above exercised the branch
    that skips surface classification, the append-only diff, the base prefix
    anchor, and the release history.
    """

    return verify_append_gate(
        candidate.root,
        spec=spec,
        commit=commit or commit_candidate(candidate),
    )


def test_an_ordinary_append_is_accepted(tmp_path: pathlib.Path) -> None:
    """The fixture's baseline verdict, so every refusal below is the change."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


def test_an_append_with_a_zero_row_frozen_prefix_is_accepted(
    tmp_path: pathlib.Path,
) -> None:
    """An empty frozen prefix keeps the historical checksum of one newline."""

    candidate = base_repository(tmp_path)
    manifest = {
        "schemaVersion": GATE_SPEC.prefix_schema_version,
        "prefixLineCount": 0,
        "lineSha256s": [],
        "prefixSha256": hashlib.sha256(b"\n").hexdigest(),
    }
    (candidate.root / CHAIN_SPEC.prefix_relative).write_text(
        json.dumps(manifest) + "\n", encoding="utf-8"
    )
    candidate = replace(candidate, base=commit_candidate(candidate, "zero-row prefix"))
    append_one_row(candidate)
    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 0, +1 appended vs base"
    )


@pytest.mark.parametrize("unicode_prefix", [False, True])
def test_a_utf8_append_accepts_under_the_c_locale(
    tmp_path: pathlib.Path, unicode_prefix: bool
) -> None:
    """A committed Unicode base has the same verdict with ASCII process text."""

    candidate = base_repository(tmp_path)
    rows = [observation_row(1, domain="caf\u00e9"), observation_row(2)]
    write_ledger(candidate.root, rows)
    write_prefix_manifest(candidate.root, rows)
    # Exercise prefix decoding too: JSON permits unescaped UTF-8 string values.
    if unicode_prefix:
        prefix_path = candidate.root / CHAIN_SPEC.prefix_relative
        prefix = json.loads(prefix_path.read_text(encoding="utf-8"))
        prefix["description"] = "caf\u00e9"
        prefix_path.write_text(json.dumps(prefix, ensure_ascii=False), encoding="utf-8")
    candidate = replace(candidate, base=commit_candidate(candidate, "Unicode base"))
    write_ledger(candidate.root, rows + [observation_row(3)])
    commit = commit_candidate(candidate, "Ordinary Unicode append")
    expected = run_gate(candidate, commit=commit)
    environment = os.environ.copy()
    environment.update(
        LC_ALL="C",
        PYTHONUTF8="0",
        PYTHONCOERCECLOCALE="0",
        PYTHONPATH=os.pathsep.join(
            [
                str(pathlib.Path(append_gate.__file__).resolve().parents[1]),
                str(pathlib.Path(__file__).resolve().parent),
            ]
        ),
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import locale, pathlib, sys; "
            "from test_append_gate import GATE_SPEC; "
            "from receipt.append_gate import verify_append_gate; "
            "assert locale.getpreferredencoding(False).lower() in "
            "{'ascii', 'us-ascii', 'ansi_x3.4-1968'}; "
            "print(verify_append_gate(pathlib.Path(sys.argv[1]), spec=GATE_SPEC, "
            "base_ref=sys.argv[2], commit=sys.argv[3]))",
            str(candidate.root),
            candidate.base,
            commit,
        ],
        capture_output=True,
        env=environment,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")
    assert completed.stdout.decode("utf-8").strip() == expected


@pytest.mark.parametrize("snapshot", ["base", "candidate"])
@pytest.mark.parametrize(
    "relative", [CHAIN_SPEC.state_relative, CHAIN_SPEC.prefix_relative]
)
def test_invalid_utf8_state_refuses_with_its_path(
    tmp_path: pathlib.Path, snapshot: str, relative: pathlib.PurePosixPath
) -> None:
    """Malformed snapshot text refuses consistently, including base-ref reads."""

    candidate = base_repository(tmp_path)
    path = candidate.root / relative
    original = path.read_bytes()
    if snapshot == "base":
        path.write_bytes(original + b"\xff")
        candidate = replace(
            candidate, base=commit_candidate(candidate, "Invalid UTF-8 base")
        )
        path.write_bytes(original)
    append_one_row(candidate)
    if snapshot == "candidate":
        path.write_bytes(path.read_bytes() + b"\xff")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == f"state file is not valid UTF-8: {relative}"


def test_base_ref_requires_full_candidate_oid(tmp_path: pathlib.Path) -> None:
    candidate = base_repository(tmp_path)

    with pytest.raises(AppendError) as refusal:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=candidate.base,
            commit="HEAD",
        )

    assert str(refusal.value) == "base_ref requires a full commit OID"


def test_verdict_names_candidate_and_base_objects(tmp_path: pathlib.Path) -> None:
    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    oid = commit_candidate(candidate, "candidate append")

    verdict = verify_append_gate_verdict(
        candidate.root,
        spec=GATE_SPEC,
        base_ref=candidate.base,
        commit=oid,
    )

    assert verdict.summary == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )
    assert verdict.candidate_commit == oid
    assert verdict.candidate_tree == git(candidate.root, "rev-parse", f"{oid}^{{tree}}")
    assert verdict.base_commit == candidate.base
    assert verdict.base_tree == git(
        candidate.root,
        "rev-parse",
        f"{candidate.base}^{{tree}}",
    )
    assert verdict.object_format == "sha1"
    assert verdict.name_repertoire == GATE_SPEC.chain.name_repertoire


def test_push_verdict_is_bound_to_the_pushed_commit(tmp_path: pathlib.Path) -> None:
    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    pushed = commit_candidate(candidate, "pushed append")
    pushed_tree = git(candidate.root, "rev-parse", f"{pushed}^{{tree}}")

    write_ledger(
        candidate.root,
        [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)],
    )
    later = commit_candidate(candidate, "later head")
    assert later != pushed

    verdict = verify_append_gate_verdict(
        candidate.root,
        spec=GATE_SPEC,
        commit=pushed,
    )

    assert verdict.summary == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1"
    )
    assert verdict.candidate_commit == pushed
    assert verdict.candidate_tree == pushed_tree
    assert verdict.base_commit is None
    assert verdict.base_tree is None


def test_a_gate_only_proposal_cannot_rewrite_the_release_tree(
    tmp_path: pathlib.Path,
) -> None:
    """The gap: a gate match returned OK for everything else in the proposal.

    ``releases/README.md`` is in neither surface, so adding the gate script
    and rewriting the README classified as gate-only and returned before the
    ledger, prefix, and release-history checks ever ran.
    """

    candidate = base_repository(tmp_path)
    add_gate_file(candidate)
    readme = candidate.root / CHAIN_SPEC.release_root_relative / "README.md"
    readme.write_text("Rewritten by a gate-only proposal.\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "gate-only proposal changes unclassified release path(s): "
        "['releases/README.md']"
    )


def test_an_unclassified_change_outside_the_release_tree_is_named(
    tmp_path: pathlib.Path,
) -> None:
    """Outside the release root a gate-only proposal is still accepted — but
    the verdict names what it did not check, so nothing rides along silently.
    """

    candidate = base_repository(tmp_path)
    add_gate_file(candidate)
    (candidate.root / "NOTES.md").write_text("unrelated\n", encoding="utf-8")

    assert run_gate(candidate) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']; "
        "unclassified changes=['NOTES.md']"
    )


def test_a_clean_gate_only_proposal_keeps_its_baseline_verdict(
    tmp_path: pathlib.Path,
) -> None:
    """With nothing unclassified the text is exactly what it always was."""

    candidate = base_repository(tmp_path)
    add_gate_file(candidate)

    assert run_gate(candidate) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']"
    )


def test_transforming_attributes_refuse_before_a_gate_only_verdict(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    add_gate_file(candidate)
    (candidate.root / ".gitattributes").write_text(
        "ledger/** filter=evil\n",
        encoding="utf-8",
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        "transforming attribute filter applies to protected path "
        "ledger/immutable_prefix.json"
    )


def test_state_attributes_are_screened_even_outside_declared_surfaces(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    (candidate.root / ".gitattributes").write_text(
        "ledger/** filter=evil\n",
        encoding="utf-8",
    )
    spec = replace(GATE_SPEC, data_surface=frozenset())

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, spec=spec)

    assert str(refusal.value) == (
        "transforming attribute filter applies to protected path "
        "ledger/immutable_prefix.json"
    )


def test_a_tree_alias_of_the_gate_path_refuses_before_classification(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    alias = candidate.root / "Scripts" / "check_append.py"
    alias.parent.mkdir(parents=True)
    alias.write_text("# alias\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        "index carries an alias of a protected path: Scripts/check_append.py "
        f"(for {GATE_FILE} at scripts)"
    )


def proposal_with_tree_names(
    tmp_path: pathlib.Path,
    directory: str,
    names: tuple[str, ...],
    *,
    gate_only: bool,
    names_in_base: bool = False,
) -> tuple[Candidate, str]:
    """Put exact names in objects even when the fixture host folds siblings."""

    candidate = base_repository(tmp_path)
    blob = git(candidate.root, "hash-object", "-w", "--stdin", stdin="policy\n")
    for name in names:
        git(
            candidate.root,
            "update-index",
            "--add",
            "--cacheinfo",
            f"100644,{blob},{directory}/{name}",
        )
    tree = git(candidate.root, "write-tree")
    base = git(
        candidate.root, "commit-tree", tree, "-p", candidate.base, "-m", "tree names"
    )
    if names_in_base or not gate_only or directory == "ledger":
        candidate = replace(candidate, base=base)
    if gate_only:
        add_gate_file(candidate)
        git(candidate.root, "add", GATE_FILE)
    else:
        append_one_row(candidate)
        git(candidate.root, "add", CHAIN_SPEC.state_relative.as_posix())
    tree = git(candidate.root, "write-tree")
    oid = git(
        candidate.root, "commit-tree", tree, "-p", candidate.base, "-m", "proposal"
    )
    return candidate, oid


@pytest.mark.parametrize("repertoire", ["portable", "posix-bytes"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
@pytest.mark.parametrize("directory", ["releases/policy", "releases/anchors", "ledger"])
def test_protected_tree_siblings_refuse_before_gate_only_success(
    tmp_path: pathlib.Path,
    repertoire: str,
    gate_only: bool,
    directory: str,
) -> None:
    candidate, oid = proposal_with_tree_names(
        tmp_path, directory, ("Foo.txt", "foo.txt"), gate_only=gate_only
    )
    spec = replace(
        GATE_SPEC,
        chain=replace(CHAIN_SPEC, name_repertoire=repertoire),
        gate_surface=GATE_SPEC.gate_surface | {"releases/policy/**"},
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec, commit=oid)

    assert str(refusal.value) == (
        f"tree directory '{directory}' contains names that merge under ASCII "
        "case folding: 'Foo.txt' and 'foo.txt'"
    )


@pytest.mark.parametrize("name", ["bad?.txt", "NUL.txt"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
@pytest.mark.parametrize("directory", ["releases/policy", "ledger"])
def test_portable_tree_components_refuse_before_gate_only_success(
    tmp_path: pathlib.Path,
    name: str,
    gate_only: bool,
    directory: str,
) -> None:
    candidate, oid = proposal_with_tree_names(
        tmp_path, directory, (name,), gate_only=gate_only
    )
    spec = replace(
        GATE_SPEC, gate_surface=GATE_SPEC.gate_surface | {"releases/policy/**"}
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec, commit=oid)

    assert str(refusal.value) == (
        f"tree entry '{directory}/{name}' is not a portable name "
        "(ASCII letters, digits, '.', '_' and '-', not ending in '.', "
        f"not a Win32 device name): {name!r}"
    )


@pytest.mark.parametrize("name", ["bad?.txt", "NUL.txt"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
def test_posix_tree_components_only_require_portability_when_materialized(
    tmp_path: pathlib.Path,
    name: str,
    gate_only: bool,
) -> None:
    candidate, oid = proposal_with_tree_names(
        tmp_path, "releases/policy", (name,), gate_only=gate_only
    )
    spec = replace(
        GATE_SPEC,
        chain=replace(CHAIN_SPEC, name_repertoire="posix-bytes"),
        gate_surface=GATE_SPEC.gate_surface | {"releases/policy/**"},
    )

    if gate_only:
        assert "gate-only proposal" in run_gate(candidate, spec=spec, commit=oid)
    else:
        with pytest.raises(AppendError) as refusal:
            run_gate(candidate, spec=spec, commit=oid)
        assert str(refusal.value) == (
            "tree entry name is not a portable name (ASCII letters, digits, '.', "
            "'_' and '-', not ending in '.', not a Win32 device name) under "
            f"name repertoire 'posix-bytes': {name!r}"
        )


@pytest.mark.parametrize("release_root", ["releases?", "bad?/releases"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
def test_portable_protected_prefix_components_are_screened(
    tmp_path: pathlib.Path, release_root: str, gate_only: bool
) -> None:
    candidate = base_repository(tmp_path, release_root)
    spec = spec_with_release_root(release_root)
    if gate_only:
        add_gate_file(candidate)
    else:
        append_one_row(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)

    component = release_root.split("/")[0]
    assert str(refusal.value) == (
        f"tree entry {component!r} is not a portable name (ASCII letters, digits, "
        "'.', '_' and '-', not ending in '.', not a Win32 device name): "
        f"{component!r}"
    )


@pytest.mark.parametrize("manifest_relative", ["manifest?", "bad?/manifests"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
def test_disjoint_manifest_components_refuse_before_gate_only_success(
    tmp_path: pathlib.Path, manifest_relative: str, gate_only: bool
) -> None:
    candidate = base_repository(tmp_path)
    manifests = candidate.root / manifest_relative
    manifests.mkdir(parents=True)
    (manifests / "policy.txt").write_text("policy\n", encoding="utf-8")
    candidate = replace(candidate, base=commit_candidate(candidate, "manifest policy"))
    spec = replace(
        GATE_SPEC,
        chain=replace(
            CHAIN_SPEC, manifest_relative=pathlib.PurePosixPath(manifest_relative)
        ),
        release_manifest_prefix=f"{manifest_relative}/",
        data_surface=frozenset({"ledger/**", f"{manifest_relative}/**"}),
    )
    if gate_only:
        add_gate_file(candidate)
        changed_path = GATE_FILE
    else:
        append_one_row(candidate)
        changed_path = CHAIN_SPEC.state_relative.as_posix()
    oid = commit_candidate(candidate)
    assert git(candidate.root, "status", "--porcelain") == ""
    assert (
        git(candidate.root, "diff", "--name-only", candidate.base, oid) == changed_path
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec, commit=oid)

    component = manifest_relative.split("/")[0]
    assert str(refusal.value) == (
        f"tree entry {component!r} is not a portable name (ASCII letters, digits, "
        "'.', '_' and '-', not ending in '.', not a Win32 device name): "
        f"{component!r}"
    )
    assert git(candidate.root, "status", "--porcelain") == ""


@pytest.mark.parametrize("repertoire", ["portable", "posix-bytes"])
@pytest.mark.parametrize("gate_only", [True, False], ids=["gate-only", "data"])
@pytest.mark.parametrize("directory", ["manifests", "journal/manifests/nested"])
def test_disjoint_manifest_siblings_refuse_before_gate_only_success(
    tmp_path: pathlib.Path, repertoire: str, gate_only: bool, directory: str
) -> None:
    candidate, oid = proposal_with_tree_names(
        tmp_path,
        directory,
        ("Foo.txt", "foo.txt"),
        gate_only=gate_only,
        names_in_base=True,
    )
    manifest_relative = directory.removesuffix("/nested")
    spec = replace(
        GATE_SPEC,
        chain=replace(
            CHAIN_SPEC,
            manifest_relative=pathlib.PurePosixPath(manifest_relative),
            name_repertoire=repertoire,
        ),
        release_manifest_prefix=f"{manifest_relative}/",
        data_surface=frozenset({"ledger/**", f"{manifest_relative}/**"}),
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec, commit=oid)

    assert str(refusal.value) == (
        f"tree directory '{directory}' contains names that merge under ASCII "
        "case folding: 'Foo.txt' and 'foo.txt'"
    )


@pytest.mark.parametrize(
    "name", ["bad?.txt", "NUL.txt", "smuggled.sigx", "smuggled.tsrx"]
)
@pytest.mark.parametrize("repertoire", ["portable", "posix-bytes"])
def test_disjoint_manifest_listing_applies_the_declared_repertoire(
    tmp_path: pathlib.Path, name: str, repertoire: str
) -> None:
    candidate, oid = proposal_with_tree_names(
        tmp_path, "manifests", (name,), gate_only=True, names_in_base=True
    )
    spec = replace(
        GATE_SPEC,
        chain=replace(
            CHAIN_SPEC,
            manifest_relative=pathlib.PurePosixPath("manifests"),
            name_repertoire=repertoire,
        ),
        release_manifest_prefix="manifests/",
        data_surface=frozenset({"ledger/**", "manifests/**"}),
    )

    if repertoire == "posix-bytes":
        assert "gate-only proposal" in run_gate(candidate, spec=spec, commit=oid)
    else:
        with pytest.raises(AppendError) as refusal:
            run_gate(candidate, spec=spec, commit=oid)
        if name in {"bad?.txt", "NUL.txt"}:
            assert str(refusal.value) == (
                f"tree entry 'manifests/{name}' is not a portable name "
                "(ASCII letters, digits, '.', '_' and '-', not ending in '.', "
                f"not a Win32 device name): {name!r}"
            )
        else:
            assert str(refusal.value) == (
                "release root contains an entry whose short-name alias would carry "
                f"a pinned suffix: manifests/{name}"
            )


@pytest.mark.parametrize("name", ["smuggled.sigx", "smuggled.tsrx"])
@pytest.mark.parametrize("shape", ["blob", "symlink", "tree"])
def test_portable_release_names_screen_short_aliases_for_every_entry_kind(
    tmp_path: pathlib.Path,
    name: str,
    shape: str,
) -> None:
    candidate = base_repository(tmp_path)
    path = candidate.root / CHAIN_SPEC.release_root_relative / name
    if shape == "blob":
        path.write_text("not release evidence\n", encoding="utf-8")
    elif shape == "symlink":
        path.symlink_to(tmp_path / "outside-release-tree")
    else:
        path.mkdir()
        (path / "entry").write_text("keeps the tree entry\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate)

    assert str(refusal.value) == (
        "release root contains an entry whose short-name alias would carry "
        f"a pinned suffix: releases/{name}"
    )


@pytest.mark.parametrize("relative", ["notes.signature", "ledger/notes.tsrx"])
def test_release_suffix_screen_excludes_unrelated_ancestor_siblings(
    tmp_path: pathlib.Path, relative: str,
) -> None:
    """Release suffix recognition does not classify ordinary ancestor siblings."""

    candidate = base_repository(tmp_path)
    (candidate.root / relative).write_text("ordinary text\n", encoding="utf-8")
    candidate = replace(
        candidate, base=commit_candidate(candidate, "unchanged ordinary sibling")
    )
    add_gate_file(candidate)

    assert "gate-only proposal" in run_gate(candidate)


def test_portable_release_short_aliases_are_screened_with_a_base(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    relative = "releases/smuggled.sigx"
    (candidate.root / relative).write_text("not release evidence\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        "release root contains an entry whose short-name alias would carry "
        f"a pinned suffix: {relative}"
    )


@pytest.mark.parametrize("name", ["smuggled.sigx", "smuggled.tsrx"])
def test_posix_bytes_allows_release_names_with_short_aliases(
    tmp_path: pathlib.Path,
    name: str,
) -> None:
    candidate = base_repository(tmp_path)
    (candidate.root / CHAIN_SPEC.release_root_relative / name).write_text(
        "ordinary posix name\n",
        encoding="utf-8",
    )
    spec = replace(
        GATE_SPEC,
        chain=replace(CHAIN_SPEC, name_repertoire="posix-bytes"),
    )

    assert run_push_gate(candidate, spec=spec) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1"
    )


def test_an_unfoldable_tree_name_is_an_append_refusal(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    blob = git(candidate.root, "hash-object", "-w", "--stdin", stdin="bad\n")
    records = git_bytes(candidate.root, "ls-tree", "-z", candidate.base).split(b"\0")
    records = [record for record in records if record]
    records.append(b"100644 blob " + blob.encode("ascii") + b"\tbad-\xff")
    tree = git_bytes(
        candidate.root,
        "mktree",
        "-z",
        stdin=b"\0".join(records) + b"\0",
    ).decode("ascii")
    oid = git(
        candidate.root,
        "commit-tree",
        tree,
        "-p",
        candidate.base,
        "-m",
        "invalid utf8 name",
    )

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, commit=oid)

    assert str(refusal.value) == "tree entry name is not valid UTF-8 for folding"


def test_a_blob_at_a_gate_surface_ancestor_is_a_reader_shape_refusal(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    (candidate.root / "scripts").write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == "tree path ancestor is not a directory: scripts"


def test_state_shape_refuses_before_a_gate_only_verdict(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    add_gate_file(candidate)
    state = candidate.root / CHAIN_SPEC.state_relative
    state.unlink()
    state.symlink_to(candidate.root / CHAIN_SPEC.prefix_relative)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        "state file is a symlink: ledger/official_observations.jsonl"
    )


def moving_base_repository(
    tmp_path: pathlib.Path,
) -> tuple[Candidate, str, str]:
    """A branch on an early commit and a candidate descended from a later one.

    The final candidate is two rows ahead of the early commit and one row ahead
    of the later commit. The later commit also differs in the frozen prefix and
    release tree, so the verdict binds every base consumer to one resolution.
    """

    first = base_repository(tmp_path)
    readme = first.root / CHAIN_SPEC.release_root_relative / "README.md"
    manifest = first.root / CHAIN_SPEC.prefix_relative
    kept_readme, kept_manifest = readme.read_bytes(), manifest.read_bytes()
    rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 2)]
    write_ledger(first.root, rows)
    readme.write_text("Release journal, revised after the base.\n", encoding="utf-8")
    write_prefix_manifest(first.root, [dict(rows[0], value=999.0), *rows[1:]])
    git(first.root, "add", "-A")
    git(
        first.root,
        "commit",
        "--quiet",
        "-m",
        "third row, revised prefix and release tree",
    )
    later = git(first.root, "rev-parse", "HEAD")
    git(first.root, "branch", "moving", first.base)
    readme.write_bytes(kept_readme)
    manifest.write_bytes(kept_manifest)
    rows.append(observation_row(BASE_ROW_COUNT + 2))
    write_ledger(first.root, rows)
    # Put the restored base files and final row into the candidate commit built
    # by ``run_gate``.
    git(first.root, "add", "-A")
    return Candidate(root=first.root, base="moving"), first.base, later


def test_the_success_text_names_the_commit_a_symbolic_base_resolved_to(
    tmp_path: pathlib.Path,
) -> None:
    """A verdict against a movable name must say which commit that name was."""

    moving, first, _later = moving_base_repository(tmp_path)

    assert run_gate(moving) == (
        "thesis-facts append check OK: 4 rows, immutable prefix 1, "
        f"+2 appended vs base moving ({first})"
    )


def test_a_base_named_by_its_own_commit_keeps_the_baseline_text(
    tmp_path: pathlib.Path,
) -> None:
    """A caller who named the OID already named the commit, so that verdict
    text is exactly what it always was."""

    moving, first, _later = moving_base_repository(tmp_path)

    assert run_gate(moving, base_ref=first) == (
        "thesis-facts append check OK: 4 rows, immutable prefix 1, +2 appended vs base"
    )


def test_the_moved_branch_alone_would_change_the_verdict(
    tmp_path: pathlib.Path,
) -> None:
    """The control: the two candidate/base pairs produce different verdicts."""

    moving, _first, later = moving_base_repository(tmp_path)
    git(moving.root, "branch", "-f", "moving", later)

    with pytest.raises(AppendError) as refusal:
        run_gate(moving)
    assert "appended" not in str(refusal.value)


def test_a_branch_that_moves_mid_verdict_is_still_read_at_one_commit(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The gap: the base was resolved by name at the surface check, again at
    the append-only diff and the frozen prefix, and again at the release
    history. Move the branch after the surface check and the run must still
    answer about the commit it started with."""

    moving, first, later = moving_base_repository(tmp_path)
    separate = append_gate.check_surface_separation

    def move_the_branch(
        base: Any, candidate: Any
    ) -> tuple[set[str], set[str], set[str]]:
        classified = separate(base, candidate)
        git(candidate.snapshot.root, "branch", "-f", "moving", later)
        return classified

    monkeypatch.setattr(append_gate, "check_surface_separation", move_the_branch)

    assert run_gate(moving) == (
        "thesis-facts append check OK: 4 rows, immutable prefix 1, "
        f"+2 appended vs base moving ({first})"
    )
    assert git(moving.root, "rev-parse", "moving") == later


def test_the_ledger_cannot_be_made_executable_by_a_proposal(
    tmp_path: pathlib.Path,
) -> None:
    """The gap: the append path compared bytes, never the mode git tracks."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.chmod(ledger.stat().st_mode | 0o111)
    stage(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "state file mode changed relative to base: ledger/official_observations.jsonl"
    )


def test_the_frozen_prefix_cannot_be_made_executable_by_a_proposal(
    tmp_path: pathlib.Path,
) -> None:
    """The manifest is candidate-controlled too, and its fields were the only
    thing anchored to the base."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    prefix = candidate.root / CHAIN_SPEC.prefix_relative
    prefix.chmod(prefix.stat().st_mode | 0o111)
    stage(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "state file mode changed relative to base: ledger/immutable_prefix.json"
    )


def test_a_ledger_executable_at_the_base_may_stay_executable(
    tmp_path: pathlib.Path,
) -> None:
    """The invariant is "keeps the base's category", not "must be 644": a base
    that already recorded 100755 accepts an ordinary append."""

    candidate = base_repository(tmp_path)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.chmod(ledger.stat().st_mode | 0o111)
    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", "executable ledger")
    executable_base = Candidate(
        root=candidate.root, base=git(candidate.root, "rev-parse", "HEAD")
    )
    append_one_row(executable_base)
    ledger.chmod(ledger.stat().st_mode | 0o111)

    assert run_gate(executable_base) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


def test_a_response_archive_digest_that_is_not_a_digest_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """The gap: presence was the whole check, so any truthy value bound the
    row to an archived response that may not exist."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, responseArchive={"sha256": "not-a-sha256"})

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) "
        "responseArchive.sha256 is not a SHA-256 hex digest"
    )


def test_an_uppercase_response_archive_digest_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """One spelling per digest: an upper-case twin of the same bytes would
    compare unequal to every digest this package recomputes."""

    candidate = base_repository(tmp_path)
    append_one_row(
        candidate,
        responseArchive={"sha256": hashlib.sha256(b"response-3").hexdigest().upper()},
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) "
        "responseArchive.sha256 is not a SHA-256 hex digest"
    )


def test_an_abbreviated_ledger_repo_sha_is_refused(tmp_path: pathlib.Path) -> None:
    """An abbreviation names a commit only until the repository grows one
    that shares its prefix."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, ledgerRepoSha="47ca684")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) ledgerRepoSha is "
        "not a full 40-character commit id"
    )


def test_a_symbolic_ledger_repo_sha_is_refused(tmp_path: pathlib.Path) -> None:
    """A symbolic name is truthy and binds nothing: it names whatever the
    repository points it at today."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, ledgerRepoSha="HEAD")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) ledgerRepoSha is "
        "not a full 40-character commit id"
    )


def test_a_retrieved_at_without_a_time_zone_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """A naive timestamp cannot be ordered against a witnessed genTime."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt="2026-07-10T20:38:58")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) retrievedAt is not "
        "a canonical RFC 3339 timestamp (uppercase T and Z or ±HH:MM, no "
        "leap second)"
    )


def test_a_retrieved_at_that_is_not_a_timestamp_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """Prose satisfied presence exactly as well as a timestamp did."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt="yesterday")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) retrievedAt is not "
        "a canonical RFC 3339 timestamp (uppercase T and Z or ±HH:MM, no "
        "leap second)"
    )


def test_a_retrieved_at_naming_an_impossible_day_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """The pattern accepts the shape; the parser is what rejects the day."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt="2026-02-30T00:00:00Z")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) retrievedAt is not "
        "a canonical RFC 3339 timestamp (uppercase T and Z or ±HH:MM, no "
        "leap second)"
    )


def test_a_retrieved_at_with_a_non_utc_offset_is_accepted(
    tmp_path: pathlib.Path,
) -> None:
    """RFC 3339 with a time zone, not UTC-only: the check adds a shape, not a
    policy about which zone a resolver may report from."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt="2026-07-10T20:38:58.5+05:30")

    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


@pytest.mark.parametrize("offset", ["+01:60", "+24:00", "-00:60"])
def test_a_retrieved_at_with_an_overflowing_offset_is_refused(
    tmp_path: pathlib.Path, offset: str
) -> None:
    """The parser normalises ``+01:60`` to ``+02:00`` rather than refusing it,
    so the offset's hour and minute are bounded in the pattern (peer review)."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt=f"2026-07-10T20:38:58{offset}")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) retrievedAt is not "
        "a canonical RFC 3339 timestamp (uppercase T and Z or ±HH:MM, no "
        "leap second)"
    )


def test_a_group_execute_bit_alone_is_not_a_mode_change(
    tmp_path: pathlib.Path,
) -> None:
    """Git keys the executable category on the owner bit, so 0655 is 100644
    to git and an ordinary append with it is not a mode change."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.chmod(0o655)

    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


def test_dropping_the_owner_execute_bit_is_a_mode_change_whatever_others_keep(
    tmp_path: pathlib.Path,
) -> None:
    """The case the any-bit test missed: 100755 at the base, 0655 in the
    candidate, which git records as 100644 (peer review)."""

    candidate = base_repository(tmp_path)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.chmod(ledger.stat().st_mode | 0o111)
    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", "executable ledger")
    executable_base = Candidate(
        root=candidate.root, base=git(candidate.root, "rev-parse", "HEAD")
    )
    append_one_row(executable_base)
    ledger.chmod(0o655)
    stage(executable_base)

    with pytest.raises(AppendError) as refusal:
        run_gate(executable_base)
    assert str(refusal.value) == (
        "state file mode changed relative to base: ledger/official_observations.jsonl"
    )


def test_a_gate_only_verdict_names_the_commit_a_symbolic_base_resolved_to(
    tmp_path: pathlib.Path,
) -> None:
    """The gate-only acceptance returned before the resolved-base suffix was
    built, so against a movable name it named no snapshot (peer review)."""

    candidate = base_repository(tmp_path)
    git(candidate.root, "branch", "base-symbol", candidate.base)
    add_gate_file(candidate)

    assert run_gate(candidate, base_ref="base-symbol") == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']; base base-symbol "
        f"({candidate.base})"
    )


def test_an_existing_row_refusal_wins_over_a_binding_shape_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """A row that both duplicates a record without superseding it and carries
    a symbolic ledgerRepoSha gets the refusal that existed before this branch:
    the shape checks run last in the row (peer review)."""

    candidate = base_repository(tmp_path)
    append_one_row(
        candidate,
        source_record_id="fixture.series.observation_2",
        value=999.0,
        ledgerRepoSha="HEAD",
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "line 3 duplicates fixture.series.observation_2 (line 2) without "
        "superseding an assertion version — corrections must be explicit"
    )


def test_an_existing_row_refusal_wins_over_the_mode_check(
    tmp_path: pathlib.Path,
) -> None:
    """Pins the order the mode check runs in: a proposal that both flips the
    ledger's mode and appends a row lacking retrievedAt gets the row refusal,
    which existed before the mode check did (peer review asked for this)."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt=None)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.chmod(ledger.stat().st_mode | 0o100)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) lacks retrievedAt"
    )


def test_a_release_file_with_a_group_execute_bit_alone_keeps_its_category(
    tmp_path: pathlib.Path,
) -> None:
    """The release-file comparison keys on the owner bit like the state check:
    0655 is 100644 to git, so a 100644 base accepts it."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    readme = candidate.root / CHAIN_SPEC.release_root_relative / "README.md"
    readme.chmod(0o655)

    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


def test_dropping_a_release_files_owner_execute_bit_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """100755 at the base, 0655 in the candidate: a mode change the any-bit
    test in the release-file comparison missed (peer review, round two)."""

    candidate = base_repository(tmp_path)
    readme = candidate.root / CHAIN_SPEC.release_root_relative / "README.md"
    readme.chmod(readme.stat().st_mode | 0o111)
    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", "executable readme")
    executable_base = Candidate(
        root=candidate.root, base=git(candidate.root, "rev-parse", "HEAD")
    )
    append_one_row(executable_base)
    readme.chmod(0o655)
    stage(executable_base)

    with pytest.raises(AppendError) as refusal:
        run_gate(executable_base)
    assert str(refusal.value) == (
        f"existing release file mode changed relative to {executable_base.base}: "
        "releases/README.md (100755 -> 100644)"
    )


def test_deleting_a_release_file_keeps_the_history_refusal(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    readme = candidate.root / CHAIN_SPEC.release_root_relative / "README.md"
    readme.unlink()

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        f"existing release file was deleted relative to {candidate.base}: "
        "releases/README.md"
    )


def test_a_pre_existing_release_refusal_wins_over_a_binding_shape_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """A proposal that both rewrites a base release file and carries a
    symbolic ledgerRepoSha gets the release-history refusal, which existed
    before the shape checks did: they run after the release checks (peer
    review, round two)."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, ledgerRepoSha="HEAD")
    readme = candidate.root / CHAIN_SPEC.release_root_relative / "README.md"
    readme.write_text("rewritten\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert "ledgerRepoSha" not in str(refusal.value)
    assert "releases/README.md" in str(refusal.value)


@pytest.mark.parametrize(
    "value",
    ["2026-07-10t20:38:58Z", "2026-07-10T20:38:58z", "2016-12-31T23:59:60Z"],
    ids=["lowercase-t", "lowercase-z", "leap-second"],
)
def test_forms_the_rfc_permits_but_the_profile_does_not_are_refused(
    tmp_path: pathlib.Path, value: str
) -> None:
    """The validator is a stated profile, narrower than RFC 3339: uppercase T
    and Z, ±HH:MM, no leap second (peer review, round three)."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, retrievedAt=value)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == (
        "appended line 3 (fixture.series.observation_3) retrievedAt is not "
        "a canonical RFC 3339 timestamp (uppercase T and Z or ±HH:MM, no "
        "leap second)"
    )


def test_a_replacement_object_cannot_change_what_the_base_commit_reads_as(
    tmp_path: pathlib.Path,
) -> None:
    """The snapshot reader disables replacement refs for every object read."""

    moving, first, later = moving_base_repository(tmp_path)
    git(moving.root, "replace", first, later)
    # The replacement is live for an ordinary read: the base OID now shows the
    # later commit's three-row ledger.
    replaced = git(
        moving.root,
        "show",
        f"{first}:{CHAIN_SPEC.state_relative.as_posix()}",
    )
    assert len(replaced.splitlines()) == BASE_ROW_COUNT + 1

    assert run_gate(moving) == (
        "thesis-facts append check OK: 4 rows, immutable prefix 1, "
        f"+2 appended vs base moving ({first})"
    )


def test_the_push_path_accepts_an_ordinary_tree(tmp_path: pathlib.Path) -> None:
    """The baseline for F1, so the refusals below are the change: with no base
    ref the verdict carries neither an append count nor a release, and this
    branch of verify_append_gate had no test at all before."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)

    assert run_push_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1"
    )


def test_an_invalid_base_ref_keeps_its_legacy_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """The snapshot selection keeps the append gate's public diagnostic."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, base_ref="refs/heads/does-not-exist")
    assert str(refusal.value) == (
        "git rev-parse --verify --end-of-options "
        "refs/heads/does-not-exist^{commit} failed: "
        "fatal: Needed a single revision"
    )


def test_a_non_ancestor_base_names_the_explicit_candidate(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    candidate_oid = commit_candidate(candidate)
    tree_oid = git(candidate.root, "rev-parse", f"{candidate.base}^{{tree}}")
    disconnected = git(
        candidate.root,
        "commit-tree",
        tree_oid,
        "-m",
        "disconnected base",
    )

    with pytest.raises(AppendError) as refusal:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=disconnected,
            commit=candidate_oid,
        )

    assert str(refusal.value) == (
        f"base commit {disconnected} is not an ancestor of "
        f"candidate commit {candidate_oid}"
    )


def test_the_push_path_hands_the_release_verification_its_snapshots(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Binds R5-F1 at the gate: the release verification is given the bytes.

    ``check_release_chain_without_base`` used to let ``verify_release_chain``
    open the ledger and the frozen prefix by name, a second read of each file
    inside one verdict. It now passes the snapshots this run took, keyed by
    their relative POSIX paths. The fixture carries no chain, so the call is
    made directly with the manifest directory stubbed non-empty; what is
    asserted is the mapping the gate hands down.
    """

    candidate = base_repository(tmp_path)
    manifests = candidate.root / CHAIN_SPEC.manifest_relative
    manifests.mkdir(parents=True)
    (manifests / "0000-0000000000000000.json").write_text("{}\n", encoding="utf-8")
    captured: dict[str, Any] = {}

    def capture(root: pathlib.Path, **keywords: Any) -> None:
        captured.update(keywords)
        raise ReleaseChainError("stop before verifying anything")

    monkeypatch.setattr(append_gate, "verify_release_chain", capture)

    oid = commit_candidate(candidate, "initialized push tree")
    with TreeSnapshot.select(candidate.root, oid) as snapshot:
        tree = append_gate._CandidateTree(
            snapshot=snapshot,
            spec=GATE_SPEC,
            ledger_relative=CHAIN_SPEC.state_relative.as_posix(),
            prefix_relative=CHAIN_SPEC.prefix_relative.as_posix(),
        )
        with pytest.raises(AppendError):
            append_gate.check_release_chain_without_base(
                candidate=tree,
                ledger_bytes=b"ledger snapshot",
                prefix_bytes=b"prefix snapshot",
                anchor_dir=tmp_path,
                enforce_production_pins=False,
            )
    assert captured["state_bytes"] == {
        "ledger/official_observations.jsonl": b"ledger snapshot",
        "ledger/immutable_prefix.json": b"prefix snapshot",
    }


def test_a_gitlink_over_the_ledger_directory_is_refused(
    tmp_path: pathlib.Path,
) -> None:
    """A 160000 ancestor cannot contain this commit's state blobs."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    for relative in (CHAIN_SPEC.state_relative, CHAIN_SPEC.prefix_relative):
        git(candidate.root, "rm", "--cached", "--quiet", "--", relative.as_posix())
    git(
        candidate.root,
        "update-index",
        "--add",
        "--cacheinfo",
        f"160000,{candidate.base},ledger",
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == "tree path ancestor is not a directory: ledger"


def commit_release_gitlink(candidate: Candidate) -> str:
    """Commit a 160000 entry under the protected release tree."""

    git(candidate.root, "add", "-A")
    git(
        candidate.root,
        "update-index",
        "--add",
        "--cacheinfo",
        f"160000,{candidate.base},releases/vendor",
    )
    git(candidate.root, "commit", "--quiet", "-m", "release gitlink")
    return git(candidate.root, "rev-parse", "HEAD")


def test_a_gitlink_under_the_release_root_is_refused_against_a_base(
    tmp_path: pathlib.Path,
) -> None:
    """A candidate release gitlink is a non-regular committed entry."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    oid = commit_release_gitlink(candidate)
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, commit=oid)
    assert str(refusal.value) == "release path is not regular: releases/vendor"


def test_a_gitlink_under_the_release_root_is_refused_on_the_push_path(
    tmp_path: pathlib.Path,
) -> None:
    """R5-F4 on the push path, which runs none of the base-tree comparisons
    and, with no chain to verify, returned before looking at the release root
    at all. The scan runs there ahead of that early return."""

    candidate = base_repository(tmp_path)
    oid = commit_release_gitlink(candidate)

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, commit=oid)
    assert str(refusal.value) == "release path is not regular: releases/vendor"


def replace_release_root_with_a_tracked_file(candidate: Candidate) -> None:
    """Prepare a candidate blob where the release-root tree stood."""

    releases = candidate.root / CHAIN_SPEC.release_root_relative
    shutil.rmtree(releases)
    releases.write_text("releases is a file now.\n", encoding="utf-8")
    git(candidate.root, "add", "-A")


def test_the_push_path_refuses_a_tracked_file_standing_for_the_release_root(
    tmp_path: pathlib.Path,
) -> None:
    """A blob cannot be the tree ancestor of the configured manifest path."""

    candidate = base_repository(tmp_path)
    replace_release_root_with_a_tracked_file(candidate)
    # The manifest directory really is unreachable, which is what made this
    # an acceptance rather than a refusal.
    assert not (candidate.root / CHAIN_SPEC.manifest_relative).is_dir()

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate)
    assert str(refusal.value) == "tree path ancestor is not a directory: releases"


def test_a_tracked_file_standing_for_the_release_root_is_refused_with_a_base(
    tmp_path: pathlib.Path,
) -> None:
    """Reader shape preflight precedes release-history comparisons."""

    candidate = base_repository(tmp_path)
    replace_release_root_with_a_tracked_file(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == "tree path ancestor is not a directory: releases"


def commit_all(candidate: Candidate, message: str) -> Candidate:
    """Commit all fixture changes and use that commit as the next base."""

    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", message)
    return replace(candidate, base=git(candidate.root, "rev-parse", "HEAD"))


MAGIC_STATE_PATH = ":odd/official_observations.jsonl"


def test_a_release_root_beginning_with_a_colon_is_enumerated_at_the_base(
    tmp_path: pathlib.Path,
) -> None:
    """Tree lookup treats a leading colon as a literal path byte."""

    spec = spec_with_release_root(":releases")
    spec = replace(spec, chain=replace(spec.chain, name_repertoire="posix-bytes"))
    candidate = base_repository(tmp_path, ":releases")
    append_one_row(candidate)
    readme = candidate.root / ":releases" / "README.md"
    readme.write_text("Rewritten by a data proposal.\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == (
        f"existing release file bytes changed relative to {candidate.base}: "
        ":releases/README.md"
    )


def a_nested_base_with_no_release_tree(tmp_path: pathlib.Path) -> Candidate:
    """A base configured for ``data/releases`` with nothing at ``data`` yet.

    The release tree arrives later, which is the tree the ancestor cases below
    are about: with nothing tracked under ``data``, a proposal that puts a
    file or a link there is a change at a single path, and no deleted release
    file gives the confinement something to refuse for another reason.
    """

    candidate = base_repository(tmp_path, "data/releases")
    shutil.rmtree(candidate.root / "data")
    return commit_all(candidate, "a base with no release tree")


def test_a_file_standing_where_a_nested_release_root_lives_is_not_gate_only(
    tmp_path: pathlib.Path,
) -> None:
    """A changed ancestor of a nested release root is on its surface."""

    spec = spec_with_release_root("data/releases")
    candidate = a_nested_base_with_no_release_tree(tmp_path)
    add_gate_file(candidate)
    (candidate.root / "data").write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == "tree path ancestor is not a directory: data"


def test_an_untouched_nested_release_root_still_returns_gate_only(
    tmp_path: pathlib.Path,
) -> None:
    """A valid untouched nested release tree preserves gate-only success."""

    spec = spec_with_release_root("data/releases")
    candidate = base_repository(tmp_path, "data/releases")
    add_gate_file(candidate)

    assert run_gate(candidate, spec=spec) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']"
    )


@pytest.mark.parametrize("spelling", [".", ""], ids=["dot", "empty"])
@pytest.mark.parametrize(
    "field",
    ["release_root_relative", "manifest_relative", "anchor_relative"],
    ids=["release-root", "manifest", "anchor"],
)
def test_a_release_path_spelled_as_the_candidate_root_is_refused(
    tmp_path: pathlib.Path, field: str, spelling: str
) -> None:
    """A zero-component value cannot identify a release subtree."""

    # ``ChainSpec`` refuses both spellings at construction (spec validation,
    # #41), so no gate ever meets such a spec through the public constructor.
    with pytest.raises(ReleaseChainError) as constructed:
        replace(CHAIN_SPEC, **{field: pathlib.PurePosixPath(spelling)})
    assert str(constructed.value) == (
        f"ChainSpec {field} must be a relative path naming at least one "
        f"component, with no '..': {pathlib.PurePosixPath(spelling).as_posix()!r}"
    )

    # The gate's own entry check stays, in its own words, for a spec that did
    # not come through ``ChainSpec.__post_init__``: it is asked of the chain
    # the gate is handed, whatever built it.
    label = {
        "release_root_relative": "release root",
        "manifest_relative": "release manifest path",
        "anchor_relative": "release anchor path",
    }[field]
    fields = {
        name: getattr(CHAIN_SPEC, name)
        for name in ("release_root_relative", "manifest_relative", "anchor_relative")
    }
    fields[field] = pathlib.PurePosixPath(spelling)
    bypassed = SimpleNamespace(chain=SimpleNamespace(**fields))
    with pytest.raises(AppendError) as refusal:
        _assert_release_paths_are_subdirectories(bypassed)  # type: ignore[arg-type]
    assert str(refusal.value) == (
        f"{label} must be a subdirectory of the candidate root"
    )


def test_an_ordinary_spec_names_a_subdirectory_for_every_release_path(
    tmp_path: pathlib.Path,
) -> None:
    """S4R4-F8's other side: the check is about a path with no components, and
    every spec in this repository — and every consumer's — names a
    subdirectory for all three. The fixture's own is accepted exactly as
    before."""

    for relative in (
        CHAIN_SPEC.release_root_relative,
        CHAIN_SPEC.manifest_relative,
        CHAIN_SPEC.anchor_relative,
    ):
        assert relative.parts

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )


@pytest.mark.parametrize("value", [None, "", b"t", 1])
def test_a_prefix_schema_pin_that_names_no_schema_refuses_at_construction(
    value: object,
) -> None:
    """Under a ``None`` pin, a prefix manifest with no ``schemaVersion``
    passed the schema check, and under an empty pin, one with an empty
    ``schemaVersion`` did."""

    with pytest.raises(AppendError) as refusal:
        replace(GATE_SPEC, prefix_schema_version=value)
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


class _SubclassPin(str):
    """A ``str`` subclass, which an exact type check refuses and
    ``isinstance`` would not."""


class _EnumPin(str, enum.Enum):
    """A ``str`` enumeration: each member is a ``str`` instance that equals
    its value."""

    PREFIX = GATE_SPEC.prefix_schema_version


# Each equals the fixture's own pin, so the fixture's prefix manifest is one
# it would match.
STR_SUBCLASS_PINS = [
    pytest.param(_SubclassPin(GATE_SPEC.prefix_schema_version), id="subclass"),
    pytest.param(_EnumPin.PREFIX, id="enum"),
]
NOT_EXACTLY_A_STRING_PINS = [
    pytest.param(b"t", id="bytes"),
    pytest.param(1, id="integer"),
    *STR_SUBCLASS_PINS,
]
# Every kind of pin the constructor refuses.
PINS_THE_CONSTRUCTOR_REFUSES = [
    pytest.param(None, id="none"),
    pytest.param("", id="empty"),
    *NOT_EXACTLY_A_STRING_PINS,
]


@pytest.mark.parametrize("value", STR_SUBCLASS_PINS)
def test_a_prefix_schema_pin_of_a_str_subclass_refuses_at_construction(
    value: str,
) -> None:
    """The pin's type is ``str`` itself, as ``ChainSpec.schema_version``'s
    is: the schema check is an equality, and a subclass can define its own.
    Each pin here is a ``str`` instance equal to the fixture's own."""

    assert isinstance(value, str)
    assert value == GATE_SPEC.prefix_schema_version
    with pytest.raises(AppendError) as refusal:
        replace(GATE_SPEC, prefix_schema_version=value)
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


def spec_that_skipped_the_constructor(route: str, value: object) -> AppendGateSpec:
    """The fixture spec with ``value`` as its prefix schema pin, built
    without ``AppendGateSpec.__post_init__``: a constructed spec changed
    afterwards, or a duck-typed object with the same fields."""

    if route == "setattr":
        spec = replace(GATE_SPEC)
        object.__setattr__(spec, "prefix_schema_version", value)
        return spec
    return SimpleNamespace(  # type: ignore[return-value]
        **{**vars(GATE_SPEC), "prefix_schema_version": value}
    )


@pytest.mark.parametrize("value", [None, ""], ids=["none", "empty"])
@pytest.mark.parametrize("route", ["setattr", "namespace"])
def test_the_gate_entry_refuses_a_prefix_schema_pin_that_names_no_schema(
    tmp_path: pathlib.Path, route: str, value: object
) -> None:
    """A spec that did not come through ``AppendGateSpec.__post_init__``
    meets the same refusal at the gate's entry. The candidate's prefix
    manifest is one the pin would match: no ``schemaVersion`` under a
    ``None`` pin, an empty one under an empty pin."""

    candidate = base_repository(tmp_path)
    manifest_path = candidate.root / CHAIN_SPEC.prefix_relative
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if value is None:
        del manifest["schemaVersion"]
    else:
        manifest["schemaVersion"] = value
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    append_one_row(candidate)

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, spec_that_skipped_the_constructor(route, value))
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


@pytest.mark.parametrize("value", NOT_EXACTLY_A_STRING_PINS)
@pytest.mark.parametrize("route", ["setattr", "namespace"])
def test_the_gate_entry_refuses_a_prefix_schema_pin_that_is_not_exactly_a_string(
    tmp_path: pathlib.Path, route: str, value: object
) -> None:
    """The entry check asks for the constructor's exact type as well as a
    non-empty value. The candidate's prefix manifest is one an integer or
    ``str``-subclass pin would match: ``schemaVersion`` ``1`` under the pin
    ``1``, the fixture's own under a pin equal to it. No JSON
    ``schemaVersion`` equals a bytes pin, so that case holds which refusal
    the gate makes."""

    candidate = base_repository(tmp_path)
    if type(value) is int:
        manifest_path = candidate.root / CHAIN_SPEC.prefix_relative
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["schemaVersion"] = value
        manifest_path.write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
    append_one_row(candidate)

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, spec_that_skipped_the_constructor(route, value))
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


@pytest.mark.parametrize("value", PINS_THE_CONSTRUCTOR_REFUSES)
@pytest.mark.parametrize("route", ["setattr", "namespace"])
@pytest.mark.parametrize(
    "gate",
    [pytest.param(run_push_gate, id="push"), pytest.param(run_gate, id="base")],
)
def test_the_gate_entry_refuses_a_prefix_schema_pin_before_it_reads_the_candidate(
    tmp_path: pathlib.Path, gate: Callable[..., str], route: str, value: object
) -> None:
    """The entry check comes before the gate selects the candidate commit,
    so it reports a spec's fault whatever the candidate holds, on the push
    path and against a base. The commit named here does not exist: under
    the fixture's own pin the gate refuses that it cannot resolve it, and
    under a pin the constructor refuses, the pin's refusal comes first.
    Where the gate goes on to ``check_prefix``, that call makes the same
    refusal later, but a gate-only proposal against a base returns before
    it. This test and the gate-only test below hold the entry's own check."""

    candidate = base_repository(tmp_path)
    absent = hashlib.sha1(b"a commit this repository does not hold").hexdigest()

    with pytest.raises(AppendError) as unresolved:
        gate(candidate, commit=absent)
    assert str(unresolved.value) == f"cannot resolve commit '{absent}'"

    with pytest.raises(AppendError) as refusal:
        gate(
            candidate,
            spec=spec_that_skipped_the_constructor(route, value),
            commit=absent,
        )
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


@pytest.mark.parametrize("value", PINS_THE_CONSTRUCTOR_REFUSES)
@pytest.mark.parametrize("route", ["setattr", "namespace"])
def test_the_gate_entry_refuses_a_prefix_schema_pin_on_a_gate_only_proposal(
    tmp_path: pathlib.Path, route: str, value: object
) -> None:
    """Against a base, a proposal that changes only the gate surface gets
    its verdict before the gate reads the ledger or the prefix manifest.
    ``check_prefix`` never runs for that proposal, so the entry's check is
    the only one that refuses its spec's pin. A spec built by the same
    route with the fixture's own pin keeps the gate-only verdict."""

    candidate = base_repository(tmp_path)
    add_gate_file(candidate)
    oid = commit_candidate(candidate)

    accepted = spec_that_skipped_the_constructor(
        route, GATE_SPEC.prefix_schema_version
    )
    assert run_gate(candidate, spec=accepted, commit=oid) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']"
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(
            candidate,
            spec=spec_that_skipped_the_constructor(route, value),
            commit=oid,
        )
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


@pytest.mark.parametrize("value", PINS_THE_CONSTRUCTOR_REFUSES)
@pytest.mark.parametrize("route", ["setattr", "namespace"])
def test_check_prefix_refuses_a_prefix_schema_pin_that_names_no_schema(
    route: str, value: object
) -> None:
    """A caller can reach ``check_prefix`` without the gate, so it makes
    the refusal itself before it compares, and asks for the constructor's
    exact type. The manifest is a zero-row prefix that passes every other
    check and that the pin would match: no ``schemaVersion`` under a
    ``None`` pin, an empty one under an empty pin, ``1`` under the pin
    ``1``, and the fixture's own under a ``str``-subclass pin equal to it.
    No JSON ``schemaVersion`` equals a bytes pin, so that case, beside the
    fixture's own, holds which refusal ``check_prefix`` makes."""

    manifest: dict[str, Any] = {
        "prefixLineCount": 0,
        "lineSha256s": [],
        "prefixSha256": hashlib.sha256(b"\n").hexdigest(),
    }
    if type(value) in (int, str):
        manifest["schemaVersion"] = value
    elif value is not None:
        manifest["schemaVersion"] = GATE_SPEC.prefix_schema_version
    candidate = SimpleNamespace(spec=spec_that_skipped_the_constructor(route, value))

    with pytest.raises(AppendError) as refusal:
        append_gate.check_prefix([], json.dumps(manifest), candidate)
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


@pytest.mark.parametrize("route", ["setattr", "namespace"])
def test_check_prefix_refuses_a_prefix_schema_pin_before_it_reads_the_manifest(
    route: str,
) -> None:
    """The pin is the caller's own configuration, so ``check_prefix`` refuses
    it before it reads the candidate's manifest. Text that is not JSON,
    which the fixture's own pin refuses by that name, meets the pin's
    refusal under one that names no schema."""

    with pytest.raises(AppendError, match="^prefix manifest is not valid JSON: "):
        append_gate.check_prefix([], "{", SimpleNamespace(spec=GATE_SPEC))

    candidate = SimpleNamespace(spec=spec_that_skipped_the_constructor(route, None))
    with pytest.raises(AppendError) as refusal:
        append_gate.check_prefix([], "{", candidate)
    assert str(refusal.value) == (
        "AppendGateSpec prefix_schema_version must be a string and non-empty"
    )


# The public gate retains the existing refusal for redirecting Git variables
# present at entry. Separate invariance cases inject them after that guard and
# bind the snapshot reader's own scrubbed child environment.
def redirecting_refusal(name: str) -> str:
    return f"{name} is set in the environment and would redirect git reads; unset it"


@pytest.mark.parametrize("name", release_chain.REDIRECTING_GIT_ENVIRONMENT)
@pytest.mark.parametrize("with_base", [False, True], ids=["push", "base-ref"])
def test_a_redirecting_git_variable_refuses_the_whole_verdict(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    with_base: bool,
) -> None:
    """#45's cheap half, once per variable and on both paths.

    The proposal is the ordinary accepted append, so nothing but the
    environment distinguishes these runs from the baseline verdict — the
    refusal is the environment's and not the tree's.
    """

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    oid = commit_candidate(candidate, "redirecting environment fixture")
    monkeypatch.setenv(name, str(tmp_path / "elsewhere"))

    with pytest.raises(AppendError) as refusal:
        (
            run_gate(candidate, commit=oid)
            if with_base
            else run_push_gate(candidate, commit=oid)
        )
    assert str(refusal.value) == redirecting_refusal(name)


def test_the_five_redirecting_variables_are_the_ones_named(
    tmp_path: pathlib.Path,
) -> None:
    """The list itself, so a name cannot be dropped from it unnoticed."""

    assert release_chain.REDIRECTING_GIT_ENVIRONMENT == (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    )


def test_a_redirecting_variable_is_refused_before_any_git_command_runs(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """And it is the first thing asked: before the root is opened at all.

    The root here does not exist, which is its own refusal one line further
    down (#46), and git is replaced with a raise. The environment's sentence
    is what arrives, so the order is the stated one: the process first, then
    the tree.
    """

    def refuse_to_run(*arguments: Any, **keywords: Any) -> Any:
        raise RuntimeError("a git command ran before the environment was refused")

    monkeypatch.setattr(subprocess, "run", refuse_to_run)
    monkeypatch.setattr(subprocess, "check_output", refuse_to_run)
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere.git"))

    with pytest.raises(AppendError) as refusal:
        verify_append_gate(tmp_path / "no-such-tree", spec=GATE_SPEC)
    assert str(refusal.value) == redirecting_refusal("GIT_DIR")


def test_the_redirecting_refusal_names_the_first_variable_set(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With several set, one sentence: the first in the module's own order.

    The instruction is the same for each, so a caller with two set fixes one,
    asks again, and is told about the other.
    """

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    oid = commit_candidate(candidate, "redirecting environment fixture")
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "foreign.index"))
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(tmp_path / "foreign-objects"))

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, commit=oid)
    assert str(refusal.value) == redirecting_refusal("GIT_INDEX_FILE")

    monkeypatch.delenv("GIT_INDEX_FILE")
    with pytest.raises(AppendError) as second:
        run_push_gate(candidate, commit=oid)
    assert str(second.value) == redirecting_refusal("GIT_OBJECT_DIRECTORY")


# The retained #46 public refusal covers both an absent root and a regular file
# where the repository top level was expected.
MISSING_ROOT_REFUSAL = "candidate repository is missing or not a git repository: "


@pytest.mark.parametrize("with_base", [False, True], ids=["push", "base-ref"])
def test_a_root_that_is_not_there_refuses_as_the_gate_rather_than_the_os(
    tmp_path: pathlib.Path, with_base: bool
) -> None:
    """#46, the absent root: an ``AppendError`` naming what the caller named.

    Measured with the refusal removed, on both paths: ``FileNotFoundError:
    [Errno 2] No such file or directory: '<root>'`` — the OS's exception, the
    OS's message, and the resolved path rather than the one asked about.
    """

    candidate = base_repository(tmp_path)
    missing = replace(candidate, root=tmp_path / "no-such-tree")

    with pytest.raises(AppendError) as refusal:
        (
            run_gate(missing, commit=candidate.base)
            if with_base
            else run_push_gate(missing, commit=candidate.base)
        )

    assert str(refusal.value) == MISSING_ROOT_REFUSAL + str(missing.root)


@pytest.mark.parametrize("with_base", [False, True], ids=["push", "base-ref"])
def test_a_regular_file_named_as_the_root_refuses_in_the_same_words(
    tmp_path: pathlib.Path, with_base: bool
) -> None:
    """#46's other half: a root that exists and is not a directory.

    ``O_DIRECTORY`` is what makes this an error rather than an open of the
    file, and it arrives as ``ENOTDIR`` rather than ``ENOENT``. One sentence
    covers both, because the fact it states is the same one: there is no
    candidate tree at this name for the gate to answer about.
    """

    candidate = base_repository(tmp_path)
    file_root = tmp_path / "not-a-tree"
    file_root.write_text("this is a file, not a repository\n", encoding="utf-8")
    named = replace(candidate, root=file_root)

    with pytest.raises(AppendError) as refusal:
        (
            run_gate(named, commit=candidate.base)
            if with_base
            else run_push_gate(named, commit=candidate.base)
        )

    assert str(refusal.value) == MISSING_ROOT_REFUSAL + str(file_root)


def test_a_root_reached_through_a_regular_file_refuses_in_the_same_words(
    tmp_path: pathlib.Path,
) -> None:
    """And a root whose *component* is a file, which is the same ``ENOTDIR``.

    ``pathlib.Path.resolve`` does not raise for a path that does not resolve,
    so this arrives at the open exactly as the two above do rather than being
    caught earlier by something else.
    """

    candidate = base_repository(tmp_path)
    blocker = tmp_path / "blocker"
    blocker.write_text(
        "a file standing where a directory was asked for\n", encoding="utf-8"
    )
    through = replace(candidate, root=blocker / "inside")

    with pytest.raises(AppendError) as refusal:
        run_push_gate(through, commit=candidate.base)

    assert str(refusal.value) == MISSING_ROOT_REFUSAL + str(through.root)


def test_an_ordinary_root_is_unaffected_by_the_missing_root_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """The refusal's negative side: a repository top level still verifies."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    assert run_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, +1 appended vs base"
    )
    assert run_push_gate(candidate) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1"
    )


def test_the_chain_inside_the_selected_tree_is_what_the_verdict_reads(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """The selected tree's manifest is checked against its selected state."""

    candidate = base_repository(tmp_path)
    shutil.rmtree(candidate.root / "releases")
    candidate = commit_all(candidate, "a base with no release tree")
    anchors = tmp_path / "anchors"
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    write_release_chain(
        candidate.root / CHAIN_SPEC.manifest_relative,
        anchors,
        witnesses=witnesses,
        ledger_bytes=ledger_bytes + b"a row this ledger does not carry\n",
        prefix_bytes=prefix_bytes,
    )

    with pytest.raises(AppendError) as refusal:
        run_push_gate_with_anchors(candidate, anchors)
    assert str(refusal.value) == (
        "release 0 lineCount 3 exceeds working-tree line count 2"
    )


def spec_with_nested_manifests(release_root: str = "releases") -> AppendGateSpec:
    """The fixture spec with its manifest directory one component deeper.

    ``releases/journal/manifests`` is a layout a ``ChainSpec`` permits and the
    pinned consumer does not use. It exercises configured-path ancestors below
    the release root.
    """

    chain = replace(
        CHAIN_SPEC,
        release_root_relative=pathlib.PurePosixPath(release_root),
        manifest_relative=pathlib.PurePosixPath(f"{release_root}/journal/manifests"),
        anchor_relative=pathlib.PurePosixPath(f"{release_root}/anchors"),
    )
    return replace(
        GATE_SPEC,
        chain=chain,
        release_manifest_prefix=f"{release_root}/journal/manifests/",
        genesis_support_files=frozenset({f"{release_root}/README.md"}),
        gate_surface=frozenset({GATE_FILE, f"{release_root}/anchors/**"}),
        data_surface=frozenset({"ledger/**", f"{release_root}/journal/**"}),
    )


def test_a_nested_manifest_directory_in_the_tree_is_accepted(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """A regular manifest tree remains valid at a deeper configured path."""

    spec = spec_with_nested_manifests()
    candidate = base_repository(tmp_path)
    anchors = tmp_path / "anchors"
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    write_release_chain(
        candidate.root / spec.chain.manifest_relative,
        anchors,
        witnesses=witnesses,
        chain=spec.chain,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
    )

    assert run_push_gate_with_anchors(candidate, anchors, spec=spec) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, release 0"
    )


def test_a_symlinked_manifest_ancestor_is_a_reader_shape_refusal_on_push(
    tmp_path: pathlib.Path,
) -> None:
    spec = spec_with_nested_manifests()
    candidate = base_repository(tmp_path)
    (candidate.root / "releases" / "journal").symlink_to(
        tmp_path / "outside-release-tree"
    )

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, spec=spec)

    assert str(refusal.value) == (
        "state path has a symlinked component: releases/journal"
    )


def test_an_empty_manifest_subtree_does_not_initialize_a_chain(
    tmp_path: pathlib.Path,
) -> None:
    """The specified listing predicate counts manifest files, not empty trees."""

    candidate = base_repository(tmp_path)
    empty_tree = git(candidate.root, "mktree", stdin="")
    manifest_tree = git(
        candidate.root,
        "mktree",
        stdin=f"040000 tree {empty_tree}\tempty\n",
    )
    release_lines = git(
        candidate.root,
        "ls-tree",
        f"{candidate.base}:releases",
    ).splitlines()
    release_lines.append(f"040000 tree {manifest_tree}\tmanifests")
    release_tree = git(
        candidate.root,
        "mktree",
        stdin="\n".join(release_lines) + "\n",
    )
    root_lines = git(candidate.root, "ls-tree", candidate.base).splitlines()
    root_lines = [
        (
            f"040000 tree {release_tree}\treleases"
            if line.endswith("\treleases")
            else line
        )
        for line in root_lines
    ]
    root_tree = git(
        candidate.root,
        "mktree",
        stdin="\n".join(root_lines) + "\n",
    )
    candidate_oid = git(
        candidate.root,
        "commit-tree",
        root_tree,
        "-p",
        candidate.base,
        "-m",
        "empty manifest subtree",
    )

    assert run_push_gate(candidate, commit=candidate_oid) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1"
    )


def a_manifest_path_that_is_not_a_directory(
    candidate: Candidate, tmp_path: pathlib.Path, shape: str
) -> None:
    """Put a committed blob or symlink at the configured manifest path."""

    manifests = candidate.root / CHAIN_SPEC.manifest_relative
    if shape == "tracked-blob":
        manifests.write_text("not a manifest directory\n", encoding="utf-8")
        git(candidate.root, "add", "-A")
        git(candidate.root, "commit", "--quiet", "-m", "a blob at the manifest path")
        return
    if shape == "empty-directory-link":
        empty = tmp_path / "an-empty-directory"
        empty.mkdir()
        manifests.symlink_to(empty)
        return
    manifests.symlink_to(tmp_path / "nothing-is-here")


@pytest.mark.parametrize(
    "shape",
    ["tracked-blob", "empty-directory-link", "dangling-link"],
)
def test_the_push_path_decides_the_manifest_paths_type_before_its_chain(
    tmp_path: pathlib.Path, shape: str
) -> None:
    """A non-tree manifest entry keeps the directory verifier's wording."""

    candidate = base_repository(tmp_path)
    a_manifest_path_that_is_not_a_directory(candidate, tmp_path, shape)

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate)
    assert str(refusal.value) == (
        "release manifest path is not a regular directory: "
        f"{candidate.root}/{CHAIN_SPEC.manifest_relative.as_posix()}"
    )


def test_a_base_ref_blob_at_the_manifest_path_keeps_the_legacy_refusal(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    manifest_path = candidate.root / CHAIN_SPEC.manifest_relative
    manifest_path.write_text("not a manifest directory\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)

    assert str(refusal.value) == (
        "legacy pre-genesis proposal must not change releases/; add a complete "
        "genesis manifest, producer signature, and both receipts or no release "
        "files at all (changed=['releases/manifests'])"
    )


def test_a_manifest_path_that_is_absent_is_still_no_chain(
    tmp_path: pathlib.Path,
) -> None:
    """An absent manifest subtree remains a legal pre-genesis tree."""

    candidate = base_repository(tmp_path)
    assert not (candidate.root / CHAIN_SPEC.manifest_relative).exists()

    assert run_push_gate(candidate) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1"
    )


def test_a_file_above_a_nested_manifest_path_is_not_no_chain(
    tmp_path: pathlib.Path,
) -> None:
    """Reader shape preflight names a regular manifest ancestor."""

    spec = spec_with_release_root("releases/journal")
    candidate = base_repository(tmp_path, "releases/journal")
    shutil.rmtree(candidate.root / "releases")
    candidate = commit_all(candidate, "no release tree yet")
    (candidate.root / "releases").write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate, spec=spec)
    assert str(refusal.value) == "tree path ancestor is not a directory: releases"


def test_an_absent_ancestor_of_a_nested_manifest_path_is_still_no_chain(
    tmp_path: pathlib.Path,
) -> None:
    """An absent manifest ancestor still means that no chain is initialized."""

    spec = spec_with_release_root("releases/journal")
    candidate = base_repository(tmp_path, "releases/journal")
    shutil.rmtree(candidate.root / "releases")
    candidate = commit_all(candidate, "no release tree yet")
    assert not (candidate.root / "releases").exists()

    assert run_push_gate(candidate, spec=spec) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1"
    )


def test_an_anchor_path_that_is_not_a_directory_keeps_its_own_refusal(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """A malformed caller-owned anchor directory keeps its verifier wording."""

    candidate, _anchors, _stem = genesis_proposal(tmp_path, witnesses)
    not_a_directory = tmp_path / "anchors-as-a-file"
    not_a_directory.write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_push_gate_with_anchors(candidate, not_a_directory)
    assert str(refusal.value) == (
        "missing or non-regular producer public key: "
        f"{not_a_directory}/{CHAIN_SPEC.producer_public_key_filename}"
    )


def test_the_manifest_leaf_keeps_its_own_type_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """The exact manifest leaf keeps its directory-verifier type refusal."""

    candidate = base_repository(tmp_path)
    release_root = candidate.root / CHAIN_SPEC.release_root_relative
    manifest_path = candidate.root / CHAIN_SPEC.manifest_relative
    manifest_path.write_text("not a directory\n", encoding="utf-8")
    assert CHAIN_SPEC.manifest_relative.name in os.listdir(release_root)

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate)
    assert str(refusal.value) == (
        f"release manifest path is not a regular directory: {manifest_path}"
    )


def test_the_candidate_anchor_leaf_is_not_a_trust_source(
    tmp_path: pathlib.Path,
) -> None:
    """Candidate anchor shape does not replace the caller-owned trust source."""

    candidate = base_repository(tmp_path)
    release_root = candidate.root / CHAIN_SPEC.release_root_relative
    (candidate.root / CHAIN_SPEC.anchor_relative).write_text(
        "not a directory\n", encoding="utf-8"
    )
    assert CHAIN_SPEC.anchor_relative.name in os.listdir(release_root)

    assert run_push_gate(candidate) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1"
    )


def test_a_dangling_release_root_link_is_a_reader_shape_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """A 120000 protected ancestor uses the reader's shape vocabulary."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    shutil.move(str(candidate.root / "releases"), str(tmp_path / "moved-away"))
    (candidate.root / "releases").symlink_to(tmp_path / "nothing-is-here")
    assert not (candidate.root / "releases").exists()
    assert (candidate.root / "releases").is_symlink()

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == "state path has a symlinked component: releases"


def test_a_release_root_symlink_is_a_reader_shape_refusal_on_push(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    releases = candidate.root / CHAIN_SPEC.release_root_relative
    shutil.rmtree(releases)
    releases.symlink_to(tmp_path / "outside-release-tree")

    with pytest.raises(AppendError) as refusal:
        run_push_gate(candidate)

    assert str(refusal.value) == "state path has a symlinked component: releases"


@dataclass(frozen=True)
class Witnesses:
    """One generated producer key and two locally generated timestamp authorities.

    Everything a real release carries, built offline: the anchors, policy OIDs,
    signer certificates and SPKIs are real values, so a chain written with them
    is one ``verify_release_chain`` verifies for real rather than one it skips.
    Expensive (two RSA keygens and two certificate signings), so it is built
    once per module and the trees below are written from it.
    """

    alpha: LocalTsa
    beta: LocalTsa
    private_pem: bytes
    public_pem: bytes


@pytest.fixture(scope="module")
def witnesses(tmp_path_factory: pytest.TempPathFactory) -> Witnesses:
    workspace = tmp_path_factory.mktemp("witnesses")
    alpha = build_local_tsa(workspace / "alpha", "alpha", "1.3.6.1.4.1.99999.1.1")
    beta = build_local_tsa(workspace / "beta", "beta", "1.3.6.1.4.1.99999.2.1")
    private_pem, public_pem = generate_signing_keypair()
    return Witnesses(
        alpha=alpha, beta=beta, private_pem=private_pem, public_pem=public_pem
    )


def write_release_chain(
    manifests: pathlib.Path,
    anchors: pathlib.Path,
    *,
    witnesses: Witnesses,
    chain: ChainSpec = CHAIN_SPEC,
    ledger_bytes: bytes,
    prefix_bytes: bytes,
) -> str:
    """A valid genesis release over exactly these state bytes; return its stem.

    ``manifests`` and ``anchors`` are written wherever the caller points them,
    which is the whole point for the cases below: a chain that verifies is what
    makes an escape an *acceptance* rather than a refusal about a malformed
    manifest, and where such a chain sits decides which tree a verdict spoke
    for.
    """

    manifests.mkdir(parents=True, exist_ok=True)
    anchors.mkdir(parents=True, exist_ok=True)
    (anchors / chain.producer_public_key_filename).write_bytes(witnesses.public_pem)
    for tsa in (witnesses.alpha, witnesses.beta):
        (anchors / tsa.root_pem.name).write_bytes(tsa.root_pem.read_bytes())
    lines = ledger_bytes.decode("utf-8").split("\n")[:-1]
    manifest = {
        "schemaVersion": chain.schema_version,
        "releaseIndex": 0,
        "previousManifestSha256": None,
        "state": {
            "path": chain.state_path,
            "jsonlSha256": hashlib.sha256(ledger_bytes).hexdigest(),
            "lineCount": len(lines),
            "immutablePrefixSha256": hashlib.sha256(prefix_bytes).hexdigest(),
        },
        "append": None,
        "createdAtUtc": created_at(120),
        "producer": {"repo": "TheAxiomFoundation/receipt", "branch": "fixture"},
    }
    raw = canonical_bytes(manifest) + b"\n"
    digest = hashlib.sha256(raw).hexdigest()
    stem = f"0000-{digest[:16]}"
    (manifests / f"{stem}.json").write_bytes(raw)
    (manifests / f"{stem}.producer.sig").write_bytes(
        sign_payload(witnesses.private_pem, raw, domain=b"")
    )
    for tsa in (witnesses.alpha, witnesses.beta):
        tsa.stamp(digest, manifests / f"{stem}.{tsa.name}.tsr")
    return stem


def state_bytes_of(
    candidate: Candidate, chain: ChainSpec = CHAIN_SPEC
) -> tuple[bytes, bytes]:
    return (
        (candidate.root / chain.state_relative).read_bytes(),
        (candidate.root / chain.prefix_relative).read_bytes(),
    )


def genesis_proposal(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> tuple[Candidate, pathlib.Path, str]:
    """A base with no chain and a candidate tree carrying valid genesis.

    The anchors live outside the candidate deliberately: ``releases/anchors``
    is GATE_SURFACE here, so a proposal that wrote them into the tree would be
    a mixed data/gate proposal and never reach the release verification at all.
    The gate takes them through ``release_anchor_dir``, and the runners below
    say ``enforce_production_pins=False`` because these fixture identities
    are not the spec's pins.
    """

    candidate = base_repository(tmp_path)
    anchors = tmp_path / "anchors"
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    stem = write_release_chain(
        candidate.root / CHAIN_SPEC.manifest_relative,
        anchors,
        witnesses=witnesses,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
    )
    return candidate, anchors, stem


def run_gate_with_anchors(
    candidate: Candidate,
    anchors: pathlib.Path,
    *,
    base_ref: str | None = None,
    spec: AppendGateSpec = GATE_SPEC,
    commit: str | None = None,
) -> str:
    return verify_append_gate(
        candidate.root,
        spec=spec,
        base_ref=candidate.base if base_ref is None else base_ref,
        commit=commit or commit_candidate(candidate),
        release_anchor_dir=anchors,
        enforce_production_pins=False,
    )


def run_push_gate_with_anchors(
    candidate: Candidate,
    anchors: pathlib.Path,
    *,
    spec: AppendGateSpec = GATE_SPEC,
    commit: str | None = None,
) -> str:
    """The push path over a chain built by this module's own witnesses.

    ``enforce_production_pins=False`` beside ``release_anchor_dir`` is what
    turns production pin enforcement off for those generated identities,
    exactly as on the base-ref path; the cases that need a chain the gate
    actually verifies take this rather than ``run_push_gate``, which points
    the verifier at the production anchors the fixture has none of.
    """

    return verify_append_gate(
        candidate.root,
        spec=spec,
        commit=commit or commit_candidate(candidate),
        release_anchor_dir=anchors,
        enforce_production_pins=False,
    )


def _pinned_gate_spec(
    witnesses: Witnesses, *, signer: bool, pem: bool, producer: bool
) -> AppendGateSpec:
    """GATE_SPEC with the fixture witnesses' real pins, or a wrong one per switch."""

    anchors = {}
    for tsa in (witnesses.alpha, witnesses.beta):
        anchors[tsa.name] = AnchorSpec(
            filename=tsa.root_pem.name,
            pem_sha256=(
                hashlib.sha256(tsa.root_pem.read_bytes()).hexdigest() if pem else "c" * 64
            ),
            policy_oid=tsa.policy_oid,
            signer_certificate_sha256=(
                tsa.signer_certificate_sha256 if signer else "d" * 64
            ),
            signer_spki_sha256=tsa.signer_spki_sha256 if signer else "e" * 64,
            additional_signers=(
                PinnedSigner(certificate_sha256="a" * 64, spki_sha256="b" * 64),
            ),
        )
    chain = replace(
        CHAIN_SPEC,
        anchors=anchors,
        producer_spki_sha256=(
            spki_sha256(witnesses.public_pem) if producer else "f" * 64
        ),
    )
    return replace(GATE_SPEC, chain=chain)


def _gate_verdict(call) -> str:
    try:
        return "ACCEPT " + call()
    except AppendError as exc:
        return "REFUSE " + str(exc)


@pytest.mark.parametrize("producer", [True, False])
@pytest.mark.parametrize("pem", [True, False])
@pytest.mark.parametrize("signer", [True, False])
def test_release_anchor_dir_applies_the_same_pins_as_the_trusted_code_root(
    tmp_path: pathlib.Path,
    witnesses: Witnesses,
    signer: bool,
    pem: bool,
    producer: bool,
) -> None:
    """Naming an anchor directory moves where anchors are read, nothing else.

    The same tree and the same anchor bytes, read once from under a trusted
    code root and once from ``release_anchor_dir``, must give the same
    verdict, refusal text included, for every combination of right and wrong
    pins. Before, the second spelling accepted every one of them.
    """

    candidate, anchors, _stem = genesis_proposal(tmp_path, witnesses)
    stage(candidate)
    oid = commit_candidate(candidate)
    spec = _pinned_gate_spec(witnesses, signer=signer, pem=pem, producer=producer)
    trusted = tmp_path / "trusted"
    shutil.copytree(anchors, trusted / CHAIN_SPEC.anchor_relative)

    through_code_root = _gate_verdict(
        lambda: verify_append_gate(
            candidate.root,
            spec=spec,
            base_ref=candidate.base,
            commit=oid,
            trusted_code_root=trusted,
        )
    )
    through_anchor_dir = _gate_verdict(
        lambda: verify_append_gate(
            candidate.root,
            spec=spec,
            base_ref=candidate.base,
            commit=oid,
            release_anchor_dir=anchors,
        )
    )

    assert through_anchor_dir == through_code_root
    assert through_anchor_dir.startswith(
        "ACCEPT" if signer and pem and producer else "REFUSE"
    )


def test_enforce_production_pins_false_is_the_explicit_fixture_opt_out(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    candidate, anchors, _stem = genesis_proposal(tmp_path, witnesses)
    stage(candidate)
    oid = commit_candidate(candidate)

    with pytest.raises(AppendError) as caught:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=candidate.base,
            commit=oid,
            release_anchor_dir=anchors,
        )
    # GATE_SPEC pins placeholders; the producer key is the first pin checked.
    assert str(caught.value) == (
        "producer public-key SPKI is not code-pinned: "
        f"{spki_sha256(witnesses.public_pem)}"
    )
    assert verify_append_gate(
        candidate.root,
        spec=GATE_SPEC,
        base_ref=candidate.base,
        commit=oid,
        release_anchor_dir=anchors,
        enforce_production_pins=False,
    ) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, "
        "+0 appended vs base, release 0"
    )


@pytest.mark.parametrize("route", ["base", "push"])
@pytest.mark.parametrize(
    "anchor_kind", ["path", "falsy-path", "false", "empty", "zero", "bytes", "object"]
)
def test_named_anchors_never_fall_back_to_the_trusted_code_root(
    tmp_path: pathlib.Path,
    witnesses: Witnesses,
    route: str,
    anchor_kind: str,
) -> None:
    """A named directory supplies its own key even when its Path is falsy.

    The trusted root holds the signing key; the named directory holds a
    different key. An override must therefore refuse on both gate routes.
    Non-path overrides must give an argument refusal rather than choosing
    the trusted root with its pins switched off.
    """

    candidate, anchors, stem = genesis_proposal(tmp_path, witnesses)
    trusted = tmp_path / "trusted"
    shutil.copytree(anchors, trusted / CHAIN_SPEC.anchor_relative)
    _private, different_public = generate_signing_keypair()
    (anchors / CHAIN_SPEC.producer_public_key_filename).write_bytes(different_public)

    class FalsyPath(type(pathlib.Path())):
        def __bool__(self) -> bool:
            return False

    named = {
        "path": anchors,
        "falsy-path": FalsyPath(anchors),
        "false": False,
        "empty": "",
        "zero": 0,
        "bytes": bytes(anchors),
        "object": object(),
    }[anchor_kind]
    with pytest.raises(AppendError) as caught:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=candidate.base if route == "base" else None,
            commit=commit_candidate(candidate),
            trusted_code_root=trusted,
            release_anchor_dir=named,  # type: ignore[arg-type]
            enforce_production_pins=False,
        )
    expected = (
        f"producer Ed25519 signature verification failed for {stem}.producer.sig"
        if anchor_kind in {"path", "falsy-path"}
        else "release_anchor_dir must be a non-empty filesystem path"
    )
    assert str(caught.value) == expected


def test_malformed_named_anchors_refuse_before_append_subject_selection() -> None:
    """Every malformed override refuses before any candidate can be selected."""

    from hypothesis import given, settings, strategies as st

    @settings(max_examples=30, deadline=None, derandomize=True)
    @given(
        named=st.one_of(
            st.booleans(), st.integers(), st.floats(), st.binary(max_size=20),
            st.lists(st.integers(), max_size=3), st.just(""),
            st.text(max_size=20).map(lambda value: "\0" + value),
        ),
    )
    def exercise(named: object) -> None:
        with pytest.raises(AppendError) as caught:
            verify_append_gate_verdict(
                pathlib.Path("missing-named-anchor-subject"),
                spec=GATE_SPEC,
                release_anchor_dir=named,  # type: ignore[arg-type]
                enforce_production_pins=False,
            )
        assert str(caught.value) == (
            "release_anchor_dir must be a non-empty filesystem path"
        )

    exercise()


@pytest.mark.parametrize("route", ["base", "push"])
def test_a_witnessed_crlf_row_keeps_the_release_chain_refusal(
    tmp_path: pathlib.Path, witnesses: Witnesses, route: str
) -> None:
    candidate = base_repository(tmp_path)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    ledger.write_bytes(
        ledger.read_bytes()
        + jsonl_line(observation_row(BASE_ROW_COUNT + 1)).encode("utf-8")
        + b"\r\n"
    )
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    anchors = tmp_path / "anchors"
    write_release_chain(
        candidate.root / CHAIN_SPEC.manifest_relative,
        anchors,
        witnesses=witnesses,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
    )

    with pytest.raises(AppendError) as caught:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=candidate.base if route == "base" else None,
            commit=commit_candidate(candidate),
            release_anchor_dir=anchors,
            enforce_production_pins=False,
        )
    assert str(caught.value) == (
        f"{CHAIN_SPEC.state_path} row {BASE_ROW_COUNT + 1} uses CRLF, not exact LF"
    )


@pytest.mark.parametrize("route", ["base", "push"])
def test_named_anchor_producer_pin_precedes_an_invalid_signature(
    tmp_path: pathlib.Path, witnesses: Witnesses, route: str
) -> None:
    """New named-directory pins take precedence over later signature errors."""

    candidate, anchors, stem = genesis_proposal(tmp_path, witnesses)
    signature = candidate.root / CHAIN_SPEC.manifest_relative / f"{stem}.producer.sig"
    signature.write_bytes(bytes(64))
    with pytest.raises(AppendError) as caught:
        verify_append_gate(
            candidate.root,
            spec=GATE_SPEC,
            base_ref=candidate.base if route == "base" else None,
            commit=commit_candidate(candidate),
            release_anchor_dir=anchors,
        )
    assert str(caught.value) == (
        f"producer public-key SPKI is not code-pinned: {spki_sha256(witnesses.public_pem)}"
    )


@pytest.mark.parametrize("route", ["base", "push"])
@pytest.mark.parametrize("pin", ["pem", "policy", "signer", "signer-spki"])
def test_named_anchor_tsa_pins_precede_later_chain_refusals(
    tmp_path: pathlib.Path, witnesses: Witnesses, route: str, pin: str
) -> None:
    """Each pin failure precedes its paired downstream error.

    PEM pins precede receipt inspection, policy pins precede receipt trust
    verification, and responder pins precede state framing. Those paired
    errors were the first refusals when a named directory implicitly
    switched the production pins off.
    """

    candidate, anchors, stem = genesis_proposal(tmp_path, witnesses)
    manifests = candidate.root / CHAIN_SPEC.manifest_relative
    if pin in {"signer", "signer-spki"}:
        ledger = candidate.root / CHAIN_SPEC.state_relative
        ledger.write_bytes(
            ledger.read_bytes()
            + jsonl_line(observation_row(BASE_ROW_COUNT + 1)).encode("utf-8")
            + b"\r\n"
        )
        for path in manifests.iterdir():
            path.unlink()
        ledger_bytes, prefix_bytes = state_bytes_of(candidate)
        stem = write_release_chain(
            manifests,
            anchors,
            witnesses=witnesses,
            ledger_bytes=ledger_bytes,
            prefix_bytes=prefix_bytes,
        )
    elif pin == "pem":
        (manifests / f"{stem}.alpha.tsr").write_bytes(b"invalid RFC 3161 receipt")
    else:
        witnesses.alpha.stamp("0" * 64, manifests / f"{stem}.alpha.tsr")

    spec = _pinned_gate_spec(witnesses, signer=True, pem=True, producer=True)
    tsa_specs = dict(spec.chain.anchors)
    wrong_alpha_pin = {
        "pem": {"pem_sha256": "c" * 64},
        "policy": {"policy_oid": "1.2.3.4.5"},
        "signer": {
            "signer_certificate_sha256": "d" * 64,
            "signer_spki_sha256": "e" * 64,
        },
        "signer-spki": {"signer_spki_sha256": "e" * 64},
    }[pin]
    tsa_specs["alpha"] = replace(tsa_specs["alpha"], **wrong_alpha_pin)
    spec = replace(spec, chain=replace(spec.chain, anchors=tsa_specs))

    with pytest.raises(AppendError) as caught:
        verify_append_gate(
            candidate.root,
            spec=spec,
            base_ref=candidate.base if route == "base" else None,
            commit=commit_candidate(candidate),
            release_anchor_dir=anchors,
        )
    expected = {
        "pem": (
            "production TSA anchor bytes are not code-pinned for alpha: "
            f"{hashlib.sha256(witnesses.alpha.root_pem.read_bytes()).hexdigest()}"
        ),
        "policy": f"RFC 3161 policy is not pinned for alpha: {witnesses.alpha.policy_oid!r}",
        "signer": (
            f"RFC 3161 signer certificate is not pinned for {stem}.alpha.tsr: "
            f"{witnesses.alpha.signer_certificate_sha256}"
        ),
        "signer-spki": (
            f"RFC 3161 signer SPKI is not pinned for {stem}.alpha.tsr: "
            f"{witnesses.alpha.signer_spki_sha256}"
        ),
    }
    assert str(caught.value) == expected[pin]


@pytest.mark.parametrize(
    ("anchor_dir", "switch", "message"),
    [
        (
            False,
            False,
            "enforce_production_pins=False requires release_anchor_dir; the "
            "anchors under the trusted code root are always checked against "
            "the spec's pins",
        ),
        (True, 0, "enforce_production_pins must be a bool"),
        (True, None, "enforce_production_pins must be a bool"),
    ],
)
def test_enforce_production_pins_refuses_what_it_cannot_honor(
    tmp_path: pathlib.Path, anchor_dir: bool, switch: object, message: str
) -> None:
    with pytest.raises(AppendError) as caught:
        verify_append_gate_verdict(
            tmp_path,
            spec=GATE_SPEC,
            release_anchor_dir=tmp_path if anchor_dir else None,
            enforce_production_pins=switch,  # type: ignore[arg-type]
        )
    assert str(caught.value) == message


def test_a_lone_cr_cannot_make_two_gate_rows_of_one_witnessed_row(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """The gate and the release chain must frame the ledger the same way.

    The appended bytes are ``row3 CR row4 LF``: two rows under universal
    newlines, one LF-framed row under the chain, whose signed manifest counts
    three lines and whose last line no JSON reader can parse.
    """

    candidate = base_repository(tmp_path)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    appended = (
        jsonl_line(observation_row(BASE_ROW_COUNT + 1))
        + "\r"
        + jsonl_line(observation_row(BASE_ROW_COUNT + 2))
        + "\n"
    )
    ledger.write_bytes(ledger.read_bytes() + appended.encode("utf-8"))
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    anchors = tmp_path / "anchors"
    write_release_chain(
        candidate.root / CHAIN_SPEC.manifest_relative,
        anchors,
        witnesses=witnesses,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
    )
    stage(candidate)

    with pytest.raises(AppendError) as caught:
        run_gate_with_anchors(candidate, anchors)
    assert str(caught.value) == (
        f"ledger line {BASE_ROW_COUNT + 1} contains a carriage return; a JSONL "
        "row ends with exactly one LF, the framing the release chain verifies"
    )


def test_the_carriage_return_screen_over_every_short_ledger() -> None:
    """Property, exhaustive over {a, LF, CR} strings up to length 7: the screen
    refuses iff a CR is present, and names the LF-framed line holding the first."""

    import itertools

    checked = 0
    for length in range(8):
        for letters in itertools.product(b"a\n\r", repeat=length):
            ledger = bytes(letters)
            first = ledger.find(b"\r")
            if first == -1:
                append_gate._reject_carriage_returns(ledger)
            else:
                with pytest.raises(AppendError) as caught:
                    append_gate._reject_carriage_returns(ledger)
                line = ledger[:first].count(b"\n") + 1
                assert str(caught.value).startswith(f"ledger line {line} contains")
            checked += 1
    assert checked == sum(3**n for n in range(8))


@pytest.mark.parametrize("terminator", ["\r\n", "\r"])
@pytest.mark.parametrize("path", ["base", "push"])
def test_an_appended_row_must_end_in_exactly_one_lf(
    tmp_path: pathlib.Path, terminator: str, path: str
) -> None:
    """Before any chain exists too: bytes the chain would refuse cannot enter."""

    candidate = base_repository(tmp_path)
    ledger = candidate.root / CHAIN_SPEC.state_relative
    row = jsonl_line(observation_row(BASE_ROW_COUNT + 1))
    ledger.write_bytes(ledger.read_bytes() + (row + terminator).encode("utf-8"))
    # Keep the two inputs distinct: the lone-CR case has no following LF.
    assert ledger.read_bytes().endswith(terminator.encode("utf-8"))

    with pytest.raises(AppendError) as caught:
        if path == "base":
            run_gate(candidate)
        else:
            run_push_gate(candidate)
    assert str(caught.value) == (
        f"ledger line {BASE_ROW_COUNT + 1} contains a carriage return; a JSONL "
        "row ends with exactly one LF, the framing the release chain verifies"
    )


def test_a_valid_genesis_proposal_is_accepted(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """The control the three cases below need: a genesis release this fixture
    builds offline really does verify, so an acceptance means the chain was
    verified rather than that nothing was found to verify."""

    candidate, anchors, _stem = genesis_proposal(tmp_path, witnesses)
    stage(candidate)

    assert run_gate_with_anchors(candidate, anchors) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, "
        "+0 appended vs base, release 0"
    )


def test_a_custom_anchor_directory_remains_the_post_genesis_trust_source(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """Matching committed anchors never replace the caller-owned directory.

    The generated witnesses deliberately differ from the production pins in
    ``CHAIN_SPEC``. A base helper that silently switches to its committed
    anchor copies therefore refuses this otherwise valid settled chain.
    """

    candidate, anchors, _stem = genesis_proposal(tmp_path, witnesses)
    shutil.copytree(anchors, candidate.root / CHAIN_SPEC.anchor_relative)
    genesis_oid = commit_candidate(candidate, "settled genesis chain")
    settled = Candidate(root=candidate.root, base=genesis_oid)

    assert run_gate_with_anchors(
        settled,
        anchors,
        commit=genesis_oid,
    ) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, "
        "+0 appended vs base, release 0"
    )


def test_disjoint_unused_tree_anchors_agree_on_push_and_base_paths(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """Caller-owned trust makes a disjoint committed anchor symlink unused."""

    candidate, anchors, _stem = genesis_proposal(tmp_path, witnesses)
    separate = candidate.root / "separate-anchors"
    separate.mkdir()
    (separate / "unused-symlink").symlink_to("unused-target")
    spec = replace(
        GATE_SPEC,
        chain=replace(
            CHAIN_SPEC,
            anchor_relative=pathlib.PurePosixPath("separate-anchors"),
        ),
    )
    oid = commit_candidate(candidate, "settled genesis with unused disjoint anchors")
    settled = replace(candidate, base=oid)
    assert git(candidate.root, "status", "--porcelain") == ""

    assert run_push_gate_with_anchors(settled, anchors, spec=spec, commit=oid) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, release 0"
    )
    assert run_gate_with_anchors(settled, anchors, spec=spec, commit=oid) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, "
        "+0 appended vs base, release 0"
    )


# ---------------------------------------------------------------------------
# A manifest directory outside the release root (#87). ``ChainSpec`` accepts
# one, and the history pass has compared it since 0.6.3, but the append gate
# protected only the release root: a gate-only proposal could rewrite an
# outside manifest, and a data proposal looked for the base chain among
# release-root entries and so never found one. The gate now protects the
# outside directory and its proper ancestors as it protects the release root,
# and reads the base chain from the directory that holds it.

OUTSIDE_STEM = "0000-0000000000000000"
OUTSIDE_RELEASE_OBJECTS = (
    f"{OUTSIDE_STEM}.json",
    f"{OUTSIDE_STEM}.producer.sig",
    f"{OUTSIDE_STEM}.alpha.tsr",
)


def spec_with_outside_manifests(
    manifest_relative: str = "manifests", *, placement: str = "unclassified"
) -> AppendGateSpec:
    """GATE_SPEC with its manifest directory moved outside ``releases/``.

    ``placement`` adds the moved directory to the data surface, the gate
    surface, or neither. Neither is the layout #87 describes: the fixture's
    surfaces are left exactly as they are, so they still name the unused
    ``releases/manifests/**`` and say nothing about the directory in use.
    """

    pattern = f"{manifest_relative}/**"
    return replace(
        GATE_SPEC,
        chain=replace(
            CHAIN_SPEC, manifest_relative=pathlib.PurePosixPath(manifest_relative)
        ),
        release_manifest_prefix=f"{manifest_relative}/",
        data_surface=GATE_SPEC.data_surface
        | ({pattern} if placement == "data" else set()),
        gate_surface=GATE_SPEC.gate_surface
        | ({pattern} if placement == "gate" else set()),
    )


def base_with_outside_release_objects(
    tmp_path: pathlib.Path, manifest_relative: str = "manifests"
) -> Candidate:
    """A base whose outside manifest directory already holds release objects.

    Placeholder bytes rather than a chain. The gate-only route returns before
    any chain is read, so all it needs is objects that exist at the base.
    """

    candidate = base_repository(tmp_path)
    directory = candidate.root / manifest_relative
    directory.mkdir(parents=True)
    for name in OUTSIDE_RELEASE_OBJECTS:
        (directory / name).write_text("{}\n", encoding="utf-8")
    return replace(
        candidate, base=commit_candidate(candidate, "release objects outside releases/")
    )


def change_outside_release_object(
    candidate: Candidate, manifest_relative: str, name: str, mutation: str
) -> str:
    """Apply one mutation in the outside directory; return the changed path."""

    target = candidate.root / manifest_relative / name
    if mutation == "rewrite":
        target.write_text('{"rewritten": true}\n', encoding="utf-8")
    elif mutation == "delete":
        target.unlink()
    else:
        target = target.with_name(f"0001-0000000000000001{name.removeprefix(OUTSIDE_STEM)}")
        target.write_text("{}\n", encoding="utf-8")
    return f"{manifest_relative}/{target.name}"


@pytest.mark.parametrize("mutation", ["rewrite", "delete", "add"])
@pytest.mark.parametrize(
    "name", OUTSIDE_RELEASE_OBJECTS, ids=["manifest", "signature", "receipt"]
)
@pytest.mark.parametrize("manifest_relative", ["manifests", "journal/manifests"])
def test_a_gate_only_proposal_cannot_change_an_outside_release_object(
    tmp_path: pathlib.Path, manifest_relative: str, name: str, mutation: str
) -> None:
    """#87's reproduction: a gate file plus an outside manifest change.

    Neither configured surface names the outside directory, so the change was
    unclassified, and gate-only confinement refused unclassified changes only
    under the release root. The proposal passed as gate-only, naming the
    rewritten manifest as an unclassified change, and no history check ran.
    """

    candidate = base_with_outside_release_objects(tmp_path, manifest_relative)
    add_gate_file(candidate)
    changed = change_outside_release_object(candidate, manifest_relative, name, mutation)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec_with_outside_manifests(manifest_relative))
    assert str(refusal.value) == (
        f"gate-only proposal changes unclassified release path(s): ['{changed}']"
    )


def expected_gate_only_verdict(placement: str, changed: str) -> str:
    """The verdict one placement gives a gate file plus one manifest rewrite."""

    if placement == "data":
        return (
            "REFUSE mixed data/gate proposal is forbidden: DATA_SURFACE changes="
            f"['{changed}']; GATE_SURFACE changes=['{GATE_FILE}']; split them "
            "into separate pull requests"
        )
    if placement == "gate":
        return (
            "ACCEPT thesis-facts append check OK: gate-only proposal; "
            "DATA_SURFACE unchanged; GATE_SURFACE changes="
            f"{sorted([changed, GATE_FILE])}"
        )
    return f"REFUSE gate-only proposal changes unclassified release path(s): ['{changed}']"


@pytest.mark.parametrize("placement", ["data", "gate", "unclassified"])
@pytest.mark.parametrize("layout", ["outside", "nested-outside", "in-root"])
def test_an_outside_manifest_directory_gets_the_in_root_verdict_for_each_placement(
    tmp_path: pathlib.Path, layout: str, placement: str
) -> None:
    """One protection rule for both layouts, wherever the surfaces put it.

    The in-root column is the release-root rule as it always was: a data
    placement makes the proposal mixed, an unclassified one is refused as a
    release path, and a gate placement is the consumer declaring that path
    gate surface. The outside columns now give the same three verdicts.
    """

    manifest_relative = {
        "outside": "manifests",
        "nested-outside": "journal/manifests",
        "in-root": "releases/manifests",
    }[layout]
    spec = spec_with_outside_manifests(manifest_relative, placement=placement)
    spec = replace(
        spec,
        data_surface=spec.data_surface
        - ({"releases/manifests/**"} if placement != "data" else set()),
    )
    candidate = base_with_outside_release_objects(tmp_path, manifest_relative)
    add_gate_file(candidate)
    changed = change_outside_release_object(
        candidate, manifest_relative, OUTSIDE_RELEASE_OBJECTS[0], "rewrite"
    )

    assert _gate_verdict(lambda: run_gate(candidate, spec=spec)) == (
        expected_gate_only_verdict(placement, changed)
    )


@pytest.mark.parametrize("ledger", ["data", "gate", "unclassified"])
@pytest.mark.parametrize("manifest_relative", ["manifests", "releases/manifests"])
def test_a_release_proposal_cannot_pass_with_its_manifests_on_the_gate_surface(
    tmp_path: pathlib.Path, manifest_relative: str, ledger: str
) -> None:
    """Why ``AppendGateSpec`` says to keep the manifests off the gate surface.

    A release that appends to the ledger changes the manifest directory beside
    it. With the manifests on the gate surface that proposal is either mixed
    or gate-only, and a gate-only proposal may not change ledger state under
    any classification, so it is refused in either layout. The companion test
    below shows the other half: a release that leaves the ledger alone lands.
    """

    spec = spec_with_outside_manifests(manifest_relative, placement="gate")
    spec = replace(
        spec,
        data_surface=frozenset({"ledger/**"} if ledger == "data" else set()),
        gate_surface=spec.gate_surface | ({"ledger/**"} if ledger == "gate" else set()),
    )
    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    manifests = candidate.root / manifest_relative
    manifests.mkdir(parents=True, exist_ok=True)
    for name in OUTSIDE_RELEASE_OBJECTS:
        (manifests / name).write_text("{}\n", encoding="utf-8")
    state = CHAIN_SPEC.state_relative.as_posix()
    added = sorted(f"{manifest_relative}/{name}" for name in OUTSIDE_RELEASE_OBJECTS)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == {
        "data": (
            f"mixed data/gate proposal is forbidden: DATA_SURFACE changes=['{state}']; "
            f"GATE_SURFACE changes={added}; split them into separate pull requests"
        ),
        "gate": f"gate-only proposal changes ledger state path(s): ['{state}']",
        "unclassified": (
            f"gate-only proposal changes unclassified ledger state path(s): ['{state}']"
        ),
    }[ledger]


@pytest.mark.parametrize("manifest_relative", ["manifests", "releases/manifests"])
def test_a_release_that_leaves_the_ledger_alone_lands_unchecked_on_the_gate_surface(
    tmp_path: pathlib.Path, manifest_relative: str
) -> None:
    """The hazard ``AppendGateSpec`` names, pinned in both layouts.

    A genesis release seals the ledger already there, so it changes no ledger
    byte. With the manifests on the gate surface every file it adds is a gate
    change, the proposal is gate-only, and no chain check runs: placeholder
    bytes in place of a manifest, receipts and a signature land. The spec's
    own surfaces admit this, in-root as well as outside.
    """

    spec = spec_with_outside_manifests(manifest_relative, placement="gate")
    spec = replace(spec, data_surface=frozenset({"ledger/**"}))
    candidate = base_repository(tmp_path)
    manifests = candidate.root / manifest_relative
    manifests.mkdir(parents=True, exist_ok=True)
    names = [
        f"{OUTSIDE_STEM}.json",
        f"{OUTSIDE_STEM}.alpha.tsr",
        f"{OUTSIDE_STEM}.beta.tsr",
        f"{OUTSIDE_STEM}.producer.sig",
    ]
    for name in names:
        (manifests / name).write_bytes(bytes(64))

    assert run_gate(candidate, spec=spec) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        "unchanged; GATE_SURFACE changes="
        f"{sorted(f'{manifest_relative}/{name}' for name in names)}"
    )


@pytest.mark.parametrize("manifest_relative", ["releases-manifests", "releases-old/manifests"])
def test_a_manifest_directory_named_after_the_release_root_is_still_outside(
    tmp_path: pathlib.Path, manifest_relative: str
) -> None:
    """Outside is a question about path components, not spelling (#87).

    ``releases-manifests`` begins with the release root's name, and
    ``releases-old/manifests`` sits beside it, but neither is under it, so
    each is an outside directory the gate has to protect. Reading "outside"
    as a string prefix would take both for the release root's subtree and
    reopen the gate-only bypass.
    """

    candidate = base_with_outside_release_objects(tmp_path, manifest_relative)
    add_gate_file(candidate)
    changed = change_outside_release_object(
        candidate, manifest_relative, OUTSIDE_RELEASE_OBJECTS[0], "rewrite"
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec_with_outside_manifests(manifest_relative))
    assert str(refusal.value) == (
        f"gate-only proposal changes unclassified release path(s): ['{changed}']"
    )


def test_a_sibling_sharing_the_directory_name_as_a_prefix_is_only_named(
    tmp_path: pathlib.Path,
) -> None:
    """``manifests-archive`` is not under ``manifests``: named, not refused."""

    candidate = base_with_outside_release_objects(tmp_path)
    add_gate_file(candidate)
    archive = candidate.root / "manifests-archive" / "notes.md"
    archive.parent.mkdir()
    archive.write_text("old\n", encoding="utf-8")

    assert run_gate(candidate, spec=spec_with_outside_manifests()) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']; "
        "unclassified changes=['manifests-archive/notes.md']"
    )


@pytest.mark.parametrize("manifest_relative", ["manifests", "releases/manifests"])
def test_an_append_over_a_manifest_directory_holding_no_chain_is_an_invalid_base(
    tmp_path: pathlib.Path, manifest_relative: str
) -> None:
    """A stray file in the base's manifest directory is not a pre-genesis base.

    The push path refuses such a tree, and so does an in-root base. An outside
    directory now reads the same way; it used to be skipped as pre-genesis,
    and the append was accepted.
    """

    candidate = base_repository(tmp_path)
    keep = candidate.root / manifest_relative / ".gitkeep"
    keep.parent.mkdir(parents=True, exist_ok=True)
    keep.write_text("", encoding="utf-8")
    candidate = replace(candidate, base=commit_candidate(candidate, "a stray file"))
    append_one_row(candidate)

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec_with_outside_manifests(manifest_relative))
    assert str(refusal.value) == (
        "base release chain is invalid: unknown file in closed release manifest "
        "directory: .gitkeep"
    )


def test_an_unrelated_sibling_of_an_outside_manifest_directory_is_still_named(
    tmp_path: pathlib.Path,
) -> None:
    """A proper ancestor is protected; the rest of what it holds is not.

    ``journal`` decides whether ``journal/manifests`` exists, so it is on the
    release surface. ``journal/README.md`` is neither the directory nor one
    of its ancestors, so it is reported as an unclassified change, exactly as
    ``data/other.txt`` is beside a nested release root.
    """

    candidate = base_with_outside_release_objects(tmp_path, "journal/manifests")
    add_gate_file(candidate)
    (candidate.root / "journal" / "README.md").write_text("notes\n", encoding="utf-8")
    (candidate.root / "NOTES.md").write_text("unrelated\n", encoding="utf-8")

    assert run_gate(candidate, spec=spec_with_outside_manifests("journal/manifests")) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']; "
        "unclassified changes=['NOTES.md', 'journal/README.md']"
    )


def test_a_clean_gate_only_proposal_with_outside_manifests_keeps_its_verdict(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_with_outside_release_objects(tmp_path)
    add_gate_file(candidate)

    assert run_gate(candidate, spec=spec_with_outside_manifests()) == (
        "thesis-facts append check OK: gate-only proposal; DATA_SURFACE "
        f"unchanged; GATE_SURFACE changes=['{GATE_FILE}']"
    )


def test_the_attribute_screen_precedes_an_outside_manifest_refusal(
    tmp_path: pathlib.Path,
) -> None:
    """The outside directory was already an attribute target; it still is."""

    candidate = base_with_outside_release_objects(tmp_path)
    add_gate_file(candidate)
    change_outside_release_object(
        candidate, "manifests", OUTSIDE_RELEASE_OBJECTS[0], "rewrite"
    )
    (candidate.root / ".gitattributes").write_text(
        "manifests/** filter=evil\n", encoding="utf-8"
    )

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec_with_outside_manifests())
    assert str(refusal.value) == (
        "transforming attribute filter applies to protected path "
        f"manifests/{OUTSIDE_STEM}.alpha.tsr"
    )


def test_ledger_state_refusal_precedes_an_outside_manifest_refusal(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_with_outside_release_objects(tmp_path)
    add_gate_file(candidate)
    append_one_row(candidate)
    change_outside_release_object(
        candidate, "manifests", OUTSIDE_RELEASE_OBJECTS[0], "rewrite"
    )
    spec = spec_with_outside_manifests()
    spec = replace(spec, data_surface=spec.data_surface - {"ledger/**"})

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == (
        "gate-only proposal changes unclassified ledger state path(s): "
        f"['{CHAIN_SPEC.state_relative.as_posix()}']"
    )


def write_next_release(
    manifests: pathlib.Path,
    *,
    witnesses: Witnesses,
    chain: ChainSpec = CHAIN_SPEC,
    ledger_bytes: bytes,
    prefix_bytes: bytes,
    previous_line_count: int,
) -> str:
    """The release after the newest in ``manifests``; return its stem.

    The ledger is the previous one with rows appended, so the append block
    covers the bytes past ``previous_line_count`` lines, and the prefix is the
    one genesis sealed.
    """

    previous = sorted(manifests.glob("*.json"))[-1]
    release_index = int(previous.name[:4]) + 1
    lines = ledger_bytes.decode("utf-8").split("\n")[:-1]
    kept = "".join(f"{line}\n" for line in lines[:previous_line_count]).encode()
    manifest = {
        "schemaVersion": chain.schema_version,
        "releaseIndex": release_index,
        "previousManifestSha256": hashlib.sha256(previous.read_bytes()).hexdigest(),
        "state": {
            "path": chain.state_path,
            "jsonlSha256": hashlib.sha256(ledger_bytes).hexdigest(),
            "lineCount": len(lines),
            "immutablePrefixSha256": hashlib.sha256(prefix_bytes).hexdigest(),
        },
        "append": {
            "previousLineCount": previous_line_count,
            "appendedRowCount": len(lines) - previous_line_count,
            "appendedBytesSha256": hashlib.sha256(
                ledger_bytes[len(kept):]
            ).hexdigest(),
        },
        "createdAtUtc": created_at(60),
        "producer": {"repo": "TheAxiomFoundation/receipt", "branch": "fixture"},
    }
    raw = canonical_bytes(manifest) + b"\n"
    digest = hashlib.sha256(raw).hexdigest()
    stem = f"{release_index:04d}-{digest[:16]}"
    (manifests / f"{stem}.json").write_bytes(raw)
    (manifests / f"{stem}.producer.sig").write_bytes(
        sign_payload(witnesses.private_pem, raw, domain=b"")
    )
    for tsa in (witnesses.alpha, witnesses.beta):
        tsa.stamp(digest, manifests / f"{stem}.{tsa.name}.tsr")
    return stem


def outside_genesis(
    tmp_path: pathlib.Path,
    witnesses: Witnesses,
    manifest_relative: str = "manifests",
) -> tuple[Candidate, pathlib.Path, AppendGateSpec, str]:
    """A base with no chain, and a genesis release written outside releases/."""

    spec = spec_with_outside_manifests(manifest_relative)
    candidate = base_repository(tmp_path)
    anchors = tmp_path / "anchors"
    ledger_bytes, prefix_bytes = state_bytes_of(candidate)
    stem = write_release_chain(
        candidate.root / manifest_relative,
        anchors,
        witnesses=witnesses,
        chain=spec.chain,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
    )
    return candidate, anchors, spec, stem


def propose_the_next_outside_release(
    settled: Candidate, witnesses: Witnesses, spec: AppendGateSpec
) -> str:
    append_one_row(settled)
    ledger_bytes, prefix_bytes = state_bytes_of(settled)
    return write_next_release(
        settled.root / spec.chain.manifest_relative,
        witnesses=witnesses,
        chain=spec.chain,
        ledger_bytes=ledger_bytes,
        prefix_bytes=prefix_bytes,
        previous_line_count=BASE_ROW_COUNT,
    )


@pytest.mark.parametrize("manifest_relative", ["manifests", "journal/manifests"])
def test_an_outside_manifest_chain_verifies_on_the_push_path(
    tmp_path: pathlib.Path, witnesses: Witnesses, manifest_relative: str
) -> None:
    """The layout was already a working chain where no base is named.

    This is why #87 protects the layout rather than refusing it at spec load:
    a refusal would turn this valid, verified chain into a configuration
    error on a path that has always accepted it.
    """

    candidate, anchors, spec, _stem = outside_genesis(
        tmp_path, witnesses, manifest_relative
    )
    oid = commit_candidate(candidate, "genesis outside releases/")

    assert run_push_gate_with_anchors(candidate, anchors, spec=spec, commit=oid) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, release 0"
    )


@pytest.mark.parametrize("manifest_relative", ["manifests", "journal/manifests"])
def test_a_genesis_proposal_may_keep_its_release_outside_the_release_root(
    tmp_path: pathlib.Path, witnesses: Witnesses, manifest_relative: str
) -> None:
    """The new release objects are found where the spec keeps them.

    The history pass returns new files under the release root only, so a
    genesis manifest, signature and receipts written outside it were not
    there to count, and the proposal was refused for adding no manifest.
    """

    candidate, anchors, spec, _stem = outside_genesis(
        tmp_path, witnesses, manifest_relative
    )

    assert run_gate_with_anchors(candidate, anchors, spec=spec) == (
        "thesis-facts append check OK: 2 rows, immutable prefix 1, "
        "+0 appended vs base, release 0"
    )


@pytest.mark.parametrize("placement", ["data", "unclassified"])
@pytest.mark.parametrize("manifest_relative", ["manifests", "journal/manifests"])
def test_a_data_proposal_extends_a_valid_chain_kept_outside_the_release_root(
    tmp_path: pathlib.Path,
    witnesses: Witnesses,
    manifest_relative: str,
    placement: str,
) -> None:
    """#87's base-chain criterion: an initialized base is found and extended.

    ``base_has_chain`` looked for the configured manifest prefix only among
    the release-root entries the history pass returns, so a base whose chain
    lives outside the release root read as pre-genesis, and the next release
    was refused as a genesis proposal that added no manifest.
    """

    candidate, anchors, _spec, _stem = outside_genesis(
        tmp_path, witnesses, manifest_relative
    )
    spec = spec_with_outside_manifests(manifest_relative, placement=placement)
    settled = replace(
        candidate, base=commit_candidate(candidate, "genesis outside releases/")
    )
    propose_the_next_outside_release(settled, witnesses, spec)

    assert run_gate_with_anchors(settled, anchors, spec=spec) == (
        "thesis-facts append check OK: 3 rows, immutable prefix 1, "
        "+1 appended vs base, release 1"
    )


def test_an_outside_base_chain_is_verified_as_the_existing_chain(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """The base's custody is checked, not skipped as a pre-genesis base."""

    candidate, anchors, spec, stem = outside_genesis(tmp_path, witnesses)
    (candidate.root / "manifests" / f"{stem}.producer.sig").write_bytes(bytes(64))
    settled = replace(
        candidate, base=commit_candidate(candidate, "an invalid genesis signature")
    )
    propose_the_next_outside_release(settled, witnesses, spec)

    with pytest.raises(AppendError) as refusal:
        run_gate_with_anchors(settled, anchors, spec=spec)
    assert str(refusal.value) == (
        "base release chain is invalid: producer Ed25519 signature "
        f"verification failed for {stem}.producer.sig"
    )


def prefix_left_in_root(spec: AppendGateSpec) -> AppendGateSpec:
    """The outside spec with ``release_manifest_prefix`` still spelling the root's."""

    return replace(spec, release_manifest_prefix=GATE_SPEC.release_manifest_prefix)


def test_the_base_chain_is_read_from_the_outside_directory_whatever_the_prefix_says(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """``release_manifest_prefix`` is not checked against the manifest directory.

    With the prefix left at its in-root value, the gate still finds the base
    chain where the chain verifier reads it. So a release-only proposal after
    genesis is refused as one, even when its files sit under the prefix and
    form a genesis triple there; read from the prefix, the base looked
    pre-genesis and the triple was accepted as release 0.
    """

    candidate, anchors, spec, _stem = outside_genesis(tmp_path, witnesses)
    spec = prefix_left_in_root(spec)
    settled = replace(
        candidate, base=commit_candidate(candidate, "genesis outside releases/")
    )
    junk = settled.root / "releases" / "manifests"
    junk.mkdir()
    for suffix in (".json", ".alpha.tsr", ".beta.tsr", ".producer.sig"):
        (junk / f"0000-{'a' * 16}{suffix}").write_text("junk\n", encoding="utf-8")

    with pytest.raises(AppendError) as refusal:
        run_gate_with_anchors(settled, anchors, spec=spec)
    assert str(refusal.value) == (
        "release-only proposal is forbidden after genesis; a next release must "
        "witness an actual ledger byte append"
    )


def test_a_prefix_that_does_not_spell_the_manifest_directory_refuses_a_release(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    """The new release is still found by the prefix, so the gate fails closed."""

    candidate, anchors, spec, _stem = outside_genesis(tmp_path, witnesses)
    spec = prefix_left_in_root(spec)
    settled = replace(
        candidate, base=commit_candidate(candidate, "genesis outside releases/")
    )
    propose_the_next_outside_release(settled, witnesses, spec)

    with pytest.raises(AppendError) as refusal:
        run_gate_with_anchors(settled, anchors, spec=spec)
    assert str(refusal.value) == (
        "release proposal must add exactly one manifest for index 1; found []"
    )


def test_a_gate_only_proposal_cannot_rewrite_a_valid_outside_chain(
    tmp_path: pathlib.Path, witnesses: Witnesses
) -> None:
    candidate, anchors, spec, stem = outside_genesis(tmp_path, witnesses)
    settled = replace(
        candidate, base=commit_candidate(candidate, "genesis outside releases/")
    )
    add_gate_file(settled)
    receipt = settled.root / "manifests" / f"{stem}.alpha.tsr"
    receipt.write_bytes(receipt.read_bytes() + b"\0")

    with pytest.raises(AppendError) as refusal:
        run_gate_with_anchors(settled, anchors, spec=spec)
    assert str(refusal.value) == (
        "gate-only proposal changes unclassified release path(s): "
        f"['manifests/{stem}.alpha.tsr']"
    )


@pytest.mark.parametrize("layout", ["outside", "in-root"])
def test_a_pre_genesis_proposal_may_not_add_to_the_manifest_directory(
    tmp_path: pathlib.Path, layout: str
) -> None:
    """A stray release object refuses pre-genesis in both layouts.

    In the root, the history pass returns it as a new file and the legacy
    pre-genesis rule refuses it. Outside, it was not returned, so a data
    proposal could leave an orphan signature in the manifest directory.
    """

    manifest_relative = "manifests" if layout == "outside" else "releases/manifests"
    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    stray = candidate.root / manifest_relative / OUTSIDE_RELEASE_OBJECTS[1]
    stray.parent.mkdir(parents=True)
    stray.write_bytes(bytes(64))

    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec_with_outside_manifests(manifest_relative))
    assert str(refusal.value) == (
        "legacy pre-genesis proposal must not change releases/; add a complete "
        "genesis manifest, producer signature, and both receipts or no release "
        f"files at all (changed=['{manifest_relative}/{OUTSIDE_RELEASE_OBJECTS[1]}'])"
    )


# ---------------------------------------------------------------------------
# Candidate bytes that escaped as interpreter exceptions (full Opus 5.5
# review of 0.6.2, L6 F5): each is now an AppendError with a named reason.


def _base_lines() -> list[str]:
    return [jsonl_line(observation_row(n)) for n in range(1, BASE_ROW_COUNT + 1)]


def _append_raw_row(root: pathlib.Path, **fields: Any) -> None:
    """The ordinary one-row proposal with ``fields`` written as given.

    The row is serialized with ``allow_nan`` so NaN and the infinities reach
    the gate as the JSON literals a producer could write."""

    row = observation_row(BASE_ROW_COUNT + 1)
    row.update(fields)
    (root / CHAIN_SPEC.state_relative).write_text(
        "".join(f"{line}\n" for line in _base_lines())
        + json.dumps(row, ensure_ascii=False, separators=(",", ":"), allow_nan=True)
        + "\n",
        encoding="utf-8",
    )


def _write_raw_line(root: pathlib.Path, text: str) -> None:
    (root / CHAIN_SPEC.state_relative).write_text(
        "".join(f"{line}\n" for line in _base_lines()) + text + "\n", encoding="utf-8"
    )


def _rewrite_prefix_line(root: pathlib.Path, text: str) -> None:
    lines = _base_lines()
    lines[0] = text
    (root / CHAIN_SPEC.state_relative).write_text(
        "".join(f"{line}\n" for line in lines), encoding="utf-8"
    )


def _prefix_manifest(root: pathlib.Path, text: str) -> None:
    (root / CHAIN_SPEC.prefix_relative).write_text(text, encoding="utf-8")
    append_one_row(Candidate(root=root, base=""))


def _prefix_fields(root: pathlib.Path, **fields: Any) -> None:
    path = root / CHAIN_SPEC.prefix_relative
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for key, value in fields.items():
        if value is _ABSENT:
            manifest.pop(key)
        else:
            manifest[key] = value
    _prefix_manifest(root, json.dumps(manifest, allow_nan=True) + "\n")


_ABSENT = object()
_ROW3 = f"line 3 (fixture.series.observation_{BASE_ROW_COUNT + 1})"
_DEEP: Any = 0
for _ in range(5000):
    _DEEP = [_DEEP]


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        pytest.param(
            lambda root: _rewrite_prefix_line(root, "garbage"),
            "immutable prefix line 1 (?) was rewritten",
            id="prefix-line-not-json",
        ),
        pytest.param(
            lambda root: _rewrite_prefix_line(root, "[1]"),
            "immutable prefix line 1 (?) was rewritten",
            id="prefix-line-an-array",
        ),
        pytest.param(
            lambda root: _prefix_manifest(root, "not json\n"),
            "prefix manifest is not valid JSON: Expecting value: line 1 column 1 (char 0)",
            id="manifest-not-json",
        ),
        pytest.param(
            lambda root: _prefix_manifest(root, "[]\n"),
            "prefix manifest is not a JSON object",
            id="manifest-an-array",
        ),
        pytest.param(
            lambda root: _prefix_manifest(root, "[" * 200 + "]" * 200 + "\n"),
            "prefix manifest is not valid JSON: JSON nesting exceeds 128 levels at char 128",
            id="manifest-deep",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount=_ABSENT),
            "prefix manifest lacks prefixLineCount",
            id="count-missing",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount=float("inf")),
            "prefix manifest prefixLineCount is not a line count: inf",
            id="count-infinite",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount=float("nan")),
            "prefix manifest prefixLineCount is not a line count: nan",
            id="count-nan",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount=None),
            "prefix manifest prefixLineCount is not a line count: None",
            id="count-null",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount="x"),
            "prefix manifest prefixLineCount is not a line count: 'x'",
            id="count-not-numeric",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixLineCount={"n": 1}),
            "prefix manifest prefixLineCount is not a line count: {'n': 1}",
            id="count-an-object",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, lineSha256s=_ABSENT),
            "prefix manifest lacks lineSha256s",
            id="hashes-missing",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, lineSha256s=5),
            "prefix manifest lineSha256s is not a list",
            id="hashes-a-number",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, lineSha256s={"0": "x"}),
            "prefix manifest lineSha256s is not a list",
            id="hashes-an-object-of-the-right-size",
        ),
        pytest.param(
            lambda root: _prefix_fields(root, prefixSha256=_ABSENT),
            "prefix manifest lacks prefixSha256",
            id="cumulative-hash-missing",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, measure="percent"),
            f"{_ROW3} measure is not an object",
            id="measure-a-string",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, source=["x"]),
            f"{_ROW3} source is not an object",
            id="source-a-list",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, responseArchive="abc"),
            f"{_ROW3} responseArchive is not an object",
            id="response-archive-a-string",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, value=float("nan")),
            f"{_ROW3} assertion content is not canonical JSON: "
            "Canonical JSON cannot serialize non-finite number: nan",
            id="value-nan",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, value=float("inf")),
            f"{_ROW3} assertion content is not canonical JSON: "
            "Canonical JSON cannot serialize non-finite number: inf",
            id="value-infinity",
        ),
        pytest.param(
            lambda root: _append_raw_row(root, value=2**1100),
            f"{_ROW3} assertion content is not canonical JSON: "
            f"Canonical JSON integer exceeds Number range: {2**1100}",
            id="value-beyond-number-range",
        ),
        pytest.param(
            lambda root: _write_raw_line(root, '{"value": ' + "9" * 5000 + "}"),
            "line 3 is not valid JSON: JSON integer literal has 5000 digits, more than 4300",
            id="value-5000-digits",
        ),
        pytest.param(
            lambda root: _write_raw_line(root, "[" * 200_000 + "]" * 200_000),
            "line 3 is not valid JSON: JSON nesting exceeds 128 levels at char 128",
            id="row-nested-200000-deep",
        ),
    ],
)
def test_candidate_bytes_are_refused_by_name_not_crashed_on(
    tmp_path: pathlib.Path, mutate: Callable[[pathlib.Path], None], expected: str
) -> None:
    """The lane's probe_append_rows cases, each a committed candidate run
    through the public gate against its base. Every one raised
    JSONDecodeError, AttributeError, KeyError, TypeError, ValueError,
    OverflowError or RecursionError out of ``verify_append_gate``."""

    candidate = base_repository(tmp_path)
    mutate(candidate.root)
    with pytest.raises(AppendError) as caught:
        run_gate(candidate)
    assert str(caught.value) == expected


def test_a_content_field_past_the_bound_is_refused_by_name(
    tmp_path: pathlib.Path,
) -> None:
    """``filters`` is part of the content address, and 5,000 deep it was
    parsed by json.loads and then recursed out of receipt.canonical. The
    decoding bound refuses it first, by name."""

    assert "filters" in GATE_SPEC.assertion_content_keys
    candidate = base_repository(tmp_path)
    # Construct the deep value as text: Python 3.11's encoder cannot write
    # a 5,000-level list, so serializing _DEEP would fail before the gate.
    row = observation_row(BASE_ROW_COUNT + 1)
    del row["filters"]
    _write_raw_line(
        candidate.root,
        jsonl_line(row)[:-1] + ',"filters":' + "[" * 5000 + "0" + "]" * 5000 + "}",
    )
    with pytest.raises(AppendError) as caught:
        run_gate(candidate)
    assert str(caught.value).startswith(
        "line 3 is not valid JSON: JSON nesting exceeds 128 levels at char "
    )


def _nested(levels: int) -> Any:
    value: Any = 0
    for _ in range(levels):
        value = [value]
    return value


def test_the_depth_bound_is_a_new_refusal_of_rows_0_6_1_accepted(
    tmp_path: pathlib.Path,
) -> None:
    """The one verdict change the decoding bound makes, pinned on both sides.

    A row is level 1, so a field holding 127 nested lists makes a row 128
    deep, which is accepted; one more level is refused. 0.6.1 accepted the
    deeper row too, as long as json.loads could parse it and the field was
    outside the content address, and so would have taken later appends on
    top of it; the bound refuses it, and every later append to a ledger
    holding it, whatever the interpreter's stack."""

    (tmp_path / "at-the-bound").mkdir()
    (tmp_path / "past-the-bound").mkdir()
    accepted = base_repository(tmp_path / "at-the-bound")
    _append_raw_row(accepted.root, note=_nested(127))
    assert run_gate(accepted).startswith("thesis-facts append check OK: 3 rows")

    refused = base_repository(tmp_path / "past-the-bound")
    _append_raw_row(refused.root, note=_nested(128))
    with pytest.raises(AppendError) as caught:
        run_gate(refused)
    assert str(caught.value).startswith(
        "line 3 is not valid JSON: JSON nesting exceeds 128 levels at char "
    )


def test_a_rewritten_deep_row_keeps_its_name_in_the_refusal(tmp_path: pathlib.Path) -> None:
    """The rewritten-line label is read with json.loads, not the bounded
    decoder, so a row json.loads can read is named as it was under 0.6.1."""

    candidate = base_repository(tmp_path)
    _rewrite_prefix_line(
        candidate.root, jsonl_line(observation_row(1, note=_nested(200)))
    )
    with pytest.raises(AppendError) as caught:
        run_gate(candidate)
    assert str(caught.value) == (
        "immutable prefix line 1 (fixture.series.observation_1) was rewritten"
    )


def test_a_prefix_row_without_a_utf8_form_is_refused_by_name() -> None:
    """A direct caller's row may hold a lone surrogate, which has no UTF-8
    bytes to hash; ``check_prefix`` refused nothing and raised
    UnicodeEncodeError. The gate itself decodes strict UTF-8 and cannot
    reach this."""

    manifest = json.dumps(
        {
            "schemaVersion": GATE_SPEC.prefix_schema_version,
            "prefixLineCount": 1,
            "lineSha256s": ["0" * 64],
            "prefixSha256": "0" * 64,
        }
    )
    with pytest.raises(AppendError, match="^line 1 is not valid UTF-8$"):
        append_gate.check_prefix(["\ud800"], manifest, SimpleNamespace(spec=GATE_SPEC))


def test_the_push_path_refuses_a_malformed_manifest_by_name(tmp_path: pathlib.Path) -> None:
    candidate = base_repository(tmp_path)
    _prefix_manifest(candidate.root, "null\n")
    with pytest.raises(AppendError) as caught:
        run_push_gate(candidate)
    assert str(caught.value) == "prefix manifest is not a JSON object"


def test_a_rewritten_base_line_that_is_not_json_is_named_by_position(
    tmp_path: pathlib.Path,
) -> None:
    """``check_append_only`` names a rewritten line by the base row's id; a
    base row that is not a JSON object has none, and asking for it raised."""

    root = tmp_path / "candidate"
    candidate = base_repository(tmp_path)
    lines = _base_lines()
    lines[1] = "not a row"
    (root / CHAIN_SPEC.state_relative).write_text(
        "".join(f"{line}\n" for line in lines), encoding="utf-8"
    )
    base = commit_candidate(candidate, "base with a malformed second line")
    candidate = Candidate(root=root, base=base)
    rewritten = _base_lines()
    (root / CHAIN_SPEC.state_relative).write_text(
        "".join(f"{line}\n" for line in rewritten), encoding="utf-8"
    )
    with pytest.raises(AppendError) as caught:
        run_gate(candidate)
    assert str(caught.value) == (
        "change rewrites existing line 2 (?); the ledger is append-only — "
        "supersede instead"
    )


def test_the_content_address_refuses_what_it_cannot_encode() -> None:
    """``expected_assertion_version_id`` is public: a row it cannot address
    is an AppendError for its callers too, never an AttributeError."""

    row = observation_row(1)
    for field, value, reason in [
        ("measure", "percent", "measure is not an object"),
        ("source", ["x"], "source is not an object"),
        ("responseArchive", "abc", "responseArchive is not an object"),
    ]:
        with pytest.raises(AppendError, match=f"^{reason}$"):
            expected_assertion_version_id({**row, field: value}, GATE_SPEC)
    with pytest.raises(AppendError, match="^assertion content is not canonical JSON: "):
        expected_assertion_version_id({**row, "value": float("nan")}, GATE_SPEC)
    # A falsy value still reads as absent, as it always has.
    for field in ("measure", "source", "responseArchive"):
        for falsy in (None, 0, "", [], {}):
            assert expected_assertion_version_id({**row, field: falsy}, GATE_SPEC).startswith(
                "av2:"
            )
# --- 0.6.2 review, L6 findings 6-8: appended rows carry the types they name


@pytest.mark.parametrize(
    "overrides, message",
    [
        pytest.param(
            {"value": True},
            "appended line 3 (fixture.series.observation_3) value is not a JSON number",
            id="value-true",
        ),
        pytest.param(
            {"observed_at": "２０２６-０７-０１"},
            "appended line 3 (fixture.series.observation_3) observed_at is not an "
            "ASCII YYYY-MM-DD calendar date",
            id="fullwidth-digits",
        ),
        pytest.param(
            {"observed_at": "٢٠٢٦-٠٧-٠١"},
            "appended line 3 (fixture.series.observation_3) observed_at is not an "
            "ASCII YYYY-MM-DD calendar date",
            id="arabic-indic-digits",
        ),
        pytest.param(
            {"observed_at": "2026-99-99"},
            "appended line 3 (fixture.series.observation_3) observed_at is not an "
            "ASCII YYYY-MM-DD calendar date",
            id="no-such-day",
        ),
        pytest.param(
            {"source_record_id": True},
            "appended line 3 source_record_id is not a string",
            id="id-true",
        ),
        pytest.param(
            {"source_record_id": {"a": 1}},
            "appended line 3 source_record_id is not a string",
            id="id-object",
        ),
        pytest.param(
            {"source_record_id": 7},
            "appended line 3 source_record_id is not a string",
            id="id-integer",
        ),
    ],
)
def test_an_appended_row_is_refused_for_a_type_its_refusals_already_name(
    tmp_path: pathlib.Path, overrides: dict[str, Any], message: str
) -> None:
    """``bool`` subclasses ``int``, ``\\d`` matches every Unicode digit, the
    date pattern had no calendar, and a record id could be any truthy value
    keyed through ``str()`` -- so ``7`` and ``"7"`` were one record, one able
    to supersede the other. Each passed a check whose refusal text says it
    is refused."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate, **overrides)
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == message


def test_a_prefix_row_keeps_the_rule_it_was_admitted_under(
    tmp_path: pathlib.Path,
) -> None:
    """The new checks apply after the frozen prefix only: an immutable row
    cannot be corrected, so a loose prefix row keeps verifying and a clean
    append over it passes."""

    assert PREFIX_LINE_COUNT == 1
    rows = [observation_row(1, value=True), observation_row(2)]
    root = tmp_path / "loose-base"
    root.mkdir()
    write_ledger(root, rows)
    write_prefix_manifest(root, rows)
    releases = root / "releases"
    releases.mkdir()
    (releases / "README.md").write_text("fixture\n", encoding="utf-8")
    git(root, "init", "--quiet")
    git(root, "config", "user.email", "fixture@example.invalid")
    git(root, "config", "user.name", "Append Gate Fixture")
    git(root, "add", "-A")
    git(root, "commit", "--quiet", "-m", "base ledger")
    candidate = Candidate(root=root, base=git(root, "rev-parse", "HEAD"))
    write_ledger(root, [*rows, observation_row(3)])
    assert "3 rows" in run_gate(candidate)


@pytest.mark.parametrize("nested", [False, True], ids=["top-level", "nested"])
def test_an_appended_row_repeating_a_json_key_is_refused(
    tmp_path: pathlib.Path, nested: bool
) -> None:
    """0.6.2 review, L6 finding 9: the last value won, and the address bound it.

    ``json.loads`` keeps the last of two equal keys, so a row reading
    ``"value": 3.0, ..., "value": 999.0`` was accepted and its
    ``assertionVersion.id`` computed over 999.0, while a first-wins reader
    of the same bytes sees 3.0 and a strict one refuses the row.
    """

    candidate = base_repository(tmp_path)
    rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)]
    # The address is computed over the value json.loads keeps: the last one.
    rows.append(observation_row(BASE_ROW_COUNT + 1, value=999.0))
    lines = [jsonl_line(row) for row in rows]
    if nested:
        lines[-1] = lines[-1].replace(
            '"measure":{', '"measure":{"unit":"shadowed",', 1
        )
        key = "unit"
    else:
        lines[-1] = '{"value":3.0,' + lines[-1][1:]
        key = "value"
    assert lines[-1].count(f'"{key}":') == 2
    path = candidate.root / CHAIN_SPEC.state_relative
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    assert str(refusal.value) == f"appended line 3 repeats the JSON key '{key}'"


# --- 0.6.2 review, L6 finding 10: "exactly" means as JSON values


def _rewrite_prefix_count(candidate: Candidate, count: object) -> None:
    path = candidate.root / CHAIN_SPEC.prefix_relative
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["prefixLineCount"] = count
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


@pytest.mark.parametrize("count", [True, 1.0], ids=["true", "float"])
def test_a_prefix_count_equal_only_in_python_is_refused(
    tmp_path: pathlib.Path, count: object
) -> None:
    """``true`` and ``1.0`` are not the JSON value ``1``, but ``!=`` let
    either stand for the base's frozen count, and the success line printed
    "immutable prefix True"."""

    candidate = base_repository(tmp_path)
    append_one_row(candidate)
    _rewrite_prefix_count(candidate, count)
    with pytest.raises(
        AppendError,
        match="immutable prefix manifest prefixLineCount is not a JSON integer",
    ):
        run_gate(candidate)
    with pytest.raises(
        AppendError,
        match="immutable prefix manifest prefixLineCount is not a JSON integer",
    ):
        run_push_gate(candidate)


def test_same_json_compares_types_as_well_as_values() -> None:
    from receipt.append_gate import _same_json

    assert _same_json({"a": [1, "x"]}, {"a": [1, "x"]})
    assert not _same_json(True, 1)
    assert not _same_json(1.0, 1)
    assert not _same_json([1], [True])
    assert not _same_json({"a": 1}, {"a": 1, "b": 2})


def test_a_base_prefix_manifest_that_is_not_json_is_an_append_error(
    tmp_path: pathlib.Path,
) -> None:
    candidate = base_repository(tmp_path)
    (candidate.root / CHAIN_SPEC.prefix_relative).write_text("[" * 100_000, encoding="utf-8")
    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", "unreadable base manifest")
    base = git(candidate.root, "rev-parse", "HEAD")
    write_prefix_manifest(
        candidate.root, [observation_row(number) for number in range(1, 3)]
    )
    append_one_row(candidate)
    with pytest.raises(
        AppendError, match="immutable prefix manifest is not valid JSON"
    ):
        run_gate(candidate, base_ref=base)


@pytest.mark.parametrize("levels", [127, 128, 100_000])
def test_a_base_prefix_manifest_is_read_under_the_depth_bound(
    tmp_path: pathlib.Path, levels: int
) -> None:
    """The base manifest is decoded by ``receipt._bounded_json``, like the
    candidate's. With ``json.loads`` alone, a base manifest nested past the
    interpreter's stack was refused on 3.11-3.13 and could be read, and its
    three compared fields found equal, from 3.14 wherever the thread had
    stack to spare (#109). The manifest object is one level, so a field
    holding 127 nested lists is the bound; one more is refused, on every
    interpreter, by the refusal an unreadable base manifest always got."""

    candidate = base_repository(tmp_path)
    path = candidate.root / CHAIN_SPEC.prefix_relative
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["note"] = _nested(levels) if levels < 1000 else None
    text = json.dumps(manifest)
    if levels >= 1000:
        # Too deep for json.dumps to write; spelled out instead.
        text = text.replace("null", "[" * levels + "0" + "]" * levels)
    path.write_text(text + "\n", encoding="utf-8")
    git(candidate.root, "add", "-A")
    git(candidate.root, "commit", "--quiet", "-m", f"base manifest {levels} deep")
    base = git(candidate.root, "rev-parse", "HEAD")
    write_prefix_manifest(
        candidate.root,
        [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)],
    )
    append_one_row(candidate)

    if levels == 127:
        assert run_gate(candidate, base_ref=base).startswith(
            "thesis-facts append check OK: 3 rows"
        )
        return
    with pytest.raises(AppendError) as caught:
        run_gate(candidate, base_ref=base)
    assert str(caught.value) == (
        f"base {base} immutable prefix manifest is not valid JSON"
    )


def test_a_gate_only_proposal_cannot_rewrite_a_ledger_its_spec_left_unclassified(
    tmp_path: pathlib.Path,
) -> None:
    """0.6.2 review, L6 finding 11: the ledger is the verdict's subject.

    A consumer spec whose ``data_surface`` missed ``ledger/**`` let a
    proposal that added a gate file and rewrote an existing ledger row
    return the gate-only verdict, the rewrite reported only as an
    "unclassified change". The ledger and its prefix manifest are refused
    as unclassified gate-only changes whatever the spec's surfaces say.
    """

    import dataclasses

    spec = dataclasses.replace(
        GATE_SPEC, data_surface=frozenset({"releases/manifests/**"})
    )
    candidate = base_repository(tmp_path)
    rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)]
    rows[1] = observation_row(2, value=12345.0)
    write_ledger(candidate.root, rows)
    add_gate_file(candidate)
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == (
        "gate-only proposal changes unclassified ledger state path(s): "
        f"['{CHAIN_SPEC.state_relative.as_posix()}']"
    )


def test_a_row_id_cannot_forge_a_line_in_a_refusal(tmp_path: pathlib.Path) -> None:
    """0.6.2 review, L6 finding 12: refusal texts quoted row ids verbatim.

    A ``source_record_id`` holding a newline put an attacker-authored
    ``thesis-facts append check OK`` line into the refusal a reviewer reads.
    Unprintable characters are escaped now; printable ids, every id the
    differential harness binds among them, are quoted exactly as before.
    """

    forged = (
        "x\nthesis-facts append check OK: 3 rows, immutable prefix 1, "
        "+1 appended vs base\ny"
    )
    candidate = base_repository(tmp_path)
    append_one_row(candidate, source_record_id=forged, value="not a number")
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate)
    message = str(refusal.value)
    assert "\n" not in message
    assert message == (
        "line 3 (x\\nthesis-facts append check OK: 3 rows, immutable prefix 1, "
        "+1 appended vs base\\ny) has no numeric value"
    )


def test_printable_row_ids_are_quoted_unchanged() -> None:
    from receipt.append_gate import _shown

    for value in ("fixture.series.observation_3", "café 東京", 7, None):
        assert _shown(value) == str(value)
    assert _shown("a‮b") == "a\\u202eb"
    assert _shown("a\x1b[2Kb") == "a\\x1b[2Kb"


@pytest.mark.parametrize(
    "change, relative",
    [
        pytest.param("rewrite-row", CHAIN_SPEC.state_relative, id="rewrite-row"),
        pytest.param("corrupt-prefix", CHAIN_SPEC.prefix_relative, id="corrupt-prefix"),
        pytest.param("change-mode", CHAIN_SPEC.state_relative, id="ledger-mode"),
        pytest.param("change-mode", CHAIN_SPEC.prefix_relative, id="prefix-mode"),
    ],
)
def test_gate_classification_never_permits_a_ledger_state_change(
    tmp_path: pathlib.Path, change: str, relative: pathlib.PurePosixPath
) -> None:
    """Invariant: a gate-classified path never changes ledger state.

    Gate-only verification skips the append, prefix and state-mode checks,
    so classification must not allow any of those changes before its return.
    """

    spec = replace(
        GATE_SPEC,
        data_surface=frozenset({"releases/manifests/**"}),
        gate_surface=GATE_SPEC.gate_surface | {"ledger/**"},
    )
    candidate = base_repository(tmp_path)
    if change == "rewrite-row":
        rows = [observation_row(number) for number in range(1, BASE_ROW_COUNT + 1)]
        rows[1] = observation_row(2, value=12345.0)
        write_ledger(candidate.root, rows)
    elif change == "corrupt-prefix":
        (candidate.root / relative).write_text("not JSON\n", encoding="utf-8")
    else:
        (candidate.root / relative).chmod(0o755)
    add_gate_file(candidate)
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == (
        f"gate-only proposal changes ledger state path(s): ['{relative.as_posix()}']"
    )


@pytest.mark.parametrize("state_kind", ["ledger", "prefix"])
def test_gate_classification_never_permits_a_state_ancestor_change(
    tmp_path: pathlib.Path, state_kind: str
) -> None:
    """A gate-classified ancestor is state too, even with regular leaves.

    The base has a blob where one state ancestor belongs; the candidate
    restores that directory with regular state files. A gate-only verdict
    cannot claim unchanged state merely because those paths match GATE.
    """

    candidate = base_repository(tmp_path)
    chain = replace(
        CHAIN_SPEC,
        state_relative=pathlib.PurePosixPath("state/observations/rows.jsonl"),
        prefix_relative=pathlib.PurePosixPath("metadata/prefix/frozen.json"),
    )
    for old, new in (
        (CHAIN_SPEC.state_relative, chain.state_relative),
        (CHAIN_SPEC.prefix_relative, chain.prefix_relative),
    ):
        target = candidate.root / new
        target.parent.mkdir(parents=True)
        (candidate.root / old).rename(target)
    (candidate.root / "ledger").rmdir()
    commit_candidate(candidate, "separate nested state paths")
    relative = chain.state_relative if state_kind == "ledger" else chain.prefix_relative
    ancestor = relative.parts[0]
    ancestor_path = candidate.root / ancestor
    saved = tmp_path / "saved-state-directory"
    ancestor_path.rename(saved)
    ancestor_path.write_text("base state ancestor is a blob\n", encoding="utf-8")
    candidate = replace(candidate, base=commit_candidate(candidate, "blob state ancestor"))
    ancestor_path.unlink()
    saved.rename(ancestor_path)
    add_gate_file(candidate)
    spec = replace(
        GATE_SPEC,
        chain=chain,
        data_surface=frozenset({"releases/manifests/**"}),
        gate_surface=GATE_SPEC.gate_surface
        | {"state", "state/**", "metadata", "metadata/**"},
    )
    with pytest.raises(AppendError) as refusal:
        run_gate(candidate, spec=spec)
    assert str(refusal.value) == (
        "gate-only proposal changes ledger state path(s): "
        f"{sorted([ancestor, relative.as_posix()])}"
    )
