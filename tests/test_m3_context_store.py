"""D7/A7: freeze independent Git-process availability before any correction.

A7 context-scoped availability awaits separate maintainer approval. Payload
warming and completed selection warming are intentionally distinct: selection's
child is closed before an entered reader starts. Both observation orders retain
logical entry/blob admission and complete SnapshotWork, even on refusal.

Tamper overwrites equal-length compressed payload bytes in place (no truncation,
SIGBUS or timing race). Replacement unlinks old pack files and installs a new
pack. Duplicate layout mutations affect the pack, retaining the loose target;
additional duplicate controls mutate the loose side and both stores explicitly.
"""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zlib

import pytest

from m1_fixture import RawRepo
from m3_fixture import Trace, authenticated_m3_oracle, compare, repo, work
from m3_store_expected import CASE_TRACE, TRACES, expected_index

PAYLOAD = b"payload\n"
FORGED = b"PAYLOAD\n"
TARGET = "c2981a9931b383b5eb128dc5e3505654ab5269b6"


def _loose(root, oid):
    return root / ".git" / "objects" / oid[:2] / oid[2:]


def _tamper_pack(repo, target):
    packdir = repo.root / ".git/objects/pack"
    index, = packdir.glob("*.idx")
    records = repo.git("verify-pack", "-v", str(index)).splitlines()
    record, = [line.split() for line in records if line.startswith(target.encode() + b" ")]
    position = int(record[4])
    pack = index.with_suffix(".pack")
    data = bytearray(pack.read_bytes())
    while data[position] & 0x80:
        position += 1
    position += 1
    decompressor = zlib.decompressobj()
    assert decompressor.decompress(data[position:]) == PAYLOAD
    length = len(data[position:]) - len(decompressor.unused_data)
    # Git's selected compression level need not equal zlib's default.
    candidates = [zlib.compress(FORGED, level) for level in range(1, 10)]
    replacement = next(value for value in candidates if len(value) == length)
    data[position:position + length] = replacement
    pack.chmod(0o600)
    with pack.open("r+b") as handle:
        handle.write(data)


def d7(m, fixture, patch, layout, mutation, warmth, source, order):
    root = fixture.root.parent / "store"
    if root.exists():
        shutil.rmtree(root)
    repo = RawRepo(root)
    commit = repo.commit((("file", "100644", PAYLOAD),))
    repo.git("update-ref", "HEAD", commit)
    assert repo.hash(PAYLOAD) == TARGET
    loose = _loose(root, TARGET)
    saved = loose.read_bytes()
    packdir = root / ".git/objects/pack"
    if layout != "loose":
        repo.git("repack", "-ad")
        repo.git("prune-packed")
        assert not loose.exists()
        if layout == "duplicate":
            loose.parent.mkdir(exist_ok=True)
            loose.write_bytes(saved)
    replacement_files = []
    if mutation.startswith("replace") and layout != "loose":
        unrelated = repo.hash(b"unrelated\n")
        destination = root / "replacement"
        destination.mkdir()
        wanted = [unrelated] + ([TARGET] if mutation == "replace-keep" else [])
        repo.git("pack-objects", str(destination / "pack"),
                 data=("\n".join(wanted) + "\n").encode())
        replacement_files = list(destination.iterdir())
    s = m.snapshot
    selection_children = []
    original_close = s._BatchReader.close
    def remember_close(batch):
        original_close(batch)
        selection_children.append(batch.process.poll() is not None)
    with patch.context() as selection_patch:
        selection_patch.setattr(s._BatchReader, "close", remember_close)
        a, b = s.TreeSnapshot.select(root, commit), s.TreeSnapshot.select(root, commit)
    assert selection_children == [True, True]
    assert a.batch_pid is b.batch_pid is None
    trace = Trace(a, b)
    with a, b:
        distinct = a.batch_pid != b.batch_pid
        for index, subject in enumerate((a, b)):
            if warmth & (1 << index):
                if source == "payload":
                    trace.call(f"warm {index}", lambda s=subject: s.blob(s.entry("file"), limit=100))
                else:
                    # A repeated selection warms a real temporary Git child,
                    # which is closed; none of its Python or Git caches is adopted.
                    with patch.context() as selection_patch:
                        selection_patch.setattr(s._BatchReader, "close", remember_close)
                        extra = s.TreeSnapshot.select(root, commit)
                    assert extra.batch_pid is None
        removed = 0
        target_store = "loose" if layout == "loose" or mutation.endswith("loose") else "pack"
        if mutation in {"remove", "remove-loose", "remove-all", "replace-keep", "replace-omit"}:
            if target_store == "loose" or mutation == "remove-all":
                if loose.exists():
                    loose.unlink()
            if target_store == "pack" or mutation == "remove-all":
                for path in packdir.iterdir():
                    if path.suffix in {".pack", ".idx", ".rev"}:
                        path.unlink()
                        removed += 1
        if mutation == "replace-keep" and layout == "loose":
            loose.write_bytes(saved)
        elif mutation.startswith("replace"):
            for path in replacement_files:
                shutil.copyfile(path, packdir / path.name)
        if mutation in {"tamper", "tamper-loose"}:
            if target_store == "loose":
                loose.chmod(0o600)
                loose.write_bytes(zlib.compress(b"blob 8\0" + FORGED))
            else:
                _tamper_pack(repo, TARGET)
        for subject in (a, b):
            subject._state.batch._headers.clear()
            assert subject._state.batch._headers == {}
        for index in order:
            subject = (a, b)[index]
            trace.call(f"read {index}", lambda s=subject: s.blob(s.entry("file"), limit=100))
        # Snapshot close notes belong to the same observable trace.
        resources = [(x.temporary_directory, x._state.batch.process) for x in (a, b)]
    return {"events": trace.events, "separate_pids": distinct,
            "removed_pack_files": removed, "selection_children_reaped": selection_children,
            "closed": [a._state.closed, b._state.closed],
            "physical_cleanup": [[not path.exists(), process.poll() is not None] for path, process in resources],
            "final": work(a, b)}


CASES = {
    f"D7-{layout}-{mutation}-{warmth}-{source}-{''.join(map(str, order))}":
        (d7, layout, mutation, warmth, source, order)
    for layout in ("loose", "packed", "duplicate")
    for mutation in (("unchanged", "remove", "tamper", "replace-keep", "replace-omit") +
                     (("remove-loose", "tamper-loose", "remove-all") if layout == "duplicate" else ()))
    for warmth in range(4)
    for source in ("payload", "selection")
    for order in ((0, 1), (1, 0))
}


def _parse_git_version(output):
    match = re.match(rb"git version (\d+)\.(\d+)\.(\d+)", output)
    assert match, f"unrecognized git version output: {output!r}"
    return tuple(map(int, match.groups()))


@pytest.fixture(scope="session")
def git_version():
    # The git on PATH, which is also the one receipt starts.
    return _parse_git_version(subprocess.check_output(["git", "version"]))


@pytest.mark.parametrize("output, version", [
    (b"git version 2.50.1 (Apple Git-155)\n", (2, 50, 1)),
    (b"git version 2.53.0\n", (2, 53, 0)),
])
def test_git_version_is_parsed(output, version):
    assert _parse_git_version(output) == version


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_expected_trace_follows_the_copy_git_reads(platform):
    def at(*version):
        return {case: expected_index(case, platform, version) for case in CASES}

    loose_read, packed_read = at(2, 53, 0), at(2, 52, 0)
    assert at(2, 56, 0) == loose_read
    assert at(2, 50, 1) == at(2, 52, 9) == packed_read
    # Reading the loose copy is what CASE_TRACE records for both families.
    duplicate_tamper = {case for case in CASES if case.startswith("D7-duplicate-tamper-")}
    assert len(duplicate_tamper) == 32
    assert all(loose_read[case] == CASE_TRACE[case] for case in duplicate_tamper)
    # Where a warmed pack keeps serving (macOS), the two cases that warm both
    # readers' own children see the same trace from either copy.
    same = {"D7-duplicate-tamper-3-payload-01", "D7-duplicate-tamper-3-payload-10"}
    assert ({case for case in CASES if packed_read[case] != loose_read[case]}
            == duplicate_tamper - (same if platform == "darwin" else set()))
    for case in duplicate_tamper:
        _, _, warmth, source, _ = CASES[case][1:]
        for label, result, _ in TRACES[packed_read[case]]["trace"]["events"]:
            action, reader = label.split()
            warmed = source == "payload" and warmth & (1 << int(reader))
            if (action == "warm" or "tamper-loose" in case
                    or (platform == "darwin" and warmed)):
                assert result == {"value": {"bytes": PAYLOAD.hex()}}
            else:
                assert result["message"] == f"object {TARGET} does not hash to its name"


def test_no_expected_trace_accepts_forged_bytes():
    assert FORGED.hex() not in json.dumps(TRACES)


@pytest.mark.parametrize("case", CASES)
def test_independent_store_availability(repo, monkeypatch, git_version, case):
    probe, *args = CASES[case]
    index = expected_index(case, sys.platform, git_version)
    if index is None:
        # Host-dependent case with no recorded observation for this platform:
        # the legacy and live legs are still compared; the observed trace is
        # printed so it can be recorded in m3_store_expected.HOST_CASE_TRACE.
        observed = compare(probe, repo, monkeypatch, *args)
        pytest.fail(f"unrecorded host observation for {case} on {sys.platform}: "
                    + json.dumps(observed, sort_keys=True))
    compare(probe, repo, monkeypatch, *args, expected=TRACES[index])
