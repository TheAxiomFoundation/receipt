"""The public verifier consumes data only, including via its old flag names."""

import hashlib
import importlib.util
import json
from dataclasses import asdict, replace
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, strategies as st

from corpus_fixture import corpus_spec
from receipt.cli import main
from receipt.release_chain import PinnedSigner
from receipt.verify import (
    MAX_POLICY_BYTES,
    VerificationSpec,
    VerifySpecError,
    load_spec,
)


@pytest.mark.parametrize("module", ["attest", "tsa"])
def test_retired_ports_are_absent(module):
    assert importlib.util.find_spec(f"receipt.{module}") is None


@pytest.mark.parametrize("option", ["--spec", "--policy"])
@pytest.mark.parametrize("pinned", [True, False])
def test_legacy_module_is_data(tmp_path, capsys, option, pinned):
    marker = tmp_path / "ran"
    source = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n".encode()
    path = tmp_path / "spec.py"
    path.write_bytes(source)
    args = ["verify", option, str(path), "--json"]
    if pinned:
        args += [f"--expect-{option[2:]}-sha256", hashlib.sha256(source).hexdigest()]
    assert main(args) == 2
    assert not marker.exists()
    result = json.loads(capsys.readouterr().out)
    assert result["passesCompleted"] == []
    assert result["stage"] == "spec"
    assert "JSON" in result["failure"]


POLICY = Path(__file__).with_name("policy.json").read_bytes()


@given(st.text(min_size=1, max_size=100).filter(lambda value: "\0" not in value))
def test_policy_digest_binds_the_exact_input(name):
    policy = json.loads(POLICY)
    policy["name"] = name
    raw = json.dumps(policy, ensure_ascii=False).encode()
    with TemporaryDirectory() as directory:
        path = Path(directory) / "policy.json"
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        assert load_spec(path, expect_sha256=digest).verification.name == name
        path.write_bytes(raw + b"\n")
        with pytest.raises(VerifySpecError, match="not the expected spec"):
            load_spec(path, expect_sha256=digest)


@pytest.mark.parametrize(
    "source, reason",
    [
        (
            POLICY.replace(b'"alpha": {', b'"alpha": {"filename":"x",'),
            "duplicate field",
        ),
        (POLICY.replace(b'"chain": {', b'"chain": {"extra":false,'), "unknown chain"),
        (POLICY.replace(b'"schema":', b'"other":'), "missing policy"),
        (POLICY.replace(b"policy/v1", b"policy/v2"), "expected schema"),
        (POLICY.replace(b'"rules"', b'"./rules"'), "normalized POSIX"),
        (POLICY.replace(b'".yaml"', b'".yaml", ".yaml"'), "duplicate"),
        (POLICY.replace(b'"public"', b"null"), "nonempty string"),
        (
            POLICY.replace(b'"corpus": {', b'"corpus": {"journal_row_capacity":true,'),
            "integer",
        ),
        (POLICY.replace(b"loaded-spec-test", b"\xff"), "utf-8"),
        (POLICY.replace(b"loaded-spec-test", rb"\ud800"), "utf-8"),
        (b"[" * 129 + b"]" * 129, "nesting"),
        (b" " * (MAX_POLICY_BYTES + 1), "exceeds"),
    ],
)
def test_policy_refuses_invalid_data(tmp_path, source, reason):
    path = tmp_path / "policy.json"
    path.write_bytes(source)
    with pytest.raises(VerifySpecError, match=reason):
        load_spec(path)


def test_migration_preserves_the_whole_verification_spec(tmp_path):
    """A reviewed Python spec with all optional fields set survives translation."""
    path = tmp_path / "policy.json"
    path.write_bytes(POLICY)
    chain = load_spec(path).verification.chain
    responder = PinnedSigner(certificate_sha256="e" * 64, spki_sha256="f" * 64)
    anchor = replace(chain.anchors["alpha"], additional_signers=(responder,))
    original = VerificationSpec(
        name="migration",
        chain=replace(chain, anchors={"alpha": anchor}, name_repertoire="posix-bytes"),
        corpus=corpus_spec(name_repertoire="posix-bytes", journal_row_capacity=1234),
        anchor_set_sha256="1" * 64,
    )

    def encode(value):
        if isinstance(value, PurePosixPath):
            return value.as_posix()
        if isinstance(value, frozenset):
            return sorted(value)
        raise TypeError(type(value))

    document = asdict(original)
    del document["journal_relative"]  # Derived from the chain, never supplied.
    document["schema"] = "receipt-policy/v1"
    raw = json.dumps(document, default=encode).encode()
    path.write_bytes(raw)
    loaded = load_spec(path, expect_sha256=hashlib.sha256(raw).hexdigest())
    assert loaded.verification == original


def test_unset_anchor_pin_must_be_omitted(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(dict(json.loads(POLICY), anchor_set_sha256=None)))
    with pytest.raises(VerifySpecError, match="anchor_set_sha256"):
        load_spec(path)
