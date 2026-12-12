"""The public verifier consumes data only, including via its old flag names."""

import hashlib
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, strategies as st

from receipt.cli import main
from receipt.verify import MAX_POLICY_BYTES, VerifySpecError, load_spec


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


def test_policy_retains_responder_pairs(tmp_path):
    policy = json.loads(POLICY)
    anchor = policy["chain"]["anchors"]["alpha"]
    anchor["additional_signers"] = [
        {"certificate_sha256": "e" * 64, "spki_sha256": "f" * 64}
    ]
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(policy))
    loaded = load_spec(path).verification.chain.anchors["alpha"]
    (signer,) = loaded.additional_signers
    assert signer.certificate_sha256 == "e" * 64
    assert signer.spki_sha256 == "f" * 64
