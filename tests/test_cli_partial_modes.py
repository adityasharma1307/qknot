"""Limit 1 at the CLI: a partial result must not print the plain VERIFIED line.

Exit code stays 0 for partial results (tests/test_cli.py pins it for
--mode classical); the headline changes to PARTIAL plus the summary.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("typer", reason="needs `typer`")
pytest.importorskip("cryptography", reason="needs `cryptography`")
pytest.importorskip("dilithium_py", reason="needs `dilithium-py`")

from typer.testing import CliRunner  # noqa: E402

from qknot.cli import app  # noqa: E402

runner = CliRunner()
SEED = "5d" * 32


def _flat(output: str) -> str:
    return " ".join(output.split())


def _lines(output: str) -> list[str]:
    return [line.strip() for line in output.splitlines()]


@pytest.fixture
def artefact(tmp_path):
    path = tmp_path / "model.bin"
    path.write_bytes(b"cli partial weights" * 40)
    return path


def _sign(tmp_path, artefact, suite, name="b.json"):
    out = tmp_path / name
    result = runner.invoke(app, [
        "sign", str(artefact), "--out", str(out), "--suite", suite,
        "--context", "model-release", "--seed", SEED, "--no-beacon",
    ])
    assert result.exit_code == 0, result.output
    return out


def _strip(path, keyid):
    bundle = json.loads(path.read_text(encoding="utf-8"))
    bundle["dsseEnvelope"]["signatures"] = [
        s for s in bundle["dsseEnvelope"]["signatures"] if s["keyid"] != keyid]
    stripped = path.with_name(path.stem + f".no-{keyid}.json")
    stripped.write_text(json.dumps(bundle), encoding="utf-8")
    return stripped


def _verify(artefact, bundle, mode):
    return runner.invoke(app, ["verify", str(artefact), "--bundle", str(bundle),
                               "--context", "model-release", "--mode", mode])


@pytest.mark.parametrize("mode,strip", [
    ("classical", "ml-dsa-87"),
    ("classical", None),
    ("pqc", None),
    ("pqc", "ed25519"),
])
def test_partial_result_prints_partial_not_verified(tmp_path, artefact, mode, strip):
    bundle = _sign(tmp_path, artefact, "ed25519+ml-dsa-87")
    if strip:
        bundle = _strip(bundle, strip)
    result = _verify(artefact, bundle, mode)
    assert result.exit_code == 0, result.output
    assert "VERIFIED" not in _lines(result.output)
    assert "PARTIAL" in _lines(result.output)
    assert "binding not enforced" in _flat(result.output)
    not_checked = "PQ signature not checked" if mode == "classical" \
        else "classical signature not checked"
    assert not_checked in _flat(result.output)


def test_classical_only_bundle_still_prints_verified(tmp_path, artefact):
    bundle = _sign(tmp_path, artefact, "ed25519")
    result = _verify(artefact, bundle, "classical")
    assert result.exit_code == 0, result.output
    assert "VERIFIED" in _lines(result.output)
    assert "PARTIAL" not in _lines(result.output)


def test_strict_hybrid_still_prints_verified(tmp_path, artefact):
    bundle = _sign(tmp_path, artefact, "ed25519+ml-dsa-87")
    result = _verify(artefact, bundle, "strict")
    assert result.exit_code == 0, result.output
    assert "VERIFIED" in _lines(result.output)
    assert "PARTIAL" not in _lines(result.output)


def test_registration_path_does_not_claim_verified_and_attributed_when_partial(
        tmp_path):
    from tests.signing.test_registration_chain import Harness
    from tests.test_cli_registration import _signed_artefact_files, _write_bundle

    h = Harness()
    artefact, art_bundle = _signed_artefact_files(tmp_path, h)
    reg_bundle, roots, key = _write_bundle(tmp_path, h)
    result = runner.invoke(app, ["verify", str(artefact),
                                 "--bundle", str(art_bundle),
                                 "--registration", str(reg_bundle),
                                 "--fulcio-roots", str(roots),
                                 "--log-key", str(key),
                                 "--mode", "classical"])
    assert result.exit_code == 0, result.output
    assert "VERIFIED AND ATTRIBUTED" not in result.output
    assert "PARTIAL" in _lines(result.output)
    assert "PQ signature not checked" in _flat(result.output)
