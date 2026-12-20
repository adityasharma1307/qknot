"""Limit 1: classical and pqc modes label a partly-checked bundle as partial.

CLASSICAL and PQC modes check only part of what a hybrid binding declares.
They keep `verified` true (existing callers depend on it) but must say, in the
report, that the result is partial, and which declared algorithms were not
checked. "Hybrid" is decided from the signed binding's declared algorithms,
never from the signatures present, so a stripped partner still counts.
STRICT is unchanged.
"""
from __future__ import annotations

import base64
import json

import pytest

pytest.importorskip("cryptography", reason="needs `cryptography`")
pytest.importorskip("dilithium_py", reason="needs `dilithium-py`")

from qknot.signing.backends import Exposure  # noqa: E402
from qknot.signing.bundle import build_bundle, parse_bundle  # noqa: E402
from qknot.signing.sign import (  # noqa: E402
    VerificationFailed,
    VerifyMode,
    keygen,
    sign,
    verify,
)

SEED = b"\x5c" * 32
CONTEXT = b"partial-modes"
CLASSICAL_SUMMARY = "classical signature valid, binding not enforced, PQ signature not checked"
PQC_SUMMARY = ("post-quantum signature valid, binding not enforced, classical "
               "signature not checked")


@pytest.fixture(scope="module")
def artefact(tmp_path_factory):
    path = tmp_path_factory.mktemp("partial") / "model.bin"
    path.write_bytes(b"partial-mode weights" * 50)
    return path


def _signed(artefact, suite):
    keys = keygen(suite=list(suite), seed=SEED)
    return sign(artefact, keys, exposure=Exposure.OFFLINE, context=CONTEXT)


@pytest.fixture(scope="module")
def bundles(artefact):
    out = {}
    for suite in (("ed25519", "ml-dsa-87"), ("ecdsa-p256", "ml-dsa-87"),
                  ("ed25519",), ("ml-dsa-87",)):
        out["+".join(suite)] = build_bundle(_signed(artefact, suite))
    return out


def _without(bundle, keyid):
    copy = json.loads(json.dumps(bundle))
    copy["dsseEnvelope"]["signatures"] = [
        s for s in copy["dsseEnvelope"]["signatures"] if s["keyid"] != keyid]
    return parse_bundle(copy)


def _intact(bundle):
    return parse_bundle(json.loads(json.dumps(bundle)))


HYBRIDS = [("ed25519+ml-dsa-87", "ed25519"), ("ecdsa-p256+ml-dsa-87", "ecdsa-p256")]


# ---------------------------------------------------------------------------
# Classical mode on a hybrid binding
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("suite,classical", HYBRIDS)
@pytest.mark.parametrize("strip_pq", [False, True], ids=["intact", "pq-stripped"])
def test_classical_mode_on_a_hybrid_is_partial(artefact, bundles, suite,
                                               classical, strip_pq):
    signed = (_without(bundles[suite], "ml-dsa-87") if strip_pq
              else _intact(bundles[suite]))
    report = verify(artefact, signed, mode=VerifyMode.CLASSICAL, context=CONTEXT)
    assert report["verified"] is True
    assert report["status"] == "partial"
    assert report["summary"] == CLASSICAL_SUMMARY
    assert "binding not enforced" in report["summary"]
    assert "PQ signature not checked" in report["summary"]
    assert report["algorithms_declared_not_checked"] == ["ml-dsa-87"]
    assert report["algorithms_checked"] == [classical]


def test_partial_report_distinguishes_present_from_absent_partner(artefact, bundles):
    intact = verify(artefact, _intact(bundles["ed25519+ml-dsa-87"]),
                    mode=VerifyMode.CLASSICAL, context=CONTEXT)
    stripped = verify(artefact, _without(bundles["ed25519+ml-dsa-87"], "ml-dsa-87"),
                      mode=VerifyMode.CLASSICAL, context=CONTEXT)
    assert intact["algorithms_present_but_unchecked"] == ["ml-dsa-87"]
    assert stripped["algorithms_present_but_unchecked"] == []
    assert (intact["algorithms_declared_not_checked"]
            == stripped["algorithms_declared_not_checked"] == ["ml-dsa-87"])


# ---------------------------------------------------------------------------
# PQC mode on a hybrid binding
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("suite,classical", HYBRIDS)
@pytest.mark.parametrize("strip_classical", [False, True],
                         ids=["intact", "classical-stripped"])
def test_pqc_mode_on_a_hybrid_is_partial(artefact, bundles, suite, classical,
                                         strip_classical):
    signed = (_without(bundles[suite], classical) if strip_classical
              else _intact(bundles[suite]))
    report = verify(artefact, signed, mode=VerifyMode.PQC, context=CONTEXT)
    assert report["verified"] is True
    assert report["status"] == "partial"
    assert report["summary"] == PQC_SUMMARY
    assert report["algorithms_declared_not_checked"] == [classical]
    assert report["algorithms_checked"] == ["ml-dsa-87"]


# ---------------------------------------------------------------------------
# Single-family bundles in their own mode are full
# ---------------------------------------------------------------------------
def test_classical_only_bundle_in_classical_mode_is_full(artefact, bundles):
    report = verify(artefact, _intact(bundles["ed25519"]),
                    mode=VerifyMode.CLASSICAL, context=CONTEXT)
    assert report["verified"] is True
    assert report["status"] == "full"
    assert "summary" not in report
    assert "algorithms_declared_not_checked" not in report


def test_pq_only_bundle_in_pqc_mode_is_full(artefact, bundles):
    report = verify(artefact, _intact(bundles["ml-dsa-87"]),
                    mode=VerifyMode.PQC, context=CONTEXT)
    assert report["verified"] is True
    assert report["status"] == "full"
    assert "summary" not in report
    assert "algorithms_declared_not_checked" not in report


# ---------------------------------------------------------------------------
# STRICT is unchanged
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("suite,classical", HYBRIDS)
def test_strict_on_an_intact_hybrid_is_full(artefact, bundles, suite, classical):
    report = verify(artefact, _intact(bundles[suite]), mode=VerifyMode.STRICT,
                    context=CONTEXT)
    assert report["verified"] is True
    assert report["status"] == "full"
    assert "summary" not in report
    assert "algorithms_declared_not_checked" not in report
    assert report["binding_enforced"] is True


@pytest.mark.parametrize("suite,classical", HYBRIDS)
@pytest.mark.parametrize("strip", ["pq", "classical"])
def test_strict_rejects_a_stripped_hybrid(artefact, bundles, suite, classical, strip):
    keyid = "ml-dsa-87" if strip == "pq" else classical
    with pytest.raises(VerificationFailed):
        verify(artefact, _without(bundles[suite], keyid), mode=VerifyMode.STRICT,
               context=CONTEXT)


def _edit_statement(bundle, edit):
    copy = json.loads(json.dumps(bundle))
    statement = json.loads(base64.b64decode(copy["dsseEnvelope"]["payload"]))
    edit(statement)
    copy["dsseEnvelope"]["payload"] = base64.b64encode(
        json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    return copy


@pytest.mark.parametrize("suite,classical", HYBRIDS)
def test_strict_rejects_an_edited_suite(artefact, bundles, suite, classical):
    def edit(statement):
        statement["subject"][0]["algorithmBinding"]["algorithms"] = [classical]
        statement["subject"][0]["algorithmBinding"]["suite"] = classical

    edited = _edit_statement(bundles[suite], edit)
    edited["dsseEnvelope"]["signatures"] = [
        s for s in edited["dsseEnvelope"]["signatures"] if s["keyid"] == classical]
    with pytest.raises(VerificationFailed):
        verify(artefact, parse_bundle(edited), mode=VerifyMode.STRICT, context=CONTEXT)


@pytest.mark.parametrize("suite,classical", HYBRIDS)
def test_strict_rejects_a_deleted_binding(artefact, bundles, suite, classical):
    edited = _edit_statement(
        bundles[suite], lambda s: s["subject"][0].pop("algorithmBinding"))
    with pytest.raises((VerificationFailed, ValueError)):
        verify(artefact, parse_bundle(edited), mode=VerifyMode.STRICT, context=CONTEXT)
