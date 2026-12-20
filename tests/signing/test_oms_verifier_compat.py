"""Limit 2: qknot bundles that an unmodified model_signing 1.1.1 can verify.

Scope (see docs/OMS-COMPATIBILITY.md):
  * suites whose classical signature is ECDSA P-256 (ecdsa-p256+ml-dsa-87,
    ecdsa-p256), at the default sha3-256 digest;
  * not the default Ed25519 suite (model_signing key mode is EC only);
  * not bundles signed with digest_algorithm="sha256" (qknot reads its own
    artefact digest from subject.digest["sha256"] there, so the OMS root cannot
    go in that slot).

The first half checks the statement shape model_signing relies on, offline and
without model_signing. The second half runs the real model_signing verifier
and is skipped when it is not installed; it must not become a dependency.
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
from pathlib import Path

import pytest

pytest.importorskip("cryptography", reason="needs `cryptography`")
pytest.importorskip("dilithium_py", reason="needs `dilithium-py`")

from cryptography.hazmat.primitives import serialization  # noqa: E402

from qknot.signing.backends import Exposure  # noqa: E402
from qknot.signing.bundle import build_bundle, parse_bundle  # noqa: E402
from qknot.signing.sign import (  # noqa: E402
    VerificationFailed,
    VerifyMode,
    keygen,
    sign,
    verify,
)

SEED = b"\x7e" * 32
SCHEMA_DIR = Path(__file__).parent / "oms_schemas"
REPO = Path(__file__).resolve().parents[2]
HYBRID = ("ecdsa-p256", "ml-dsa-87")


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------
def _make_file(root: Path) -> Path:
    path = root / "model.bin"
    path.write_bytes(b"oms compat weights" * 64)
    return path


def _make_dir(root: Path) -> Path:
    model = root / "model"
    (model / "sub").mkdir(parents=True)
    (model / "weights.bin").write_bytes(b"w" * 700)
    (model / "config.json").write_bytes(b'{"arch": "x"}')
    (model / "sub" / "vocab.txt").write_bytes(b"a\nb\n")
    return model


@pytest.fixture(scope="module")
def keys():
    return {suite: keygen(suite=list(suite), seed=SEED)
            for suite in (HYBRID, ("ecdsa-p256",), ("ed25519", "ml-dsa-87"))}


@pytest.fixture(scope="module", params=["file", "dir"])
def artefact(request, tmp_path_factory):
    root = tmp_path_factory.mktemp(f"oms-{request.param}")
    return _make_file(root) if request.param == "file" else _make_dir(root)


def _bundle(artefact, keyset, **kwargs):
    signed = sign(artefact, keyset, exposure=Exposure.OFFLINE, **kwargs)
    return signed, build_bundle(signed)


def _statement(bundle):
    return json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))


def _pem(der_spki: bytes) -> bytes:
    return serialization.load_der_public_key(der_spki).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _oms_root(resources) -> str:
    """The root model_signing recomputes: SHA-256 over the raw bytes of each
    resource's sha256 digest, in predicate order."""
    h = hashlib.sha256()
    for resource in resources:
        assert resource["algorithm"] == "sha256"
        h.update(bytes.fromhex(resource["digest"]))
    return h.hexdigest()


def _oms_resources_on_disk(artefact: Path) -> dict[str, str]:
    """What model_signing's file serialiser computes: '.' for a single file,
    relative POSIX paths for a directory, each with its SHA-256."""
    if artefact.is_file():
        return {".": hashlib.sha256(artefact.read_bytes()).hexdigest()}
    return {p.relative_to(artefact).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(artefact.rglob("*")) if p.is_file()}


# ---------------------------------------------------------------------------
# Statement shape, offline
# ---------------------------------------------------------------------------
class TestStatementShape:
    def test_bundle_carries_verification_material(self, artefact, keys):
        signed, bundle = _bundle(artefact, keys[HYBRID])
        material = bundle["verificationMaterial"]
        assert material["tlogEntries"] == []
        expected = hashlib.sha256(_pem(signed.public_keys["ecdsa-p256"])).hexdigest()
        assert material["publicKey"]["hint"] == expected

    def test_classical_signature_is_first(self, artefact, keys):
        _, bundle = _bundle(artefact, keys[HYBRID])
        assert bundle["dsseEnvelope"]["signatures"][0]["keyid"] == "ecdsa-p256"

    def test_resources_match_what_model_signing_computes(self, artefact, keys):
        _, bundle = _bundle(artefact, keys[HYBRID])
        resources = _statement(bundle)["predicate"]["resources"]
        assert {r["name"]: r["digest"] for r in resources} == \
            _oms_resources_on_disk(artefact)
        for resource in resources:
            assert resource["algorithm"] == "sha256"
            assert "digestSha3_256" in resource

    def test_single_file_resource_keeps_its_sha3_digest(self, tmp_path, keys):
        path = _make_file(tmp_path)
        signed, bundle = _bundle(path, keys[HYBRID])
        (resource,) = _statement(bundle)["predicate"]["resources"]
        assert resource == {
            "name": ".",
            "algorithm": "sha256",
            "digest": hashlib.sha256(path.read_bytes()).hexdigest(),
            "digestSha3_256": hashlib.sha3_256(path.read_bytes()).hexdigest(),
        }
        assert signed.digest == resource["digestSha3_256"]

    def test_subject_sha256_is_the_oms_root(self, artefact, keys):
        signed, bundle = _bundle(artefact, keys[HYBRID])
        statement = _statement(bundle)
        digest = statement["subject"][0]["digest"]
        assert digest["sha256"] == _oms_root(statement["predicate"]["resources"])
        # qknot's own digest is untouched and is what the binding commits to.
        assert digest["sha3-256"] == signed.digest
        assert statement["subject"][0]["algorithmBinding"]["digestAlgorithm"] == "sha3-256"

    def test_bundle_validates_against_the_oms_bundle_schema(self, artefact, keys):
        jsonschema = pytest.importorskip("jsonschema")
        schemas = {name: json.loads((SCHEMA_DIR / f"{name}.schema.json")
                                    .read_text(encoding="utf-8"))
                   for name in ("bundle", "envelope", "statement", "predicate")}
        resolver = jsonschema.RefResolver.from_schema(
            schemas["bundle"], store={s["$id"]: s for s in schemas.values()})
        _, bundle = _bundle(artefact, keys[HYBRID])
        jsonschema.validate(bundle, schemas["bundle"], resolver=resolver)
        jsonschema.validate(_statement(bundle), schemas["statement"],
                            resolver=resolver)

    def test_default_suite_bundle_also_carries_verification_material(
            self, artefact, keys):
        """Emitted for schema conformance. The hint names the Ed25519 key;
        stock model_signing still cannot verify this suite (EC keys only)."""
        signed, bundle = _bundle(artefact, keys[("ed25519", "ml-dsa-87")])
        expected = hashlib.sha256(_pem_ed25519(signed.public_keys["ed25519"])).hexdigest()
        assert bundle["verificationMaterial"] == {
            "publicKey": {"hint": expected}, "tlogEntries": []}


def _pem_ed25519(raw: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey.from_public_bytes(raw).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


# ---------------------------------------------------------------------------
# qknot strict on the new bundles
# ---------------------------------------------------------------------------
def _strip(bundle, keyid):
    copy = json.loads(json.dumps(bundle))
    copy["dsseEnvelope"]["signatures"] = [
        s for s in copy["dsseEnvelope"]["signatures"] if s["keyid"] != keyid]
    return copy


def _edit(bundle, edit):
    copy = json.loads(json.dumps(bundle))
    statement = _statement(copy)
    edit(statement)
    copy["dsseEnvelope"]["payload"] = base64.b64encode(
        json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()).decode()
    return copy


class TestQknotStrictOnNewBundles:
    def test_intact_verifies(self, artefact, keys):
        _, bundle = _bundle(artefact, keys[HYBRID])
        report = verify(artefact, parse_bundle(bundle), mode=VerifyMode.STRICT)
        assert report["verified"] and report["status"] == "full"

    @pytest.mark.parametrize("keyid", ["ecdsa-p256", "ml-dsa-87"])
    def test_stripped_is_rejected(self, artefact, keys, keyid):
        _, bundle = _bundle(artefact, keys[HYBRID])
        with pytest.raises(VerificationFailed):
            verify(artefact, parse_bundle(_strip(bundle, keyid)), mode=VerifyMode.STRICT)

    def test_edited_suite_is_rejected(self, artefact, keys):
        _, bundle = _bundle(artefact, keys[HYBRID])

        def edit(statement):
            statement["subject"][0]["algorithmBinding"]["algorithms"] = ["ecdsa-p256"]
            statement["subject"][0]["algorithmBinding"]["suite"] = "ecdsa-p256"

        edited = _strip(_edit(bundle, edit), "ml-dsa-87")
        with pytest.raises(VerificationFailed):
            verify(artefact, parse_bundle(edited), mode=VerifyMode.STRICT)

    def test_deleted_binding_is_rejected(self, artefact, keys):
        _, bundle = _bundle(artefact, keys[HYBRID])
        edited = _edit(bundle, lambda s: s["subject"][0].pop("algorithmBinding"))
        with pytest.raises((VerificationFailed, ValueError)):
            verify(artefact, parse_bundle(edited), mode=VerifyMode.STRICT)

    def test_bytes_target_still_signs_and_verifies(self, keys):
        signed, bundle = _bundle(b"raw bytes", keys[HYBRID])
        assert verify(b"raw bytes", parse_bundle(bundle))["verified"]
        statement = _statement(bundle)
        (resource,) = statement["predicate"]["resources"]
        assert resource["digest"] == hashlib.sha256(b"raw bytes").hexdigest()
        assert statement["subject"][0]["digest"]["sha256"] == _oms_root([resource])


class TestSha256DigestIsOutOfOmsScope:
    """digest_algorithm="sha256": subject.digest["sha256"] stays qknot's own
    artefact digest, so qknot still verifies its own bundle. Such bundles are
    documented as out of OMS scope."""

    def test_qknot_still_verifies_its_own_sha256_bundle(self, artefact, keys):
        signed, bundle = _bundle(artefact, keys[HYBRID], digest_algorithm="sha256")
        assert _statement(bundle)["subject"][0]["digest"]["sha256"] == signed.digest
        assert verify(artefact, parse_bundle(bundle), mode=VerifyMode.STRICT)["verified"]


def test_v0_1_1_release_bundle_still_verifies_strict():
    bundle_path = REPO / "release" / "qknot-0.1.1.bundle.json"
    target = REPO / "release" / "qknot-0.1.1.tar.gz"
    if not bundle_path.is_file() or not target.is_file():
        pytest.skip("release artefacts not present in this checkout")
    signed = parse_bundle(json.loads(bundle_path.read_text(encoding="utf-8")))
    report = verify(target, signed, mode=VerifyMode.STRICT, context=b"qknot-release")
    assert report["verified"] and report["status"] == "full"


# ---------------------------------------------------------------------------
# The real, unmodified model_signing verifier (skipped when not installed)
# ---------------------------------------------------------------------------
class TestStockModelSigning:
    @pytest.fixture(autouse=True)
    def _model_signing(self):
        self.ms = pytest.importorskip("model_signing")

    def _verify(self, model: Path, bundle: dict, pem: bytes, tmp_path: Path) -> None:
        sig = tmp_path / "model.sig.json"
        sig.write_text(json.dumps(bundle), encoding="utf-8")
        key = tmp_path / "ec_pub.pem"
        key.write_bytes(pem)
        self.ms.verifying.Config().use_elliptic_key_verifier(
            public_key=key).verify(model, sig)

    def _copy(self, artefact: Path, tmp_path: Path) -> Path:
        dest = tmp_path / ("copy" + artefact.suffix)
        if artefact.is_file():
            shutil.copy(artefact, dest)
        else:
            shutil.copytree(artefact, dest)
        return dest

    @pytest.mark.parametrize("suite", [HYBRID, ("ecdsa-p256",)], ids="+".join)
    def test_intact_is_accepted(self, artefact, keys, suite, tmp_path):
        signed, bundle = _bundle(artefact, keys[suite])
        self._verify(artefact, bundle, _pem(signed.public_keys["ecdsa-p256"]), tmp_path)

    @pytest.mark.parametrize("suite", [HYBRID, ("ecdsa-p256",)], ids="+".join)
    def test_tampered_is_rejected(self, artefact, keys, suite, tmp_path):
        signed, bundle = _bundle(artefact, keys[suite])
        copy = self._copy(artefact, tmp_path)
        if copy.is_file():
            copy.write_bytes(b"BACKDOORED")
        else:
            (copy / "weights.bin").write_bytes(b"BACKDOORED")
        with pytest.raises(Exception):  # noqa: B017 -- model_signing's own error
            self._verify(copy, bundle, _pem(signed.public_keys["ecdsa-p256"]), tmp_path)

    def test_added_file_is_rejected(self, tmp_path, keys):
        model = _make_dir(tmp_path)
        signed, bundle = _bundle(model, keys[HYBRID])
        (model / "extra.bin").write_bytes(b"new")
        with pytest.raises(Exception):  # noqa: B017
            self._verify(model, bundle, _pem(signed.public_keys["ecdsa-p256"]), tmp_path)

    def test_pq_stripped_is_accepted_classical_assurance_only(
            self, artefact, keys, tmp_path):
        """Recorded, not endorsed: stock tools check signatures[0] only, so
        they cannot detect stripping. qknot strict rejects this bundle."""
        signed, bundle = _bundle(artefact, keys[HYBRID])
        stripped = _strip(bundle, "ml-dsa-87")
        self._verify(artefact, stripped, _pem(signed.public_keys["ecdsa-p256"]), tmp_path)
        with pytest.raises(VerificationFailed):
            verify(artefact, parse_bundle(stripped), mode=VerifyMode.STRICT)

    def test_classical_stripped_is_rejected(self, artefact, keys, tmp_path):
        signed, bundle = _bundle(artefact, keys[HYBRID])
        with pytest.raises(Exception):  # noqa: B017
            self._verify(artefact, _strip(bundle, "ecdsa-p256"),
                         _pem(signed.public_keys["ecdsa-p256"]), tmp_path)

    def test_default_ed25519_suite_is_not_verifiable(self, artefact, keys, tmp_path):
        """Documented limit: model_signing key mode handles NIST EC keys only."""
        signed, bundle = _bundle(artefact, keys[("ed25519", "ml-dsa-87")])
        with pytest.raises(Exception):  # noqa: B017
            self._verify(artefact, bundle, _pem_ed25519(signed.public_keys["ed25519"]),
                         tmp_path)
