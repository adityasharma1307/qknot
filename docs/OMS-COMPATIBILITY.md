# OMS compatibility: what a stock verifier can and cannot check

QKnot bundles are OpenSSF Model Signing (OMS) v1.0 Sigstore bundles. They
validate against the published OMS schemas (`tests/signing/oms_schemas/`), and
some of them can be verified by an **unmodified** `model_signing` verifier.
This page says exactly which ones.

## What stock `model_signing` accepts

Tested against `model_signing` 1.1.1 in key mode
(`model_signing verify key <model> --signature <bundle> --public_key <pem>`),
on bundles written by `qknot sign` / `build_bundle` with no edits:

| suite | digest | stock `model_signing` |
|---|---|---|
| `ecdsa-p256+ml-dsa-87` | sha3-256 (default) | accepts intact; rejects tampered |
| `ecdsa-p256` | sha3-256 (default) | accepts intact; rejects tampered |
| `ed25519+ml-dsa-87` (**the default suite**) | any | **rejects**: key mode handles NIST EC keys only |
| any suite | `digest_algorithm="sha256"` | **out of scope** (below) |

Artefacts: a single regular file, or a directory of regular files. Trees that
contain symlinks, `.git`, `__pycache__` or a `.gitignore` may still differ,
because qknot and `model_signing` exclude and follow paths differently. qknot's
own exclusion rules are not changed to chase this.

The public key `model_signing` needs is the ECDSA P-256 key as PEM
SubjectPublicKeyInfo. qknot stores it as SPKI DER (hex) in
`subject.signerPublicKeys["ecdsa-p256"]` and in `--keys-out`; convert with
`cryptography`'s `load_der_public_key(...).public_bytes(PEM, SubjectPublicKeyInfo)`
or `openssl pkey -pubin -inform DER -outform PEM`.

## Stock tools give classical assurance only

`model_signing` checks `dsseEnvelope.signatures[0]` and nothing else. QKnot
writes signatures in the binding's sorted order, so for the suites above
`signatures[0]` is the ECDSA signature. Consequences:

- The ML-DSA signature is ignored. A stock verifier gives **no** post-quantum
  assurance.
- A hybrid bundle with the ML-DSA signature **stripped is still accepted** by
  stock `model_signing`. Stripping detection, and PQ assurance, come only from
  `qknot verify` in STRICT mode (the default), which rejects it.
- A bundle with the classical signature stripped is rejected by stock tools
  (`signatures[0]` is then the ML-DSA signature).

## What the bundle carries for OMS

Written at signing time, inside the signed statement unless noted:

- `predicate.resources[]`: one descriptor per file, `algorithm: "sha256"`, the
  file's SHA-256 in `digest`, and qknot's own per-file digest in
  `digestSha3_256`. A single file is named `"."`, as `model_signing` names it.
- `subject.digest["sha256"]`: the OMS root -- SHA-256 over the raw bytes of each
  resource's sha256 digest, in predicate order. `model_signing` recomputes and
  compares it.
- `subject.digest["sha3-256"]`: qknot's own artefact digest (file digest, or
  the domain-separated manifest digest for a directory). This is what the
  algorithm binding commits to and what `qknot verify` checks. Unchanged.
- `verificationMaterial` (bundle envelope, **not signed**):
  `{"publicKey": {"hint": ...}, "tlogEntries": []}`. The hint is the hex SHA-256
  of the PEM SubjectPublicKeyInfo of the key behind `signatures[0]` (ECDSA
  P-256 or Ed25519); for any other key type, the hex SHA-256 of its raw public
  key bytes. Like stock OMS, nothing covers it, and qknot never reads it.

## Out of scope: bundles signed with `digest_algorithm="sha256"`

qknot reads its artefact digest from `subject.digest[<digestAlgorithm>]`. When
that algorithm is sha256, the OMS root cannot go in the same slot without
breaking qknot's own verification, so that slot keeps qknot's digest and stock
`model_signing` rejects the bundle. The CLI always signs with sha3-256; only
library callers can choose sha256.

## Older bundles

Bundles from v0.1.1 (no `verificationMaterial`, single file named by the
subject, no OMS root) still verify with `qknot verify` in STRICT mode. They are
not verifiable by stock `model_signing`.
