# `@cedulon/cose`

Deterministic CBOR and COSE_Sign1 (Ed25519). Cedulon receipts, manifests,
checkpoints, and decision tokens share this encoder.

```ts
import { signCoseSign1, verifyCoseSign1, CTY_RECEIPT } from "@cedulon/cose";

const cose = signCoseSign1(payload, privateKeyPem, CTY_RECEIPT);
verifyCoseSign1(cose, publicKeyPem, CTY_RECEIPT);
```

ML-DSA-87 is a second, untagged COSE_Sign1. `verifyCoseSign1` stays Ed25519
(`alg` -19) and returns false for `alg` -50. Hybrid verification is
`verifyHybridEnvelope` under a `HybridPolicy` from `createHybridPolicy`.
The PQ protected header carries the text label `cedulon-pair`; the Ed25519
header does not. The capability probe is not an environment variable. A test
process may call `setPqProbeFaultForTests` before the first probe. See
`spec/draft-dogru-cedulon-pq-hybrid-00.md`.

```ts
import { createHybridPolicy, pemPqSigner, signPqCoseSign1, COSE_ALG_ML_DSA_87 } from "@cedulon/cose";
```

`COSE_ALG_ML_DSA_87` is -50. `pemPqSigner` accepts the 54-byte ML-DSA-87 seed
PKCS#8 that Node exports, and the supplied public key must be that key's SPKI.

A hybrid policy may also pin SLH-DSA-SHA2-256s or SLH-DSA-SHAKE-256s
checkpoint keys, a role of their own:
`checkpointSlh: { pins: [{ slhDsaSpki }], required?: true }`, each pin the
canonical SPKI as PEM or padded base64. `createHybridPolicy` then runs an
SLH-DSA verification probe for each pinned parameter set. A configuration
without `checkpointSlh` is read and decided as before.

The SLH-DSA signature is a separate object beside the hybrid checkpoint,
`CheckpointSlhSignature` (`{ slh: 1, slhCoseHex }`): an untagged
COSE_Sign1 with `alg` -65537 (`COSE_ALG_SLH_DSA_SHA2_256S`) or -65538
(`COSE_ALG_SLH_DSA_SHAKE_256S`), pure SLH-DSA with the empty context, over
the classic payload. Its protected label `cedulon-slh-pair` holds
`[1, [-19, alg], SHA-384 of the exact classic COSE_Sign1]`.
`signSlhCoseSign1(classicCoseBytes, slhSigner, contentType)` makes it, with
an `SlhSigner` such as `pemSlhSigner(privateKeyPem, publicKeyPem)`, and
`verifyCheckpointSlh(classicCoseBytes, object, policy)` checks it with the
policy's pinned key only. Under a policy without `checkpointSlh` the object
is not read.

`policyHasCheckpointSlh(policy)` is true for a policy `createHybridPolicy`
built with `checkpointSlh`, required or not. It is false for a policy built
without it and for any other value, and it reads nothing of the value.
`verifyHybridEnvelopeWithClassic(evidence, policy, role, contentType,
checkClaims)` runs the checks, reads and refusals of `verifyHybridEnvelope`.
On success it also returns `pair` and `classicOctets`, the classic
COSE_Sign1 octets both halves were checked against. For a receipt or a
checkpoint those are the octets of `coseHex`. For a blinded receipt they
are the issued SD-CWT octets: a holder presentation's `kcwt` is restored
to that COSE_Sign1 with an empty unprotected header, and an issued SD-CWT
is returned with an empty unprotected header. A success of `verifyPqHalf`
carries the same `classicOctets`, including when the verdict comes from
the caller's cache. Hand those octets to `verifyCheckpointSlh` rather
than reading `coseHex` again.

`policyRequiresCheckpointSlh(policy)` is true only for a policy built with
`checkpointSlh` and `required: true`, read the same way. A verifier that
finds the checkpoint from the object itself, as the audit does, uses
`readCheckpointSlh(object, policy)`: steps S1 to S4, then `pairDigest`, the
SHA-384 digest (lowercase hex) that `cedulon-slh-pair` names, which only
selects a candidate; `bind(classicOctets)` runs S5 against that checkpoint,
or against none (`slh-pair-value` or `slh-pair-digest`); `verify()` runs S6
to S9. `verifyCheckpointSlh` runs the same steps, in the same order.

`SLH_DETAILS` is the frozen list of every `slh-` detail these paths return,
the policy's `checkpointSlh` refusals and the audit's included, each with
the code it is returned with; `slh-signer-failed`, which the signer throws,
has `null`. `SlhDetail` is its key type. Every refusal of these paths takes
its code from the list.

Repository: https://github.com/dogrucanemek-alt/cedulon
