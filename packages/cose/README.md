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

Repository: https://github.com/dogrucanemek-alt/cedulon
