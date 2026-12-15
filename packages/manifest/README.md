# `@cedulon/manifest`

Signed trade manifests issued before payment.

```ts
import { signManifest, verifyManifest } from "@cedulon/manifest";

const signed = signManifest(body, privateKeyPem, publicKeyPem);
verifyManifest(signed);
```

`signHybridManifest(body, signer, pqSigner)` adds an ML-DSA-87 COSE_Sign1 over
the same classic bytes and returns `{ hybrid: 1, receipt, pqCoseHex }`, where
`receipt` is the classic manifest. `verifyHybridManifest(evidence, policy)`
checks both halves under the manifest issuer's pair from `createHybridPolicy`;
a classic manifest there is `pq-signature-missing` / `legacy-object`.
`manifestHash(hybrid.receipt)` remains SHA-256 of the classic `coseHex`.

Repository: https://github.com/dogrucanemek-alt/cedulon
