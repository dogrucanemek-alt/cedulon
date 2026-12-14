# `@cedulon/receipts`

Signed spend receipts. Default encoding is COSE_Sign1.

```ts
import { generateReceiptKeys, signReceipt, verifyReceipt } from "@cedulon/receipts";

const keys = generateReceiptKeys();
const receipt = signReceipt(claims, keys.privateKeyPem, keys.publicKeyPem);
verifyReceipt(receipt);
```

A hybrid receipt is the classic object plus `pqCoseHex`. `receiptHash`,
`publicAnchorEncoding`, and `scittAnchorStub` still cover only the classic
COSE bytes. `verifyReceipt` is unchanged. `verifyHybridReceipt` takes a
prepared `HybridPolicy`; the policy is not read from the receipt.

An erasure record is the same hybrid envelope with content type
`application/cedulon-erasure-record`. `signErasureRecord` and
`verifyErasureRecord` take the issuer root the verifier already pins.
The carried `publicKeyPem` is not that decision. A non-enumerable own
key is `erasure-shape`, and its getter is not called.
`spec/notes/erasure-record.md` is the note, not a posted draft.

```ts
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
```

Repository: https://github.com/dogrucanemek-alt/cedulon
