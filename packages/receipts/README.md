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

```ts
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
```

Repository: https://github.com/dogrucanemek-alt/cedulon
