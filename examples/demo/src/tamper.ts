import { createHash } from "node:crypto";
import { generateManifestKeys, manifestBodyDiffers, signManifest, verifyManifest } from "@cedulon/manifest";
import { generateReceiptKeys, signReceipt, verifyReceipt } from "@cedulon/receipts";

const TEST_HASH = createHash("sha256").update("cedulon/test-policy").digest("hex");

const nowMs = 1_700_000_000_000;
const mk = generateManifestKeys();
const manifest = signManifest(
  {
    description: "x",
    amount: "1",
    currency: "USD",
    acceptanceCriteriaHash: TEST_HASH,
    cancelCondition: "none",
    expiresAtMs: nowMs + 1,
  },
  mk.privateKeyPem,
  mk.publicKeyPem,
);
const tamperedManifest = {
  ...manifest,
  body: { ...manifest.body, amount: "999" },
};

const rk = generateReceiptKeys();
const receipt = signReceipt(
  {
    payer: "p",
    payee: "q",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "r",
    timestampMs: nowMs,
    nonce: "n1".padEnd(16, "-"),
    prevReceiptHash: null,
    outcome: "settled",
  },
  rk.privateKeyPem,
  rk.publicKeyPem,
);
const tamperedReceipt = {
  ...receipt,
  claims: { ...receipt.claims, amount: "999" },
};

// The JSON body is not the signature. A rewrite of it leaves the COSE
// verified under the key this script signed with; the payload is the terms.
// The receipt tamper is inside the signed claims, so verification fails.
const manifestSigOk = verifyManifest(tamperedManifest, mk.publicKeyPem);
const bodyRewritten = manifestBodyDiffers(tamperedManifest);
const receiptOk = verifyReceipt(tamperedReceipt, rk.publicKeyPem);
if (!manifestSigOk || !bodyRewritten || receiptOk) {
  console.error("tamper not detected");
  process.exit(0);
}
console.error("tamper detected");
process.exit(1);
