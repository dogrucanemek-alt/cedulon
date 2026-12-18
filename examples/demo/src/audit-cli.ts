import { PolicyEngine } from "@cedulon/core";
import { audit, formatAudit, toFindingObject } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { generateReceiptKeys, receiptHash, type HybridReceipt, type SignedReceipt } from "@cedulon/receipts";
import { RailLedger, gatedSettleWithLedger, type AdapterKeys } from "@cedulon/x402-adapter";

const nowMs = 1_700_000_000_000;
const engine = new PolicyEngine({
  maxAmount: 10n,
  maxCumulative: 30n,
  maxPayments: 3,
  windowMs: 3_600_000,
});
const k = generateReceiptKeys();
const keys: AdapterKeys = { receiptPrivatePem: k.privateKeyPem, receiptPublicPem: k.publicKeyPem };
const ledger = new RailLedger();
const receipts = [];
let prev: string | null = null;
for (let i = 0; i < 2; i += 1) {
  const result = gatedSettleWithLedger(
    engine,
    {
      req: {
        amount: 1n,
        currency: "USD",
        payee: "q",
        nonce: `ok-${i}`.padEnd(16, "-"),
        nowMs: nowMs + i,
        tool: "spend",
      },
      payer: "p",
      paymentHeader: "mock",
    },
    keys,
    nowMs + i,
    ledger,
    prev,
  );
  if (result.status !== 200) {
    console.error("audit fixture failed to settle");
    process.exit(2);
  }
  const signed = chainReceipt(result.receipt);
  receipts.push(signed);
  prev = receiptHash(signed);
}
const checkpoint = signCheckpoint(
  buildCheckpointClaims(1, receipts, nowMs, nowMs + 10, null),
  k.privateKeyPem,
  k.publicKeyPem,
);
const report = audit({ receipts, checkpoints: [checkpoint], settlements: ledger.extract() });
if (process.argv.includes("--json")) {
  process.stdout.write(`${JSON.stringify(toFindingObject(report, receipts.length), null, 2)}\n`);
} else {
  console.log(formatAudit(report, receipts.length));
}
process.exit(report.ok ? 0 : 1);

/** The chain is the classic receipt. An envelope, when the keys carry a signer, holds it inside. */
function chainReceipt(receipt: SignedReceipt | HybridReceipt): SignedReceipt {
  if ("hybrid" in receipt && receipt.hybrid === 1) return receipt.receipt;
  if ("claims" in receipt) return receipt;
  throw new Error("audit fixture failed to settle");
}
