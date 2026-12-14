import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { createHybridPolicy, pemPqSigner, pemSigner } from "@cedulon/cose";
import { audit } from "@cedulon/audit";
import { keyThumbprint, receiptHash, signErasureRecord, signReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "../pq-fixtures.ts";
import { TEST_HASH } from "../hash-fixtures.ts";

const counter = globalThis as { __cedulonReceiptHashCalls?: number; __cedulonReceiptHashWrapped?: boolean };

if (!requirePositiveRuntime()) {
  console.log(JSON.stringify({ skipped: true }));
} else if (counter.__cedulonReceiptHashWrapped !== true) {
  console.error("receiptHash was not wrapped");
  process.exit(1);
} else {
  const T0 = 1_700_000_000_000;
  const issuer = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const pq = mlDsa87Pair();
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "erasure-record",
    receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
  });
  if (!created.ok) throw new Error(created.code);
  const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  const spend = (over: Partial<SpendReceiptClaims>): SpendReceiptClaims => ({
    payer: "payer-1",
    payee: "payee-1",
    amount: "10",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-erasure-1",
    timestampMs: T0 + 1_000,
    nonce: "n-erasure-1-----",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  });
  const signed = [];
  let prev: string | null = null;
  for (let i = 0; i < 8; i += 1) {
    const receipt = signReceipt(
      spend({
        nonce: `n-hash-${i}`.padEnd(16, "-"),
        x402PaymentRef: `ref-hash-${i}`,
        timestampMs: T0 + 1_000 + i,
        prevReceiptHash: prev,
      }),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    prev = receiptHash(receipt);
    signed.push(receipt);
  }
  const checkpoint = signCheckpoint(
    buildCheckpointClaims(1, signed, T0, T0 + 10_000, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const foreign = ["1", "2", "3", "4", "5", "6", "7", "8"].map((digit) => digit.repeat(64));
  const claims = {
    receiptHashes: foreign,
    claims: foreign.map((hash) => ({ receiptHash: hash, claims: ["payer"] })),
    erasedAtMs: T0 + 2_000,
    basis: "subject-request" as const,
    signer: keyThumbprint(issuer.publicKeyPem),
  };
  const records = [0, 1, 2, 3].map(() => signErasureRecord(claims, issuerSigner, pqSigner));
  const base = {
    receipts: signed,
    checkpoints: [checkpoint],
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    erasurePolicy: created.policy,
    trustedNowMs: T0 + 100_000,
  };
  const count = (n: number): number => {
    counter.__cedulonReceiptHashCalls = 0;
    audit({ ...base, erasureRecords: records.slice(0, n) });
    return counter.__cedulonReceiptHashCalls ?? -1;
  };
  console.log(JSON.stringify({ one: count(1), two: count(2), four: count(4) }));
}
