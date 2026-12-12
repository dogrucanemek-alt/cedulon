import { TEST_HASH, TEST_HASH_OTHER } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { audit } from "@cedulon/audit";
import { CTY_CHECKPOINT, fixtureEd25519Pems, signCoseSign1 } from "@cedulon/cose";
import { NONCE_MIN_BYTES, generateReceiptKeys, signReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  anchorReceipt,
  buildCheckpointClaims,
  checkpointHash,
  checkpointToCbor,
  findCheckpointChainBreak,
  findEquivocation,
  signCheckpoint,
  verifiedStructuralClaims,
  verifyCheckpoint,
  verifyCheckpointUnderPin,
} from "@cedulon/checkpoint";

function sampleClaims(nonce: string, amount = "1"): SpendReceiptClaims {
  return {
    payer: "p",
    payee: "q",
    amount,
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: nonce,
    timestampMs: 1_700_000_000_000,
    nonce: nonce.padEnd(NONCE_MIN_BYTES, "-"),
    prevReceiptHash: null,
    outcome: "settled",
  };
}

describe("epoch checkpoints", () => {
  it("RED then GREEN: checkpoint byte tamper fails verify", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), k.privateKeyPem, k.publicKeyPem);
    const claims = buildCheckpointClaims(1, [receipt], 1, 2, null);
    const signed = signCheckpoint(claims, k.privateKeyPem, k.publicKeyPem);
    assert.equal(verifyCheckpoint(signed), true);
    const raw = Buffer.from(signed.coseHex, "hex");
    raw[raw.length - 1] ^= 0x01;
    const tampered = { ...signed, coseHex: raw.toString("hex") };
    assert.equal(verifyCheckpoint(tampered), false);
    assert.equal(verifyCheckpoint(signed), true);
  });

  it("a signed checkpoint whose chainHeadHash is not 64 lowercase hex does not verify", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-hash"), k.privateKeyPem, k.publicKeyPem);
    const claims = { ...buildCheckpointClaims(1, [receipt], 1, 2, null), chainHeadHash: "NOT-A-HASH" };
    assert.throws(() => signCheckpoint(claims, k.privateKeyPem, k.publicKeyPem), /malformed-chain-head-hash/);
    const cose = signCoseSign1(checkpointToCbor(claims), k.privateKeyPem, CTY_CHECKPOINT);
    const signed = {
      claims,
      publicKeyPem: k.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyCheckpoint(signed), false);
    assert.equal(verifyCheckpoint(signed, k.publicKeyPem), false);
  });

  it("a usable pin names a bad chainHeadHash as grammar, not as a different key", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-upper"), k.privateKeyPem, k.publicKeyPem);
    const signed = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_003_600_000, null),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const head = signed.claims.chainHeadHash;
    assert.equal(typeof head, "string");
    const dirty = { ...signed, claims: { ...signed.claims, chainHeadHash: head!.toUpperCase() } };
    const report = audit({
      receipts: [receipt],
      checkpoints: [dirty],
      issuerTrust: { publicKeyPem: k.publicKeyPem },
    });
    const mismatch = report.findings.find((f) => f.code === "issuer-key-mismatch" && f.id === "epoch-1");
    assert.ok(mismatch, report.findings.map((f) => `${f.code}:${f.id}`).join(","));
    assert.match(mismatch.detail, /malformed-chain-head-hash/);
    assert.doesNotMatch(mismatch.detail, /signed by a key other/);
    assert.ok(report.findings.some((f) => f.code === "malformed-chain-head-hash" && f.id === "epoch-1"));
    const anchor = audit({
      receipts: [receipt],
      checkpoints: [],
      anchorCheckpoint: dirty,
      issuerTrust: { publicKeyPem: k.publicKeyPem },
    });
    const anchorMismatch = anchor.findings.find((f) => f.code === "issuer-key-mismatch" && f.id === "anchor");
    assert.ok(anchorMismatch, anchor.findings.map((f) => `${f.code}:${f.id}`).join(","));
    assert.match(anchorMismatch.detail, /malformed-chain-head-hash/);
    assert.doesNotMatch(anchorMismatch.detail, /signed by a key other/);
  });

  it("RED then GREEN: equivocation on the same epoch", () => {
    const k = generateReceiptKeys();
    const a = signReceipt(sampleClaims("n1", "1"), k.privateKeyPem, k.publicKeyPem);
    const b = signReceipt(sampleClaims("n2", "2"), k.privateKeyPem, k.publicKeyPem);
    const cp1 = signCheckpoint(buildCheckpointClaims(7, [a], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const cp2 = signCheckpoint(buildCheckpointClaims(7, [b], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const hit = findEquivocation([cp1, cp2]);
    assert.ok(hit);
    assert.equal(hit.epoch, 7);
    assert.equal(hit.hashes.length, 2);
    assert.equal(findEquivocation([cp1, cp1]), null);
  });

  it("RED then GREEN: broken checkpoint chain is detected", () => {
    const k = generateReceiptKeys();
    const r = signReceipt(sampleClaims("n1"), k.privateKeyPem, k.publicKeyPem);
    const first = signCheckpoint(buildCheckpointClaims(1, [r], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const secondOk = signCheckpoint(
      buildCheckpointClaims(2, [r], 2, 3, checkpointHash(first)),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const secondBroken = signCheckpoint(
      buildCheckpointClaims(2, [r], 2, 3, TEST_HASH_OTHER),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    assert.equal(findCheckpointChainBreak([first, secondOk]), null);
    const brk = findCheckpointChainBreak([first, secondBroken]);
    assert.ok(brk);
    assert.equal(brk.reason, "broken-link");
    assert.equal(brk.index, 1);
  });
});

describe("mock transparency service", () => {
  it("registers a receipt and returns a verifiable inclusion receipt", () => {
    const issuer = fixtureEd25519Pems();
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const ts = new MemoryTransparencyService(issuer);
    const inc = anchorReceipt(ts, receipt);
    assert.equal(ts.verifyInclusion(inc, receipt.coseHex!), true);
    assert.equal(inc.index, 0);
    assert.equal(inc.alg, "rfc9162-sha256");
    assert.equal(inc.treeSize, 1);
    assert.equal(ts.size(), 1);
  });

  it("registers a checkpoint after a receipt", () => {
    const issuer = fixtureEd25519Pems();
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const cp = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1, 2, null),
      rk.privateKeyPem,
      rk.publicKeyPem,
    );
    const ts = new MemoryTransparencyService(issuer);
    const a = anchorReceipt(ts, receipt);
    const b = anchorCheckpoint(ts, cp);
    assert.equal(ts.verifyInclusion(a, receipt.coseHex!), true);
    assert.equal(ts.verifyInclusion(b, cp.coseHex!), true);
    assert.equal(b.index, 1);
  });

  it("returns structural claims decoded from the payload, not the caller's totals array", () => {
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const cp = signCheckpoint(buildCheckpointClaims(1, [receipt], 1, 2, null), rk.privateKeyPem, rk.publicKeyPem);
    const decoded = verifiedStructuralClaims(cp);
    assert.ok(decoded);
    assert.notEqual(decoded.totals, cp.claims.totals);
    assert.deepEqual(decoded.totals, cp.claims.totals);
    assert.equal(decoded.endMs, cp.claims.endMs);
    let reads = 0;
    const callerTotals = ["not-the-payload"];
    const wrapped = {
      coseHex: cp.coseHex,
      publicKeyPem: cp.publicKeyPem,
      encoding: cp.encoding,
      get claims() {
        reads += 1;
        if (reads >= 3) return { ...cp.claims, endMs: 42, totals: callerTotals };
        return cp.claims;
      },
    };
    const attacked = verifiedStructuralClaims(wrapped as typeof cp);
    assert.notEqual(attacked?.endMs, 42);
    assert.notEqual(attacked?.totals, callerTotals);
  });

  it("reads a known claim held as a non-enumerable data property, as 0.21.0 did", () => {
    const issuer = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-enum"), issuer.privateKeyPem, issuer.publicKeyPem);
    const signed = signCheckpoint(buildCheckpointClaims(3, [receipt], 1, 2, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const hiddenEpoch = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(hiddenEpoch, "epoch", { value: signed.claims.epoch, enumerable: false });
    const presented = { ...signed, claims: hiddenEpoch as typeof signed.claims };
    assert.equal(verifyCheckpoint(presented, issuer.publicKeyPem), true);
    assert.equal(verifyCheckpointUnderPin(presented, issuer.publicKeyPem), true);
    // The same value moved off by one is still refused: the signed bytes decide.
    const wrongEpoch = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(wrongEpoch, "epoch", { value: signed.claims.epoch + 1, enumerable: false });
    assert.equal(verifyCheckpoint({ ...signed, claims: wrongEpoch as typeof signed.claims }, issuer.publicKeyPem), false);
    // A non-enumerable field that is not a claim is not read, as in 0.21.0.
    const extra = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(extra, "note", { value: "beside", enumerable: false });
    assert.equal(verifyCheckpoint({ ...signed, claims: extra as typeof signed.claims }, issuer.publicKeyPem), true);
  });

  it("does not verify an attacker signature under the issuer pin when the carried PEM changes", () => {
    const issuer = generateReceiptKeys();
    const attacker = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n2"), issuer.privateKeyPem, issuer.publicKeyPem);
    const claims = buildCheckpointClaims(1, [receipt], 1, 2, null);
    const forged = signCheckpoint(claims, attacker.privateKeyPem, attacker.publicKeyPem);
    let reads = 0;
    const wrapped = {
      coseHex: forged.coseHex,
      claims: forged.claims,
      encoding: forged.encoding,
      get publicKeyPem() {
        reads += 1;
        return reads < 3 ? issuer.publicKeyPem : attacker.publicKeyPem;
      },
    };
    assert.equal(verifyCheckpoint(wrapped as typeof forged, issuer.publicKeyPem), false);
  });
});
