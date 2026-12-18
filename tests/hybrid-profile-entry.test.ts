/**
 * Hybrid profile at the product entry points. Callers that do not select it
 * keep the classic receipt bytes. Callers that select it get both signatures,
 * and a runtime that cannot produce the second one refuses to start.
 */
import { strict as assert } from "node:assert";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { auditHybrid, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, signHybridCheckpoint } from "@cedulon/checkpoint";
import * as cose from "@cedulon/cose";
import { MemoryStore, PolicyEngine, type Policy } from "@cedulon/core";
import { generateManifestKeys, signManifest } from "@cedulon/manifest";
import { receiptHash, type HybridReceipt, type SignedReceipt } from "@cedulon/receipts";
import {
  RailLedger,
  gatedSettle,
  gatedSettleWithLedger,
  signHybridRailExtract,
  unguardedSettle,
  verifyHybridRailExtract,
  type AdapterKeys,
  type HybridRailExtract,
  type PayDenied,
  type PayResult,
  type PaySettled,
  type PaySettledHybrid,
  type RailExtractBody,
} from "@cedulon/x402-adapter";

import {
  CedulonSession,
  MockExternalRail,
  foldJournal,
  type SpendArgs,
} from "../packages/mcp-server/src/session.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const GATED_COSE =
  "845830a301320378206170706c69636174696f6e2f636564756c6f6e2d726563656970742b63626f72044806e3fd8fda29bb60a058d2ac3a000111706770617965722d313a000111716770617965652d313a0001117261313a00011173635553443a000111747840636266313562393730336630626666613864313561386562626263393930623832336564653038663634336533313632613836643833643738656465623666373a00011175f63a00011176f53a0001117776783430322d636c61737369632d70726f66696c652d313a000111781b0000018bcfe568003a0001117971636c61737369632d70726f66696c652d313a0001117af63a0001117b67736574746c656458402782201affa11c28aa4de9676b8adfed1bd97b50ca2b5e187dc14758d4e8a08d751c133d25f1f012ca79b2461badddc3ee2e4351dc861b05ca5b138162241602";
const GATED_RESPONSE =
  "eyJhbW91bnQiOiIxIiwiY3VycmVuY3kiOiJVU0QiLCJtYW5pZmVzdEhhc2giOm51bGwsIm5vTWFuaWZlc3QiOnRydWUsIm5vbmNlIjoiY2xhc3NpYy1wcm9maWxlLTEiLCJvdXRjb21lIjoic2V0dGxlZCIsInBheWVlIjoicGF5ZWUtMSIsInBheWVyIjoicGF5ZXItMSIsInBvbGljeUhhc2giOiJjYmYxNWI5NzAzZjBiZmZhOGQxNWE4ZWJiYmM5OTBiODIzZWRlMDhmNjQzZTMxNjJhODZkODNkNzhlZGViNmY3IiwicHJldlJlY2VpcHRIYXNoIjpudWxsLCJ0aW1lc3RhbXBNcyI6MTcwMDAwMDAwMDAwMCwieDQwMlBheW1lbnRSZWYiOiJ4NDAyLWNsYXNzaWMtcHJvZmlsZS0xIn0=";
const UNGUARDED_COSE =
  "845830a301320378206170706c69636174696f6e2f636564756c6f6e2d726563656970742b63626f72044806e3fd8fda29bb60a058c5ac3a000111706770617965722d313a000111716770617965652d313a0001117261313a00011173635553443a000111747840363764613061623139636632626162303730626530383164653461363631643965373431356362306531353165313130643966373439306666316663613037613a00011175f63a00011176f53a0001117769756e677561726465643a000111781b0000018bcfe568003a0001117971636c61737369632d70726f66696c652d313a0001117af63a0001117b67736574746c6564584079e965ecf29f58285daa00e96b16a121875f381fdeb95d3f3c24a8b1f4aee7108b59aff6489d2a8070ff2e2bf8a1b24a44dff2cb5e847b2b14fe808718e42f0d";
const UNGUARDED_RESPONSE =
  "eyJhbW91bnQiOiIxIiwiY3VycmVuY3kiOiJVU0QiLCJtYW5pZmVzdEhhc2giOm51bGwsIm5vTWFuaWZlc3QiOnRydWUsIm5vbmNlIjoiY2xhc3NpYy1wcm9maWxlLTEiLCJvdXRjb21lIjoic2V0dGxlZCIsInBheWVlIjoicGF5ZWUtMSIsInBheWVyIjoicGF5ZXItMSIsInBvbGljeUhhc2giOiI2N2RhMGFiMTljZjJiYWIwNzBiZTA4MWRlNGE2NjFkOWU3NDE1Y2IwZTE1MWUxMTBkOWY3NDkwZmYxZmNhMDdhIiwicHJldlJlY2VpcHRIYXNoIjpudWxsLCJ0aW1lc3RhbXBNcyI6MTcwMDAwMDAwMDAwMCwieDQwMlBheW1lbnRSZWYiOiJ1bmd1YXJkZWQifQ==";

const NOW = 1_700_000_000_000;
const NONCE = "classic-profile-1";
const POLICY: Policy = {
  maxAmount: 10n,
  maxCumulative: 30n,
  maxPayments: 3,
  windowMs: 3_600_000,
  allowedPayees: ["payee-1"],
  allowedCurrencies: ["USD"],
};
const PEMS = cose.fixtureEd25519Pems();
const KEYS: AdapterKeys = {
  receiptPrivatePem: PEMS.privateKeyPem,
  receiptPublicPem: PEMS.publicKeyPem,
};
const ROOT = join(fileURLToPath(new URL(".", import.meta.url)), "..");

type Envelope = {
  hybrid?: unknown;
  pqCoseHex?: string;
  receipt?: SignedReceipt;
  checkpoint?: { claims?: { chainHeadHash?: string | null } };
};

function pay(nonce = NONCE) {
  return {
    req: {
      amount: 1n,
      currency: "USD",
      payee: "payee-1",
      nonce,
      nowMs: NOW,
      tool: "spend",
    },
    payer: "payer-1",
    paymentHeader: "mock",
  };
}

function spendArgs(nonce: string): SpendArgs {
  return { amount: "1", currency: "USD", payee: "payee-1", nonce };
}

function engine(): PolicyEngine {
  return new PolicyEngine(POLICY);
}

function isEnvelope(value: unknown): value is Envelope & { hybrid: 1; pqCoseHex: string; receipt: SignedReceipt } {
  if (value === null || typeof value !== "object") return false;
  const row = value as Envelope;
  return row.hybrid === 1 && typeof row.pqCoseHex === "string" && row.pqCoseHex.length > 0 && typeof row.receipt?.coseHex === "string";
}

function codes(report: AuditReport): string[] {
  return report.findings.map((finding) => finding.code);
}

function pqSigner(): { publicKeyPem: string; privateKeyPem: string; signer: cose.PqSigner } {
  const pair = mlDsa87Pair();
  return { ...pair, signer: cose.pemPqSigner(pair.privateKeyPem, pair.publicKeyPem) };
}

function throwingSigner(message: string, publicKeyPem: string): cose.PqSigner {
  return {
    alg: -50,
    publicKeyPem,
    sign() {
      throw new Error(message);
    },
  };
}

describe("classic profile bytes stay put", () => {
  it("a gated payment with only Ed25519 keys matches the base receipt", () => {
    const result = gatedSettle(engine(), pay(), KEYS, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    const classic = asClassic(result.receipt);
    assert.ok(classic);
    assert.equal(classic.coseHex, GATED_COSE);
    assert.equal(result.headers["PAYMENT-RESPONSE"], GATED_RESPONSE);
  });

  it("an unguarded payment with only Ed25519 keys matches the base receipt", () => {
    const result = unguardedSettle(pay(), KEYS, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    const classic = asClassic(result.receipt);
    assert.ok(classic);
    assert.equal(classic.coseHex, UNGUARDED_COSE);
    assert.equal(result.headers["PAYMENT-RESPONSE"], UNGUARDED_RESPONSE);
  });

  it("a session that does not select the hybrid profile signs the classic receipt", () => {
    const session = new CedulonSession({ policy: POLICY, keys: KEYS, statePath: null, payer: "payer-1" });
    const spent = session.spend(spendArgs(NONCE), NOW);
    assert.equal(spent.ok, true);
    if (!spent.ok) return;
    assert.equal(spent.receipt.coseHex, GATED_COSE);
  });

  it("a bad manifest is still refused by the classic check when a PQ signer is present", () => {
    const trust = generateManifestKeys();
    const other = generateManifestKeys();
    const manifest = signManifest(
      {
        description: "one unit of work",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        cancelCondition: "none",
        expiresAtMs: NOW + 60_000,
        payee: "payee-1",
      },
      other.privateKeyPem,
      other.publicKeyPem,
    );
    let signed = 0;
    const result = gatedSettle(
      engine(),
      { ...pay(), manifest, manifestTrust: trust.publicKeyPem },
      {
        ...KEYS,
        receiptPqSigner: {
          alg: -50,
          publicKeyPem: "not-a-key",
          sign() {
            signed += 1;
            return new Uint8Array();
          },
        },
      },
      NOW,
    );
    assert.equal(result.status, 402);
    if (result.status !== 402) return;
    assert.equal(result.reason, "manifest-bad-sig");
    assert.equal(signed, 0);
  });
});

describe("hybrid profile at the payment and the rail", () => {
  it("a rail extract signed through the ledger verifies, and a removed PQ signature does not", () => {
    if (!requirePositiveRuntime()) return;
    const ledger = new RailLedger();
    ledger.record({ ref: "rail-ref-1", amount: "1", currency: "USD", timestampMs: NOW });
    const railEd = cose.fixtureEd25519Pems();
    const railPq = pqSigner();
    const sign = (ledger as unknown as { signedHybridExtract?: (a: string, b: string, c: cose.PqSigner) => HybridRailExtract }).signedHybridExtract;
    assert.equal(typeof sign, "function");
    const extract = sign!.call(ledger, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer);
    const policy = builtPolicy(railEd.publicKeyPem, railPq.publicKeyPem, railPq.publicKeyPem, "rail-test");
    assert.deepEqual(verifyHybridRailExtract(extract, policy), { ok: true });
    const { pqCoseHex: _dropped, ...stripped } = extract;
    const refused = verifyHybridRailExtract(stripped, policy);
    assert.equal(refused.ok, false);
    if (refused.ok) return;
    assert.equal(refused.code, "pq-signature-missing");
  });

  it("a gated payment with a PQ signer returns a hybrid receipt the strict audit accepts", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const result = gatedSettle(engine(), pay(), { ...KEYS, receiptPqSigner: pq.signer }, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    assert.equal(isEnvelope(result.receipt), true);
    if (!isEnvelope(result.receipt)) return;
    assert.equal(result.receipt.receipt.coseHex, GATED_COSE);
    const report = auditOf(result.receipt, pq.signer, pq.publicKeyPem);
    assert.equal(report.ok, true, codes(report).join(","));
    assert.equal(report.summary, "audit: balanced");
  });

  it("the same hybrid receipt with the PQ signature removed is refused", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const result = gatedSettle(engine(), pay(), { ...KEYS, receiptPqSigner: pq.signer }, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    assert.equal(isEnvelope(result.receipt), true);
    if (!isEnvelope(result.receipt)) return;
    const { pqCoseHex: _dropped, ...stripped } = result.receipt;
    const report = auditOf(stripped, pq.signer, pq.publicKeyPem);
    assert.equal(report.ok, false);
    assert.ok(codes(report).includes("pq-signature-missing"), codes(report).join(","));
  });

  it("an unguarded payment with a PQ signer returns a hybrid receipt", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const result = unguardedSettle(pay(), { ...KEYS, receiptPqSigner: pq.signer }, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    assert.equal(isEnvelope(result.receipt), true);
    if (!isEnvelope(result.receipt)) return;
    assert.equal(result.receipt.receipt.coseHex, UNGUARDED_COSE);
  });

  it("a PQ signer that throws does not consume the decision, the nonce, or the ledger row", () => {
    if (!requirePositiveRuntime()) return;
    const book = new RailLedger();
    const gate = new PolicyEngine(POLICY, new MemoryStore(), {
      privateKeyPem: PEMS.privateKeyPem,
      publicKeyPem: PEMS.publicKeyPem,
      ttlMs: 60_000,
    });
    const before = (gate as unknown as { nextDecision: number }).nextDecision;
    const pq = pqSigner();
    const result = gatedSettleWithLedger(
      gate,
      pay(),
      { ...KEYS, receiptPqSigner: throwingSigner("pq-signer-failed", pq.publicKeyPem) },
      NOW,
      book,
    );
    assert.equal(result.status, 402);
    if (result.status !== 402) return;
    assert.equal(result.reason, "pq-signer-failed");
    assert.equal(gate.store.usedNonces.size, 0);
    assert.equal(gate.store.consumedDecisions.size, 0);
    assert.equal(gate.store.counters.allowedCount, 0);
    assert.equal(gate.store.counters.allowedSum, 0n);
    assert.equal((gate as unknown as { nextDecision: number }).nextDecision, before);
    assert.equal(book.extract().length, 0);
  });

  it("a PQ signer that succeeds consumes the decision and writes one ledger row", () => {
    if (!requirePositiveRuntime()) return;
    const book = new RailLedger();
    const gate = new PolicyEngine(POLICY, new MemoryStore(), {
      privateKeyPem: PEMS.privateKeyPem,
      publicKeyPem: PEMS.publicKeyPem,
      ttlMs: 60_000,
    });
    const pq = pqSigner();
    const result = gatedSettleWithLedger(gate, pay(), { ...KEYS, receiptPqSigner: pq.signer }, NOW, book);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    assert.equal(isEnvelope(result.receipt), true);
    assert.equal(gate.store.usedNonces.size, 1);
    assert.equal(gate.store.consumedDecisions.size, 1);
    assert.equal(gate.store.counters.allowedCount, 1);
    assert.equal(book.extract().length, 1);
  });

  it("an unguarded payment whose PQ signer throws writes no ledger row", () => {
    if (!requirePositiveRuntime()) return;
    const book = new RailLedger();
    const pq = pqSigner();
    const result = unguardedSettle(
      pay(),
      { ...KEYS, receiptPqSigner: throwingSigner("not a named reason", pq.publicKeyPem) },
      NOW,
      book,
    );
    assert.equal(result.status, 402);
    if (result.status !== 402) return;
    assert.equal(result.reason, "pq-signer-failed");
    assert.equal(book.extract().length, 0);
  });

  it("a getter on the PQ signer is not called and the payment is refused", () => {
    const gate = engine();
    let reads = 0;
    const keys = { ...KEYS } as AdapterKeys;
    Object.defineProperty(keys, "receiptPqSigner", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return undefined;
      },
    });
    const result = gatedSettle(gate, pay(), keys, NOW);
    assert.equal(result.status, 402);
    if (result.status !== 402) return;
    assert.equal(result.reason, "pq-signer-failed");
    assert.equal(reads, 0);
    assert.equal(gate.store.usedNonces.size, 0);
  });

  it("a non-enumerable PQ signer is refused and the engine is unchanged", () => {
    const gate = engine();
    const keys = { ...KEYS } as AdapterKeys;
    Object.defineProperty(keys, "receiptPqSigner", {
      enumerable: false,
      configurable: true,
      writable: true,
      value: throwingSigner("pq-signer-failed", PEMS.publicKeyPem),
    });
    const result = gatedSettle(gate, pay(), keys, NOW);
    assert.equal(result.status, 402);
    if (result.status !== 402) return;
    assert.equal(result.reason, "pq-signer-failed");
    assert.equal(gate.store.counters.allowedCount, 0);
  });
});

describe("hybrid profile on the session", () => {
  it("exports the sign probe the session uses to refuse a runtime", () => {
    assert.equal(typeof (cose as { ensureSignProbe?: unknown }).ensureSignProbe, "function");
  });

  it("a spend stores the whole envelope beside the classic inner receipt, and the chain uses the inner hash", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const session = hybridSession(pq.signer, pq.publicKeyPem);
    const first = session.spend(spendArgs("session-nonce-0001"), NOW);
    assert.equal(first.ok, true, first.ok ? "" : first.reason);
    const envelopes = hybridReceipts(session);
    assert.equal(envelopes.length, 1);
    assert.equal((envelopes[0]?.pqCoseHex.length ?? 0) > 0, true);
    assert.equal(session.receipts[0]?.coseHex, envelopes[0]?.receipt.coseHex);
    const second = session.spend(spendArgs("session-nonce-0002"), NOW + 1);
    assert.equal(second.ok, true, second.ok ? "" : second.reason);
    if (!second.ok) return;
    const head = receiptHash(session.receipts[0]!);
    assert.equal(second.receipt.claims.prevReceiptHash, head);
    assert.equal(session.checkpoints[0]?.claims.chainHeadHash, receiptHash(session.receipts[1]!));
    const audited = session.audit();
    assert.equal(audited.ok, true, codes(audited).join(","));
  });

  it("a receipt envelope whose PQ signature was removed fails the strict audit", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const session = hybridSession(pq.signer, pq.publicKeyPem);
    assert.equal(session.spend(spendArgs("session-nonce-0003"), NOW).ok, true);
    const kept = hybridReceipts(session)[0]!;
    const { pqCoseHex: _dropped, ...stripped } = kept;
    const report = auditHybrid(
      { receipts: [stripped], checkpoints: hybridCheckpoints(session) } as never,
      profileConfig(pq.publicKeyPem, pq.publicKeyPem),
      { strict: true, rail: profilePolicy(pq.publicKeyPem), manifest: profilePolicy(pq.publicKeyPem) },
    );
    assert.equal(report.ok, false);
    assert.ok(codes(report).includes("pq-signature-missing"), codes(report).join(","));
  });

  it("a checkpoint envelope whose PQ signature was removed fails the strict audit", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const session = hybridSession(pq.signer, pq.publicKeyPem);
    assert.equal(session.spend(spendArgs("session-nonce-0004"), NOW).ok, true);
    const kept = hybridCheckpoints(session)[0]!;
    const { pqCoseHex: _dropped, ...stripped } = kept;
    const report = auditHybrid(
      { receipts: hybridReceipts(session), checkpoints: [stripped] } as never,
      profileConfig(pq.publicKeyPem, pq.publicKeyPem),
      { strict: true, rail: profilePolicy(pq.publicKeyPem), manifest: profilePolicy(pq.publicKeyPem) },
    );
    assert.equal(report.ok, false);
    assert.ok(codes(report).includes("pq-signature-missing"), codes(report).join(","));
  });

  it("a profile pinned to a different ML-DSA key refuses the receipt", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const other = pqSigner();
    const session = hybridSession(pq.signer, other.publicKeyPem);
    const spent = session.spend(spendArgs("session-nonce-0005"), NOW);
    assert.equal(spent.ok, false);
    if (spent.ok) return;
    assert.equal(spent.reason, "issuer-key-mismatch");
    assert.equal(session.receipts.length, 0);
  });

  it("an external payment stores the hybrid envelope and the accepted phase", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const session = hybridSession(pq.signer, pq.publicKeyPem);
    const rail = new MockExternalRail("settled");
    const out = session.submitExternal(spendArgs("external-nonce-01"), rail, NOW);
    assert.equal(out.ok, true, out.ok ? "" : out.reason);
    assert.equal(rail.submitCalls, 1);
    assert.deepEqual(phases(session, "external-nonce-01"), ["prepared", "submitted", "accepted", "settled"]);
    assert.equal(isEnvelope(hybridReceipts(session)[0]), true);
  });

  it("a receipt signer that throws keeps the reservation and the retry does not pay again", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    let calls = 0;
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: pq.publicKeyPem,
      sign(bytes) {
        calls += 1;
        if (calls === 1) throw new Error("pq-signer-failed");
        return pq.signer.sign(bytes);
      },
    };
    const session = hybridSession(flaky, pq.publicKeyPem);
    const rail = new MockExternalRail("settled");
    const first = session.submitExternal(spendArgs("external-nonce-02"), rail, NOW);
    assert.equal(first.ok, false);
    if (first.ok) return;
    assert.equal(first.reason, "pq-signer-failed");
    assert.equal(session.receipts.length, 0);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.engine.store.usedNonces.has("external-nonce-02"), true);
    const again = session.submitExternal(spendArgs("external-nonce-02"), rail, NOW + 5);
    assert.equal(again.ok, true, again.ok ? "" : again.reason);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.receipts.length, 1);
    assert.equal(isEnvelope(hybridReceipts(session)[0]), true);
  });

  it("a checkpoint signer that throws keeps the reservation and the retry does not pay again", () => {
    if (!requirePositiveRuntime()) return;
    const receiptPq = pqSigner();
    const checkpointPq = pqSigner();
    let calls = 0;
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: checkpointPq.publicKeyPem,
      sign(bytes) {
        calls += 1;
        if (calls === 1) throw new Error("pq-signer-failed");
        return checkpointPq.signer.sign(bytes);
      },
    };
    const session = hybridSession(receiptPq.signer, receiptPq.publicKeyPem, flaky, checkpointPq.publicKeyPem);
    const rail = new MockExternalRail("settled");
    const first = session.submitExternal(spendArgs("external-nonce-03"), rail, NOW);
    assert.equal(first.ok, false);
    if (first.ok) return;
    assert.equal(first.reason, "pq-signer-failed");
    assert.equal(session.receipts.length, 0);
    assert.equal(session.ledger.extract().length, 0);
    assert.equal(rail.submitCalls, 1);
    const again = session.submitExternal(spendArgs("external-nonce-03"), rail, NOW + 5);
    assert.equal(again.ok, true, again.ok ? "" : again.reason);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.checkpoints.length, 1);
    assert.equal(hybridCheckpoints(session).length, 1);
  });

  it("a restarted session reloads the whole envelopes", () => {
    if (!requirePositiveRuntime()) return;
    const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-restart-"));
    try {
      const pq = pqSigner();
      const path = join(dir, "state.json");
      const first = hybridSession(pq.signer, pq.publicKeyPem, undefined, undefined, path);
      assert.equal(first.spend(spendArgs("session-nonce-0006"), NOW).ok, true);
      const saved = hybridReceipts(first)[0]?.pqCoseHex;
      const second = hybridSession(pq.signer, pq.publicKeyPem, undefined, undefined, path);
      assert.equal(hybridReceipts(second)[0]?.pqCoseHex, saved);
      assert.equal(second.receipts[0]?.coseHex, hybridReceipts(second)[0]?.receipt.coseHex);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a checkpoint signer that throws on the second spend restores the first envelope", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    let calls = 0;
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: pq.publicKeyPem,
      sign(bytes) {
        calls += 1;
        if (calls === 2) throw new Error("pq-signer-failed");
        return pq.signer.sign(bytes);
      },
    };
    const session = hybridSession(pq.signer, pq.publicKeyPem, flaky, pq.publicKeyPem);
    assert.equal(session.spend(spendArgs("session-nonce-0007"), NOW).ok, true);
    const kept = hybridReceipts(session)[0]?.pqCoseHex;
    const second = session.spend(spendArgs("session-nonce-0008"), NOW + 1);
    assert.equal(second.ok, false);
    assert.equal(session.receipts.length, 1);
    assert.equal(hybridReceipts(session)[0]?.pqCoseHex, kept);
    assert.equal(session.engine.store.usedNonces.has("session-nonce-0008"), false);
  });

  it("a hit whose rail PQ signature was removed stays reserved", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openIndeterminate("external-nonce-04");
    try {
      const { pqCoseHex: _dropped, ...stripped } = opened.extract;
      const resolved = opened.session.resolveIndeterminate(
        "external-nonce-04",
        { extract: stripped, railKeyPem: opened.railPublic },
        NOW + 1,
      );
      assert.equal(resolved.ok, false);
      if (resolved.ok) return;
      assert.equal(resolved.reason, "evidence-unverified");
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(opened.session.engine.store.usedNonces.has("external-nonce-04"), true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("an absence whose rail PQ signature was removed is not released", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openIndeterminate("external-nonce-05", false);
    try {
      const { pqCoseHex: _dropped, ...stripped } = opened.extract;
      const resolved = opened.session.resolveIndeterminate(
        "external-nonce-05",
        { extract: stripped, railKeyPem: opened.railPublic },
        NOW + 1,
      );
      assert.equal(resolved.ok, false);
      if (resolved.ok) return;
      assert.equal(resolved.reason, "evidence-unverified");
      assert.equal(opened.session.engine.store.usedNonces.has("external-nonce-05"), true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a classic session refuses a file that already holds hybrid envelopes", () => {
    const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-classic-"));
    try {
      const path = join(dir, "state.json");
      writeFileSync(
        path,
        JSON.stringify({
          version: 1,
          nextDecision: 1,
          keys: { receiptPublicPem: PEMS.publicKeyPem, receiptPrivatePem: PEMS.privateKeyPem },
          receipts: [],
          settlements: [],
          checkpoints: [],
          usedNonces: [],
          consumedDecisions: [],
          counters: { windowStartMs: 0, allowedCount: 0, allowedSum: "0" },
          journal: [],
          hybridReceipts: [],
        }),
      );
      assert.throws(() => new CedulonSession({ keys: KEYS, statePath: path, payer: "payer-1" }), /cedulon-state-version/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a runtime whose sign probe fails refuses to start and does not fall back", async () => {
    const childPath = fileURLToPath(new URL("./hybrid-profile-probe-child.ts", import.meta.url));
    const child = spawn(process.execPath, ["--experimental-strip-types", childPath], { cwd: ROOT, env: process.env });
    let out = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      out += chunk;
    });
    const code = await new Promise<number>((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (status) => resolve(status ?? -1));
    });
    assert.equal(code, 1);
    assert.equal(out, "pq-unsupported-runtime\n");
  });
});

describe("the product server keeps the rail PQ signature", () => {
  it("cedulon_audit receives the PQ signature of a hybrid rail extract", { timeout: 120_000 }, async () => {
    if (!requirePositiveRuntime()) return;
    const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-mcp-"));
    const receiptPq = pqSigner();
    const checkpointPq = pqSigner();
    const railEd = cose.fixtureEd25519Pems();
    const railPq = pqSigner();
    const manifestEd = cose.fixtureEd25519Pems();
    const manifestPq = pqSigner();
    const files = {
      CEDULON_RECEIPT_PQ_PRIVATE_PEM_FILE: join(dir, "receipt.priv.pem"),
      CEDULON_RECEIPT_PQ_PUBLIC_PEM_FILE: join(dir, "receipt.pub.pem"),
      CEDULON_CHECKPOINT_PQ_PRIVATE_PEM_FILE: join(dir, "checkpoint.priv.pem"),
      CEDULON_CHECKPOINT_PQ_PUBLIC_PEM_FILE: join(dir, "checkpoint.pub.pem"),
      CEDULON_RAIL_ED_SPKI_FILE: join(dir, "rail.ed.pem"),
      CEDULON_RAIL_ML_DSA_SPKI_FILE: join(dir, "rail.pq.pem"),
      CEDULON_MANIFEST_ED_SPKI_FILE: join(dir, "manifest.ed.pem"),
      CEDULON_MANIFEST_ML_DSA_SPKI_FILE: join(dir, "manifest.pq.pem"),
    };
    writeFileSync(files.CEDULON_RECEIPT_PQ_PRIVATE_PEM_FILE, receiptPq.privateKeyPem);
    writeFileSync(files.CEDULON_RECEIPT_PQ_PUBLIC_PEM_FILE, receiptPq.publicKeyPem);
    writeFileSync(files.CEDULON_CHECKPOINT_PQ_PRIVATE_PEM_FILE, checkpointPq.privateKeyPem);
    writeFileSync(files.CEDULON_CHECKPOINT_PQ_PUBLIC_PEM_FILE, checkpointPq.publicKeyPem);
    writeFileSync(files.CEDULON_RAIL_ED_SPKI_FILE, railEd.publicKeyPem);
    writeFileSync(files.CEDULON_RAIL_ML_DSA_SPKI_FILE, railPq.publicKeyPem);
    writeFileSync(files.CEDULON_MANIFEST_ED_SPKI_FILE, manifestEd.publicKeyPem);
    writeFileSync(files.CEDULON_MANIFEST_ML_DSA_SPKI_FILE, manifestPq.publicKeyPem);
    const server = spawn(process.execPath, ["--experimental-strip-types", "packages/mcp-server/src/index.ts"], {
      cwd: ROOT,
      env: { ...process.env, CEDULON_HYBRID_PROFILE: "1", CEDULON_STATE_PATH: "", ...files },
    });
    let stderr = "";
    server.stderr?.setEncoding("utf8");
    server.stderr?.on("data", (chunk) => {
      stderr += chunk;
    });
    try {
      const rpc = new LineRpc(server);
      await rpc.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "cedulon-hybrid-test", version: "0" },
      });
      rpc.notify("notifications/initialized", {});
      const spent = await rpc.callTool("cedulon_spend", {
        amount: "1",
        currency: "USD",
        payee: "payee-1",
        nonce: "mcp-hybrid-nonce1",
        tool: "spend",
      });
      const spendBody = spent as { ok?: boolean; receipt?: Envelope & { receipt?: { claims?: { timestampMs?: number; x402PaymentRef?: string; amount?: string; currency?: string } } } };
      assert.equal(spendBody.ok, true, stderr);
      assert.equal(spendBody.receipt?.hybrid, 1);
      const claims = spendBody.receipt?.receipt?.claims;
      const paidAt = claims?.timestampMs;
      assert.equal(typeof paidAt, "number");
      const body: RailExtractBody = {
        accountId: "acct-hybrid-mcp",
        railId: "rail-hybrid-mcp",
        windowStartMs: (paidAt as number) - 3_600_000,
        windowEndMs: (paidAt as number) + 3_600_000,
        settlements: [{
          ref: claims?.x402PaymentRef as string,
          amount: claims?.amount as string,
          currency: claims?.currency as string,
          timestampMs: paidAt as number,
        }],
      };
      const extract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer);
      const trust = {
        publicKeyPem: railEd.publicKeyPem,
        accountId: body.accountId,
        railId: body.railId,
        windowStartMs: body.windowStartMs,
        windowEndMs: body.windowEndMs,
      };
      const audited = await rpc.callTool("cedulon_audit", { extract, trust });
      const auditBody = audited as { ok?: boolean; summary?: string };
      assert.equal(auditBody.ok, true, JSON.stringify(audited));
      assert.equal(auditBody.summary, "audit: balanced");
      const { pqCoseHex: _dropped, ...stripped } = extract;
      const refused = await rpc.callTool("cedulon_audit", { extract: stripped, trust });
      assert.match(JSON.stringify(refused), /pq-signature-missing/);
    } finally {
      killTree(server);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a getter on pqCoseHex is not called", async () => {
    const asExtract = await loadExtract();
    let reads = 0;
    const value = presentedExtract();
    Object.defineProperty(value, "pqCoseHex", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return "bb";
      },
    });
    assert.throws(() => asExtract(value), /pqCoseHex must be an own enumerable string/);
    assert.equal(reads, 0);
  });

  it("an own enumerable pqCoseHex is kept", async () => {
    const asExtract = await loadExtract();
    const out = asExtract({ ...presentedExtract(), pqCoseHex: "cc" }) as { pqCoseHex?: string };
    assert.equal(out.pqCoseHex, "cc");
    assert.equal(Object.keys(out).includes("pqCoseHex"), true);
  });
});

/**
 * Round-1 corrections. The type aliases are the compile-time half: a caller
 * whose keys are `AdapterKeys` must be shown the hybrid envelope, because the
 * signer on that type may be present.
 */
type Assert<T extends true> = T;

function gatedWithOptionalSigner(keys: AdapterKeys) {
  return gatedSettle(engine(), pay("type-probe-gated-opt01"), keys, NOW);
}
function unguardedWithOptionalSigner(keys: AdapterKeys) {
  return unguardedSettle(pay("type-probe-plain-opt01"), keys, NOW);
}
function ledgerWithOptionalSigner(keys: AdapterKeys) {
  return gatedSettleWithLedger(engine(), pay("type-probe-ledger-op1"), keys, NOW, new RailLedger());
}
function gatedWithRequiredSigner(keys: AdapterKeys & { receiptPqSigner: cose.PqSigner }) {
  return gatedSettle(engine(), pay("type-probe-gated-req01"), keys, NOW);
}
function unguardedWithRequiredSigner(keys: AdapterKeys & { receiptPqSigner: cose.PqSigner }) {
  return unguardedSettle(pay("type-probe-plain-req01"), keys, NOW);
}
function ledgerWithRequiredSigner(keys: AdapterKeys & { receiptPqSigner: cose.PqSigner }) {
  return gatedSettleWithLedger(engine(), pay("type-probe-ledger-rq1"), keys, NOW, new RailLedger());
}
function gatedWithClassicKeys(keys: { receiptPrivatePem: string; receiptPublicPem: string }) {
  return gatedSettle(engine(), pay("type-probe-gated-cls01"), keys, NOW);
}
function unguardedWithClassicKeys(keys: { receiptPrivatePem: string; receiptPublicPem: string }) {
  return unguardedSettle(pay("type-probe-plain-cls01"), keys, NOW);
}
function ledgerWithClassicKeys(keys: { receiptPrivatePem: string; receiptPublicPem: string }) {
  return gatedSettleWithLedger(engine(), pay("type-probe-ledger-cl1"), keys, NOW, new RailLedger());
}

/**
 * A union of a classic key set and a hybrid key set. `keyof` of that union
 * is only the fields both arms share, which drops `receiptPqSigner`.
 */
type ClassicKeyFields = { receiptPrivatePem: string; receiptPublicPem: string };
type HybridKeyFields = ClassicKeyFields & { receiptPqSigner: cose.PqSigner };
type ClassicOrHybridKeys = ClassicKeyFields | HybridKeyFields;

function gatedWithUnionKeys(keys: ClassicOrHybridKeys) {
  return gatedSettle(engine(), pay("type-probe-gated-uni1"), keys, NOW);
}
function unguardedWithUnionKeys(keys: ClassicOrHybridKeys) {
  return unguardedSettle(pay("type-probe-plain-uni1"), keys, NOW);
}
function ledgerWithUnionKeys(keys: ClassicOrHybridKeys) {
  return gatedSettleWithLedger(engine(), pay("type-probe-ledger-un1"), keys, NOW, new RailLedger());
}

type GatedOptional = ReturnType<typeof gatedWithOptionalSigner>;
type PlainOptional = ReturnType<typeof unguardedWithOptionalSigner>;
type LedgerOptional = ReturnType<typeof ledgerWithOptionalSigner>;
type GatedRequired = ReturnType<typeof gatedWithRequiredSigner>;
type PlainRequired = ReturnType<typeof unguardedWithRequiredSigner>;
type LedgerRequired = ReturnType<typeof ledgerWithRequiredSigner>;
type GatedClassic = ReturnType<typeof gatedWithClassicKeys>;
type PlainClassic = ReturnType<typeof unguardedWithClassicKeys>;
type LedgerClassic = ReturnType<typeof ledgerWithClassicKeys>;

type _gatedOptionalEnvelope = Assert<PaySettledHybrid extends GatedOptional ? true : false>;
type _gatedOptionalClassic = Assert<PaySettled extends GatedOptional ? true : false>;
type _gatedOptionalNotOnlyClassic = Assert<GatedOptional extends PayResult ? false : true>;
type _plainOptionalEnvelope = Assert<PaySettledHybrid extends PlainOptional ? true : false>;
type _plainOptionalClassic = Assert<PaySettled extends PlainOptional ? true : false>;
type _plainOptionalNotOnlyClassic = Assert<PlainOptional extends PayResult ? false : true>;
type _ledgerOptionalEnvelope = Assert<PaySettledHybrid extends LedgerOptional ? true : false>;
type _ledgerOptionalClassic = Assert<PaySettled extends LedgerOptional ? true : false>;
type _ledgerOptionalNotOnlyClassic = Assert<LedgerOptional extends PayResult ? false : true>;
type _gatedRequiredHybrid = Assert<GatedRequired extends PayDenied | PaySettledHybrid ? true : false>;
type _gatedRequiredNoClassic = Assert<PaySettled extends GatedRequired ? false : true>;
type _plainRequiredHybrid = Assert<PlainRequired extends PayDenied | PaySettledHybrid ? true : false>;
type _plainRequiredNoClassic = Assert<PaySettled extends PlainRequired ? false : true>;
type _ledgerRequiredHybrid = Assert<LedgerRequired extends PayDenied | PaySettledHybrid ? true : false>;
type _ledgerRequiredNoClassic = Assert<PaySettled extends LedgerRequired ? false : true>;
type _gatedClassicOnly = Assert<GatedClassic extends PayResult ? true : false>;
type _gatedClassicNoEnvelope = Assert<PaySettledHybrid extends GatedClassic ? false : true>;
type _plainClassicOnly = Assert<PlainClassic extends PayResult ? true : false>;
type _plainClassicNoEnvelope = Assert<PaySettledHybrid extends PlainClassic ? false : true>;
type _ledgerClassicOnly = Assert<LedgerClassic extends PayResult ? true : false>;
type _ledgerClassicNoEnvelope = Assert<PaySettledHybrid extends LedgerClassic ? false : true>;

type GatedUnion = ReturnType<typeof gatedWithUnionKeys>;
type PlainUnion = ReturnType<typeof unguardedWithUnionKeys>;
type LedgerUnion = ReturnType<typeof ledgerWithUnionKeys>;

type _gatedUnionEnvelope = Assert<PaySettledHybrid extends GatedUnion ? true : false>;
type _gatedUnionClassic = Assert<PaySettled extends GatedUnion ? true : false>;
type _plainUnionEnvelope = Assert<PaySettledHybrid extends PlainUnion ? true : false>;
type _plainUnionClassic = Assert<PaySettled extends PlainUnion ? true : false>;
type _ledgerUnionEnvelope = Assert<PaySettledHybrid extends LedgerUnion ? true : false>;
type _ledgerUnionClassic = Assert<PaySettled extends LedgerUnion ? true : false>;

describe("fix round 1", () => {
  it("a classic session's settled retry does not write an accepted phase", () => {
    const session = new CedulonSession({ policy: POLICY, keys: KEYS, statePath: null, payer: "payer-1" });
    const nonce = "classic-retry-accept1";
    const first = session.submitExternal(spendArgs(nonce), railDown(), NOW);
    assert.equal(first.ok, false);
    if (first.ok) return;
    assert.equal(first.reason, "state-io");
    const rail = new MockExternalRail("settled", { idempotentSubmit: true });
    const out = session.retryIndeterminate(nonce, rail, NOW + 1);
    assert.equal(out.ok, true, out.ok ? "" : out.reason);
    assert.equal(phases(session, nonce).includes("accepted"), false);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.receipts.length, 1);
  });

  it("a settled retry on a matching pair records accepted before settled", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "retry-match-accepted1";
    const opened = openIndeterminateSession(nonce, "match");
    try {
      const rail = new MockExternalRail("settled", { idempotentSubmit: true });
      const out = opened.session.retryIndeterminate(nonce, rail, NOW + 1);
      assert.equal(out.ok, true, out.ok ? "" : out.reason);
      const seen = phases(opened.session, nonce);
      assert.equal(seen.includes("accepted"), true, seen.join(","));
      assert.ok(seen.indexOf("settled") > seen.indexOf("accepted"), seen.join(","));
      assert.equal(opened.session.receipts.length, 1);
      assert.equal(isEnvelope(hybridReceipts(opened.session)[0]), true);
      assert.equal(rail.submitCalls, 1);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a PQ signer that is not the pinned pair refuses retry and stores no receipt", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "retry-pin-mismatch01";
    const opened = openIndeterminateSession(nonce, "pair");
    try {
      const rail = new MockExternalRail("settled", { idempotentSubmit: true });
      const out = opened.session.retryIndeterminate(nonce, rail, NOW + 1);
      assert.equal(out.ok, false);
      if (out.ok) return;
      assert.equal(out.reason, "issuer-key-mismatch");
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(hybridReceipts(opened.session).length, 0);
      assert.equal(opened.signCount(), 0);
      assert.equal(rail.submitCalls, 0);
      assert.equal(foldedPhase(opened.session, nonce), "indeterminate");
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a PQ signer that is not the pinned pair refuses resolve and stores no receipt", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "resolve-pin-mismatch1";
    const opened = openIndeterminateSession(nonce, "pair");
    try {
      const out = opened.session.resolveIndeterminate(
        nonce,
        { extract: opened.extract, railKeyPem: opened.railPublic },
        NOW + 1,
      );
      assert.equal(out.ok, false);
      if (out.ok) return;
      assert.equal(out.reason, "issuer-key-mismatch");
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(hybridReceipts(opened.session).length, 0);
      assert.equal(opened.signCount(), 0);
      assert.equal(foldedPhase(opened.session, nonce), "indeterminate");
      assert.equal(opened.session.engine.store.usedNonces.has(nonce), true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a checkpoint ML-DSA key that is not the pinned one refuses retry", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "retry-checkpoint-swap";
    const opened = openIndeterminateSession(nonce, "checkpoint");
    try {
      const rail = new MockExternalRail("settled", { idempotentSubmit: true });
      const out = opened.session.retryIndeterminate(nonce, rail, NOW + 1);
      assert.equal(out.ok, false);
      if (out.ok) return;
      assert.equal(out.reason, "issuer-key-mismatch");
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(opened.signCount(), 0);
      assert.equal(rail.submitCalls, 0);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a receipt ML-DSA key that is not the pinned one refuses resolve", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "resolve-receipt-swap1";
    const opened = openIndeterminateSession(nonce, "receipt");
    try {
      const out = opened.session.resolveIndeterminate(
        nonce,
        { extract: opened.extract, railKeyPem: opened.railPublic },
        NOW + 1,
      );
      assert.equal(out.ok, false);
      if (out.ok) return;
      assert.equal(out.reason, "issuer-key-mismatch");
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(opened.signCount(), 0);
      assert.equal(foldedPhase(opened.session, nonce), "indeterminate");
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a receipt public key that is not a pinned SPKI refuses retry and does not sign", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "retry-garbage-spki01";
    const opened = openIndeterminateSession(nonce, "garbage-receipt");
    try {
      const rail = new MockExternalRail("settled", { idempotentSubmit: true });
      const out = opened.session.retryIndeterminate(nonce, rail, NOW + 1);
      assert.equal(out.ok, false);
      if (out.ok) return;
      assert.equal(out.reason, "issuer-key-mismatch");
      assert.equal(opened.signCount(), 0);
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(rail.submitCalls, 0);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a receipt signer that throws on a settled retry leaves accepted, and a later call issues the receipt without paying again", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    let calls = 0;
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: pq.publicKeyPem,
      sign(bytes) {
        calls += 1;
        if (calls === 1) throw new Error("pq-signer-failed");
        return pq.signer.sign(bytes);
      },
    };
    const nonce = "retry-receipt-throw1";
    const session = hybridSession(flaky, pq.publicKeyPem);
    leaveIndeterminate(session, nonce);
    assert.equal(calls, 0);
    const rail = new MockExternalRail("settled", { idempotentSubmit: true });
    const failed = session.retryIndeterminate(nonce, rail, NOW + 1);
    assert.equal(failed.ok, false);
    if (failed.ok) return;
    assert.equal(failed.reason, "pq-signer-failed");
    assert.equal(foldedPhase(session, nonce), "accepted");
    assert.equal(session.receipts.length, 0);
    assert.equal(hybridReceipts(session).length, 0);
    assert.equal(session.ledger.extract().length, 0);
    assert.equal(session.engine.store.usedNonces.has(nonce), true);
    assert.equal(rail.submitCalls, 1);
    const again = session.submitExternal(spendArgs(nonce), rail, NOW + 2);
    assert.equal(again.ok, true, again.ok ? "" : again.reason);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.receipts.length, 1);
    assert.equal(isEnvelope(hybridReceipts(session)[0]), true);
  });

  it("a checkpoint signer that throws on a settled retry leaves accepted, and a later call issues the receipt without paying again", () => {
    if (!requirePositiveRuntime()) return;
    const receiptPq = pqSigner();
    const checkpointPq = pqSigner();
    let calls = 0;
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: checkpointPq.publicKeyPem,
      sign(bytes) {
        calls += 1;
        if (calls === 1) throw new Error("pq-signer-failed");
        return checkpointPq.signer.sign(bytes);
      },
    };
    const nonce = "retry-checkpoint-throw";
    const session = hybridSession(receiptPq.signer, receiptPq.publicKeyPem, flaky, checkpointPq.publicKeyPem);
    leaveIndeterminate(session, nonce);
    assert.equal(calls, 0);
    const rail = new MockExternalRail("settled", { idempotentSubmit: true });
    const failed = session.retryIndeterminate(nonce, rail, NOW + 1);
    assert.equal(failed.ok, false);
    if (failed.ok) return;
    assert.equal(failed.reason, "pq-signer-failed");
    assert.equal(foldedPhase(session, nonce), "accepted");
    assert.equal(session.receipts.length, 0);
    assert.equal(session.checkpoints.length, 0);
    assert.equal(hybridCheckpoints(session).length, 0);
    assert.equal(session.ledger.extract().length, 0);
    assert.equal(rail.submitCalls, 1);
    const again = session.submitExternal(spendArgs(nonce), rail, NOW + 2);
    assert.equal(again.ok, true, again.ok ? "" : again.reason);
    assert.equal(rail.submitCalls, 1);
    assert.equal(session.receipts.length, 1);
    assert.equal(session.checkpoints.length, 1);
    assert.equal(hybridCheckpoints(session).length, 1);
  });

  it("a receipt signer that throws an unnamed error on a settled retry leaves accepted and stores no receipt", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const flaky: cose.PqSigner = {
      alg: -50,
      publicKeyPem: pq.publicKeyPem,
      sign() {
        throw new Error("not a named reason");
      },
    };
    const nonce = "retry-unnamed-throw1";
    const session = hybridSession(flaky, pq.publicKeyPem);
    leaveIndeterminate(session, nonce);
    const rail = new MockExternalRail("settled", { idempotentSubmit: true });
    const failed = session.retryIndeterminate(nonce, rail, NOW + 1);
    assert.equal(failed.ok, false);
    if (failed.ok) return;
    assert.equal(failed.reason, "pq-signer-failed");
    assert.equal(foldedPhase(session, nonce), "accepted");
    assert.equal(session.receipts.length, 0);
    assert.equal(rail.submitCalls, 1);
  });

  it("keys typed as AdapterKeys with a PQ signer return the hybrid envelope", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const keys: AdapterKeys = {
      receiptPrivatePem: KEYS.receiptPrivatePem,
      receiptPublicPem: KEYS.receiptPublicPem,
      receiptPqSigner: pq.signer,
    };
    const nonce = "adapter-keys-hybrid1";
    const result = gatedSettle(engine(), pay(nonce), keys, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    const envelope = asHybrid(result.receipt);
    assert.ok(envelope);
    assert.equal(Object.hasOwn(envelope, "claims"), false);
    assert.equal(envelope.receipt.claims.nonce, nonce);
    assert.equal(envelope.pqCoseHex.length > 0, true);
  });

  it("keys typed as AdapterKeys without a PQ signer still return a classic receipt", () => {
    const keys: AdapterKeys = {
      receiptPrivatePem: KEYS.receiptPrivatePem,
      receiptPublicPem: KEYS.receiptPublicPem,
    };
    const nonce = "adapter-keys-classic1";
    const result = gatedSettle(engine(), pay(nonce), keys, NOW);
    assert.equal(result.status, 200);
    if (result.status !== 200) return;
    const classic = asClassic(result.receipt);
    assert.ok(classic);
    assert.equal(classic.claims.nonce, nonce);
    assert.equal(typeof classic.coseHex, "string");
  });
});

describe("fix round 2", () => {
  it("a hybrid retry whose signing succeeds and whose final state write fails reports state-io, and a fresh session issues the receipt without paying", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-retry-io-"));
    const path = join(dir, "state.json");
    const nonce = "state-write-retry01";
    try {
      const session = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      leaveIndeterminate(session, nonce);
      const rail = new MockExternalRail("settled", { idempotentSubmit: true });
      const failed = session.retryIndeterminate(nonce, rail, NOW + 1, { failNextStateWrite: "settled" });
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(rail.submitCalls, 1);
      assert.equal(foldedPhase(session, nonce), "accepted");
      assert.equal(session.receipts.length, 0);
      assertMemoryMatchesStateFile(session, path);
      assert.equal(existsSync(`${path}.lock`), false);
      const fresh = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      const unpaid = railThatMustNotBeCalled();
      const again = fresh.submitExternal(spendArgs(nonce), unpaid, NOW + 2);
      assert.equal(again.ok, true, again.ok ? "" : again.reason);
      assert.equal(unpaid.submitCalls, 0);
      assert.equal(fresh.receipts.length, 1);
      assert.equal(isEnvelope(hybridReceipts(fresh)[0]), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a first external payment whose signing succeeds and whose final state write fails reports state-io, and a fresh session issues the receipt without paying", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-first-io-"));
    const path = join(dir, "state.json");
    const nonce = "state-write-first01";
    try {
      const session = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      const rail = new MockExternalRail("settled");
      const failed = session.submitExternal(spendArgs(nonce), rail, NOW, { failNextStateWrite: "settled" });
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(rail.submitCalls, 1);
      assert.equal(foldedPhase(session, nonce), "accepted");
      assert.equal(session.receipts.length, 0);
      assert.equal(session.ledger.extract().length, 0);
      assertMemoryMatchesStateFile(session, path);
      assert.equal(existsSync(`${path}.lock`), false);
      const fresh = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      const unpaid = railThatMustNotBeCalled();
      const again = fresh.submitExternal(spendArgs(nonce), unpaid, NOW + 2);
      assert.equal(again.ok, true, again.ok ? "" : again.reason);
      assert.equal(unpaid.submitCalls, 0);
      assert.equal(fresh.receipts.length, 1);
      assert.equal(isEnvelope(hybridReceipts(fresh)[0]), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a resolve whose signing succeeds and whose final state write fails reports state-io, and a fresh session issues the receipt without paying", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "state-write-resolv1";
    const opened = crashToIndeterminate(nonce);
    try {
      const session = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.rail,
      );
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      const failed = session.resolveIndeterminate(
        nonce,
        { extract: opened.extract, railKeyPem: opened.railPublic },
        NOW + 1,
        { failNextStateWrite: "settled" },
      );
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      assert.equal(session.receipts.length, 0);
      assert.equal(session.ledger.extract().length, 0);
      assertMemoryMatchesStateFile(session, opened.path);
      assert.equal(existsSync(`${opened.path}.lock`), false);
      const fresh = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.rail,
      );
      const submittedBefore = phases(fresh, nonce).filter((phase) => phase === "submitted").length;
      const resolved = fresh.resolveIndeterminate(
        nonce,
        { extract: opened.extract, railKeyPem: opened.railPublic },
        NOW + 2,
      );
      assert.equal(resolved.ok, true, resolved.ok ? "" : resolved.reason);
      if (!resolved.ok || !("receipt" in resolved) || !Object.hasOwn(resolved, "receipt")) {
        assert.fail("resolveIndeterminate returned no receipt");
      }
      assert.equal(phases(fresh, nonce).filter((phase) => phase === "submitted").length, submittedBefore);
      assert.equal(fresh.receipts.length, 1);
      assert.equal(isEnvelope(hybridReceipts(fresh)[0]), true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a receipt signer that throws during resolve returns the named refusal", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "resolve-throw-named01";
    const opened = crashToIndeterminate(nonce);
    try {
      const flaky = throwingSigner("pq-signer-failed", opened.pq.publicKeyPem);
      const session = hybridSession(
        flaky,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.rail,
      );
      const failed = resolveWithoutThrow(session, nonce, opened.extract, opened.railPublic);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "pq-signer-failed");
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      assert.equal(session.receipts.length, 0);
      assert.equal(session.ledger.extract().length, 0);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a checkpoint signer that throws during resolve returns the named refusal", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "resolve-throw-check01";
    const opened = crashToIndeterminate(nonce);
    try {
      const flaky = throwingSigner("pq-signer-failed", opened.pq.publicKeyPem);
      const session = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        flaky,
        opened.pq.publicKeyPem,
        opened.path,
        opened.rail,
      );
      const failed = resolveWithoutThrow(session, nonce, opened.extract, opened.railPublic);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "pq-signer-failed");
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      assert.equal(session.receipts.length, 0);
      assert.equal(session.checkpoints.length, 0);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a receipt signer that throws a non-error during resolve returns pq-signer-failed", () => {
    if (!requirePositiveRuntime()) return;
    const nonce = "resolve-throw-bare-01";
    const opened = crashToIndeterminate(nonce);
    try {
      const flaky: cose.PqSigner = {
        alg: -50,
        publicKeyPem: opened.pq.publicKeyPem,
        sign() {
          throw "not-an-error";
        },
      };
      const session = hybridSession(
        flaky,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.rail,
      );
      const failed = resolveWithoutThrow(session, nonce, opened.extract, opened.railPublic);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "pq-signer-failed");
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      assert.equal(session.receipts.length, 0);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });
});

describe("fix round 3", () => {
  it("a first external payment whose rail settles and whose accepted state write fails reports state-io, and a fresh session reaches the receipt with one rail call", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openAcceptedWrite("first", "accepted-write-first1");
    try {
      assert.equal(opened.rail.idempotentSubmit, false);
      const failed = callAcceptedWrite(opened);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(opened.rail.submitCalls, 1);
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(opened.session.ledger.extract().length, 0);
      assertMemoryMatchesStateFile(opened.session, opened.path);
      assert.equal(foldedPhase(opened.session, opened.nonce), "submitted");
      assert.equal(existsSync(`${opened.path}.lock`), false);
      const fresh = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.evidence.policy,
      );
      assert.equal(foldedPhase(fresh, opened.nonce), "indeterminate");
      const resolved = fresh.resolveIndeterminate(
        opened.nonce,
        { extract: opened.evidence.extract, railKeyPem: opened.evidence.railPublic },
        NOW + 2,
      );
      assert.equal(resolved.ok, true, resolved.ok ? "" : resolved.reason);
      if (!resolved.ok || !("receipt" in resolved) || !Object.hasOwn(resolved, "receipt")) {
        assert.fail("resolveIndeterminate returned no receipt");
      }
      assert.equal(resolved.receipt.claims.nonce, opened.nonce);
      assert.equal(opened.rail.submitCalls, 1);
      assert.equal(fresh.receipts.length, 1);
      assert.equal(fresh.receipts[0]?.claims.nonce, opened.nonce);
      const envelope = hybridReceipts(fresh)[0];
      assert.equal(isEnvelope(envelope), true);
      if (!isEnvelope(envelope)) {
        assert.fail("resolveIndeterminate issued no hybrid envelope");
      }
      assert.equal(envelope.receipt.claims.nonce, opened.nonce);
      assert.equal(envelope.pqCoseHex.length > 0, true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a settled hybrid retry whose rail settles and whose accepted state write fails reports state-io, and a fresh session reaches the receipt with one rail call", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openAcceptedWrite("retry", "accepted-write-retry1");
    try {
      assert.equal(opened.rail.idempotentSubmit, true);
      const failed = callAcceptedWrite(opened);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(opened.rail.submitCalls, 1);
      assert.equal(opened.session.receipts.length, 0);
      assert.equal(opened.session.ledger.extract().length, 0);
      assertMemoryMatchesStateFile(opened.session, opened.path);
      assert.equal(foldedPhase(opened.session, opened.nonce), "submitted");
      assert.equal(existsSync(`${opened.path}.lock`), false);
      const fresh = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.evidence.policy,
      );
      assert.equal(foldedPhase(fresh, opened.nonce), "indeterminate");
      const resolved = fresh.resolveIndeterminate(
        opened.nonce,
        { extract: opened.evidence.extract, railKeyPem: opened.evidence.railPublic },
        NOW + 2,
      );
      assert.equal(resolved.ok, true, resolved.ok ? "" : resolved.reason);
      if (!resolved.ok || !("receipt" in resolved) || !Object.hasOwn(resolved, "receipt")) {
        assert.fail("resolveIndeterminate returned no receipt");
      }
      assert.equal(resolved.receipt.claims.nonce, opened.nonce);
      assert.equal(opened.rail.submitCalls, 1);
      assert.equal(fresh.receipts.length, 1);
      assert.equal(fresh.receipts[0]?.claims.nonce, opened.nonce);
      const envelope = hybridReceipts(fresh)[0];
      assert.equal(isEnvelope(envelope), true);
      if (!isEnvelope(envelope)) {
        assert.fail("resolveIndeterminate issued no hybrid envelope");
      }
      assert.equal(envelope.receipt.claims.nonce, opened.nonce);
      assert.equal(envelope.pqCoseHex.length > 0, true);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });

  it("a non-idempotent rail is read once and refused after an accepted write failed, and it does not submit", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openAcceptedWrite("first", "accepted-write-nonidem1");
    try {
      const failed = callAcceptedWrite(opened);
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assertMemoryMatchesStateFile(opened.session, opened.path);
      const fresh = hybridSession(
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.pq.signer,
        opened.pq.publicKeyPem,
        opened.path,
        opened.evidence.policy,
      );
      assert.equal(foldedPhase(fresh, opened.nonce), "indeterminate");
      const submittedBefore = phases(fresh, opened.nonce).filter((phase) => phase === "submitted").length;
      const refusedRail = nonIdempotentRail();
      const again = fresh.retryIndeterminate(opened.nonce, refusedRail, NOW + 2);
      assert.equal(again.ok, false);
      if (again.ok) return;
      assert.equal(again.reason, "rail-not-idempotent");
      assert.equal(refusedRail.reads, 1);
      assert.equal(refusedRail.submitCalls, 0);
      assert.equal(opened.rail.submitCalls, 1);
      assert.equal(fresh.receipts.length, 0);
      assert.equal(foldedPhase(fresh, opened.nonce), "indeterminate");
      assert.equal(phases(fresh, opened.nonce).filter((phase) => phase === "submitted").length, submittedBefore);
    } finally {
      rmSync(opened.dir, { recursive: true, force: true });
    }
  });
});

describe("fix round 4", () => {
  it("a host holding a session has no failNextStateWrite method", () => {
    const session = new CedulonSession({
      policy: POLICY,
      keys: KEYS,
      statePath: null,
      payer: "payer-1",
    });
    assert.equal(typeof (session as { failNextStateWrite?: unknown }).failNextStateWrite, "undefined");
  });

  it("a first external payment whose submitted state write fails reports state-io, the rail is not called, and memory stays on prepared", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const dir = mkdtempSync(join(tmpdir(), "cedulon-submitted-first-"));
    const path = join(dir, "state.json");
    const nonce = "submitted-write-frst1";
    const rail = {
      reads: 0,
      submitCalls: 0,
      get idempotentSubmit() {
        this.reads += 1;
        return false;
      },
      submit() {
        this.submitCalls += 1;
        throw new Error("paid");
      },
    };
    let optionReads = 0;
    const fault = {
      get failNextStateWrite(): "submitted" | "settled" {
        optionReads += 1;
        if (optionReads === 1) return "submitted";
        return "settled";
      },
    };
    try {
      const session = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      let failed: ReturnType<CedulonSession["submitExternal"]>;
      try {
        failed = session.submitExternal(spendArgs(nonce), rail, NOW, fault);
      } catch (err) {
        assert.fail(`submitted write threw ${err instanceof Error ? err.message : String(err)}`);
      }
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(optionReads, 1);
      assert.equal(rail.reads, 0);
      assert.equal(rail.submitCalls, 0);
      assert.equal(session.receipts.length, 0);
      assert.equal(session.ledger.extract().length, 0);
      assert.equal(foldedPhase(session, nonce), "prepared");
      assertMemoryMatchesStateFile(session, path);
      assert.equal(existsSync(`${path}.lock`), false);
      const fresh = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      assert.equal(foldedPhase(fresh, nonce), "failed");
      assert.equal(fresh.engine.store.usedNonces.has(nonce), false);
      assert.equal(fresh.receipts.length, 0);
      assert.equal(fresh.ledger.extract().length, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a hybrid retry whose submitted state write fails reports state-io, the rail is not called, and the same session can still settle", () => {
    if (!requirePositiveRuntime()) return;
    const pq = pqSigner();
    const dir = mkdtempSync(join(tmpdir(), "cedulon-submitted-retry-"));
    const path = join(dir, "state.json");
    const nonce = "submitted-write-retry1";
    const rail = {
      reads: 0,
      submitCalls: 0,
      get idempotentSubmit() {
        this.reads += 1;
        return true;
      },
      submit() {
        this.submitCalls += 1;
        return "settled" as const;
      },
    };
    try {
      const setup = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      assert.throws(
        () => setup.submitExternal(spendArgs(nonce), rail, NOW, { crashAfter: "submitted" }),
        /cedulon-injected-crash/,
      );
      assert.equal(rail.submitCalls, 0);
      assert.equal(rail.reads, 0);
      const session = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path);
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      let failed: ReturnType<CedulonSession["retryIndeterminate"]>;
      try {
        failed = session.retryIndeterminate(nonce, rail, NOW + 1, { failNextStateWrite: "submitted" });
      } catch (err) {
        assert.fail(`submitted write threw ${err instanceof Error ? err.message : String(err)}`);
      }
      assert.equal(failed.ok, false);
      if (failed.ok) return;
      assert.equal(failed.reason, "state-io");
      assert.equal(rail.reads, 1);
      assert.equal(rail.submitCalls, 0);
      assert.equal(foldedPhase(session, nonce), "indeterminate");
      assert.equal(session.receipts.length, 0);
      assert.equal(session.ledger.extract().length, 0);
      assertMemoryMatchesStateFile(session, path);
      assert.equal(existsSync(`${path}.lock`), false);
      const again = session.retryIndeterminate(nonce, rail, NOW + 2);
      assert.equal(again.ok, true, again.ok ? "" : again.reason);
      if (!again.ok || !Object.hasOwn(again, "receipt")) {
        assert.fail("the retry settled without a receipt");
      }
      assert.equal(again.receipt.claims.nonce, nonce);
      assert.equal(rail.reads, 2);
      assert.equal(rail.submitCalls, 1);
      assert.equal(session.receipts.length, 1);
      assert.equal(isEnvelope(hybridReceipts(session)[0]), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

type PinCase = "match" | "pair" | "receipt" | "checkpoint" | "garbage-receipt";

function railDown(): { idempotentSubmit: false; submit(): "settled" | "failed" } {
  return {
    idempotentSubmit: false,
    submit() {
      throw new Error("rail-down");
    },
  };
}

function leaveIndeterminate(session: CedulonSession, nonce: string): void {
  const first = session.submitExternal(spendArgs(nonce), railDown(), NOW);
  assert.equal(first.ok, false);
  if (first.ok) return;
  assert.equal(first.reason, "state-io");
  assert.equal(foldedPhase(session, nonce), "indeterminate");
}

function foldedPhase(session: CedulonSession, nonce: string): string | undefined {
  return foldJournal(session.journal).find((row) => row.nonce === nonce)?.phase;
}

function asHybrid(receipt: SignedReceipt | HybridReceipt): HybridReceipt | null {
  if ("hybrid" in receipt && receipt.hybrid === 1 && typeof receipt.pqCoseHex === "string" && receipt.receipt !== undefined) {
    return receipt;
  }
  return null;
}

function asClassic(receipt: SignedReceipt | HybridReceipt): SignedReceipt | null {
  if ("hybrid" in receipt && receipt.hybrid === 1) return null;
  if ("claims" in receipt) return receipt;
  return null;
}

function openIndeterminateSession(nonce: string, pinCase: PinCase) {
  const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-pin-"));
  const path = join(dir, "state.json");
  const pinned = pqSigner();
  const other = pqSigner();
  const railEd = cose.fixtureEd25519Pems();
  const railPq = pqSigner();
  const rail = builtPolicy(railEd.publicKeyPem, railPq.publicKeyPem, railPq.publicKeyPem, "rail-pin");
  const first = hybridSession(pinned.signer, pinned.publicKeyPem, pinned.signer, pinned.publicKeyPem, path, rail);
  assert.throws(
    () => first.submitExternal(spendArgs(nonce), new MockExternalRail("crash"), NOW),
    /cedulon-rail-crash/,
  );
  let signs = 0;
  const counting = (inner: cose.PqSigner): cose.PqSigner => ({
    alg: -50,
    publicKeyPem: inner.publicKeyPem,
    sign(bytes) {
      signs += 1;
      return inner.sign(bytes);
    },
  });
  let receipt = counting(pinned.signer);
  let checkpoint = counting(pinned.signer);
  if (pinCase === "pair") {
    receipt = counting(other.signer);
    checkpoint = counting(other.signer);
  } else if (pinCase === "receipt") {
    receipt = counting(other.signer);
  } else if (pinCase === "checkpoint") {
    checkpoint = counting(other.signer);
  } else if (pinCase === "garbage-receipt") {
    receipt = {
      alg: -50,
      publicKeyPem: "not-a-pinned-spki",
      sign() {
        signs += 1;
        return new Uint8Array();
      },
    };
  }
  const session = hybridSession(receipt, pinned.publicKeyPem, checkpoint, pinned.publicKeyPem, path, rail);
  assert.equal(foldedPhase(session, nonce), "indeterminate");
  const body: RailExtractBody = {
    accountId: "probe-account",
    railId: "probe-rail",
    windowStartMs: NOW,
    windowEndMs: NOW + 10,
    settlements: [{ ref: `x402-${nonce}`, amount: "1", currency: "USD", timestampMs: NOW }],
  };
  const extract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer);
  return { dir, session, extract, railPublic: railEd.publicKeyPem, signCount: () => signs };
}

function presentedExtract() {
  return {
    body: {
      accountId: "acct",
      railId: "rail",
      windowStartMs: 1,
      windowEndMs: 2,
      settlements: [],
    },
    signature: "aa",
    publicKeyPem: "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n",
  };
}

function profileConfig(receiptPq: string, checkpointPq: string): cose.HybridPolicyConfig {
  return {
    mode: "hybrid",
    issuerId: "profile-test",
    receiptPairs: [{ ed25519Spki: PEMS.publicKeyPem, mlDsa87Spki: receiptPq }],
    checkpointPairs: [{ ed25519Spki: PEMS.publicKeyPem, mlDsa87Spki: checkpointPq }],
  };
}

function builtPolicy(ed: string, receiptPq: string, checkpointPq: string, issuerId: string): cose.HybridPolicy {
  const created = cose.createHybridPolicy({
    mode: "hybrid",
    issuerId,
    receiptPairs: [{ ed25519Spki: ed, mlDsa87Spki: receiptPq }],
    checkpointPairs: [{ ed25519Spki: ed, mlDsa87Spki: checkpointPq }],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function profilePolicy(publicPem: string): cose.HybridPolicy {
  return builtPolicy(PEMS.publicKeyPem, publicPem, publicPem, "profile-test");
}

function hybridSession(
  receiptSigner: cose.PqSigner,
  receiptPublic: string,
  checkpointSigner: cose.PqSigner = receiptSigner,
  checkpointPublic = receiptPublic,
  statePath: string | null = null,
  rail: cose.HybridPolicy = profilePolicy(receiptPublic),
): CedulonSession {
  return new CedulonSession({
    policy: POLICY,
    keys: KEYS,
    statePath,
    payer: "payer-1",
    hybrid: {
      receiptPqSigner: receiptSigner,
      checkpointPqSigner: checkpointSigner,
      policy: profileConfig(receiptPublic, checkpointPublic),
      rail,
      manifest: profilePolicy(checkpointPublic),
    },
  });
}

function hybridReceipts(session: CedulonSession): Array<Envelope & { pqCoseHex: string; receipt: SignedReceipt }> {
  const rows = (session as unknown as { hybridReceipts?: unknown }).hybridReceipts;
  assert.equal(Array.isArray(rows), true);
  return rows as Array<Envelope & { pqCoseHex: string; receipt: SignedReceipt }>;
}

function hybridCheckpoints(session: CedulonSession): Array<{ pqCoseHex: string }> {
  const rows = (session as unknown as { hybridCheckpoints?: unknown }).hybridCheckpoints;
  assert.equal(Array.isArray(rows), true);
  return rows as Array<{ pqCoseHex: string }>;
}

function phases(session: CedulonSession, nonce: string): string[] {
  return session.journal.filter((row) => row.nonce === nonce).map((row) => row.phase);
}

function settledRail(idempotentSubmit: boolean): {
  idempotentSubmit: boolean;
  submitCalls: number;
  submit(): "settled";
} {
  return {
    idempotentSubmit,
    submitCalls: 0,
    submit() {
      this.submitCalls += 1;
      return "settled";
    },
  };
}

function nonIdempotentRail(): {
  idempotentSubmit: boolean;
  reads: number;
  submitCalls: number;
  submit(): "settled";
} {
  return {
    reads: 0,
    submitCalls: 0,
    get idempotentSubmit() {
      this.reads += 1;
      return false;
    },
    submit() {
      this.submitCalls += 1;
      return "settled";
    },
  };
}

function railEvidence(nonce: string): {
  policy: cose.HybridPolicy;
  extract: HybridRailExtract;
  railPublic: string;
} {
  const railEd = cose.fixtureEd25519Pems();
  const railPq = pqSigner();
  const policy = builtPolicy(railEd.publicKeyPem, railPq.publicKeyPem, railPq.publicKeyPem, "rail-pin");
  const body: RailExtractBody = {
    accountId: "probe-account",
    railId: "probe-rail",
    windowStartMs: NOW,
    windowEndMs: NOW + 10,
    settlements: [{ ref: `x402-${nonce}`, amount: "1", currency: "USD", timestampMs: NOW }],
  };
  return {
    policy,
    extract: signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer),
    railPublic: railEd.publicKeyPem,
  };
}

function openAcceptedWrite(kind: "first" | "retry", nonce: string): {
  kind: "first" | "retry";
  dir: string;
  path: string;
  nonce: string;
  pq: ReturnType<typeof pqSigner>;
  evidence: ReturnType<typeof railEvidence>;
  session: CedulonSession;
  rail: ReturnType<typeof settledRail>;
} {
  const dir = mkdtempSync(join(tmpdir(), "cedulon-accepted-write-"));
  const path = join(dir, "state.json");
  const pq = pqSigner();
  const evidence = railEvidence(nonce);
  // One rail for setup and for the retry. `crashAfter: "submitted"` returns
  // before `submit`, so this object's count is the total, including setup.
  const rail = settledRail(kind === "retry");
  if (kind === "retry") {
    const setup = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path, evidence.policy);
    assert.throws(
      () => setup.submitExternal(spendArgs(nonce), rail, NOW, { crashAfter: "submitted" }),
      /cedulon-injected-crash/,
    );
    assert.equal(rail.submitCalls, 0);
  }
  const session = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path, evidence.policy);
  if (kind === "retry") {
    assert.equal(foldedPhase(session, nonce), "indeterminate");
  }
  return { kind, dir, path, nonce, pq, evidence, session, rail };
}

function callAcceptedWrite(opened: ReturnType<typeof openAcceptedWrite>): ReturnType<CedulonSession["submitExternal"]> {
  try {
    if (opened.kind === "retry") {
      return opened.session.retryIndeterminate(opened.nonce, opened.rail, NOW + 1, {
        failNextStateWrite: "accepted",
      });
    }
    return opened.session.submitExternal(spendArgs(opened.nonce), opened.rail, NOW, {
      failNextStateWrite: "accepted",
    });
  } catch (err) {
    assert.fail(`accepted write threw ${err instanceof Error ? err.message : String(err)}`);
  }
}

function railThatMustNotBeCalled(): {
  idempotentSubmit: true;
  submitCalls: number;
  submit(): "settled" | "failed";
} {
  return {
    idempotentSubmit: true,
    submitCalls: 0,
    submit() {
      this.submitCalls += 1;
      throw new Error("paid-again");
    },
  };
}

function assertMemoryMatchesStateFile(session: CedulonSession, statePath: string): void {
  const disk = JSON.parse(readFileSync(statePath, "utf8")) as {
    nextDecision: number;
    receipts: Array<{ coseHex: string }>;
    settlements: Array<{ ref: string; amount: string; currency: string; timestampMs: number }>;
    checkpoints: unknown[];
    journal: Array<{ nonce: string; amount: string; currency: string; payee: string; phase: string; atMs: number }>;
    usedNonces: string[];
    hybridReceipts: Array<{ pqCoseHex: string }>;
    hybridCheckpoints: unknown[];
    counters: { windowStartMs: number; allowedCount: number; allowedSum: string };
  };
  const memory = {
    nextDecision: (session.engine as unknown as { nextDecision: number }).nextDecision,
    receipts: session.receipts.map((row) => row.coseHex),
    settlements: session.ledger.extract(),
    checkpoints: session.checkpoints.length,
    journal: session.journal.map((row) => ({
      nonce: row.nonce,
      amount: row.amount,
      currency: row.currency,
      payee: row.payee,
      phase: row.phase,
      atMs: row.atMs,
    })),
    usedNonces: [...session.engine.store.usedNonces].sort(),
    hybridReceipts: hybridReceipts(session).map((row) => row.pqCoseHex),
    hybridCheckpoints: hybridCheckpoints(session).length,
    counters: {
      windowStartMs: session.engine.store.counters.windowStartMs,
      allowedCount: session.engine.store.counters.allowedCount,
      allowedSum: session.engine.store.counters.allowedSum.toString(),
    },
  };
  const onDisk = {
    nextDecision: disk.nextDecision,
    receipts: disk.receipts.map((row) => row.coseHex),
    settlements: disk.settlements,
    checkpoints: disk.checkpoints.length,
    journal: disk.journal,
    usedNonces: [...disk.usedNonces].sort(),
    hybridReceipts: disk.hybridReceipts.map((row) => row.pqCoseHex),
    hybridCheckpoints: disk.hybridCheckpoints.length,
    counters: disk.counters,
  };
  assert.deepEqual(memory, onDisk);
}

function crashToIndeterminate(nonce: string) {
  const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-resolve-io-"));
  const path = join(dir, "state.json");
  const pq = pqSigner();
  const railEd = cose.fixtureEd25519Pems();
  const railPq = pqSigner();
  const rail = builtPolicy(railEd.publicKeyPem, railPq.publicKeyPem, railPq.publicKeyPem, "rail-pin");
  const first = hybridSession(pq.signer, pq.publicKeyPem, pq.signer, pq.publicKeyPem, path, rail);
  assert.throws(
    () => first.submitExternal(spendArgs(nonce), new MockExternalRail("crash"), NOW),
    /cedulon-rail-crash/,
  );
  const body: RailExtractBody = {
    accountId: "probe-account",
    railId: "probe-rail",
    windowStartMs: NOW,
    windowEndMs: NOW + 10,
    settlements: [{ ref: `x402-${nonce}`, amount: "1", currency: "USD", timestampMs: NOW }],
  };
  const extract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer);
  return { dir, path, pq, rail, extract, railPublic: railEd.publicKeyPem };
}

function resolveWithoutThrow(
  session: CedulonSession,
  nonce: string,
  extract: HybridRailExtract,
  railKeyPem: string,
) {
  try {
    return session.resolveIndeterminate(nonce, { extract, railKeyPem }, NOW + 1);
  } catch (err) {
    assert.fail(`resolve threw ${err instanceof Error ? err.message : String(err)}`);
  }
}

function auditOf(receipt: unknown, pq: cose.PqSigner, publicPem: string): AuditReport {
  const inner = (receipt as Envelope).receipt;
  const claims = buildCheckpointClaims(1, [inner as SignedReceipt], NOW, NOW + 10, null);
  const checkpoint = signHybridCheckpoint(claims, cose.pemSigner(PEMS.privateKeyPem, PEMS.publicKeyPem), pq);
  return auditHybrid(
    {
      receipts: [receipt],
      checkpoints: [checkpoint],
      settlements: [{
        ref: inner?.claims.x402PaymentRef ?? "x402-classic-profile-1",
        amount: "1",
        currency: "USD",
        timestampMs: NOW,
      }],
    } as never,
    profileConfig(publicPem, publicPem),
    { strict: true, manifest: profilePolicy(publicPem) },
  );
}

function openIndeterminate(nonce: string, withHit = true) {
  const dir = mkdtempSync(join(tmpdir(), "cedulon-hybrid-indeterminate-"));
  const path = join(dir, "state.json");
  const pq = pqSigner();
  const railEd = cose.fixtureEd25519Pems();
  const railPq = pqSigner();
  const rail = builtPolicy(railEd.publicKeyPem, railPq.publicKeyPem, railPq.publicKeyPem, "rail-pin");
  const first = hybridSession(pq.signer, pq.publicKeyPem, undefined, undefined, path, rail);
  assert.throws(
    () => first.submitExternal(spendArgs(nonce), new MockExternalRail("crash"), NOW),
    /cedulon-rail-crash/,
  );
  const session = hybridSession(pq.signer, pq.publicKeyPem, undefined, undefined, path, rail);
  assert.equal(foldJournal(session.journal).find((row) => row.nonce === nonce)?.phase, "indeterminate");
  const body: RailExtractBody = {
    accountId: "probe-account",
    railId: "probe-rail",
    windowStartMs: NOW,
    windowEndMs: NOW + 10,
    settlements: withHit
      ? [{ ref: `x402-${nonce}`, amount: "1", currency: "USD", timestampMs: NOW }]
      : [],
  };
  const extract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, railPq.signer);
  return { dir, session, extract, railPublic: railEd.publicKeyPem };
}

async function loadExtract(): Promise<(value: unknown) => unknown> {
  const mod = (await import("../packages/mcp-server/src/extract.ts")) as { asExtract?: (value: unknown) => unknown };
  assert.equal(typeof mod.asExtract, "function");
  return mod.asExtract!;
}

class LineRpc {
  private buf = Buffer.alloc(0);
  private next = 1;
  private readonly pending = new Map<number, { resolve: (row: unknown) => void; reject: (err: Error) => void }>();
  private readonly child: ChildProcess;
  constructor(child: ChildProcess) {
    this.child = child;
    this.child.stdout?.on("data", (chunk: Buffer) => this.onData(chunk));
  }
  request(method: string, params: unknown): Promise<unknown> {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`timeout waiting for ${method}`));
      }, 20_000);
      this.pending.set(id, {
        resolve: (row) => {
          clearTimeout(timer);
          resolve(row);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.child.stdin?.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }
  notify(method: string, params: unknown): void {
    this.child.stdin?.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }
  async callTool(name: string, args: unknown): Promise<unknown> {
    const result = (await this.request("tools/call", { name, arguments: args })) as {
      content?: Array<{ text?: string }>;
      isError?: boolean;
    };
    const text = result.content?.[0]?.text ?? "";
    return JSON.parse(text) as unknown;
  }
  private onData(chunk: Buffer): void {
    this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      const idx = this.buf.indexOf("\n");
      if (idx < 0) return;
      const line = this.buf.slice(0, idx).toString("utf8").replace(/\r$/, "");
      this.buf = this.buf.slice(idx + 1);
      if (!line) continue;
      let parsed: { id?: number; result?: unknown; error?: { message?: string } };
      try {
        parsed = JSON.parse(line) as { id?: number; result?: unknown; error?: { message?: string } };
      } catch {
        continue;
      }
      if (parsed.id === undefined) continue;
      const pending = this.pending.get(parsed.id);
      if (!pending) continue;
      this.pending.delete(parsed.id);
      if (parsed.error) pending.reject(new Error(parsed.error.message ?? "rpc"));
      else pending.resolve(parsed.result);
    }
  }
}

function killTree(child: ChildProcess): void {
  if (child.pid === undefined) return;
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    } catch {
      child.kill();
    }
    return;
  }
  child.kill("SIGKILL");
}
