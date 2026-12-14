/**
 * erasureRecords, trustedNowMs, and erasurePolicy on Object.prototype.
 * The classic report stays the 0.22.0 report. A window run with its own
 * record and policy is not changed by them. The prototype is restored afterwards.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { createHybridPolicy, pemPqSigner, pemSigner } from "@cedulon/cose";
import { keyThumbprint, receiptHash, signErasureRecord, signReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { inputFor, type MatrixCase } from "./helpers/erasure-read-matrix.ts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const NAMES = ["erasureRecords", "trustedNowMs", "erasurePolicy"] as const;
const T0 = 1_700_000_000_000;

type FixtureRow = { report?: unknown };
type Fixture = { cases: MatrixCase[]; rows: Record<string, FixtureRow> };

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/erasure-read-matrix-0220.json", import.meta.url)), "utf8"),
) as Fixture;

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src).sort()) {
      if (src[key] !== undefined) out[key] = canonical(src[key]);
    }
    return out;
  }
  return value;
}

function visibleCase(): MatrixCase {
  const found = fixture.cases.find((item) => item.kind === "classic" && item.shape === "visible");
  if (found === undefined) throw new Error("classic visible case missing");
  return found;
}

function withPrototype(name: string, descriptor: PropertyDescriptor, run: () => void): void {
  const prior = Object.getOwnPropertyDescriptor(Object.prototype, name);
  Object.defineProperty(Object.prototype, name, { configurable: true, enumerable: true, ...descriptor });
  try {
    run();
  } finally {
    if (prior) Object.defineProperty(Object.prototype, name, prior);
    else delete (Object.prototype as Record<string, unknown>)[name];
  }
}

const forms: Array<{ id: string; descriptor: PropertyDescriptor }> = [
  {
    id: "throwing getter",
    descriptor: {
      get() {
        throw new Error("inherited getter");
      },
    },
  },
  { id: "null", descriptor: { value: null, writable: true } },
  { id: "list", descriptor: { value: [1], writable: true } },
  {
    id: "throwing setter",
    descriptor: {
      get() {
        return undefined;
      },
      set() {
        throw new Error("inherited setter");
      },
    },
  },
  { id: "read-only data", descriptor: { value: "stuck", writable: false } },
];

describe("inherited erasure fields match the 0.22.0 report", () => {
  const row = visibleCase();
  for (const name of NAMES) {
    for (const form of forms) {
      it(`audit ${name} ${form.id}`, () => {
        withPrototype(name, form.descriptor, () => {
          const got = audit(inputFor(row, "audit", row.receipts) as never);
          assert.equal(JSON.stringify(canonical(got)), JSON.stringify(canonical(fixture.rows["classic/visible/audit"]!.report)));
        });
      });
      it(`auditWindows ${name} ${form.id}`, () => {
        withPrototype(name, form.descriptor, () => {
          const got = auditWindows(inputFor(row, "auditWindows", row.receipts) as never);
          assert.equal(
            JSON.stringify(canonical(got)),
            JSON.stringify(canonical(fixture.rows["classic/visible/auditWindows"]!.report)),
          );
        });
      });
    }
  }
});

describe("hybrid ignores an inherited erasure name", () => {
  const issuer = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  let policyConfig: unknown;
  let record: unknown;
  let receipt: ReturnType<typeof signReceipt>;
  let checkpoint: ReturnType<typeof signCheckpoint>;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (policyConfig !== undefined) return true;
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-inherited",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    policyConfig = {
      mode: "hybrid",
      issuerId: "erasure-inherited",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    };
    const body: SpendReceiptClaims = {
      payer: "payer-1",
      payee: "payee-1",
      amount: "10",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "ref-inherited",
      timestampMs: T0 + 1_000,
      nonce: "n-inherited-----",
      prevReceiptHash: null,
      outcome: "settled",
    };
    receipt = signReceipt(body, issuer.privateKeyPem, issuer.publicKeyPem);
    checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], T0, T0 + 10_000, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    record = signErasureRecord(
      {
        receiptHashes: ["ab".repeat(32)],
        claims: [{ receiptHash: "ab".repeat(32), claims: ["payer"] }],
        erasedAtMs: T0 + 2_000,
        basis: "subject-request",
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      issuerSigner,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    return true;
  }

  function hybridInput(ownPolicy: boolean): Record<string, unknown> {
    return {
      receipts: [receipt],
      checkpoints: [checkpoint],
      erasureRecords: [record],
      ...(ownPolicy ? { erasurePolicy: undefined } : {}),
    };
  }

  function codes(report: AuditReport): string[] {
    return [...report.findings.map((item) => item.detail ?? item.code), ...report.warnings.map((item) => item.code)].sort();
  }

  for (const name of NAMES) {
    for (const form of forms) {
      it(`review with inherited ${name} ${form.id} matches the review without it`, () => {
        if (!arm()) return;
        const clean = audit(hybridInput(false) as never, policyConfig as never);
        withPrototype(name, form.descriptor, () => {
          const poisoned = audit(hybridInput(false) as never, policyConfig as never);
          assert.equal(JSON.stringify(canonical(poisoned)), JSON.stringify(canonical(clean)));
          assert.equal(poisoned.warnings.some((item) => item.code === "erasure-record-unmatched"), true);
          assert.equal(codes(poisoned).includes("erasure-policy-not-input"), false);
        });
      });
    }
  }

  it("own erasurePolicy undefined is erasure-policy-not-input", () => {
    if (!arm()) return;
    const report = audit(hybridInput(true) as never, policyConfig as never);
    assert.equal(report.findings.some((item) => item.detail === "erasure-policy-not-input"), true);
    assert.equal(report.warnings.some((item) => item.code === "erasure-record-unmatched"), false);
  });
});

describe("a window run attaches its own erasure fields whatever the prototype holds", () => {
  const issuer = ed25519Pair();
  /** Forms that make an assignment run code or fail: it would call the setter or refuse the write. */
  const blocking = forms.filter((form) => ["throwing getter", "throwing setter", "read-only data"].includes(form.id));
  let runInput: (() => Record<string, unknown>) | undefined;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (runInput !== undefined) return true;
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-own-window-fields",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    const policy = created.policy;
    const receipt = signReceipt(
      {
        payer: "payer-1",
        payee: "payee-1",
        amount: "10",
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: "ref-own-window",
        timestampMs: T0 + 1_000,
        nonce: "n-own-window----",
        prevReceiptHash: null,
        outcome: "settled",
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const hash = receiptHash(receipt);
    const record = signErasureRecord(
      {
        receiptHashes: [hash],
        claims: [{ receiptHash: hash, claims: ["payer"] }],
        erasedAtMs: T0 + 2_000,
        basis: "subject-request",
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      pemSigner(issuer.privateKeyPem, issuer.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], T0, T0 + 10_000, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [{ ref: "ref-own-window", amount: "10", currency: "USD", timestampMs: T0 + 1_000, beneficiary: "payee-1" }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    runInput = () => ({
      windows: [{ receipts: [receipt], checkpoints: [checkpoint], extract }],
      trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: T0, windowEndMs: T0 + 10_000 },
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [record],
      erasurePolicy: policy,
      trustedNowMs: T0 + 100_000,
    });
    return true;
  }

  it("a run with its own record and policy is ok and matches the record", () => {
    if (!arm()) return;
    const report = auditWindows(runInput!() as never);
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "unconditional");
    assert.equal(report.warnings.some((item) => item.code === "erasure-record-unmatched"), false);
  });

  for (const name of ["erasureRecords", "erasurePolicy"] as const) {
    for (const form of blocking) {
      it(`an inherited ${name} ${form.id} does not change a run with its own record and policy`, () => {
        if (!arm()) return;
        const clean = auditWindows(runInput!() as never);
        withPrototype(name, form.descriptor, () => {
          const poisoned = auditWindows(runInput!() as never);
          assert.equal(poisoned.ok, true);
          assert.equal(JSON.stringify(canonical(poisoned)), JSON.stringify(canonical(clean)));
        });
      });
    }
  }
});
