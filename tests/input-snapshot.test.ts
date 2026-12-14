/**
 * One field of the audit input, in three shapes, against the 0.22.0 report.
 * A getter over a class private field sits beside a plain closure getter.
 * An own enumerable field sits beside the hidden forms.
 * Getter counts are the 0.22.0 counts, not a ceiling.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows } from "@cedulon/audit";
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";
import { createHybridPolicy, pemPqSigner, pemSigner } from "@cedulon/cose";
import { keyThumbprint, signErasureRecord, signReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { snapshotEdgeCases, snapshotMatrixCases, type SnapshotApi } from "./helpers/snapshot-edge-cases.ts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Report = { ok: boolean; guarantee: string; findings: { code: string }[]; warnings: { code: string }[] };
type Thrown = { code?: string; message: string };
type Outcome = { report?: unknown; thrown?: Thrown };
type FixtureRow = { reads: number; report?: unknown; thrown?: Thrown };

const base = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/input-snapshot-base.json", import.meta.url)), "utf8"),
) as Record<string, unknown>;
const expected = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/input-snapshot-0220.json", import.meta.url)), "utf8"),
) as Record<string, FixtureRow>;
const edgeExpected = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/input-snapshot-edge-0220.json", import.meta.url)), "utf8"),
) as Record<string, FixtureRow>;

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

function signature(report: Report): string {
  return JSON.stringify({
    ok: report.ok,
    guarantee: report.guarantee,
    findings: report.findings.map((item) => item.code),
    warnings: report.warnings.map((item) => item.code),
  });
}

function settle(run: () => unknown): Outcome {
  try {
    return { report: run() };
  } catch (err) {
    const error = err as { code?: string; message?: string };
    return { thrown: { code: error.code, message: String(error.message ?? err) } };
  }
}

function check(id: string, reads: number, got: Outcome, table: Record<string, FixtureRow>): void {
  const want = table[id];
  assert.ok(want, `${id} missing fixture`);
  assert.equal(reads, want.reads, `${id} getter ran ${reads} times, 0.22.0 ran ${want.reads}`);
  const gotJson = JSON.stringify(canonical(got));
  const wantJson = JSON.stringify(canonical({ report: want.report, thrown: want.thrown }));
  const label = got.report ? signature(got.report as Report) : JSON.stringify(got.thrown);
  const expectedLabel = want.report ? signature(want.report as Report) : JSON.stringify(want.thrown);
  assert.equal(gotJson, wantJson, `${id} ${label} expected ${expectedLabel}`);
}

function runApi(api: SnapshotApi, input: object): unknown {
  return api === "audit" ? audit(input as never) : auditWindows(input as never);
}

const matrix = snapshotMatrixCases(base);
const edges = snapshotEdgeCases(base);

describe("audit input snapshot matches 0.22.0", () => {
  for (const edge of matrix) {
    if (edge.api !== "audit") continue;
    it(edge.id, () => {
      const made = edge.make();
      const outcome = settle(() => audit(made.input as never));
      check(edge.id, made.reads(), outcome, expected);
    });
  }
});

describe("auditWindows input snapshot matches 0.22.0", () => {
  for (const edge of matrix) {
    if (edge.api !== "auditWindows") continue;
    it(edge.id, () => {
      const made = edge.make();
      const outcome = settle(() => auditWindows(made.input as never));
      check(edge.id, made.reads(), outcome, expected);
    });
  }
});

describe("snapshot compatibility edge cases", () => {
  for (const edge of edges) {
    it(edge.id, () => {
      const made = edge.make();
      const outcome = settle(() => runApi(edge.api, made.input));
      check(edge.id, made.reads(), outcome, edgeExpected);
    });
  }
});

const HIDDEN_FIELDS = ["erasureRecords", "trustedNowMs", "erasurePolicy"] as const;
const HIDDEN_FORMS = ["own-non-enumerable", "prototype"] as const;

function hiddenThrow(source: Record<string, unknown>, key: string, form: (typeof HIDDEN_FORMS)[number]): object {
  const proto = {};
  const input = Object.create(proto) as object;
  for (const [name, value] of Object.entries(source)) {
    Object.defineProperty(input, name, { value, enumerable: true, writable: true, configurable: true });
  }
  Object.defineProperty(form === "prototype" ? proto : input, key, {
    enumerable: false,
    configurable: true,
    get() {
      throw new Error("hidden field");
    },
  });
  return input;
}

describe("erasure fields are taken from the copy", () => {
  for (const field of HIDDEN_FIELDS) {
    for (const form of HIDDEN_FORMS) {
      it(`audit hidden ${field} ${form} matches the input without the field`, () => {
        const plain = audit(base as never);
        const hidden = audit(hiddenThrow(base, field, form) as never);
        assert.equal(JSON.stringify(canonical(hidden)), JSON.stringify(canonical(plain)));
      });
      it(`auditWindows hidden ${field} ${form} matches the input without the field`, () => {
        const outer = {
          issuerTrust: base.issuerTrust,
          trust: base.trust,
          presentationAudience: base.presentationAudience,
          windows: [{ receipts: base.receipts, checkpoints: base.checkpoints, extract: base.extract }],
        };
        const plain = auditWindows(outer as never);
        const hidden = auditWindows(hiddenThrow(outer, field, form) as never);
        assert.equal(JSON.stringify(canonical(hidden)), JSON.stringify(canonical(plain)));
      });
    }
  }

  function presentedRecord():
    | {
        body: {
          receipts: unknown[];
          checkpoints: unknown[];
          issuerTrust: { publicKeyPem: string };
        };
        record: unknown;
        policy: unknown;
        erasedAtMs: number;
      }
    | undefined {
    if (!requirePositiveRuntime()) return undefined;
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
    const spend = (over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims => ({
      payer: "payer-1",
      payee: "payee-1",
      amount: "10",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "ref-snapshot-1",
      timestampMs: T0 + 1_000,
      nonce: "n-snapshot-1----",
      prevReceiptHash: null,
      outcome: "settled",
      ...over,
    });
    const receipt = signReceipt(spend(), issuer.privateKeyPem, issuer.publicKeyPem);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], T0, T0 + 10_000, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const foreign = "ab".repeat(32);
    const record = signErasureRecord(
      {
        receiptHashes: [foreign],
        claims: [{ receiptHash: foreign, claims: ["payer"] }],
        erasedAtMs: T0 + 2_000,
        basis: "subject-request",
        signer: keyThumbprint(issuer.publicKeyPem),
      },
      issuerSigner,
      pqSigner,
    );
    return {
      body: {
        receipts: [receipt],
        checkpoints: [checkpoint],
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      },
      record,
      policy: created.policy,
      erasedAtMs: T0 + 2_000,
    };
  }

  it("an own enumerable erasureRecords list changes the report", () => {
    const built = presentedRecord();
    if (built === undefined) return;
    const plain = audit(built.body as never);
    const withRecord = audit({ ...built.body, erasureRecords: [built.record], erasurePolicy: built.policy } as never);
    assert.notEqual(JSON.stringify(canonical(withRecord)), JSON.stringify(canonical(plain)));
    assert.equal(withRecord.warnings.some((item) => item.code === "erasure-record-unmatched"), true);
  });

  it("an own enumerable erasureRecords list changes the auditWindows report", () => {
    const built = presentedRecord();
    if (built === undefined) return;
    const windowBody = {
      windows: [{ receipts: built.body.receipts, checkpoints: built.body.checkpoints, extract: base.extract }],
      issuerTrust: built.body.issuerTrust,
      trust: base.trust,
      presentationAudience: base.presentationAudience,
    };
    const windowsPlain = auditWindows(windowBody as never);
    const windowsRecord = auditWindows({
      ...windowBody,
      erasureRecords: [built.record],
      erasurePolicy: built.policy,
      trustedNowMs: built.erasedAtMs + 100_000,
    } as never);
    assert.notEqual(JSON.stringify(canonical(windowsRecord)), JSON.stringify(canonical(windowsPlain)));
  });

  it("an own enumerable trustedNowMs changes the report", () => {
    const built = presentedRecord();
    if (built === undefined) return;
    const shared = { ...built.body, erasureRecords: [built.record], erasurePolicy: built.policy };
    const tooEarly = audit({ ...shared, trustedNowMs: 0 } as never);
    const inTime = audit({ ...shared, trustedNowMs: built.erasedAtMs + 100_000 } as never);
    assert.notEqual(JSON.stringify(canonical(tooEarly)), JSON.stringify(canonical(inTime)));
  });

  it("an own enumerable erasurePolicy changes the report", () => {
    const built = presentedRecord();
    if (built === undefined) return;
    const withRecord = audit({ ...built.body, erasureRecords: [built.record], erasurePolicy: built.policy } as never);
    const noPolicy = audit({ ...built.body, erasureRecords: [built.record] } as never);
    assert.equal(
      noPolicy.findings.some((item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy"),
      true,
    );
    assert.equal(withRecord.findings.some((item) => item.id === "erasurePolicy"), false);
  });

  it("with records presented, a window receipt index getter runs once and both passes see it", () => {
    if (!requirePositiveRuntime()) return;
    const issuer = ed25519Pair();
    const pq = mlDsa87Pair();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "erasure-record",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    if (!created.ok) throw new Error(created.code);
    const receipt = (base.receipts as unknown[])[0];
    let reads = 0;
    const listed = [receipt];
    Object.defineProperty(listed, "0", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        if (reads > 1) throw new Error("second index read");
        return receipt;
      },
    });
    const shared = {
      issuerTrust: base.issuerTrust,
      trust: base.trust,
      presentationAudience: base.presentationAudience,
      erasureRecords: [{}],
      erasurePolicy: created.policy,
    };
    const plain = auditWindows({
      ...shared,
      windows: [{ receipts: [receipt], checkpoints: base.checkpoints, extract: base.extract }],
    } as never);
    const trapped = auditWindows({
      ...shared,
      windows: [{ receipts: listed, checkpoints: base.checkpoints, extract: base.extract }],
    } as never);
    assert.equal(reads, 1);
    assert.equal(JSON.stringify(canonical(trapped)), JSON.stringify(canonical(plain)));
  });
});
