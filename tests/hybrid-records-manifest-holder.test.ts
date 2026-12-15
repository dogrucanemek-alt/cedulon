/**
 * `auditHybrid(input, policy, records)` with the manifest and holder
 * verifiers wired in. Under `records.manifest` the manifest is verified as
 * presented, and the classic stage receives the accepted wrapper's classic
 * half, `receipt`, which it checks under `manifestTrust` as at 0.23.0. Under
 * `records.holder` (or `strict`) every blinded presentation is verified under
 * the issuer's pair with the audience `input.presentationAudience`. A refused
 * manifest or presentation is reported and does not reach the classic stage.
 *
 * Every key is made inside a test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { audit, type AuditInput, type AuditReport } from "@cedulon/audit";
import {
  CTY_BLINDED_RECEIPT,
  CTY_KBT,
  bytesToHex,
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type HybridPolicy,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { signHybridManifest, type TradeManifestBody } from "@cedulon/manifest";
import * as hybridSource from "../packages/audit/src/hybrid-audit.ts";
// The entry module holds the classic audit and registers `auditHybrid` with its source module.
import "../packages/audit/src/index.ts";
import { holderAudits, pairPolicy, type HolderFixture } from "./helpers/blinded-holder.ts";
import { AUD, asSigned } from "./helpers/blinded-present.ts";
import { apiHolder } from "./helpers/hybrid-holder-api.ts";
import { openedWindow, roles } from "./helpers/pq-audit-corpus.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Rec = Record<string, unknown>;
type Finding3 = { code: string; id: string; detail: string };
type Layer = { ok: boolean; classic?: Rec; findings?: Finding3[] };
type Run = { recordVerdicts: Map<string, Map<unknown, unknown>> };
type Source = {
  auditHybrid: (input: unknown, policy: unknown, records: unknown) => AuditReport;
  createHybridRun: (options?: Rec) => Run;
  readHybridRecordOptions: (records: unknown) => { ok: boolean; pairs?: unknown };
  prepareHybridLayer: (
    input: unknown,
    policy: HybridPolicy,
    assertBounds: (input: AuditInput) => void,
    records?: unknown,
    run?: Run,
  ) => Layer;
};

/** Read from the module namespace at call time, so that each test fails on its own where a name is missing. */
const source = hybridSource as unknown as Source;

function auditHybrid(input: unknown, policy: unknown, records: unknown): AuditReport {
  return source.auditHybrid(input, policy, records);
}

const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;

const noBounds = (): void => {};

function pairsOf(records: unknown): unknown {
  const read = source.readHybridRecordOptions(records);
  assert.equal(read.ok, true);
  return read.pairs;
}

function brief(report: AuditReport): Finding3[] {
  return report.findings.map((finding) => ({ code: finding.code, id: finding.id, detail: finding.detail }));
}

/**
 * The refusal is the first finding, and the classic stage reports exactly what
 * it reports when the refused record is not presented: nothing about it.
 */
function assertRefusedRecord(report: AuditReport, refusal: Finding3, without: Rec, config: unknown): void {
  const classic = auditClosed(without, config);
  assert.equal(report.ok, false);
  assert.equal(report.guarantee, "conditional");
  assert.deepEqual(brief(report)[0], refusal);
  assert.deepEqual(report.findings.slice(1), classic.findings);
  assert.deepEqual(report.warnings, classic.warnings);
}

function withoutKey(rec: Rec, key: string): Rec {
  const out = { ...rec };
  delete out[key];
  return out;
}

const MANIFEST_BODY: TradeManifestBody = {
  description: "manifest and holder audit terms",
  amount: "1",
  currency: "USD",
  acceptanceCriteriaHash: "b".repeat(64),
  cancelCondition: "none",
  expiresAtMs: 1_900_000_000_000,
};

type ManifestFixture = {
  config: HybridPolicyConfig;
  policy: HybridPolicy;
  /** A passing window: one hybrid receipt, its checkpoint, the anchor, one settlement. */
  input: () => Rec;
  /** The manifest publisher's pair. */
  pair: HybridPolicy;
  /** Another publisher's pair, both halves different. */
  otherPair: HybridPolicy;
  manifest: Rec;
  /** The publisher's Ed25519 half with another ML-DSA-87 half. */
  mixed: Rec;
  /** `manifestTrust` with the publisher's Ed25519 key. */
  trust: { publicKeyPem: string };
  /** `manifestTrust` with another publisher's Ed25519 key. */
  otherTrust: { publicKeyPem: string };
};

let manifestCache: ManifestFixture | undefined;

function mfx(): ManifestFixture {
  if (manifestCache !== undefined) return manifestCache;
  const keysOf = roles();
  const opened = openedWindow(keysOf);
  const built = createHybridPolicy(keysOf.policy);
  if (!built.ok) throw new Error(`fixture policy: ${built.code}`);
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  const otherEd = ed25519Pair();
  const otherPq = mlDsa87Pair();
  const signer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
  const manifest = signHybridManifest(MANIFEST_BODY, signer, pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
  const mixed = signHybridManifest(MANIFEST_BODY, signer, pemPqSigner(otherPq.privateKeyPem, otherPq.publicKeyPem));
  manifestCache = {
    config: keysOf.policy,
    policy: built.policy,
    input: () => ({
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
    }),
    pair: pairPolicy("manifest", ed.publicKeyPem, pq.publicKeyPem),
    otherPair: pairPolicy("manifest-other", otherEd.publicKeyPem, otherPq.publicKeyPem),
    manifest: manifest as unknown as Rec,
    mixed: mixed as unknown as Rec,
    trust: { publicKeyPem: ed.publicKeyPem },
    otherTrust: { publicKeyPem: otherEd.publicKeyPem },
  };
  return manifestCache;
}

describe("auditHybrid: the manifest under records.manifest", () => {
  it("accepts a hybrid manifest and checks only its classic half under manifestTrust", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const input = { ...f.input(), manifest: f.manifest, manifestTrust: f.trust };
    // The whole wrapper is not a manifest the publisher's key verifies.
    assert.ok(auditClosed(input, f.config).findings.some((finding) => finding.code === "manifest-key-mismatch"));
    const report = auditHybrid(input, f.config, { manifest: f.pair });
    const classicHalf = auditClosed({ ...input, manifest: f.manifest.receipt }, f.config);
    assert.deepEqual(report, classicHalf);
    assert.equal(report.findings.some((finding) => finding.id === "manifest"), false);
    assert.equal(report.ok, true);
  });

  it("gives manifest-key-mismatch for the classic half of an accepted manifest under another publisher's manifestTrust", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const input = { ...f.input(), manifest: f.manifest, manifestTrust: f.otherTrust };
    const report = auditHybrid(input, f.config, { manifest: f.pair });
    assert.deepEqual(report, auditClosed({ ...input, manifest: f.manifest.receipt }, f.config));
    assert.ok(report.findings.some((finding) => finding.code === "manifest-key-mismatch" && finding.id === "manifest"));
  });

  it("refuses a classic manifest as pq-signature-missing / legacy-object, and leaves it out of the classic stage", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const input = { ...f.input(), manifest: f.manifest.receipt, manifestTrust: f.otherTrust };
    const report = auditHybrid(input, f.config, { manifest: f.pair });
    const refusal = { code: "pq-signature-missing", id: "manifest", detail: "legacy-object" };
    assertRefusedRecord(report, refusal, withoutKey(input, "manifest"), f.config);
  });

  it("refuses a hybrid manifest without pqCoseHex, or with an empty one, as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    for (const manifest of [withoutKey(f.manifest, "pqCoseHex"), { ...f.manifest, pqCoseHex: "" }]) {
      const input = { ...f.input(), manifest, manifestTrust: f.trust };
      const report = auditHybrid(input, f.config, { manifest: f.pair });
      const refusal = { code: "pq-signature-missing", id: "manifest", detail: "pq-absent" };
      assertRefusedRecord(report, refusal, withoutKey(input, "manifest"), f.config);
    }
  });

  it("refuses a manifest under another publisher's pair as issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const input = { ...f.input(), manifest: f.manifest, manifestTrust: f.trust };
    const report = auditHybrid(input, f.config, { manifest: f.otherPair });
    const refusal = { code: "issuer-key-mismatch", id: "manifest", detail: "kid" };
    assertRefusedRecord(report, refusal, withoutKey(input, "manifest"), f.config);
  });

  it("refuses a manifest whose Ed25519 half is the publisher's and whose ML-DSA-87 half is by another key", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const input = { ...f.input(), manifest: f.mixed, manifestTrust: f.trust };
    // The classic half alone is the publisher's: 0.23.0 accepts it under manifestTrust.
    const classicHalf = auditClosed({ ...input, manifest: f.mixed.receipt }, f.config);
    assert.equal(classicHalf.findings.some((finding) => finding.id === "manifest"), false);
    const report = auditHybrid(input, f.config, { manifest: f.pair });
    const refusal = { code: "issuer-key-mismatch", id: "manifest", detail: "kid" };
    assertRefusedRecord(report, refusal, withoutKey(input, "manifest"), f.config);
  });

  it("refuses a pair carried on the manifest as pq-suite-mismatch / wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const manifest = { ...f.manifest, pairs: [{ ed25519Spki: f.trust.publicKeyPem }] };
    const input = { ...f.input(), manifest, manifestTrust: f.trust };
    const report = auditHybrid(input, f.config, { manifest: f.pair });
    const refusal = { code: "pq-suite-mismatch", id: "manifest", detail: "wrapper-members" };
    assertRefusedRecord(report, refusal, withoutKey(input, "manifest"), f.config);
  });

  it("verifies a manifest object presented to two inputs of one run once", () => {
    if (!requirePositiveRuntime()) return;
    const f = mfx();
    const run = source.createHybridRun();
    const pairs = pairsOf({ manifest: f.pair });
    const first = source.prepareHybridLayer({ ...f.input(), manifest: f.manifest }, f.policy, noBounds, pairs, run);
    const second = source.prepareHybridLayer({ ...f.input(), manifest: f.manifest }, f.policy, noBounds, pairs, run);
    for (const layer of [first, second]) {
      assert.deepEqual(layer.findings, []);
      assert.equal(layer.classic?.manifest, f.manifest.receipt);
    }
    const verdicts = run.recordVerdicts.get("manifest");
    assert.equal(verdicts?.size, 1);
    assert.equal(verdicts?.has(f.manifest), true);
  });
});

type HolderSetup = { h: HolderFixture; audits: ReturnType<typeof holderAudits> };

let holderCache: HolderSetup | undefined;

function hfx(): HolderSetup {
  if (holderCache !== undefined) return holderCache;
  const h = apiHolder();
  holderCache = { h, audits: holderAudits(h) };
  return holderCache;
}

/** The hybrid audit input around one presented receipt, with the given audience member. */
function holderInput(receipt: unknown, audience: { presentationAudience?: unknown } = { presentationAudience: AUD }): Rec {
  const { audits, h } = hfx();
  const input = withoutKey(audits.hybrid(h.holderPqCoseHex) as unknown as Rec, "presentationAudience");
  return { ...input, receipts: [receipt], ...audience };
}

/** The presentation wrapper with `holderPqCoseHex` beside `coseHex`, or without it. */
function presentation(holderPqCoseHex?: string): Rec {
  const { audits } = hfx();
  return (audits.hybrid(holderPqCoseHex) as unknown as { receipts: Rec[] }).receipts[0]!;
}

function holderRefusal(detail: string, code = "pq-suite-mismatch"): Finding3 {
  return { code, id: "receipts[0].holder", detail };
}

describe("auditHybrid: the holder presentation under records.holder", () => {
  it("accepts a hybrid holder presentation for input.presentationAudience, with the report of audit(input, policy)", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const input = holderInput(presentation(h.holderPqCoseHex));
    const report = auditHybrid(input, audits.policy, { holder: true });
    assert.deepEqual(report, auditClosed(input, audits.policy));
    assert.equal(report.ok, true);
  });

  it("refuses a presentation without holderPqCoseHex, or with an empty one, as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { audits } = hfx();
    for (const receipt of [presentation(), presentation("")]) {
      const input = holderInput(receipt);
      // 0.23.0 reads no holder half: the classic audit accepts the presentation.
      assert.equal(auditClosed(input, audits.policy).ok, true);
      const report = auditHybrid(input, audits.policy, { holder: true });
      assertRefusedRecord(report, holderRefusal("pq-absent", "pq-signature-missing"), { ...input, receipts: [] }, audits.policy);
      assert.equal(report.counts.receipts.submitted, 1);
    }
  });

  it("refuses a presentation with presentationAudience absent as pq-suite-mismatch / kbt-aud", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const input = holderInput(presentation(h.holderPqCoseHex), {});
    const report = auditHybrid(input, audits.policy, { holder: true });
    assertRefusedRecord(report, holderRefusal("kbt-aud"), { ...input, receipts: [] }, audits.policy);
  });

  it("refuses a presentation for another audience than input.presentationAudience as pq-suite-mismatch / kbt-aud", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    for (const presentationAudience of [`${AUD}-other`, ""]) {
      const input = holderInput(presentation(h.holderPqCoseHex), { presentationAudience });
      const report = auditHybrid(input, audits.policy, { holder: true });
      assertRefusedRecord(report, holderRefusal("kbt-aud"), { ...input, receipts: [] }, audits.policy);
    }
  });

  it("verifies the holder under strict, which implies records.holder", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    // Without an extract, strict asks for no rail pair.
    const accepted = withoutKey(withoutKey(holderInput(presentation(h.holderPqCoseHex)), "extract"), "trust");
    assert.deepEqual(auditHybrid(accepted, audits.policy, { strict: true }), auditClosed(accepted, audits.policy));
    const stripped = { ...accepted, receipts: [presentation()] };
    const report = auditHybrid(stripped, audits.policy, { strict: true });
    assertRefusedRecord(report, holderRefusal("pq-absent", "pq-signature-missing"), { ...stripped, receipts: [] }, audits.policy);
  });

  it("leaves a presentation without holderPqCoseHex on the 0.23.0 path without records.holder", () => {
    if (!requirePositiveRuntime()) return;
    const { audits } = hfx();
    const input = holderInput(presentation());
    assert.deepEqual(auditHybrid(input, audits.policy, {}), auditClosed(input, audits.policy));
  });

  it("refuses holderPqCoseHex on the wrapper as pq-suite-mismatch / wrapper-members, and gives no holder finding", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const receipt = { ...presentation(), holderPqCoseHex: h.holderPqCoseHex };
    const input = holderInput(receipt);
    const report = auditHybrid(input, audits.policy, { holder: true });
    const refusal = { code: "pq-suite-mismatch", id: "receipts[0]", detail: "wrapper-members" };
    assertRefusedRecord(report, refusal, { ...input, receipts: [] }, audits.policy);
    assert.equal(report.findings.some((finding) => finding.id === "receipts[0].holder"), false);
  });

  it("refuses a holder PQ half by another ML-DSA-87 key than the one claim -71101 names", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const other = mlDsa87Pair();
    const holderPq = bytesToHex(signPqCoseSign1(h.kbt, pemPqSigner(other.privateKeyPem, other.publicKeyPem), CTY_KBT));
    const input = holderInput(presentation(holderPq));
    const report = auditHybrid(input, audits.policy, { holder: true });
    assertRefusedRecord(report, holderRefusal("kid", "issuer-key-mismatch"), { ...input, receipts: [] }, audits.policy);
  });

  it("refuses a presentation whose issuer Ed25519 half is right and whose issuer ML-DSA-87 half is by another key", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const other = mlDsa87Pair();
    const pqCoseHex = bytesToHex(
      signPqCoseSign1(h.issued, pemPqSigner(other.privateKeyPem, other.publicKeyPem), CTY_BLINDED_RECEIPT),
    );
    const input = holderInput({ ...presentation(h.holderPqCoseHex), pqCoseHex });
    const report = auditHybrid(input, audits.policy, { holder: true });
    const refusal = { code: "issuer-key-mismatch", id: "receipts[0]", detail: "kid" };
    assertRefusedRecord(report, refusal, { ...input, receipts: [] }, audits.policy);
  });

  it("refuses an issued credential without a KBT as pq-suite-mismatch / missing-kbt", () => {
    if (!requirePositiveRuntime()) return;
    const { audits, h } = hfx();
    const issued = { hybrid: 1, receipt: asSigned(h.issued, h.k.issuer.publicKeyPem, h.body), pqCoseHex: h.pqCoseHex };
    const input = holderInput(issued);
    const report = auditHybrid(input, audits.policy, { holder: true });
    assertRefusedRecord(report, holderRefusal("missing-kbt"), { ...input, receipts: [] }, audits.policy);
  });

  it("does not give one input's holder verdict to another input with another audience in one run", () => {
    if (!requirePositiveRuntime()) return;
    const { h } = hfx();
    const run = source.createHybridRun();
    const pairs = pairsOf({ holder: true });
    const receipt = presentation(h.holderPqCoseHex);
    const first = source.prepareHybridLayer(holderInput(receipt), h.policy, noBounds, pairs, run);
    const second = source.prepareHybridLayer(
      holderInput(receipt, { presentationAudience: `${AUD}-other` }),
      h.policy,
      noBounds,
      pairs,
      run,
    );
    assert.deepEqual(first.findings, []);
    assert.deepEqual(second.findings, [holderRefusal("kbt-aud")]);
  });
});
