/**
 * `auditHybrid(input, policy, records)` with the record verifiers wired in:
 * the payee countersignature, the witness envelope, and the rail extract in
 * each of `extract`, `previousExtract` and `nextExtract`. A record under its
 * pair is verified as presented, a refused one is reported and does not reach
 * the classic stage, and the conversion of each verifier result into a
 * finding. Also the parts of the layer a run over several inputs shares: one
 * hex budget, one verification per record object, the empty-evidence decision,
 * and a carried anchor that is not verified again.
 *
 * Every key is made inside a test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { audit, type AuditInput, type AuditReport } from "@cedulon/audit";
import {
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  type HybridPolicy,
  type HybridPolicyConfig,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { MemoryTransparencyService } from "@cedulon/checkpoint";
import { signHybridEffectExtract } from "@cedulon/effect-extract";
import { counterSign, counterSignHybrid } from "@cedulon/receipts";
import { generateExtractKeys, signHybridRailExtract } from "@cedulon/x402-adapter";
import * as hybridSource from "../packages/audit/src/hybrid-audit.ts";
// The entry module holds the classic audit and registers `auditHybrid` with its source module.
import "../packages/audit/src/index.ts";
import { pairPolicy } from "./helpers/blinded-holder.ts";
import { openedWindow, roles } from "./helpers/pq-audit-corpus.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Rec = Record<string, unknown>;
type Audit3 = (input: unknown, policy: unknown, records: unknown) => AuditReport;
type Finding3 = { code: string; id: string; detail: string };
type Layer = {
  ok: boolean;
  classic?: Rec;
  findings?: Finding3[];
  empty?: boolean;
  finding?: Finding3;
};
type Run = Rec;
type Source = {
  auditHybrid: Audit3;
  hybridFindingOf: (verdict: unknown, id: string) => Finding3;
  verifyHybridRecord: (kind: string, record: unknown, pair: HybridPolicy, run?: Run) => HybridVerifyResult;
  createHybridRun: (options?: Rec) => Run;
  readHybridRecordOptions: (records: unknown) => { ok: boolean; pairs?: unknown };
  prepareHybridLayer: (
    input: unknown,
    policy: HybridPolicy,
    assertBounds: (input: AuditInput) => void,
    records?: unknown,
    run?: Run,
    carriedAnchor?: Rec,
  ) => Layer;
};

/** Read from the module namespace at call time, so that each test fails on its own where a name is missing. */
const source = hybridSource as unknown as Source;

function auditHybrid(input: unknown, policy: unknown, records: unknown): AuditReport {
  return source.auditHybrid(input, policy, records);
}

const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;

const EXTRACT_KEYS = ["extract", "previousExtract", "nextExtract"] as const;

function signerPair(): { ed: ReturnType<typeof ed25519Pair>; pq: ReturnType<typeof mlDsa87Pair> } {
  return { ed: ed25519Pair(), pq: mlDsa87Pair() };
}

function pqSignerOf(pq: { privateKeyPem: string; publicKeyPem: string }) {
  return pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
}

type Fixture = {
  config: HybridPolicyConfig;
  policy: HybridPolicy;
  /** A passing window: one hybrid receipt, its checkpoint, the anchor, one settlement. */
  input: () => Rec;
  opened: ReturnType<typeof openedWindow>;
  rail: {
    pair: HybridPolicy;
    /** Another rail's pair, both halves different. */
    otherPair: HybridPolicy;
    extract: Rec;
    /** The rail's Ed25519 half with another ML-DSA-87 half. */
    mixed: Rec;
    effect: Rec;
    effectPair: HybridPolicy;
  };
  witness: {
    pair: HybridPolicy;
    otherPair: HybridPolicy;
    hybrid: Rec;
    classic: Rec;
    mixed: Rec;
    /** A hybrid envelope whose attached body is a classic checkpoint that no verified checkpoint has. */
    stray: Rec;
    /** The classic witness pin, so that the classic stage verifies every envelope it receives. */
    trust: { publicKeyPem: string };
  };
  payee: {
    pair: HybridPolicy;
    otherPair: HybridPolicy;
    /** The receipt with the payee's hybrid countersignature on its classic object. */
    hybrid: Rec;
    /** The receipt with a 0.23.0 countersignature by the same payee. */
    classic: Rec;
    /** The receipt with the hybrid countersignature of another receipt. */
    moved: Rec;
    mixed: Rec;
  };
};

let cached: Fixture | undefined;

function fx(): Fixture {
  if (cached !== undefined) return cached;
  const keysOf = roles();
  const opened = openedWindow(keysOf);
  const second = openedWindow(keysOf);
  const built = createHybridPolicy(keysOf.policy);
  if (!built.ok) throw new Error(`fixture policy: ${built.code}`);

  const railEd = generateExtractKeys();
  const railPq = mlDsa87Pair();
  const otherRail = signerPair();
  const body = {
    accountId: "acct-1",
    railId: "mock-rail",
    windowStartMs: opened.start,
    windowEndMs: opened.end,
    settlements: [opened.settlement],
  };
  const extract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, pqSignerOf(railPq));
  const mixedExtract = signHybridRailExtract(body, railEd.privateKeyPem, railEd.publicKeyPem, pqSignerOf(otherRail.pq));
  const effectEd = generateExtractKeys();
  const effectPq = mlDsa87Pair();
  const effect = signHybridEffectExtract(
    {
      deciderId: "decider-1",
      channelId: "ig-dm",
      windowStartMs: opened.start,
      windowEndMs: opened.end,
      effects: [{ ref: "ref-1", effectHash: "e".repeat(64), effectClass: "ig-dm-reply", timestampMs: opened.start }],
    } as unknown as Parameters<typeof signHybridEffectExtract>[0],
    effectEd.privateKeyPem,
    effectEd.publicKeyPem,
    pqSignerOf(effectPq),
  );

  const witness = signerPair();
  const otherWitness = signerPair();
  const log = new MemoryTransparencyService(witness.ed);
  const statement = opened.checkpoint.checkpoint.coseHex;
  const hybridInclusion = { ...log.registerHybrid(statement, pqSignerOf(witness.pq)), checkpoint: opened.checkpoint };
  const classicInclusion = { ...log.register(statement), checkpoint: opened.checkpoint };
  const mixedInclusion = {
    ...log.registerHybrid(statement, pqSignerOf(otherWitness.pq)),
    checkpoint: opened.checkpoint,
  };

  const payee = signerPair();
  const otherPayee = signerPair();
  const payeeSigner = pemSigner(payee.ed.privateKeyPem, payee.ed.publicKeyPem);
  const hybridCounter = counterSignHybrid(opened.receipt.receipt, payeeSigner, pqSignerOf(payee.pq));
  const mixedCounter = counterSignHybrid(opened.receipt.receipt, payeeSigner, pqSignerOf(otherPayee.pq));
  const classicCounter = counterSign(opened.receipt.receipt, payee.ed.privateKeyPem, payee.ed.publicKeyPem);
  const secondCounter = counterSignHybrid(second.receipt.receipt, payeeSigner, pqSignerOf(payee.pq));
  const countersignature = (from: Rec): Rec => ({
    counterCoseHex: from.counterCoseHex,
    payeePublicKeyPem: from.payeePublicKeyPem,
    counterPqCoseHex: from.counterPqCoseHex,
  });

  cached = {
    config: keysOf.policy,
    policy: built.policy,
    opened,
    input: () => ({
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
    }),
    rail: {
      pair: pairPolicy("rail", railEd.publicKeyPem, railPq.publicKeyPem),
      otherPair: pairPolicy("rail", otherRail.ed.publicKeyPem, otherRail.pq.publicKeyPem),
      extract,
      mixed: mixedExtract,
      effect,
      effectPair: pairPolicy("effect", effectEd.publicKeyPem, effectPq.publicKeyPem),
    },
    witness: {
      pair: pairPolicy("witness", witness.ed.publicKeyPem, witness.pq.publicKeyPem),
      otherPair: pairPolicy("witness", otherWitness.ed.publicKeyPem, otherWitness.pq.publicKeyPem),
      hybrid: hybridInclusion,
      classic: classicInclusion,
      mixed: mixedInclusion,
      stray: { ...hybridInclusion, checkpoint: second.checkpoint.checkpoint },
      trust: { publicKeyPem: witness.ed.publicKeyPem },
    },
    payee: {
      pair: pairPolicy("payee", payee.ed.publicKeyPem, payee.pq.publicKeyPem),
      otherPair: pairPolicy("payee", otherPayee.ed.publicKeyPem, otherPayee.pq.publicKeyPem),
      hybrid: { ...opened.receipt, receipt: hybridCounter },
      classic: { ...opened.receipt, receipt: classicCounter },
      moved: { ...opened.receipt, receipt: { ...opened.receipt.receipt, ...countersignature(secondCounter) } },
      mixed: { ...opened.receipt, receipt: mixedCounter },
    },
  };
  return cached;
}

function brief(report: AuditReport): Finding3[] {
  return report.findings.map((finding) => ({ code: finding.code, id: finding.id, detail: finding.detail }));
}

/** The records audit gives the report `audit(input, policy)` gives: every record accepted. */
function assertSameAsAudit(input: Rec, records: unknown): void {
  const f = fx();
  assert.deepEqual(auditHybrid(input, f.config, records), auditClosed(input, f.config));
}

/**
 * The refusal is the first finding, and the classic stage reports exactly what
 * it reports when the refused record is not presented: nothing about it.
 */
function assertRefusedRecord(report: AuditReport, refusal: Finding3, without: Rec): void {
  const f = fx();
  const classic = auditClosed(without, f.config);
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

/** The classic object of a countersigned receipt with its countersignature members removed. */
function withoutCountersignature(receipt: Rec): Rec {
  const inner = { ...(receipt.receipt as Rec) };
  delete inner.counterCoseHex;
  delete inner.payeePublicKeyPem;
  delete inner.counterPqCoseHex;
  return { ...receipt, receipt: inner };
}

describe("auditHybrid: rail extracts under records.rail", () => {
  for (const key of EXTRACT_KEYS) {
    it(`accepts a hybrid ${key} under the rail's pair, with the report of audit(input, policy)`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      assertSameAsAudit({ ...f.input(), [key]: f.rail.extract }, { rail: f.rail.pair });
    });

    it(`refuses a classic ${key} under records.rail as pq-signature-missing / legacy-object, named ${key}`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...f.input(), [key]: withoutKey(f.rail.extract, "pqCoseHex") };
      const report = auditHybrid(input, f.config, { rail: f.rail.pair });
      assertRefusedRecord(report, { code: "pq-signature-missing", id: key, detail: "legacy-object" }, f.input());
    });
  }

  it("refuses an empty pqCoseHex as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: { ...f.rail.extract, pqCoseHex: "" } };
    const report = auditHybrid(input, f.config, { rail: f.rail.pair });
    assertRefusedRecord(report, { code: "pq-signature-missing", id: "extract", detail: "pq-absent" }, f.input());
  });

  it("refuses a hybrid extract without its signature member as legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: withoutKey(f.rail.extract, "signature") };
    const report = auditHybrid(input, f.config, { rail: f.rail.pair });
    assertRefusedRecord(report, { code: "pq-signature-missing", id: "extract", detail: "legacy-object" }, f.input());
  });

  it("refuses an extract of another rail's pair as issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: f.rail.extract };
    const report = auditHybrid(input, f.config, { rail: f.rail.otherPair });
    assertRefusedRecord(report, { code: "issuer-key-mismatch", id: "extract", detail: "kid" }, f.input());
  });

  it("refuses an extract whose Ed25519 half is the rail's and whose ML-DSA-87 half is not", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: f.rail.mixed };
    const report = auditHybrid(input, f.config, { rail: f.rail.pair });
    assertRefusedRecord(report, { code: "issuer-key-mismatch", id: "extract", detail: "kid" }, f.input());
  });

  it("refuses a pair carried on the extract by name, and does not take it in place of records.rail", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: { ...f.rail.extract, railPolicy: f.rail.otherPair } };
    // The plain-data check refuses a class instance anywhere in the input first.
    const report = auditHybrid(input, f.config, { rail: f.rail.pair });
    assert.deepEqual(brief(report), [{ code: "presented-object-malformed", id: "input", detail: "not-data" }]);
    const named = { ...f.input(), extract: { ...f.rail.extract, railPolicy: { mode: "hybrid" } } };
    const refused = auditHybrid(named, f.config, { rail: f.rail.pair });
    assertRefusedRecord(refused, { code: "pq-suite-mismatch", id: "extract", detail: "wrapper-members" }, f.input());
  });

  it("verifies extract, previousExtract and nextExtract each, and names each refusal by its member", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const classic = withoutKey(f.rail.extract, "pqCoseHex");
    const input = { ...f.input(), extract: f.rail.extract, previousExtract: classic, nextExtract: f.rail.mixed };
    const report = auditHybrid(input, f.config, { rail: f.rail.pair });
    assert.deepEqual(brief(report).slice(0, 2), [
      { code: "pq-signature-missing", id: "previousExtract", detail: "legacy-object" },
      { code: "issuer-key-mismatch", id: "nextExtract", detail: "kid" },
    ]);
    const without = { ...f.input(), extract: f.rail.extract };
    assert.deepEqual(report.findings.slice(2), auditClosed(without, f.config).findings);
    assert.deepEqual(report.warnings, auditClosed(without, f.config).warnings);
  });

  it("refuses a null extract member under records.rail as pq-suite-mismatch / wrapper-type", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), extract: null }, f.config, { rail: f.rail.pair });
    assertRefusedRecord(report, { code: "pq-suite-mismatch", id: "extract", detail: "wrapper-type" }, f.input());
  });

  it("leaves an extract on the 0.23.0 path under records.effect alone: a spend audit reads it as a rail extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: withoutKey(f.rail.extract, "pqCoseHex") };
    assertSameAsAudit(input, { effect: f.rail.effectPair });
  });
});

describe("auditHybrid: the shared extract check takes both kinds", () => {
  it("accepts a hybrid effect extract under the effect pair, and refuses a rail extract there", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(source.verifyHybridRecord("effect", f.rail.effect, f.rail.effectPair), { ok: true });
    const refused = source.verifyHybridRecord("effect", f.rail.extract, f.rail.effectPair);
    assert.equal(refused.ok, false);
  });

  it("accepts a hybrid rail extract under the rail pair, and refuses an effect extract there", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(source.verifyHybridRecord("rail", f.rail.extract, f.rail.pair), { ok: true });
    assert.equal(source.verifyHybridRecord("rail", f.rail.effect, f.rail.pair).ok, false);
  });
});

describe("auditHybrid: inclusion receipts under records.witness", () => {
  it("accepts a hybrid witness envelope under the witness's pair, with the report of audit(input, policy)", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertSameAsAudit(
      { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [f.witness.hybrid] },
      { witness: f.witness.pair },
    );
  });

  it("refuses a classic envelope as pq-signature-missing / legacy-object, named by its index", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [f.witness.classic] };
    const report = auditHybrid(input, f.config, { witness: f.witness.pair });
    const refusal = { code: "pq-signature-missing", id: "inclusionReceipts[0]", detail: "legacy-object" };
    assertRefusedRecord(report, refusal, { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [] });
  });

  it("refuses an empty witnessPqCoseHex as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      ...f.input(),
      witnessTrust: f.witness.trust,
      inclusionReceipts: [{ ...f.witness.hybrid, witnessPqCoseHex: "" }],
    };
    const report = auditHybrid(input, f.config, { witness: f.witness.pair });
    const refusal = { code: "pq-signature-missing", id: "inclusionReceipts[0]", detail: "pq-absent" };
    assertRefusedRecord(report, refusal, { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [] });
  });

  it("refuses the envelope under another witness's pair, and one whose ML-DSA-87 half is by another key", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const refusal = { code: "issuer-key-mismatch", id: "inclusionReceipts[0]", detail: "kid" };
    const other = auditHybrid(
      { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [f.witness.hybrid] },
      f.config,
      {
        witness: f.witness.otherPair,
      },
    );
    assertRefusedRecord(other, refusal, { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [] });
    const mixed = auditHybrid(
      { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [f.witness.mixed] },
      f.config,
      {
        witness: f.witness.pair,
      },
    );
    assertRefusedRecord(mixed, refusal, { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [] });
  });

  it("removes a refused envelope from the classic list, and keeps the original index of every other finding", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const stray = f.witness.stray;
    const input = {
      ...f.input(),
      witnessTrust: f.witness.trust,
      inclusionReceipts: [f.witness.classic, f.witness.hybrid, stray],
    };
    const report = auditHybrid(input, f.config, { witness: f.witness.pair });
    assert.deepEqual(brief(report).slice(0, 2), [
      { code: "pq-signature-missing", id: "inclusionReceipts[0]", detail: "legacy-object" },
      { code: "pq-signature-missing", id: "inclusionReceipts[2].checkpoint", detail: "legacy-object" },
    ]);
    const kept = {
      ...f.input(),
      witnessTrust: f.witness.trust,
      inclusionReceipts: [f.witness.hybrid, { ...stray, checkpoint: undefined }],
    };
    assert.deepEqual(report.findings.slice(2), auditClosed(kept, f.config).findings);
    assert.deepEqual(report.warnings, auditClosed(kept, f.config).warnings);
  });

  it("refuses a record that is not an object under records.witness as wrapper-type", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [null, f.witness.hybrid] };
    const report = auditHybrid(input, f.config, { witness: f.witness.pair });
    const refusal = { code: "pq-suite-mismatch", id: "inclusionReceipts[0]", detail: "wrapper-type" };
    assertRefusedRecord(report, refusal, {
      ...f.input(),
      witnessTrust: f.witness.trust,
      inclusionReceipts: [f.witness.hybrid],
    });
  });
});

describe("auditHybrid: countersignatures under records.payee", () => {
  it("accepts a hybrid countersignature under the payee's pair, with the report of audit(input, policy)", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertSameAsAudit({ ...f.input(), receipts: [f.payee.hybrid] }, { payee: f.payee.pair });
  });

  it("refuses a 0.23.0 countersignature as legacy-object on receipts[i].counter, and keeps the receipt", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), receipts: [f.payee.classic] }, f.config, { payee: f.payee.pair });
    const refusal = { code: "pq-signature-missing", id: "receipts[0].counter", detail: "legacy-object" };
    assertRefusedRecord(report, refusal, { ...f.input(), receipts: [withoutCountersignature(f.payee.classic)] });
    assert.equal(report.counts.receipts.submitted, 1);
  });

  it("refuses an empty counterPqCoseHex as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const stripped = { ...f.payee.hybrid, receipt: { ...(f.payee.hybrid.receipt as Rec), counterPqCoseHex: "" } };
    const report = auditHybrid({ ...f.input(), receipts: [stripped] }, f.config, { payee: f.payee.pair });
    const refusal = { code: "pq-signature-missing", id: "receipts[0].counter", detail: "pq-absent" };
    assertRefusedRecord(report, refusal, { ...f.input(), receipts: [withoutCountersignature(stripped)] });
  });

  it("refuses a countersignature under another payee's pair, and one whose ML-DSA-87 half is by another key", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const refusal = { code: "issuer-key-mismatch", id: "receipts[0].counter", detail: "kid" };
    const without = { ...f.input(), receipts: [withoutCountersignature(f.payee.hybrid)] };
    const other = auditHybrid({ ...f.input(), receipts: [f.payee.hybrid] }, f.config, { payee: f.payee.otherPair });
    assertRefusedRecord(other, refusal, without);
    const mixed = auditHybrid({ ...f.input(), receipts: [f.payee.mixed] }, f.config, { payee: f.payee.pair });
    assertRefusedRecord(mixed, refusal, without);
  });

  it("names the countersignature by the receipt's original index", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), receipts: [f.opened.receipt, f.payee.classic] };
    const report = auditHybrid(input, f.config, { payee: f.payee.pair });
    assert.deepEqual(
      brief(report).filter((finding) => finding.id.endsWith(".counter")),
      [{ code: "pq-signature-missing", id: "receipts[1].counter", detail: "legacy-object" }],
    );
  });

  it("refuses an empty or null counterCoseHex on the classic object under the payee's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const value of ["", null]) {
      const receipt = { ...f.opened.receipt, receipt: { ...f.opened.receipt.receipt, counterCoseHex: value } };
      const report = auditHybrid({ ...f.input(), receipts: [receipt] }, f.config, { payee: f.payee.pair });
      const refusal = { code: "pq-suite-mismatch", id: "receipts[0].counter", detail: "classic-hex-absent" };
      assertRefusedRecord(report, refusal, { ...f.input(), receipts: [withoutCountersignature(receipt)] });
    }
  });
});

describe("auditHybrid: converting a verifier result into a finding", () => {
  it("gives classic-signature-bad as pq-suite-mismatch with its detail and the record's id: a moved countersignature", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), receipts: [f.payee.moved] }, f.config, { payee: f.payee.pair });
    const refusal = { code: "pq-suite-mismatch", id: "receipts[0].counter", detail: "classic-record" };
    assertRefusedRecord(report, refusal, { ...f.input(), receipts: [withoutCountersignature(f.payee.moved)] });
  });

  it("gives classic-signature-bad as pq-suite-mismatch with its detail and the record's id: a statement hash the log did not sign", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const rewritten = { ...f.witness.hybrid, statementHash: "0".repeat(64) };
    const report = auditHybrid(
      { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [rewritten] },
      f.config,
      { witness: f.witness.pair },
    );
    const refusal = { code: "pq-suite-mismatch", id: "inclusionReceipts[0]", detail: "classic-record" };
    assertRefusedRecord(report, refusal, { ...f.input(), witnessTrust: f.witness.trust, inclusionReceipts: [] });
  });

  it("keeps the five finding codes, maps the three others to pq-suite-mismatch, and keeps detail and id", () => {
    const kept = [
      "pq-signature-missing",
      "pq-signature-bad",
      "pq-suite-mismatch",
      "pq-unsupported-runtime",
      "issuer-key-mismatch",
    ];
    for (const code of kept) {
      assert.deepEqual(source.hybridFindingOf({ ok: false, code, detail: "d" }, "x[1]"), {
        code,
        id: "x[1]",
        detail: "d",
      });
    }
    for (const code of ["classic-signature-bad", "hybrid-policy-invalid", "hybrid-pin-invalid"]) {
      assert.deepEqual(source.hybridFindingOf({ ok: false, code, detail: "d" }, "x[1]"), {
        code: "pq-suite-mismatch",
        id: "x[1]",
        detail: "d",
      });
    }
  });
});

describe("auditHybrid: the layer a run over several inputs shares", () => {
  const noBounds = (): void => {};
  const pairsOf = (records: unknown): unknown => {
    const read = source.readHybridRecordOptions(records);
    assert.equal(read.ok, true);
    return read.pairs;
  };

  it("verifies a record object presented to two inputs of one run once, and gives the same verdict", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const run = source.createHybridRun();
    const pairs = pairsOf({ rail: f.rail.pair });
    const classic = withoutKey(f.rail.extract, "pqCoseHex");
    const first = source.prepareHybridLayer({ ...f.input(), nextExtract: classic }, f.policy, noBounds, pairs, run);
    const second = source.prepareHybridLayer(
      { ...f.input(), previousExtract: classic },
      f.policy,
      noBounds,
      pairs,
      run,
    );
    assert.deepEqual(first.findings, [{ code: "pq-signature-missing", id: "nextExtract", detail: "legacy-object" }]);
    assert.deepEqual(second.findings, [
      { code: "pq-signature-missing", id: "previousExtract", detail: "legacy-object" },
    ]);
    const verdicts = (run.recordVerdicts as Map<string, Map<unknown, unknown>>).get("rail");
    assert.equal(verdicts?.size, 1);
    assert.equal(verdicts?.has(classic), true);
  });

  it("charges every input of a run to one hex budget", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const pad = "a".repeat(Math.floor(hybridSource.HYBRID_AUDIT_HEX_BUDGET / 2) + 1);
    const input = { ...f.input(), extract: { ...f.rail.extract, pqCoseHex: pad } };
    const pairs = pairsOf({});
    const alone = source.prepareHybridLayer(input, f.policy, noBounds, pairs, source.createHybridRun());
    assert.equal(alone.ok, true);
    const run = source.createHybridRun();
    source.prepareHybridLayer(input, f.policy, noBounds, pairs, run);
    assert.throws(
      () => source.prepareHybridLayer(input, f.policy, noBounds, pairs, run),
      (err: Error & { code?: string }) => err.code === "audit-too-large",
    );
  });

  it("reports empty evidence to a run that decides it once, and refuses it on a single input", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const pairs = pairsOf({});
    const empty = { receipts: [], checkpoints: [] };
    const single = source.prepareHybridLayer(empty, f.policy, noBounds, pairs);
    assert.deepEqual(single.finding, {
      code: "presented-object-malformed",
      id: "input",
      detail: "hybrid-evidence-empty",
    });
    const run = source.createHybridRun({ emptyEvidence: "report" });
    const reported = source.prepareHybridLayer(empty, f.policy, noBounds, pairs, run);
    assert.equal(reported.ok, true);
    assert.equal(reported.empty, true);
    assert.equal(source.prepareHybridLayer(f.input(), f.policy, noBounds, pairs, run).empty, false);
  });

  it("gives a carried anchor to the classic input without verifying it again, and verifies a presented one", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const pairs = pairsOf({});
    // The classic half of an accepted checkpoint: verified as a presented anchor it would be legacy-object.
    const carried = f.opened.anchor.checkpoint as unknown as Rec;
    const { anchorCheckpoint: _anchor, ...windowInput } = f.input();
    const run = source.createHybridRun();
    const layer = source.prepareHybridLayer(windowInput, f.policy, noBounds, pairs, run);
    assert.equal(layer.classic?.anchorCheckpoint, undefined);
    const anchored = source.prepareHybridLayer(windowInput, f.policy, noBounds, pairs, run, carried);
    assert.deepEqual(anchored.findings, []);
    assert.equal(anchored.classic?.anchorCheckpoint, carried);
    const presented = source.prepareHybridLayer(
      { ...windowInput, anchorCheckpoint: carried },
      f.policy,
      noBounds,
      pairs,
    );
    assert.deepEqual(presented.findings, [{ code: "pq-signature-missing", id: "anchor", detail: "legacy-object" }]);
  });
});

describe("@cedulon/audit: the shared layer names", () => {
  it("declares the shared layer in the source module and keeps it off the package entry", async () => {
    const entry = (await import("@cedulon/audit")) as Record<string, unknown>;
    for (const name of ["createHybridRun", "verifyHybridRecord", "hybridFindingOf", "verifyHybridExtracts"]) {
      assert.equal(typeof (hybridSource as Record<string, unknown>)[name], "function", name);
      assert.equal(name in entry, false, name);
    }
  });
});
