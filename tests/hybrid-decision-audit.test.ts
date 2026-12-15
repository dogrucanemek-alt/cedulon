/**
 * The hybrid decision record and `DECISION_PROFILE` in `auditHybrid`: the
 * signer and verifier in `@cedulon/core`, the order of the profile checks,
 * the decider's pair of the second argument, the checkpoint pairs, the
 * effect extract under `records.effect`, and `strict` under the profile.
 * The new functions are read from their module namespaces at call time, so
 * that each test fails on its own where a name is missing.
 *
 * Every key is made inside a test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { isDeepStrictEqual } from "node:util";
import * as auditPublic from "@cedulon/audit";
import type { AuditReport, HybridRecordReceipt, HybridRecordsAuditInput } from "@cedulon/audit";
import { buildCheckpointClaims, signHybridCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import * as core from "@cedulon/core";
import {
  signDecisionRecord,
  type DecisionRecordClaims,
  type SignedDecisionRecord,
  type signHybridDecisionRecord as SignHybridDecisionRecord,
  type verifyHybridDecisionRecord as VerifyHybridDecisionRecord,
} from "@cedulon/core";
import {
  CTY_DECISION_RECORD,
  createHybridPolicy,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type HybridPolicy,
  type HybridPolicyConfig,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { signHybridEffectExtract, type EffectRow } from "@cedulon/effect-extract";
import * as hybridSource from "../packages/audit/src/hybrid-audit.ts";
// The entry module holds the classic audit and registers `auditHybrid` with its source module. The
// profile is taken from the same modules: the decision profile is the exported object itself, and
// another copy of the package exports another object.
import { DECISION_PROFILE, SPEND_PROFILE, audit } from "../packages/audit/src/index.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Rec = Record<string, unknown>;
type Finding3 = { code: string; id: string; detail: string };
type Audit3 = (input: unknown, policy: unknown, records: unknown) => AuditReport;
type Pem = { publicKeyPem: string; privateKeyPem: string };
type SignerPair = { ed: Pem; pq: Pem };
type HybridDecision = { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string };
type Core = {
  signHybridDecisionRecord: (
    claims: DecisionRecordClaims,
    signer: ReturnType<typeof pemSigner>,
    pqSigner: ReturnType<typeof pemPqSigner>,
  ) => HybridDecision;
  verifyHybridDecisionRecord: (evidence: unknown, policy: HybridPolicy) => HybridVerifyResult;
};

/** Read from the module namespaces at call time, so that each test fails on its own where a name is missing. */
const coreApi = core as unknown as Core;

function auditHybrid(input: unknown, policy: unknown, records: unknown): AuditReport {
  return (hybridSource.auditHybrid as unknown as Audit3)(input, policy, records);
}

const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;

const EXTRACT_KEYS = ["extract", "previousExtract", "nextExtract"] as const;

const H = createHash("sha256").update("cedulon/hybrid-decision-audit").digest("hex");
const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;
const MID = NOW + 1_800_000;

/** SHA-256 of a record's classic COSE octets, computed here and not by the code under test. */
function classicOctetsHash(record: SignedDecisionRecord): string {
  return createHash("sha256").update(Buffer.from(record.coseHex, "hex")).digest("hex");
}

function signerPair(): SignerPair {
  return { ed: ed25519Pair(), pq: mlDsa87Pair() };
}

function edOf(pair: SignerPair) {
  return pemSigner(pair.ed.privateKeyPem, pair.ed.publicKeyPem);
}

function pqOf(pair: SignerPair) {
  return pemPqSigner(pair.pq.privateKeyPem, pair.pq.publicKeyPem);
}

function pinOf(pair: SignerPair) {
  return { ed25519Spki: pair.ed.publicKeyPem, mlDsa87Spki: pair.pq.publicKeyPem };
}

function policyOf(issuerId: string, pair: SignerPair): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId, receiptPairs: [pinOf(pair)], checkpointPairs: [pinOf(pair)] });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

/**
 * A hybrid decision record built from the 0.23.0 primitives: the classic
 * record of `signDecisionRecord` and an ML-DSA-87 half over its COSE octets.
 * The audit fixture uses it, so that the audit tests run on a tree without
 * the new signer; the signer's own tests compare against it.
 */
function sealDecision(recordClaims: DecisionRecordClaims, ed: SignerPair, pq: SignerPair): HybridDecision {
  const receipt = signDecisionRecord(recordClaims, edOf(ed));
  const pqCose = signPqCoseSign1(hexToBytes(receipt.coseHex), pqOf(pq), CTY_DECISION_RECORD);
  return { hybrid: 1, receipt, pqCoseHex: Buffer.from(pqCose).toString("hex") };
}

function claims(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H,
    policyHash: H,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H,
    timestampMs: MID,
    nonce: "hd-allow".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "ig-dm-reply",
    ...over,
  };
}

function withoutKey(value: Rec, key: string): Rec {
  const out = { ...value };
  delete out[key];
  return out;
}

type Fixture = {
  /** The decider's pair signs records (receipt pairs); another pair signs checkpoints. */
  config: HybridPolicyConfig;
  policy: HybridPolicy;
  decider: SignerPair;
  checkpointSigner: SignerPair;
  effectPair: HybridPolicy;
  /** An allow record and a deny record linked to it by the hash of its classic octets. */
  records: [HybridDecision, HybridDecision];
  allowClaims: DecisionRecordClaims;
  checkpoint: Rec;
  extract: Rec;
  trust: Rec;
  /** The passing hybrid decision input. */
  input: () => Rec;
  /** The same evidence as classic objects, with the matching trusted keys, for the one-argument audit. */
  classicInput: () => Rec;
  /** The decider's Ed25519 half with another ML-DSA-87 half. */
  mixed: HybridDecision;
};

let cached: Fixture | undefined;

function fx(): Fixture {
  if (cached !== undefined) return cached;
  const decider = signerPair();
  const checkpointSigner = signerPair();
  const effect = signerPair();
  const config: HybridPolicyConfig = {
    mode: "hybrid",
    issuerId: "decider-1",
    receiptPairs: [pinOf(decider)],
    checkpointPairs: [pinOf(checkpointSigner)],
  };
  const built = createHybridPolicy(config);
  if (!built.ok) throw new Error(built.code);
  const allowClaims = claims();
  const allow = sealDecision(allowClaims, decider, decider);
  const deny = sealDecision(
    claims({
      decision: "deny",
      reasonCode: "over-limit",
      ref: "ref-2",
      effectHash: null,
      effectClass: null,
      timestampMs: MID + 1,
      nonce: "hd-deny".padEnd(16, "-"),
      prevRecordHash: classicOctetsHash(allow.receipt),
    }),
    decider,
    decider,
  );
  const classicRecords = [allow.receipt, deny.receipt];
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, classicRecords, NOW, END, null, totalsFromDecisionRecords, classicOctetsHash),
    edOf(checkpointSigner),
    pqOf(checkpointSigner),
  ) as unknown as Rec;
  const row: EffectRow = { ref: "ref-1", effectHash: H, effectClass: "ig-dm-reply", timestampMs: MID };
  const extract = signHybridEffectExtract(
    { deciderId: "decider-1", channelId: "ig-dm", windowStartMs: NOW, windowEndMs: END, effects: [row] },
    effect.ed.privateKeyPem,
    effect.ed.publicKeyPem,
    pqOf(effect),
  ) as unknown as Rec;
  const trust = {
    publicKeyPem: effect.ed.publicKeyPem,
    accountId: "decider-1",
    railId: "ig-dm",
    windowStartMs: NOW,
    windowEndMs: END,
  };
  const other = signerPair();
  const mixed = sealDecision(allowClaims, decider, other);
  cached = {
    config,
    policy: built.policy,
    decider,
    checkpointSigner,
    effectPair: policyOf("channel", effect),
    records: [allow, deny],
    allowClaims,
    checkpoint,
    extract,
    trust,
    input: () => ({
      receipts: [allow, deny],
      checkpoints: [checkpoint],
      profile: DECISION_PROFILE,
      extract,
      trust,
    }),
    classicInput: () => ({
      receipts: classicRecords,
      checkpoints: [checkpoint.checkpoint],
      issuerTrust: { publicKeyPem: [decider.ed.publicKeyPem, checkpointSigner.ed.publicKeyPem] },
      profile: DECISION_PROFILE,
      extract: withoutKey(extract, "pqCoseHex"),
      trust,
    }),
    mixed,
  };
  return cached;
}

function assertRefused(report: AuditReport, finding: Finding3): void {
  assert.equal(report.ok, false);
  assert.deepEqual(report.findings, [finding]);
}

function assertFirstFinding(report: AuditReport, finding: Finding3): void {
  assert.equal(report.ok, false);
  assert.deepEqual(report.findings[0], finding);
}

/**
 * Audits the allow record of the fixture followed by a deny record that links
 * to it by `prevRecordHash`, and asserts that both records verify and the
 * classic chain check refuses the link.
 */
function assertChainBreakAfterAllow(f: Fixture, prevRecordHash: string): void {
  const [allow] = f.records;
  const deny = sealDecision(
    claims({
      decision: "deny",
      reasonCode: "over-limit",
      ref: "ref-2",
      effectHash: null,
      effectClass: null,
      timestampMs: MID + 1,
      nonce: "hd-deny".padEnd(16, "-"),
      prevRecordHash,
    }),
    f.decider,
    f.decider,
  );
  const report = auditHybrid({ ...f.input(), receipts: [allow, deny] }, f.config, { effect: f.effectPair });
  assert.equal(report.ok, false);
  // No PQ finding: both records verify, and the classic chain check refuses the link.
  assert.ok(report.findings.every((finding) => !finding.code.startsWith("pq-")));
  assert.ok(report.findings.some((finding) => finding.code === "receipt-chain-break"));
}

/**
 * The report of `audit(input, policy)` on the fixture input without its own
 * `profile`, while `Object.prototype` holds `DECISION_PROFILE`, as 0.23.0
 * gives it. The hybrid layer reads the receipts as spend receipts, so both
 * decision wrappers are `pq-suite-mismatch`; the classic stage reads the
 * profile through the prototype and finds the effect and the checkpoint
 * without their records. The summary counts the findings.
 */
function prototypeProfileReport(f: Fixture): AuditReport {
  const head = classicOctetsHash(f.records[1].receipt);
  return {
    ok: false,
    findings: [
      { code: "pq-suite-mismatch", id: "receipts[0]", detail: "content-type" },
      { code: "pq-suite-mismatch", id: "receipts[1]", detail: "content-type" },
      { code: "effect-without-decision", id: "ref-1", detail: "effect ref-1 has no decision record" },
      {
        code: "checkpoint-total-mismatch",
        id: "epoch-1",
        detail:
          'checkpoint epoch 1 totals {"allow":"1","deny":"1","defer":"0"} != decision records {"allow":"0","deny":"0","defer":"0"}',
      },
      { code: "checkpoint-total-mismatch", id: "epoch-1-count", detail: "checkpoint epoch 1 receiptCount 2 != 0" },
      { code: "checkpoint-head-mismatch", id: "epoch-1-head", detail: `checkpoint epoch 1 chainHeadHash ${head} != null` },
    ],
    warnings: [],
    guarantee: "conditional",
    summary: "audit: 6 finding(s) → FAIL",
    counts: {
      receipts: {
        submitted: 2,
        attested: 0,
        covering: 0,
        inScope: 0,
        aborted: 0,
        settled: 0,
        matched: 0,
        deferred: 0,
        carried: 0,
        unmatched: 0,
        repeated: 0,
        unreconciled: 0,
      },
      settlements: { rows: 1, matched: 0, deferred: 0, unmatched: 1, repeated: 0, unreconciled: 0 },
    },
    scope: { accountId: "decider-1", railId: "ig-dm", windowStartMs: NOW, windowEndMs: END },
  };
}

/**
 * Counts the calls the classic stage makes into `DECISION_PROFILE` while
 * `body` runs. Each function member is wrapped on the exported object and
 * restored in `finally`, so the object stays the same object.
 */
function countProfileCalls<T>(body: () => T): { value: T; calls: number } {
  const profile = DECISION_PROFILE as unknown as Record<string, unknown>;
  const saved = new Map<string, (...args: unknown[]) => unknown>();
  let calls = 0;
  for (const key of Object.keys(profile)) {
    const member = profile[key];
    if (typeof member !== "function") continue;
    const original = member as (...args: unknown[]) => unknown;
    saved.set(key, original);
    profile[key] = function (this: unknown, ...args: unknown[]): unknown {
      calls += 1;
      return original.apply(this, args);
    };
  }
  try {
    const value = body();
    return { value, calls };
  } finally {
    for (const [key, original] of saved) profile[key] = original;
  }
}

describe("hybrid decision record: signing and verifying in @cedulon/core", () => {
  it("signs the classic half that signDecisionRecord signs, and verifies both halves under the decider's pair", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const signed = coreApi.signHybridDecisionRecord(f.allowClaims, edOf(f.decider), pqOf(f.decider));
    assert.deepEqual(signed.receipt, f.records[0].receipt);
    assert.equal(signed.hybrid, 1);
    assert.deepEqual(Object.keys(signed).sort(), ["hybrid", "pqCoseHex", "receipt"]);
    const pair = policyOf("decider-1", f.decider);
    assert.deepEqual(coreApi.verifyHybridDecisionRecord(signed, pair), { ok: true });
    assert.deepEqual(coreApi.verifyHybridDecisionRecord(f.records[0], pair), { ok: true });
  });

  it("keeps the record hash over the classic COSE octets, not over the wrapper", () => {
    if (!requirePositiveRuntime()) return;
    const [allow] = fx().records;
    assert.equal(core.decisionRecordHash(allow.receipt), classicOctetsHash(allow.receipt));
    const pqOctets = createHash("sha256").update(Buffer.from(allow.pqCoseHex, "hex")).digest("hex");
    assert.notEqual(core.decisionRecordHash(allow.receipt), pqOctets);
  });

  it("refuses a bare classic decision record as pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(coreApi.verifyHybridDecisionRecord(f.records[0].receipt, policyOf("decider-1", f.decider)), {
      ok: false,
      code: "pq-signature-missing",
      detail: "legacy-object",
    });
  });

  it("refuses a wrapper without its ML-DSA-87 half, absent or empty, as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const pair = policyOf("decider-1", f.decider);
    const absent = withoutKey(f.records[0] as unknown as Rec, "pqCoseHex");
    const empty = { ...f.records[0], pqCoseHex: "" };
    for (const evidence of [absent, empty]) {
      assert.deepEqual(coreApi.verifyHybridDecisionRecord(evidence, pair), {
        ok: false,
        code: "pq-signature-missing",
        detail: "pq-absent",
      });
    }
  });

  it("compares the full pair: the decider's Ed25519 half with another ML-DSA-87 half is issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assert.deepEqual(coreApi.verifyHybridDecisionRecord(f.mixed, policyOf("decider-1", f.decider)), {
      ok: false,
      code: "issuer-key-mismatch",
      detail: "kid",
    });
  });

  it("refuses presented claims that differ from the signed claims", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const [allow] = f.records;
    const rewritten = { ...allow, receipt: { ...allow.receipt, claims: { ...allow.receipt.claims, ref: "ref-9" } } };
    const verdict = coreApi.verifyHybridDecisionRecord(rewritten, policyOf("decider-1", f.decider));
    assert.deepEqual(verdict, { ok: false, code: "pq-suite-mismatch", detail: "claims" });
  });

  it("does not call a getter on the presented record", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    let reads = 0;
    const [allow] = f.records;
    const receipt = { ...allow.receipt };
    Object.defineProperty(receipt, "claims", {
      enumerable: true,
      get: () => {
        reads += 1;
        return allow.receipt.claims;
      },
    });
    const verdict = coreApi.verifyHybridDecisionRecord({ ...allow, receipt }, policyOf("decider-1", f.decider));
    assert.equal(verdict.ok, false);
    assert.equal(reads, 0);
  });
});

describe("auditHybrid with DECISION_PROFILE: acceptance", () => {
  it("accepts a hybrid decision audit, with the report of audit(classicInput) on the same evidence", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid(f.input(), f.config, { effect: f.effectPair });
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    const classic = audit(f.classicInput() as unknown as Parameters<typeof audit>[0]);
    assert.equal(classic.ok, true, JSON.stringify(classic.findings));
    assert.ok(isDeepStrictEqual(report, classic), "the hybrid report is the classic report");
  });

  it("links the records by the hash of the classic octets: a link over the PQ half's octets breaks the chain", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const overPqHalf = createHash("sha256").update(Buffer.from(f.records[0].pqCoseHex, "hex")).digest("hex");
    assertChainBreakAfterAllow(f, overPqHalf);
  });

  it("links the records by the hash of the classic octets: a link over the JSON of the hybrid wrapper breaks the chain", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const overWrapper = createHash("sha256").update(JSON.stringify(f.records[0])).digest("hex");
    assert.notEqual(overWrapper, classicOctetsHash(f.records[0].receipt));
    assertChainBreakAfterAllow(f, overWrapper);
  });

  it("refuses the decision profile placed on a custom prototype as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = Object.assign(Object.create({ profile: DECISION_PROFILE }) as Rec, withoutKey(f.input(), "profile"));
    const report = auditHybrid(input, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "input", detail: "not-data" });
  });

  it("refuses a profile reachable only through Object.prototype as input / hybrid-profile, before the classic stage", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = withoutKey(f.input(), "profile");
    Object.defineProperty(Object.prototype, "profile", {
      value: DECISION_PROFILE,
      writable: true,
      enumerable: false,
      configurable: true,
    });
    try {
      const refused = countProfileCalls(() => auditHybrid(input, f.config, { effect: f.effectPair }));
      assertRefused(refused.value, { code: "presented-object-malformed", id: "input", detail: "hybrid-profile" });
      assert.equal(refused.calls, 0);
      assert.equal(refused.value.counts.receipts.submitted, 0);
    } finally {
      delete (Object.prototype as Rec).profile;
    }
    assert.equal(Object.hasOwn(Object.prototype, "profile"), false);
    // The control: the same counter sees the classic stage of an accepted audit.
    const accepted = countProfileCalls(() => auditHybrid(f.input(), f.config, { effect: f.effectPair }));
    assert.equal(accepted.value.ok, true);
    assert.ok(accepted.calls > 0);
  });
});

describe("auditHybrid with DECISION_PROFILE: the package entry", () => {
  it("accepts the package's own DECISION_PROFILE through the package's auditHybrid", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), profile: auditPublic.DECISION_PROFILE };
    const run = auditPublic.auditHybrid as unknown as Audit3;
    const report = run(input, f.config, { effect: f.effectPair });
    assert.equal(report.ok, true, JSON.stringify(report.findings));
  });
});

describe("auditHybrid with DECISION_PROFILE: the profile values", () => {
  it("refuses a spread copy of DECISION_PROFILE as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), profile: { ...DECISION_PROFILE } }, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "input", detail: "not-data" });
  });

  it("refuses a plain copy of DECISION_PROFILE as profile / hybrid-profile", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const plain = JSON.parse(JSON.stringify(DECISION_PROFILE)) as Rec;
    const report = auditHybrid({ ...f.input(), profile: plain }, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "profile", detail: "hybrid-profile" });
  });

  it("refuses SPEND_PROFILE as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), profile: SPEND_PROFILE }, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "input", detail: "not-data" });
  });

  it("refuses DECISION_PROFILE as a non-enumerable own member as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = withoutKey(f.input(), "profile");
    Object.defineProperty(input, "profile", { value: DECISION_PROFILE, enumerable: false });
    const report = auditHybrid(input, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "input", detail: "not-data" });
  });

  it("refuses a getter that returns DECISION_PROFILE as input / not-data, without calling it", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    let reads = 0;
    const input = withoutKey(f.input(), "profile");
    Object.defineProperty(input, "profile", {
      enumerable: true,
      get: () => {
        reads += 1;
        return DECISION_PROFILE;
      },
    });
    const report = auditHybrid(input, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "input", detail: "not-data" });
    assert.equal(reads, 0);
  });

  it("keeps the refusals of audit(input, policy): not-data for DECISION_PROFILE and a spread copy, hybrid-profile for a plain copy", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const notData = { code: "presented-object-malformed", id: "input", detail: "not-data" };
    assertRefused(auditClosed(f.input(), f.config), notData);
    assertRefused(auditClosed({ ...f.input(), profile: { ...DECISION_PROFILE } }, f.config), notData);
    const plain = JSON.parse(JSON.stringify(DECISION_PROFILE)) as Rec;
    assertRefused(auditClosed({ ...f.input(), profile: plain }, f.config), {
      code: "presented-object-malformed",
      id: "profile",
      detail: "hybrid-profile",
    });
  });
});

describe("audit(input, policy) with DECISION_PROFILE only on Object.prototype", () => {
  it("keeps the 0.23.0 report of an input with a PQ finding, summary included", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = withoutKey(f.input(), "profile");
    Object.defineProperty(Object.prototype, "profile", {
      value: DECISION_PROFILE,
      writable: true,
      enumerable: false,
      configurable: true,
    });
    let report: AuditReport;
    try {
      report = auditClosed(input, f.config);
    } finally {
      delete (Object.prototype as Rec).profile;
    }
    assert.equal(Object.hasOwn(Object.prototype, "profile"), false);
    assert.deepEqual(report, prototypeProfileReport(f));
  });

  it("keeps the decision words in the summary of auditHybrid with its own DECISION_PROFILE and a PQ finding", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const [allow, deny] = f.records;
    const stripped = withoutKey(allow as unknown as Rec, "pqCoseHex");
    const report = auditHybrid({ ...f.input(), receipts: [stripped, deny] }, f.config, { effect: f.effectPair });
    assertFirstFinding(report, { code: "pq-signature-missing", id: "receipts[0]", detail: "pq-absent" });
    assert.equal(report.summary, "audit: 1 effect without decision record → FAIL");
  });
});

describe("auditHybrid with DECISION_PROFILE: records under the second argument", () => {
  it("refuses a classic decision record as pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const [allow, deny] = f.records;
    const report = auditHybrid({ ...f.input(), receipts: [allow.receipt, deny] }, f.config, { effect: f.effectPair });
    assertFirstFinding(report, { code: "pq-signature-missing", id: "receipts[0]", detail: "legacy-object" });
  });

  it("refuses a decision wrapper without its ML-DSA-87 half as pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const [allow, deny] = f.records;
    const stripped = withoutKey(allow as unknown as Rec, "pqCoseHex");
    const report = auditHybrid({ ...f.input(), receipts: [stripped, deny] }, f.config, { effect: f.effectPair });
    assertFirstFinding(report, { code: "pq-signature-missing", id: "receipts[0]", detail: "pq-absent" });
  });

  it("refuses the decider's Ed25519 half with another ML-DSA-87 half as issuer-key-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid({ ...f.input(), receipts: [f.mixed, f.records[1]] }, f.config, { effect: f.effectPair });
    assertFirstFinding(report, { code: "issuer-key-mismatch", id: "receipts[0]", detail: "kid" });
  });

  it("checks checkpoints under the checkpoint pairs: one signed by the decider's receipt pair is refused", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const classicRecords = f.records.map((record) => record.receipt);
    const byDecider = signHybridCheckpoint(
      buildCheckpointClaims(1, classicRecords, NOW, END, null, totalsFromDecisionRecords, classicOctetsHash),
      edOf(f.decider),
      pqOf(f.decider),
    );
    const report = auditHybrid({ ...f.input(), checkpoints: [byDecider] }, f.config, { effect: f.effectPair });
    assertFirstFinding(report, { code: "issuer-key-mismatch", id: "checkpoints[0]", detail: "kid" });
  });

  it("keeps issuerTrust refused under the decision profile: the decider's key comes from the second argument", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), issuerTrust: { publicKeyPem: f.decider.ed.publicKeyPem } };
    const report = auditHybrid(input, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "issuerTrust", detail: "hybrid-issuer-trust" });
  });

  it("refuses a real records.effect pair carried by the input under the decision profile", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    // A real effect pair: an audit that read it from the input would accept the extract.
    const report = auditHybrid({ ...f.input(), records: { effect: f.effectPair } }, f.config, { effect: f.effectPair });
    assertRefused(report, { code: "presented-object-malformed", id: "records", detail: "record-pairs-not-input" });
  });
});

describe("auditHybrid with DECISION_PROFILE: the effect extract follows records.effect", () => {
  for (const key of EXTRACT_KEYS) {
    it(`refuses a classic effect extract as ${key} under records.effect`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...withoutKey(f.input(), "extract"), [key]: withoutKey(f.extract, "pqCoseHex") };
      const report = auditHybrid(input, f.config, { effect: f.effectPair });
      assertFirstFinding(report, { code: "pq-signature-missing", id: key, detail: "legacy-object" });
    });

    it(`accepts a hybrid effect extract as ${key} under records.effect and not under records.rail`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...withoutKey(f.input(), "extract"), [key]: f.extract };
      const underEffect = auditHybrid(input, f.config, { effect: f.effectPair });
      const classicInput = { ...withoutKey(f.classicInput(), "extract"), [key]: withoutKey(f.extract, "pqCoseHex") };
      const classic = audit(classicInput as unknown as Parameters<typeof audit>[0]);
      assert.ok(isDeepStrictEqual(underEffect, classic), JSON.stringify(underEffect.findings));
      // The rail pair is not the effect extract's pair: the extract is refused by its member.
      const underRail = auditHybrid(input, f.config, { rail: f.effectPair, effect: policyOf("other", signerPair()) });
      assert.equal(underRail.findings[0]?.id, key);
    });

    it(`refuses ${key} under strict without records.effect as records.effect / strict-unpaired, even with records.rail`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...withoutKey(f.input(), "extract"), [key]: f.extract };
      const unpaired = { code: "presented-object-malformed", id: "records.effect", detail: "strict-unpaired" };
      assertRefused(auditHybrid(input, f.config, { strict: true }), unpaired);
      assertRefused(auditHybrid(input, f.config, { strict: true, rail: f.effectPair }), unpaired);
    });
  }

  it("accepts the decision audit under strict with records.effect", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid(f.input(), f.config, { strict: true, effect: f.effectPair });
    assert.equal(report.ok, true, JSON.stringify(report.findings));
  });
});

/**
 * Type checks, compiled by `npm run build` and never called: a hybrid and a
 * classic decision record are records receipts, and the records input takes
 * the exported decision profile.
 */
export function decisionTypeChecks(values: {
  hybrid: ReturnType<typeof SignHybridDecisionRecord>;
  classic: SignedDecisionRecord;
  verify: typeof VerifyHybridDecisionRecord;
}): void {
  const { hybrid, classic, verify } = values;
  const input: HybridRecordsAuditInput = { receipts: [hybrid], checkpoints: [], profile: DECISION_PROFILE };
  const receipts: HybridRecordReceipt[] = [classic];
  // @ts-expect-error the records input takes the exported decision profile, not a plain copy
  const plainProfile: HybridRecordsAuditInput = { receipts: [], checkpoints: [], profile: { id: "decision" } };
  void [input, receipts, plainProfile, verify];
}
