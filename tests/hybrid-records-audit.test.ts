/**
 * `auditHybrid(input, policy, records)`: reading the record pairs, `strict`,
 * the refusal of pairs carried by the input, and the hex budget of the record
 * types. Each record is signed by its own signer and paired under that
 * signer's pair. The function is taken from its source module, so that each
 * test fails on its own where the name is missing; the package entry exports
 * the same function.
 *
 * Every key is made inside a test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isDeepStrictEqual } from "node:util";
import * as auditPublic from "@cedulon/audit";
import {
  DECISION_PROFILE,
  FINDING_CODES,
  FINDING_OBJECT_VERSION,
  HYBRID_AUDIT_HEX_BUDGET,
  audit,
  type AuditReport,
  type HybridAuditInput,
  type HybridCounterSignedReceipt,
  type HybridPresentedExtract,
  type HybridRecordOptions,
  type HybridRecordReceipt,
  type HybridRecordsAuditInput,
  type HybridWitnessedInclusionReceipt,
} from "@cedulon/audit";
import {
  HybridPolicy,
  createHybridPolicy,
  pemPqSigner,
  pemSigner,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { MemoryTransparencyService } from "@cedulon/checkpoint";
import type { HybridEffectExtract } from "@cedulon/effect-extract";
import { signHybridManifest, type HybridManifest, type SignedManifest, type TradeManifestBody } from "@cedulon/manifest";
import {
  counterSignHybrid,
  verifyHybridHolderPresentation,
  type HybridBlindedPresentation,
  type HybridReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import {
  generateExtractKeys,
  signHybridRailExtract,
  type HybridRailExtract,
  type RailExtractBody,
} from "@cedulon/x402-adapter";
import * as hybridSource from "../packages/audit/src/hybrid-audit.ts";
// The entry module holds the classic audit and registers `auditHybrid` with its source module.
import "../packages/audit/src/index.ts";
import { holderAudits, pairPolicy } from "./helpers/blinded-holder.ts";
import { apiHolder } from "./helpers/hybrid-holder-api.ts";
import { AUD } from "./helpers/blinded-present.ts";
import { metamorphicCorpus, multiplicityCases, openedWindow, roles } from "./helpers/pq-audit-corpus.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Audit3 = (input: unknown, policy: unknown, records: unknown) => AuditReport;
type Reader = (records: unknown) => { ok: boolean; pairs?: Record<string, unknown>; finding?: unknown };

/** Read from the module namespace at call time, so that each test fails on its own where the name is missing. */
function auditHybrid(input: unknown, policy: unknown, records: unknown): AuditReport {
  return (hybridSource.auditHybrid as unknown as Audit3)(input, policy, records);
}

function readRecords(records: unknown): ReturnType<Reader> {
  return (hybridSource.readHybridRecordOptions as unknown as Reader)(records);
}

const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;

const PAIR_MEMBERS = ["rail", "effect", "manifest", "witness", "payee"] as const;
const FLAG_MEMBERS = ["holder", "strict"] as const;
const MEMBERS = [...PAIR_MEMBERS, ...FLAG_MEMBERS] as const;

const MANIFEST_BODY: TradeManifestBody = {
  description: "records audit terms",
  amount: "1",
  currency: "USD",
  acceptanceCriteriaHash: "a".repeat(64),
  cancelCondition: "none",
  expiresAtMs: 1_900_000_000_000,
};

type Fixture = {
  config: HybridPolicyConfig;
  /** A `HybridPolicy` built by `createHybridPolicy`: the issuer's, for reading `records`. */
  pair: HybridPolicy;
  /** The pair of each record's own signer. */
  pairs: { rail: HybridPolicy; manifest: HybridPolicy; witness: HybridPolicy; payee: HybridPolicy };
  /** A passing window: one hybrid receipt, its checkpoint, the anchor, one settlement. */
  input: () => Record<string, unknown>;
  receipt: HybridReceipt;
  extract: HybridRailExtract;
  manifest: HybridManifest;
  inclusion: Record<string, unknown>;
  countersigned: HybridCounterSignedReceipt;
};

let cached: Fixture | undefined;

function fx(): Fixture {
  if (cached !== undefined) return cached;
  const keysOf = roles();
  const opened = openedWindow(keysOf);
  const built = createHybridPolicy(keysOf.policy);
  if (!built.ok) throw new Error(`fixture policy: ${built.code}`);
  const rail = generateExtractKeys();
  const railPq = mlDsa87Pair();
  const extract = signHybridRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: opened.start,
      windowEndMs: opened.end,
      settlements: [opened.settlement],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
    pemPqSigner(railPq.privateKeyPem, railPq.publicKeyPem),
  );
  const issuer = ed25519Pair();
  const issuerPq = mlDsa87Pair();
  const manifest = signHybridManifest(
    MANIFEST_BODY,
    pemSigner(issuer.privateKeyPem, issuer.publicKeyPem),
    pemPqSigner(issuerPq.privateKeyPem, issuerPq.publicKeyPem),
  );
  const witness = ed25519Pair();
  const witnessPq = mlDsa87Pair();
  const log = new MemoryTransparencyService(witness);
  const witnessPqSigner = pemPqSigner(witnessPq.privateKeyPem, witnessPq.publicKeyPem);
  const inclusion = {
    ...log.registerHybrid(opened.checkpoint.checkpoint.coseHex, witnessPqSigner),
    checkpoint: opened.checkpoint,
  };
  const payee = ed25519Pair();
  const payeePq = mlDsa87Pair();
  const countersigned: HybridCounterSignedReceipt = {
    ...opened.receipt,
    receipt: counterSignHybrid(
      opened.receipt.receipt,
      pemSigner(payee.privateKeyPem, payee.publicKeyPem),
      pemPqSigner(payeePq.privateKeyPem, payeePq.publicKeyPem),
    ),
  };
  cached = {
    config: keysOf.policy,
    pair: built.policy,
    pairs: {
      rail: pairPolicy("rail", rail.publicKeyPem, railPq.publicKeyPem),
      manifest: pairPolicy("manifest", issuer.publicKeyPem, issuerPq.publicKeyPem),
      witness: pairPolicy("witness", witness.publicKeyPem, witnessPq.publicKeyPem),
      payee: pairPolicy("payee", payee.publicKeyPem, payeePq.publicKeyPem),
    },
    input: () => ({
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
    }),
    receipt: opened.receipt,
    extract,
    manifest,
    inclusion,
    countersigned,
  };
  return cached;
}

function refusalFindings(report: AuditReport): unknown[] {
  return report.findings.map((finding) => ({ code: finding.code, id: finding.id, detail: finding.detail }));
}

function assertRefused(report: AuditReport, id: string, detail: string): void {
  assert.equal(report.ok, false);
  assert.deepEqual(refusalFindings(report), [{ code: "presented-object-malformed", id, detail }]);
}

/** The records audit gives the report `audit(input, policy)` gives: nothing refused for the records. */
function assertSameAsAudit(input: Record<string, unknown>, records: unknown): void {
  const f = fx();
  assert.deepEqual(auditHybrid(input, f.config, records), auditClosed(input, f.config));
}

/** A records object with one member defined by `desc`. */
function recordsWith(member: string, desc: PropertyDescriptor): Record<string, unknown> {
  const records: Record<string, unknown> = {};
  Object.defineProperty(records, member, desc);
  return records;
}

function validMemberValue(member: string): unknown {
  return (PAIR_MEMBERS as readonly string[]).includes(member) ? fx().pair : true;
}

/** A proxy whose handler counts every trap call of any kind. */
function countingProxy<T extends object>(target: T): { proxy: T; traps: () => number } {
  let count = 0;
  const handler = new Proxy(
    {},
    {
      get(_target, trap) {
        return (...args: unknown[]) => {
          count += 1;
          return (Reflect as unknown as Record<string, (...a: unknown[]) => unknown>)[String(trap)]!(...args);
        };
      },
    },
  );
  return { proxy: new Proxy(target, handler as ProxyHandler<T>), traps: () => count };
}

describe("auditHybrid: reading records", () => {
  it("accepts empty records and gives the report of audit(input, policy)", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = auditHybrid(f.input(), f.config, {});
    assert.equal(report.ok, true);
    assert.deepEqual(report, auditClosed(f.input(), f.config));
  });

  it("refuses records that are not a plain object as hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    class Records {}
    const values: unknown[] = [
      undefined,
      null,
      true,
      1,
      "records",
      [],
      new Map(),
      new Records(),
      Object.create(Object.create(null)),
      Object.create({ strict: true }),
      f.pair,
      () => ({}),
    ];
    for (const value of values) {
      assertRefused(auditHybrid(f.input(), f.config, value), "records", "hybrid-policy-invalid");
    }
  });

  it("accepts a null-prototype records object", () => {
    if (!requirePositiveRuntime()) return;
    const records = Object.create(null) as Record<string, unknown>;
    records.rail = fx().pair;
    records.strict = true;
    assertSameAsAudit(fx().input(), records);
  });

  it("refuses a proxy as records without calling any of its traps", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const target of [{}, { strict: true }, { rail: f.pair }]) {
      const { proxy, traps } = countingProxy(target);
      assertRefused(auditHybrid(f.input(), f.config, proxy), "records", "hybrid-policy-invalid");
      assert.equal(traps(), 0);
    }
  });

  it("refuses a member other than the seven, a symbol key included", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const values: Array<Record<string | symbol, unknown>> = [
      { pins: [] },
      { policy: f.pair },
      { receiptPairs: [] },
      { Rail: f.pair },
      { decision: f.pair },
      { [Symbol("strict")]: true },
      { strict: true, extra: undefined },
    ];
    for (const value of values) {
      assertRefused(auditHybrid(f.input(), f.config, value), "records", "hybrid-policy-invalid");
    }
  });

  it("refuses a getter on each member without calling it", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    let calls = 0;
    for (const member of MEMBERS) {
      const value = validMemberValue(member);
      const getter = recordsWith(member, {
        get() {
          calls += 1;
          return value;
        },
        enumerable: true,
        configurable: true,
      });
      assertRefused(auditHybrid(f.input(), f.config, getter), "records", "hybrid-policy-invalid");
      const setterOnly = recordsWith(member, { set() {}, enumerable: true, configurable: true });
      assertRefused(auditHybrid(f.input(), f.config, setterOnly), "records", "hybrid-policy-invalid");
    }
    assert.equal(calls, 0);
  });

  it("refuses a non-enumerable data member, and accepts the same value as an enumerable one", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const member of MEMBERS) {
      const value = validMemberValue(member);
      const hidden = recordsWith(member, { value, enumerable: false, writable: true, configurable: true });
      assertRefused(auditHybrid(f.input(), f.config, hidden), "records", "hybrid-policy-invalid");
      const shown = recordsWith(member, { value, enumerable: true, writable: true, configurable: true });
      assertSameAsAudit(f.input(), shown);
    }
  });

  it("counts a member whose value is undefined as absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const records = Object.fromEntries(MEMBERS.map((member) => [member, undefined]));
    assertSameAsAudit({ ...f.input(), extract: f.extract }, records);
  });

  it("refuses a pair member that is not a HybridPolicy built by createHybridPolicy", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const values: unknown[] = [
      f.config,
      JSON.parse(JSON.stringify(f.pair)),
      Object.create(HybridPolicy.prototype),
      new Proxy(f.pair, {}),
      Object.freeze({ ...f.pair }),
      true,
      "rail",
      null,
    ];
    for (const member of PAIR_MEMBERS) {
      for (const value of values) {
        assertRefused(auditHybrid(f.input(), f.config, { [member]: value }), "records", "hybrid-policy-invalid");
      }
    }
  });

  it("accepts a HybridPolicy built by createHybridPolicy as each pair member", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const member of PAIR_MEMBERS) {
      assertSameAsAudit(f.input(), { [member]: f.pair });
    }
  });

  it("refuses holder: 1 and every other holder or strict value than the literal true", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertRefused(auditHybrid(f.input(), f.config, { holder: 1 }), "records", "hybrid-policy-invalid");
    for (const member of FLAG_MEMBERS) {
      for (const value of [1, "true", false, 0, null, {}, [true], new Boolean(true)]) {
        assertRefused(auditHybrid(f.input(), f.config, { [member]: value }), "records", "hybrid-policy-invalid");
      }
    }
  });

  it("accepts holder: true and strict: true", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertSameAsAudit(f.input(), { holder: true });
    assertSameAsAudit(f.input(), { strict: true });
  });

  it("reads strict as implying holder, and keeps the pairs it was given", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const strict = readRecords({ strict: true });
    assert.equal(strict.ok, true);
    assert.equal(strict.pairs?.holder, true);
    assert.equal(strict.pairs?.strict, true);
    const holder = readRecords({ holder: true });
    assert.deepEqual([holder.pairs?.holder, holder.pairs?.strict], [true, false]);
    const none = readRecords({});
    assert.deepEqual([none.pairs?.holder, none.pairs?.strict], [false, false]);
    const paired = readRecords({ rail: f.pair, witness: f.pair });
    assert.equal(paired.pairs?.rail, f.pair);
    assert.equal(paired.pairs?.witness, f.pair);
    assert.equal(paired.pairs?.manifest, undefined);
    assert.equal(Object.isFrozen(paired.pairs), true);
  });

  it("does not read a member that only Object.prototype holds", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const proto = Object.prototype as Record<string, unknown>;
    try {
      proto.strict = true;
      proto.rail = "not a policy";
      assertSameAsAudit({ ...f.input(), extract: f.extract }, {});
    } finally {
      delete proto.strict;
      delete proto.rail;
    }
  });

  it("reads the policy first, then records, then the input", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const badPolicy = { ...f.config, mode: "classic" };
    assertRefused(auditHybrid(f.input(), badPolicy, { holder: 1 }), "policy", "hybrid-policy-invalid");
    let reads = 0;
    const input = f.input();
    const receipts = input.receipts;
    Object.defineProperty(input, "receipts", {
      get() {
        reads += 1;
        return receipts;
      },
      enumerable: true,
    });
    assertRefused(auditHybrid(input, f.config, { holder: 1 }), "records", "hybrid-policy-invalid");
    assert.equal(reads, 0);
  });
});

describe("auditHybrid: policy", () => {
  it("refuses the classic mode, a policy that is not an object, and a lone surrogate in issuerId", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const policy of [{ mode: "classic" }, undefined, null, "hybrid", { ...f.config, issuerId: "\ud800" }]) {
      assertRefused(auditHybrid(f.input(), policy, {}), "policy", "hybrid-policy-invalid");
    }
  });
});

describe("auditHybrid: record pairs carried by the input", () => {
  it("refuses an input member named records as record-pairs-not-input", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const value of [{}, undefined, null, "records", { strict: true }]) {
      assertRefused(auditHybrid({ ...f.input(), records: value }, f.config, {}), "records", "record-pairs-not-input");
    }
  });

  it("refuses pairs carried in input.records, and does not take them in place of the third argument", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const carried = { rail: f.pair, manifest: f.pair, witness: f.pair, payee: f.pair, strict: true };
    const input = { ...f.input(), extract: f.extract, records: carried };
    assertRefused(auditHybrid(input, f.config, {}), "records", "record-pairs-not-input");
    assertRefused(auditHybrid(input, f.config, carried), "records", "record-pairs-not-input");
  });

  it("refuses records held as a non-enumerable member, a getter it does not call, or on the prototype", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const hidden = f.input();
    Object.defineProperty(hidden, "records", { value: {}, enumerable: false });
    assertRefused(auditHybrid(hidden, f.config, {}), "records", "record-pairs-not-input");
    let calls = 0;
    const getter = f.input();
    Object.defineProperty(getter, "records", {
      get() {
        calls += 1;
        return {};
      },
      enumerable: true,
    });
    assertRefused(auditHybrid(getter, f.config, {}), "records", "record-pairs-not-input");
    assert.equal(calls, 0);
    const inherited = Object.assign(Object.create({ records: { strict: true } }), f.input());
    assertRefused(auditHybrid(inherited, f.config, {}), "records", "record-pairs-not-input");
  });

  it("does not count records that only Object.prototype holds as carried", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const proto = Object.prototype as Record<string, unknown>;
    try {
      proto.records = { strict: true };
      const report = auditHybrid(f.input(), f.config, {});
      assert.equal(report.ok, true);
    } finally {
      delete proto.records;
    }
  });

  it("leaves audit(input, policy) as it was for an input that carries records", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const withRecords = { ...f.input(), records: { strict: true } };
    assert.deepEqual(auditClosed(withRecords, f.config), auditClosed(f.input(), f.config));
  });
});

describe("auditHybrid: strict", () => {
  it("refuses a presented extract, previous extract or next extract without records.rail", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const key of ["extract", "previousExtract", "nextExtract"]) {
      const input = { ...f.input(), [key]: f.extract };
      assertRefused(auditHybrid(input, f.config, { strict: true }), "records.rail", "strict-unpaired");
      assertRefused(auditHybrid(input, f.config, { strict: true, effect: f.pair }), "records.rail", "strict-unpaired");
    }
  });

  it("does not refuse a presented extract under records.rail", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const key of ["extract", "previousExtract", "nextExtract"]) {
      assertSameAsAudit({ ...f.input(), [key]: f.extract }, { strict: true, rail: f.pairs.rail });
    }
  });

  it("refuses a presented manifest, hybrid or classic, without records.manifest", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const manifest of [f.manifest, f.manifest.receipt]) {
      const input = { ...f.input(), manifest };
      assertRefused(auditHybrid(input, f.config, { strict: true }), "records.manifest", "strict-unpaired");
    }
  });

  it("does not refuse a presented manifest under records.manifest", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), manifest: f.manifest };
    const report = auditHybrid(input, f.config, { strict: true, manifest: f.pairs.manifest });
    // The classic stage receives the accepted manifest's classic half.
    assert.deepEqual(report, auditClosed({ ...input, manifest: f.manifest.receipt }, f.config));
  });

  it("refuses presented inclusion receipts without records.witness", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), inclusionReceipts: [f.inclusion] };
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.witness", "strict-unpaired");
  });

  it("does not refuse inclusion receipts under records.witness, nor an empty inclusion list", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertSameAsAudit({ ...f.input(), inclusionReceipts: [f.inclusion] }, { strict: true, witness: f.pairs.witness });
    assertSameAsAudit({ ...f.input(), inclusionReceipts: [] }, { strict: true });
  });

  it("refuses a countersigned receipt without records.payee", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), receipts: [f.countersigned] };
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.payee", "strict-unpaired");
  });

  it("does not refuse a countersigned receipt under records.payee, nor a receipt without a countersignature", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    assertSameAsAudit({ ...f.input(), receipts: [f.countersigned] }, { strict: true, payee: f.pairs.payee });
    assertSameAsAudit({ ...f.input(), receipts: [f.receipt] }, { strict: true });
  });

  it("does not give a valid hybrid holder presentation records.holder / strict-unpaired", () => {
    if (!requirePositiveRuntime()) return;
    const holder = apiHolder();
    const audits = holderAudits(holder);
    const presented = audits.hybrid(holder.holderPqCoseHex);
    assert.equal(verifyHybridHolderPresentation(presented.receipts[0], holder.policy, AUD).ok, true);
    // Under strict the extract needs records.rail: the same body as a hybrid rail extract, under the rail's pair.
    const railKeys = generateExtractKeys();
    const railPq = mlDsa87Pair();
    const extract = signHybridRailExtract(
      presented.extract!.body as RailExtractBody,
      railKeys.privateKeyPem,
      railKeys.publicKeyPem,
      pemPqSigner(railPq.privateKeyPem, railPq.publicKeyPem),
    );
    const evidence = { ...presented, extract, trust: { ...presented.trust!, publicKeyPem: railKeys.publicKeyPem } };
    const railPair = pairPolicy("rail", railKeys.publicKeyPem, railPq.publicKeyPem);
    const report = auditHybrid(evidence, audits.policy, { strict: true, rail: railPair });
    assert.equal(
      report.findings.some((finding) => finding.id === "records.holder"),
      false,
    );
    assert.deepEqual(report, auditClosed(evidence, audits.policy));
    assert.equal(report.ok, true);
  });

  it("names the first unpaired type in the order rail, manifest, witness, payee", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      ...f.input(),
      receipts: [f.countersigned],
      extract: f.extract,
      manifest: f.manifest,
      inclusionReceipts: [f.inclusion],
    };
    const steps: Array<[Record<string, unknown>, string]> = [
      [{ strict: true }, "records.rail"],
      [{ strict: true, rail: f.pairs.rail }, "records.manifest"],
      [{ strict: true, rail: f.pairs.rail, manifest: f.pairs.manifest }, "records.witness"],
      [{ strict: true, rail: f.pairs.rail, manifest: f.pairs.manifest, witness: f.pairs.witness }, "records.payee"],
    ];
    for (const [records, id] of steps) {
      assertRefused(auditHybrid(input, f.config, records), id, "strict-unpaired");
    }
    // Every type paired: the classic stage receives the accepted manifest's classic half.
    assert.deepEqual(
      auditHybrid(input, f.config, { strict: true, ...f.pairs }),
      auditClosed({ ...input, manifest: f.manifest.receipt }, f.config),
    );
  });

  it("refuses before any evidence is verified", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const last = f.receipt.pqCoseHex.slice(-1);
    const broken = { ...f.receipt, pqCoseHex: f.receipt.pqCoseHex.slice(0, -1) + (last === "a" ? "b" : "a") };
    const input = { ...f.input(), receipts: [broken], extract: f.extract };
    const judged = auditHybrid(input, f.config, {});
    assert.ok(judged.findings.some((finding) => finding.id === "receipts[0]" && finding.code.startsWith("pq-")));
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.rail", "strict-unpaired");
  });

  it("without strict, leaves each presented record type without its member on the 0.23.0 path", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      ...f.input(),
      receipts: [f.countersigned],
      extract: f.extract,
      manifest: f.manifest,
      inclusionReceipts: [f.inclusion],
    };
    assertSameAsAudit(input, {});
    assertSameAsAudit(input, { holder: true });
  });
});

/** Empty receipt and checkpoint lists and no anchor: the evidence `hybrid-evidence-empty` refuses. */
function emptyEvidence(): Record<string, unknown> {
  return { receipts: [], checkpoints: [] };
}

/** The input reaches the empty-evidence refusal, as `audit(input, policy)` gives it. */
function assertEmptyEvidence(input: Record<string, unknown>, records: Record<string, unknown>): void {
  const f = fx();
  const report = auditHybrid(input, f.config, records);
  assertRefused(report, "input", "hybrid-evidence-empty");
  assert.deepEqual(report, auditClosed(input, f.config));
}

describe("auditHybrid: strict before the empty-evidence check", () => {
  it("refuses a hybrid manifest beside empty lists as records.manifest / strict-unpaired", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...emptyEvidence(), manifest: f.manifest };
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.manifest", "strict-unpaired");
    assertEmptyEvidence(input, { strict: true, manifest: f.pairs.manifest });
    assertEmptyEvidence(emptyEvidence(), { strict: true });
  });

  for (const key of ["extract", "previousExtract", "nextExtract"]) {
    it(`refuses a hybrid ${key} beside empty lists as records.rail / strict-unpaired`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...emptyEvidence(), [key]: f.extract };
      assertRefused(auditHybrid(input, f.config, { strict: true }), "records.rail", "strict-unpaired");
      assertEmptyEvidence(input, { strict: true, rail: f.pairs.rail });
    });
  }

  it("refuses an inclusion receipt without a checkpoint body beside empty lists as records.witness / strict-unpaired", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...emptyEvidence(), inclusionReceipts: [{ ...f.inclusion, checkpoint: null }] };
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.witness", "strict-unpaired");
    assertEmptyEvidence(input, { strict: true, witness: f.pairs.witness });
  });
});

describe("auditHybrid: strict reads a presented record by its own member", () => {
  it("counts an empty or null counterCoseHex as a countersignature, on the receipt and on its classic object", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const value of ["", null]) {
      const receipts = [
        { ...f.receipt, counterCoseHex: value },
        { ...f.receipt, receipt: { ...f.receipt.receipt, counterCoseHex: value } },
      ];
      for (const receipt of receipts) {
        const input = { ...f.input(), receipts: [receipt] };
        assertRefused(auditHybrid(input, f.config, { strict: true }), "records.payee", "strict-unpaired");
      }
      // On the receipt itself, the receipt's own pair refuses the wrapper; its classic object has no countersignature.
      assertSameAsAudit({ ...f.input(), receipts: [receipts[0]] }, { strict: true, payee: f.pairs.payee });
      // On the classic object, the payee's pair refuses it, and the receipt stays without it.
      const paired = { strict: true, payee: f.pairs.payee };
      const report = auditHybrid({ ...f.input(), receipts: [receipts[1]] }, f.config, paired);
      assert.deepEqual(refusalFindings(report)[0], {
        code: "pq-suite-mismatch",
        id: "receipts[0].counter",
        detail: "classic-hex-absent",
      });
      assert.deepEqual(report.findings.slice(1), auditClosed(f.input(), f.config).findings);
    }
  });

  it("counts an undefined counterCoseHex on the classic object as no countersignature", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const receipt = { ...f.receipt, receipt: { ...f.receipt.receipt, counterCoseHex: undefined } };
    const input = { ...f.input(), receipts: [receipt] };
    assert.equal(auditClosed(input, f.config).ok, true);
    assertSameAsAudit(input, { strict: true });
  });

  it("counts an undefined counterCoseHex on the receipt as no countersignature: the wrapper refusal stays", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), receipts: [{ ...f.receipt, counterCoseHex: undefined }] };
    const report = auditHybrid(input, f.config, { strict: true });
    assert.deepEqual(refusalFindings(report).slice(0, 1), [
      { code: "pq-suite-mismatch", id: "receipts[0]", detail: "wrapper-members" },
    ]);
    assertSameAsAudit(input, { strict: true });
  });

  for (const key of ["extract", "previousExtract", "nextExtract"]) {
    it(`counts a null ${key} member as a presented extract`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...f.input(), [key]: null };
      assertRefused(auditHybrid(input, f.config, { strict: true }), "records.rail", "strict-unpaired");
      // Under the rail's pair a null extract is not a hybrid extract: refused by name, and left out.
      const report = auditHybrid(input, f.config, { strict: true, rail: f.pairs.rail });
      assert.deepEqual(refusalFindings(report)[0], { code: "pq-suite-mismatch", id: key, detail: "wrapper-type" });
      assert.deepEqual(report.findings.slice(1), auditClosed(f.input(), f.config).findings);
    });

    it(`counts an undefined ${key} member as absent`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { ...f.input(), [key]: undefined };
      assert.equal(auditClosed(input, f.config).ok, true);
      assertSameAsAudit(input, { strict: true });
    });

    it(`counts an undefined ${key} member beside empty lists as absent: input / hybrid-evidence-empty`, () => {
      if (!requirePositiveRuntime()) return;
      assertEmptyEvidence({ ...emptyEvidence(), [key]: undefined }, { strict: true });
    });
  }

  it("counts a null manifest member as a presented manifest", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), manifest: null };
    assertRefused(auditHybrid(input, f.config, { strict: true }), "records.manifest", "strict-unpaired");
    // Under the pair, the verifier refuses it, and the classic stage does not read it.
    const report = auditHybrid(input, f.config, { strict: true, manifest: f.pairs.manifest });
    const without = auditClosed(f.input(), f.config);
    assert.deepEqual(refusalFindings(report), [
      { code: "pq-suite-mismatch", id: "manifest", detail: "wrapper-type" },
      ...refusalFindings(without),
    ]);
    assert.deepEqual(report.warnings, without.warnings);
  });

  it("counts an undefined manifest member as absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), manifest: undefined };
    assert.equal(auditClosed(input, f.config).ok, true);
    assertSameAsAudit(input, { strict: true });
  });

  it("counts an undefined manifest member beside empty lists as absent: input / hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    assertEmptyEvidence({ ...emptyEvidence(), manifest: undefined }, { strict: true });
  });

  it("counts an undefined inclusionReceipts member as absent", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), inclusionReceipts: undefined };
    assert.equal(auditClosed(input, f.config).ok, true);
    assertSameAsAudit(input, { strict: true });
  });

  it("counts an undefined inclusionReceipts member beside empty lists as absent: input / hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    assertEmptyEvidence({ ...emptyEvidence(), inclusionReceipts: undefined }, { strict: true });
  });
});

/** One string as long as the whole budget, made once. */
let budgetHex: string | undefined;
function overBudget(): string {
  budgetHex ??= "0".repeat(HYBRID_AUDIT_HEX_BUDGET);
  return budgetHex;
}

function isTooLarge(err: unknown): boolean {
  return (err as { code?: unknown }).code === "audit-too-large";
}

describe("auditHybrid: the hex budget", () => {
  function chargedInputs(f: Fixture, hex: string): Array<[string, Record<string, unknown>]> {
    const onReceipt = (member: string) => ({ ...f.input(), receipts: [{ ...f.receipt, receipt: { ...f.receipt.receipt, [member]: hex } }] });
    return [
      ["counterPqCoseHex", onReceipt("counterPqCoseHex")],
      ["holderPqCoseHex", onReceipt("holderPqCoseHex")],
      ["witnessPqCoseHex", { ...f.input(), inclusionReceipts: [{ ...f.inclusion, witnessPqCoseHex: hex }] }],
      ["extract.pqCoseHex", { ...f.input(), extract: { ...f.extract, pqCoseHex: hex } }],
      ["previousExtract.pqCoseHex", { ...f.input(), previousExtract: { ...f.extract, pqCoseHex: hex } }],
      ["nextExtract.pqCoseHex", { ...f.input(), nextExtract: { ...f.extract, pqCoseHex: hex } }],
      ["manifest.pqCoseHex", { ...f.input(), manifest: { ...f.manifest, pqCoseHex: hex } }],
    ];
  }

  it("charges each of the four PQ hex members to the budget before any verification", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const [name, input] of chargedInputs(f, overBudget())) {
      assert.throws(() => auditHybrid(input, f.config, {}), isTooLarge, name);
    }
  });

  it("charges the classic hex members the hybrid layer reads beside them, and audit(input, policy) does not", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const hex = overBudget();
    const manifest = f.manifest as unknown as Record<string, unknown> & { receipt: Record<string, unknown> };
    const inputs: Array<[string, Record<string, unknown>]> = [
      ["receipt.counterCoseHex", { ...f.input(), receipts: [{ ...f.receipt, receipt: { ...f.receipt.receipt, counterCoseHex: hex } }] }],
      ["inclusionReceipts[0].coseHex", { ...f.input(), inclusionReceipts: [{ ...f.inclusion, coseHex: hex }] }],
      ["manifest.coseHex", { ...f.input(), manifest: { ...manifest, coseHex: hex } }],
      ["manifest.receipt.coseHex", { ...f.input(), manifest: { ...manifest, receipt: { ...manifest.receipt, coseHex: hex } } }],
    ];
    for (const [name, input] of inputs) {
      assert.throws(() => auditHybrid(input, f.config, {}), isTooLarge, name);
      assert.doesNotThrow(() => auditClosed(input, f.config), name);
    }
  });

  it("keeps audit(input, policy) uncharged for the same members, as at 0.23.0", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    for (const [name, input] of chargedInputs(f, overBudget())) {
      assert.doesNotThrow(() => auditClosed(input, f.config), name);
    }
  });

  it("sums the record members with the other evidence on one budget", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const half = "0".repeat(HYBRID_AUDIT_HEX_BUDGET / 2 + 1);
    const counter = { ...f.receipt, receipt: { ...f.receipt.receipt, counterPqCoseHex: half } };
    const witnessed = { ...f.inclusion, witnessPqCoseHex: half };
    assert.doesNotThrow(() => auditHybrid({ ...f.input(), receipts: [counter] }, f.config, {}));
    assert.doesNotThrow(() => auditHybrid({ ...f.input(), inclusionReceipts: [witnessed] }, f.config, {}));
    assert.throws(
      () => auditHybrid({ ...f.input(), receipts: [counter], inclusionReceipts: [witnessed] }, f.config, {}),
      isTooLarge,
    );
  });

  it("charges the classic hex of the record types too", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const hex = overBudget();
    const inputs = [
      { ...f.input(), receipts: [{ ...f.receipt, receipt: { ...f.receipt.receipt, counterCoseHex: hex } }] },
      { ...f.input(), inclusionReceipts: [{ ...f.inclusion, coseHex: hex }] },
      { ...f.input(), manifest: { ...f.manifest, receipt: { ...f.manifest.receipt, coseHex: hex } } },
      { ...f.input(), manifest: { ...f.manifest.receipt, coseHex: hex } },
    ];
    for (const input of inputs) {
      assert.throws(() => auditHybrid(input, f.config, {}), isTooLarge);
    }
  });

  it("stops on the budget before the strict check", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { ...f.input(), extract: { ...f.extract, pqCoseHex: overBudget() } };
    assert.throws(() => auditHybrid(input, f.config, { strict: true }), isTooLarge);
  });
});

describe("auditHybrid: compatibility with audit(input, policy)", () => {
  it("gives the report of audit(input, policy) on the 204 metamorphic and repeated-record inputs with empty records", () => {
    if (!requirePositiveRuntime()) return;
    const keysOf = roles();
    const opened = openedWindow(keysOf);
    const rows = [...metamorphicCorpus(opened), ...multiplicityCases(opened)];
    assert.equal(rows.length, 204);
    let differences = 0;
    let passing = 0;
    for (const row of rows) {
      const expected = auditClosed(row.input, keysOf.policy);
      if (expected.ok) passing += 1;
      if (!isDeepStrictEqual(auditHybrid(row.input, keysOf.policy, {}), expected)) differences += 1;
    }
    assert.equal(differences, 0);
    assert.ok(passing > 0);
  });
});

describe("@cedulon/audit: the records audit names", () => {
  it("exports auditHybrid from the package entry, and keeps its reading layer off it", () => {
    assert.equal(typeof (auditPublic as Record<string, unknown>).auditHybrid, "function");
    for (const name of ["readHybridRecordOptions", "registerRecordsAudit", "prepareHybridLayer"]) {
      assert.equal(Object.hasOwn(auditPublic, name), false, name);
    }
  });

  it("gives the report of audit(input, policy) from the package entry's auditHybrid with empty records", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const entry = (auditPublic as Record<string, unknown>).auditHybrid as Audit3;
    assert.deepEqual(entry(f.input(), f.config, {}), auditClosed(f.input(), f.config));
  });

  it("declares auditHybrid and readHybridRecordOptions in the source module", () => {
    assert.equal(typeof hybridSource.auditHybrid, "function");
    assert.equal(typeof hybridSource.readHybridRecordOptions, "function");
  });

  it("exports the new type names as types only", () => {
    for (const name of ["HybridRecordsAuditInput", "HybridRecordOptions", "HybridPresentedExtract", "HybridRecordReceipt"]) {
      assert.equal(Object.hasOwn(auditPublic, name), false, name);
    }
  });

  it("keeps the 103 finding codes and finding object version 1", () => {
    assert.equal(FINDING_CODES.length, 103);
    assert.equal(FINDING_OBJECT_VERSION, 1);
    const codes = FINDING_CODES as readonly string[];
    assert.equal(codes.includes("presented-object-malformed"), true);
    for (const detail of ["strict-unpaired", "record-pairs-not-input", "hybrid-policy-invalid"]) {
      assert.equal(codes.includes(detail), false, detail);
    }
  });
});

/**
 * Type checks, compiled by `npm run build` and never called. They hold the
 * record input and options types to the shapes the hybrid records audit
 * reads, and keep `HybridAuditInput` as it was.
 */
export function recordTypeChecks(values: {
  hybrid: HybridReceipt;
  classic: SignedReceipt;
  countersigned: HybridCounterSignedReceipt;
  presentation: HybridBlindedPresentation;
  rail: HybridRailExtract;
  effect: HybridEffectExtract;
  manifest: HybridManifest;
  classicManifest: SignedManifest;
  witnessed: HybridWitnessedInclusionReceipt;
  pair: HybridPolicy;
}): void {
  const { hybrid, classic, countersigned, presentation, rail, effect, manifest, classicManifest, witnessed, pair } =
    values;
  const fromWallet: HybridBlindedPresentation = { ...presentation, receipt: { encoding: "cose", coseHex: "00" } };

  // A holder presentation, a countersigned receipt, a hybrid receipt and a
  // classic one in one receipts list, with a witnessed inclusion receipt, a
  // hybrid extract and a hybrid manifest.
  const receipts: HybridRecordReceipt[] = [hybrid, classic, countersigned, presentation, fromWallet];
  const input: HybridRecordsAuditInput = {
    receipts,
    checkpoints: [],
    inclusionReceipts: [witnessed],
    extract: rail,
    previousExtract: effect,
    nextExtract: rail,
    manifest,
  };
  const classicManifestInput: HybridRecordsAuditInput = { receipts: [], checkpoints: [], manifest: classicManifest };
  const extracts: HybridPresentedExtract[] = [rail, effect, { body: rail.body, signature: "", publicKeyPem: "" }];

  // The holder presentation still does not compile in HybridAuditInput, nor a hybrid manifest.
  // @ts-expect-error a presentation's receipt lacks claims, signature and publicKeyPem
  const notHybridInput: HybridAuditInput = { receipts: [presentation], checkpoints: [] };
  // @ts-expect-error HybridAuditInput keeps the classic manifest
  const noHybridManifest: HybridAuditInput = { receipts: [], checkpoints: [], manifest };
  // @ts-expect-error a presentation is COSE only
  const jsonPresentation: HybridRecordReceipt = { ...presentation, receipt: { encoding: "json", coseHex: "00" } };
  // The records input takes the exported decision profile itself, and no other profile.
  const withProfile: HybridRecordsAuditInput = { receipts: [], checkpoints: [], profile: DECISION_PROFILE };
  // @ts-expect-error a plain copy of the decision profile is not the exported object's type
  const plainProfile: HybridRecordsAuditInput = { receipts: [], checkpoints: [], profile: { id: "decision" } };

  const records: HybridRecordOptions = {
    rail: pair,
    effect: pair,
    manifest: pair,
    witness: pair,
    payee: pair,
    holder: true,
    strict: true,
  };
  // @ts-expect-error holder is the literal true
  const holderOne: HybridRecordOptions = { holder: 1 };
  // @ts-expect-error strict is the literal true
  const strictFalse: HybridRecordOptions = { strict: false };
  // @ts-expect-error a pair member is a HybridPolicy, not its configuration
  const configPair: HybridRecordOptions = { rail: { mode: "hybrid", issuerId: "x", receiptPairs: [], checkpointPairs: [] } };
  // @ts-expect-error the seven members only
  const unknownMember: HybridRecordOptions = { pins: [] };

  const signature: (
    input: HybridRecordsAuditInput,
    policy: HybridPolicyConfig,
    records: HybridRecordOptions,
  ) => AuditReport = hybridSource.auditHybrid;
  // The package entry exports the same typed function: the classic mode is not a HybridPolicyConfig.
  const fromEntry: typeof hybridSource.auditHybrid = auditPublic.auditHybrid;
  // @ts-expect-error the policy of auditHybrid is a HybridPolicyConfig
  const classicMode = (): AuditReport => auditPublic.auditHybrid(input, { mode: "classic" }, {});
  void [input, classicManifestInput, extracts, notHybridInput, noHybridManifest, jsonPresentation, withProfile];
  void plainProfile;
  void [records, holderOne, strictFalse, configPair, unknownMember, signature, fromEntry, classicMode];
}
