import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  CBOR_MAX_BYTES,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  cborMap,
  createHybridPolicy,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  pqProbeStatus,
  pqRuntimeAccounting,
  type CborVal,
  type HybridPolicyConfig,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import * as cosePublic from "@cedulon/cose";
import {
  FINDING_CODES,
  FINDING_OBJECT_VERSION,
  HYBRID_AUDIT_HEX_BUDGET,
  audit,
  checkHybridPresentedForm,
  checkPresentedForm,
  toFindingObject,
  type AuditInput,
  type AuditReport,
} from "@cedulon/audit";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import {
  generateReceiptKeys,
  signHybridReceipt,
  signReceipt,
  type HybridReceipt,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { prepareHybridLayer } from "../packages/audit/src/hybrid-audit.ts";
import { TEST_HASH } from "./hash-fixtures.ts";
import {
  CLASSIC_BODY_SOURCES,
  classicBodyFixture,
  type ClassicBodyCase,
  type ClassicBodyFixture,
  type ClassicBodySource,
} from "./helpers/classic-body-octets.ts";
import {
  ed25519Pair,
  goPins,
  mlDsa87Pair,
  receiptClaims,
  replaceSignature,
  requirePositiveRuntime,
  signedPq,
  PQ_RUNTIME,
} from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
function containsOverCapHex(value: unknown): boolean {
  if (typeof value === "string") return value.length > HYBRID_HEX_MAX;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some((item) => containsOverCapHex(item));
  return Object.values(value).some((item) => containsOverCapHex(item));
}

/**
 * The hybrid layer refuses the over-cap evidence object by name, and the
 * classic audit input it builds carries no over-cap evidence envelope.
 */
function assertLayerOmitsOverCap(input: unknown, config: HybridPolicyConfig, detail: string): void {
  const created = createHybridPolicy(config);
  assert.equal(created.ok, true);
  if (!created.ok) return;
  const layer = prepareHybridLayer(input, created.policy, () => {});
  assert.equal(layer.ok, true);
  if (!layer.ok) return;
  const passed = {
    receipts: layer.classic.receipts,
    checkpoints: layer.classic.checkpoints,
    anchor: layer.classic.anchorCheckpoint,
    bodies: (layer.classic.inclusionReceipts ?? []).map((rec) => rec.checkpoint),
  };
  assert.equal(containsOverCapHex(passed), false);
  assert.ok(layer.findings.some((finding) => finding.detail === detail));
}
const HYBRID_HEX_MAX = 2 * CBOR_MAX_BYTES;

/** A proxy whose handler counts every trap call of any kind. */
function countingProxy<T extends object>(target: T): { proxy: T; traps: () => number } {
  let calls = 0;
  const handler = new Proxy(
    {},
    {
      get(_handler, trap) {
        return (...args: unknown[]) => {
          calls += 1;
          return (Reflect as unknown as Record<string, (...a: unknown[]) => unknown>)[String(trap)]!(...args);
        };
      },
    },
  ) as ProxyHandler<T>;
  return { proxy: new Proxy(target, handler), traps: () => calls };
}

function assertNotData(report: AuditReport): void {
  assert.deepEqual(
    report.findings.map((finding) => [finding.code, finding.id, finding.detail]),
    [["presented-object-malformed", "input", "not-data"]],
  );
}
const auditClosed = audit as (input: unknown, policy?: unknown) => AuditReport;
const CLASSIC_SIGNATURE = new Set([
  "receipt-chain-break",
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "issuer-key-mismatch",
]);

type Pair = { publicKeyPem: string; privateKeyPem: string };
type Roles = {
  receiptEd: Pair;
  receiptPq: Pair;
  checkpointEd: Pair;
  checkpointPq: Pair;
  policy: HybridPolicyConfig;
};

function pin(ed: string, pq: string) {
  return { ed25519Spki: ed, mlDsa87Spki: pq };
}

function goPolicy(): HybridPolicyConfig {
  const pins = goPins();
  const pair = pin(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem);
  return { mode: "hybrid", issuerId: "go", receiptPairs: [pair], checkpointPairs: [pair] };
}

function emptyBundle(): AuditInput {
  return { receipts: [], checkpoints: [] };
}

function classicReceipt(keys = generateReceiptKeys()): SignedReceipt {
  return signReceipt(
    {
      payer: "payer",
      payee: "payee",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "form-ref",
      timestampMs: 1_700_000_000_000,
      nonce: "form-nonce-00001",
      prevReceiptHash: null,
      outcome: "settled",
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function roles(): Roles {
  const receiptEd = ed25519Pair();
  const receiptPq = mlDsa87Pair();
  const checkpointEd = ed25519Pair();
  const checkpointPq = mlDsa87Pair();
  return {
    receiptEd,
    receiptPq,
    checkpointEd,
    checkpointPq,
    policy: {
      mode: "hybrid",
      issuerId: "issuer-b",
      receiptPairs: [pin(receiptEd.publicKeyPem, receiptPq.publicKeyPem)],
      checkpointPairs: [pin(checkpointEd.publicKeyPem, checkpointPq.publicKeyPem)],
    },
  };
}

function signers(ed: Pair, pq: Pair): { classic: Signer; pq: PqSigner } {
  return {
    classic: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  };
}

function flipLastNibble(hex: string): string {
  const last = hex[hex.length - 1] ?? "0";
  return hex.slice(0, -1) + (last === "a" ? "b" : "a");
}

function openedWindow(keys: Roles, claimsOver: Partial<SpendReceiptClaims> = {}) {
  const ts = 1_700_000_000_000;
  const start = ts;
  const end = ts + 60_000;
  const claims = receiptClaims({
    timestampMs: ts,
    prevReceiptHash: null,
    amount: "1",
    currency: "USD",
    outcome: "settled",
    ...claimsOver,
  });
  const receiptKeys = signers(keys.receiptEd, keys.receiptPq);
  const checkpointKeys = signers(keys.checkpointEd, keys.checkpointPq);
  const receipt = signHybridReceipt(claims, receiptKeys.classic, receiptKeys.pq);
  const ref = claims.x402PaymentRef;
  if (ref === null) {
    throw new Error("ref");
  }
  const anchor = signHybridCheckpoint(
    buildCheckpointClaims(0, [], start - 60_000, start, null),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [receipt.receipt], start, end, checkpointHash(anchor.checkpoint)),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  return {
    keys,
    claims,
    receipt,
    anchor,
    checkpoint,
    start,
    end,
    checkpointKeys,
    settlement: { ref, amount: "1", currency: "USD", timestampMs: ts },
  };
}

function resignBroken(
  classicHex: string,
  pq: PqSigner,
  contentType: string,
): { coseHex: string; pqCoseHex: string } {
  const broken = replaceSignature(hexToBytes(classicHex), new Uint8Array(64).fill(1));
  const pqBytes = signedPq({
    payload: decodeCoseSign1(broken).payload,
    pq,
    classicBytes: broken,
    contentType,
  });
  return { coseHex: Buffer.from(broken).toString("hex"), pqCoseHex: Buffer.from(pqBytes).toString("hex") };
}

function codesOf(report: AuditReport): string[] {
  return report.findings.map((finding) => finding.code);
}

/** The 58 classic codes: the 57 of 9721373 and duplicate-nonce from core-07, in order. */
const CLASSIC_FINDING_CODES = [
  "settlement-without-receipt",
  "receipt-without-settlement",
  "receipt-chain-break",
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "duplicate-ref",
  "duplicate-nonce",
  "settlement-mismatch",
  "equivocation",
  "window-coverage",
  "settled-without-ref",
  "unauthenticated-extract",
  "unauthenticated-issuer",
  "unauthenticated-witness",
  "unauthenticated-countersigner",
  "unauthenticated-manifest",
  "countersign-missing",
  "witness-entry-unattributable",
  "issuer-key-mismatch",
  "countersign-key-mismatch",
  "extract-key-mismatch",
  "manifest-key-mismatch",
  "manifest-body-mismatch",
  "manifest-covers-no-receipt",
  "manifest-terms-mismatch",
  "extract-scope-mismatch",
  "extract-settlement-mismatch",
  "settlement-comparison-skipped",
  "trust-key-unreadable",
  "unstated-audit-window",
  "unstated-audit-scope",
  "malformed-amount",
  "malformed-policy-hash",
  "malformed-request-hash",
  "malformed-acceptance-criteria-hash",
  "malformed-manifest-hash",
  "malformed-receipt-hash",
  "malformed-prev-receipt-hash",
  "malformed-chain-head-hash",
  "malformed-prev-checkpoint-hash",
  "malformed-ap-two-mandate-hash",
  "countersign-bad",
  "checkpoint-not-anchored",
  "checkpoint-withheld",
  "checkpoint-totals-redacted",
  "carried-key-mismatch",
  "boundary-deferred",
  "beneficiary-mismatch",
  "counterparty-unbound",
  "delivery-mismatch",
  "witness-inclusion-invalid",
  "witness-inclusion-not-exercised",
  "decision-without-effect",
  "effect-without-decision",
  "effect-against-refusal",
  "effect-mismatch",
  "effect-class-mismatch",
  "presented-object-malformed",
] as const;

function formPqHex(contentType: string, alg: number = COSE_ALG_ML_DSA_87, pair = true): string {
  const entries: Array<[CborVal, CborVal]> = [
    [COSE_HDR_ALG, alg],
    [COSE_HDR_CONTENT_TYPE, contentType],
    [COSE_HDR_KID, new Uint8Array(8)],
  ];
  if (pair) entries.push(["cedulon-pair", [1, [-19, -50], new Uint8Array(48)]]);
  const header = encodeCbor(cborMap(entries));
  return Buffer.from(
    encodeCoseSign1({
      protectedHeader: header,
      unprotected: {},
      payload: encodeCbor(cborMap([])),
      signature: new Uint8Array(8),
    }),
  ).toString("hex");
}

function reportShape(report: AuditReport) {
  return {
    ok: report.ok,
    guarantee: report.guarantee,
    summary: report.summary,
    findings: report.findings,
    warnings: report.warnings,
    counts: report.counts,
    scope: report.scope,
  };
}

function sameShape(a: AuditReport, b: AuditReport): boolean {
  return JSON.stringify(reportShape(a)) === JSON.stringify(reportShape(b));
}

function briefReport(report: AuditReport) {
  return {
    ok: report.ok,
    guarantee: report.guarantee,
    summary: report.summary,
    findings: report.findings.map((finding) => [finding.code, finding.id, finding.detail]),
    warnings: report.warnings.map((finding) => [finding.code, finding.id, finding.detail]),
    counts: report.counts,
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Ed25519 halves of the pinned pairs. Classic has no hybrid policy object. */
function classicPins(policy: HybridPolicyConfig): string[] {
  const pins: string[] = [];
  const seen = new Set<string>();
  for (const pair of [...policy.receiptPairs, ...policy.checkpointPairs]) {
    if (seen.has(pair.ed25519Spki)) continue;
    seen.add(pair.ed25519Spki);
    pins.push(pair.ed25519Spki);
  }
  return pins;
}

function stripToClassic(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => stripToClassic(item));
  if (!isPlainRecord(value)) return value;
  if (value.hybrid === 1 && isPlainRecord(value.receipt)) return stripToClassic(value.receipt);
  if (value.hybrid === 1 && isPlainRecord(value.checkpoint)) return stripToClassic(value.checkpoint);
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    Object.defineProperty(out, key, {
      value: stripToClassic(value[key]),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

/** Classic audit of the same evidence, pinned to the Ed25519 halves. */
function classicOf(input: unknown, policy: HybridPolicyConfig): AuditReport {
  const stripped = stripToClassic(input);
  if (!isPlainRecord(stripped)) throw new Error("classic input");
  return audit({
    ...(stripped as AuditInput),
    issuerTrust: { publicKeyPem: classicPins(policy) },
  });
}

/**
 * Unwrap hybrid wrappers by reference. A null-prototype claims object stays
 * that object. `stripToClassic` builds a fresh `{}` and would hide that.
 */
function unwrapForClassic(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => unwrapForClassic(item));
  if (value === null || typeof value !== "object") return value;
  const rec = value as Record<string, unknown>;
  if (
    rec.hybrid === 1 &&
    rec.receipt !== null &&
    typeof rec.receipt === "object" &&
    !Array.isArray(rec.receipt)
  ) {
    return rec.receipt;
  }
  if (
    rec.hybrid === 1 &&
    rec.checkpoint !== null &&
    typeof rec.checkpoint === "object" &&
    !Array.isArray(rec.checkpoint)
  ) {
    return rec.checkpoint;
  }
  let changed = false;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(rec)) {
    const child = unwrapForClassic(rec[key]);
    if (child !== rec[key]) changed = true;
    Object.defineProperty(out, key, { value: child, enumerable: true, writable: true, configurable: true });
  }
  if (!changed) return value;
  const proto = Object.getPrototypeOf(rec);
  if (proto === Object.prototype) return out;
  const kept = Object.create(proto) as Record<string, unknown>;
  for (const key of Object.keys(out)) {
    const desc = Object.getOwnPropertyDescriptor(out, key);
    if (desc) Object.defineProperty(kept, key, desc);
  }
  return kept;
}

function classicPreserved(input: unknown, policy: HybridPolicyConfig): AuditReport {
  const stripped = unwrapForClassic(input);
  if (!isPlainRecord(stripped)) throw new Error("classic input");
  return audit({
    ...(stripped as AuditInput),
    issuerTrust: { publicKeyPem: classicPins(policy) },
  });
}

const METAMORPHIC_SEED = 20261204;

function rngOf(n: number): () => number {
  let state = (METAMORPHIC_SEED + n) >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

function orderItems<T>(items: T[], rng: () => number): T[] {
  const out = items.slice();
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const swap = out[i]!;
    out[i] = out[j]!;
    out[j] = swap;
  }
  return out;
}

type CorpusRow = { kind: string; input: Record<string, unknown> };

function metamorphicCorpus(opened: ReturnType<typeof openedWindow>): CorpusRow[] {
  const witness = ed25519Pair();
  const log = new MemoryTransparencyService(witness);
  const keys = opened.checkpointKeys;
  const prev = checkpointHash(opened.anchor.checkpoint);
  const epoch1a = signHybridCheckpoint(buildCheckpointClaims(1, [], opened.start, opened.end, prev), keys.classic, keys.pq);
  const epoch1b = signHybridCheckpoint(
    buildCheckpointClaims(1, [], opened.start, opened.end + 1, prev),
    keys.classic,
    keys.pq,
  );
  const epoch2a = signHybridCheckpoint(
    buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1a.checkpoint)),
    keys.classic,
    keys.pq,
  );
  const epoch2b = signHybridCheckpoint(
    buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1b.checkpoint)),
    keys.classic,
    keys.pq,
  );
  const inc = (checkpoint: HybridCheckpoint) => ({
    ...anchorCheckpoint(log, checkpoint.checkpoint),
    checkpoint,
  });
  const inclusions = {
    window: inc(opened.checkpoint),
    anchor: inc(opened.anchor),
    epoch1a: inc(epoch1a),
    epoch1b: inc(epoch1b),
    epoch2a: inc(epoch2a),
    epoch2b: inc(epoch2b),
  };
  const witnessTrust = { publicKeyPem: witness.publicKeyPem };
  const kinds = ["valid", "withheld", "equivocating", "mixed"] as const;
  const inputs: CorpusRow[] = [];
  for (let n = 0; n < 200; n += 1) {
    const rng = rngOf(n);
    const kind = kinds[n % 4]!;
    if (kind === "valid") {
      const listed = n % 8 === 0;
      inputs.push({
        kind,
        input: {
          receipts: [opened.receipt],
          checkpoints: listed ? orderItems([opened.anchor, opened.checkpoint], rng) : [opened.checkpoint],
          settlements: [opened.settlement],
          inclusionReceipts: orderItems([inclusions.anchor, inclusions.window], rng),
          witnessTrust,
          ...(listed ? {} : { anchorCheckpoint: opened.anchor }),
        },
      });
    } else if (kind === "withheld") {
      inputs.push({
        kind,
        input: {
          receipts: [],
          checkpoints: [],
          inclusionReceipts: orderItems([inclusions.window, inclusions.epoch2a], rng),
          witnessTrust,
        },
      });
    } else if (kind === "equivocating") {
      inputs.push({
        kind,
        input: {
          receipts: [],
          checkpoints: [],
          inclusionReceipts: orderItems(
            [inclusions.epoch1a, inclusions.epoch1b, inclusions.epoch2a, inclusions.epoch2b],
            rng,
          ),
          witnessTrust,
        },
      });
    } else {
      inputs.push({
        kind,
        input: {
          receipts: [opened.receipt],
          checkpoints: [opened.checkpoint],
          settlements: [opened.settlement],
          anchorCheckpoint: opened.anchor,
          inclusionReceipts: orderItems(
            [inclusions.window, inclusions.epoch1a, inclusions.epoch1b, inclusions.epoch2a],
            rng,
          ),
          witnessTrust,
        },
      });
    }
  }
  return inputs;
}

function multiplicityCases(opened: ReturnType<typeof openedWindow>): CorpusRow[] {
  const { receipt, checkpoint, anchor, settlement } = opened;
  return [
    {
      kind: "duplicated-settlement",
      input: {
        receipts: [receipt],
        checkpoints: [checkpoint],
        anchorCheckpoint: anchor,
        settlements: [settlement, structuredClone(settlement)],
      },
    },
    {
      kind: "duplicated-receipt",
      input: {
        receipts: [receipt, structuredClone(receipt)],
        checkpoints: [checkpoint],
        anchorCheckpoint: anchor,
        settlements: [settlement],
      },
    },
    {
      kind: "duplicated-checkpoint",
      input: {
        receipts: [receipt],
        checkpoints: [checkpoint, structuredClone(checkpoint)],
        anchorCheckpoint: anchor,
        settlements: [settlement],
      },
    },
    {
      kind: "duplicated-anchor",
      input: {
        receipts: [],
        checkpoints: [anchor, structuredClone(anchor)],
      },
    },
  ];
}

function shuffleValue(value: unknown, rng: () => number): unknown {
  if (Array.isArray(value)) {
    const items = value.map((item) => shuffleValue(item, rng));
    const shuffled = orderItems(items, rng);
    if (shuffled.length > 1 && shuffled.every((item, index) => item === items[index])) {
      const swap = shuffled[0];
      shuffled[0] = shuffled[shuffled.length - 1]!;
      shuffled[shuffled.length - 1] = swap;
    }
    return shuffled;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) out[key] = shuffleValue((value as Record<string, unknown>)[key], rng);
    return out;
  }
  return value;
}

function duplicateRecords(value: unknown): unknown {
  if (Array.isArray(value)) {
    const copied = value.map((item) => duplicateRecords(item));
    const extra = copied
      .filter((item) => item !== null && typeof item === "object")
      .map((item) => structuredClone(item));
    return copied.concat(extra);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) out[key] = duplicateRecords((value as Record<string, unknown>)[key]);
    return out;
  }
  return value;
}

function plainRecords(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => plainRecords(item));
  if (value !== null && typeof value === "object") {
    const out = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(value)) out[key] = plainRecords((value as Record<string, unknown>)[key]);
    return out;
  }
  return value;
}

/** `packages/audit/src` at 9721373, stored as `.ts.txt` so the suite does not read a git object. */
function stageBaseline(dest: string, dir = join(root, "tests", "fixtures", "audit-9721373")): void {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      stageBaseline(join(dest, name), path);
      continue;
    }
    if (!name.endsWith(".ts.txt")) continue;
    const out = join(dest, name.slice(0, -".txt".length));
    mkdirSync(dirname(out), { recursive: true });
    copyFileSync(path, out);
  }
}

describe("hybrid presented form", () => {
  it("reads both wrappers and an anchor without a probe or a pin", () => {
    assert.equal(pqProbeStatus().verify, "untried");
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const anchor = signCheckpoint(
      buildCheckpointClaims(0, [], 1_699_999_940_000, 1_700_000_000_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const before = pqRuntimeAccounting();
    const problems = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT) }],
      checkpoints: [{ hybrid: 1, checkpoint, pqCoseHex: formPqHex(CTY_CHECKPOINT) }],
      anchorCheckpoint: { hybrid: 1, checkpoint: anchor, pqCoseHex: formPqHex(CTY_CHECKPOINT) },
    });
    assert.deepEqual(problems, []);
    assert.equal(pqProbeStatus().verify, "untried");
    assert.deepEqual(pqRuntimeAccounting(), before);
  });

  it("names missing and unknown wrapper members", () => {
    const missing = checkHybridPresentedForm({ receipts: [{}], checkpoints: [] });
    for (const member of ["hybrid", "receipt", "pqCoseHex"]) {
      assert.ok(missing.some((problem) => problem.member === member && problem.problem === "missing-member"));
    }
    const receipt = classicReceipt();
    const unknown = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex, extra: true }],
      checkpoints: [],
    });
    assert.ok(unknown.some((problem) => problem.member === "extra" && problem.problem === "unlisted-member"));
  });

  it("rejects a bad version and a nested object of the other role", () => {
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const version = checkHybridPresentedForm({
      receipts: [{ hybrid: 2, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(version.some((problem) => problem.member === "hybrid" && problem.problem === "bad-version"));
    const checkpointInReceipt = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: checkpoint, pqCoseHex: checkpoint.coseHex }],
      checkpoints: [],
    });
    assert.ok(
      checkpointInReceipt.some((problem) => problem.member === "signature" && problem.problem === "missing-member"),
    );
    const receiptInCheckpoint = checkHybridPresentedForm({
      receipts: [],
      checkpoints: [{ hybrid: 1, checkpoint: receipt, pqCoseHex: receipt.coseHex }],
    });
    assert.ok(
      receiptInCheckpoint.some((problem) => problem.member === "signature" && problem.problem === "unlisted-member"),
    );
  });

  it("rejects uppercase, odd, and empty PQ hex before a decode", () => {
    const receipt = classicReceipt();
    for (const pqCoseHex of ["AA", "abc", ""]) {
      const problems = checkHybridPresentedForm({
        receipts: [{ hybrid: 1, receipt, pqCoseHex }],
        checkpoints: [],
      });
      assert.ok(problems.some((problem) => problem.member === "pqCoseHex" && problem.problem === "not-lowercase-hex"));
    }
  });

  it("caps PQ hex before a scan and leaves the probe untried", () => {
    const before = pqProbeStatus();
    const accounting = pqRuntimeAccounting();
    const problems = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: { coseHex: "aa" }, pqCoseHex: "a".repeat(HYBRID_HEX_MAX + 1) }],
      checkpoints: [],
    });
    assert.ok(problems.some((problem) => problem.member === "pqCoseHex" && problem.problem === "hex-too-long"));
    assert.deepEqual(pqProbeStatus(), before);
    assert.deepEqual(pqRuntimeAccounting(), accounting);
  });

  it("still compares the classic signature copy, and the classic checker still refuses a wrapper", () => {
    const receipt = classicReceipt();
    const mismatch = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt: { ...receipt, signature: "AAAA" }, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(mismatch.some((problem) => problem.member === "signature" && problem.problem === "signature-mismatch"));
    const classic = checkPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(classic.some((problem) => problem.problem === "unlisted-member"));
  });

  it("reads own wrapper properties only", () => {
    const receipt = classicReceipt();
    const wrapper = { hybrid: 1 as const, receipt, pqCoseHex: formPqHex(CTY_RECEIPT) };
    const inherited = checkHybridPresentedForm({ receipts: [Object.create(wrapper)], checkpoints: [] });
    assert.ok(inherited.some((problem) => problem.problem === "missing-member"));
    const nested = checkHybridPresentedForm({
      receipts: [{ ...wrapper, receipt: Object.create(receipt) }],
      checkpoints: [],
    });
    for (const member of ["claims", "signature", "publicKeyPem", "encoding"]) {
      assert.ok(nested.some((problem) => problem.member === member && problem.problem === "missing-member"));
    }
  });

  it("refuses a pqCoseHex whose algorithm is not -50 or that lacks cedulon-pair", () => {
    const receipt = classicReceipt();
    const classic = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: receipt.coseHex }],
      checkpoints: [],
    });
    assert.ok(classic.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pq-alg"));
    assert.ok(classic.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pair-missing"));
    const wrongAlg = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT, -19, true) }],
      checkpoints: [],
    });
    assert.ok(wrongAlg.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pq-alg"));
    assert.equal(wrongAlg.some((problem) => problem.problem === "pair-missing"), false);
    const noPair = checkHybridPresentedForm({
      receipts: [{ hybrid: 1, receipt, pqCoseHex: formPqHex(CTY_RECEIPT, COSE_ALG_ML_DSA_87, false) }],
      checkpoints: [],
    });
    assert.ok(noPair.some((problem) => problem.member === "pqCoseHex" && problem.problem === "pair-missing"));
    assert.equal(noPair.some((problem) => problem.problem === "pq-alg"), false);
  });
});

describe("hybrid policy precedence", () => {
  it("decides mode and issuer id before pins, and does not probe", () => {
    const before = pqRuntimeAccounting().verifyProbeAttempts;
    const mode = auditClosed(emptyBundle(), {
      mode: "pq-only",
      issuerId: "issuer",
      receiptPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
      checkpointPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
    });
    assert.deepEqual(codesOf(mode), ["presented-object-malformed"]);
    assert.equal(mode.findings[0]?.detail, "hybrid-policy-invalid");
    const issuer = auditClosed(emptyBundle(), {
      mode: "hybrid",
      issuerId: "",
      receiptPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
      checkpointPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }],
    });
    assert.equal(issuer.findings[0]?.detail, "hybrid-policy-invalid");
    assert.equal(pqRuntimeAccounting().verifyProbeAttempts, before);
  });

  it("refuses a missing or unreadable pin before the probe, including on a runtime without ML-DSA", () => {
    const before = pqRuntimeAccounting().verifyProbeAttempts;
    const missing = auditClosed(emptyBundle(), { mode: "hybrid", issuerId: "issuer" });
    assert.deepEqual(codesOf(missing), ["trust-key-unreadable"]);
    assert.equal(missing.findings[0]?.detail, "hybrid-pin-invalid");
    const garbage = auditClosed(emptyBundle(), {
      mode: "hybrid",
      issuerId: "issuer",
      receiptPairs: [{ ed25519Spki: "not-a-key", mlDsa87Spki: "not-a-key" }],
      checkpointPairs: [{ ed25519Spki: "not-a-key", mlDsa87Spki: "not-a-key" }],
    });
    assert.equal(garbage.findings[0]?.detail, "hybrid-pin-invalid");
    assert.notEqual(garbage.findings[0]?.code, "pq-unsupported-runtime");
    assert.equal(pqRuntimeAccounting().verifyProbeAttempts, before);
  });

  it("treats an inexact classic policy as closed, and an exact one as the one-argument audit", () => {
    const one = audit(emptyBundle());
    const exact = audit(emptyBundle(), { mode: "classic" });
    assert.deepEqual(exact, one);
    assert.equal(one.ok, true);
    assert.equal(one.findings.length, 0);
    const extra = auditClosed(emptyBundle(), { mode: "classic", extra: 1 });
    assert.equal(extra.ok, false);
    assert.deepEqual(codesOf(extra), ["presented-object-malformed"]);
    assert.equal(extra.findings[0]?.detail, "hybrid-policy-invalid");
    const explicit = auditClosed(emptyBundle(), undefined);
    assert.equal(explicit.ok, false);
    assert.deepEqual(codesOf(explicit), ["presented-object-malformed"]);
    assert.equal(explicit.findings[0]?.id, "policy");
    assert.equal(explicit.findings[0]?.detail, "hybrid-policy-invalid");
    assert.notDeepEqual(explicit, one);
    const throwing = new Proxy(
      {},
      {
        get() {
          throw new Error("policy-get");
        },
        getOwnPropertyDescriptor() {
          throw new Error("policy-descriptor");
        },
        ownKeys() {
          throw new Error("policy-keys");
        },
      },
    );
    let threw = false;
    let trapped: ReturnType<typeof auditClosed> | undefined;
    try {
      trapped = audit(emptyBundle(), throwing as never);
    } catch {
      threw = true;
    }
    assert.equal(threw, false);
    assert.equal(trapped?.ok, false);
    assert.equal(trapped?.findings[0]?.code, "presented-object-malformed");
    assert.notDeepEqual(extra, one);
    const inheritedMode = Object.assign(Object.create({ mode: "classic" }), { extra: true });
    const inheritedExtra = Object.assign(Object.create({ extra: true }), { mode: "classic" });
    for (const policy of [inheritedMode, inheritedExtra]) {
      const report = auditClosed(emptyBundle(), policy);
      assert.equal(report.ok, false);
      assert.deepEqual(codesOf(report), ["presented-object-malformed"]);
      assert.equal(report.findings[0]?.detail, "hybrid-policy-invalid");
    }
  });

  it("lets the runtime precede issuerTrust, profile, and empty evidence", () => {
    const policy = goPolicy();
    const withTrust = { ...emptyBundle(), issuerTrust: { publicKeyPem: "not-a-key" }, profile: { id: "spend" } };
    if (!PQ_RUNTIME) {
      const report = auditClosed(withTrust, policy);
      assert.deepEqual(codesOf(report), ["pq-unsupported-runtime"]);
      assert.equal(report.findings[0]?.id, "runtime");
      assert.equal(report.findings[0]?.detail, "pq-unsupported-runtime");
      assert.equal(report.guarantee, "conditional");
      return;
    }
    const empty = auditClosed(emptyBundle(), policy);
    assert.equal(empty.findings[0]?.detail, "hybrid-evidence-empty");
    const trust = auditClosed({ ...emptyBundle(), issuerTrust: { publicKeyPem: "not-a-key" } }, policy);
    assert.equal(trust.findings[0]?.detail, "hybrid-issuer-trust");
    assert.equal(trust.findings[0]?.id, "issuerTrust");
    const profile = auditClosed({ ...emptyBundle(), profile: { id: "spend" } }, policy);
    assert.equal(profile.findings[0]?.detail, "hybrid-profile");
    const both = auditClosed(withTrust, policy);
    assert.deepEqual(both.findings.map((finding) => finding.detail), ["hybrid-issuer-trust"]);
    const settlementsOnly = auditClosed(
      { ...emptyBundle(), settlements: [{ ref: "row", amount: "1", currency: "USD", timestampMs: 1 }] },
      policy,
    );
    assert.deepEqual(settlementsOnly.findings.map((finding) => finding.detail), ["hybrid-evidence-empty"]);
  });
});

describe("classic mode leaves PQ codes off the report", () => {
  it("audits the inner object and ignores a wrapper the caller did not submit", () => {
    const keys = generateReceiptKeys();
    const receipt = classicReceipt(keys);
    const checkpoint = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_000_060_000, null),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const unused: HybridReceipt = { hybrid: 1, receipt, pqCoseHex: "ZZ" };
    void unused;
    const input = { receipts: [receipt], checkpoints: [checkpoint] };
    const one = audit(input);
    const classic = audit(input, { mode: "classic" });
    assert.deepEqual(classic, one);
    assert.equal(one.findings.some((finding) => finding.code === "presented-object-malformed"), false);
    assert.equal(one.findings.some((finding) => finding.code === "receipt-without-settlement"), true);
    assert.equal(one.warnings.some((finding) => finding.code === "unauthenticated-issuer"), true);
    assert.equal(one.counts.receipts.submitted, 1);
    assert.equal(one.counts.receipts.covering, 1);
    assert.equal(codesOf(one).some((code) => code.startsWith("pq-")), false);
  });
});

describe("hybrid audit evidence", () => {
  it("accepts a window whose receipt and checkpoint pins differ", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: opened.start,
        windowEndMs: opened.end,
        settlements: [{ ...opened.settlement, beneficiary: opened.claims.payee }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        anchorCheckpoint: opened.anchor,
        extract,
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct",
          railId: "rail",
          windowStartMs: opened.start,
          windowEndMs: opened.end,
        },
      },
      opened.keys.policy,
    );
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.guarantee, "unconditional", JSON.stringify(report.warnings));
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 1);
    assert.equal(report.counts.receipts.covering, 1);
    assert.equal(report.counts.receipts.inScope, 1);
    assert.equal(report.counts.receipts.settled, 1);
    assert.equal(report.counts.receipts.matched, 1);
    assert.equal(report.counts.settlements.rows, 1);
    assert.equal(report.counts.settlements.matched, 1);
    assert.ok(report.counts.receipts.attested <= report.counts.receipts.covering);
    assert.ok(report.counts.receipts.covering <= report.counts.receipts.submitted);
    assert.equal(codesOf(report).some((code) => code.startsWith("pq-")), false);
    assert.equal(report.findings.some((finding) => finding.detail.includes("broken-link")), false);
  });

  it("drops a stripped receipt from coverage without a second signature finding", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const report = audit(
      { receipts: [opened.receipt.receipt], checkpoints: [], settlements: [opened.settlement] },
      opened.keys.policy,
    );
    assert.equal(report.findings.some((finding) => finding.code === "pq-signature-missing" && finding.id === "receipts[0]" && finding.detail === "legacy-object"), true);
    assert.equal(report.findings.some((finding) => finding.code === "settlement-without-receipt"), true);
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 0);
    assert.equal(report.findings.some((finding) => CLASSIC_SIGNATURE.has(finding.code)), false);
  });

  it("names a corrupt PQ signature, a foreign pair, and a cross-role pair", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const corrupt = audit(
      {
        receipts: [{ ...opened.receipt, pqCoseHex: flipLastNibble(opened.receipt.pqCoseHex) }],
        checkpoints: [],
        settlements: [opened.settlement],
      },
      opened.keys.policy,
    );
    assert.equal(corrupt.findings.some((finding) => finding.code === "pq-signature-bad" && finding.id === "receipts[0]"), true);
    assert.equal(corrupt.counts.receipts.covering, 0);

    const foreignKeys = roles();
    const foreign = openedWindow(foreignKeys);
    const refused = audit(
      { receipts: [foreign.receipt], checkpoints: [], settlements: [foreign.settlement] },
      opened.keys.policy,
    );
    assert.equal(refused.findings.some((finding) => finding.code === "issuer-key-mismatch" && finding.detail === "kid"), true);
    assert.equal(refused.counts.receipts.covering, 0);
    assert.equal(refused.findings.some((finding) => finding.code === "settlement-without-receipt"), true);

    const crossed = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, null),
      signers(opened.keys.receiptEd, opened.keys.receiptPq).classic,
      signers(opened.keys.receiptEd, opened.keys.receiptPq).pq,
    );
    const mispaired = audit(
      { receipts: [opened.receipt], checkpoints: [crossed], settlements: [opened.settlement] },
      opened.keys.policy,
    );
    assert.equal(
      mispaired.findings.some((finding) => finding.id === "checkpoints[0]" && finding.code === "issuer-key-mismatch" && finding.detail === "kid"),
      true,
    );
    assert.equal(mispaired.counts.receipts.attested, 1);
    assert.equal(mispaired.findings.some((finding) => finding.code === "checkpoint-total-mismatch"), false);
  });

  it("leaves a classic signature failure to the classic audit", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const receiptHex = opened.receipt.receipt.coseHex;
    const checkpointHex = opened.checkpoint.checkpoint.coseHex;
    if (receiptHex === undefined || checkpointHex === undefined) {
      assert.fail("cose");
    }
    // A valid PQ half over classic bytes whose Ed25519 signature is broken:
    // the PQ half is accepted, and the classic audit judges the classic half.
    const brokenReceipt = resignBroken(receiptHex, signers(opened.keys.receiptEd, opened.keys.receiptPq).pq, CTY_RECEIPT);
    const receiptInput = {
      receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, coseHex: brokenReceipt.coseHex }, pqCoseHex: brokenReceipt.pqCoseHex }],
      checkpoints: [],
    };
    const receiptReport = audit(receiptInput, opened.keys.policy);
    assert.equal(receiptReport.ok, false);
    assert.equal(receiptReport.findings.some((finding) => finding.code.startsWith("pq-")), false);
    assert.ok(receiptReport.findings.some((finding) => finding.code === "receipt-chain-break"));
    assert.equal(sameShape(receiptReport, classicPreserved(receiptInput, opened.keys.policy)), true);

    const brokenCheckpoint = resignBroken(checkpointHex, opened.checkpointKeys.pq, CTY_CHECKPOINT);
    const checkpointInput = {
      receipts: [],
      checkpoints: [{
        ...opened.checkpoint,
        checkpoint: { ...opened.checkpoint.checkpoint, coseHex: brokenCheckpoint.coseHex },
        pqCoseHex: brokenCheckpoint.pqCoseHex,
      }],
    };
    const checkpointReport = audit(checkpointInput, opened.keys.policy);
    assert.equal(checkpointReport.ok, false);
    assert.equal(checkpointReport.findings.some((finding) => finding.code.startsWith("pq-")), false);
    assert.equal(sameShape(checkpointReport, classicPreserved(checkpointInput, opened.keys.policy)), true);
  });

  it("keeps a failed checkpoint out of totals and equivocation", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const bogus = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    assert.equal(bogus.checkpoint.claims.epoch, opened.checkpoint.checkpoint.claims.epoch);
    assert.notEqual(checkpointHash(bogus.checkpoint), checkpointHash(opened.checkpoint.checkpoint));
    const failed: HybridCheckpoint = { ...bogus, pqCoseHex: flipLastNibble(bogus.pqCoseHex) };
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint, failed],
        anchorCheckpoint: opened.anchor,
        settlements: [opened.settlement],
      },
      opened.keys.policy,
    );
    assert.equal(report.findings.some((finding) => finding.id === "checkpoints[1]" && finding.code === "pq-signature-bad"), true);
    assert.equal(report.findings.some((finding) => finding.code === "checkpoint-total-mismatch"), false);
    assert.equal(report.findings.some((finding) => finding.code === "equivocation"), false);
    assert.equal(report.counts.receipts.matched, 1);
  });

  it("does not install previous-hash expectations from a classic anchor", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const planted = signHybridCheckpoint(
      buildCheckpointClaims(0, [opened.receipt.receipt], opened.start - 60_000, opened.start, null),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    const linked = signHybridCheckpoint(
      buildCheckpointClaims(1, [opened.receipt.receipt], opened.start, opened.end, checkpointHash(planted.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    assert.equal(linked.checkpoint.claims.prevCheckpointHash, checkpointHash(planted.checkpoint));
    assert.notEqual(planted.checkpoint.claims.chainHeadHash, null);
    const classic = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [linked],
        settlements: [opened.settlement],
        anchorCheckpoint: planted.checkpoint,
      },
      opened.keys.policy,
    );
    assert.deepEqual(
      classic.findings.filter((finding) => finding.id === "anchor").map((finding) => [finding.code, finding.detail]),
      [["pq-signature-missing", "legacy-object"]],
    );
    assert.equal(classic.findings.some((finding) => finding.code === "receipt-chain-break"), false);
    assert.equal(classic.findings.some((finding) => finding.detail.includes("broken-link")), true);
    const hybrid = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        settlements: [opened.settlement],
        anchorCheckpoint: opened.anchor,
      },
      opened.keys.policy,
    );
    assert.equal(hybrid.ok, true, JSON.stringify(hybrid.findings));
    assert.equal(hybrid.findings.some((finding) => finding.detail.includes("broken-link")), false);
  });

  it("attributes a witness body only when the pair verdict succeeds", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const hiddenClaims = buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(opened.checkpoint.checkpoint));
    const hiddenHybrid = signHybridCheckpoint(hiddenClaims, opened.checkpointKeys.classic, opened.checkpointKeys.pq);
    const hiddenClassic = signCheckpoint(hiddenClaims, opened.checkpointKeys.classic);
    const hiddenInc = anchorCheckpoint(log, hiddenClassic);
    const witnessTrust = { publicKeyPem: witness.publicKeyPem };
    const base = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
      witnessTrust,
    };

    const quiet = audit(
      { ...base, inclusionReceipts: [{ ...anchored, checkpoint: opened.checkpoint.checkpoint }] },
      opened.keys.policy,
    );
    assert.equal(quiet.findings.some((finding) => finding.code.startsWith("pq-")), false);
    assert.equal(quiet.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
    assert.equal(quiet.warnings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(quiet.counts.receipts.matched, 1);

    const classicHidden = audit(
      { ...base, inclusionReceipts: [anchored, hiddenInc] },
      opened.keys.policy,
    );
    assert.equal(classicHidden.findings.some((finding) => finding.code === "pq-signature-missing"), true);
    assert.equal(classicHidden.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(classicHidden.findings.some((finding) => finding.code === "equivocation"), false);

    const hybridHidden = audit(
      {
        ...base,
        inclusionReceipts: [anchored, { ...anchorCheckpoint(log, hiddenHybrid.checkpoint), checkpoint: hiddenHybrid }],
      },
      opened.keys.policy,
    );
    assert.equal(hybridHidden.findings.some((finding) => finding.code === "checkpoint-withheld"), true);

    const other = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    const equiv = audit(
      {
        ...base,
        inclusionReceipts: [anchored, { ...anchorCheckpoint(log, other.checkpoint), checkpoint: other }],
      },
      opened.keys.policy,
    );
    assert.equal(equiv.findings.some((finding) => finding.code === "equivocation"), true);
    const classicOther = signCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
    );
    const noEquiv = audit(
      { ...base, inclusionReceipts: [anchored, anchorCheckpoint(log, classicOther)] },
      opened.keys.policy,
    );
    assert.equal(noEquiv.findings.some((finding) => finding.code === "equivocation"), false);

    const rivalClaims = buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint));
    const rivalClassic = signCheckpoint(rivalClaims, opened.checkpointKeys.classic);
    assert.equal(rivalClassic.claims.epoch, opened.checkpoint.checkpoint.claims.epoch);
    assert.notEqual(checkpointHash(rivalClassic), checkpointHash(opened.checkpoint.checkpoint));
    const invalid = audit(
      {
        ...base,
        inclusionReceipts: [
          anchored,
          {
            ...anchorCheckpoint(log, rivalClassic),
            checkpoint: { hybrid: 1, checkpoint: rivalClassic, pqCoseHex: "aa" },
          },
        ],
      },
      opened.keys.policy,
    );
    assert.equal(invalid.findings.some((finding) => finding.code === "pq-signature-bad" || finding.code === "pq-signature-missing"), true);
    assert.equal(invalid.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(invalid.findings.some((finding) => finding.code === "equivocation"), false);
    assert.equal(invalid.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
  });

  it("verifies a repeated checkpoint object once and feeds that verdict to settlement and the witness", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const inclusion = { ...anchorCheckpoint(log, opened.checkpoint.checkpoint), checkpoint: opened.checkpoint };
    const before = pqRuntimeAccounting();
    const report = audit(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        inclusionReceipts: [inclusion],
        settlements: [opened.settlement],
        witnessTrust: { publicKeyPem: witness.publicKeyPem },
      },
      opened.keys.policy,
    );
    const after = pqRuntimeAccounting();
    // The hybrid layer verifies no classic signature itself: the classic audit
    // does. The checkpoint's PQ half is verified once for the list and the
    // witness body together.
    assert.equal(after.classicEvidenceVerifyCalls - before.classicEvidenceVerifyCalls, 0);
    assert.equal(after.pqEvidenceVerifyCalls - before.pqEvidenceVerifyCalls, 2);
    assert.equal(report.counts.receipts.matched, 1);
    assert.equal(report.warnings.some((finding) => finding.code === "checkpoint-not-anchored"), false);
  });

  it("reports one finding per object when several wrapper faults are present", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const one = auditClosed(
      {
        receipts: [{ ...opened.receipt, hybrid: 2, pqCoseHex: "ZZ" }],
        checkpoints: [],
      },
      opened.keys.policy,
    );
    assert.deepEqual(
      one.findings.map((finding) => [finding.code, finding.id, finding.detail]),
      [["pq-suite-mismatch", "receipts[0]", "wrapper-version"]],
    );
    const two = auditClosed(
      {
        receipts: [opened.receipt.receipt],
        checkpoints: [{ ...opened.checkpoint, hybrid: 2 }],
      },
      opened.keys.policy,
    );
    assert.equal(two.findings.length, 2);
    assert.equal(two.ok, false);
    assert.equal(two.guarantee, "conditional");
    assert.equal(two.findings.some((finding) => CLASSIC_SIGNATURE.has(finding.code)), false);
    const object = toFindingObject(two);
    assert.equal(object.findingObjectVersion, 1);
    assert.equal(object.ok, false);
    assert.deepEqual(
      object.findings.map((finding) => [finding.code, finding.id, finding.detail]),
      two.findings.map((finding) => [finding.code, finding.id, finding.detail]),
    );
    assert.equal(FINDING_OBJECT_VERSION, 1);
  });

  it("stops on the hex budget and the receipt cap before verification", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const before = pqRuntimeAccounting();
    assert.throws(
      () =>
        auditClosed(
          {
            receipts: [
              opened.receipt,
              { ...opened.receipt.receipt, coseHex: "aa".repeat(33_554_433), pqCoseHex: "" },
            ],
            checkpoints: [],
          },
          opened.keys.policy,
        ),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /hybrid-hex/);
        return true;
      },
    );
    assert.throws(
      () =>
        auditClosed(
          { receipts: [opened.receipt, ...Array.from({ length: 4096 }, () => ({}))], checkpoints: [] },
          opened.keys.policy,
        ),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /receipts/);
        return true;
      },
    );
    const after = pqRuntimeAccounting();
    assert.equal(after.classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
    assert.equal(after.pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);
  });
});

describe("classic audit matches commit 9721373", () => {
  it("reads a hybridPrelude member as caller data and keeps prototype collections", async () => {
    const dest = mkdtempSync(join(root, ".b2-9721373-"));
    try {
      stageBaseline(dest);
      const baseline = (await import(pathToFileURL(join(dest, "index.ts")).href)) as {
        audit: (input: unknown) => AuditReport;
      };
      const proto = Object.create({ receipts: [], checkpoints: [] }) as AuditInput;
      const protoPrelude = Object.create({ receipts: [], checkpoints: [] }) as AuditInput & {
        hybridPrelude: unknown;
      };
      protoPrelude.hybridPrelude = {};
      const inputs: unknown[] = [
        { receipts: [], checkpoints: [] },
        { receipts: [], checkpoints: [], hybridPrelude: {} },
        proto,
        protoPrelude,
        { receipts: new Array(1), checkpoints: [] },
      ];
      for (const [index, input] of inputs.entries()) {
        const oldReport = baseline.audit(input);
        if (index < 4) assert.equal(oldReport.ok, true, JSON.stringify(oldReport.findings));
        const one = audit(input as AuditInput);
        const classic = audit(input as AuditInput, { mode: "classic" });
        assert.deepEqual(reportShape(one), reportShape(oldReport));
        assert.deepEqual(reportShape(classic), reportShape(oldReport));
      }
    } finally {
      rmSync(dest, { recursive: true, force: true });
    }
  });
});

describe("hybrid audit corrections", () => {
  it("does not export a hex-touch counter", () => {
    assert.equal("noteOverCapHexTouch" in cosePublic, false);
    assert.equal("overCapHexTouches" in cosePublic, false);
    assert.equal("takeOverCapHexTouches" in cosePublic, false);
  });

  it("does not export the presented JSON bounds", () => {
    assert.equal("PRESENTED_JSON_MAX_BYTES" in cosePublic, false);
    assert.equal("PRESENTED_JSON_MAX_DEPTH" in cosePublic, false);
    assert.equal(typeof cosePublic.readPresentedJson, "function");
  });

  it("does not count a hole as submitted evidence", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const policy = opened.keys.policy;
    const hole = auditClosed({ receipts: new Array(1), checkpoints: [] }, policy);
    assert.equal(hole.ok, false);
    assert.equal(hole.counts.receipts.submitted, 0);
    assert.equal(hole.counts.receipts.attested, 0);
    assert.ok(
      hole.findings.some(
        (finding) => finding.id === "receipts[0]" && finding.code === "pq-suite-mismatch" && finding.detail === "wrapper-type",
      ),
    );

    const mixed: unknown[] = [opened.receipt];
    mixed.length = 2;
    const both = auditClosed({ receipts: mixed, checkpoints: [] }, policy);
    assert.equal(both.counts.receipts.submitted, 1);
    assert.ok(both.findings.some((finding) => finding.id === "receipts[1]" && finding.detail === "wrapper-type"));

    const checkpointHole = auditClosed({ receipts: [], checkpoints: new Array(1) }, policy);
    assert.equal(checkpointHole.ok, false);
    assert.ok(
      checkpointHole.findings.some(
        (finding) =>
          finding.id === "checkpoints[0]" && finding.code === "pq-suite-mismatch" && finding.detail === "wrapper-type",
      ),
    );

    const inclusionHole = auditClosed(
      { receipts: [], checkpoints: [], inclusionReceipts: new Array(1) },
      policy,
    );
    // A hole carries no checkpoint: with nothing else presented the window is empty.
    assert.equal(inclusionHole.ok, false);
    assert.equal(inclusionHole.findings.some((finding) => finding.detail === "hybrid-evidence-empty"), true);
  });

  it("attributes the same checkpoint whether the classic inclusion body is first or second", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const body = opened.checkpoint.checkpoint;
    const classicInc = { ...anchorCheckpoint(log, body), checkpoint: body };
    const hybridInc = { ...anchorCheckpoint(log, body), checkpoint: opened.checkpoint };
    const base = {
      receipts: [],
      checkpoints: [],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    for (const inclusionReceipts of [
      [classicInc, hybridInc],
      [hybridInc, classicInc],
    ]) {
      const input = { ...base, inclusionReceipts };
      const report = auditClosed(input, opened.keys.policy);
      assert.equal(report.findings.some((finding) => finding.code === "pq-signature-missing"), false);
      assert.equal(report.findings.some((finding) => finding.code === "checkpoint-withheld"), true);
      assert.deepEqual(reportShape(report), reportShape(classicOf(input, opened.keys.policy)));
    }
  });

  it("attributes a hybrid body that another log carried for the pinned statement", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const otherWitness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const alt = new MemoryTransparencyService(otherWitness);
    const body = opened.checkpoint.checkpoint;
    const classicInc = { ...anchorCheckpoint(log, body), checkpoint: body };
    const hybridInc = { ...anchorCheckpoint(alt, body), checkpoint: opened.checkpoint };
    const other = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end, checkpointHash(opened.anchor.checkpoint)),
      opened.checkpointKeys.classic,
      opened.checkpointKeys.pq,
    );
    for (const inclusionReceipts of [
      [hybridInc, classicInc],
      [classicInc, hybridInc],
    ]) {
      const report = audit(
        {
          receipts: [opened.receipt],
          checkpoints: [other],
          inclusionReceipts,
          witnessTrust: { publicKeyPem: witness.publicKeyPem },
        },
        opened.keys.policy,
      );
      assert.equal(report.findings.some((finding) => finding.code === "pq-signature-missing"), false);
      assert.equal(
        report.findings.some((finding) => finding.code === "checkpoint-withheld"),
        true,
        JSON.stringify(report.findings),
      );
      assert.equal(
        report.findings.some((finding) => finding.code === "equivocation"),
        true,
        JSON.stringify(report.findings),
      );
    }
  });

  it("refuses an over-cap classic witness body before hashing it", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const input = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      inclusionReceipts: [{ ...anchored, checkpoint: { ...opened.checkpoint.checkpoint, coseHex: "aa".repeat(65_537) } }],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    assertLayerOmitsOverCap(input, opened.keys.policy, "classic-hex-too-long");
    const report = audit(input, opened.keys.policy);
    assert.ok(
      report.findings.some(
        (finding) =>
          finding.code === "pq-suite-mismatch" &&
          finding.id === "inclusionReceipts[0].checkpoint" &&
          finding.detail === "classic-hex-too-long",
      ),
    );
    assert.equal(report.findings.some((finding) => finding.detail === "legacy-object"), false);
  });

  it("refuses issuerTrust and profile when the member is present and undefined", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const trust = auditClosed(
      { receipts: [opened.receipt], checkpoints: [opened.checkpoint], issuerTrust: undefined },
      opened.keys.policy,
    );
    assert.equal(trust.ok, false);
    assert.equal(trust.findings[0]?.id, "issuerTrust");
    assert.equal(trust.findings[0]?.detail, "hybrid-issuer-trust");
    const profile = auditClosed(
      { receipts: [opened.receipt], checkpoints: [opened.checkpoint], profile: undefined },
      opened.keys.policy,
    );
    assert.equal(profile.ok, false);
    assert.equal(profile.findings[0]?.id, "profile");
    assert.equal(profile.findings[0]?.detail, "hybrid-profile");
    const inherited = Object.assign(Object.create({ profile: undefined }), {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
    });
    // An input whose prototype is not Object.prototype is not data.
    assertNotData(auditClosed(inherited, opened.keys.policy));
    const both = { receipts: [opened.receipt], checkpoints: [opened.checkpoint], issuerTrust: undefined, profile: undefined };
    assert.equal(auditClosed(both, opened.keys.policy).findings[0]?.detail, "hybrid-issuer-trust");
  });

  it("does not accept a checkpoint planted on an array's prototype", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    let reads = 0;
    const proto = Object.create(Array.prototype);
    Object.defineProperty(proto, "0", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return opened.checkpoint;
      },
    });
    const checkpoints = new Array(1);
    Object.setPrototypeOf(checkpoints, proto);
    const report = auditClosed({ receipts: [], checkpoints }, opened.keys.policy);
    // An array whose prototype is not Array.prototype is not data; the getter never runs.
    assert.equal(reads, 0);
    assertNotData(report);
  });

  it("refuses an array-like receipt list before it reads or verifies", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    let elementReads = 0;
    const receipts = new Proxy(
      { length: 0 },
      {
        get(target, prop, receiver) {
          if (prop !== "length") elementReads += 1;
          return Reflect.get(target, prop, receiver);
        },
      },
    );
    const before = pqRuntimeAccounting();
    const report = auditClosed({ receipts, checkpoints: [opened.checkpoint] }, opened.keys.policy);
    const after = pqRuntimeAccounting();
    assert.equal(elementReads, 0);
    assert.equal(after.classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
    assert.equal(after.pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);
    // A proxy is not data: refused before any member is read.
    assertNotData(report);
    const arrayLike = auditClosed({ receipts: { length: 0 }, checkpoints: [opened.checkpoint] }, opened.keys.policy);
    assert.deepEqual(
      arrayLike.findings.map((finding) => [finding.code, finding.id, finding.detail]),
      [["presented-object-malformed", "receipts", "not-array"]],
    );
  });

  it("does not read an inherited index while checking presented form", () => {
    let reads = 0;
    const proto = Object.create(Array.prototype);
    Object.defineProperty(proto, "0", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return { hybrid: 1, pqCoseHex: "aa" };
      },
    });
    const receipts = new Array(1);
    Object.setPrototypeOf(receipts, proto);
    const problems = checkHybridPresentedForm({ receipts, checkpoints: [] });
    assert.equal(reads, 0);
    assert.ok(problems.some((problem) => problem.object === "receipts[0]" && problem.problem === "wrong-type"));
  });

  it("refuses a proxy input before it reads any member", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const gets: Record<string, number> = { receipts: 0, checkpoints: 0, settlements: 0, index: 0 };
    const receipts = new Proxy([opened.receipt], {
      get(target, prop, receiver) {
        if (prop === "0") gets.index! += 1;
        return Reflect.get(target, prop, receiver);
      },
    });
    const input = new Proxy(
      {
        receipts,
        checkpoints: [opened.checkpoint],
        settlements: [opened.settlement],
      },
      {
        get(target, prop, receiver) {
          if (typeof prop === "string" && prop in gets) gets[prop]! += 1;
          return Reflect.get(target, prop, receiver);
        },
      },
    );
    const report = auditClosed(input, opened.keys.policy);
    // A proxy is not data: the audit refuses it before it reads any member.
    assertNotData(report);
    assert.deepEqual(gets, { receipts: 0, checkpoints: 0, settlements: 0, index: 0 });
  });

  it("does not scan or decode the classic envelope when the PQ half is over cap", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    let reads = 0;
    // Count both ways a property can be read: a get, and an own-descriptor read.
    const nested = new Proxy(opened.receipt.receipt, {
      get(target, prop, receiver) {
        if (prop === "coseHex") reads += 1;
        return Reflect.get(target, prop, receiver);
      },
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "coseHex") reads += 1;
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const input = {
      receipts: [{ ...opened.receipt, receipt: nested, pqCoseHex: "aa".repeat(65_537) }],
      checkpoints: [],
    };
    // A proxy anywhere in the input is not data and is refused unread.
    assertNotData(auditClosed(input, opened.keys.policy));
    assert.equal(reads, 0);
    const plain = { receipts: [{ ...opened.receipt, pqCoseHex: "aa".repeat(65_537) }], checkpoints: [] };
    assertLayerOmitsOverCap(plain, opened.keys.policy, "pq-hex-too-long");
    const before = pqRuntimeAccounting();
    const report = auditClosed(plain, opened.keys.policy);
    const after = pqRuntimeAccounting();
    assert.equal(after.classicEvidenceVerifyCalls, before.classicEvidenceVerifyCalls);
    assert.equal(after.pqEvidenceVerifyCalls, before.pqEvidenceVerifyCalls);
    assert.ok(
      report.findings.some(
        (finding) => finding.id === "receipts[0]" && finding.code === "pq-signature-bad" && finding.detail === "pq-hex-too-long",
      ),
    );
  });

  it("leaves an over-cap witness envelope to the classic audit", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const input = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      inclusionReceipts: [{ ...anchored, coseHex: "aa".repeat(65_537), checkpoint: opened.checkpoint }],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    // The witness envelope is not an issuer envelope and carries no PQ half:
    // the hybrid layer adds nothing, and the report is the classic report.
    const report = audit(input, opened.keys.policy);
    assert.equal(report.findings.some((finding) => finding.code.startsWith("pq-")), false);
    assert.equal(sameShape(report, classicPreserved(input, opened.keys.policy)), true);
  });

  it("reads a null inclusion checkpoint the way the classic audit does", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    for (const inclusionReceipts of [[{ ...anchored, checkpoint: null }], [null]]) {
      const input = {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        anchorCheckpoint: opened.anchor,
        settlements: [opened.settlement],
        inclusionReceipts,
        witnessTrust: { publicKeyPem: witness.publicKeyPem },
      };
      const report = auditClosed(input, opened.keys.policy);
      assert.equal(report.findings.some((finding) => finding.code.startsWith("pq-")), false);
      assert.equal(sameShape(report, classicPreserved(input, opened.keys.policy)), true);
      const created = createHybridPolicy(opened.keys.policy);
      if (!created.ok) assert.fail(created.code);
      const layer = prepareHybridLayer(input, created.policy, () => {});
      assert.equal(layer.ok, true);
      if (!layer.ok) return;
      // The record goes to the classic audit as presented, the same value.
      assert.equal(layer.classic.inclusionReceipts?.[0], inclusionReceipts[0]);
    }
  });

  it("counts a duplicated inclusion record the way the classic audit does", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const body = opened.checkpoint.checkpoint;
    const inc = { ...anchorCheckpoint(log, body), checkpoint: opened.checkpoint };
    const base = {
      receipts: [],
      checkpoints: [],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    const onceInput = { ...base, inclusionReceipts: [inc] };
    const twiceInput = { ...base, inclusionReceipts: [inc, structuredClone(inc)] };
    const once = auditClosed(onceInput, opened.keys.policy);
    const twice = auditClosed(twiceInput, opened.keys.policy);
    assert.deepEqual(reportShape(once), reportShape(classicOf(onceInput, opened.keys.policy)));
    assert.deepEqual(reportShape(twice), reportShape(classicOf(twiceInput, opened.keys.policy)));
    assert.equal(once.findings.filter((finding) => finding.code === "checkpoint-withheld").length, 1);
    assert.ok(twice.findings.filter((finding) => finding.code === "checkpoint-withheld").length > 1);
  });

  it("reports a duplicated epoch-0 checkpoint the way the classic audit does", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const input = { receipts: [], checkpoints: [opened.anchor, structuredClone(opened.anchor)] };
    const hybrid = audit(input, opened.keys.policy);
    const classic = classicOf(input, opened.keys.policy);
    assert.deepEqual(reportShape(hybrid), reportShape(classic));
    assert.equal(classic.findings.some((finding) => finding.detail.includes("broken-link")), true);
  });

  it("reports equivocation in the same order as the classic audit", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const keys = opened.checkpointKeys;
    const prev = checkpointHash(opened.anchor.checkpoint);
    const epoch1a = signHybridCheckpoint(buildCheckpointClaims(1, [], opened.start, opened.end, prev), keys.classic, keys.pq);
    const epoch1b = signHybridCheckpoint(
      buildCheckpointClaims(1, [], opened.start, opened.end + 1, prev),
      keys.classic,
      keys.pq,
    );
    const epoch2a = signHybridCheckpoint(
      buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1a.checkpoint)),
      keys.classic,
      keys.pq,
    );
    const epoch2b = signHybridCheckpoint(
      buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1b.checkpoint)),
      keys.classic,
      keys.pq,
    );
    const inc = (checkpoint: HybridCheckpoint) => ({
      ...anchorCheckpoint(log, checkpoint.checkpoint),
      checkpoint,
    });
    const records = [inc(epoch1a), inc(epoch1b), inc(epoch2a), inc(epoch2b)];
    const forward = records;
    const reverse = [...records].reverse();
    const input = {
      receipts: [],
      checkpoints: [],
      witnessTrust: { publicKeyPem: witness.publicKeyPem },
    };
    const firstInput = { ...input, inclusionReceipts: forward };
    const secondInput = { ...input, inclusionReceipts: reverse };
    const first = auditClosed(firstInput, opened.keys.policy);
    const second = auditClosed(secondInput, opened.keys.policy);
    assert.deepEqual(reportShape(first), reportShape(classicOf(firstInput, opened.keys.policy)));
    assert.deepEqual(reportShape(second), reportShape(classicOf(secondInput, opened.keys.policy)));
  });

  it("keeps the hybrid report equal to the classic report for the metamorphic corpus and duplicated rows", { timeout: 180_000 }, () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const rows = [...metamorphicCorpus(opened), ...multiplicityCases(opened)];
    assert.equal(rows.length, 204);
    let failures = 0;
    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index]!;
      let hybrid: AuditReport;
      let classic: AuditReport;
      try {
        hybrid = auditClosed(structuredClone(row.input), opened.keys.policy);
        classic = classicOf(structuredClone(row.input), opened.keys.policy);
      } catch (err) {
        failures += 1;
        if (failures <= 8) {
          console.log(
            JSON.stringify({ index, kind: row.kind, error: err instanceof Error ? err.message : String(err) }),
          );
        }
        continue;
      }
      if (!sameShape(hybrid, classic)) {
        failures += 1;
        if (failures <= 8) {
          console.log(JSON.stringify({ index, kind: row.kind, hybrid: briefReport(hybrid), classic: briefReport(classic) }));
        }
      }
    }
    console.log(`pq classic differential inputs: ${rows.length}`);
    assert.equal(failures, 0);
  });

  it("checks shuffle only where classic is order-invariant, and duplication against the classic report", { timeout: 180_000 }, () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const inputs = metamorphicCorpus(opened);
    assert.equal(inputs.length, 200);
    const policy = opened.keys.policy;
    let failures = 0;
    let shuffleChecked = 0;
    let shuffleInvariant = 0;
    for (let index = 0; index < inputs.length; index += 1) {
      const row = inputs[index]!;
      const baseHybrid = auditClosed(structuredClone(row.input), policy);
      const baseClassic = classicOf(structuredClone(row.input), policy);
      const variants = {
        shuffle: shuffleValue(structuredClone(row.input), rngOf(10_000 + index)),
        duplicate: duplicateRecords(structuredClone(row.input)),
        plain: plainRecords(structuredClone(row.input)),
      };
      for (const mutation of ["shuffle", "duplicate", "plain"] as const) {
        let hybrid: AuditReport;
        let classic: AuditReport;
        try {
          hybrid = auditClosed(structuredClone(variants[mutation]), policy);
          classic = classicOf(structuredClone(variants[mutation]), policy);
        } catch (err) {
          failures += 1;
          console.log(
            JSON.stringify({
              index,
              kind: row.kind,
              mutation,
              error: err instanceof Error ? err.message : String(err),
              base: briefReport(baseHybrid),
            }),
          );
          continue;
        }
        if (mutation === "plain") {
          if (!sameShape(hybrid, baseHybrid)) {
            failures += 1;
            console.log(
              JSON.stringify({ index, kind: row.kind, mutation, base: briefReport(baseHybrid), variant: briefReport(hybrid) }),
            );
          }
          continue;
        }
        if (!sameShape(hybrid, classic)) {
          failures += 1;
          if (failures <= 8) {
            console.log(
              JSON.stringify({ index, kind: row.kind, mutation, hybrid: briefReport(hybrid), classic: briefReport(classic) }),
            );
          }
        }
        if (mutation === "shuffle") {
          shuffleChecked += 1;
          if (sameShape(baseClassic, classic)) {
            shuffleInvariant += 1;
            if (!sameShape(hybrid, baseHybrid)) {
              failures += 1;
              console.log(
                JSON.stringify({
                  index,
                  kind: row.kind,
                  mutation: "shuffle-invariant",
                  base: briefReport(baseHybrid),
                  variant: briefReport(hybrid),
                }),
              );
            }
          }
        }
      }
    }
    console.log(`pq metamorphic inputs: ${inputs.length}`);
    console.log(`pq shuffle invariant: ${shuffleInvariant} of ${shuffleChecked}`);
    assert.equal(failures, 0);
  });

  it("matches the classic report on the B4 inputs, with an empty window as the exception", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const policy = opened.keys.policy;
    const witness = ed25519Pair();
    const otherWitness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const alt = new MemoryTransparencyService(otherWitness);
    const body = opened.checkpoint.checkpoint;
    const pinned = anchorCheckpoint(log, body);
    delete pinned.checkpoint;
    const carried = { ...anchorCheckpoint(alt, body), checkpoint: opened.checkpoint };
    const longHex = "aa".repeat(65_537);
    const claims = Object.create(null) as SpendReceiptClaims;
    Object.assign(claims, opened.receipt.receipt.claims);
    const nullClaims = {
      receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, claims } }],
      checkpoints: [opened.checkpoint],
      settlements: [opened.settlement],
    };
    const head = opened.checkpoint.checkpoint.claims.chainHeadHash;
    const asBigint = {
      ...opened.checkpoint.checkpoint,
      claims: { ...opened.checkpoint.checkpoint.claims, chainHeadHash: BigInt(`0x${head}`) },
    };
    const rows: Array<{ kind: string; input: Record<string, unknown> }> = [
      {
        kind: "signature-copy",
        input: {
          receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, signature: "incorrect-copy" } }],
          checkpoints: [opened.checkpoint],
          settlements: [opened.settlement],
        },
      },
      {
        kind: "counter-cose",
        input: {
          receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, counterCoseHex: longHex } }],
          checkpoints: [opened.checkpoint],
          settlements: [opened.settlement],
        },
      },
      {
        kind: "metadata-cose",
        input: {
          receipts: [{ ...opened.receipt, receipt: { ...opened.receipt.receipt, metadata: { coseHex: longHex } } }],
          checkpoints: [],
        },
      },
      {
        kind: "inclusion-cose",
        input: {
          receipts: [opened.receipt],
          checkpoints: [opened.checkpoint],
          inclusionReceipts: [{ ...anchorCheckpoint(log, body), coseHex: longHex, checkpoint: opened.checkpoint }],
          witnessTrust: { publicKeyPem: witness.publicKeyPem },
        },
      },
      { kind: "null-claims", input: nullClaims },
      {
        kind: "settlements-null",
        input: {
          receipts: [opened.receipt],
          checkpoints: [opened.checkpoint],
          settlements: null,
        },
      },
      {
        kind: "bodyless-other-log",
        input: {
          receipts: [],
          checkpoints: [],
          inclusionReceipts: [pinned, carried],
          witnessTrust: { publicKeyPem: witness.publicKeyPem },
        },
      },
      {
        // Same wrapper and PQ half, the presented chainHeadHash as text and as
        // a bigint: the PQ verdict is shared, the classic audit judges each copy.
        kind: "chain-head-bigint",
        input: { receipts: [], checkpoints: [opened.checkpoint, { ...opened.checkpoint, checkpoint: asBigint }] },
      },
      {
        kind: "anchor-and-list",
        input: { receipts: [], checkpoints: [opened.checkpoint], anchorCheckpoint: opened.checkpoint },
      },
    ];
    const failures: string[] = [];
    for (const row of rows) {
      let hybrid: AuditReport;
      let classic: AuditReport;
      try {
        hybrid = auditClosed(row.input, policy);
        classic = classicPreserved(row.input, policy);
      } catch (err) {
        failures.push(`${row.kind}: ${err instanceof Error ? err.message : String(err)}`);
        continue;
      }
      if (!sameShape(hybrid, classic)) {
        failures.push(
          `${row.kind}: hybrid ${JSON.stringify(briefReport(hybrid))} classic ${JSON.stringify(briefReport(classic))}`,
        );
      }
    }
    assert.deepEqual(failures, []);

    const emptyHybrid = auditClosed({ receipts: [], checkpoints: [] }, policy);
    const emptyClassic = classicPreserved({ receipts: [], checkpoints: [] }, policy);
    assert.equal(emptyHybrid.findings[0]?.detail, "hybrid-evidence-empty");
    assert.equal(emptyClassic.ok, true);
    assert.equal(sameShape(emptyHybrid, emptyClassic), false);

    let inheritedReads = 0;
    const proto = {
      get pqCoseHex() {
        inheritedReads += 1;
        return opened.receipt.pqCoseHex;
      },
    };
    const inherited = Object.create(proto) as HybridReceipt;
    inherited.hybrid = 1;
    inherited.receipt = opened.receipt.receipt;
    auditClosed({ receipts: [inherited], checkpoints: [] }, policy);
    assert.equal(inheritedReads, 0);

    const before = pqRuntimeAccounting();
    const rewritten = {
      ...opened.receipt,
      receipt: { ...opened.receipt.receipt, publicKeyPem: "not-the-pin" },
    };
    auditClosed({ receipts: [opened.receipt, rewritten], checkpoints: [] }, policy);
    const after = pqRuntimeAccounting();
    assert.equal(after.pqEvidenceVerifyCalls - before.pqEvidenceVerifyCalls, 1);

    // Every extract the classic caps count, before any signature is checked.
    for (const member of ["extract", "nextExtract", "previousExtract"]) {
      const extractBefore = pqRuntimeAccounting();
      assert.throws(
        () =>
          auditClosed(
            {
              receipts: [opened.receipt],
              checkpoints: [opened.checkpoint],
              anchorCheckpoint: opened.anchor,
              [member]: { body: { settlements: Array.from({ length: 4097 }, () => ({ ref: "row" })) } },
            },
            policy,
          ),
        (err: unknown) => (err as { code?: string }).code === "audit-too-large",
        member,
      );
      const extractAfter = pqRuntimeAccounting();
      assert.equal(extractAfter.classicEvidenceVerifyCalls, extractBefore.classicEvidenceVerifyCalls, member);
      assert.equal(extractAfter.pqEvidenceVerifyCalls, extractBefore.pqEvidenceVerifyCalls, member);
    }
  });

  it("keeps an own __proto__ member on the receipt as data and matches the classic audit", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const text = JSON.stringify(opened.receipt.receipt);
    const parsedInner = JSON.parse(`{"__proto__":{"admin":true},${text.slice(1)}`) as Record<string, unknown>;
    assert.equal(Object.getPrototypeOf(parsedInner), Object.prototype);
    assert.equal(Object.hasOwn(parsedInner, "__proto__"), true);
    const input = {
      receipts: [{ ...opened.receipt, receipt: parsedInner }],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: opened.anchor,
      settlements: [opened.settlement],
    };
    const hybrid = auditClosed(input, opened.keys.policy);
    const classic = classicOf(input, opened.keys.policy);
    // The hybrid layer hands this object to the classic audit by reference and
    // copies nothing: its prototype is untouched and "__proto__" is still data.
    const desc = Object.getOwnPropertyDescriptor(parsedInner, "__proto__");
    const protoOk = Object.getPrototypeOf(parsedInner) === Object.prototype && Object.hasOwn(parsedInner, "__proto__");
    const dataOk =
      desc !== undefined &&
      desc.get === undefined &&
      desc.enumerable === true &&
      JSON.stringify(desc.value) === JSON.stringify({ admin: true });
    assert.equal(protoOk, true);
    assert.equal(dataOk, true);
    assert.equal(sameShape(hybrid, classic), true);
    // The classic audit receives the caller's object itself, not a copy.
    const created = createHybridPolicy(opened.keys.policy);
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const layer = prepareHybridLayer(input, created.policy, () => {});
    assert.equal(layer.ok, true);
    if (!layer.ok) return;
    assert.equal(layer.classic.receipts[0], parsedInner);
  });

  it("refuses inherited evidence lists as not data, and reads a falsy anchor as the classic audit does", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const policy = opened.keys.policy;
    const inherited = Object.assign(
      Object.create({ receipts: [opened.receipt], checkpoints: [opened.checkpoint], anchorCheckpoint: opened.anchor }),
      { settlements: [opened.settlement] },
    );
    // An input whose prototype is not Object.prototype is not data.
    assertNotData(auditClosed(inherited, policy));

    // A falsy anchor is no anchor, for the classic audit and the hybrid one.
    const nullAnchor = {
      receipts: [opened.receipt],
      checkpoints: [opened.checkpoint],
      anchorCheckpoint: null,
      settlements: [opened.settlement],
    };
    assert.equal(sameShape(auditClosed(nullAnchor, policy), classicPreserved(nullAnchor, policy)), true);
  });

  it("refuses an inherited or computed witness body as not data, unread", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const recordOnly: Record<string, unknown> = { ...anchored };
    delete recordOnly.checkpoint;
    // The classic body of a checkpoint this window does not present in hybrid
    // form has no PQ half, wherever on the record it is found.
    const fromProto = Object.assign(Object.create({ checkpoint: opened.checkpoint.checkpoint }), recordOnly);
    let reads = 0;
    const computed = { ...recordOnly };
    Object.defineProperty(computed, "checkpoint", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return opened.checkpoint.checkpoint;
      },
    });
    for (const [name, rec] of [["prototype", fromProto], ["getter", computed]] as const) {
      const report = auditClosed(
        {
          receipts: [opened.receipt],
          checkpoints: [],
          inclusionReceipts: [rec],
          witnessTrust: { publicKeyPem: witness.publicKeyPem },
        },
        opened.keys.policy,
      );
      // Another prototype, or an accessor, is not data: refused, and the getter never runs.
      assert.equal(report.findings[0]?.detail, "not-data", name);
    }
    assert.equal(reads, 0);
  });
  it("refuses an array that carries named members, wherever it sits", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const anchored = anchorCheckpoint(log, opened.checkpoint.checkpoint);
    const recordOnly: Record<string, unknown> = { ...anchored };
    delete recordOnly.checkpoint;
    // JSON arrays have no named members. An array record or body with them
    // could be read by name later without its PQ half being judged.
    const arrayRecord = Object.assign([], recordOnly, { checkpoint: opened.checkpoint.checkpoint });
    const arrayBody = Object.assign([], opened.checkpoint.checkpoint);
    for (const inclusionReceipts of [[arrayRecord], [{ ...recordOnly, checkpoint: arrayBody }]]) {
      assertNotData(
        auditClosed(
          {
            receipts: [opened.receipt],
            checkpoints: [],
            inclusionReceipts,
            witnessTrust: { publicKeyPem: witness.publicKeyPem },
          },
          opened.keys.policy,
        ),
      );
    }
    const named = Object.assign([], { note: "x" });
    const symbolKeyed: unknown[] = [];
    Object.defineProperty(symbolKeyed, Symbol("k"), { value: 1, enumerable: true });
    for (const extra of [named, symbolKeyed]) {
      assertNotData(auditClosed({ receipts: [opened.receipt], checkpoints: [], extra }, opened.keys.policy));
    }
  });

  it("reads a witness list that is not a list the way the classic audit does", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const input = { receipts: [opened.receipt], checkpoints: [], inclusionReceipts: false };
    const report = auditClosed(input, opened.keys.policy);
    assert.equal(sameShape(report, classicPreserved(input, opened.keys.policy)), true);
    // Fail closed: a list-like object holding a valid hybrid body is never read
    // as witness evidence. The classic audit refuses a non-list before reading.
    const witness = ed25519Pair();
    const log = new MemoryTransparencyService(witness);
    const record = { ...anchorCheckpoint(log, opened.checkpoint.checkpoint), checkpoint: opened.checkpoint };
    const listLike = auditClosed(
      {
        receipts: [opened.receipt],
        checkpoints: [opened.checkpoint],
        inclusionReceipts: { "0": record, length: 1 },
        witnessTrust: { publicKeyPem: witness.publicKeyPem },
      },
      opened.keys.policy,
    );
    assert.equal(listLike.ok, false);
    assert.deepEqual(
      listLike.findings.map((finding) => [finding.code, finding.id]),
      [["presented-object-malformed", "input"]],
    );
  });

  it("touches a proxy with no trap at all, at the root, as a list, in a list, or as an array root", () => {
    if (!requirePositiveRuntime()) return;
    const opened = openedWindow(roles());
    const root = countingProxy({ receipts: [opened.receipt], checkpoints: [opened.checkpoint] });
    assertNotData(auditClosed(root.proxy, opened.keys.policy));
    const asList = countingProxy({ length: 0 });
    assertNotData(auditClosed({ receipts: asList.proxy, checkpoints: [opened.checkpoint] }, opened.keys.policy));
    const inList = countingProxy({ ...opened.receipt });
    assertNotData(auditClosed({ receipts: [inList.proxy], checkpoints: [] }, opened.keys.policy));
    const arrayRoot = countingProxy([] as unknown[]);
    assertNotData(auditClosed(arrayRoot.proxy, opened.keys.policy));
    assert.deepEqual([root.traps(), asList.traps(), inList.traps(), arrayRoot.traps()], [0, 0, 0, 0]);
  });
});

const CLASSIC_BODY_SOURCE_NAMES: Record<ClassicBodySource, string> = {
  checkpoints: "the checkpoints list",
  anchor: "the anchor",
  inclusion: "a hybrid inclusion body",
};

const CLASSIC_BODY_REFUSED = [
  ["one-octet-changed", "the same body with one octet changed"],
  ["other-checkpoint", "a different valid checkpoint"],
  ["last-octet-changed", "an equal-length body that differs in the last octet"],
] as const;

let classicBodies: ClassicBodyFixture | undefined;

/** One issuer's keys and checkpoints, signed once for the cases below. */
function classicBodyWindows(): ClassicBodyFixture {
  classicBodies ??= classicBodyFixture();
  return classicBodies;
}

/**
 * What the hybrid layer and the report say about one presented classic body:
 * the findings under its id, and the record the classic audit receives in its
 * place (the caller's record when accepted, the record without its body when refused).
 */
function judgeClassicBody(kase: ClassicBodyCase, config: HybridPolicyConfig) {
  const created = createHybridPolicy(config);
  if (!created.ok) throw new Error(created.code);
  const layer = prepareHybridLayer(kase.input, created.policy, () => {});
  if (!layer.ok) throw new Error(layer.finding.detail);
  const report = auditClosed(kase.input, config);
  const under = (findings: Array<{ code: string; id: string; detail: string }>) =>
    findings.filter((finding) => finding.id === kase.id).map((finding) => [finding.code, finding.detail]);
  return {
    layer: under(layer.findings),
    report: under(report.findings),
    passed: layer.classic.inclusionReceipts?.[kase.index] as Record<string, unknown> | undefined,
  };
}

describe("hybrid audit: a classic inclusion body is a verified checkpoint only by its octets", () => {
  for (const source of CLASSIC_BODY_SOURCES) {
    const from = CLASSIC_BODY_SOURCE_NAMES[source];
    it(`accepts a classic body with the octets of a checkpoint from ${from} whose PQ half verified`, () => {
      if (!requirePositiveRuntime()) return;
      const fixture = classicBodyWindows();
      const kase = fixture.caseOf(source, "same-octets");
      const verdict = judgeClassicBody(kase, fixture.policy);
      assert.deepEqual(verdict.layer, []);
      assert.deepEqual(verdict.report, []);
      assert.equal(verdict.passed, kase.record);
    });
    for (const [variant, what] of CLASSIC_BODY_REFUSED) {
      it(`refuses ${what} beside a checkpoint from ${from} whose PQ half verified`, () => {
        if (!requirePositiveRuntime()) return;
        const fixture = classicBodyWindows();
        const kase = fixture.caseOf(source, variant);
        if (variant !== "other-checkpoint") assert.equal(kase.presented.length, kase.verified.length);
        const verdict = judgeClassicBody(kase, fixture.policy);
        assert.deepEqual(verdict.layer, [["pq-signature-missing", "legacy-object"]]);
        assert.deepEqual(verdict.report, [["pq-signature-missing", "legacy-object"]]);
        assert.notEqual(verdict.passed, kase.record);
        assert.equal(verdict.passed?.checkpoint, undefined);
      });
    }
  }

  // The body's hex is decoded before any comparison, the same way for every source.
  for (const [what, hexOf, refusal] of [
    ["in upper case", (hex: string) => hex.toUpperCase(), ["pq-signature-missing", "legacy-object"]],
    ["with an odd length", (hex: string) => `${hex}0`, ["pq-signature-missing", "legacy-object"]],
    ["with a suffix that is not hex", (hex: string) => `${hex}zz`, ["pq-signature-missing", "legacy-object"]],
    [
      "over the envelope cap",
      (hex: string) => hex + "00".repeat((HYBRID_HEX_MAX - hex.length) / 2 + 1),
      ["pq-suite-mismatch", "classic-hex-too-long"],
    ],
  ] as const) {
    it(`refuses the verified checkpoint's own hex ${what}`, () => {
      if (!requirePositiveRuntime()) return;
      const fixture = classicBodyWindows();
      const same = fixture.caseOf("checkpoints", "same-octets");
      const kase = fixture.caseWithHex("checkpoints", hexOf(same.presented.toString("hex")));
      const verdict = judgeClassicBody(kase, fixture.policy);
      assert.deepEqual(verdict.layer, [refusal]);
      assert.deepEqual(verdict.report, [refusal]);
      assert.equal(verdict.passed?.checkpoint, undefined);
    });
  }
});

type ClassicBodyCollisionCase = {
  source: string;
  variant: string;
  collide: boolean;
  collisions: number;
  refused: boolean;
};
type ClassicBodyCollisionRun = {
  status: number | null;
  output: string;
  skipped: boolean;
  patched: string[];
  results: ClassicBodyCollisionCase[];
};
let classicBodyCollision: ClassicBodyCollisionRun | undefined;

/** One child run under the SHA-256 collision hook, shared by the cases below. */
function classicBodyCollisionRun(): ClassicBodyCollisionRun {
  if (classicBodyCollision !== undefined) return classicBodyCollision;
  const hook = new URL("./helpers/collide-sha256.ts", import.meta.url).href;
  const main = fileURLToPath(new URL("./helpers/classic-body-collision-main.ts", import.meta.url));
  const result = spawnSync(process.execPath, ["--experimental-strip-types", "--import", hook, main], {
    encoding: "utf8",
  });
  let parsed: { skipped?: boolean; patched?: string[]; results?: ClassicBodyCollisionCase[] } = {};
  try {
    parsed = JSON.parse(result.stdout) as typeof parsed;
  } catch {
    parsed = {};
  }
  classicBodyCollision = {
    status: result.status,
    output: `${result.stdout}\n${result.stderr}`,
    skipped: parsed.skipped === true,
    patched: parsed.patched ?? [],
    results: parsed.results ?? [],
  };
  return classicBodyCollision;
}

describe("hybrid audit: a classic inclusion body whose SHA-256 collides with a verified checkpoint", () => {
  it("runs the collision cases with the statement hash colliding, and exits 0", () => {
    if (!requirePositiveRuntime()) return;
    const run = classicBodyCollisionRun();
    assert.equal(run.skipped, false, run.output);
    assert.equal(run.patched.includes("packages/checkpoint/dist/checkpoint.js"), true, run.output);
    assert.equal(run.status, 0, run.output);
  });

  for (const source of CLASSIC_BODY_SOURCES) {
    const from = CLASSIC_BODY_SOURCE_NAMES[source];
    for (const [variant, what] of CLASSIC_BODY_REFUSED) {
      it(`refuses ${what} whose SHA-256 equals that of a checkpoint from ${from}`, () => {
        if (!requirePositiveRuntime()) return;
        const run = classicBodyCollisionRun();
        const kase = run.results.find((result) => result.source === source && result.variant === variant);
        assert.ok(kase, run.output);
        assert.equal(kase.collisions > 0, true, `the collision did not reach the hash: ${run.output}`);
        assert.equal(kase.refused, true, run.output);
      });
    }
  }
});

describe("finding object version 1", () => {
  it("appends the four PQ codes and keeps the previous codes in order", () => {
    const schema = JSON.parse(readFileSync(join(root, "docs", "finding-object.schema.json"), "utf8")) as {
      properties: { findingObjectVersion: { const: number } };
      $defs: { finding: { properties: { code: { enum: string[] } } } };
    };
    assert.equal(schema.properties.findingObjectVersion.const, 1);
    assert.equal(FINDING_CODES.length, 103);
    assert.equal(FINDING_CODES[57], "presented-object-malformed");
    assert.deepEqual(FINDING_CODES.slice(0, 58), [...CLASSIC_FINDING_CODES]);
    assert.deepEqual(schema.$defs.finding.properties.code.enum.slice(0, 58), [...CLASSIC_FINDING_CODES]);
    assert.deepEqual(FINDING_CODES.slice(58, 62), [
      "pq-signature-missing",
      "pq-signature-bad",
      "pq-suite-mismatch",
      "pq-unsupported-runtime",
    ]);
    assert.deepEqual(FINDING_CODES.slice(62), [
      "time-anchor-missing",
      "time-anchor-pending",
      "time-anchor-header-unpinned",
      "time-anchor-late",
      "time-anchor-block-time-skew",
      "time-anchor-before-window-end",
      "time-anchor-digest-mismatch",
      "time-anchor-bad-magic",
      "time-anchor-bad-version",
      "time-anchor-file-hash-op",
      "time-anchor-truncated",
      "time-anchor-trailing-bytes",
      "time-anchor-unknown-op",
      "time-anchor-unknown-attestation",
      "time-anchor-proof-too-large",
      "time-anchor-too-deep",
      "time-anchor-too-many-ops",
      "time-anchor-msg-too-long",
      "time-anchor-malformed",
      "time-anchor-merkle-mismatch",
      "time-anchor-block-hash-mismatch",
      "time-anchor-header-difficulty",
      "time-anchor-test-network",
      "time-anchor-header-malformed",
      "time-anchor-bad-window",
      "time-anchor-endms-mismatch",
      "retention-before-window-end",
      "retention-unstated",
      "retention-short",
      "count-audience-unstated",
      "count-audience-exceeded",
      "identifier-scope-unstated",
      "identifier-scope-global",
      "timing-audience-exceeded",
      "disclosure-absent",
      "recipient-retention-unstated",
      "recipient-claims-exceed-check",
      "claim-erased",
      "erasure-of-financial-claim",
      "erasure-record-unmatched",
      "erasure-record-invalid",
    ]);
    assert.deepEqual(schema.$defs.finding.properties.code.enum, [...FINDING_CODES]);
  });
});
