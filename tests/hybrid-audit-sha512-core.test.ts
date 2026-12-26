/**
 * The SHA-512 audit core: sound ranges, starts, segments, checkpoints,
 * attestation, extracts, retention, and the stored H5a reports of `audit`
 * and `auditHybrid`. Public `auditHybrid` runs the same SHA-512 body when
 * `records.identity` or `records.anchorIssuer` holds a value.
 *
 * Cases that need the new run are red on the H5b base because
 * `auditHybridSha512` is not there. The H5a equality cases and the empty
 * extract pin are pins.
 *
 * Verifier calls are counted by a load hook on the built packages, so the
 * hook is registered before any package loads.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridAuditSha512CoreCalls: Calls }).__hybridAuditSha512CoreCalls = calls;

const COUNTED: ReadonlyArray<readonly [string, string, string]> = [
  ["/packages/core/dist/decision-record-sha512.js", "export function verifyHybridDecisionRecordSha512WithClassic(evidence, policy) {", "verifyRecord512"],
  ["/packages/checkpoint/dist/checkpoint-sha512.js", "export function verifyHybridCheckpointSha512WithClassic(evidence, policy) {", "verifyCheckpoint512"],
  ["/packages/core/dist/decision-record.js", "export function verifyDecisionRecord(signed, expectedDeciderKeyPem) {", "verifyDecisionRecord"],
  ["/packages/checkpoint/dist/checkpoint.js", "export function verifyCheckpoint(signed, expectedIssuerKeyPem) {", "verifyCheckpoint"],
  ["/packages/checkpoint/dist/checkpoint.js", "export function verifyCheckpointUnderPin(signed, pinPem, onVerified) {", "verifyCheckpointUnderPin"],
  ["/packages/core/dist/decision-record.js", "export function decisionRecordHash(signed) {", "decisionRecordHash"],
  ["/packages/checkpoint/dist/checkpoint.js", "export function checkpointHash(signed) {", "checkpointHash"],
  ["/packages/core/dist/decision-record.js", "export function findDecisionRecordChainBreak(records, pinPems) {", "findDecisionRecordChainBreak"],
  ["/packages/core/dist/decision-record-sha512.js", "export function findDecisionRecordChainBreakSha512(records, pinPems, expectedFirstPrev = null) {", "findDecisionRecordChainBreakSha512"],
  ["/packages/checkpoint/dist/checkpoint.js", "expectedFirstPrevHash = null, verify = (cp) => verifyCheckpoint(cp, expectedIssuerKeyPem)) {", "findCheckpointChainBreak"],
  ["/packages/checkpoint/dist/checkpoint.js", "export function findEquivocation(checkpoints, expectedIssuerKeyPem, verify = (cp) => verifyCheckpoint(cp, expectedIssuerKeyPem)) {", "findEquivocation"],
  ["/packages/effect-extract/dist/effect.js", "export function verifyEffectExtract(signed, expectedSignerKeyPem) {", "verifyEffectExtract"],
  ["/packages/effect-extract/dist/effect-sha512.js", "export function verifyEffectExtractSha512(signed, expectedSignerKeyPem) {", "verifyEffectExtractSha512"],
  ["/packages/core/dist/decision-record-sha512.js", "export function decisionRecordHashSha512(signed) {", "decisionRecordHashSha512"],
  ["/packages/checkpoint/dist/checkpoint-sha512.js", "export function checkpointHashSha512(signed) {", "checkpointHashSha512"],
  ["/packages/core/dist/types.js", "export function hashClaimRefusal(field, value, nullable = false) {", "hashClaimRefusal"],
  ["/packages/manifest/dist/index.js", "export function manifestHash(signed) {", "manifestHash"],
];

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const targets = COUNTED.filter(([file]) => path.includes(file));
    const auditIndex = path.includes("/packages/audit/dist/index.js") || path.includes("/packages/audit/src/index.ts");
    if (targets.length === 0 && !auditIndex) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    for (const [, needle, name] of targets) {
      if (!source.includes(needle)) throw new Error(`count hook: ${name} not found in ${url}`);
      source = source.replace(
        needle,
        `${needle}\n    { const c = globalThis.__hybridAuditSha512CoreCalls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }`,
      );
    }
    if (auditIndex) {
      const digestNeedle = 'createHash("sha256")';
      if (!source.includes(digestNeedle)) throw new Error(`count hook: createHash sha256 not found in ${url}`);
      source = source.replaceAll(
        digestNeedle,
        `(globalThis.__hybridAuditSha512CoreCalls.sha256Audit = (globalThis.__hybridAuditSha512CoreCalls.sha256Audit ?? 0) + 1, createHash("sha256"))`,
      );
    }
    return { ...loaded, source };
  },
});

const { requirePositiveRuntime } = await import("./pq-fixtures.ts");
const helpers = await import("./helpers/hybrid-audit-sha512.ts");
const { auditHybrid } = await import("../packages/audit/src/index.ts");
const { h5aEqualityInputs, h5aEqualityReports, runH5aEqualityCase } = await import("./helpers/h5a-run-audit-equality.ts");
const parity = await import("./helpers/hybrid-audit-parity.ts");
const stage = await import("../packages/audit/src/hybrid-audit-sha512.ts");
const { checkpointHashSha512 } = await import("@cedulon/checkpoint/checkpoint-sha512");
const { anchoredExtractOctets } = await import("@cedulon/checkpoint");
const { validOtsProof } = await import("./helpers/valid-ots-proof.ts");

const {
  DECISION_PROFILE,
  END,
  H64,
  NOW,
  claims256,
  claims512,
  coreSha512,
  checkpointSha512,
  sha512Fixture,
} = helpers;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const START512 = "cd".repeat(64);

type Note = { code: string; id: string; detail: string };
type Report = {
  ok: boolean;
  guarantee: string;
  findings: Note[];
  warnings: Note[];
  counts: { receipts: Record<string, number>; settlements: Record<string, number> };
  checksNotRun?: Array<{ check: string; reason: string; window?: string }>;
};

function run(input: unknown, policy: unknown, records: unknown): Report {
  return (stage as unknown as { auditHybridSha512: (i: unknown, p: unknown, r: unknown) => Report }).auditHybridSha512(
    input,
    policy,
    records,
  );
}

function codes(notes: Note[]): string[] {
  return notes.map((item) => `${item.code}/${item.id}`);
}

async function extractKeys() {
  const { generateEffectExtractKeys } = await import("@cedulon/effect-extract");
  return generateEffectExtractKeys();
}

async function sha512Extract(
  rows: Array<{ ref: string; effectHash: string; effectClass: string; timestampMs: number }>,
  keys: { publicKeyPem: string; privateKeyPem: string },
  windowEndMs = END,
) {
  const { signEffectExtractSha512 } = await import("@cedulon/effect-extract/effect-sha512");
  return signEffectExtractSha512(
    { deciderId: "decider-1", channelId: "pay", windowStartMs: NOW, windowEndMs, effects: rows },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function trustOf(pem: string, windowEndMs = END) {
  return { publicKeyPem: pem, accountId: "decider-1", railId: "pay", windowStartMs: NOW, windowEndMs };
}

function rowOf(record: {
  receipt: { claims: { ref: string | null; effectHash: string | null; effectClass: string | null; timestampMs: number } };
}) {
  return {
    ref: record.receipt.claims.ref ?? "ref-1",
    effectHash: record.receipt.claims.effectHash ?? "",
    effectClass: record.receipt.claims.effectClass ?? "payment",
    timestampMs: record.receipt.claims.timestampMs,
  };
}

async function soundExtract(
  records: Array<{
    receipt: { claims: { ref: string | null; effectHash: string | null; effectClass: string | null; timestampMs: number; decision: string } };
  }>,
  windowEndMs = END,
) {
  const keys = await extractKeys();
  const rows = records.filter((item) => item.receipt.claims.decision === "allow").map(rowOf);
  return { keys, extract: await sha512Extract(rows, keys, windowEndMs), trust: trustOf(keys.publicKeyPem, windowEndMs) };
}

async function emptyAnchor(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  epoch: number,
  startMs: number,
  endMs: number,
) {
  const api = await checkpointSha512();
  const { buildCheckpointClaims, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
  const built = buildCheckpointClaims(epoch, [], startMs, endMs, null, totalsFromDecisionRecords, () => START512);
  return api.signHybridCheckpointSha512({ ...built, chainHeadHash: null, prevCheckpointHash: null }, f.checkpoint.ed, f.checkpoint.pq);
}

async function signWindow(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  epoch: number,
  records: Array<{ receipt: { coseHex: string } }>,
  startMs: number,
  endMs: number,
  prev: string | null,
  extra: Record<string, unknown> = {},
) {
  const core = await coreSha512();
  const api = await checkpointSha512();
  const { buildCheckpointClaims, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
  const classic = records.map((item) => item.receipt);
  const built = buildCheckpointClaims(
    epoch,
    classic as never,
    startMs,
    endMs,
    prev,
    totalsFromDecisionRecords as never,
    (record: { coseHex: string }) => core.decisionRecordHashSha512(record as never),
  );
  return api.signHybridCheckpointSha512({ ...built, ...extra }, f.checkpoint.ed, f.checkpoint.pq);
}

describe("SHA-512 audit core: sound ranges", () => {
  it("a sound range from prevRecordHash null is ok with no finding", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust }, f.config, f.records());
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.deepEqual(report.findings, []);
    assert.deepEqual(report.warnings, []);
    assert.equal(report.guarantee, "unconditional");
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 1);
    assert.equal(report.counts.settlements.matched, 1);
  });

  it("a sound range from a 128-hex start with an empty transition anchor is ok", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const api = await checkpointSha512();
    const record = core.signHybridDecisionRecordSha512(
      claims512({ prevRecordHash: START512, nonce: "n-from-start----" }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const anchor = await emptyAnchor(f, 1, NOW - 3_600_000, NOW);
    const checkpoint = await signWindow(f, 2, [record], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const { extract, trust } = await soundExtract([record]);
    const report = run(
      {
        receipts: [record],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: START512,
        anchorCheckpoint: anchor,
        extract,
        trust,
      },
      f.config,
      f.records(),
    );
    assert.equal(report.ok, true, JSON.stringify({ findings: report.findings, warnings: report.warnings }));
    assert.deepEqual(report.findings, []);
    assert.deepEqual(report.warnings, []);
    assert.equal(report.guarantee, "unconditional");
    assert.equal(report.counts.receipts.submitted, 1);
    assert.equal(report.counts.receipts.attested, 1);
  });

  it("the anchorRecords warning alone makes the guarantee conditional", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const classic = helpers.classicRecord(f.receipt, { timestampMs: NOW - 1_800_000 });
    const start = core.decisionRecordHashSha512(classic);
    const record = core.signHybridDecisionRecordSha512(claims512({ prevRecordHash: start, nonce: "n-from-start----" }), f.receipt.ed, f.receipt.pq);
    const anchor = await signWindow(f, 1, [{ receipt: classic }], NOW - 3_600_000, NOW, null);
    const checkpoint = await signWindow(f, 2, [record], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const { extract, trust } = await soundExtract([record]);
    const report = run(
      {
        receipts: [record],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: start,
        anchorCheckpoint: anchor,
        anchorRecords: [classic],
        extract,
        trust,
      },
      f.config,
      f.records(),
    );
    assert.deepEqual(report.findings, []);
    assert.deepEqual(report.warnings.map((item) => `${item.code}/${item.id}`), ["unauthenticated-issuer/anchorRecords"]);
    assert.equal(report.guarantee, "conditional");
  });
});

describe("SHA-512 audit core: membership", () => {
  it("membership holds for a record, a checkpoint and the anchor, and a copy is refused", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const preparedApi = stage as unknown as {
      prepareHybridSha512Input: (i: unknown, p: unknown, r: unknown) => { ok: true; prepared: unknown };
      sha512CoreInput: (prepared: unknown) => {
        records: object[];
        checkpoints: object[];
        anchor: object;
        identity: {
          recordAttestedByPins: (r: object, pins: string[], pop: string) => boolean;
          checkpointAttestedByPins: (cp: object, pins: string[]) => boolean;
        };
      };
    };
    const result = preparedApi.prepareHybridSha512Input(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    const halves = preparedApi.sha512CoreInput(result.prepared);
    assert.equal(halves.identity.recordAttestedByPins(halves.records[0]!, [], "decision"), true);
    assert.equal(halves.identity.recordAttestedByPins({ ...halves.records[0]! }, [], "decision"), false);
    assert.equal(halves.identity.checkpointAttestedByPins(halves.checkpoints[0]!, []), true);
    assert.equal(halves.identity.checkpointAttestedByPins({ ...halves.checkpoints[0]! }, []), false);
    assert.equal(halves.identity.checkpointAttestedByPins(halves.anchor, []), true);
    assert.equal(halves.identity.checkpointAttestedByPins({ ...halves.anchor }, []), false);
  });

  it("a refused record is not given to the core", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const refused = { hybrid: 1, receipt: f.record.receipt, pqCoseHex: "00" };
    const { extract, trust } = await soundExtract([f.record]);
    const report = run(
      { receipts: [f.record, refused], checkpoints: [f.signedCheckpoint], profile: DECISION_PROFILE, extract, trust },
      f.config,
      f.records(),
    );
    assert.equal(report.findings[0]?.id, "receipts[1]");
    assert.equal(report.counts.receipts.submitted, 2);
    assert.equal(report.counts.receipts.attested, 1);
    assert.equal(report.findings.some((item) => item.code === "issuer-key-mismatch"), false);
  });
});

describe("SHA-512 audit core: the start", () => {
  it("a first record naming another predecessor is receipt-chain-break at 0, without an anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust, prevRecordHash: START512 }, f.config, f.records());
    assert.equal(report.findings[0]?.code, "receipt-chain-break");
    assert.equal(report.findings[0]?.id, f.record.receipt.claims.nonce);
    assert.equal(report.findings[0]?.detail, "decision record chain broken-link at 0");
  });

  it("a first record naming another predecessor is receipt-chain-break at 0, with an anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const api = await checkpointSha512();
    const record = core.signHybridDecisionRecordSha512(
      claims512({ prevRecordHash: START512, nonce: "n-from-start----" }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const anchor = await emptyAnchor(f, 1, NOW - 3_600_000, NOW);
    const checkpoint = await signWindow(f, 2, [record], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const { extract, trust } = await soundExtract([record]);
    const report = run(
      {
        receipts: [record],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: "11".repeat(64),
        anchorCheckpoint: anchor,
        extract,
        trust,
      },
      f.config,
      f.records(),
    );
    assert.equal(
      report.findings.some((item) => item.code === "receipt-chain-break" && item.detail === "decision record chain broken-link at 0"),
      true,
      JSON.stringify(report.findings),
    );
  });

  it("prevRecordHash given while the first record names null is receipt-chain-break at 0", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust, prevRecordHash: START512 }, f.config, f.records());
    assert.equal(report.findings[0]?.detail, "decision record chain broken-link at 0");
  });

  it("a break in the middle names that index", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const first = f.record;
    const second = core.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-second--------", prevRecordHash: "00".repeat(64), ref: "ref-2" }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const checkpoint = await signWindow(f, 1, [first, second], NOW, END, null);
    const { extract, trust } = await soundExtract([first, second]);
    const report = run(
      { receipts: [first, second], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust },
      f.config,
      f.records(),
    );
    const brk = report.findings.find((item) => item.code === "receipt-chain-break");
    assert.equal(brk?.id, second.receipt.claims.nonce);
    assert.match(brk?.detail ?? "", /broken-link at 1/);
  });

  it("a record left out breaks the chain", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const first = f.record;
    const mid = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-mid-----------",
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const last = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-last----------",
        prevRecordHash: core.decisionRecordHashSha512(mid.receipt),
        ref: "ref-3",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const checkpoint = await signWindow(f, 1, [first, last], NOW, END, null);
    const { extract, trust } = await soundExtract([first, last]);
    const report = run(
      { receipts: [first, last], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust },
      f.config,
      f.records(),
    );
    assert.equal(report.findings.some((item) => item.code === "receipt-chain-break"), true, JSON.stringify(report.findings));
  });
});

describe("SHA-512 audit core: segments", () => {
  it("an empty transition anchor, two checkpoints, withheld times only on the second", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const api = await checkpointSha512();
    const first = core.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-window-one----", prevRecordHash: START512, timestampMs: NOW + 1000 }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const second = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-window-two----",
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        timestampMs: NOW + 3_600_000 + 1000,
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const anchor = await emptyAnchor(f, 1, NOW - 3_600_000, NOW);
    const cp1 = await signWindow(f, 2, [first], NOW, NOW + 3_600_000, checkpointHashSha512(anchor.checkpoint), {
      timingAudience: "public",
    });
    const cp2 = await signWindow(
      f,
      3,
      [second],
      NOW + 3_600_000,
      NOW + 7_200_000,
      checkpointHashSha512(cp1.checkpoint),
      { timingAudience: "auditor" },
    );
    const { extract, trust } = await soundExtract([first, second], NOW + 7_200_000);
    const report = run(
      {
        receipts: [first, second],
        checkpoints: [cp1, cp2],
        profile: DECISION_PROFILE,
        prevRecordHash: START512,
        anchorCheckpoint: anchor,
        extract,
        trust,
        verifierRole: "public",
      },
      f.config,
      f.records(),
    );
    const hidden = (report.checksNotRun ?? []).filter((item) => item.window !== undefined);
    assert.equal(hidden.length > 0, true, JSON.stringify({ findings: report.findings, checksNotRun: report.checksNotRun, warnings: report.warnings }));
    const window2 = `epoch-3:${checkpointHashSha512(cp2.checkpoint)}`;
    assert.equal(hidden.every((item) => item.window === window2), true, JSON.stringify(hidden));
    assert.equal(
      (report.checksNotRun ?? []).some((item) => (item.window ?? "").includes(checkpointHashSha512(cp1.checkpoint))),
      false,
    );
    assert.equal(window2.split(":")[1]?.length, 128);
  });
});

describe("SHA-512 audit core: the first segment without an anchor", () => {
  it("starts from prevRecordHash, so the first window with withheld times is named", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const first = core.signHybridDecisionRecordSha512(claims512({ prevRecordHash: START512 }), f.receipt.ed, f.receipt.pq);
    const second = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-window-two----",
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        timestampMs: END + 1_800_000,
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const windowEndMs = END + 3_600_000;
    const cp1 = await signWindow(f, 1, [first], NOW, END, null, { timingAudience: "auditor" });
    const cp2 = await signWindow(f, 2, [second], END, windowEndMs, checkpointHashSha512(cp1.checkpoint), { timingAudience: "public" });
    const { extract, trust } = await soundExtract([first, second], windowEndMs);
    const report = run(
      {
        receipts: [first, second],
        checkpoints: [cp1, cp2],
        profile: DECISION_PROFILE,
        prevRecordHash: START512,
        extract,
        trust,
        verifierRole: "public",
      },
      f.config,
      f.records(),
    );
    const window = `epoch-1:${checkpointHashSha512(cp1.checkpoint)}`;
    const hidden = (report.checksNotRun ?? []).filter((item) => item.window !== undefined);
    assert.equal(hidden.length > 0, true, JSON.stringify(report));
    assert.equal(hidden.every((item) => item.window === window), true, JSON.stringify(hidden));
    assert.deepEqual(report.findings, []);
  });
});

describe("SHA-512 audit core: checkpoints", () => {
  it("a wrong count is checkpoint-total-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, null, { receiptCount: 2 });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "checkpoint-total-mismatch" && item.id === "epoch-1-count"), true);
  });

  it("wrong totals are checkpoint-total-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, null, { totals: { allow: "0", deny: "0", defer: "0" } });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "checkpoint-total-mismatch" && item.id === "epoch-1"), true);
  });

  it("a wrong head is checkpoint-head-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, null, { chainHeadHash: "ee".repeat(64) });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "checkpoint-head-mismatch"), true, JSON.stringify(report.findings));
  });

  it("a broken checkpoint chain is checkpoint-total-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const first = f.record;
    const second = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-second--------",
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        timestampMs: END + 1000,
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const cp1 = await signWindow(f, 1, [first], NOW, END, null);
    const cp2 = await signWindow(f, 2, [second], END, END + 3_600_000, "00".repeat(64));
    const { extract, trust } = await soundExtract([first, second], END + 3_600_000);
    const report = run(
      { receipts: [first, second], checkpoints: [cp1, cp2], profile: DECISION_PROFILE, extract, trust },
      f.config,
      f.records(),
    );
    assert.equal(
      report.findings.some((item) => item.code === "checkpoint-total-mismatch" && String(item.id).startsWith("checkpoint-chain-")),
      true,
      JSON.stringify(report.findings),
    );
  });

  it("two checkpoints of one epoch are equivocation counting SHA-512 identities", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const other = await signWindow(f, 1, [f.record], NOW, END, null, { receiptCount: 2 });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run(
      { receipts: [f.record], checkpoints: [f.signedCheckpoint, other], profile: DECISION_PROFILE, extract, trust },
      f.config,
      f.records(),
    );
    const hit = report.findings.find((item) => item.code === "equivocation");
    assert.equal(hit?.id, "epoch-1");
    assert.match(hit?.detail ?? "", /2 distinct checkpoint hashes/);
    assert.equal(checkpointHashSha512(f.signedCheckpoint.checkpoint).length, 128);
    assert.notEqual(checkpointHashSha512(f.signedCheckpoint.checkpoint), checkpointHashSha512(other.checkpoint));
  });

  it("an anchor whose link does not fit is window-coverage id anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const anchor = await emptyAnchor(f, 0, NOW - 3_600_000, NOW);
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust, anchorCheckpoint: anchor }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "window-coverage" && item.id === "anchor"), true, JSON.stringify(report.findings));
  });

  it("an anchor whose epoch does not fit is window-coverage id anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const anchor = await emptyAnchor(f, 3, NOW - 3_600_000, NOW);
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const { extract, trust } = await soundExtract([f.record]);
    const report = run(
      { receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust, anchorCheckpoint: anchor },
      f.config,
      f.records(),
    );
    assert.equal(report.findings.some((item) => item.code === "window-coverage" && item.id === "anchor"), true, JSON.stringify(report.findings));
  });

  it("an anchor whose end does not fit is window-coverage id anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const anchor = await emptyAnchor(f, 0, NOW - 7_200_000, NOW - 1);
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const { extract, trust } = await soundExtract([f.record]);
    const report = run(
      { receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust, anchorCheckpoint: anchor },
      f.config,
      f.records(),
    );
    assert.equal(report.findings.some((item) => item.code === "window-coverage" && item.id === "anchor"), true, JSON.stringify(report.findings));
  });
});

describe("SHA-512 audit core: attestation", () => {
  it("a carried key other than the verifying half is carried-key-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const record = { ...f.record, receipt: { ...f.record.receipt, publicKeyPem: f.otherReceipt.edPem } };
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ receipts: [record], checkpoints: [f.signedCheckpoint], profile: DECISION_PROFILE, extract, trust }, f.config, f.records());
    assert.equal(report.warnings.some((item) => item.code === "carried-key-mismatch" && item.id === f.record.receipt.claims.nonce), true);
  });

  it("a record signed by a checkpoint pair is refused in the preparation", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const record = core.signHybridDecisionRecordSha512(claims512(), f.checkpoint.ed, f.checkpoint.pq);
    const report = run({ receipts: [record], checkpoints: [f.signedCheckpoint], profile: DECISION_PROFILE }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.id === "receipts[0]"), true, JSON.stringify(report.findings));
    assert.equal(report.counts.receipts.attested, 0);
  });

  it("a checkpoint signed by a receipt pair is refused in the preparation", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const core = await coreSha512();
    const { buildCheckpointClaims, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
    const built = buildCheckpointClaims(
      1,
      [f.record.receipt],
      NOW,
      END,
      null,
      totalsFromDecisionRecords,
      () => core.decisionRecordHashSha512(f.record.receipt),
    );
    const checkpoint = api.signHybridCheckpointSha512(built, f.receipt.ed, f.receipt.pq);
    const report = run({ receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.id === "checkpoints[0]"), true, JSON.stringify(report.findings));
  });
});

describe("SHA-512 audit core: extracts", () => {
  it("a sound SHA-512 extract matches", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust }, f.config, f.records());
    assert.equal(report.ok, true, JSON.stringify(report.findings));
  });

  it("a classic SHA-256 extract with rows and a valid trust is extract-key-mismatch", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { signEffectExtract } = await import("@cedulon/effect-extract");
    const keys = await extractKeys();
    const extract = signEffectExtract(
      {
        deciderId: "decider-1",
        channelId: "pay",
        windowStartMs: NOW,
        windowEndMs: END,
        effects: [{ ref: "ref-1", effectHash: H64, effectClass: "payment", timestampMs: f.record.receipt.claims.timestampMs }],
      },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const report = run({ ...f.input(), extract, trust: trustOf(keys.publicKeyPem) }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "extract-key-mismatch"), true, JSON.stringify(report.findings));
  });

  it("an empty extract verifies under both profiles: a pin", async () => {
    if (!requirePositiveRuntime()) return;
    const { signEffectExtract, verifyEffectExtract } = await import("@cedulon/effect-extract");
    const { verifyEffectExtractSha512, signEffectExtractSha512 } = await import("@cedulon/effect-extract/effect-sha512");
    const keys = await extractKeys();
    const body512 = { deciderId: "decider-1", channelId: "pay", windowStartMs: NOW, windowEndMs: END, effects: [] };
    const signed512 = signEffectExtractSha512(body512, keys.privateKeyPem, keys.publicKeyPem);
    const signed256 = signEffectExtract(body512, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed512, keys.publicKeyPem), true);
    assert.equal(verifyEffectExtractSha512(signed512, keys.publicKeyPem), true);
    assert.equal(verifyEffectExtract(signed256, keys.publicKeyPem), true);
    assert.equal(verifyEffectExtractSha512(signed256, keys.publicKeyPem), true);
  });

  it("an unsigned change to the extract body fails verification", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const changed = { ...extract, body: { ...extract.body, channelId: "other" } };
    const report = run({ ...f.input(), extract: changed, trust }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "extract-key-mismatch"), true, JSON.stringify(report.findings));
  });

  it("a neighbour that fails verification gives no boundary evidence and no finding of its own", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const bad = { ...extract, signature: "AA==" };
    const report = run({ ...f.input(), extract, trust, previousExtract: bad, nextExtract: bad }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.id === "previousExtract" || item.id === "nextExtract"), false);
    assert.equal(report.ok, true, JSON.stringify(report.findings));
  });

  it("a row without a record is effect-without-decision", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const keys = await extractKeys();
    const extract = await sha512Extract(
      [rowOf(f.record), { ref: "ref-alone", effectHash: "11".repeat(64), effectClass: "payment", timestampMs: NOW + 1_800_000 }],
      keys,
    );
    const report = run({ ...f.input(), extract, trust: trustOf(keys.publicKeyPem) }, f.config, f.records());
    assert.equal(report.findings.some((item) => item.code === "effect-without-decision"), true, JSON.stringify(report.findings));
  });

  it("an allow without a row is decision-without-effect", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const keys = await extractKeys();
    const extract = await sha512Extract([], keys);
    const report = run({ ...f.input(), extract, trust: trustOf(keys.publicKeyPem) }, f.config, f.records());
    assert.equal(
      report.findings.some((item) => item.code === "decision-without-effect" && item.id === f.record.receipt.claims.nonce),
      true,
      JSON.stringify(report.findings),
    );
  });
});

describe("SHA-512 audit core: retention, redaction, notes", () => {
  it("retention with an anchor reports timing-audience-exceeded under a usable issuer state", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const anchor = await emptyAnchor(f, 0, NOW - 3_600_000, NOW);
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, checkpointHashSha512(anchor.checkpoint), {
      timingAudience: "auditor",
      retentionUntilMs: END + 1,
    });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run(
      {
        receipts: [f.record],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        extract,
        trust,
        anchorCheckpoint: anchor,
        verifierRole: "public",
        disputePeriodMs: 1,
      },
      f.config,
      f.records(),
    );
    const notes = [...report.findings, ...report.warnings];
    assert.equal(notes.some((item) => item.code === "timing-audience-exceeded"), true, JSON.stringify(notes));
  });

  it("erasureRecords absent and empty do not refuse the run", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const absent = run({ ...f.input(), extract, trust }, f.config, f.records());
    const empty = run({ ...f.input(), extract, trust, erasureRecords: [] }, f.config, f.records());
    assert.equal(absent.ok, true, JSON.stringify(absent.findings));
    assert.equal(empty.ok, true, JSON.stringify(empty.findings));
  });

  it("totals null gives checkpoint-totals-redacted and no more", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const checkpoint = await signWindow(f, 1, [f.record], NOW, END, null, { totals: null });
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ receipts: [f.record], checkpoints: [checkpoint], profile: DECISION_PROFILE, extract, trust }, f.config, f.records());
    assert.equal(report.warnings.some((item) => item.code === "checkpoint-totals-redacted"), true, JSON.stringify(report.warnings));
    assert.equal(report.findings.some((item) => item.code === "checkpoint-total-mismatch" && item.id === "epoch-1"), false);
  });

  it("a skipped window is named by the 128-hex checkpoint identity", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const api = await checkpointSha512();
    const core = await coreSha512();
    const first = f.record;
    const second = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-second--------",
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        timestampMs: END + 1000,
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const cp1 = await signWindow(f, 1, [first], NOW, END, null, { timingAudience: "auditor" });
    const cp2 = await signWindow(f, 2, [second], END, END + 3_600_000, checkpointHashSha512(cp1.checkpoint), {
      timingAudience: "public",
      prevCheckpointHash: "ee".repeat(64),
    });
    const { extract, trust } = await soundExtract([first, second], END + 3_600_000);
    const report = run(
      {
        receipts: [first, second],
        checkpoints: [cp1, cp2],
        profile: DECISION_PROFILE,
        extract,
        trust,
        verifierRole: "public",
      },
      f.config,
      f.records(),
    );
    const named = (report.checksNotRun ?? []).filter((item) => item.window !== undefined);
    assert.equal(named.length > 0, true, JSON.stringify({ findings: report.findings, checksNotRun: report.checksNotRun }));
    assert.equal(
      named.every((item) => /^epoch-\d+:[0-9a-f]{128}$/.test(item.window ?? "")),
      true,
      JSON.stringify(named),
    );
    const window2 = `epoch-2:${checkpointHashSha512(cp2.checkpoint)}`;
    assert.equal(
      named.some((item) => item.window === window2),
      true,
      JSON.stringify({ findings: report.findings, checksNotRun: report.checksNotRun }),
    );
  });
});

describe("SHA-512 audit core: the same range under SHA-256", () => {
  it("auditHybrid of the SHA-256 range gives the same codes, ids and counts", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { signHybridDecisionRecord, decisionRecordHash } = await import("@cedulon/core");
    const { buildCheckpointClaims, signHybridCheckpoint, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
    const { signEffectExtract } = await import("@cedulon/effect-extract");
    const keys = await extractKeys();
    const rec256 = signHybridDecisionRecord(
      claims256({
        nonce: "n-sha512".padEnd(16, "-"),
        ref: "ref-1",
        effectHash: H64,
        requestHash: H64,
        policyHash: H64,
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const built = buildCheckpointClaims(
      1,
      [rec256.receipt],
      NOW,
      END,
      null,
      totalsFromDecisionRecords,
      (record) => decisionRecordHash(record),
    );
    const cp256 = signHybridCheckpoint(built, f.checkpoint.ed, f.checkpoint.pq);
    const extract256 = signEffectExtract(
      {
        deciderId: "decider-1",
        channelId: "pay",
        windowStartMs: NOW,
        windowEndMs: END,
        effects: [{ ref: "ref-1", effectHash: H64, effectClass: "payment", timestampMs: rec256.receipt.claims.timestampMs }],
      },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const classic = auditHybrid(
      { receipts: [rec256], checkpoints: [cp256], profile: DECISION_PROFILE, extract: extract256, trust: trustOf(keys.publicKeyPem) } as never,
      f.config,
      {},
    );
    const { extract, trust } = await soundExtract([f.record]);
    const sha512 = run({ ...f.input(), extract, trust }, f.config, f.records());
    assert.deepEqual(codes(sha512.findings), codes(classic.findings));
    assert.deepEqual(codes(sha512.warnings), codes(classic.warnings));
    assert.equal(sha512.counts.receipts.submitted, classic.counts.receipts.submitted);
    assert.equal(sha512.counts.receipts.attested, classic.counts.receipts.attested);
    assert.equal(sha512.counts.settlements.matched, classic.counts.settlements.matched);
    assert.equal(sha512.ok, classic.ok);
    assert.equal(sha512.guarantee, classic.guarantee);
  });
});

describe("SHA-512 audit core: one range under both profiles", () => {
  for (const [name, build] of parity.SCENARIOS) {
    it(`${name}: the same report`, async () => {
      if (!requirePositiveRuntime()) return;
      const f = await sha512Fixture();
      const { sha256, sha512, started } = await parity.parityReports(build, f, auditHybrid, run);
      if (!started) {
        assert.deepEqual(sha512, sha256);
        return;
      }
      const classic = parity.withoutStartBreak(sha256);
      assert.equal(classic.dropped, true, "the SHA-256 walk reports the break at 0");
      assert.deepEqual({ ...parity.withoutStartBreak(sha512), dropped: true }, classic);
      assert.equal(parity.withoutStartBreak(sha512).dropped, false, "the SHA-512 walk starts from prevRecordHash");
      assert.equal(sha512.ok, sha512.findings.length === 0);
    });
  }
});

describe("SHA-512 audit core: H5a stored reports", () => {
  it("audit and auditHybrid on the stored reports of H5a stay byte for byte", () => {
    for (const [name, item] of Object.entries(h5aEqualityInputs)) {
      if (item.kind !== "audit" && item.kind !== "auditHybrid") continue;
      if (item.hybrid && !requirePositiveRuntime()) continue;
      const live = JSON.stringify(runH5aEqualityCase(name));
      assert.equal(live, h5aEqualityReports[name], name);
    }
  });
});

describe("SHA-512 audit core: counted once", () => {
  it("one sound run verifies each object once and does not call the SHA-256 identity functions", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const api = await checkpointSha512();
    const first = f.record;
    const second = core.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-second--------", prevRecordHash: core.decisionRecordHashSha512(first.receipt), ref: "ref-2" }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const third = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: "n-third---------",
        prevRecordHash: core.decisionRecordHashSha512(second.receipt),
        ref: "ref-3",
        timestampMs: END + 1000,
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const anchor = await emptyAnchor(f, 0, NOW - 3_600_000, NOW);
    const cp1 = await signWindow(f, 1, [first, second], NOW, END, checkpointHashSha512(anchor.checkpoint));
    const cp2 = await signWindow(f, 2, [third], END, END + 3_600_000, checkpointHashSha512(cp1.checkpoint));
    const { extract, trust } = await soundExtract([first, second, third], END + 3_600_000);
    const { generateManifestKeys, signManifest } = await import("@cedulon/manifest");
    const manifestKeys = generateManifestKeys();
    const manifest = signManifest(
      {
        description: "terms",
        amount: "1",
        currency: "EUR",
        acceptanceCriteriaHash: H64,
        cancelCondition: "none",
        expiresAtMs: END,
        ap2MandateHash: H64,
      },
      manifestKeys.privateKeyPem,
      manifestKeys.publicKeyPem,
    );
    const windowEnd = END + 3_600_000;
    const timeAnchor = validOtsProof(Buffer.from(cp2.checkpoint.coseHex, "hex"), windowEnd);
    const extractAnchor = validOtsProof(anchoredExtractOctets(extract)!, windowEnd);
    const before = { ...calls };
    const report = run(
      {
        receipts: [first, second, third],
        checkpoints: [cp1, cp2],
        profile: DECISION_PROFILE,
        extract,
        trust,
        anchorCheckpoint: anchor,
        timeAnchor,
        extractAnchors: [extractAnchor],
        manifest,
        manifestTrust: { publicKeyPem: manifestKeys.publicKeyPem },
      },
      f.config,
      f.records(),
    );
    const delta = (name: string) => (calls[name] ?? 0) - (before[name] ?? 0);
    assert.deepEqual(report.findings, []);
    assert.equal(report.ok, true);
    // A manifest names a spend receipt, and there is none among decision records.
    // Both time proofs verify, under a header mined at the easy target.
    assert.deepEqual(codes(report.warnings), [
      "manifest-covers-no-receipt/manifest",
      "time-anchor-test-network/epoch-2",
      `time-anchor-test-network/extract:decider-1:pay:${NOW}..${windowEnd}`,
    ]);
    assert.equal(delta("verifyRecord512"), 3);
    assert.equal(delta("verifyCheckpoint512"), 3);
    assert.equal(delta("verifyDecisionRecord"), 0);
    assert.equal(delta("verifyCheckpoint"), 0);
    assert.equal(delta("verifyCheckpointUnderPin"), 0);
    assert.equal(delta("decisionRecordHash"), 0);
    assert.equal(delta("checkpointHash"), 0);
    assert.equal(delta("findDecisionRecordChainBreak"), 0);
    assert.equal(delta("findDecisionRecordChainBreakSha512"), 0);
    assert.equal(delta("findCheckpointChainBreak"), 0);
    assert.equal(delta("findEquivocation"), 0);
    assert.equal(delta("verifyEffectExtract"), 0);
    assert.equal(delta("verifyEffectExtractSha512"), 1);
    assert.equal(delta("decisionRecordHashSha512"), 4);
    assert.equal(delta("checkpointHashSha512"), 4);
    // SHA-256 remains, by design: two checkpoint COSE octets (`index.ts:5075`,
    // slots are `input.checkpoints` only) and one extract (`index.ts:5404`).
    assert.equal(delta("sha256Audit"), 3);
    // SHA-256 remains in the manifest digest.
    assert.equal(delta("manifestHash"), 3);
    // SHA-256 remains in the grammar of acceptanceCriteriaHash (`index.ts:2674`)
    // and of acceptanceCriteriaHash and ap2MandateHash (`index.ts:3880-3881`).
    assert.equal(delta("hashClaimRefusal"), 3);
  });
});

describe("SHA-512 audit core: package entry", () => {
  it("the internal entry answers in a process that has not loaded the package root", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = spawnSync(
      process.execPath,
      [
        "--conditions=cedulon-internal",
        "--input-type=module",
        "-e",
        `import { readFileSync } from "node:fs";
        import { auditHybridSha512 } from "@cedulon/audit/hybrid-audit-sha512";
        const [input, policy, records] = JSON.parse(readFileSync(0, "utf8"));
        const answer = (profile) => {
          const report = auditHybridSha512({ ...input, profile }, policy, records);
          return [report.findings.map((f) => f.code + "/" + f.id), report.counts.receipts.attested];
        };
        const alone = answer(input.profile);
        const { DECISION_PROFILE } = await import("@cedulon/audit");
        console.log(JSON.stringify([alone, answer(DECISION_PROFILE)]));`,
      ],
      { cwd: root, encoding: "utf8", input: JSON.stringify([f.input(), f.config, f.records()]) },
    );
    assert.equal(result.status, 0, result.stderr);
    // The profile is the package's own object, so its JSON copy is refused.
    // No extract is given, so the one allow is named as having no effect.
    assert.deepEqual(JSON.parse(result.stdout), [
      [["presented-object-malformed/profile"], 0],
      [["decision-without-effect/n-sha512--------"], 1],
    ]);
  });

  it("a consumer without the internal condition loads the root and not the internal entry", () => {
    const loaded = spawnSync(process.execPath, ["--input-type=module", "-e", "await import('@cedulon/audit');"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(loaded.status, 0, loaded.stderr);
    const refused = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/audit/hybrid-audit-sha512');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, refused.stderr);
  });
});
