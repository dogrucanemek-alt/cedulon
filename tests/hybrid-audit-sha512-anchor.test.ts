/**
 * The SHA-512 hybrid audit's coverage of classic anchor records, and the
 * `anchorCoverage` member of the report. Public `auditHybrid` with empty
 * evidence under `identity` is `input` / `hybrid-evidence-empty`.
 * `auditWindowsHybrid` still refuses `identity`.
 *
 * Cases that need step 6 or the member are red on the H5c first-half base.
 * The stored H5a reports, the public refusal, and a run that presents no
 * `anchorRecords` are pins.
 *
 * Verifier calls are counted by a load hook on the built packages, so the
 * hook is registered before any package loads.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";
import type { SignedDecisionRecord } from "@cedulon/core";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridAuditSha512AnchorCalls: Calls }).__hybridAuditSha512AnchorCalls = calls;

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    if (!path.includes("/packages/core/dist/decision-record.js")) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    const needle = "export function verifyDecisionRecord(signed, expectedDeciderKeyPem) {";
    if (!source.includes(needle)) throw new Error(`count hook: verifyDecisionRecord not found in ${url}`);
    source = source.replace(
      needle,
      `${needle}\n    { const c = globalThis.__hybridAuditSha512AnchorCalls; c.verifyDecisionRecord = (c.verifyDecisionRecord ?? 0) + 1; }`,
    );
    return { ...loaded, source };
  },
});

const { ed25519Pair, requirePositiveRuntime } = await import("./pq-fixtures.ts");
const { pemSigner } = await import("@cedulon/cose");
const helpers = await import("./helpers/hybrid-audit-sha512.ts");
const { audit, auditHybrid, auditWindowsHybrid } = await import("../packages/audit/src/index.ts");
const { h5aEqualityInputs, h5aEqualityReports, runH5aEqualityCase } = await import("./helpers/h5a-run-audit-equality.ts");
const stage = await import("../packages/audit/src/hybrid-audit-sha512.ts");
const { decisionRecordHash } = await import("@cedulon/core");
const { checkpointHashSha512 } = await import("@cedulon/checkpoint/checkpoint-sha512");
const { buildCheckpointClaims, signCheckpoint, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");

const {
  DECISION_PROFILE,
  END,
  NOW,
  claims256,
  claims512,
  classicRecord,
  coreSha512,
  checkpointSha512,
  makePair,
  policyOf,
  sha512Fixture,
  slhKeys,
} = helpers;

const ANCHOR_START = NOW - 3_600_000;
const ANCHOR_END = NOW;
const RANGE_TS = NOW + 1_800_000;

type Note = { code: string; id: string; detail: string };
type Counts = {
  receipts: Record<string, number>;
  settlements: Record<string, number>;
};
type Report = {
  ok: boolean;
  guarantee: string;
  findings: Note[];
  warnings: Note[];
  counts: Counts;
  summary: string;
  anchorCoverage?: "passed" | "failed";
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

function whole(report: Report) {
  return {
    ok: report.ok,
    findings: codes(report.findings),
    warnings: codes(report.warnings),
    guarantee: report.guarantee,
    counts: report.counts,
    member: "anchorCoverage" in report,
    coverage: "anchorCoverage" in report ? report.anchorCoverage : undefined,
  };
}

function emptyCounts(): Counts {
  return {
    receipts: {
      submitted: 0,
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
    settlements: { rows: 0, matched: 0, deferred: 0, unmatched: 0, repeated: 0, unreconciled: 0 },
  };
}

function soundCounts(n: number): Counts {
  return {
    receipts: {
      submitted: n,
      attested: n,
      covering: n,
      inScope: n,
      aborted: 0,
      settled: n,
      matched: n,
      deferred: 0,
      carried: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: 0,
    },
    settlements: { rows: n, matched: n, deferred: 0, unmatched: 0, repeated: 0, unreconciled: 0 },
  };
}

function unmatchedCounts(submitted: number, matched: number, rows: number): Counts {
  return {
    receipts: {
      submitted,
      attested: submitted,
      covering: submitted,
      inScope: submitted,
      aborted: 0,
      settled: submitted,
      matched,
      deferred: 0,
      carried: 0,
      unmatched: submitted - matched,
      repeated: 0,
      unreconciled: 0,
    },
    settlements: { rows, matched: rows, deferred: 0, unmatched: 0, repeated: 0, unreconciled: 0 },
  };
}

function passedSound() {
  return {
    ok: true,
    findings: [] as string[],
    warnings: [] as string[],
    guarantee: "unconditional",
    counts: soundCounts(1),
    member: true,
    coverage: "passed" as const,
  };
}

function failedCoverage(findings: string[], guarantee: "unconditional" | "conditional" = "conditional") {
  return {
    ok: false,
    findings,
    warnings: [] as string[],
    guarantee,
    counts: soundCounts(1),
    member: true,
    coverage: "failed" as const,
  };
}

function refusedNoMember(finding: string) {
  return {
    ok: false,
    findings: [finding],
    warnings: [] as string[],
    guarantee: "conditional",
    counts: emptyCounts(),
    member: false,
    coverage: undefined,
  };
}

function issuerRecords(pem: string) {
  return { identity: "sha512" as const, anchorIssuer: { publicKeyPem: pem } };
}

async function extractKeys() {
  const { generateEffectExtractKeys } = await import("@cedulon/effect-extract");
  return generateEffectExtractKeys();
}

async function sha512Extract(
  rows: Array<{ ref: string; effectHash: string; effectClass: string; timestampMs: number }>,
  keys: { publicKeyPem: string; privateKeyPem: string },
) {
  const { signEffectExtractSha512 } = await import("@cedulon/effect-extract/effect-sha512");
  return signEffectExtractSha512(
    { deciderId: "decider-1", channelId: "pay", windowStartMs: NOW, windowEndMs: END, effects: rows },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function trustOf(pem: string) {
  return { publicKeyPem: pem, accountId: "decider-1", railId: "pay", windowStartMs: NOW, windowEndMs: END };
}

function rowOf(record: { receipt: { claims: { ref: string | null; effectHash: string | null; effectClass: string | null; timestampMs: number } } }) {
  return {
    ref: record.receipt.claims.ref ?? "ref-1",
    effectHash: record.receipt.claims.effectHash ?? "",
    effectClass: record.receipt.claims.effectClass ?? "payment",
    timestampMs: record.receipt.claims.timestampMs,
  };
}

async function soundExtract(records: Array<{ receipt: { claims: { ref: string | null; effectHash: string | null; effectClass: string | null; timestampMs: number; decision: string } } }>) {
  const keys = await extractKeys();
  const rows = records.filter((item) => item.receipt.claims.decision === "allow").map(rowOf);
  return { extract: await sha512Extract(rows, keys), trust: trustOf(keys.publicKeyPem) };
}

function nonceOf(label: string): string {
  return label.padEnd(16, "-");
}

async function classicChain(
  pair: ReturnType<typeof makePair>,
  count: number,
  over: Array<Partial<ReturnType<typeof claims256>>> = [],
): Promise<SignedDecisionRecord[]> {
  const records: SignedDecisionRecord[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i += 1) {
    const record = classicRecord(pair, {
      nonce: nonceOf(`n-classic-${i}`),
      prevRecordHash: prev,
      timestampMs: ANCHOR_START + 1_800_000,
      ref: `ref-c${i}`,
      ...over[i],
    });
    records.push(record);
    prev = decisionRecordHash(record);
  }
  return records;
}

async function signAnchor(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  records: SignedDecisionRecord[],
  extra: Record<string, unknown> = {},
) {
  const core = await coreSha512();
  const api = await checkpointSha512();
  const built = buildCheckpointClaims(
    1,
    records,
    ANCHOR_START,
    ANCHOR_END,
    null,
    totalsFromDecisionRecords,
    (record) => core.decisionRecordHashSha512(record),
  );
  return api.signHybridCheckpointSha512({ ...built, ...extra }, f.checkpoint.ed, f.checkpoint.pq);
}

async function rangeAfter(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  anchor: { checkpoint: { coseHex: string } },
  start: string | null,
  nonce = "n-range---------",
) {
  const core = await coreSha512();
  const api = await checkpointSha512();
  const record = core.signHybridDecisionRecordSha512(
    claims512({ prevRecordHash: start, nonce, timestampMs: RANGE_TS, ref: "ref-1" }),
    f.receipt.ed,
    f.receipt.pq,
  );
  const built = buildCheckpointClaims(
    2,
    [record.receipt],
    NOW,
    END,
    checkpointHashSha512(anchor.checkpoint as never),
    totalsFromDecisionRecords,
    () => core.decisionRecordHashSha512(record.receipt),
  );
  const checkpoint = api.signHybridCheckpointSha512(
    { ...built, chainHeadHash: core.decisionRecordHashSha512(record.receipt), prevCheckpointHash: checkpointHashSha512(anchor.checkpoint as never) },
    f.checkpoint.ed,
    f.checkpoint.pq,
  );
  return { record, checkpoint };
}

async function soundRange(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  classic: SignedDecisionRecord[],
  extraAnchor: Record<string, unknown> = {},
) {
  const core = await coreSha512();
  const anchor = await signAnchor(f, classic, extraAnchor);
  const start = classic.length === 0 ? helpers.sha512Hex("empty-anchor-start") : core.decisionRecordHashSha512(classic[classic.length - 1]!);
  const range = await rangeAfter(f, anchor, start);
  const { extract, trust } = await soundExtract([range.record]);
  return { anchor, start, range, extract, trust };
}

function inputOf(
  built: Awaited<ReturnType<typeof soundRange>>,
  classic: SignedDecisionRecord[],
  extra: Record<string, unknown> = {},
) {
  return {
    receipts: [built.range.record],
    checkpoints: [built.range.checkpoint],
    profile: DECISION_PROFILE,
    prevRecordHash: built.start,
    anchorCheckpoint: built.anchor,
    anchorRecords: classic,
    extract: built.extract,
    trust: built.trust,
    ...extra,
  };
}

describe("SHA-512 anchor coverage: sound ranges", () => {
  it("three classic records with anchorIssuer: passed, unconditional, no warning", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), passedSound());
  });

  it("three classic records without anchorIssuer: one warning, conditional, passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, f.records());
    assert.deepEqual(whole(report), {
      ...passedSound(),
      warnings: ["unauthenticated-issuer/anchorRecords"],
      guarantee: "conditional",
    });
  });

  it("an empty transition anchor with an empty list is passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const built = await soundRange(f, []);
    const report = run(inputOf(built, []), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), passedSound());
  });

  it("totals: null skips the totals check and is passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic, { totals: null });
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), passedSound());
  });
});

describe("SHA-512 anchor coverage: each check failing alone", () => {
  it("check 1: a record at endMs is window-coverage of that nonce", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1, [{ timestampMs: ANCHOR_END }]);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage([`window-coverage/${classic[0]!.claims.nonce}`]));
  });

  it("check 1: a record at startMs stays inside the window", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1, [{ timestampMs: ANCHOR_START }]);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), passedSound());
  });

  it("check 1: a record at endMs - 1 stays inside the window", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1, [{ timestampMs: ANCHOR_END - 1 }]);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), passedSound());
  });

  it("check 2: receiptCount other than the verified length is checkpoint-total-mismatch / anchor-count", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic, { receiptCount: 2 });
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage(["checkpoint-total-mismatch/anchor-count"]));
  });

  it("check 3: totals other than DECISION_PROFILE over the records is checkpoint-total-mismatch / anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic, { totals: { allow: "0", deny: "0", defer: "0" } });
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage(["checkpoint-total-mismatch/anchor"]));
  });

  it("check 3: one signed total too many is a mismatch, whatever its name", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    for (const name of ["other", "__proto__", "constructor"]) {
      const totals = { ...totalsFromDecisionRecords(classic) };
      Object.defineProperty(totals, name, { value: "0", enumerable: true, writable: true, configurable: true });
      const built = await soundRange(f, classic, { totals });
      const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
      assert.deepEqual(whole(report), failedCoverage(["checkpoint-total-mismatch/anchor"]), name);
    }
  });

  it("check 4: a chainHeadHash other than SHA-512 of the last record is checkpoint-head-mismatch / anchor-head", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic, { chainHeadHash: "ee".repeat(64) });
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage(["checkpoint-head-mismatch/anchor-head"]));
  });

  it("check 5: a broken SHA-256 link is receipt-chain-break of the later nonce", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const first = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-0"),
      timestampMs: ANCHOR_START + 1_800_000,
      ref: "ref-c0",
    });
    const second = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-1"),
      prevRecordHash: "00".repeat(32),
      timestampMs: ANCHOR_START + 1_800_000,
      ref: "ref-c1",
    });
    const third = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-2"),
      prevRecordHash: decisionRecordHash(second),
      timestampMs: ANCHOR_START + 1_800_000,
      ref: "ref-c2",
    });
    const classic = [first, second, third];
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage([`receipt-chain-break/${second.claims.nonce}`]));
  });

  it("check 6: prevRecordHash other than SHA-512 of the last record is receipt-chain-break / prevRecordHash", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const wrong = helpers.sha512Hex("wrong-range-start");
    const report = run({ ...inputOf(built, classic), prevRecordHash: wrong }, f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage(["receipt-chain-break/prevRecordHash", `receipt-chain-break/${built.range.record.receipt.claims.nonce}`]),
    );
  });

  it("every check that can fail together fails in table order", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const first = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-0"),
      timestampMs: ANCHOR_END,
      ref: "ref-c0",
    });
    const second = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-1"),
      prevRecordHash: "00".repeat(32),
      timestampMs: ANCHOR_START + 1_800_000,
      ref: "ref-c1",
    });
    const classic = [first, second];
    const built = await soundRange(f, classic, {
      receiptCount: 9,
      totals: { allow: "0", deny: "0", defer: "0" },
      chainHeadHash: "ee".repeat(64),
    });
    const wrong = helpers.sha512Hex("wrong-range-start");
    const range = await rangeAfter(f, built.anchor, wrong);
    const { extract, trust } = await soundExtract([range.record]);
    const report = run(
      {
        receipts: [range.record],
        checkpoints: [range.checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: wrong,
        anchorCheckpoint: built.anchor,
        anchorRecords: classic,
        extract,
        trust,
      },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `window-coverage/${first.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        `receipt-chain-break/${second.claims.nonce}`,
        "receipt-chain-break/prevRecordHash",
      ]),
    );
  });
});

describe("SHA-512 anchor coverage: omitted, added, swapped, changed, foreign key", () => {
  it("a record left out at the start fails count and the first remaining link is not checked against the omitted one", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const presented = classic.slice(1);
    const report = run(inputOf(built, presented), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage(["checkpoint-total-mismatch/anchor-count", "checkpoint-total-mismatch/anchor"]),
    );
  });

  it("a record left out in the middle breaks the verified neighbours", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const presented = [classic[0]!, classic[2]!];
    const report = run(inputOf(built, presented), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        `receipt-chain-break/${classic[2]!.claims.nonce}`,
      ]),
    );
  });

  it("a record left out at the end fails count, head and range start", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const presented = classic.slice(0, 2);
    const report = run(inputOf(built, presented), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        "receipt-chain-break/prevRecordHash",
      ]),
    );
  });

  it("one added record fails the count", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const extra = classicRecord(f.receipt, {
      nonce: nonceOf("n-classic-x"),
      prevRecordHash: decisionRecordHash(classic[2]!),
      timestampMs: ANCHOR_START + 1_800_000,
      ref: "ref-cx",
    });
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, [...classic, extra]), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        "receipt-chain-break/prevRecordHash",
      ]),
    );
  });

  it("an added record that step 3 refuses fails coverage by that refusal alone", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const over = { nonce: nonceOf("n-classic-x"), prevRecordHash: decisionRecordHash(classic[2]!), timestampMs: ANCHOR_START + 1_800_000 };
    const foreign = classicRecord(f.otherReceipt, over);
    const own = classicRecord(f.receipt, over);
    const changed = { ...own, claims: { ...own.claims, reasonCode: "changed" } };
    // The verified list still equals what the anchor signs, so step 6 has no
    // finding: only the refusal itself can say that coverage failed.
    const pinned: Array<[unknown, string]> = [
      [foreign, `issuer-key-mismatch/${foreign.claims.nonce}`],
      [changed, `issuer-key-mismatch/${own.claims.nonce}`],
      [null, "presented-object-malformed/anchorRecords[3]"],
    ];
    for (const [added, finding] of pinned) {
      const report = run(inputOf(built, [...classic, added as SignedDecisionRecord]), f.config, issuerRecords(f.receipt.edPem));
      assert.deepEqual(whole(report), failedCoverage([finding]));
    }
    for (const added of [changed, null]) {
      const report = run(inputOf(built, [...classic, added as SignedDecisionRecord]), f.config, f.records());
      assert.deepEqual(whole(report), {
        ...failedCoverage(["presented-object-malformed/anchorRecords[3]"]),
        warnings: ["unauthenticated-issuer/anchorRecords"],
      });
    }
  });

  it("two swapped records break the SHA-256 links", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const swapped = [classic[1]!, classic[0]!, classic[2]!];
    const report = run(inputOf(built, swapped), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([`receipt-chain-break/${classic[0]!.claims.nonce}`, `receipt-chain-break/${classic[2]!.claims.nonce}`]),
    );
  });

  it("one record changed after signing is refused in step 3 and is in no step 6 check", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const changed = { ...classic[1]!, claims: { ...classic[1]!.claims, reasonCode: "changed" } };
    const report = run(inputOf(built, [classic[0]!, changed, classic[2]!]), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${classic[1]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        `receipt-chain-break/${classic[2]!.claims.nonce}`,
      ]),
    );
  });

  it("one record signed by a key outside anchorIssuer is issuer-key-mismatch of its nonce", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const foreign = classicRecord(f.otherReceipt, {
      nonce: classic[1]!.claims.nonce,
      prevRecordHash: classic[1]!.claims.prevRecordHash,
      timestampMs: classic[1]!.claims.timestampMs,
      ref: classic[1]!.claims.ref ?? "ref-c1",
    });
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, [classic[0]!, foreign, classic[2]!]), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${foreign.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        `receipt-chain-break/${classic[2]!.claims.nonce}`,
      ]),
    );
  });
});

describe("SHA-512 anchor coverage: step 3 refuses one record", () => {
  async function refuseAt(index: number | "only") {
    const f = await sha512Fixture();
    const classic = index === "only" ? await classicChain(f.receipt, 1) : await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const at = index === "only" ? 0 : index;
    const foreign = classicRecord(f.otherReceipt, {
      nonce: classic[at]!.claims.nonce,
      prevRecordHash: classic[at]!.claims.prevRecordHash,
      timestampMs: classic[at]!.claims.timestampMs,
      ref: classic[at]!.claims.ref ?? "ref-c",
    });
    const presented = classic.map((item, i) => (i === at ? foreign : item));
    return { f, classic, presented, report: run(inputOf(built, presented), f.config, issuerRecords(f.receipt.edPem)) };
  }

  it("refusing the first record leaves the later verified records; count fails and the first remaining link is not compared with the refused one", async () => {
    if (!requirePositiveRuntime()) return;
    const { report, classic } = await refuseAt(0);
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${classic[0]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
      ]),
    );
  });

  it("refusing a middle record leaves a verified neighbour pair whose SHA-256 link does not hold", async () => {
    if (!requirePositiveRuntime()) return;
    const { report, classic } = await refuseAt(1);
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${classic[1]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        `receipt-chain-break/${classic[2]!.claims.nonce}`,
      ]),
    );
  });

  it("refusing the last record changes the verified head and the range start", async () => {
    if (!requirePositiveRuntime()) return;
    const { report, classic } = await refuseAt(2);
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${classic[2]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        "receipt-chain-break/prevRecordHash",
      ]),
    );
  });

  it("refusing the only record leaves an empty verified list: count and head fail, range start is not checked by step 6", async () => {
    if (!requirePositiveRuntime()) return;
    const { report, classic } = await refuseAt("only");
    assert.deepEqual(
      whole(report),
      failedCoverage([
        `issuer-key-mismatch/${classic[0]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
      ]),
    );
  });

  it("the four refusals give four different whole reports", async () => {
    if (!requirePositiveRuntime()) return;
    const first = await refuseAt(0);
    const middle = await refuseAt(1);
    const last = await refuseAt(2);
    const only = await refuseAt("only");
    // The first remaining record is not compared with the refused one, so the
    // first-record refusal has no chain break. The middle refusal leaves two
    // verified neighbours whose SHA-256 link does not hold. The last refusal
    // changes the verified head and the range start. The only-record refusal
    // leaves an empty verified list, so step 6 does not check the range start.
    assert.deepEqual(
      whole(first.report),
      failedCoverage([
        `issuer-key-mismatch/${first.classic[0]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
      ]),
    );
    assert.deepEqual(
      whole(middle.report),
      failedCoverage([
        `issuer-key-mismatch/${middle.classic[1]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        `receipt-chain-break/${middle.classic[2]!.claims.nonce}`,
      ]),
    );
    assert.deepEqual(
      whole(last.report),
      failedCoverage([
        `issuer-key-mismatch/${last.classic[2]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        "receipt-chain-break/prevRecordHash",
      ]),
    );
    assert.deepEqual(
      whole(only.report),
      failedCoverage([
        `issuer-key-mismatch/${only.classic[0]!.claims.nonce}`,
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
      ]),
    );
    const shots = [first, middle, last, only].map((item) => JSON.stringify(whole(item.report)));
    assert.equal(new Set(shots).size, 4);
  });
});

describe("SHA-512 anchor coverage: empty list against the signed count", () => {
  it("anchorRecords empty while the anchor counts one fails count and head", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, []), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
      ]),
    );
  });

  it("a non-empty list while the anchor counts none fails count, head and range start", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, []);
    const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(report),
      failedCoverage([
        "checkpoint-total-mismatch/anchor-count",
        "checkpoint-total-mismatch/anchor",
        "checkpoint-head-mismatch/anchor-head",
        "receipt-chain-break/prevRecordHash",
      ]),
    );
  });
});

describe("SHA-512 anchor coverage: the anchor refused, and the core's link", () => {
  it("a bad PQ half of the anchor is failed, and step 6 does not run", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const bad = { ...built.anchor, pqCoseHex: "00" };
    const report = run(inputOf({ ...built, anchor: bad }, classic), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), failedCoverage(["pq-signature-bad/anchor", "checkpoint-total-mismatch/checkpoint-chain-0"]));
  });

  it("a required SLH-DSA object absent is failed, and step 6 does not run", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    const report = run(inputOf(built, classic), config, issuerRecords(f.receipt.edPem));
    assert.equal(report.findings.some((item) => item.detail === "slh-absent" && item.id === "anchor"), true);
    assert.deepEqual(
      whole(report),
      failedCoverage(["pq-signature-missing/checkpoints[0]", "pq-signature-missing/anchor", "window-coverage/n-range---------"]),
    );
  });

  it("an optional SLH-DSA object of another checkpoint is its own finding: the anchor stands and coverage is passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, { checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }] } });
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const object = helpers.slhObject(built.range.checkpoint, slh);
    const report = run(inputOf(built, classic, { anchorCheckpointSlh: object }), config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), { ...failedCoverage(["pq-suite-mismatch/anchorCheckpointSlh"]), coverage: "passed" });
  });

  it("an anchor with no attested checkpoint after it is failed from step 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const none = run(inputOf(built, classic, { checkpoints: [] }), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(none),
      failedCoverage(["window-coverage/anchor", "window-coverage/n-range---------"], "unconditional"),
    );
    const bad = { ...built.range.checkpoint, pqCoseHex: "00" };
    const refused = run(inputOf(built, classic, { checkpoints: [bad] }), f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(
      whole(refused),
      failedCoverage(["pq-signature-bad/checkpoints[0]", "window-coverage/anchor", "window-coverage/n-range---------"]),
    );
  });

  it("an anchor whose link does not fit the first checkpoint is failed from step 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    const other = await signAnchor(f, classic, { prevCheckpointHash: helpers.sha512Hex("other-anchor") });
    const report = run(
      { ...inputOf(built, classic), anchorCheckpoint: other },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(
      whole(report),
      failedCoverage(["window-coverage/anchor", "checkpoint-total-mismatch/checkpoint-chain-0"], "unconditional"),
    );
  });

  it("an anchor whose epoch does not fit is failed from step 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const core = await coreSha512();
    const api = await checkpointSha512();
    const builtAnchor = buildCheckpointClaims(
      3,
      classic,
      ANCHOR_START,
      ANCHOR_END,
      null,
      totalsFromDecisionRecords,
      (record) => core.decisionRecordHashSha512(record),
    );
    const anchor = api.signHybridCheckpointSha512(builtAnchor, f.checkpoint.ed, f.checkpoint.pq);
    const start = core.decisionRecordHashSha512(classic[0]!);
    const range = await rangeAfter(f, anchor, start);
    const { extract, trust } = await soundExtract([range.record]);
    const report = run(
      {
        receipts: [range.record],
        checkpoints: [range.checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: start,
        anchorCheckpoint: anchor,
        anchorRecords: classic,
        extract,
        trust,
      },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(
      whole(report),
      failedCoverage(["window-coverage/anchor", "checkpoint-total-mismatch/checkpoint-chain-0"], "unconditional"),
    );
  });

  it("an anchor whose end does not fit is failed from step 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const core = await coreSha512();
    const api = await checkpointSha512();
    const builtAnchor = buildCheckpointClaims(
      1,
      classic,
      ANCHOR_START,
      ANCHOR_END - 1,
      null,
      totalsFromDecisionRecords,
      (record) => core.decisionRecordHashSha512(record),
    );
    const anchor = api.signHybridCheckpointSha512(builtAnchor, f.checkpoint.ed, f.checkpoint.pq);
    const start = core.decisionRecordHashSha512(classic[0]!);
    const range = await rangeAfter(f, anchor, start);
    const { extract, trust } = await soundExtract([range.record]);
    const report = run(
      {
        receipts: [range.record],
        checkpoints: [range.checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: start,
        anchorCheckpoint: anchor,
        anchorRecords: classic,
        extract,
        trust,
      },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(
      whole(report),
      failedCoverage(["window-coverage/anchor", "checkpoint-total-mismatch/checkpoint-chain-0"], "unconditional"),
    );
  });
});

describe("SHA-512 anchor coverage: colliding names stay passed", () => {
  for (const nonce of ["anchor", "anchor-count", "anchor-head", "prevRecordHash"] as const) {
    it(`a range record with nonce ${nonce} and a finding of its own leaves coverage passed`, async () => {
      if (!requirePositiveRuntime()) return;
      const f = await sha512Fixture();
      const classic = await classicChain(f.receipt, 1);
      const core = await coreSha512();
      const built = await soundRange(f, classic);
      const record = core.signHybridDecisionRecordSha512(
        claims512({ prevRecordHash: built.start, nonce, timestampMs: RANGE_TS, ref: "ref-1" }),
        f.receipt.ed,
        f.receipt.pq,
      );
      const api = await checkpointSha512();
      const claims = buildCheckpointClaims(
        2,
        [record.receipt],
        NOW,
        END,
        checkpointHashSha512(built.anchor.checkpoint as never),
        totalsFromDecisionRecords,
        () => core.decisionRecordHashSha512(record.receipt),
      );
      const checkpoint = api.signHybridCheckpointSha512(
        { ...claims, chainHeadHash: core.decisionRecordHashSha512(record.receipt) },
        f.checkpoint.ed,
        f.checkpoint.pq,
      );
      const report = run(
        {
          receipts: [record],
          checkpoints: [checkpoint],
          profile: DECISION_PROFILE,
          prevRecordHash: built.start,
          anchorCheckpoint: built.anchor,
          anchorRecords: classic,
        },
        f.config,
        issuerRecords(f.receipt.edPem),
      );
      assert.deepEqual(whole(report), {
        ok: false,
        findings: [`decision-without-effect/${nonce}`],
        warnings: ["unauthenticated-extract/extract"],
        guarantee: "conditional",
        counts: unmatchedCounts(1, 0, 0),
        member: true,
        coverage: "passed",
      });
    });
  }

  it("a range record with the nonce of an anchor record and a finding of its own leaves coverage passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const core = await coreSha512();
    const built = await soundRange(f, classic);
    const record = core.signHybridDecisionRecordSha512(
      claims512({
        prevRecordHash: built.start,
        nonce: classic[0]!.claims.nonce,
        timestampMs: RANGE_TS,
        ref: "ref-1",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const api = await checkpointSha512();
    const claims = buildCheckpointClaims(
      2,
      [record.receipt],
      NOW,
      END,
      checkpointHashSha512(built.anchor.checkpoint as never),
      totalsFromDecisionRecords,
      () => core.decisionRecordHashSha512(record.receipt),
    );
    const checkpoint = api.signHybridCheckpointSha512(
      { ...claims, chainHeadHash: core.decisionRecordHashSha512(record.receipt) },
      f.checkpoint.ed,
      f.checkpoint.pq,
    );
    const report = run(
      {
        receipts: [record],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: built.start,
        anchorCheckpoint: built.anchor,
        anchorRecords: classic,
      },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(whole(report), {
      ok: false,
      findings: [`decision-without-effect/${classic[0]!.claims.nonce}`],
      warnings: ["unauthenticated-extract/extract"],
      guarantee: "conditional",
      counts: unmatchedCounts(1, 0, 0),
      member: true,
      coverage: "passed",
    });
  });

  it("a decision-without-effect on a later record of the range leaves coverage passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const core = await coreSha512();
    const built = await soundRange(f, classic);
    const first = built.range.record;
    const second = core.signHybridDecisionRecordSha512(
      claims512({
        nonce: nonceOf("n-later"),
        prevRecordHash: core.decisionRecordHashSha512(first.receipt),
        timestampMs: RANGE_TS + 1,
        ref: "ref-2",
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    const api = await checkpointSha512();
    const claims = buildCheckpointClaims(
      2,
      [first.receipt, second.receipt],
      NOW,
      END,
      checkpointHashSha512(built.anchor.checkpoint as never),
      totalsFromDecisionRecords,
      () => core.decisionRecordHashSha512(second.receipt),
    );
    const checkpoint = api.signHybridCheckpointSha512(
      { ...claims, chainHeadHash: core.decisionRecordHashSha512(second.receipt) },
      f.checkpoint.ed,
      f.checkpoint.pq,
    );
    const { extract, trust } = await soundExtract([first]);
    const report = run(
      {
        receipts: [first, second],
        checkpoints: [checkpoint],
        profile: DECISION_PROFILE,
        prevRecordHash: built.start,
        anchorCheckpoint: built.anchor,
        anchorRecords: classic,
        extract,
        trust,
      },
      f.config,
      issuerRecords(f.receipt.edPem),
    );
    assert.deepEqual(whole(report), {
      ok: false,
      findings: [`decision-without-effect/${second.receipt.claims.nonce}`],
      warnings: [],
      guarantee: "unconditional",
      counts: unmatchedCounts(2, 1, 1),
      member: true,
      coverage: "passed",
    });
  });
});

describe("SHA-512 anchor coverage: no member", () => {
  it("a policy refusal has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    assert.deepEqual(whole(run(inputOf(built, classic), null, issuerRecords(f.receipt.edPem))), refusedNoMember("presented-object-malformed/policy"));
  });

  it("an unreadable pin is a runtime-side refusal with no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    assert.deepEqual(
      whole(
        run(
          inputOf(built, classic),
          { mode: "hybrid", issuerId: "x", receiptPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }], checkpointPairs: [{ ed25519Spki: "no", mlDsa87Spki: "no" }] },
          issuerRecords(f.receipt.edPem),
        ),
      ),
      refusedNoMember("trust-key-unreadable/issuer"),
    );
  });

  it("an input that is not data has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(whole(run(null, f.config, issuerRecords(f.receipt.edPem))), refusedNoMember("presented-object-malformed/input"));
  });

  it("a records refusal has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(whole(run(f.input(), f.config, null)), refusedNoMember("presented-object-malformed/records"));
  });

  it("check 2 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    assert.deepEqual(
      whole(run(inputOf(built, classic), f.config, { identity: "SHA512", anchorIssuer: { publicKeyPem: f.receipt.edPem } })),
      refusedNoMember("presented-object-malformed/records.identity"),
    );
  });

  it("check 3 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(
      whole(run(f.input(), f.config, { identity: "sha512", anchorIssuer: { publicKeyPem: "not-a-key" } })),
      refusedNoMember("presented-object-malformed/records.anchorIssuer"),
    );
  });

  it("check 4 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(
      whole(run({ receipts: f.input().receipts, checkpoints: f.input().checkpoints }, f.config, f.records())),
      refusedNoMember("presented-object-malformed/records.identity"),
    );
  });

  it("check 5 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(
      whole(run({ ...f.input(), inclusionReceipts: [] }, f.config, f.records())),
      refusedNoMember("presented-object-malformed/inclusionReceipts"),
    );
  });

  it("check 6 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(
      whole(run({ ...f.input(), erasureRecords: [{}] }, f.config, f.records())),
      refusedNoMember("presented-object-malformed/erasureRecords"),
    );
  });

  it("check 7 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    assert.deepEqual(
      whole(run({ ...f.input(), extract, trust }, f.config, { identity: "sha512", strict: true })),
      refusedNoMember("presented-object-malformed/records.effect"),
    );
  });

  it("check 8 has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(
      whole(run({ ...f.input(), prevRecordHash: "00".repeat(32) }, f.config, f.records())),
      refusedNoMember("presented-object-malformed/prevRecordHash"),
    );
  });

  it("a run without anchorRecords has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { extract, trust } = await soundExtract([f.record]);
    const report = run({ ...f.input(), extract, trust }, f.config, f.records());
    assert.deepEqual(whole(report), {
      ok: true,
      findings: [],
      warnings: [],
      guarantee: "unconditional",
      counts: soundCounts(1),
      member: false,
      coverage: undefined,
    });
  });

  it("a run without identity has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    assert.deepEqual(whole(run(f.input(), f.config, {})), refusedNoMember("presented-object-malformed/records.identity"));
    const publicReport = auditHybrid(f.input() as never, f.config, {});
    assert.equal("anchorCoverage" in publicReport, false);
  });

  it("a safety-net report has no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 1);
    const built = await soundRange(f, classic);
    const report = run({ ...inputOf(built, classic), extract: {} }, f.config, issuerRecords(f.receipt.edPem));
    assert.deepEqual(whole(report), refusedNoMember("presented-object-malformed/input"));
  });

  it("a fault inside the core's walk is the safety-net report, with no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const { sha512CoreFns } = await import("../packages/audit/src/hybrid-audit.ts");
    const fns = sha512CoreFns();
    const runCore = fns.runCore;
    fns.runCore = (input, identity) => {
      (identity as { checkpointHash: () => never }).checkpointHash = () => {
        throw new Error("fault");
      };
      return runCore(input, identity);
    };
    try {
      const report = run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem));
      assert.deepEqual(whole(report), refusedNoMember("presented-object-malformed/input"));
    } finally {
      fns.runCore = runCore;
    }
    assert.deepEqual(whole(run(inputOf(built, classic), f.config, issuerRecords(f.receipt.edPem))), passedSound());
  });

  it("a runtime without ML-DSA-87 is refused before evidence, with no member", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const child = spawnSync(
      process.execPath,
      [
        "--conditions=cedulon-internal",
        "--input-type=module",
        "-e",
        `import { readFileSync } from "node:fs";
        import { setPqProbeFaultForTests } from "@cedulon/cose";
        import { auditHybridSha512 } from "@cedulon/audit/hybrid-audit-sha512";
        setPqProbeFaultForTests("verify");
        const [input, policy, records] = JSON.parse(readFileSync(0, "utf8"));
        const report = auditHybridSha512(input, policy, records);
        console.log(JSON.stringify(report));`,
      ],
      { cwd: process.cwd(), encoding: "utf8", input: JSON.stringify([{ ...f.input(), anchorRecords: [] }, f.config, issuerRecords(f.receipt.edPem)]) },
    );
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(whole(JSON.parse(child.stdout) as Report), refusedNoMember("pq-unsupported-runtime/runtime"));
  });

  it("the public auditHybrid refuses empty evidence under identity, and auditWindowsHybrid still refuses identity", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const hybrid = auditHybrid({ receipts: [], checkpoints: [] } as never, f.config, { identity: "sha512" } as never);
    assert.deepEqual(whole(hybrid as Report), refusedNoMember("presented-object-malformed/input"));
    assert.equal(hybrid.findings[0]?.detail, "hybrid-evidence-empty");
    const windows = auditWindowsHybrid({ windows: [] } as never, f.config, { identity: "sha512" } as never);
    assert.equal(windows.ok, false);
    assert.deepEqual(codes(windows.findings), ["presented-object-malformed/records"]);
    assert.deepEqual(codes(windows.warnings), []);
    assert.equal(windows.guarantee, "conditional");
    assert.deepEqual(windows.windows, []);
    assert.equal(windows.resolved, 0);
    assert.equal("anchorCoverage" in windows, false);
  });
});

describe("SHA-512 anchor coverage: verification counts", () => {
  it("each anchor record is verified once per key tried, stopping at the first that verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const second = makePair();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const before = calls.verifyDecisionRecord ?? 0;
    const report = run(inputOf(built, classic), f.config, {
      identity: "sha512",
      anchorIssuer: { publicKeyPem: [second.edPem, f.receipt.edPem] },
    });
    assert.deepEqual(whole(report), passedSound());
    assert.equal((calls.verifyDecisionRecord ?? 0) - before, 6);
  });

  it("when the first key verifies, the second is not tried", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const second = makePair();
    const classic = await classicChain(f.receipt, 3);
    const built = await soundRange(f, classic);
    const before = calls.verifyDecisionRecord ?? 0;
    const report = run(inputOf(built, classic), f.config, {
      identity: "sha512",
      anchorIssuer: { publicKeyPem: [f.receipt.edPem, second.edPem] },
    });
    assert.deepEqual(whole(report), passedSound());
    assert.equal((calls.verifyDecisionRecord ?? 0) - before, 3);
  });
});

describe("SHA-512 anchor coverage: stored reports", () => {
  it("audit and auditHybrid on the stored reports of H5a stay byte for byte", () => {
    for (const [name, item] of Object.entries(h5aEqualityInputs)) {
      if (item.kind !== "audit" && item.kind !== "auditHybrid") continue;
      if (item.hybrid && !requirePositiveRuntime()) continue;
      const live = JSON.stringify(runH5aEqualityCase(name));
      assert.equal(live, h5aEqualityReports[name], name);
    }
  });

  it("a run without identity reads no noteAnchorLinkFailure it does not own", () => {
    // Ed25519 alone: this case also runs where ML-DSA is absent.
    const pair = ed25519Pair();
    const keys = pemSigner(pair.privateKeyPem, pair.publicKeyPem);
    const sign = (epoch: number, startMs: number, endMs: number) =>
      signCheckpoint(buildCheckpointClaims(epoch, [], startMs, endMs, null, totalsFromDecisionRecords), keys);
    const input = {
      receipts: [],
      checkpoints: [sign(3, NOW, END)],
      anchorCheckpoint: sign(1, ANCHOR_START, ANCHOR_END - 1),
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      profile: DECISION_PROFILE,
    };
    const own = audit(input as never);
    assert.deepEqual(codes(own.findings).filter((x) => x === "window-coverage/anchor").length, 3);
    let reads = 0;
    Object.defineProperty(Object.prototype, "noteAnchorLinkFailure", { configurable: true, get: () => void (reads += 1) });
    try {
      assert.equal(JSON.stringify(audit(input as never)), JSON.stringify(own));
      assert.equal(JSON.stringify(audit({ ...input, checkpoints: [] } as never)).includes('"id":"anchor"'), true);
    } finally {
      delete (Object.prototype as unknown as Record<string, unknown>).noteAnchorLinkFailure;
    }
    assert.equal(reads, 0);
  });
});

void emptyCounts;
void claims256;
