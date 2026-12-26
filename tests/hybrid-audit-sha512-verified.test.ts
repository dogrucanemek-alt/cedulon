/**
 * Verified objects of the SHA-512 audit stage: each record and checkpoint
 * once, the pair that verified, anchor records under the carried key or
 * under anchorIssuer, SLH-DSA objects judged from the classic octets, and
 * copies the stage owns.
 *
 * Verifier calls are counted by a load hook on the built packages, so the
 * hook is registered before any package loads.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";
import type { HybridDecisionRecord } from "@cedulon/core";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridAuditSha512VerifiedCalls: Calls }).__hybridAuditSha512VerifiedCalls = calls;

const COUNTED: ReadonlyArray<readonly [string, string, string]> = [
  ["/packages/core/dist/decision-record-sha512.js", "export function verifyHybridDecisionRecordSha512WithClassic(evidence, policy) {", "record"],
  ["/packages/checkpoint/dist/checkpoint-sha512.js", "export function verifyHybridCheckpointSha512WithClassic(evidence, policy) {", "checkpoint"],
  ["/packages/core/dist/decision-record.js", "export function verifyDecisionRecord(signed, expectedDeciderKeyPem) {", "anchor"],
];

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const targets = COUNTED.filter(([file]) => path.includes(file));
    if (targets.length === 0) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    for (const [, needle, name] of targets) {
      if (!source.includes(needle)) throw new Error(`count hook: ${name} not found in ${url}`);
      const mutate =
        name === "anchor"
          ? `\n    { const m = globalThis.__hybridAuditSha512MutatePem; if (typeof m === "function") m(); }`
          : name === "record"
            ? `\n    { const m = globalThis.__hybridAuditSha512MutateAtRecord; if (typeof m === "function") m(); }`
            : "";
      source = source.replace(
        needle,
        `${needle}\n    { const c = globalThis.__hybridAuditSha512VerifiedCalls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }${mutate}`,
      );
    }
    return { ...loaded, source };
  },
});

const { signHybridDecisionRecord } = await import("@cedulon/core");
const { requirePositiveRuntime } = await import("./pq-fixtures.ts");
const { claims512, classicRecord, coreSha512, makePair, policyOf, sha512Fixture, slhKeys, slhObject } = await import(
  "./helpers/hybrid-audit-sha512.ts"
);

type Rec = Record<string, unknown>;
const stage = await import("../packages/audit/src/hybrid-audit-sha512.ts");
await import("../packages/audit/src/index.ts");

type Finding = { code: string; id: string; detail: string };
type Octets = { classicOctets: () => Uint8Array };
type KeyExport = { export: (o: { type: "spki"; format: "pem" }) => Buffer | string };
type VerifiedRecord = Octets & {
  index: number;
  claims: Rec;
  pair: { edKey: KeyExport; pqKey: KeyExport };
  publicKeyPem: unknown;
};
type PreparedValue = {
  records: VerifiedRecord[];
  checkpoints: VerifiedRecord[];
  anchor: VerifiedRecord | undefined;
  anchorRecords: Array<Octets & { index: number; claims: Rec; key: string }>;
  findings: Finding[];
  prevRecordHash: string | null;
  anchorRecordsPresented: boolean;
  warning: Finding | undefined;
  passedThrough: Rec;
  submittedReceipts: number;
};
type Result = { ok: false; finding: Finding } | { ok: true; prepared: PreparedValue };

function prepare(input: unknown, policy: unknown, records: unknown): Result {
  return (stage as unknown as { prepareHybridSha512Input: (i: unknown, p: unknown, r: unknown) => Result }).prepareHybridSha512Input(
    input,
    policy,
    records,
  );
}

function counted(fn: () => Result): { value: Result; calls: Calls } {
  const before = { ...calls };
  const value = fn();
  const out: Calls = {};
  for (const [, , name] of COUNTED) out[name] = (calls[name] ?? 0) - (before[name] ?? 0);
  return { value, calls: out };
}

function pemOf(key: KeyExport): string {
  return key.export({ type: "spki", format: "pem" }).toString();
}

async function secondCheckpoint(f: Awaited<ReturnType<typeof sha512Fixture>>) {
  const core = await coreSha512();
  const checkpointApi = await (await import("./helpers/hybrid-audit-sha512.ts")).checkpointSha512();
  const { buildCheckpointClaims, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
  const record = core.signHybridDecisionRecordSha512(claims512({ nonce: "n-second".padEnd(16, "-") }), f.receipt.ed, f.receipt.pq);
  const hash2 = core.decisionRecordHashSha512(record.receipt);
  const built = buildCheckpointClaims(2, [record.receipt], 1_700_000_000_000, 1_700_003_600_000, null, totalsFromDecisionRecords, () => hash2);
  const checkpoint = checkpointApi.signHybridCheckpointSha512(
    { ...built, chainHeadHash: hash2, prevCheckpointHash: null },
    f.checkpoint.ed,
    f.checkpoint.pq,
  );
  return { record, checkpoint };
}

describe("SHA-512 audit stage: verified objects", () => {
  it("a valid input gives the prepared value", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(f.input(), f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.records.length, 1);
    assert.equal(result.prepared.checkpoints.length, 1);
    assert.equal(result.prepared.prevRecordHash, null);
    assert.equal(result.prepared.anchorRecordsPresented, false);
    assert.equal(result.prepared.findings.length, 0);
    assert.equal(result.prepared.submittedReceipts, 1);
    assert.equal(result.prepared.records[0]!.publicKeyPem, f.record.receipt.publicKeyPem);
    assert.equal(result.prepared.checkpoints[0]!.publicKeyPem, f.signedCheckpoint.checkpoint.publicKeyPem);
  });

  it("the presented publicKeyPem is kept beside the pair, not made from it", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = f.otherReceipt.edPem;
    const record = { ...f.record, receipt: { ...f.record.receipt, publicKeyPem: other } };
    const checkpoint = {
      ...f.signedCheckpoint,
      checkpoint: { ...f.signedCheckpoint.checkpoint, publicKeyPem: f.otherCheckpoint.edPem },
    };
    const result = prepare(
      { receipts: [record], checkpoints: [checkpoint], profile: f.input().profile, anchorCheckpoint: checkpoint },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.records[0]!.publicKeyPem, other);
    assert.notEqual(result.prepared.records[0]!.publicKeyPem, pemOf(result.prepared.records[0]!.pair.edKey));
    assert.equal(result.prepared.checkpoints[0]!.publicKeyPem, f.otherCheckpoint.edPem);
    assert.equal(result.prepared.anchor?.publicKeyPem, f.otherCheckpoint.edPem);
  });

  it("submittedReceipts counts every presented record object, refused ones included", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const refused = { hybrid: 1, receipt: f.record.receipt, pqCoseHex: "00" };
    const result = prepare(
      { receipts: [f.record, refused, "skip"], checkpoints: [f.signedCheckpoint], profile: f.input().profile },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.submittedReceipts, 2);
    assert.equal(result.prepared.records.length, 1);
    assert.equal(result.prepared.findings.length, 2);
  });

  it("each record and checkpoint is verified once", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, calls: n } = counted(() => prepare(f.input(), f.config, f.records()));
    assert.equal(value.ok, true);
    assert.equal(n.record, 1);
    assert.equal(n.checkpoint, 1);
    assert.equal(n.anchor ?? 0, 0);
  });

  it("with two receipt pairs the pair named is the one that verified", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { config } = policyOf([f.otherReceipt, f.receipt], f.checkpoint);
    const result = prepare(f.input(), config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(pemOf(result.prepared.records[0]!.pair.edKey), f.receipt.edPem);
    assert.equal(pemOf(result.prepared.records[0]!.pair.pqKey), f.receipt.pqPem);
  });

  it("with two checkpoint pairs the pair named is the one that verified", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { config } = policyOf(f.receipt, [f.otherCheckpoint, f.checkpoint]);
    const result = prepare(f.input(), config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(pemOf(result.prepared.checkpoints[0]!.pair.edKey), f.checkpoint.edPem);
    assert.equal(pemOf(result.prepared.checkpoints[0]!.pair.pqKey), f.checkpoint.pqPem);
  });

  it("a valid record names both keys of the pair that verified, Ed25519 and ML-DSA-87", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(f.input(), f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(pemOf(result.prepared.records[0]!.pair.edKey), f.receipt.edPem);
    assert.equal(pemOf(result.prepared.records[0]!.pair.pqKey), f.receipt.pqPem);
    assert.equal(pemOf(result.prepared.checkpoints[0]!.pair.edKey), f.checkpoint.edPem);
    assert.equal(pemOf(result.prepared.checkpoints[0]!.pair.pqKey), f.checkpoint.pqPem);
  });

  it("an empty anchorRecords list is presented and gives no warning", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [] }, f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.anchorRecordsPresented, true);
    assert.equal(result.prepared.warning, undefined);
  });

  it("an anchor record whose carried key does not verify it, without anchorIssuer, is presented-object-malformed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = makePair();
    const signed = classicRecord(f.receipt);
    const foreign = { ...signed, publicKeyPem: other.edPem };
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [foreign] },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.code, "presented-object-malformed");
    assert.equal(result.prepared.findings[0]?.id, "anchorRecords[0]");
    assert.equal(result.prepared.findings[0]?.detail, "anchor-records-invalid");
  });

  it("no anchorIssuer with a non-empty list gives the one warning unauthenticated-issuer / anchorRecords", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.warning?.code, "unauthenticated-issuer");
    assert.equal(result.prepared.warning?.id, "anchorRecords");
  });

  it("an anchor record under a second anchorIssuer key verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const second = makePair();
    const record = classicRecord(second);
    const { value, calls: n } = counted(() =>
      prepare(
        { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [record] },
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: [f.receipt.edPem, second.edPem] } },
      ),
    );
    assert.equal(value.ok, true);
    if (!value.ok) return;
    assert.equal(value.prepared.findings.length, 0);
    assert.equal(value.prepared.anchorRecords[0]?.key, second.edPem);
    assert.equal(n.anchor, 2);
  });

  it("an anchor record that verifies under none is issuer-key-mismatch with the nonce as id", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = makePair();
    const foreign = classicRecord(other, { nonce: "foreign-nonce-01" });
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [foreign] },
      f.config,
      { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } },
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.code, "issuer-key-mismatch");
    assert.equal(result.prepared.findings[0]?.id, "foreign-nonce-01");
  });

  it("a version 1 record is the verifier refusal with id receipts[0]", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const v1 = signHybridDecisionRecord(
      {
        decider: "decider-1",
        subject: "subject-1",
        requestHash: "a".repeat(64),
        policyHash: "a".repeat(64),
        inputsHash: null,
        decision: "allow",
        reasonCode: "ok",
        ref: "ref-1",
        effectHash: "a".repeat(64),
        timestampMs: 1_700_000_000_000,
        nonce: "n-v1".padEnd(16, "-"),
        prevRecordHash: null,
        effectClass: "payment",
      },
      f.receipt.ed,
      f.receipt.pq,
    );
    const result = prepare({ ...f.input(), receipts: [v1] }, f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.id, "receipts[0]");
    assert.equal(result.prepared.findings[0]?.detail, "pair-version");
  });

  it("a classic object is the verifier refusal with id receipts[0]", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare({ ...f.input(), receipts: [f.classic] }, f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.id, "receipts[0]");
    assert.equal(result.prepared.findings[0]?.detail, "legacy-object");
  });

  it("a swapped PQ half is the verifier refusal with id receipts[0]", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const core = await coreSha512();
    const other = core.signHybridDecisionRecordSha512(claims512({ nonce: "n-other".padEnd(16, "-") }), f.receipt.ed, f.receipt.pq);
    const swapped: HybridDecisionRecord = { hybrid: 1, receipt: f.record.receipt, pqCoseHex: other.pqCoseHex };
    const result = prepare({ ...f.input(), receipts: [swapped] }, f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.code, "pq-suite-mismatch");
    assert.equal(result.prepared.findings[0]?.id, "receipts[0]");
    assert.equal(result.prepared.findings[0]?.detail, "payload");
    assert.equal(result.prepared.records.length, 0);
  });

  it("changing the caller's object after the call changes no claims and no octets in the prepared value", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = f.input();
    const result = prepare(input, f.config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const claims = result.prepared.records[0]!.claims;
    const before = claims.nonce;
    const octets = result.prepared.records[0]!.classicOctets();
    const first = octets[0];
    (f.record.receipt.claims as { nonce: string }).nonce = "mutated-nonce-000";
    f.record.receipt.coseHex = "00";
    octets[0] = (first ?? 0) ^ 0xff;
    assert.equal(result.prepared.records[0]!.claims.nonce, before);
    assert.equal(result.prepared.records[0]!.classicOctets()[0], first);
    assert.equal(Object.isFrozen(result.prepared.records[0]!.claims), true);
  });
});

describe("SHA-512 audit stage: SLH-DSA objects", () => {
  it("objects in another order still match by the digest of the classic octets", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const core = await coreSha512();
    const checkpointApi = await (await import("./helpers/hybrid-audit-sha512.ts")).checkpointSha512();
    const secondRecord = core.signHybridDecisionRecordSha512(claims512({ nonce: "n-second".padEnd(16, "-") }), f.receipt.ed, f.receipt.pq);
    const { buildCheckpointClaims, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
    const hash2 = core.decisionRecordHashSha512(secondRecord.receipt);
    const built = buildCheckpointClaims(2, [secondRecord.receipt], 1_700_000_000_000, 1_700_003_600_000, null, totalsFromDecisionRecords, () => hash2);
    const secondCp = checkpointApi.signHybridCheckpointSha512(
      { ...built, chainHeadHash: hash2, prevCheckpointHash: null },
      f.checkpoint.ed,
      f.checkpoint.pq,
    );
    const firstSlh = slhObject(f.signedCheckpoint, slh);
    const secondSlh = slhObject(secondCp, slh);
    const result = prepare(
      { receipts: [f.record, secondRecord], checkpoints: [f.signedCheckpoint, secondCp], profile: f.input().profile, checkpointSlh: [secondSlh, firstSlh] },
      config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.filter((finding) => finding.detail.startsWith("slh-")).length, 0);
  });

  it("a duplicate SLH object is slh-duplicate", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const first = slhObject(f.signedCheckpoint, slh);
    const otherHex = `${first.slhCoseHex.slice(0, -1)}${first.slhCoseHex.endsWith("0") ? "1" : "0"}`;
    const result = prepare(
      { ...f.input(), checkpointSlh: [first, { slh: 1, slhCoseHex: otherHex }] },
      config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-duplicate"), true);
  });

  it("a missing required SLH object is slh-absent", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const result = prepare(f.input(), config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-absent"), true);
    assert.equal(result.prepared.checkpoints.length, 0);
  });

  it("the anchor SLH object is judged against the anchor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const other = await secondCheckpoint(f);
    const object = slhObject(f.signedCheckpoint, slh);
    const base = { ...f.input(), checkpointSlh: [object], anchorCheckpoint: other.checkpoint };
    const own = prepare({ ...base, anchorCheckpointSlh: slhObject(other.checkpoint, slh) }, config, f.records());
    assert.equal(own.ok, true);
    if (!own.ok) return;
    assert.deepEqual(own.prepared.findings, []);
    assert.equal(own.prepared.anchor?.claims.epoch, 2);
    // The object of the checkpoint in the list is not the anchor's.
    const swapped = prepare({ ...base, anchorCheckpointSlh: object }, config, f.records());
    assert.equal(swapped.ok, true);
    if (!swapped.ok) return;
    assert.deepEqual(swapped.prepared.findings.map((x) => [x.id, x.detail]), [
      ["anchorCheckpointSlh", "slh-pair-digest"],
      ["anchor", "slh-absent"],
    ]);
    assert.equal(swapped.prepared.anchor, undefined);
  });

  it("the findings of checkpointSlh come before the anchor's, and the anchor's object right after it, as today", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const rest = { checkpointSlh: [{}], anchorCheckpoint: {}, anchorCheckpointSlh: {} };
    const result = prepare({ ...f.input(), ...rest }, config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const ids = result.prepared.findings.map((x) => x.id);
    assert.deepEqual(ids, ["checkpointSlh[0]", "checkpoints[0]", "anchor", "anchorCheckpointSlh"]);
    // Today's layer on the same shapes, with a checkpoint of today's pair.
    const { buildCheckpointClaims, signHybridCheckpoint, totalsFromDecisionRecords } = await import("@cedulon/checkpoint");
    const claims = buildCheckpointClaims(1, [f.classic], 1_700_000_000_000, 1_700_003_600_000, null, totalsFromDecisionRecords);
    const checkpoint = signHybridCheckpoint(claims, f.checkpoint.ed, f.checkpoint.pq);
    const today = prepare({ ...f.input(), receipts: [], checkpoints: [checkpoint], ...rest }, config, {}) as unknown as {
      ok: boolean;
      today: { findings: Finding[] };
    };
    assert.equal(today.ok, true);
    assert.deepEqual(today.today.findings.map((x) => [x.id, x.detail]), result.prepared.findings.map((x) => [x.id, x.detail]));
  });

  it("required SLH absent for a checkpoint leaves prepared.checkpoints empty", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const result = prepare(f.input(), config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-absent" && finding.id === "checkpoints[0]"), true);
    assert.deepEqual(result.prepared.checkpoints, []);
  });

  it("required SLH absent for the anchor leaves prepared.anchor absent", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = await secondCheckpoint(f);
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const object = slhObject(f.signedCheckpoint, slh);
    const result = prepare(
      {
        receipts: [f.record],
        checkpoints: [f.signedCheckpoint],
        profile: f.input().profile,
        checkpointSlh: [object],
        anchorCheckpoint: other.checkpoint,
      },
      config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-absent" && finding.id === "anchor"), true);
    assert.equal(result.prepared.anchor, undefined);
    assert.equal(result.prepared.checkpoints.length, 1);
  });

  it("one of two checkpoints refused as slh-absent keeps the other with its own index", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = await secondCheckpoint(f);
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const secondSlh = slhObject(other.checkpoint, slh);
    const result = prepare(
      {
        receipts: [f.record, other.record],
        checkpoints: [f.signedCheckpoint, other.checkpoint],
        profile: f.input().profile,
        checkpointSlh: [secondSlh],
      },
      config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-absent" && finding.id === "checkpoints[0]"), true);
    assert.deepEqual(result.prepared.checkpoints.map((checkpoint) => checkpoint.index), [1]);
    assert.equal(result.prepared.checkpoints[0]?.claims.epoch, 2);
  });

  it("an SLH object over the wrong checkpoint is slh-pair-digest", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = await secondCheckpoint(f);
    const slh = slhKeys();
    const { config } = policyOf(f.receipt, f.checkpoint, {
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    });
    const wrong = slhObject(other.checkpoint, slh);
    const result = prepare({ ...f.input(), checkpointSlh: [wrong] }, config, f.records());
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings.some((finding) => finding.detail === "slh-pair-digest"), true);
    assert.equal(result.prepared.checkpoints.length, 0);
  });
});

describe("SHA-512 audit stage: prepared copies, freeze, issuer keys, nonce ids", () => {
  it("with two pinned issuer keys the first success does not try the second", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const second = makePair();
    const { value, calls: n } = counted(() =>
      prepare(
        { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] },
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: [f.receipt.edPem, second.edPem] } },
      ),
    );
    assert.equal(value.ok, true);
    if (!value.ok) return;
    assert.equal(value.prepared.findings.length, 0);
    assert.equal(value.prepared.anchorRecords[0]?.key, f.receipt.edPem);
    assert.equal(n.anchor, 1);
  });

  it("an anchor record without a readable nonce under a pin has id anchorRecords[0]", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = makePair();
    const foreign = classicRecord(other);
    const presented = { ...foreign, claims: { ...foreign.claims, nonce: 1 } };
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [presented] },
      f.config,
      { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } },
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.code, "issuer-key-mismatch");
    assert.equal(result.prepared.findings[0]?.id, "anchorRecords[0]");
  });

  it("an anchor record without a readable nonce without a pin has id anchorRecords[0]", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = makePair();
    const presented = { ...f.classic, publicKeyPem: other.edPem, claims: { ...f.classic.claims, nonce: 1 } };
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [presented] },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.prepared.findings[0]?.code, "presented-object-malformed");
    assert.equal(result.prepared.findings[0]?.id, "anchorRecords[0]");
    assert.equal(result.prepared.findings[0]?.detail, "anchor-records-invalid");
  });

  it("changing nested checkpoint totals, anchor totals and an anchor-record nonce after the call changes none of them", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const anchor = (await secondCheckpoint(f)).checkpoint;
    const totalsOf = (checkpoint: typeof anchor) => checkpoint.checkpoint.claims.totals as unknown as Record<string, string>;
    const expected = { checkpoint: { ...totalsOf(f.signedCheckpoint) }, anchor: { ...totalsOf(anchor) }, nonce: f.classic.claims.nonce };
    assert.equal(Object.keys(expected.checkpoint).length > 0 && Object.keys(expected.anchor).length > 0, true);
    const result = prepare(
      { ...f.input(), anchorCheckpoint: anchor, anchorRecords: [f.classic] },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    for (const totals of [totalsOf(f.signedCheckpoint), totalsOf(anchor)]) {
      for (const key of Object.keys(totals)) totals[key] = "999";
    }
    (f.classic.claims as { nonce: string }).nonce = "mutated-nonce-000";
    assert.deepEqual({ ...(result.prepared.checkpoints[0]!.claims.totals as Rec) }, expected.checkpoint);
    assert.deepEqual({ ...(result.prepared.anchor!.claims.totals as Rec) }, expected.anchor);
    assert.equal(result.prepared.anchorRecords[0]!.claims.nonce, expected.nonce);
  });

  it("the prepared carriers and their elements are frozen and passedThrough stays open", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] },
      f.config,
      f.records(),
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const prepared = result.prepared;
    assert.equal(Object.isFrozen(prepared), true);
    assert.equal(Object.isFrozen(prepared.records), true);
    assert.equal(Object.isFrozen(prepared.records[0]), true);
    assert.equal(Object.isFrozen(prepared.checkpoints), true);
    assert.equal(Object.isFrozen(prepared.checkpoints[0]), true);
    assert.equal(Object.isFrozen(prepared.anchorRecords), true);
    assert.equal(Object.isFrozen(prepared.anchorRecords[0]), true);
    assert.equal(Object.isFrozen(prepared.findings), true);
    assert.equal(Object.isFrozen(prepared.anchor), true);
    assert.equal(Object.isFrozen(prepared.warning), true);
    assert.equal(Object.isFrozen(prepared.passedThrough), false);
    prepared.passedThrough.extra = true;
    assert.equal(prepared.passedThrough.extra, true);
  });

  it("a finding of the prepared value is frozen, not only the list that holds it", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(
      { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] },
      f.config,
      { identity: "sha512", anchorIssuer: { publicKeyPem: makePair().edPem } },
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.deepEqual(result.prepared.findings.map((x) => [x.code, x.id]), [["issuer-key-mismatch", f.classic.claims.nonce]]);
    assert.equal(Object.isFrozen(result.prepared.findings[0]), true);
  });

  it("the key that was checked is the key that is used when the caller list changes before the first anchor record", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const list = [f.receipt.edPem];
    const hooks = globalThis as unknown as { __hybridAuditSha512MutateAtRecord?: () => void };
    // Runs inside the verification of the hybrid record: after the check of the
    // list, before the first anchor record picks its key.
    hooks.__hybridAuditSha512MutateAtRecord = () => {
      list[0] = f.checkpoint.edPem;
    };
    try {
      const result = prepare(
        { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] },
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: list } },
      );
      assert.equal(result.ok, true);
      if (!result.ok) return;
      assert.equal(list[0], f.checkpoint.edPem);
      assert.deepEqual(result.prepared.findings, []);
      assert.deepEqual(result.prepared.anchorRecords.map((x) => x.key), [f.receipt.edPem]);
    } finally {
      delete hooks.__hybridAuditSha512MutateAtRecord;
    }
  });

  it("the key that was checked is the key that is used when the caller list changes at first verification", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const other = makePair();
    const list = [f.receipt.edPem];
    (globalThis as unknown as { __hybridAuditSha512MutatePem?: () => void }).__hybridAuditSha512MutatePem = () => {
      list[0] = other.edPem;
    };
    try {
      const result = prepare(
        {
          ...f.input(),
          anchorCheckpoint: f.signedCheckpoint,
          anchorRecords: [f.classic, classicRecord(f.receipt, { nonce: "n-second".padEnd(16, "-") })],
        },
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: list } },
      );
      assert.equal(result.ok, true);
      if (!result.ok) return;
      assert.equal(result.prepared.findings.length, 0);
      // The second record is judged after the change, under the key that was checked.
      assert.deepEqual(result.prepared.anchorRecords.map((x) => x.key), [f.receipt.edPem, f.receipt.edPem]);
      assert.equal(list[0], other.edPem);
    } finally {
      delete (globalThis as unknown as { __hybridAuditSha512MutatePem?: () => void }).__hybridAuditSha512MutatePem;
    }
  });
});

void (0 as unknown as Rec);
