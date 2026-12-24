/**
 * Public `auditHybrid` under `identity` and `anchorIssuer`: the same report as
 * the internal SHA-512 entry, the reads of policy, records and input, the
 * refusals of those two names, the throw scope, the public types, the
 * unconditional `./sha512` entries, and a packed install without a custom
 * condition.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

import {
  AUDIT_MAX_RECEIPTS,
  DECISION_PROFILE,
  auditHybrid,
  auditWindowsHybrid,
  type AuditReport,
  type HybridRecordOptions,
  type HybridRecordsAuditInput,
  type HybridSha512AuditInput,
  type HybridSha512RecordOptions,
} from "@cedulon/audit";
import { buildCheckpointClaims, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { createHybridPolicy, type HybridPolicyConfig } from "@cedulon/cose";
import { decisionRecordHash, signDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import { generateEffectExtractKeys } from "@cedulon/effect-extract";
import { signHybridManifest } from "@cedulon/manifest";
import {
  END,
  NOW,
  claims256,
  claims512,
  makePair,
  policyOf,
  sha512Fixture,
  sha512Hex,
} from "./helpers/hybrid-audit-sha512.ts";
import { holderEvidence } from "./helpers/blinded-holder.ts";
import { apiHolder } from "./helpers/hybrid-holder-api.ts";
import { npmCli } from "./helpers/npm-cli.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";
import { runBounded } from "../scripts/bounded-run.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ANCHOR_START = NOW - 3_600_000;
const ANCHOR_END = NOW;
const RANGE_TS = NOW + 1_800_000;

function nonceOf(label: string): string {
  return label.padEnd(16, "-");
}

function findingOf(report: AuditReport): { code: string; id: string; detail: string } {
  const finding = report.findings[0];
  assert.ok(finding);
  return { code: finding.code, id: finding.id, detail: finding.detail };
}

async function coreSha512() {
  return (await import("@cedulon/core/decision-record-sha512")) as {
    signHybridDecisionRecordSha512: typeof import("@cedulon/core/decision-record-sha512").signHybridDecisionRecordSha512;
    decisionRecordHashSha512: typeof import("@cedulon/core/decision-record-sha512").decisionRecordHashSha512;
  };
}

async function checkpointSha512() {
  return (await import("@cedulon/checkpoint/checkpoint-sha512")) as {
    signHybridCheckpointSha512: typeof import("@cedulon/checkpoint/checkpoint-sha512").signHybridCheckpointSha512;
    checkpointHashSha512: typeof import("@cedulon/checkpoint/checkpoint-sha512").checkpointHashSha512;
  };
}

async function signSha512Extract(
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

async function classicChain(pair: ReturnType<typeof makePair>, count: number): Promise<SignedDecisionRecord[]> {
  const records: SignedDecisionRecord[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i += 1) {
    const record = signDecisionRecord(
      claims256({
        nonce: nonceOf(`n-classic-${i}`),
        prevRecordHash: prev,
        timestampMs: ANCHOR_START + 1_800_000,
        ref: `ref-c${i}`,
      }),
      { publicKeyPem: pair.edPem, sign: (bytes) => pair.ed.sign(bytes) },
    );
    records.push(record);
    prev = decisionRecordHash(record);
  }
  return records;
}

/** Three SHA-512 records after `classic`. `from`, when given, is the start they name in place of the last classic record. */
async function sha512Range(
  f: Awaited<ReturnType<typeof sha512Fixture>>,
  classic: SignedDecisionRecord[],
  from?: string | null,
) {
  const core = await coreSha512();
  const api = await checkpointSha512();
  const builtAnchor = buildCheckpointClaims(
    1,
    classic,
    ANCHOR_START,
    ANCHOR_END,
    null,
    totalsFromDecisionRecords,
    (record) => core.decisionRecordHashSha512(record),
  );
  const anchor = api.signHybridCheckpointSha512({ ...builtAnchor }, f.checkpoint.ed, f.checkpoint.pq);
  const last = classic[classic.length - 1];
  const after = last === undefined ? sha512Hex("empty-anchor-start") : core.decisionRecordHashSha512(last);
  const start = from === undefined ? after : from;
  const records = [];
  let prev = start;
  for (let i = 0; i < 3; i += 1) {
    const record = core.signHybridDecisionRecordSha512(
      claims512({
        prevRecordHash: prev,
        nonce: nonceOf(`n-sha512-${i}`),
        timestampMs: RANGE_TS,
        ref: `ref-s${i}`,
      }),
      f.receipt.ed,
      f.receipt.pq,
    );
    records.push(record);
    prev = core.decisionRecordHashSha512(record.receipt);
  }
  const built = buildCheckpointClaims(
    2,
    records.map((item) => item.receipt),
    NOW,
    END,
    api.checkpointHashSha512(anchor.checkpoint),
    totalsFromDecisionRecords,
    (record) => core.decisionRecordHashSha512(record),
  );
  const checkpoint = api.signHybridCheckpointSha512(
    {
      ...built,
      chainHeadHash: core.decisionRecordHashSha512(records[records.length - 1]!.receipt),
      prevCheckpointHash: api.checkpointHashSha512(anchor.checkpoint),
    },
    f.checkpoint.ed,
    f.checkpoint.pq,
  );
  const keys = generateEffectExtractKeys();
  const rows = records.map((item) => ({
    ref: item.receipt.claims.ref ?? "ref-1",
    effectHash: item.receipt.claims.effectHash ?? "",
    effectClass: item.receipt.claims.effectClass ?? "payment",
    timestampMs: item.receipt.claims.timestampMs,
  }));
  const extract = await signSha512Extract(rows, keys);
  const trust = { publicKeyPem: keys.publicKeyPem, accountId: "decider-1", railId: "pay", windowStartMs: NOW, windowEndMs: END };
  return {
    input: {
      receipts: records,
      checkpoints: [checkpoint],
      prevRecordHash: start,
      anchorCheckpoint: anchor,
      anchorRecords: classic,
      extract,
      trust,
    },
    records,
    checkpoint,
    anchor,
    extract,
    trust,
  };
}

type ProfileKind = "absent" | "genuine" | "plain copy" | "spread copy";

function applyProfile(input: Record<string, unknown>, kind: ProfileKind, profile: typeof DECISION_PROFILE): Record<string, unknown> {
  const copy = { ...input };
  if (kind === "absent") {
    delete copy.profile;
    return copy;
  }
  if (kind === "genuine") {
    copy.profile = profile;
    return copy;
  }
  if (kind === "plain copy") {
    copy.profile = JSON.parse(JSON.stringify({ id: profile.id, words: profile.words }));
    return copy;
  }
  copy.profile = { ...profile };
  return copy;
}

function childReport(kind: "public" | "internal", payload: unknown): unknown {
  const source =
    kind === "public"
      ? `import { readFileSync } from "node:fs";
         import { auditHybrid, DECISION_PROFILE } from "@cedulon/audit";
         import { createHybridPolicy } from "@cedulon/cose";
         const payload = JSON.parse(readFileSync(0, "utf8"));
         const input = payload.input;
         if (payload.profile === "genuine") input.profile = DECISION_PROFILE;
         else if (payload.profile === "plain copy") input.profile = JSON.parse(JSON.stringify({ id: DECISION_PROFILE.id, words: DECISION_PROFILE.words }));
         else if (payload.profile === "spread copy") input.profile = { ...DECISION_PROFILE };
         else delete input.profile;
         if (payload.notData) input.extra = () => 1;
         const records = { ...payload.records };
         if (payload.effectConfig) {
           const built = createHybridPolicy(payload.effectConfig);
           if (!built.ok) throw new Error(built.code);
           records.effect = built.policy;
         }
         if (payload.witnessConfig) {
           const built = createHybridPolicy(payload.witnessConfig);
           if (!built.ok) throw new Error(built.code);
           records.witness = built.policy;
         }
         const report = auditHybrid(input, payload.policy, records);
         process.stdout.write(JSON.stringify(report));`
      : `import { readFileSync } from "node:fs";
         import { DECISION_PROFILE } from "@cedulon/audit";
         import { auditHybridSha512 } from "@cedulon/audit/hybrid-audit-sha512";
         import { createHybridPolicy } from "@cedulon/cose";
         const payload = JSON.parse(readFileSync(0, "utf8"));
         const input = payload.input;
         if (payload.profile === "genuine") input.profile = DECISION_PROFILE;
         else if (payload.profile === "plain copy") input.profile = JSON.parse(JSON.stringify({ id: DECISION_PROFILE.id, words: DECISION_PROFILE.words }));
         else if (payload.profile === "spread copy") input.profile = { ...DECISION_PROFILE };
         else delete input.profile;
         if (payload.notData) input.extra = () => 1;
         const records = { ...payload.records };
         if (payload.effectConfig) {
           const built = createHybridPolicy(payload.effectConfig);
           if (!built.ok) throw new Error(built.code);
           records.effect = built.policy;
         }
         if (payload.witnessConfig) {
           const built = createHybridPolicy(payload.witnessConfig);
           if (!built.ok) throw new Error(built.code);
           records.witness = built.policy;
         }
         const report = auditHybridSha512(input, payload.policy, records);
         process.stdout.write(JSON.stringify(report));`;
  const args =
    kind === "internal"
      ? ["--conditions=cedulon-internal", "--input-type=module", "-e", source]
      : ["--input-type=module", "-e", source];
  const result = spawnSync(process.execPath, args, {
    cwd: root,
    encoding: "utf8",
    input: JSON.stringify(payload),
  });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function bothReports(payload: unknown): { publicReport: unknown; internalReport: unknown } {
  return { publicReport: childReport("public", payload), internalReport: childReport("internal", payload) };
}

describe("public auditHybrid against the internal SHA-512 entry", () => {
  it("a range of three SHA-512 records with its checkpoint and an anchor over three classic records is ok and passed", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const payload = {
      input: built.input,
      policy: f.config,
      records: { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } },
      profile: "genuine" as const,
    };
    const { publicReport, internalReport } = bothReports(payload);
    assert.deepEqual(publicReport, internalReport);
    const report = publicReport as AuditReport;
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.anchorCoverage, "passed");
  });

  it("each refusal before evidence gives the same whole report", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const base = {
      input: built.input,
      policy: f.config,
      records: { identity: "sha512" },
      profile: "genuine" as const,
    };
    const cases: Array<{ name: string; id: string; detail: string; payload: Record<string, unknown> }> = [
      { name: "policy", id: "policy", detail: "hybrid-policy-invalid", payload: { ...base, policy: { mode: "hybrid" } } },
      { name: "records extra", id: "records", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: "sha512", extra: true } } },
      { name: "not-data", id: "input", detail: "not-data", payload: { ...base, notData: true } },
      { name: "issuerTrust", id: "issuerTrust", detail: "hybrid-issuer-trust", payload: { ...base, input: { ...built.input, issuerTrust: { publicKeyPem: f.receipt.edPem } } } },
      { name: "plain profile", id: "profile", detail: "hybrid-profile", payload: { ...base, profile: "plain copy" } },
      { name: "spread profile", id: "input", detail: "not-data", payload: { ...base, profile: "spread copy" } },
      { name: "absent profile", id: "records.identity", detail: "hybrid-policy-invalid", payload: { ...base, profile: "absent" } },
      { name: "records on input", id: "records", detail: "record-pairs-not-input", payload: { ...base, input: { ...built.input, records: {} } } },
      { name: "identity SHA512", id: "records.identity", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: "SHA512" } } },
      { name: "identity 512", id: "records.identity", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: 512 } } },
      { name: "identity null", id: "records.identity", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: null } } },
      { name: "anchorIssuer alone", id: "records.anchorIssuer", detail: "hybrid-policy-invalid", payload: { ...base, records: { anchorIssuer: { publicKeyPem: f.receipt.edPem } } } },
      {
        name: "unreadable anchorIssuer",
        id: "records.anchorIssuer",
        detail: "hybrid-policy-invalid",
        payload: { ...base, records: { identity: "sha512", anchorIssuer: { publicKeyPem: "not-a-key" } } },
      },
      { name: "inclusionReceipts", id: "inclusionReceipts", detail: "hybrid-policy-invalid", payload: { ...base, input: { ...built.input, inclusionReceipts: [] } } },
      { name: "witnessTrust", id: "witnessTrust", detail: "hybrid-policy-invalid", payload: { ...base, input: { ...built.input, witnessTrust: { publicKeyPem: f.receipt.edPem } } } },
      { name: "layer2", id: "layer2", detail: "hybrid-policy-invalid", payload: { ...base, input: { ...built.input, layer2: [] } } },
      { name: "records.witness", id: "records.witness", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: "sha512" }, witnessConfig: f.config } },
      { name: "records.effect", id: "records.effect", detail: "hybrid-policy-invalid", payload: { ...base, records: { identity: "sha512" }, effectConfig: f.config } },
      { name: "erasureRecords", id: "erasureRecords", detail: "hybrid-policy-invalid", payload: { ...base, input: { ...built.input, erasureRecords: [{}] } } },
      {
        name: "strict unpaired",
        id: "records.effect",
        detail: "strict-unpaired",
        payload: { ...base, records: { identity: "sha512", strict: true } },
      },
      { name: "prevRecordHash", id: "prevRecordHash", detail: "malformed-prev-record-hash", payload: { ...base, input: { ...built.input, prevRecordHash: "a".repeat(64) } } },
      {
        name: "anchorRecords without anchor",
        id: "anchorRecords",
        detail: "anchor-records-invalid",
        payload: { ...base, input: { ...built.input, anchorCheckpoint: undefined } },
      },
    ];
    for (const item of cases) {
      const { publicReport, internalReport } = bothReports(item.payload);
      assert.deepEqual(publicReport, internalReport, item.name);
      const report = publicReport as AuditReport;
      assert.deepEqual(report.findings, [{ code: "presented-object-malformed", id: item.id, detail: item.detail }], item.name);
      assert.equal(report.ok, false, item.name);
      assert.equal(report.counts.receipts.attested, 0, item.name);
      assert.equal(Object.hasOwn(report, "anchorCoverage"), false, item.name);
    }
  });

  it("a failing step 2, step 3 and step 6 give the same whole report", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const records = { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } };
    const step2 = {
      input: {
        ...built.input,
        anchorCheckpoint: { ...built.anchor, pqCoseHex: "00" },
      },
      policy: f.config,
      records,
      profile: "genuine" as const,
    };
    const badClassic = classic.map((item, index) => (index === 1 ? { ...item, coseHex: item.coseHex.replace(/.$/, item.coseHex.endsWith("0") ? "1" : "0") } : item));
    const step3 = { input: { ...built.input, anchorRecords: badClassic }, policy: f.config, records, profile: "genuine" as const };
    const step6 = {
      input: { ...built.input, anchorRecords: classic.slice(0, 2) },
      policy: f.config,
      records,
      profile: "genuine" as const,
    };
    const count = ["checkpoint-total-mismatch", "anchor-count"];
    const totals = ["checkpoint-total-mismatch", "anchor"];
    for (const [name, payload, expected] of [
      ["step 2", step2, [["pq-signature-bad", "anchor"], ["checkpoint-total-mismatch", "checkpoint-chain-0"]]],
      ["step 3", step3, [["issuer-key-mismatch", nonceOf("n-classic-1")], count, totals, ["receipt-chain-break", nonceOf("n-classic-2")]]],
      ["step 6", step6, [count, totals, ["checkpoint-head-mismatch", "anchor-head"], ["receipt-chain-break", "prevRecordHash"]]],
    ] as const) {
      const { publicReport, internalReport } = bothReports(payload);
      assert.deepEqual(publicReport, internalReport, name);
      const report = publicReport as AuditReport;
      assert.deepEqual(report.findings.map((finding) => [finding.code, finding.id]), expected, name);
      assert.equal(report.ok, false, name);
      assert.equal(report.counts.receipts.attested, 3, name);
      assert.equal(report.anchorCoverage, "failed", name);
    }
  });

  it("a run without anchorRecords gives the same whole report", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = { ...built.input };
    delete (input as { anchorRecords?: unknown }).anchorRecords;
    const payload = {
      input,
      policy: f.config,
      records: { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } },
      profile: "genuine" as const,
    };
    const { publicReport, internalReport } = bothReports(payload);
    assert.deepEqual(publicReport, internalReport);
    const report = publicReport as AuditReport;
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.counts.receipts.attested, 3);
    assert.equal(Object.hasOwn(report, "anchorCoverage"), false);
  });
});

const MANIFEST_BODY = {
  description: "terms",
  amount: "1",
  currency: "EUR",
  acceptanceCriteriaHash: "ab".repeat(32),
  cancelCondition: "none",
  expiresAtMs: END,
  ap2MandateHash: "cd".repeat(32),
};

function idsOf(list: ReadonlyArray<{ code: string; id: string }>): string[] {
  return list.map((item) => `${item.code}/${item.id}`);
}

describe("the manifest pair on a SHA-512 run", () => {
  async function setup() {
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const publisher = makePair();
    const other = makePair();
    const manifest = signHybridManifest(MANIFEST_BODY, publisher.ed, publisher.pq);
    const mixed = signHybridManifest(MANIFEST_BODY, publisher.ed, other.pq);
    const { policy: pair } = policyOf(publisher, publisher);
    const run = (presented: unknown, options: Record<string, unknown>, over: Record<string, unknown> = {}): AuditReport =>
      auditHybrid(
        {
          ...built.input,
          profile: DECISION_PROFILE,
          manifest: presented,
          manifestTrust: { publicKeyPem: publisher.edPem },
          ...over,
        } as unknown as HybridSha512AuditInput,
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem }, ...options } as HybridSha512RecordOptions,
      );
    return { classic, manifest, mixed, pair, run };
  }

  it("accepts a hybrid manifest and gives the report of its classic half", async () => {
    if (!requirePositiveRuntime()) return;
    const { manifest, pair, run } = await setup();
    const report = run(manifest, { manifest: pair });
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.deepEqual(idsOf(report.warnings), ["manifest-covers-no-receipt/manifest"]);
    assert.deepEqual(report, run(manifest.receipt, {}));
    // Without the pair the wrapper is not a manifest that the publisher's key verifies.
    assert.deepEqual(idsOf(run(manifest, {}).findings), ["manifest-key-mismatch/manifest"]);
  });

  it("refuses a manifest without its ML-DSA-87 half, and one with another key's, by name and leaves it out", async () => {
    if (!requirePositiveRuntime()) return;
    const { manifest, mixed, pair, run } = await setup();
    const left = run(undefined, {});
    for (const [presented, code, detail] of [
      [manifest.receipt, "pq-signature-missing", "legacy-object"],
      [mixed, "issuer-key-mismatch", "kid"],
    ] as const) {
      const report = run(presented, { manifest: pair });
      assert.equal(report.ok, false);
      assert.deepEqual(report.findings, [{ code, id: "manifest", detail }]);
      assert.deepEqual(report.warnings, left.warnings);
      assert.equal(report.anchorCoverage, "passed");
    }
  });

  it("refuses the stripped manifest under strict too, after the anchor records and before the coverage step", async () => {
    if (!requirePositiveRuntime()) return;
    const { classic, manifest, pair, run } = await setup();
    const hex = classic[2]!.coseHex;
    const unsigned = { ...classic[2]!, coseHex: `${hex.slice(0, -1)}${hex.endsWith("0") ? "1" : "0"}` };
    const strict = run(
      manifest.receipt,
      { manifest: pair, strict: true },
      { extract: undefined, trust: undefined, anchorRecords: [classic[0], classic[1], unsigned] },
    );
    const ids = idsOf(strict.findings);
    assert.deepEqual(ids.slice(0, 3), [
      `issuer-key-mismatch/${classic[2]!.claims.nonce}`,
      "pq-signature-missing/manifest",
      "checkpoint-total-mismatch/anchor-count",
    ]);
    assert.equal(strict.anchorCoverage, "failed");
  });
});

describe("the start of a SHA-512 range against the head its anchor signs, without anchorRecords", () => {
  const BREAK = {
    code: "receipt-chain-break",
    id: "prevRecordHash",
    detail: "prevRecordHash does not equal the chainHeadHash of the anchor",
  };

  async function runFrom(
    classicCount: number,
    from: string | null | undefined,
    over: Record<string, unknown> = {},
    without: readonly string[] = [],
  ) {
    const f = await sha512Fixture();
    const built = await sha512Range(f, await classicChain(f.receipt, classicCount), from);
    const input: Record<string, unknown> = { ...built.input, profile: DECISION_PROFILE, ...over };
    delete input.anchorRecords;
    for (const name of without) delete input[name];
    return auditHybrid(input as unknown as HybridSha512AuditInput, f.config, { identity: "sha512" });
  }

  it("a range that starts elsewhere has one finding, although its own records follow each other", async () => {
    if (!requirePositiveRuntime()) return;
    for (const from of [sha512Hex("another-start"), null]) {
      const report = await runFrom(3, from);
      assert.deepEqual(report.findings, [BREAK]);
      assert.equal(report.ok, false);
      assert.equal(Object.hasOwn(report, "anchorCoverage"), false);
    }
  });

  it("an absent and an undefined prevRecordHash are null", async () => {
    if (!requirePositiveRuntime()) return;
    assert.deepEqual((await runFrom(3, null, {}, ["prevRecordHash"])).findings, [BREAK]);
    assert.deepEqual((await runFrom(3, null, { prevRecordHash: undefined })).findings, [BREAK]);
  });

  it("an anchor over no record signs no head, so any start stands", async () => {
    if (!requirePositiveRuntime()) return;
    const report = await runFrom(0, undefined);
    assert.deepEqual(report.findings, []);
    assert.equal(report.ok, true);
  });

  it("a range with no record is held to the anchor only when it names a start", async () => {
    if (!requirePositiveRuntime()) return;
    const none = { receipts: [], checkpoints: [], extract: undefined, trust: undefined };
    const silent = await runFrom(3, undefined, none, ["prevRecordHash"]);
    assert.deepEqual(idsOf(silent.findings), ["window-coverage/anchor"]);
    const right = await runFrom(3, undefined, none);
    assert.deepEqual(idsOf(right.findings), ["window-coverage/anchor"]);
    const wrong = await runFrom(3, undefined, { ...none, prevRecordHash: sha512Hex("another-start") });
    assert.deepEqual(idsOf(wrong.findings), ["receipt-chain-break/prevRecordHash", "window-coverage/anchor"]);
    assert.deepEqual(wrong.findings[0], BREAK);
  });

  it("a range whose every record is refused and that names no start has the refusals only", async () => {
    if (!requirePositiveRuntime()) return;
    const refused = { receipts: [{ hybrid: 1 }], checkpoints: [], extract: undefined, trust: undefined };
    const report = await runFrom(3, undefined, refused, ["prevRecordHash"]);
    assert.deepEqual(idsOf(report.findings), ["pq-suite-mismatch/receipts[0]", "window-coverage/anchor"]);
    assert.equal(report.ok, false);
  });
});

describe("options and members with nothing to check on a SHA-512 run", () => {
  it("rail, payee and holder, and the members they go with, leave the report as it is", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const built = await sha512Range(f, await classicChain(f.receipt, 3));
    const other = makePair();
    const { policy: pair } = policyOf(other, other);
    const run = (options: Record<string, unknown>, members: Record<string, unknown> = {}): AuditReport =>
      auditHybrid(
        { ...built.input, profile: DECISION_PROFILE, ...members } as unknown as HybridSha512AuditInput,
        f.config,
        { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem }, ...options } as HybridSha512RecordOptions,
      );
    const plain = run({});
    assert.equal(plain.ok, true, JSON.stringify(plain.findings));
    for (const options of [{ rail: pair }, { payee: pair }, { holder: true }]) {
      assert.deepEqual(run(options), plain, Object.keys(options)[0]);
    }
    for (const members of [
      { presentationAudience: "someone" },
      { payeeTrust: { publicKeyPem: other.edPem } },
      { trustedNowMs: END },
    ]) {
      assert.deepEqual(run({}, members), plain, Object.keys(members)[0]);
    }
  });

  it("what payee and holder would check is refused as a receipt, with and without them", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const record = (f.input() as { receipts: Array<{ receipt: Record<string, unknown> }> }).receipts[0]!;
    const other = makePair();
    const { policy: pair } = policyOf(other, other);
    const run = (presented: unknown, options: Record<string, unknown>): AuditReport =>
      auditHybrid(
        { ...f.input(), receipts: [presented], profile: DECISION_PROFILE } as unknown as HybridSha512AuditInput,
        f.config,
        { identity: "sha512", ...options } as HybridSha512RecordOptions,
      );
    const holder = apiHolder();
    const countersigned = { ...record, receipt: { ...record.receipt, counterCoseHex: "00" } };
    for (const [presented, detail] of [
      [countersigned, "wrapper-members"],
      [{ ...record, counterCoseHex: "00" }, "wrapper-members"],
      // A presentation as the wallet makes it, without and with its ML-DSA-87 half.
      [holderEvidence(holder), "protected-label"],
      [holderEvidence(holder, holder.holderPqCoseHex), "wrapper-members"],
    ] as const) {
      for (const options of [{}, { payee: pair }, { holder: true as const }]) {
        const report = run(presented, options);
        assert.equal(report.ok, false);
        assert.deepEqual(report.findings[0], { code: "pq-suite-mismatch", id: "receipts[0]", detail });
        assert.equal(report.counts.receipts.attested, 0);
      }
    }
    // Under strict, the countersignature asks for the pair before any evidence is read.
    assert.deepEqual(run(countersigned, { strict: true }).findings, [
      { code: "presented-object-malformed", id: "records.payee", detail: "strict-unpaired" },
    ]);
    assert.deepEqual(run(countersigned, { strict: true, payee: pair }).findings[0], {
      code: "pq-suite-mismatch",
      id: "receipts[0]",
      detail: "wrapper-members",
    });
  });
});

type ReadLog = string[];

function watchCall(
  run: (input: unknown, policy: unknown, records: unknown) => AuditReport,
  policy: HybridPolicyConfig,
  records: unknown,
  input: unknown,
): { log: ReadLog; report: AuditReport } {
  const log: ReadLog = [];
  const wrapPolicy: Record<string, unknown> = {};
  for (const key of Object.keys(policy)) {
    Object.defineProperty(wrapPolicy, key, {
      enumerable: true,
      configurable: true,
      get() {
        log.push(`policy.${key}`);
        return (policy as Record<string, unknown>)[key];
      },
    });
  }
  const recordsObj = records;
  const inputObj = input;
  const origOwn = Reflect.ownKeys;
  const origDesc = Object.getOwnPropertyDescriptor;
  const origProto = Object.getPrototypeOf;
  Reflect.ownKeys = function (target) {
    if (target === recordsObj) log.push("records.ownKeys");
    if (target === inputObj) log.push("input.ownKeys");
    return origOwn(target);
  };
  Object.getOwnPropertyDescriptor = function (target, key) {
    if (target === recordsObj) log.push(`records.desc:${String(key)}`);
    if (target === inputObj) log.push(`input.desc:${String(key)}`);
    return origDesc(target, key);
  };
  Object.getPrototypeOf = function (target) {
    if (target === recordsObj) log.push("records.proto");
    if (target === inputObj) log.push("input.proto");
    return origProto(target);
  };
  try {
    return { log, report: run(input, wrapPolicy, records) };
  } finally {
    Reflect.ownKeys = origOwn;
    Object.getOwnPropertyDescriptor = origDesc;
    Object.getPrototypeOf = origProto;
  }
}

const POLICY_READS: ReadLog = ["policy.mode", "policy.issuerId", "policy.receiptPairs", "policy.checkpointPairs"];
const TODAY_INPUT_READS: ReadLog = [
  "input.proto",
  "input.desc:profile",
  "input.proto",
  "input.ownKeys",
  "input.desc:receipts",
  "input.desc:checkpoints",
  "input.desc:extract",
  "input.desc:trust",
  "input.desc:profile",
  "input.proto",
];

const SHA512_INPUT_READS: ReadLog = [
  "input.proto",
  "input.desc:profile",
  "input.desc:anchorRecords",
  "input.proto",
  "input.ownKeys",
  "input.desc:receipts",
  "input.desc:checkpoints",
  "input.desc:prevRecordHash",
  "input.desc:anchorCheckpoint",
  "input.desc:anchorRecords",
  "input.desc:extract",
  "input.desc:trust",
  "input.desc:profile",
  "input.proto",
];

/** One call reads the policy, then the options, then the input. */
function readsOf(options: readonly string[], input: ReadLog): ReadLog {
  return [...POLICY_READS, "records.proto", "records.ownKeys", ...options.map((name) => `records.desc:${name}`), ...input];
}

describe("reads of policy, records and input", () => {
  it("options that were valid on the base keep the base read log", async () => {
    if (!requirePositiveRuntime()) return;
    const { h5aEqualityInputs, reviveH5aEqualityInput } = await import("./helpers/h5a-run-audit-equality.ts");
    const item = h5aEqualityInputs["hybrid-decision-acceptance"];
    assert.ok(item?.policy);
    const effect = createHybridPolicy(item.policy);
    assert.ok(effect.ok);
    // Each log is the one the same call gives on the commit before this part.
    for (const [records, options] of [
      [{}, []],
      [{ strict: true }, ["strict"]],
      [{ effect: effect.policy }, ["effect"]],
      [{ effect: effect.policy, strict: true }, ["effect", "strict"]],
    ] as const) {
      const { log, report } = watchCall(auditHybrid as never, item.policy, records, reviveH5aEqualityInput(item.input));
      assert.deepEqual(log, readsOf(options, TODAY_INPUT_READS), options.join());
      if (options.length === 0) assert.equal(report.ok, true, JSON.stringify(report.findings));
    }
  });

  it("the SHA-512 path reads policy once and records once", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    const records = { identity: "sha512" };
    const { log, report } = watchCall(auditHybrid as never, f.config, records, input);
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.deepEqual(log, readsOf(["identity"], SHA512_INPUT_READS));
  });

  it("a refused policy leaves no entry for records and input", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { log, report } = watchCall(auditHybrid as never, { mode: "hybrid" } as HybridPolicyConfig, { identity: "sha512" }, f.input());
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" });
    assert.equal(log.some((entry) => entry.startsWith("records.") || entry.startsWith("input.")), false);
  });

  it("records that the reader refuses leave no entry for input", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    const { log, report } = watchCall(auditHybrid as never, f.config, { extra: true }, input);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "records", detail: "hybrid-policy-invalid" });
    assert.equal(log.some((entry) => entry.startsWith("input.")), false);
  });

  it("a refused identity value still reads input, after the prechecks", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    const { log, report } = watchCall(auditHybrid as never, f.config, { identity: "SHA512" }, input);
    assert.deepEqual(findingOf(report), {
      code: "presented-object-malformed",
      id: "records.identity",
      detail: "hybrid-policy-invalid",
    });
    // Only a run under `identity: "sha512"` looks for `anchorRecords` before the prechecks.
    const early = SHA512_INPUT_READS.indexOf("input.desc:anchorRecords");
    const later = SHA512_INPUT_READS.filter((_, i) => i !== early);
    assert.deepEqual(log, readsOf(["identity"], later));
    const issuer = watchCall(
      auditHybrid as never,
      f.config,
      { identity: "sha512", anchorIssuer: { publicKeyPem: "not-a-key" } },
      applyProfile({ ...built.input }, "genuine", DECISION_PROFILE),
    );
    assert.deepEqual(findingOf(issuer.report), {
      code: "presented-object-malformed",
      id: "records.anchorIssuer",
      detail: "hybrid-policy-invalid",
    });
    assert.deepEqual(issuer.log, readsOf(["identity", "anchorIssuer"], SHA512_INPUT_READS));
  });

  it("an accessor on input is not-data and the getter is not called", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    Object.defineProperty(input, "receipts", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return f.input().receipts;
      },
    });
    const report = auditHybrid(input as never, f.config, { identity: "sha512" } as never);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "input", detail: "not-data" });
    assert.equal(calls, 0);
  });
});

describe("records identity and anchorIssuer through the public function", () => {
  it("a proxy records is refused and no trap is called", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let traps = 0;
    const records = new Proxy(
      { identity: "sha512" },
      {
        get() {
          traps += 1;
          return undefined;
        },
        ownKeys() {
          traps += 1;
          return ["identity"];
        },
        getOwnPropertyDescriptor() {
          traps += 1;
          return { value: "sha512", enumerable: true, configurable: true };
        },
        getPrototypeOf() {
          traps += 1;
          return Object.prototype;
        },
      },
    );
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    const report = auditHybrid(input as never, f.config, records as never);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "records", detail: "hybrid-policy-invalid" });
    assert.equal(traps, 0);
  });

  it("identity as a getter is not called", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const records = {
      get identity() {
        calls += 1;
        return "sha512";
      },
    };
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    const report = auditHybrid(input as never, f.config, records as never);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "records", detail: "hybrid-policy-invalid" });
    assert.equal(calls, 0);
  });

  it("identity that is not enumerable is refused", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const records = {};
    Object.defineProperty(records, "identity", { value: "sha512", enumerable: false });
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    const report = auditHybrid(input as never, f.config, records as never);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "records", detail: "hybrid-policy-invalid" });
  });

  it("identity only on the prototype is refused", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const records = Object.create({ identity: "sha512" });
    const input = applyProfile({ ...f.input() }, "genuine", DECISION_PROFILE);
    const report = auditHybrid(input as never, f.config, records as never);
    assert.deepEqual(findingOf(report), { code: "presented-object-malformed", id: "records", detail: "hybrid-policy-invalid" });
  });

  it("identity undefined is absent and the run is today's", async () => {
    if (!requirePositiveRuntime()) return;
    const { h5aEqualityInputs, reviveH5aEqualityInput, runH5aEqualityCase } = await import("./helpers/h5a-run-audit-equality.ts");
    const item = h5aEqualityInputs["hybrid-decision-acceptance"];
    assert.ok(item?.policy);
    const input = reviveH5aEqualityInput(item.input);
    const withUndefined = auditHybrid(input as never, item.policy, { identity: undefined } as never);
    const today = runH5aEqualityCase("hybrid-decision-acceptance") as AuditReport;
    assert.deepEqual(withUndefined, today);
  });

  it("anchorIssuer undefined alone is absent", async () => {
    if (!requirePositiveRuntime()) return;
    const { h5aEqualityInputs, reviveH5aEqualityInput, runH5aEqualityCase } = await import("./helpers/h5a-run-audit-equality.ts");
    const item = h5aEqualityInputs["hybrid-decision-acceptance"];
    assert.ok(item?.policy);
    const input = reviveH5aEqualityInput(item.input);
    const report = auditHybrid(input as never, item.policy, { anchorIssuer: undefined } as never);
    assert.deepEqual(report, runH5aEqualityCase("hybrid-decision-acceptance"));
  });

  it("identity and anchorIssuer both undefined are absent", async () => {
    if (!requirePositiveRuntime()) return;
    const { h5aEqualityInputs, reviveH5aEqualityInput, runH5aEqualityCase } = await import("./helpers/h5a-run-audit-equality.ts");
    const item = h5aEqualityInputs["hybrid-decision-acceptance"];
    assert.ok(item?.policy);
    const input = reviveH5aEqualityInput(item.input);
    const report = auditHybrid(input as never, item.policy, { identity: undefined, anchorIssuer: undefined } as never);
    assert.deepEqual(report, runH5aEqualityCase("hybrid-decision-acceptance"));
  });

  it("anchorIssuer alone is records.anchorIssuer", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    const report = auditHybrid(input as never, f.config, { anchorIssuer: { publicKeyPem: f.receipt.edPem } } as never);
    assert.deepEqual(findingOf(report), {
      code: "presented-object-malformed",
      id: "records.anchorIssuer",
      detail: "hybrid-policy-invalid",
    });
  });

  it("identity SHA512, 512 and null are records.identity", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    for (const identity of ["SHA512", 512, null]) {
      const report = auditHybrid(input as never, f.config, { identity } as never);
      assert.deepEqual(findingOf(report), {
        code: "presented-object-malformed",
        id: "records.identity",
        detail: "hybrid-policy-invalid",
      });
    }
  });

  it("two refusals at once keep the earlier one, strict among them", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    const strict = auditHybrid(input as never, f.config, { identity: "SHA512", strict: true } as never);
    assert.deepEqual(findingOf(strict), {
      code: "presented-object-malformed",
      id: "records.effect",
      detail: "strict-unpaired",
    });
    const identity = auditHybrid(input as never, f.config, { identity: "SHA512", anchorIssuer: { publicKeyPem: "no" } } as never);
    assert.deepEqual(findingOf(identity), {
      code: "presented-object-malformed",
      id: "records.identity",
      detail: "hybrid-policy-invalid",
    });
  });

  it("auditWindowsHybrid still refuses identity and anchorIssuer", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    for (const records of [{ identity: "sha512" }, { anchorIssuer: { publicKeyPem: f.receipt.edPem } }]) {
      const report = auditWindowsHybrid({ windows: [] } as never, f.config, records as never);
      assert.equal(report.findings[0]?.id, "records");
      assert.equal(report.findings[0]?.detail, "hybrid-policy-invalid");
    }
  });
});

describe("the throw scope of the public SHA-512 path", () => {
  it("audit-too-large after the dispatch is thrown to the caller", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input, receipts: Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => built.records[0]) }, "genuine", DECISION_PROFILE);
    assert.throws(
      () => auditHybrid(input as never, f.config, { identity: "sha512" } as never),
      (err: unknown) => (err as { code?: string }).code === "audit-too-large",
    );
  });

  it("a throw the run does not intend gives the safety-net report without anchorCoverage", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const classic = await classicChain(f.receipt, 3);
    const built = await sha512Range(f, classic);
    const input = applyProfile({ ...built.input }, "genuine", DECISION_PROFILE);
    const { sha512CoreFns } = await import("../packages/audit/dist/hybrid-audit.js");
    const fns = sha512CoreFns();
    const runCore = fns.runCore;
    fns.runCore = () => {
      throw new Error("fault");
    };
    try {
      const report = auditHybrid(input as never, f.config, { identity: "sha512" } as never);
      assert.equal(report.ok, false);
      assert.equal(Object.hasOwn(report, "anchorCoverage"), false);
      assert.equal(report.findings[0]?.detail, "the audit input or its configuration could not be read; no report could be computed");
    } finally {
      fns.runCore = runCore;
    }
  });
});

const typeCasesFile = join(root, "tests", "helpers", "hybrid-audit-sha512-public-types.ts").replaceAll("\\", "/");

/** The errors of the type cases, by the exported name on the line, with `edit` applied to the source first. */
function typeErrors(edit: (source: string) => string): Array<{ name: string; code: number }> {
  const config = ts.readConfigFile(join(root, "tsconfig.json"), ts.sys.readFile);
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  const source = edit(readFileSync(typeCasesFile, "utf8"));
  const lines = source.split("\n");
  const host = ts.createCompilerHost(parsed.options);
  const readSource = host.getSourceFile.bind(host);
  host.getSourceFile = (name, language, onError, create) =>
    name === typeCasesFile ? ts.createSourceFile(name, source, language) : readSource(name, language, onError, create);
  const program = ts.createProgram([typeCasesFile], parsed.options, host);
  const file = program.getSourceFile(typeCasesFile);
  assert.ok(file);
  return ts.getPreEmitDiagnostics(program, file).map((d) => {
    const line = d.start === undefined ? "" : lines[file.getLineAndCharacterOfPosition(d.start).line]!;
    return { name: /^export (?:const|function) (\w+)/.exec(line)?.[1] ?? line, code: d.code };
  });
}

describe("public SHA-512 types", () => {
  it("every accepted case compiles and every @ts-expect-error line has its error", () => {
    assert.deepEqual(typeErrors((source) => source), []);
  });

  it("without the @ts-expect-error lines the errors are exactly these", () => {
    assert.deepEqual(
      typeErrors((source) => source.replaceAll("// @ts-expect-error", "// expected:")),
      [
        { name: "wrappedShaLiteral", code: 2353 },
        { name: "unionShaLiteral", code: 2769 },
        { name: "windowsIdentityLiteral", code: 2353 },
        { name: "todayPrev", code: 2353 },
        { name: "numericPrev", code: 2322 },
        { name: "hybridAnchor", code: 2739 },
        { name: "wrongIdentity", code: 2322 },
        { name: "missingProfile", code: 2322 },
      ],
    );
  });

  it("the calls that compile without a literal give the report of the options they were given", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), profile: DECISION_PROFILE } as unknown as HybridSha512AuditInput;
    const records: HybridSha512RecordOptions = { identity: "sha512" };
    const direct = auditHybrid(input, f.config, records);
    assert.deepEqual(direct.findings.map((finding) => finding.code), ["decision-without-effect"]);
    assert.equal(direct.counts.receipts.attested, 1);

    const wrapped = (...args: Parameters<typeof auditHybrid>): AuditReport => auditHybrid(...args);
    assert.deepEqual(wrapped(input, f.config, records), direct);
    const union: HybridRecordsAuditInput | HybridSha512AuditInput = input;
    assert.deepEqual(auditHybrid(union, f.config, records), direct);

    // Typed as a SHA-512 input, run under today's options: today's run.
    const empty = auditHybrid(input, f.config, {});
    assert.deepEqual(empty.findings, [
      { code: "pq-suite-mismatch", id: "receipts[0]", detail: "pair-value" },
      { code: "pq-suite-mismatch", id: "checkpoints[0]", detail: "pair-value" },
    ]);
    assert.equal(empty.counts.receipts.attested, 0);
    assert.equal(Object.hasOwn(empty, "anchorCoverage"), false);
  });

  it("a HybridSha512RecordOptions variable given to auditWindowsHybrid is refused at run time", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const records: HybridSha512RecordOptions = { identity: "sha512" };
    const report = auditWindowsHybrid({ windows: [] } as never, f.config, records as never);
    assert.equal(report.findings[0]?.id, "records");
    assert.equal(report.findings[0]?.detail, "hybrid-policy-invalid");
  });
});

const ENTRY_RUNTIME: Record<string, readonly string[]> = {
  "@cedulon/core/sha512": [
    "HASH_HEX_SHA512_RE",
    "decisionRecordHashSha512",
    "findDecisionRecordChainBreakSha512",
    "hashClaimRefusalSha512",
    "signHybridDecisionRecordSha512",
    "verifyHybridDecisionRecordSha512",
    "verifyHybridDecisionRecordSha512WithClassic",
  ],
  "@cedulon/checkpoint/sha512": [
    "checkpointHashSha512",
    "findCheckpointChainBreakSha512",
    "signHybridCheckpointSha512",
    "verifyHybridCheckpointSha512",
    "verifyHybridCheckpointSha512WithClassic",
  ],
  "@cedulon/effect-extract/sha512": [
    "effectExtractEncodeRefusalSha512",
    "effectExtractShapeRefusalSha512",
    "signEffectExtractSha512",
    "verifyEffectExtractSha512",
  ],
  "@cedulon/cose/sha512": [
    "assertDecisionRecordClaimsSha512",
    "checkpointFromCborSha512",
    "checkpointToCborSha512",
    "decisionRecordFromCborSha512",
    "signHybridCheckpointSha512",
    "signHybridDecisionRecordSha512",
    "verifyHybridCheckpointSha512",
    "verifyHybridDecisionRecordSha512",
    "verifyHybridDecisionRecordSha512WithClassic",
  ],
};

describe("the unconditional sha512 entries", () => {
  it("each entry exports exactly the named runtime values", () => {
    for (const [specifier, names] of Object.entries(ENTRY_RUNTIME)) {
      const result = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `const m = await import(${JSON.stringify(specifier)}); console.log(JSON.stringify(Object.keys(m).sort()));`,
        ],
        { cwd: root, encoding: "utf8" },
      );
      assert.equal(result.status, 0, `${specifier}: ${result.stderr}`);
      assert.deepEqual(JSON.parse(result.stdout), [...names].sort(), specifier);
    }
  });

  it("every listed type of the sha512 entries compiles", () => {
    const probeFile = join(root, "tests", "hybrid-audit-sha512-entry-type-probe.ts").replaceAll("\\", "/");
    const lines = [
      'import type { SignedCheckpointSha512, HybridCheckpointSha512, CheckpointClaimsSha512, CheckpointTransitionSha512 } from "@cedulon/checkpoint/sha512";',
      'import type { DecisionKindSha512, DecisionRecordClaimsSha512, SignedDecisionRecordHalvesSha512, CheckpointClaimsSha512 as CoseCheckpointClaimsSha512, CheckpointTransitionSha512 as CoseCheckpointTransitionSha512, SignedCheckpointHalvesSha512 } from "@cedulon/cose/sha512";',
      "declare const signed: SignedCheckpointSha512;",
      "declare const hybrid: HybridCheckpointSha512;",
      "declare const claims: CheckpointClaimsSha512;",
      "declare const transition: CheckpointTransitionSha512;",
      "declare const kind: DecisionKindSha512;",
      "declare const recordClaims: DecisionRecordClaimsSha512;",
      "declare const recordHalves: SignedDecisionRecordHalvesSha512;",
      "declare const coseClaims: CoseCheckpointClaimsSha512;",
      "declare const coseTransition: CoseCheckpointTransitionSha512;",
      "declare const checkpointHalves: SignedCheckpointHalvesSha512;",
      "void [signed, hybrid, claims, transition, kind, recordClaims, recordHalves, coseClaims, coseTransition, checkpointHalves];",
    ];
    const config = ts.readConfigFile(join(root, "tsconfig.json"), ts.sys.readFile);
    const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
    const source = lines.join("\n");
    const host = ts.createCompilerHost(parsed.options);
    const readSource = host.getSourceFile.bind(host);
    host.getSourceFile = (name, language, onError, create) =>
      name === probeFile ? ts.createSourceFile(name, source, language) : readSource(name, language, onError, create);
    const fileExists = host.fileExists.bind(host);
    host.fileExists = (name) => name === probeFile || fileExists(name);
    const program = ts.createProgram([probeFile], parsed.options, host);
    const file = program.getSourceFile(probeFile);
    assert.ok(file);
    assert.deepEqual(ts.getPreEmitDiagnostics(program, file), []);
  });

  it("the root loads first and the internal entry loads first", () => {
    const rootFirst = spawnSync(process.execPath, ["--input-type=module", "-e", "await import('@cedulon/audit');"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(rootFirst.status, 0, rootFirst.stderr);
    const internalFirst = spawnSync(
      process.execPath,
      [
        "--conditions=cedulon-internal",
        "--input-type=module",
        "-e",
        "await import('@cedulon/audit/hybrid-audit-sha512'); await import('@cedulon/audit');",
      ],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(internalFirst.status, 0, internalFirst.stderr);
  });
});

describe("a packed install without a custom condition", () => {
  it("loads the root and the four sha512 entries, refuses every conditional entry, and a TypeScript consumer compiles", { timeout: 180_000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "cedulon-sha512-pack-"));
    try {
      const packs = ["cose", "core", "receipts", "manifest", "checkpoint", "x402-adapter", "effect-extract", "audit"];
      const tarballs: string[] = [];
      for (const name of packs) {
        const label = `npm pack -w @cedulon/${name}`;
        const { stdout } = await runBounded({
          label,
          ...npmCli(label, "npm", ["pack", "-w", `@cedulon/${name}`, "--json", "--pack-destination", dir]),
          cwd: root,
          timeoutMs: 30_000,
          maxOutputBytes: 1024 * 1024,
        });
        const raw = stdout.toString("utf8");
        type PackEntry = { name?: string; filename?: string };
        const parsed: unknown = JSON.parse(raw.slice(raw.search(/[[{]/)));
        const filenameOf = (value: unknown): string | undefined =>
          value !== null && typeof value === "object" && typeof (value as PackEntry).filename === "string"
            ? (value as PackEntry).filename
            : undefined;
        let filename: string | undefined;
        if (Array.isArray(parsed)) {
          filename = filenameOf(parsed.find((item) => filenameOf(item) !== undefined && (item as PackEntry).name === `@cedulon/${name}`) ?? parsed[0]);
        } else if (parsed !== null && typeof parsed === "object") {
          filename = filenameOf(parsed) ?? filenameOf((parsed as Record<string, unknown>)[`@cedulon/${name}`]) ?? filenameOf(Object.values(parsed)[0]);
        }
        assert.ok(filename, raw);
        tarballs.push(join(dir, filename));
      }
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "consumer", private: true, type: "module" }));
      const install = npmCli("npm install packed", "npm", ["install", "--omit=dev", ...tarballs]);
      const installed = spawnSync(install.command, install.args, { cwd: dir, encoding: "utf8" });
      assert.equal(installed.status, 0, installed.stderr);
      cpSync(join(root, "node_modules", "@types", "node"), join(dir, "node_modules", "@types", "node"), { recursive: true });
      cpSync(join(root, "node_modules", "undici-types"), join(dir, "node_modules", "undici-types"), { recursive: true });
      const load = spawnSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `await import("@cedulon/audit");
           await import("@cedulon/core/sha512");
           await import("@cedulon/cose/sha512");
           await import("@cedulon/checkpoint/sha512");
           await import("@cedulon/effect-extract/sha512");`,
        ],
        { cwd: dir, encoding: "utf8" },
      );
      assert.equal(load.status, 0, load.stderr);
      for (const specifier of [
        "@cedulon/audit/hybrid-audit-sha512",
        "@cedulon/core/decision-record-sha512",
        "@cedulon/cose/decision-record-sha512",
        "@cedulon/cose/checkpoint-sha512",
        "@cedulon/cose/canonical-local",
        "@cedulon/checkpoint/checkpoint-sha512",
        "@cedulon/effect-extract/effect-sha512",
      ]) {
        const refused = spawnSync(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(specifier)});`], {
          cwd: dir,
          encoding: "utf8",
        });
        assert.notEqual(refused.status, 0, specifier);
        assert.match(refused.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, `${specifier}: ${refused.stderr}`);
      }
      writeFileSync(
        join(dir, "consumer.ts"),
        `import { auditHybrid, type HybridSha512AuditInput, type HybridSha512RecordOptions } from "@cedulon/audit";
import { decisionRecordHashSha512 } from "@cedulon/core/sha512";
import { checkpointHashSha512 } from "@cedulon/checkpoint/sha512";
import { verifyEffectExtractSha512 } from "@cedulon/effect-extract/sha512";
import { decisionRecordFromCborSha512 } from "@cedulon/cose/sha512";
declare const input: HybridSha512AuditInput;
declare const records: HybridSha512RecordOptions;
void [auditHybrid, decisionRecordHashSha512, checkpointHashSha512, verifyEffectExtractSha512, decisionRecordFromCborSha512, input, records];
`,
      );
      const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
      const compiled = spawnSync(
        process.execPath,
        [tsc, "--strict", "--module", "nodenext", "--moduleResolution", "nodenext", "--target", "es2022", "--noEmit", "consumer.ts"],
        { cwd: dir, encoding: "utf8" },
      );
      assert.equal(compiled.status, 0, compiled.stdout + compiled.stderr);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * Every module specifier a source names: imports, re-exports, `import()` in
 * code and in types, `require`. One that is computed is named by its source
 * text in angle brackets, so that no rule about specifiers passes it over.
 */
function specifiersOf(name: string, text: string): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    let at: ts.Node | undefined;
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) at = node.moduleSpecifier;
    else if (ts.isExternalModuleReference(node)) at = node.expression;
    else if (ts.isImportTypeNode(node)) at = ts.isLiteralTypeNode(node.argument) ? node.argument.literal : undefined;
    else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || node.expression.getText(file) === "require")) {
      at = node.arguments[0];
    }
    if (at !== undefined) found.push(ts.isStringLiteralLike(at) ? at.text : `<${at.getText(file)}>`);
    ts.forEachChild(node, visit);
  };
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true);
  visit(file);
  return found;
}

describe("package sources import only unconditional sibling entries", () => {
  it("the scan sees every form of an import and no comment", () => {
    const source = [
      'import a from "p1";',
      'import "p2";',
      'import type { B } from "p3";',
      'export { c } from "p4";',
      'export * from "p5";',
      'const d = await import("p6");',
      "const e = await import(`p7`);",
      'const f = import(/* note */ "p8");',
      'type G = import("p9").G;',
      'import h = require("p10");',
      'const i = require("p11");',
      'const l = import("p" + 12);',
      '// import j from "p13";',
      "const k = 'import l from \"p14\"';",
    ].join("\n");
    assert.deepEqual(specifiersOf("probe.ts", source), [...Array.from({ length: 11 }, (_, i) => `p${i + 1}`), '<"p" + 12>']);
  });

  it("each @cedulon subpath imported under packages/*/src is exported without a condition", () => {
    const packagesDir = join(root, "packages");
    const names = readdirSync(packagesDir);
    const offenders: string[] = [];
    let scanned = 0;
    for (const name of names) {
      const src = join(packagesDir, name, "src");
      if (!existsSync(src)) continue;
      const files = readdirSync(src, { recursive: true }).filter((file) => /\.[cm]?[jt]sx?$/.test(String(file))) as string[];
      scanned += files.length;
      for (const file of files) {
        const text = readFileSync(join(src, file), "utf8");
        for (const specifier of specifiersOf(file, text)) {
          if (specifier.startsWith("<") && specifier.includes("@cedulon")) offenders.push(`${name}/src/${file}: ${specifier}`);
          const parts = specifier.split("/");
          if (parts[0] !== "@cedulon" || parts.length < 3) continue;
          const pkg = parts[1]!;
          const sub = parts.slice(2).join("/");
          const pkgJson = JSON.parse(readFileSync(join(packagesDir, pkg, "package.json"), "utf8")) as {
            exports?: Record<string, unknown>;
          };
          const entry = pkgJson.exports?.[`./${sub}`];
          if (entry === undefined || typeof entry !== "object" || entry === null || !("import" in entry) || "cedulon-internal" in entry) {
            offenders.push(`${name}/src/${file}: ${specifier}`);
          }
        }
      }
    }
    assert.deepEqual(offenders, []);
    assert.ok(scanned >= names.length, `${scanned} source files in ${names.length} packages`);
  });
});
