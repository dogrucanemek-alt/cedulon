/**
 * Checks 2 to 8 of the SHA-512 audit stage, the order against today's
 * refusals, accessors, prototype names, the anchorRecords bound, and the
 * hex budget of the new members. Every refusal here runs with zero
 * verifications. The stage is taken from its source module.
 *
 * Verifier calls are counted by a load hook on the built packages, so the
 * hook is registered before any package loads.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridAuditSha512Calls: Calls }).__hybridAuditSha512Calls = calls;

const COUNTED: ReadonlyArray<readonly [string, string, string]> = [
  ["/packages/core/dist/decision-record-sha512.js", "export function verifyHybridDecisionRecordSha512WithClassic(evidence, policy) {", "record"],
  ["/packages/checkpoint/dist/checkpoint-sha512.js", "export function verifyHybridCheckpointSha512WithClassic(evidence, policy) {", "checkpoint"],
  ["/packages/core/dist/decision-record.js", "export function verifyDecisionRecord(signed, expectedDeciderKeyPem) {", "anchor"],
];

/** Today's layer verifies through this one, counted by role. */
const PQ_HALF = [
  "/packages/cose/dist/pq-cose.js",
  "export function verifyPqHalf(evidence, policy, role, expectedContentTypeOrCache, cache) {",
] as const;

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    if (path.includes(PQ_HALF[0])) {
      const text = typeof loaded.source === "string" ? loaded.source : Buffer.from(loaded.source as Uint8Array).toString("utf8");
      if (!text.includes(PQ_HALF[1])) throw new Error(`count hook: verifyPqHalf not found in ${url}`);
      const count = `{ const c = globalThis.__hybridAuditSha512Calls; const k = "half-" + role; c[k] = (c[k] ?? 0) + 1; }`;
      return { ...loaded, source: text.replace(PQ_HALF[1], `${PQ_HALF[1]}\n    ${count}`) };
    }
    const targets = COUNTED.filter(([file]) => path.includes(file));
    if (targets.length === 0) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    for (const [, needle, name] of targets) {
      if (!source.includes(needle)) throw new Error(`count hook: ${name} not found in ${url}`);
      source = source.replace(
        needle,
        `${needle}\n    { const c = globalThis.__hybridAuditSha512Calls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }`,
      );
    }
    return { ...loaded, source };
  },
});

const {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_INCLUSIONS,
  AUDIT_MAX_RECEIPTS,
  AUDIT_MAX_SETTLEMENTS,
  DECISION_PROFILE,
  HYBRID_AUDIT_HEX_BUDGET,
  auditHybrid,
} = await import("../packages/audit/src/index.ts");
const { requirePositiveRuntime } = await import("./pq-fixtures.ts");
const { sha512Fixture } = await import("./helpers/hybrid-audit-sha512.ts");
type Rec = Record<string, unknown>;
const stage = await import("../packages/audit/src/hybrid-audit-sha512.ts");

type Finding = { code: string; id: string; detail: string };
type Prepared = { ok: false; finding: Finding } | { ok: true; prepared?: unknown; today?: unknown };

function prepare(input: unknown, policy: unknown, records: unknown): Prepared {
  return (stage as unknown as { prepareHybridSha512Input: (i: unknown, p: unknown, r: unknown) => Prepared }).prepareHybridSha512Input(
    input,
    policy,
    records,
  );
}

function counted<T>(fn: () => T): { value: T; total: number; by: Calls } {
  const before = { ...calls };
  const value = fn();
  const by: Calls = {};
  for (const [, , name] of COUNTED) by[name] = (calls[name] ?? 0) - (before[name] ?? 0);
  return { value, total: Object.values(by).reduce((sum, n) => sum + n, 0), by };
}

function refused(result: Prepared, id: string, detail: string, code = "presented-object-malformed"): void {
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.equal(result.finding.code, code);
  assert.equal(result.finding.id, id);
  assert.equal(result.finding.detail, detail);
}

function isTooLarge(err: unknown): boolean {
  return err !== undefined && err !== null && (err as { code?: unknown }).code === "audit-too-large";
}

describe("SHA-512 audit stage: checks 2 to 8", () => {
  it("check 2: identity SHA512 is records.identity / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "SHA512" }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 2: identity 512 is records.identity / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: 512 }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 2: identity null is records.identity / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: null }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 3: anchorIssuer without identity is records.anchorIssuer / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { anchorIssuer: { publicKeyPem: f.receipt.edPem } }));
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 3: an unreadable anchorIssuer key is records.anchorIssuer / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { identity: "sha512", anchorIssuer: { publicKeyPem: "not-a-key" } }),
    );
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 4: identity with no profile is records.identity / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { receipts: f.input().receipts, checkpoints: f.input().checkpoints };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512" }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: identity with inclusionReceipts is inclusionReceipts / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare({ ...f.input(), inclusionReceipts: [] }, f.config, { identity: "sha512" }));
    refused(value, "inclusionReceipts", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: identity with witnessTrust is witnessTrust / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), witnessTrust: { publicKeyPem: f.receipt.edPem } }, f.config, { identity: "sha512" }),
    );
    refused(value, "witnessTrust", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: identity with layer2 is layer2 / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare({ ...f.input(), layer2: [] }, f.config, { identity: "sha512" }));
    refused(value, "layer2", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: identity with records.witness is records.witness / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "sha512", witness: f.policy }));
    refused(value, "records.witness", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: identity with records.effect is records.effect / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "sha512", effect: f.policy }));
    refused(value, "records.effect", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: records.witness with records.effect gives records.witness", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { identity: "sha512", witness: f.policy, effect: f.policy }),
    );
    refused(value, "records.witness", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 5: records.effect with a check 6 failure gives records.effect", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), erasureRecords: [{}] }, f.config, { identity: "sha512", effect: f.policy }),
    );
    refused(value, "records.effect", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 6: identity with a non-empty erasureRecords is erasureRecords / hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare({ ...f.input(), erasureRecords: [{}] }, f.config, { identity: "sha512" }));
    refused(value, "erasureRecords", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("check 6: an empty erasureRecords list is not refused", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare({ ...f.input(), erasureRecords: [] }, f.config, { identity: "sha512" });
    assert.equal(result.ok, true);
  });

  it("check 7: strict with an extract and no records.effect is records.effect / strict-unpaired", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), extract: { body: {} } }, f.config, { identity: "sha512", strict: true }),
    );
    refused(value, "records.effect", "strict-unpaired");
    assert.equal(total, 0);
  });

  it("check 8: a 64-hex prevRecordHash is prevRecordHash / malformed-prev-record-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare({ ...f.input(), prevRecordHash: "a".repeat(64) }, f.config, { identity: "sha512" }));
    refused(value, "prevRecordHash", "malformed-prev-record-hash");
    assert.equal(total, 0);
  });

  it("check 8: anchorRecords that is not an array is anchorRecords / anchor-records-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: {} }, f.config, { identity: "sha512" }),
    );
    refused(value, "anchorRecords", "anchor-records-invalid");
    assert.equal(total, 0);
  });

  it("check 8: presented anchorRecords without anchorCheckpoint is anchorRecords / anchor-records-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare({ ...f.input(), anchorRecords: [f.classic] }, f.config, { identity: "sha512" }));
    refused(value, "anchorRecords", "anchor-records-invalid");
    assert.equal(total, 0);
  });
});

describe("SHA-512 audit stage: the first of two failing checks", () => {
  it("an invalid policy with invalid records gives the policy refusal", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), { mode: "hybrid" }, null));
    refused(value, "policy", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("invalid records with a wrong identity gives the records refusal", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "SHA512", extra: true }));
    refused(value, "records", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("not-data with a wrong identity gives input / not-data", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), extra: () => 1 };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "SHA512" }));
    refused(value, "input", "not-data");
    assert.equal(total, 0);
  });

  it("empty evidence with a wrong identity gives input / hybrid-evidence-empty", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ receipts: [], checkpoints: [], profile: DECISION_PROFILE }, f.config, { identity: "SHA512" }),
    );
    refused(value, "input", "hybrid-evidence-empty");
    assert.equal(total, 0);
  });

  it("a wrong identity with a bad anchorIssuer gives check 2", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { identity: "SHA512", anchorIssuer: { publicKeyPem: "no" } }),
    );
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("anchorIssuer without identity and no profile gives check 3", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { receipts: f.input().receipts, checkpoints: f.input().checkpoints };
    const { value, total } = counted(() => prepare(input, f.config, { anchorIssuer: { publicKeyPem: f.receipt.edPem } }));
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("identity with no profile and inclusionReceipts gives check 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { receipts: f.input().receipts, checkpoints: f.input().checkpoints, inclusionReceipts: [] };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512" }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("inclusionReceipts with a non-empty erasureRecords gives check 5", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), inclusionReceipts: [], erasureRecords: [{}] }, f.config, { identity: "sha512" }),
    );
    refused(value, "inclusionReceipts", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("a non-empty erasureRecords with a bad prevRecordHash gives check 6", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), erasureRecords: [{}], prevRecordHash: "a".repeat(64) }, f.config, { identity: "sha512" }),
    );
    refused(value, "erasureRecords", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("strict-unpaired with a wrong identity gives check 7", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), extract: { body: {} } }, f.config, { identity: "SHA512", strict: true }),
    );
    refused(value, "records.effect", "strict-unpaired");
    assert.equal(total, 0);
  });

  it("strict-unpaired with a bad anchorIssuer gives check 7", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), extract: { body: {} } }, f.config, {
        identity: "sha512",
        strict: true,
        anchorIssuer: { publicKeyPem: "no" },
      }),
    );
    refused(value, "records.effect", "strict-unpaired");
    assert.equal(total, 0);
  });

  it("strict-unpaired with no profile gives check 7", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { receipts: f.input().receipts, checkpoints: f.input().checkpoints, extract: { body: {} } };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512", strict: true }));
    // Without the decision profile today's extract kind is rail, so check 7
    // is records.rail. Check 4 (no profile) runs after today's refusals.
    refused(value, "records.rail", "strict-unpaired");
    assert.equal(total, 0);
  });

  it("strict-unpaired with inclusionReceipts gives check 7", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), extract: { body: {} }, inclusionReceipts: [] }, f.config, { identity: "sha512", strict: true }),
    );
    refused(value, "records.effect", "strict-unpaired");
    assert.equal(total, 0);
  });

  it("strict-unpaired with a non-empty erasureRecords gives check 7", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const { value, total } = counted(() =>
      prepare({ ...f.input(), extract: { body: {} }, erasureRecords: [{}] }, f.config, { identity: "sha512", strict: true }),
    );
    refused(value, "records.effect", "strict-unpaired");
    assert.equal(total, 0);
  });
});

describe("SHA-512 audit stage: accessors, prototypes, undefined, and the bound", () => {
  it("an accessor on identity is not called and records is hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const records = {
      get identity() {
        calls += 1;
        return "sha512";
      },
    };
    const { value, total } = counted(() => prepare(f.input(), f.config, records));
    refused(value, "records", "hybrid-policy-invalid");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("an accessor on anchorIssuer is not called and records is hybrid-policy-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const records = {
      identity: "sha512",
      get anchorIssuer() {
        calls += 1;
        return { publicKeyPem: f.receipt.edPem };
      },
    };
    const { value, total } = counted(() => prepare(f.input(), f.config, records));
    refused(value, "records", "hybrid-policy-invalid");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("an accessor on prevRecordHash is not called and the input is not-data", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const input = {
      ...f.input(),
      get prevRecordHash() {
        calls += 1;
        return null;
      },
    };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512" }));
    refused(value, "input", "not-data");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("an accessor on anchorRecords is not called and the input is not-data", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const input = {
      ...f.input(),
      get anchorRecords() {
        calls += 1;
        return [];
      },
    };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512" }));
    refused(value, "input", "not-data");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("an accessor on anchorIssuer.publicKeyPem is not called", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const issuer = {
      get publicKeyPem() {
        calls += 1;
        return f.receipt.edPem;
      },
    };
    const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "sha512", anchorIssuer: issuer }));
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("identity found only on a prototype is not read as presented", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const records = Object.create({ identity: "sha512" }) as Rec;
    const { value, total } = counted(() => prepare(f.input(), f.config, records));
    // Today's reader refuses a prototype other than Object.prototype or null.
    refused(value, "records", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("prevRecordHash found only on the prototype is not presented", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = Object.assign(Object.create({ prevRecordHash: "a".repeat(64) }), f.input());
    const result = prepare(input, f.config, { identity: "sha512" });
    // A prototype other than Object.prototype is not-data today.
    refused(result, "input", "not-data");
  });

  it("anchorRecords found only on Object.prototype is not presented", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const proto = Object.prototype as unknown as Rec;
    const previous = Object.getOwnPropertyDescriptor(proto, "anchorRecords");
    Object.defineProperty(proto, "anchorRecords", { value: [f.classic], enumerable: false, configurable: true });
    try {
      const result = prepare(f.input(), f.config, { identity: "sha512" });
      assert.equal(result.ok, true);
    } finally {
      if (previous === undefined) delete proto.anchorRecords;
      else Object.defineProperty(proto, "anchorRecords", previous);
    }
  });

  it("identity, anchorIssuer, prevRecordHash and anchorRecords with the value undefined are absent", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(
      { ...f.input(), prevRecordHash: undefined, anchorRecords: undefined },
      f.config,
      { identity: undefined, anchorIssuer: undefined },
    );
    // identity undefined is absent, so this is today's layer on a SHA-512 wrapper.
    assert.equal(result.ok, true);
  });

  it("an anchorRecords of 4097 entries whose element 0 is an accessor throws audit-too-large and does not call the accessor", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const list: unknown[] = new Array(AUDIT_MAX_RECEIPTS + 1);
    Object.defineProperty(list, "0", {
      get() {
        calls += 1;
        return f.classic;
      },
      enumerable: true,
      configurable: true,
    });
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: list }, f.config, { identity: "sha512" });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.match(String((thrown as Error).message), /anchorRecords 4097 > 4096/);
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });

  it("an anchorRecords of 4096 entries is within the bound", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const list = Array.from({ length: AUDIT_MAX_RECEIPTS }, () => f.classic);
    const result = prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: list }, f.config, {
      identity: "sha512",
    });
    assert.equal(result.ok, true);
  });

  it("a list of 4097 plain data entries with identity absent gives today's result", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const list = Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => f.classic);
    const input = { ...f.input(), anchorRecords: list };
    const today = auditHybrid(input as never, f.config, {});
    const halves = () => Object.fromEntries(Object.entries(calls).filter(([name]) => name.startsWith("half-")));
    const before = halves();
    const { value: result, by } = counted(() => prepare(input, f.config, {}));
    const after = halves();
    assert.deepEqual(by, { record: 0, checkpoint: 0, anchor: 0 });
    assert.deepEqual(
      Object.fromEntries(Object.keys(after).map((name) => [name, (after[name] ?? 0) - (before[name] ?? 0)])),
      { "half-receipt": 1, "half-checkpoint": 1 },
    );
    const expectedFindings = [
      { code: "pq-suite-mismatch", id: "receipts[0]", detail: "pair-value" },
      { code: "pq-suite-mismatch", id: "checkpoints[0]", detail: "pair-value" },
    ];
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const layer = result.today as {
      findings: Finding[];
      submittedReceipts: number;
      classic: { receipts: unknown[]; checkpoints: unknown[] };
    };
    assert.deepEqual(layer.classic.receipts, []);
    assert.deepEqual(layer.classic.checkpoints, []);
    assert.deepEqual(
      layer.findings.map((finding) => ({ code: finding.code, id: finding.id, detail: finding.detail })),
      expectedFindings,
    );
    assert.equal(layer.submittedReceipts, 1);
    assert.equal(today.ok, false);
    assert.deepEqual(
      today.findings.map((finding) => ({ code: finding.code, id: finding.id, detail: finding.detail })),
      expectedFindings,
    );
    assert.equal(today.counts.receipts.submitted, 1);
  });

  it("a list of 4097 plain data entries with identity SHA512 gives check 2", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const list = Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => f.classic);
    const { value, total } = counted(() =>
      prepare({ ...f.input(), anchorRecords: list }, f.config, { identity: "SHA512" }),
    );
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("a list of 4097 entries whose element 0 is an accessor with identity absent is input / not-data", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    let calls = 0;
    const list: unknown[] = new Array(AUDIT_MAX_RECEIPTS + 1);
    Object.defineProperty(list, "0", {
      get() {
        calls += 1;
        return f.classic;
      },
      enumerable: true,
      configurable: true,
    });
    const { value, total } = counted(() => prepare({ ...f.input(), anchorRecords: list }, f.config, {}));
    refused(value, "input", "not-data");
    assert.equal(calls, 0);
    assert.equal(total, 0);
  });
});

describe("SHA-512 audit stage: the hex budget of the new members", () => {
  it("anchorRecords alone can reach the hex budget", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const hex = "0".repeat(HYBRID_AUDIT_HEX_BUDGET);
    const record = { ...f.classic, coseHex: hex };
    const { value: thrown, by } = counted(() => {
      try {
        prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [record] }, f.config, {
          identity: "sha512",
        });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.deepEqual(by, { record: 0, checkpoint: 0, anchor: 0 });
  });

  it("prevRecordHash on the budget boundary reaches verification", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const hash = "a".repeat(128);
    // The pad replaces pqCoseHex. Charge is that pad, the receipt classic hex,
    // the checkpoint classic and PQ hex, and prevRecordHash: exactly the budget.
    const other =
      f.record.receipt.coseHex.length + f.signedCheckpoint.pqCoseHex.length + f.signedCheckpoint.checkpoint.coseHex.length;
    const pad = "0".repeat(HYBRID_AUDIT_HEX_BUDGET - other - hash.length);
    const { value: under, by } = counted(() =>
      prepare(
        { ...f.input(), receipts: [{ ...f.record, pqCoseHex: pad }], prevRecordHash: hash },
        f.config,
        { identity: "sha512" },
      ),
    );
    assert.equal(under.ok, true);
    if (!under.ok) return;
    const prepared = under.prepared as { findings: Finding[]; records: unknown[]; checkpoints: Array<{ index: number }> };
    // pq-hex-too-long is the verifier's refusal of the padded PQ half: the
    // input reached verification, and the record was not kept.
    assert.deepEqual(prepared.findings, [{ code: "pq-signature-bad", id: "receipts[0]", detail: "pq-hex-too-long" }]);
    assert.equal(prepared.records.length, 0);
    assert.deepEqual(prepared.checkpoints.map((checkpoint) => checkpoint.index), [0]);
    assert.deepEqual(by, { record: 1, checkpoint: 1, anchor: 0 });
  });

  it("prevRecordHash one character over the budget throws audit-too-large before verification", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const hash = "a".repeat(128);
    const other =
      f.record.receipt.coseHex.length + f.signedCheckpoint.pqCoseHex.length + f.signedCheckpoint.checkpoint.coseHex.length;
    const overPad = "0".repeat(HYBRID_AUDIT_HEX_BUDGET - other - hash.length + 1);
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), receipts: [{ ...f.record, pqCoseHex: overPad }], prevRecordHash: hash }, f.config, {
          identity: "sha512",
        });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.equal(
      (thrown as Error).message,
      `audit-too-large: hybrid-hex ${HYBRID_AUDIT_HEX_BUDGET + 1} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
    );
    assert.equal(total, 0);
  });
});

describe("SHA-512 audit stage: bounds follow the profile of the copied input", () => {
  it("identity sha512 with no profile and 4097 settlement rows throws audit-too-large", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = {
      receipts: f.input().receipts,
      checkpoints: f.input().checkpoints,
      extract: { body: { settlements: Array.from({ length: AUDIT_MAX_SETTLEMENTS + 1 }, () => ({})) } },
    };
    const { value: thrown, total } = counted(() => {
      try {
        prepare(input, f.config, { identity: "sha512" });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.equal(
      (thrown as Error).message,
      `audit-too-large: settlements ${AUDIT_MAX_SETTLEMENTS + 1} > ${AUDIT_MAX_SETTLEMENTS}; split the window`,
    );
    assert.equal(total, 0);
    assert.throws(() => auditHybrid(input as never, f.config, {}), isTooLarge);
  });

  it("identity sha512 with no profile and 4097 effect rows is refused by check 4", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = {
      receipts: f.input().receipts,
      checkpoints: f.input().checkpoints,
      extract: { body: { effects: Array.from({ length: AUDIT_MAX_SETTLEMENTS + 1 }, () => ({})) } },
    };
    const { value, total } = counted(() => prepare(input, f.config, { identity: "sha512" }));
    refused(value, "records.identity", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("extract {} throws the same TypeError out of the stage that auditHybrid turns into its safety-net report", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), extract: {} };
    let thrown: unknown;
    try {
      prepare(input, f.config, { identity: "sha512" });
    } catch (err) {
      thrown = err;
    }
    assert.equal(thrown instanceof TypeError, true);
    assert.equal((thrown as Error).message, "Cannot read properties of undefined (reading 'effects')");
    const report = auditHybrid(input as never, f.config, {});
    assert.equal(report.ok, false);
    assert.equal(report.findings[0]?.code, "presented-object-malformed");
    assert.equal(report.findings[0]?.id, "input");
    assert.equal(
      report.findings[0]?.detail,
      "the audit input or its configuration could not be read; no report could be computed",
    );
  });
});

describe("SHA-512 audit stage: size refusals run with zero verifications", () => {
  it("the exact audit-too-large text for 4097 anchorRecords", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const list = Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => f.classic);
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: list }, f.config, {
          identity: "sha512",
        });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(
      (thrown as Error).message,
      `audit-too-large: anchorRecords ${AUDIT_MAX_RECEIPTS + 1} > ${AUDIT_MAX_RECEIPTS}; split the window`,
    );
    assert.equal(total, 0);
  });

  it("receipts over the bound throw audit-too-large with zero verifications", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const receipts = Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => f.record);
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), receipts }, f.config, { identity: "sha512" });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.equal(total, 0);
  });

  it("checkpoints over the bound throw audit-too-large with zero verifications", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const checkpoints = Array.from({ length: AUDIT_MAX_CHECKPOINTS + 1 }, () => f.signedCheckpoint);
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), checkpoints }, f.config, { identity: "sha512" });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    assert.equal(isTooLarge(thrown), true);
    assert.equal(total, 0);
  });

  it("inclusion receipts over the bound throw audit-too-large with zero verifications", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const inclusionReceipts = Array.from({ length: AUDIT_MAX_INCLUSIONS + 1 }, () => ({}));
    const { value: thrown, total } = counted(() => {
      try {
        prepare({ ...f.input(), inclusionReceipts }, f.config, { identity: "sha512" });
        return undefined;
      } catch (err) {
        return err;
      }
    });
    // Check 5 refuses inclusionReceipts under identity, after today's bounds.
    // The bound runs first, so the throw is audit-too-large and nothing is verified.
    assert.equal(isTooLarge(thrown), true);
    assert.equal(total, 0);
  });
});

describe("SHA-512 audit stage: identity undefined members, checks 3 and 4, prototype names", () => {
  it("prevRecordHash undefined and anchorRecords undefined under identity are absent", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const result = prepare(
      { ...f.input(), prevRecordHash: undefined, anchorRecords: undefined },
      f.config,
      { identity: "sha512" },
    );
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const prepared = result.prepared as {
      prevRecordHash: string | null;
      anchorRecordsPresented: boolean;
      passedThrough: Rec;
    };
    assert.equal(prepared.prevRecordHash, null);
    assert.equal(prepared.anchorRecordsPresented, false);
    assert.equal(Object.hasOwn(prepared.passedThrough, "prevRecordHash"), false);
    assert.equal(Object.hasOwn(prepared.passedThrough, "anchorRecords"), false);
  });

  it("a bad anchorIssuer with no profile under identity gives check 3", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { receipts: f.input().receipts, checkpoints: f.input().checkpoints };
    const { value, total } = counted(() =>
      prepare(input, f.config, { identity: "sha512", anchorIssuer: { publicKeyPem: "no" } }),
    );
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });

  it("identity found only on Object.prototype of the options is not read", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const proto = Object.prototype as unknown as Rec;
    const previous = Object.getOwnPropertyDescriptor(proto, "identity");
    Object.defineProperty(proto, "identity", { value: "sha512", enumerable: false, configurable: true });
    try {
      const result = prepare(f.input(), f.config, {});
      assert.equal(result.ok, true);
      if (!result.ok) return;
      assert.equal("today" in result, true);
    } finally {
      if (previous === undefined) delete proto.identity;
      else Object.defineProperty(proto, "identity", previous);
    }
  });

  it("anchorIssuer found only on Object.prototype of the options is not read", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const proto = Object.prototype as unknown as Rec;
    const previous = Object.getOwnPropertyDescriptor(proto, "anchorIssuer");
    const input = { ...f.input(), anchorCheckpoint: f.signedCheckpoint, anchorRecords: [f.classic] };
    let reads = 0;
    // Another key than the record's: read, it would refuse the record and
    // take the warning about a missing issuer key away.
    Object.defineProperty(proto, "anchorIssuer", {
      get() {
        reads += 1;
        return { publicKeyPem: f.checkpoint.edPem };
      },
      enumerable: false,
      configurable: true,
    });
    try {
      const result = prepare(input, f.config, { identity: "sha512" });
      assert.equal(result.ok, true);
      if (!result.ok) return;
      const prepared = result.prepared as { findings: Finding[]; anchorRecords: unknown[]; warning?: Finding };
      assert.equal(reads, 0);
      assert.deepEqual(prepared.findings, []);
      assert.equal(prepared.anchorRecords.length, 1);
      assert.equal(prepared.warning?.code, "unauthenticated-issuer");
    } finally {
      if (previous === undefined) delete proto.anchorIssuer;
      else Object.defineProperty(proto, "anchorIssuer", previous);
    }
  });

  it("prevRecordHash found only on Object.prototype of the input is not presented", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const proto = Object.prototype as unknown as Rec;
    const previous = Object.getOwnPropertyDescriptor(proto, "prevRecordHash");
    Object.defineProperty(proto, "prevRecordHash", { value: "a".repeat(64), enumerable: false, configurable: true });
    try {
      const result = prepare(f.input(), f.config, { identity: "sha512" });
      assert.equal(result.ok, true);
      if (!result.ok) return;
      const prepared = result.prepared as { prevRecordHash: string | null };
      assert.equal(prepared.prevRecordHash, null);
    } finally {
      if (previous === undefined) delete proto.prevRecordHash;
      else Object.defineProperty(proto, "prevRecordHash", previous);
    }
  });
});

describe("SHA-512 audit stage: anchorIssuer.publicKeyPem is read once", () => {
  it("with identity absent a present anchorIssuer is refused without reading into it", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const traps = { get: 0, ownKeys: 0, getOwnPropertyDescriptor: 0, getPrototypeOf: 0 };
    const pem = new Proxy([f.receipt.edPem], {
      get(target, key, receiver) {
        traps.get += 1;
        return Reflect.get(target, key, receiver);
      },
      ownKeys(target) {
        traps.ownKeys += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, key) {
        traps.getOwnPropertyDescriptor += 1;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      getPrototypeOf(target) {
        traps.getPrototypeOf += 1;
        return Reflect.getPrototypeOf(target);
      },
    });
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { anchorIssuer: { publicKeyPem: pem } }),
    );
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.deepEqual(traps, { get: 0, ownKeys: 0, getOwnPropertyDescriptor: 0, getPrototypeOf: 0 });
    assert.equal(total, 0);
  });

  for (const place of ["anchorIssuer", "publicKeyPem"] as const) {
    it(`a revoked Proxy as ${place} is refused, not thrown on`, async () => {
      if (!requirePositiveRuntime()) return;
      const f = await sha512Fixture();
      const { proxy, revoke } = Proxy.revocable({}, {});
      revoke();
      const anchorIssuer = place === "anchorIssuer" ? proxy : { publicKeyPem: proxy };
      const { value, total } = counted(() => prepare(f.input(), f.config, { identity: "sha512", anchorIssuer }));
      refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
      assert.equal(total, 0);
    });
  }

  it("a Proxy as publicKeyPem is refused and none of its traps run", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const traps = { get: 0, ownKeys: 0, getOwnPropertyDescriptor: 0, getPrototypeOf: 0 };
    const pem = new Proxy([f.receipt.edPem], {
      get(target, key, receiver) {
        traps.get += 1;
        return Reflect.get(target, key, receiver);
      },
      ownKeys(target) {
        traps.ownKeys += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, key) {
        traps.getOwnPropertyDescriptor += 1;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      getPrototypeOf(target) {
        traps.getPrototypeOf += 1;
        return Reflect.getPrototypeOf(target);
      },
    });
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { identity: "sha512", anchorIssuer: { publicKeyPem: pem } }),
    );
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.deepEqual(traps, { get: 0, ownKeys: 0, getOwnPropertyDescriptor: 0, getPrototypeOf: 0 });
    assert.equal(total, 0);
  });

  it("a publicKeyPem list whose own keys are not exactly its indices and length is refused", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const pem = [f.receipt.edPem] as string[] & { extra?: string };
    pem.extra = "x";
    const { value, total } = counted(() =>
      prepare(f.input(), f.config, { identity: "sha512", anchorIssuer: { publicKeyPem: pem } }),
    );
    refused(value, "records.anchorIssuer", "hybrid-policy-invalid");
    assert.equal(total, 0);
  });
});
