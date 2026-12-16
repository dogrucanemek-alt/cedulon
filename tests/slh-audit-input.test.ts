/**
 * The SLH-DSA input members of the hybrid audit and their bounds: the input
 * members and phase (a) of "The audit" in
 * `spec/notes/design-slh-dsa-checkpoint.md`, with its binding decisions 1
 * and 3. Each check runs at every entry: `audit(input, policy)` and
 * `auditHybrid`, which share one layer, and `auditWindowsHybrid`.
 *
 * Under a policy with `checkpointSlh`, a `checkpointSlh` member is absent or
 * a list; a list holds at most `AUDIT_MAX_CHECKPOINTS` objects, checked
 * before any element is inspected; and each `slhCoseHex`, of the lists and of
 * `anchorCheckpointSlh`, is charged to the hex budget before anything is
 * verified. Within its bounds a list is judged: here each object is a
 * malformed one, so each is named by its own index and nothing else changes.
 *
 * ML-DSA-87 verifications are counted by a load hook on the built packages,
 * so the hook is registered before any package loads. Every key is made
 * inside a test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const calls = { pqVerify: 0 };
(globalThis as unknown as { __slhAuditInputCalls: typeof calls }).__slhAuditInputCalls = calls;
const PQ_VERIFY_FILE = "/packages/cose/dist/pq-cose.js";
const PQ_VERIFY_LINE = "function pqVerify(opened, pqKey) {";

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    if (!url.replaceAll("\\", "/").includes(PQ_VERIFY_FILE)) return loaded;
    const raw = loaded.source;
    const source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    if (!source.includes(PQ_VERIFY_LINE)) throw new Error(`count hook: pqVerify not found in ${url}`);
    return {
      ...loaded,
      source: source.replace(PQ_VERIFY_LINE, `${PQ_VERIFY_LINE}\n    globalThis.__slhAuditInputCalls.pqVerify += 1;`),
    };
  },
});

const { AUDIT_MAX_CHECKPOINTS, HYBRID_AUDIT_HEX_BUDGET, audit, auditHybrid, auditWindowsHybrid } = await import("@cedulon/audit");
/** The entries of this tree's build. */
const thisTree = { audit, auditHybrid, auditWindowsHybrid };
const { ENTRIES, data, fx, listWithGetterAtZero, objects, outcome, slhObject } = await import("./helpers/slh-audit-input.ts");
const { requirePositiveRuntime } = await import("./pq-fixtures.ts");

type Row = [string, string, string];
type Report = import("./helpers/slh-audit-input.ts").Report;
type Outcome = import("./helpers/slh-audit-input.ts").Outcome;

// --- the public types, compiled in memory with the repository tsconfig ------

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const probeFile = join(root, "tests", "slh-audit-input-type-probe.ts").replaceAll("\\", "/");
const probeLines = [
  'import { audit, type HybridRecordsAuditInput, type HybridWindowInput, type HybridWindowsInput } from "@cedulon/audit";',
  'import type { HybridCheckpoint } from "@cedulon/checkpoint";',
  'import type { CheckpointSlhSignature, HybridPolicyConfig } from "@cedulon/cose";',
  'import type { HybridRailExtract } from "@cedulon/x402-adapter";',
  "declare const checkpoint: HybridCheckpoint;",
  "declare const slh: CheckpointSlhSignature;",
  "declare const extract: HybridRailExtract;",
  "declare const policy: HybridPolicyConfig;",
  "export const window: HybridWindowInput = { receipts: [], checkpoints: [checkpoint], checkpointSlh: [slh], extract };",
  "export const run: HybridWindowsInput = { windows: [window], anchorCheckpoint: checkpoint, anchorCheckpointSlh: slh };",
  "export const runList: HybridWindowsInput = { windows: [window], checkpointSlh: [slh] };",
  "export const records: HybridRecordsAuditInput = { receipts: [], checkpoints: [checkpoint], checkpointSlh: [slh], anchorCheckpoint: checkpoint, anchorCheckpointSlh: slh };",
  "export const single = audit({ receipts: [], checkpoints: [checkpoint], checkpointSlh: [slh], anchorCheckpoint: checkpoint, anchorCheckpointSlh: slh }, policy);",
  "export const notList: HybridRecordsAuditInput = { receipts: [], checkpoints: [], checkpointSlh: slh };",
];

function lineOf(prefix: string): number {
  const line = probeLines.findIndex((text) => text.startsWith(prefix));
  assert.ok(line >= 0, prefix);
  return line;
}

let found: Array<{ code: number; line: number }> | undefined;

/** The diagnostics `tsc` gives on the probe, compiled with the repository's tsconfig.json. */
function diagnostics(): Array<{ code: number; line: number }> {
  if (found !== undefined) return found;
  const config = ts.readConfigFile(join(root, "tsconfig.json"), ts.sys.readFile);
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
  const source = probeLines.join("\n");
  const host = ts.createCompilerHost(parsed.options);
  const readSource = host.getSourceFile.bind(host);
  host.getSourceFile = (name, language, onError, create) =>
    name === probeFile ? ts.createSourceFile(name, source, language) : readSource(name, language, onError, create);
  const fileExists = host.fileExists.bind(host);
  host.fileExists = (name) => name === probeFile || fileExists(name);
  const program = ts.createProgram([probeFile], parsed.options, host);
  const file = program.getSourceFile(probeFile);
  assert.ok(file);
  found = ts.getPreEmitDiagnostics(program, file).map((d) => ({
    code: d.code,
    line: d.file !== undefined && d.start !== undefined ? d.file.getLineAndCharacterOfPosition(d.start).line : -1,
  }));
  return found;
}

function codesOn(line: number): number[] {
  return diagnostics()
    .filter((d) => d.line === line)
    .map((d) => d.code);
}

describe("SLH-DSA audit input: the public types", () => {
  it("compiles a window's checkpointSlh list in HybridWindowInput", () => {
    assert.deepEqual(codesOn(lineOf("export const window")), []);
  });

  it("compiles anchorCheckpointSlh in HybridWindowsInput, and refuses a checkpointSlh list beside the windows (TS2353)", () => {
    assert.deepEqual(codesOn(lineOf("export const run:")), []);
    assert.deepEqual(codesOn(lineOf("export const runList")), [2353]);
  });

  it("compiles checkpointSlh and anchorCheckpointSlh in HybridRecordsAuditInput", () => {
    assert.deepEqual(codesOn(lineOf("export const records")), []);
  });

  it("compiles checkpointSlh and anchorCheckpointSlh in the input of the hybrid overload of audit(input, policy)", () => {
    assert.deepEqual(codesOn(lineOf("export const single")), []);
  });

  it("refuses one object as checkpointSlh: the member is a list (TS2740)", () => {
    assert.deepEqual(codesOn(lineOf("export const notList")), [2740]);
  });
});

// --- the members at run time --------------------------------------------------

/** The outcome and the ML-DSA-87 verifications it made. */
function counted(run: () => Report): { outcome: Outcome; pqVerify: number } {
  const before = calls.pqVerify;
  const result = outcome(run);
  return { outcome: result, pqVerify: calls.pqVerify - before };
}

function rows(report: Report): Row[] {
  return report.findings.map((f) => [f.code as string, f.id as string, f.detail as string]);
}

function reportOf(result: Outcome): Report {
  assert.ok("report" in result, `a report, not an exception: ${JSON.stringify(result)}`);
  return result.report;
}

/** The findings on the SLH-DSA objects themselves. */
function objectRows(report: Report): Row[] {
  return rows(report).filter((row) => row[1].startsWith("checkpointSlh[") || row[1] === "anchorCheckpointSlh");
}

/** An object whose `slhCoseHex` does not decode as COSE, refused by its own name. */
const undecodable = (id: string): Row => ["pq-signature-bad", id, "slh-cbor-not-array"];

const tooLarge = (count: number): string =>
  `audit-too-large: checkpointSlh ${count} > ${AUDIT_MAX_CHECKPOINTS}; split the window`;

const hexOver = /^audit-too-large: hybrid-hex (\d+) > (\d+); split the window$/;

for (const entry of ENTRIES) {
  describe(`${entry.name}: the SLH-DSA members under a policy with checkpointSlh`, () => {
    it("refuses a checkpointSlh that is not a list by its name, as a checkpoints value that is not a list, and takes an absent member or a list", () => {
      if (!requirePositiveRuntime()) return;
      const { plain, withSlh } = fx();
      for (const value of [null, slhObject(), "x", 0, false]) {
        const refused = counted(() => entry.run(thisTree, entry.input({ checkpointSlh: data(value) }), withSlh));
        const report = reportOf(refused.outcome);
        assert.deepEqual(rows(report), [["presented-object-malformed", entry.listId, "not-array"]], JSON.stringify(value));
        assert.equal(refused.pqVerify, 0);
        const checkpointsRefused = reportOf(outcome(() => entry.run(thisTree, entry.input({}, value), plain)));
        const asCheckpoints = {
          ...report,
          findings: report.findings.map((f) => ({ ...f, id: entry.checkpointsId })),
        };
        assert.deepEqual(asCheckpoints, checkpointsRefused);
      }
      // Absent or empty, the report is the one without the member. A list is taken: each object is judged by its own name.
      const without = outcome(() => entry.run(thisTree, entry.input({}), withSlh));
      assert.equal(reportOf(without).ok, true, JSON.stringify(without));
      for (const value of [undefined, []]) {
        assert.deepEqual(outcome(() => entry.run(thisTree, entry.input({ checkpointSlh: data(value) }), withSlh)), without);
      }
      const taken = reportOf(outcome(() => entry.run(thisTree, entry.input({ checkpointSlh: data(objects(2)) }), withSlh)));
      assert.deepEqual(objectRows(taken), [undecodable("checkpointSlh[0]"), undecodable("checkpointSlh[1]")]);
    });

    it("throws audit-too-large for 257 objects before any element is inspected: a getter at index 0 is never called, nothing is verified", () => {
      if (!requirePositiveRuntime()) return;
      const { withSlh } = fx();
      const atBound = outcome(() => entry.run(thisTree, entry.input({ checkpointSlh: data(objects(AUDIT_MAX_CHECKPOINTS)) }), withSlh));
      assert.equal(objectRows(reportOf(atBound)).length, AUDIT_MAX_CHECKPOINTS);
      const over = counted(() => entry.run(thisTree, entry.input({ checkpointSlh: data(objects(AUDIT_MAX_CHECKPOINTS + 1)) }), withSlh));
      assert.deepEqual(over, { outcome: { thrown: tooLarge(AUDIT_MAX_CHECKPOINTS + 1) }, pqVerify: 0 });
      const reads = { count: 0 };
      const guardedList = listWithGetterAtZero(AUDIT_MAX_CHECKPOINTS + 1, reads);
      const guarded = counted(() => entry.run(thisTree, entry.input({ checkpointSlh: data(guardedList) }), withSlh));
      assert.deepEqual(guarded, { outcome: { thrown: tooLarge(AUDIT_MAX_CHECKPOINTS + 1) }, pqVerify: 0 });
      assert.equal(reads.count, 0);
      // Within the bound, the walk still refuses the getter as data, without calling it.
      const withinList = listWithGetterAtZero(AUDIT_MAX_CHECKPOINTS, reads);
      const walked = reportOf(outcome(() => entry.run(thisTree, entry.input({ checkpointSlh: data(withinList) }), withSlh)));
      assert.deepEqual(rows(walked), [["presented-object-malformed", "input", "not-data"]]);
      assert.equal(reads.count, 0);
    });

    it("charges each slhCoseHex of the list to the hex budget before anything is verified", () => {
      if (!requirePositiveRuntime()) return;
      const { withSlh } = fx();
      const half = HYBRID_AUDIT_HEX_BUDGET / 2;
      const within = outcome(() => entry.run(thisTree, entry.input({ checkpointSlh: data([slhObject("0".repeat(half))]) }), withSlh));
      assert.deepEqual(objectRows(reportOf(within)).map((row) => row[1]), ["checkpointSlh[0]"]);
      const list = [slhObject("0".repeat(half)), slhObject("1".repeat(half + 1))];
      const over = counted(() => entry.run(thisTree, entry.input({ checkpointSlh: data(list) }), withSlh));
      assert.ok("thrown" in over.outcome, JSON.stringify(over.outcome).slice(0, 200));
      const match = hexOver.exec(over.outcome.thrown);
      assert.ok(match, over.outcome.thrown);
      assert.equal(Number(match[2]), HYBRID_AUDIT_HEX_BUDGET);
      assert.ok(Number(match[1]) > HYBRID_AUDIT_HEX_BUDGET + 1);
      assert.equal(over.pqVerify, 0);
    });

    it("charges the slhCoseHex of anchorCheckpointSlh to the hex budget before anything is verified", () => {
      if (!requirePositiveRuntime()) return;
      const { withSlh } = fx();
      const half = HYBRID_AUDIT_HEX_BUDGET / 2;
      const within = outcome(() =>
        entry.run(thisTree, entry.input({ anchorCheckpointSlh: data(slhObject("0".repeat(half))) }), withSlh),
      );
      assert.deepEqual(objectRows(reportOf(within)).map((row) => row[1]), ["anchorCheckpointSlh"]);
      const over = counted(() =>
        entry.run(thisTree, entry.input({ anchorCheckpointSlh: data(slhObject("0".repeat(HYBRID_AUDIT_HEX_BUDGET + 1))) }), withSlh),
      );
      assert.ok("thrown" in over.outcome, JSON.stringify(over.outcome).slice(0, 200));
      assert.match(over.outcome.thrown, hexOver);
      assert.equal(over.pqVerify, 0);
    });
  });
}
