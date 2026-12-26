/**
 * Shared acceptance cases E1 on public `auditHybrid` under the SHA-512
 * identity, and on classic `audit` for range 0. Expectations are the Cedulon
 * column of the shared file, not a recording of a run.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";
import { auditHybrid, DECISION_PROFILE, type AuditReport } from "@cedulon/audit";
import {
  CASE_NAMES,
  auditLater,
  auditRange0,
  decisionRecordHashSha512,
  e1Case,
  laterAuditInput,
  laterPolicy,
  laterRecords,
  refsWithRow,
  type CaseName,
  type E1Case,
  type LaterRange,
} from "./helpers/e1-fixture.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";

type FindingKey = { code: string; id: string };
type Expected = {
  ok: boolean;
  findings: FindingKey[];
  warnings: FindingKey[];
  guarantee: "conditional";
  anchorCoverage?: "passed" | "failed";
  details?: Array<{ code: string; id: string; detail: string }>;
};

const ABSENT = Symbol("absent");

function keysOf(items: ReadonlyArray<{ code: string; id: string }>): FindingKey[] {
  return items.map((item) => ({ code: item.code, id: item.id }));
}

function whole(report: AuditReport): {
  ok: boolean;
  findings: FindingKey[];
  warnings: FindingKey[];
  guarantee: string;
  anchorCoverage: "passed" | "failed" | typeof ABSENT;
} {
  return {
    ok: report.ok,
    findings: keysOf(report.findings),
    warnings: keysOf(report.warnings),
    guarantee: report.guarantee,
    anchorCoverage: Object.hasOwn(report, "anchorCoverage")
      ? (report.anchorCoverage as "passed" | "failed")
      : ABSENT,
  };
}

function expectedWhole(expected: Expected) {
  return {
    ok: expected.ok,
    findings: expected.findings,
    warnings: expected.warnings,
    guarantee: expected.guarantee,
    anchorCoverage: expected.anchorCoverage === undefined ? ABSENT : expected.anchorCoverage,
  };
}

function assertReport(report: AuditReport, expected: Expected, label: string): void {
  assert.deepEqual(whole(report), expectedWhole(expected), label);
  if (expected.details !== undefined) {
    for (const item of expected.details) {
      const found = report.findings.find((finding) => finding.code === item.code && finding.id === item.id);
      assert.ok(found, `${label}: missing ${item.code} ${item.id}`);
      assert.equal(found.detail, item.detail, `${label}: detail of ${item.code} ${item.id}`);
    }
  }
}

const X: FindingKey = { code: "unauthenticated-extract", id: "extract" };
const D = (nonce: string): FindingKey => ({ code: "decision-without-effect", id: nonce });
const W = (nonce: string): FindingKey => ({ code: "window-coverage", id: nonce });

function range0Ok(findings: FindingKey[], warnings: FindingKey[] = [X]): Expected {
  return { ok: findings.length === 0, findings, warnings, guarantee: "conditional" };
}

function laterOk(
  findings: FindingKey[],
  warnings: FindingKey[],
  coverage?: "passed" | "failed",
): Expected {
  return {
    ok: findings.length === 0,
    findings,
    warnings,
    guarantee: "conditional",
    ...(coverage === undefined ? {} : { anchorCoverage: coverage }),
  };
}

const R0_E1_1 = range0Ok([D("s0")]);
const R0_E1_2 = range0Ok([D("s0"), W("d1"), W("d2")]);
const R0_E1_3 = range0Ok(
  [D("s0"), W("g1"), W("c0"), W("s0"), W("g2"), W("g3"), W("d1"), W("d2")],
  [X, { code: "unauthenticated-issuer", id: "issuer" }],
);
const R0_E1_F4 = range0Ok([
  D("s0"),
  { code: "window-coverage", id: "epoch-1-adjacent" },
  W("g2"),
  W("d1"),
  W("d2"),
]);

function r0Of(name: CaseName): Expected {
  if (name === "E1-1") return R0_E1_1;
  if (name === "E1-3") return R0_E1_3;
  if (name === "E1-F4") return R0_E1_F4;
  return R0_E1_2;
}

function withoutDecision(findings: FindingKey[], keep: ReadonlySet<string>): FindingKey[] {
  return findings.filter((finding) => {
    if (finding.code !== "decision-without-effect") return true;
    return keep.has(finding.id);
  });
}

function xOfRange0(name: CaseName, ref: string): Expected {
  const base = r0Of(name);
  const findings = withoutDecision(base.findings, new Set([ref]));
  return { ...base, ok: findings.length === 0, findings };
}

function laterRangeExpected(name: CaseName, range: LaterRange): Expected {
  const coverage = range.id === "1" ? coverageOf(name) : undefined;
  if (range.id === "1") {
    if (name === "E1-5" || name === "E1-6" || name === "E1-7" || name === "E1-F1" || name === "E1-F5") {
      return laterOk([], [X], coverage);
    }
    if (name === "E1-3") {
      return laterOk([D("s1")], [{ code: "unauthenticated-issuer", id: "anchorRecords" }, X], coverage);
    }
    if (name === "E1-F3") {
      return laterOk([{ code: "checkpoint-total-mismatch", id: "anchor" }, D("s1")], [X], "failed");
    }
    if (name === "E1-F6") return laterOk([D("a"), D("s1")], [X], coverage);
    if (name === "E1-F7") return laterOk([D("h1"), D("s1")], [X], coverage);
    return laterOk([D("s1")], [X], coverage);
  }
  if (range.id === "2") return laterOk([], [X]);
  if (range.id === "3") {
    if (name === "E1-6" || name === "E1-7") return laterOk([], [X]);
    if (name === "E1-F1") {
      return {
        ...laterOk([D("s3"), { code: "receipt-chain-break", id: "h3" }], [X]),
        details: [{ code: "receipt-chain-break", id: "h3", detail: "decision record chain broken-link at 0" }],
      };
    }
    if (name === "E1-F5") return laterOk([D("a"), D("s3")], [X]);
    return laterOk([D("s3")], [X]);
  }
  if (range.id === "Q") return laterOk([], [X]);
  if (range.id === "P3") return laterOk([D("s5")], [X]);
  throw new Error(`no expectation for ${name} range ${range.id}`);
}

function coverageOf(name: CaseName): "passed" | "failed" {
  return name === "E1-F3" ? "failed" : "passed";
}

function xOfLater(name: CaseName, range: LaterRange, ref: string): Expected {
  const base = laterRangeExpected(name, range);
  const keep = new Set<string>([ref]);
  if (name === "E1-F7" && range.id === "1" && ref === "h1") keep.add("h1");
  const findings = withoutDecision(base.findings, keep);
  return { ...base, ok: findings.length === 0, findings, details: base.details?.filter((item) => item.code !== "decision-without-effect" || keep.has(item.id)) };
}

// The ranges of each case and the refs that have a row, written from sections
// 2.3 and 2.5 of the shared file and not from the fixture: a range or a row the
// fixture loses is a failure here, not a call that does not run.
const ROWS_0 = ["0", "g1 c0 g2 g3 d1 d2"] as const;
const ROWS_1_LAST = ["1", "T h1 c1"] as const;
const ROWS_ROTATED = [["1", "T h1 rotP"], ["2", "h2 rotW"]] as const;
const ONE_RANGE = [ROWS_0, ROWS_1_LAST] as const;
const THREE_RANGES = [ROWS_0, ...ROWS_ROTATED, ["3", "h3 c3"]] as const;
const RECOVERY = [ROWS_0, ...ROWS_ROTATED, ["3", "h3 h3b"], ["Q", "rec"], ["P3", "h5 c5"]] as const;
const LAYOUT: Record<CaseName, ReadonlyArray<readonly [string, string]>> = {
  "E1-1": ONE_RANGE,
  "E1-2": ONE_RANGE,
  "E1-3": ONE_RANGE,
  "E1-4": [ROWS_1_LAST],
  "E1-5": THREE_RANGES,
  "E1-6": RECOVERY,
  "E1-7": RECOVERY,
  "E1-F1": THREE_RANGES,
  "E1-F2": ONE_RANGE,
  "E1-F3": ONE_RANGE,
  "E1-F4": ONE_RANGE,
  "E1-F5": THREE_RANGES,
  "E1-F6": ONE_RANGE,
  "E1-F7": ONE_RANGE,
};

function xrRefs(name: CaseName, rangeId: string): string[] {
  if (name === "E1-2" && rangeId === "0") return ["c0", "g1"];
  if (name === "E1-F7" && rangeId === "1") return ["h1", "c1"];
  const row = LAYOUT[name].find(([id]) => id === rangeId);
  assert.notEqual(row, undefined, `${name} has no range ${rangeId}`);
  return [row![1].split(" ")[0]!];
}

describe("E1 fixture, read from the signed objects", () => {
  it("holds the nonce, time, window, mark and anchor-record rules of each case", () => {
    assert.deepEqual([...CASE_NAMES].sort(), Object.keys(LAYOUT).sort(), "every case once");
    if (!requirePositiveRuntime()) return;
    for (const name of CASE_NAMES) {
      const ledger = e1Case(name);
      // One extract is audited per range below, so the others are counted here.
      const extracts = [
        ...(ledger.range0 === undefined ? [] : [["0", ledger.range0.extracts] as const]),
        ...ledger.ranges.map((range) => [range.id, range.extracts] as const),
      ].map(([id, byRef]) => {
        for (const [ref, extract] of byRef) {
          assert.deepEqual(extract.body.effects.map((row) => row.ref), [ref], `${name} range ${id} extract ${ref}`);
        }
        return [id, [...byRef.keys()].join(" ")];
      });
      assert.deepEqual(extracts, LAYOUT[name], `${name} extracts`);
      const times: number[] = [];
      const records: Array<{ nonce: string; ref: string; time: number }> = [];
      if (ledger.range0 !== undefined) {
        for (const record of ledger.range0.records) {
          records.push({ nonce: record.claims.nonce, ref: record.claims.ref ?? "", time: record.claims.timestampMs });
          times.push(record.claims.timestampMs);
        }
      }
      for (const range of ledger.ranges) {
        for (const record of range.records) {
          records.push({
            nonce: record.receipt.claims.nonce,
            ref: record.receipt.claims.ref ?? "",
            time: record.receipt.claims.timestampMs,
          });
          times.push(record.receipt.claims.timestampMs);
        }
      }
      for (const record of records) {
        if (record.nonce === "a") assert.equal(record.ref, "a-ref", `${name} a`);
        else if (record.nonce === "h1b") assert.equal(record.ref, "h1", `${name} h1'`);
        else assert.equal(record.nonce, record.ref, `${name} ${record.nonce}`);
      }
      for (let i = 1; i < times.length; i += 1) {
        assert.ok(times[i]! > times[i - 1]!, `${name} times strictly increase`);
      }
      const windows = windowsOf(ledger);
      for (const record of records) {
        const window = windows.find((item) => item.nonces.includes(record.nonce));
        if (name === "E1-F4" && record.nonce === "g2") {
          assert.equal(window, undefined, "E1-F4 g2 is in no window");
          continue;
        }
        if (name === "E1-F2" && record.nonce === "d1") {
          assert.equal(window, undefined, "E1-F2 d1 is not counted by K_T");
          continue;
        }
        assert.ok(window, `${name} ${record.nonce} is counted`);
        assert.ok(record.time >= window.startMs && record.time < window.endMs, `${name} ${record.nonce} in window`);
      }
      const mark = ledger.kT.checkpoint.claims.transition;
      assert.ok(mark, `${name} K_T mark`);
      assert.equal(mark.v, 1);
      assert.equal(mark.kind, "verax.hybrid-sha512");
      if (name === "E1-4") {
        assert.equal(mark.lastClassicSha512, null);
        assert.equal(mark.classicCount, 0);
      } else {
        const last = ledger.range0!.records[ledger.range0!.records.length - 1]!;
        assert.equal(mark.lastClassicSha512, decisionRecordHashSha512(last));
        assert.equal(mark.classicCount, 7);
      }
      const range1 = ledger.ranges[0]!;
      const expectedAnchor =
        name === "E1-1" || name === "E1-4"
          ? []
          : name === "E1-3"
            ? ledger.range0!.records
            : name === "E1-F2"
              ? [ledger.range0!.records[6]!]
              : [ledger.range0!.records[5]!, ledger.range0!.records[6]!];
      assert.deepEqual(range1.anchorRecords, expectedAnchor, `${name} anchorRecords`);
      if (name === "E1-F1") {
        const range3 = ledger.ranges.find((range) => range.id === "3")!;
        const rotW = ledger.ranges.find((range) => range.id === "2")!.records[1]!;
        const h3 = range3.records[0]!;
        assert.notEqual(h3.receipt.claims.prevRecordHash, decisionRecordHashSha512(rotW.receipt));
        assert.equal(range3.prevRecordHash, decisionRecordHashSha512(rotW.receipt));
        for (let i = 1; i < range3.records.length; i += 1) {
          assert.equal(
            range3.records[i]!.receipt.claims.prevRecordHash,
            decisionRecordHashSha512(range3.records[i - 1]!.receipt),
            "E1-F1 links after h3",
          );
        }
        for (const range of ledger.ranges) {
          if (range.id === "3") continue;
          for (let i = 0; i < range.records.length; i += 1) {
            const expected =
              i === 0 ? range.prevRecordHash : decisionRecordHashSha512(range.records[i - 1]!.receipt);
            assert.equal(range.records[i]!.receipt.claims.prevRecordHash, expected);
          }
        }
      }
      if (name === "E1-F2") {
        assert.equal(ledger.kT.checkpoint.claims.receiptCount, 1);
        assert.equal(ledger.kT.checkpoint.claims.transition?.classicCount, 7);
      }
      if (name === "E1-F3") {
        const totals = ledger.kT.checkpoint.claims.totals;
        assert.notEqual(totals, null);
        assert.equal(typeof totals, "object");
        // A copy: the signed totals have no prototype, so they never deep-equal a literal.
        assert.deepEqual({ ...totals }, { allow: "0", deny: "0", defer: "0" });
      }
    }
  });
});

function windowsOf(ledger: E1Case): Array<{ startMs: number; endMs: number; nonces: string[] }> {
  const windows: Array<{ startMs: number; endMs: number; nonces: string[] }> = [];
  if (ledger.range0 !== undefined) {
    for (const checkpoint of ledger.range0.checkpoints) {
      windows.push({
        startMs: checkpoint.claims.startMs,
        endMs: checkpoint.claims.endMs,
        nonces: ledger.range0.records
          .filter((record) => record.claims.timestampMs >= checkpoint.claims.startMs && record.claims.timestampMs < checkpoint.claims.endMs)
          .map((record) => record.claims.nonce),
      });
    }
    const kT = ledger.kT.checkpoint.claims;
    windows.push({
      startMs: kT.startMs,
      endMs: kT.endMs,
      nonces: (ledger.ranges[0]!.anchorRecords ?? []).map((record) => record.claims.nonce),
    });
  } else {
    const kT = ledger.kT.checkpoint.claims;
    windows.push({ startMs: kT.startMs, endMs: kT.endMs, nonces: [] });
  }
  for (const range of ledger.ranges) {
    for (const checkpoint of range.checkpoints) {
      const claims = checkpoint.checkpoint.claims;
      windows.push({
        startMs: claims.startMs,
        endMs: claims.endMs,
        nonces: range.records
          .filter((record) => record.receipt.claims.timestampMs >= claims.startMs && record.receipt.claims.timestampMs < claims.endMs)
          .map((record) => record.receipt.claims.nonce),
      });
    }
  }
  return windows;
}

for (const name of CASE_NAMES) {
  describe(name, () => {
    it("each range audit and one extract audit of a ref with a row", () => {
      if (!requirePositiveRuntime()) return;
      const ledger = e1Case(name);
      const built = ledger.range0 === undefined ? [] : [["0", ledger.range0.rows.map((row) => row.ref).join(" ")]];
      for (const range of ledger.ranges) built.push([range.id, range.rows.map((row) => row.ref).join(" ")]);
      assert.deepEqual(built, LAYOUT[name], `${name} ranges and rows`);
      if (ledger.range0 !== undefined) {
        assertReport(auditRange0(ledger), r0Of(name), `${name} R_0`);
        for (const ref of xrRefs(name, "0")) {
          assertReport(auditRange0(ledger, ref), xOfRange0(name, ref), `${name} X_${ref} range 0`);
        }
      }
      const mismatches: string[] = [];
      const check = (report: AuditReport, expected: Expected, label: string) => {
        try {
          assertReport(report, expected, label);
        } catch (err) {
          mismatches.push(err instanceof Error ? err.message : String(err));
        }
      };
      for (const range of ledger.ranges) {
        const report = auditLater(range);
        check(report, laterRangeExpected(name, range), `${name} R_${range.id}`);
        if (range.id === "1") {
          if (report.anchorCoverage !== coverageOf(name)) {
            mismatches.push(`${name} R_${range.id} anchorCoverage ${String(report.anchorCoverage)}`);
          }
        } else if (Object.hasOwn(report, "anchorCoverage")) {
          mismatches.push(`${name} R_${range.id} carries anchorCoverage`);
        }
        for (const ref of xrRefs(name, range.id)) {
          const extractReport = auditLater(range, ref);
          check(extractReport, xOfLater(name, range, ref), `${name} X_${ref} range ${range.id}`);
          if (range.id === "1") {
            if (extractReport.anchorCoverage !== report.anchorCoverage) {
              mismatches.push(`${name} X_${ref} range 1 anchorCoverage differs from R_1`);
            }
          } else if (Object.hasOwn(extractReport, "anchorCoverage")) {
            mismatches.push(`${name} X_${ref} range ${range.id} carries anchorCoverage`);
          }
        }
      }
      assert.equal(mismatches.length, 0, mismatches.join("\n"));
    });
  });
}

describe("E1-R: range 1 refused before evidence", () => {
  it("R_0 equals E1-2", () => {
    if (!requirePositiveRuntime()) return;
    assertReport(auditRange0(e1Case("E1-2")), R0_E1_2, "E1-R R_0");
  });

  const refusals: Array<{
    name: string;
    finding: FindingKey;
    detail: string;
    mutate: (input: Record<string, unknown>, policy: unknown, records: Record<string, unknown>) => {
      input: Record<string, unknown>;
      policy: unknown;
      records: Record<string, unknown>;
    };
  }> = [
    {
      name: "spread copy",
      finding: { code: "presented-object-malformed", id: "input" },
      detail: "not-data",
      mutate: (input, policy, records) => ({ input: { ...input, profile: { ...DECISION_PROFILE } }, policy, records }),
    },
    {
      name: "JSON copy",
      finding: { code: "presented-object-malformed", id: "profile" },
      detail: "hybrid-profile",
      mutate: (input, policy, records) => ({
        input: { ...input, profile: JSON.parse(JSON.stringify(DECISION_PROFILE)) },
        policy,
        records,
      }),
    },
    {
      name: "profile absent",
      finding: { code: "presented-object-malformed", id: "records.identity" },
      detail: "hybrid-policy-invalid",
      mutate: (input, policy, records) => {
        const copy = { ...input };
        delete copy.profile;
        return { input: copy, policy, records };
      },
    },
    {
      name: "unreadable anchorIssuer",
      finding: { code: "presented-object-malformed", id: "records.anchorIssuer" },
      detail: "hybrid-policy-invalid",
      mutate: (input, policy, records) => ({
        input,
        policy,
        records: { ...records, anchorIssuer: { publicKeyPem: ["not-a-key"] } },
      }),
    },
    {
      name: "refused policy",
      finding: { code: "presented-object-malformed", id: "policy" },
      detail: "hybrid-policy-invalid",
      mutate: (input, _policy, records) => ({ input, policy: { mode: "hybrid" }, records }),
    },
    {
      name: "unreadable pin",
      finding: { code: "trust-key-unreadable", id: "issuer" },
      detail: "hybrid-pin-invalid",
      mutate: (input, policy, records) => ({
        input,
        policy: {
          ...(policy as object),
          receiptPairs: [{ ed25519Spki: "not-a-key", mlDsa87Spki: "not-a-key" }],
        },
        records,
      }),
    },
  ];

  for (const row of refusals) {
    it(`${row.name}: R_1 and X_h1`, () => {
      if (!requirePositiveRuntime()) return;
      const ledger = e1Case("E1-2");
      const range = ledger.ranges[0]!;
      const expected: Expected = {
        ok: false,
        findings: [row.finding],
        warnings: [],
        guarantee: "conditional",
        details: [{ ...row.finding, detail: row.detail }],
      };
      const rangeCall = row.mutate(laterAuditInput(range), laterPolicy(range), laterRecords(range));
      const extractCall = row.mutate(laterAuditInput(range, "h1"), laterPolicy(range), laterRecords(range));
      const r1 = auditHybrid(rangeCall.input as never, rangeCall.policy as never, rangeCall.records as never);
      const x = auditHybrid(extractCall.input as never, extractCall.policy as never, extractCall.records as never);
      assertReport(r1, expected, `E1-R ${row.name} R_1`);
      assertReport(x, expected, `E1-R ${row.name} X_h1`);
      assert.equal(Object.hasOwn(r1, "anchorCoverage"), false);
      assert.equal(Object.hasOwn(x, "anchorCoverage"), false);
    });
  }

  it("a runtime without ML-DSA-87: R_1 and X_h1", () => {
    if (!requirePositiveRuntime()) return;
    const ledger = e1Case("E1-2");
    const range = ledger.ranges[0]!;
    const payload = {
      range: laterAuditInput(range),
      extract: laterAuditInput(range, "h1"),
      policy: laterPolicy(range),
      records: laterRecords(range),
    };
    const child = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { readFileSync } from "node:fs";
         import { setPqProbeFaultForTests } from "@cedulon/cose";
         import { auditHybrid, DECISION_PROFILE } from "@cedulon/audit";
         setPqProbeFaultForTests("verify");
         const payload = JSON.parse(readFileSync(0, "utf8"));
         payload.range.profile = DECISION_PROFILE;
         payload.extract.profile = DECISION_PROFILE;
         const r1 = auditHybrid(payload.range, payload.policy, payload.records);
         const x = auditHybrid(payload.extract, payload.policy, payload.records);
         const has = [r1, x].map((report) => Object.hasOwn(report, "anchorCoverage"));
         process.stdout.write(JSON.stringify({ r1, x, has }));`,
      ],
      { encoding: "utf8", input: JSON.stringify(payload) },
    );
    assert.equal(child.status, 0, child.stderr);
    const reports = JSON.parse(child.stdout) as { r1: AuditReport; x: AuditReport; has: boolean[] };
    const expected: Expected = {
      ok: false,
      findings: [{ code: "pq-unsupported-runtime", id: "runtime" }],
      warnings: [],
      guarantee: "conditional",
      details: [{ code: "pq-unsupported-runtime", id: "runtime", detail: "pq-unsupported-runtime" }],
    };
    assertReport(reports.r1, expected, "E1-R no ML-DSA R_1");
    assertReport(reports.x, expected, "E1-R no ML-DSA X_h1");
    // Read in the child: JSON drops a member whose value is undefined.
    assert.deepEqual(reports.has, [false, false]);
  });
});

describe("anchorCoverage by rule 3", () => {
  it("range 1 reports carry the member; range 0, later ranges and refused runs do not", () => {
    if (!requirePositiveRuntime()) return;
    for (const name of CASE_NAMES) {
      const ledger = e1Case(name);
      if (ledger.range0 !== undefined) {
        const r0 = auditRange0(ledger);
        assert.equal(Object.hasOwn(r0, "anchorCoverage"), false, `${name} R_0`);
      }
      const range1 = ledger.ranges[0]!;
      const r1 = auditLater(range1);
      assert.equal(Object.hasOwn(r1, "anchorCoverage"), true, `${name} R_1`);
      const ref = refsWithRow(range1.rows)[0]!;
      const x1 = auditLater(range1, ref);
      assert.equal(x1.anchorCoverage, r1.anchorCoverage, `${name} X_r range 1`);
      for (const range of ledger.ranges.slice(1)) {
        assert.equal(Object.hasOwn(auditLater(range), "anchorCoverage"), false, `${name} R_${range.id}`);
      }
    }
  });
});
