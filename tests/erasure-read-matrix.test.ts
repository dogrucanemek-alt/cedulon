/**
 * Nested receipt and claim getters, measured against the 0.22.0 fixture.
 * No erasure record is presented. One row is one subject. The generator of
 * that fixture wraps the dist it is given, wherever that dist lives.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows } from "@cedulon/audit";
import { inputFor, wrapReceipts, type MatrixApi, type MatrixCase, type ReadMap } from "./helpers/erasure-read-matrix.ts";

type Thrown = { code?: string; message: string };
type FixtureRow = { reads: ReadMap; report?: unknown; thrown?: Thrown; outcomeLimit?: number };
type Fixture = {
  cases: MatrixCase[];
  rows: Record<string, FixtureRow>;
  spendsMoney: { audit: number; auditWindows: number };
};

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/erasure-read-matrix-0220.json", import.meta.url)), "utf8"),
) as Fixture;

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src).sort()) {
      if (src[key] !== undefined) out[key] = canonical(src[key]);
    }
    return out;
  }
  return value;
}

function settle(run: () => unknown): { report?: unknown; thrown?: Thrown } {
  try {
    return { report: canonical(run()) };
  } catch (err) {
    const error = err as { code?: string; message?: string };
    return { thrown: { code: error.code, message: String(error.message ?? err) } };
  }
}

function caseOf(id: string): MatrixCase {
  const [kind, shape] = id.split("/");
  const found = fixture.cases.find((item) => item.kind === kind && item.shape === shape);
  if (found === undefined) throw new Error(`missing case ${kind}/${shape}`);
  return found;
}

describe("nested receipt reads match 0.22.0", () => {
  for (const id of Object.keys(fixture.rows)) {
    it(id, () => {
      const want = fixture.rows[id]!;
      const row = caseOf(id);
      const api = id.split("/")[2] as MatrixApi;
      const wrapped = wrapReceipts(row.receipts, want.outcomeLimit);
      const input = inputFor(row, api, wrapped.receipts);
      const got = settle(() => (api === "audit" ? audit(input as never) : auditWindows(input as never)));
      assert.deepEqual(wrapped.reads(), want.reads, `${id} reads`);
      assert.equal(JSON.stringify(canonical(got)), JSON.stringify(canonical({ report: want.report, thrown: want.thrown })));
    });
  }
});

describe("blinded two-hidden spendsMoney count", () => {
  it("matches the 0.22.0 count for audit and auditWindows", () => {
    assert.equal(fixture.spendsMoney.audit, 1);
    assert.equal(fixture.spendsMoney.auditWindows, 1);
    const root = fileURLToPath(new URL("..", import.meta.url));
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "--import", "./tests/helpers/count-spends-money.ts", "./tests/helpers/spends-money-main.ts"],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
    const measured = JSON.parse(result.stdout) as { audit: number; auditWindows: number };
    assert.equal(measured.audit, fixture.spendsMoney.audit);
    assert.equal(measured.auditWindows, fixture.spendsMoney.auditWindows);
  });
});

const FIXTURE_PATH = fileURLToPath(new URL("./fixtures/erasure-read-matrix-0220.json", import.meta.url));

/**
 * A stand-in for the 0.22.0 audit build: it holds the line the generator wraps.
 * Its first audit call ends the generator before the fixture is written, with
 * 0 only when the wrapped spendsMoney counted that call.
 */
const STAND_IN_DIST = [
  'const spendsMoney = (record) => !("outcome" in record.claims && record.claims.outcome === "aborted");',
  "export function audit() {",
  "  globalThis.__cedulonSpendsMoneyCalls = 0;",
  "  spendsMoney({ claims: {} });",
  "  process.exit(globalThis.__cedulonSpendsMoneyCalls === 1 ? 0 : 3);",
  "}",
  "export function auditWindows() {",
  "  process.exit(4);",
  "}",
  "",
].join("\n");

function fixtureDigest(): string {
  return createHash("sha256").update(readFileSync(FIXTURE_PATH)).digest("hex");
}

/** Runs the fixture generator on a stand-in dist under `folder`. The fixture is left as it was. */
function generateFrom(folder: string): { dist: string; status: number | null; stderr: string } {
  const root = mkdtempSync(join(tmpdir(), "cedulon-gen-"));
  try {
    const dir = join(root, folder, "packages", "audit", "dist");
    mkdirSync(dir, { recursive: true });
    const dist = join(dir, "index.js");
    writeFileSync(dist, STAND_IN_DIST, "utf8");
    const before = fixtureDigest();
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "./tests/helpers/gen-erasure-read-matrix.ts", dist],
      { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" },
    );
    assert.equal(fixtureDigest(), before, "the read-matrix fixture was rewritten");
    return { dist, status: result.status, stderr: result.stderr };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("read-matrix generator wraps the dist it was given", () => {
  it("wraps a dist under a status-0220 folder", () => {
    const run = generateFrom("status-0220");
    assert.equal(run.status, 0, run.stderr);
  });

  it("wraps a dist whose path does not contain status-0220", () => {
    const run = generateFrom("audit-0.22.0");
    assert.equal(run.dist.includes("status-0220"), false, run.dist);
    assert.equal(run.status, 0, run.stderr);
  });
});
