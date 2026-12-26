import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { requirePositiveRuntime } from "./pq-fixtures.ts";
import { h5aEqualityInputs, h5aEqualityReports, runH5aEqualityCase } from "./helpers/h5a-run-audit-equality.ts";

const here = dirname(fileURLToPath(import.meta.url));
const classicWindowsChild = join(here, "helpers", "h5a-classic-windows-child.ts");
const equalityTest = join(here, "h5a-audit-equality.test.ts");
const simulateNoPq = pathToFileURL(join(here, "helpers", "h5a-simulate-no-pq.ts")).href;
const recorder = join(here, "helpers", "h5a-record-audit-equality.ts");
const fixtures = join(here, "fixtures");
const HYBRID_CASE_PATTERN =
  "hybrid-decision-acceptance matches|hybrid-decision-chain-break matches|hybrid-multi-window matches";

function runClassicWindows(name: string): string {
  const result = spawnSync(process.execPath, ["--experimental-strip-types", classicWindowsChild, name], {
    encoding: "utf8",
    cwd: join(here, ".."),
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout;
}

const CASE_NAMES = [
  "clean-chain",
  "record-break",
  "totals-fault",
  "head-fault",
  "window-gap",
  "foreign-issuer",
  "checkpoint-break",
  "equivocation-changed-carried-key",
  "equivocation-through-witness",
  "retention",
  "accepted-anchor",
  "refused-anchor",
  "anchor-carried-key-changed",
  "mixed-visibility",
  "unnamed-segment",
  "all-times-withheld",
  "unreadable-issuer-pin",
  "checkpoint-hash-grammar",
  "anchor-hash-grammar",
  "chain-head-hash-128",
  "classic-multi-window",
  "decision-issuer",
  "decision-carried-key",
  "decision-mixed-visibility",
  "hybrid-decision-acceptance",
  "hybrid-decision-chain-break",
  "hybrid-multi-window",
] as const;

describe("audit reports stay byte-identical to the recorded SHA-256 fixtures", () => {
  for (const name of CASE_NAMES) {
    it(`${name} matches the stored JSON.stringify report`, () => {
      const item = h5aEqualityInputs[name];
      assert.ok(item, name);
      if (item.hybrid && !requirePositiveRuntime()) return;
      const live = item.kind === "auditWindows" ? runClassicWindows(name) : JSON.stringify(runH5aEqualityCase(name));
      const stored = h5aEqualityReports[name];
      assert.equal(typeof stored, "string", name);
      assert.equal(live, stored);
      if (item.hybrid) {
        assert.equal(live.includes("pq-unsupported-runtime"), false, `${name} ran the hybrid path`);
      }
    });
  }
});

function fixtureDigest(name: string): string {
  return createHash("sha256").update(readFileSync(join(fixtures, name))).digest("hex");
}

function childEnv(over: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...over };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

describe("hybrid equality cases do not pass without ML-DSA under CEDULON_REQUIRE_PQ", () => {
  it("fails each hybrid equality case when ML-DSA is absent and CEDULON_REQUIRE_PQ is 1", () => {
    const env = childEnv({ CEDULON_REQUIRE_PQ: "1" });
    const result = spawnSync(
      process.execPath,
      [
        "--experimental-strip-types",
        "--import",
        simulateNoPq,
        "--test",
        "--test-reporter=tap",
        `--test-name-pattern=${HYBRID_CASE_PATTERN}`,
        equalityTest,
      ],
      { encoding: "utf8", cwd: join(here, ".."), env },
    );
    assert.notEqual(result.status, 0, result.stdout);
    assert.match(result.stdout, /# fail 3/);
    assert.match(result.stdout, /# pass 0/);
    assert.match(result.stdout, /# skipped 0/);
    assert.match(result.stdout, /PQ positive tests did not run on Node/);
  });
});

describe("the H5a equality recorder needs an explicit switch", () => {
  it("writes nothing and exits 1 when CEDULON_H5A_RECORD is unset", () => {
    const beforeInputs = fixtureDigest("h5a-audit-equality-inputs.json");
    const beforeReports = fixtureDigest("h5a-audit-equality-reports.json");
    const env = childEnv({ CEDULON_REQUIRE_PQ: "1" });
    delete env.CEDULON_H5A_RECORD;
    const result = spawnSync(process.execPath, ["--experimental-strip-types", recorder], {
      encoding: "utf8",
      cwd: join(here, ".."),
      env,
    });
    assert.equal(result.status, 1, result.stderr || result.stdout);
    assert.equal(fixtureDigest("h5a-audit-equality-inputs.json"), beforeInputs);
    assert.equal(fixtureDigest("h5a-audit-equality-reports.json"), beforeReports);
  });
});
