/**
 * Compares `audit(input, policy)` on this tree with the tag `v0.23.0`.
 *
 * Inputs: the 204 hybrid audit inputs of `tests/pq-audit.test.ts` (200
 * metamorphic and 4 repeated-record inputs, from `pq-audit-corpus.ts`), built
 * once on this tree. Each version receives the same `HybridPolicyConfig` and
 * builds its own policy from it; a `HybridPolicy` object from one tree is not
 * a pinned policy in the other. Whole reports are compared with
 * `isDeepStrictEqual`. Then the policy exception of 0.24.0: an `issuerId` with
 * a lone UTF-16 surrogate is refused on this tree, and two well-formed
 * `issuerId` values keep their report.
 *
 * Run after `npm run build:packages`. Keys are made only on a runtime with
 * ML-DSA-87: on another one the script makes no key, compares nothing and
 * exits 0, or fails when `CEDULON_REQUIRE_PQ=1`, as the PQ tests do.
 *
 *   node --experimental-strip-types tests/helpers/audit-compat-v0230.ts [--tree <dir>] [--keep]
 *
 * Without `--tree`, the tag is extracted with `git archive` into a temporary
 * directory, linked to this tree's installed dependencies, and built. A link
 * is a directory junction on Windows, which needs no symlink privilege, and a
 * symlink elsewhere; npm runs as a Node script, with no shell. The links are
 * removed before the temporary directory, so the removal never follows one
 * into this tree. Exit 0
 * when 204 inputs were compared with no difference, most of them reached an
 * audit, and the policy checks give exactly the expected differences.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { audit as branchAudit, type AuditReport } from "@cedulon/audit";
import type { HybridPolicyConfig } from "@cedulon/cose";
import { requirePositiveRuntime } from "../pq-fixtures.ts";
import { metamorphicCorpus, multiplicityCases, openedWindow, roles, type CorpusRow } from "./pq-audit-corpus.ts";
import { TAG, extractTag, removeTag } from "./v0230-tree.ts";

type Audit = (input: unknown, policy?: unknown) => AuditReport;

/** A report that refused the call before any evidence, as opposed to an audit of the evidence. */
function isRefusal(report: AuditReport): boolean {
  const only = report.findings.length === 1 ? report.findings[0] : undefined;
  return (
    only !== undefined &&
    ["presented-object-malformed", "trust-key-unreadable", "pq-unsupported-runtime"].includes(only.code) &&
    ["policy", "issuer", "runtime", "input"].includes(only.id)
  );
}

function outcome(report: AuditReport): string {
  if (report.ok) return "ok";
  const codes = [...new Set(report.findings.map((finding) => finding.code))].sort();
  return `${isRefusal(report) ? "refused" : "findings"}: ${codes.join(", ")}`;
}

function tally(reports: AuditReport[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const report of reports) {
    const key = outcome(report);
    out[key] = (out[key] ?? 0) + 1;
  }
  return out;
}

async function main(): Promise<number> {
  // Before the tag is built or any key is made.
  if (!requirePositiveRuntime()) {
    console.log(`node ${process.versions.node} has no ML-DSA-87: no key made, nothing compared`);
    console.log("result: skipped");
    return 0;
  }
  const args = process.argv.slice(2);
  const treeAt = args.indexOf("--tree");
  const keep = args.includes("--keep");
  const made = treeAt < 0 ? mkdtempSync(join(tmpdir(), "cedulon-v0230-")) : undefined;
  const tree = treeAt < 0 ? made! : args[treeAt + 1]!;
  const links: string[] = [];
  try {
    if (made !== undefined) extractTag(made, links);
    const tagModule = (await import(pathToFileURL(join(tree, "packages", "audit", "dist", "index.js")).href)) as {
      audit: Audit;
    };
    const tagAudit = tagModule.audit;
    const thisAudit = branchAudit as Audit;

    const keys = roles();
    const opened = openedWindow(keys);
    const rows: CorpusRow[] = [...metamorphicCorpus(opened), ...multiplicityCases(opened)];
    const config: HybridPolicyConfig = keys.policy;

    const tagReports: AuditReport[] = [];
    const branchReports: AuditReport[] = [];
    const differences: string[] = [];
    rows.forEach((row, index) => {
      const tagReport = tagAudit(structuredClone(row.input), structuredClone(config));
      const branchReport = thisAudit(structuredClone(row.input), structuredClone(config));
      tagReports.push(tagReport);
      branchReports.push(branchReport);
      if (!isDeepStrictEqual(tagReport, branchReport)) differences.push(`${index} ${row.kind}`);
    });
    const reached = branchReports.filter((report) => !isRefusal(report)).length;

    // The 0.24.0 policy exception, on the first input that passes on both trees.
    const passing = rows.find((_row, index) => tagReports[index]!.ok && branchReports[index]!.ok);
    if (passing === undefined) throw new Error("no input passes on both trees");
    const policyRows: Array<{ issuerId: string; expect: "refused-here" | "same" }> = [
      { issuerId: "\ud800", expect: "refused-here" },
      { issuerId: "a\udc00b", expect: "refused-here" },
      { issuerId: "issuer-é", expect: "same" },
      { issuerId: "issuer-😀", expect: "same" },
    ];
    let policyAsExpected = 0;
    const policyLines: string[] = [];
    for (const row of policyRows) {
      const policy = { ...config, issuerId: row.issuerId };
      const tagReport = tagAudit(structuredClone(passing.input), policy);
      const branchReport = thisAudit(structuredClone(passing.input), policy);
      const refusedHere =
        branchReport.ok === false &&
        isDeepStrictEqual(
          branchReport.findings.map((f) => [f.code, f.id, f.detail]),
          [["presented-object-malformed", "policy", "hybrid-policy-invalid"]],
        );
      const ok =
        row.expect === "same"
          ? isDeepStrictEqual(tagReport, branchReport)
          : refusedHere && tagReport.ok === true && !isDeepStrictEqual(tagReport, branchReport);
      if (ok) policyAsExpected += 1;
      policyLines.push(
        `  issuerId ${JSON.stringify(row.issuerId)}: ${TAG} ${outcome(tagReport)}; this tree ${outcome(branchReport)}; ${
          ok ? "as expected" : "NOT as expected"
        } (${row.expect})`,
      );
    }

    console.log(`node ${process.versions.node}; ${TAG} tree ${tree}`);
    console.log(`inputs compared: ${rows.length}; differences: ${differences.length}`);
    for (const line of differences) console.log(`  difference: ${line}`);
    console.log(`reached an audit on this tree: ${reached} of ${rows.length}`);
    console.log(`${TAG} outcomes: ${JSON.stringify(tally(tagReports))}`);
    console.log(`this tree outcomes: ${JSON.stringify(tally(branchReports))}`);
    console.log(`policy issuerId checks: ${policyAsExpected} of ${policyRows.length} as expected`);
    for (const line of policyLines) console.log(line);

    const pass =
      rows.length === 204 &&
      differences.length === 0 &&
      reached * 2 > rows.length &&
      policyAsExpected === policyRows.length;
    console.log(pass ? "result: pass" : "result: FAIL");
    return pass ? 0 : 1;
  } finally {
    if (made !== undefined && !keep) removeTag(made, links);
  }
}

process.exitCode = await main();
