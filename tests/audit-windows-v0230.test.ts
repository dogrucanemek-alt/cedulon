/**
 * The classic `auditWindows(input)` against the tag v0.23.0, on one build of
 * the tag: every call of the test files through
 * `tests/helpers/audit-windows-v0230.ts`, also with the test files' runtime
 * probe forced off, and the 204 hybrid audit inputs of
 * `tests/helpers/audit-compat-v0230.ts`. Then the comparator's own parts,
 * without the tag: the call-site finder on fixture sources (not run), the
 * case inventory, the values not replayed and `formatWindows` throws.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { PQ_RUNTIME } from "./pq-fixtures.ts";
import type { CallRecord, ChildRecord, Outcome } from "./helpers/audit-windows-v0230-child.ts";
import * as comparator from "./helpers/audit-windows-v0230.ts";
import type { CallSite, FoundSites, Inventory, InventorySite, NoPqRun } from "./helpers/audit-windows-v0230.ts";
import { extractTag, removeTag, root } from "./helpers/v0230-tree.ts";

function runHelper(name: string, tree: string, extra: string[] = []): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  // The helper's own test files run as plain processes, not as children of this runner.
  delete env.NODE_TEST_CONTEXT;
  const script = fileURLToPath(new URL(`./helpers/${name}`, import.meta.url));
  const result = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", script, "--tree", tree, ...extra], {
    cwd: root,
    env,
    encoding: "utf8",
    maxBuffer: 1 << 30,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function tail(text: string): string {
  return text.split("\n").slice(-40).join("\n");
}

describe("auditWindows(input) against v0.23.0", () => {
  let tree: string | undefined;
  const links: string[] = [];

  before(() => {
    tree = mkdtempSync(join(tmpdir(), "cedulon-v0230-"));
    extractTag(tree, links);
  });

  after(() => {
    if (tree !== undefined) removeTag(tree, links);
  });

  it("gives the v0.23.0 report or exception at every case of every classic auditWindows call site of the test files", () => {
    const result = runHelper("audit-windows-v0230.ts", tree!);
    assert.equal(result.status, 0, `${tail(result.stdout)}\n${tail(result.stderr)}`);
    const summary = /^files: (\d+) of (\d+); call sites: (\d+); reached: (\d+); calls compared: (\d+) .*; differences: (\d+)$/m.exec(
      result.stdout,
    );
    assert.ok(summary, tail(result.stdout));
    const [, files, allFiles, sites, reached, compared, differing] = summary.map(Number);
    assert.equal(files, allFiles);
    assert.equal(differing, 0);
    assert.ok(compared! > 0);
    if (PQ_RUNTIME) assert.equal(reached, sites);
    assert.match(result.stdout, /^unresolved accesses: 0$/m);
    assert.match(result.stdout, /^inventory call sites: as found$/m);
    assert.match(result.stdout, /^values not replayed: 0; ML-DSA-87 sign probe values: \d+$/m);
    if (PQ_RUNTIME) assert.match(result.stdout, /^skipped: 0 cases$/m);
    assert.match(result.stdout, /^result: pass$/m);
  });

  const simulatedNoPq = ["--simulate-no-pq", "--file", "erasure-inherited-field.test.ts"];

  it("off a PQ runtime (simulated), skips the 13 cases of erasure-inherited-field.test.ts that the inventory marks as needing ML-DSA-87", () => {
    const result = runHelper("audit-windows-v0230.ts", tree!, simulatedNoPq);
    assert.equal(result.status, 0, `${tail(result.stdout)}\n${tail(result.stderr)}`);
    assert.match(result.stdout, /^erasure-inherited-field\.test\.ts \| 4 \| 1 \| 15 \| 15 \| 15 \| /m);
    assert.match(result.stdout, /^skipped: 13 cases that the inventory marks as needing ML-DSA-87 \(runtime without ML-DSA-87, simulated\)$/m);
    assert.match(result.stdout, /^result: pass$/m);
  });

  it("off a PQ runtime (simulated), fails when a lost case is not marked as needing ML-DSA-87", () => {
    const inventory = JSON.parse(readFileSync(comparator.INVENTORY, "utf8")) as Inventory;
    const site = inventory.sites.find((entry) => entry.site.startsWith("tests/erasure-inherited-field.test.ts:281:"))!;
    assert.equal(site.cases.length, 1);
    assert.equal(site.cases[0]!.needs, "pq");
    delete site.cases[0]!.needs;
    const dir = mkdtempSync(join(tmpdir(), "cedulon-inventory-"));
    try {
      const path = join(dir, "inventory.json");
      writeFileSync(path, JSON.stringify(inventory));
      const result = runHelper("audit-windows-v0230.ts", tree!, [...simulatedNoPq, "--inventory", path]);
      assert.equal(result.status, 1, tail(result.stdout));
      assert.match(result.stdout, new RegExp(`^  ${site.site} case "${site.cases[0]!.test.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}" #0: expected by the inventory, not reached on this tree$`, "m"));
      assert.match(result.stdout, /^skipped: 12 cases /m);
      assert.match(result.stdout, /^result: FAIL$/m);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses, as a script, to rewrite an inventory that lists a case no run reaches, and leaves the file as it was", () => {
    const inventory = JSON.parse(readFileSync(comparator.INVENTORY, "utf8")) as Inventory;
    const site = inventory.sites.find((entry) => entry.site.startsWith("tests/consecutive-windows.test.ts:"))!;
    site.cases.push({ test: "a case no run reaches", ordinal: 0 });
    const dir = mkdtempSync(join(tmpdir(), "cedulon-inventory-"));
    try {
      const path = join(dir, "inventory.json");
      const text = JSON.stringify(inventory);
      writeFileSync(path, text);
      const result = runHelper("audit-windows-v0230.ts", tree!, ["--write-inventory", "--inventory", path]);
      if (!PQ_RUNTIME) {
        // Without ML-DSA-87 the script refuses to write any inventory, and the file stays as it was.
        assert.notEqual(result.status, 0, `${tail(result.stdout)}\n${tail(result.stderr)}`);
        assert.match(result.stderr, /--write-inventory needs a full run on a runtime with ML-DSA-87/);
        assert.equal(readFileSync(path, "utf8"), text);
        return;
      }
      assert.equal(result.status, 1, `${tail(result.stdout)}\n${tail(result.stderr)}`);
      assert.match(result.stdout, /^cases removed: 1$/m);
      assert.ok(result.stdout.includes(`\n  ${site.site} case "a case no run reaches" #0: reached on both runtimes\n`), tail(result.stdout));
      assert.match(result.stdout, /^cases added: 0$/m);
      assert.match(result.stdout, /^inventory not written: 1 cases removed, 0 cases with a changed ML-DSA-87 need; --accept-removed writes it$/m);
      assert.match(result.stdout, /^result: FAIL$/m);
      assert.equal(readFileSync(path, "utf8"), text);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps the 204 hybrid audit inputs of audit-compat-v0230.ts equal on v0.23.0", () => {
    const result = runHelper("audit-compat-v0230.ts", tree!);
    assert.equal(result.status, 0, `${tail(result.stdout)}\n${tail(result.stderr)}`);
    if (!PQ_RUNTIME) {
      assert.match(result.stdout, /^result: skipped$/m);
      return;
    }
    assert.match(result.stdout, /^inputs compared: 204; differences: 0$/m);
    assert.match(result.stdout, /^policy issuerId checks: 4 of 4 as expected$/m);
    assert.match(result.stdout, /^result: pass$/m);
  });
});

// --- the parts of the comparator, without the tag ------------------------------

/** One fixture file per call form: an import (or none) and the call on line 2 or 3. */
function callForms(name: "auditWindows" | "formatWindows"): Array<{ form: string; text: string; line: number; column: number }> {
  const call = name === "auditWindows" ? "(input)" : "(report)";
  const declare = `const input = {} as never; const report = {} as never;`;
  return [
    { form: `${name}!${call}`, text: `import { ${name} } from "@cedulon/audit"; ${declare}\n${name}!${call};\n`, line: 2, column: 1 },
    { form: `cedulonAudit.${name}!${call}`, text: `import * as cedulonAudit from "@cedulon/audit"; ${declare}\ncedulonAudit.${name}!${call};\n`, line: 2, column: 14 },
    { form: `(await import("@cedulon/audit")).${name}${call}`, text: `export {}; ${declare}\n(await import("@cedulon/audit")).${name}${call};\n`, line: 2, column: 34 },
    { form: `import { ${name} as aw }, then aw${call}`, text: `import { ${name} as aw } from "@cedulon/audit"; ${declare}\naw${call};\n`, line: 2, column: 1 },
    { form: `const { ${name}: aw } = ..., then aw${call}`, text: `import * as cedulonAudit from "@cedulon/audit"; ${declare}\nconst { ${name}: aw } = cedulonAudit;\naw${call};\n`, line: 3, column: 1 },
    { form: `m["${name}"]${call}`, text: `import * as m from "@cedulon/audit"; ${declare}\nm["${name}"]${call};\n`, line: 2, column: name.length + 6 },
    { form: `(${name} as any)${call}`, text: `import { ${name} } from "@cedulon/audit"; ${declare}\n(${name} as any)${call};\n`, line: 2, column: name.length + 10 },
  ];
}

describe("the call-site finder", () => {
  for (const name of ["auditWindows", "formatWindows"] as const) {
    it(`finds the classic ${name} call under each of the seven call forms, each the only call of its file`, () => {
      const found = callForms(name).map(({ form, text, line, column }, i) => {
        const file = `tests/call-forms/form-${i}.test.ts`;
        const sites = comparator.callSitesOf(file, text) as CallSite[];
        return { form, sites: sites.map((site) => `${site.callee} ${site.file}:${site.line}:${site.column}`), expected: [`${name} ${file}:${line}:${column}`] };
      });
      assert.deepEqual(
        found.map(({ form, sites }) => ({ form, sites })),
        found.map(({ form, expected }) => ({ form, sites: expected })),
      );
    });
  }

  /** A default value of a destructured name, an import below its use, a re-export of a helper module: the call on line 2 or 3. */
  function lateForms(name: "auditWindows" | "formatWindows"): Array<{ form: string; sources: Record<string, string>; line: number; column: number }> {
    const call = name === "auditWindows" ? "(input)" : "(report)";
    const declare = `const input = {} as never; const report = {} as never;`;
    return [
      { form: `const { run = ${name} } = {}, then run${call}`, sources: { "": `import { ${name} } from "@cedulon/audit"; ${declare}\nconst { run = ${name} } = {};\nrun${call};\n` }, line: 3, column: 1 },
      {
        form: `lateCheck${call} above import { ${name} as lateCheck }`,
        sources: { "": `function check() {\n  return lateCheck${call};\n}\nimport { ${name} as lateCheck } from "@cedulon/audit"; ${declare}\ncheck();\n` },
        line: 2,
        column: 10,
      },
      {
        form: `export { ${name} as doCheck } from "@cedulon/audit" in a helper module, then doCheck${call}`,
        sources: {
          "tests/call-forms/alias-barrel.ts": `export { ${name} as doCheck } from "@cedulon/audit";\n`,
          "": `import { doCheck } from "./alias-barrel.ts"; ${declare}\ndoCheck${call};\n`,
        },
        line: 2,
        column: 1,
      },
    ];
  }

  for (const name of ["auditWindows", "formatWindows"] as const) {
    it(`finds the classic ${name} call through a destructuring default, an import below its use and a helper module's re-export`, () => {
      const found = lateForms(name).map(({ form, sources, line, column }, i) => {
        const file = `tests/call-forms/late-${i}.test.ts`;
        const texts = Object.fromEntries(Object.entries(sources).map(([path, text]) => [path === "" ? file : path, text]));
        const scan = comparator.scanSources(texts, [file]);
        return {
          form,
          sites: scan.sites.map((site) => `${site.callee} ${site.file}:${site.line}:${site.column}`),
          unresolved: scan.unresolved.length,
          expected: [`${name} ${file}:${line}:${column}`],
        };
      });
      assert.deepEqual(
        found.map(({ form, sites, unresolved }) => ({ form, sites, unresolved })),
        found.map(({ form, expected }) => ({ form, sites: expected, unresolved: 0 })),
      );
    });
  }

  const HELPER = "tests/call-forms/held.ts";
  const HELPER_TEXT = [
    `import { auditWindows, formatWindows } from "@cedulon/audit";`,
    `export const held = auditWindows;`,
    `export function wrapper(input: never) { return formatWindows(input); }`,
    `export * as ns from "@cedulon/audit";`,
    `export { auditWindows as doCheck };`,
  ].join("\n");

  it("finds the calls through a helper module's constant, its namespace re-export and a namespace import of it", () => {
    const text = [
      `import { held, ns } from "./held.ts"; import * as barrel from "./held.ts"; const input = {} as never;`,
      `held(input);`,
      `ns.auditWindows(input);`,
      `barrel.doCheck(input);`,
      `const { doCheck: d } = barrel;`,
      `d(input);`,
      `barrel["held"](input);`,
    ].join("\n");
    const file = "tests/call-forms/helper-values.test.ts";
    const scan = comparator.scanSources({ [HELPER]: HELPER_TEXT, [file]: text }, [file]);
    assert.deepEqual(scan.unresolved.map((access) => `${access.file}:${access.line}:${access.column} ${access.reason}`), [
      `${HELPER}:3:48 called in a module that is not a test file`,
    ]);
    assert.deepEqual(scan.sites.map((site) => `${site.callee} ${site.line}:${site.column}`), [
      "auditWindows 2:1",
      "auditWindows 3:4",
      "auditWindows 4:8",
      "auditWindows 6:1",
      "auditWindows 7:15",
    ]);
  });

  it("reports a call inside a helper module and a helper namespace passed on as unresolved accesses", () => {
    const text = [
      `import { wrapper } from "./held.ts"; import * as barrel from "./held.ts"; const input = {} as never;`,
      `wrapper(input);`,
      `const run = (f: unknown) => f;`,
      `run(barrel);`,
      `const name = "doCheck" as const;`,
      `barrel[name](input);`,
    ].join("\n");
    const file = "tests/call-forms/helper-unresolved.test.ts";
    const scan = comparator.scanSources({ [HELPER]: HELPER_TEXT, [file]: text }, [file]);
    assert.deepEqual(scan.sites, []);
    assert.deepEqual(scan.unresolved.map((access) => `${access.callee} ${access.file}:${access.line}:${access.column}`), [
      `namespace ${file}:4:5`,
      `namespace ${file}:6:1`,
      `formatWindows ${HELPER}:3:48`,
    ]);
  });

  it("finds a call through a default value in an array pattern and in a parameter pattern; a default destructured further is unresolved", () => {
    const text = [
      `import { auditWindows, formatWindows } from "@cedulon/audit"; const input = {} as never; const report = {} as never;`,
      `const [first = formatWindows] = [];`,
      `first(report);`,
      `function check({ go = auditWindows }: { go?: never } = {}) { return go(input); }`,
      `const { a: { call } = auditWindows } = {} as { a?: { call: unknown } };`,
      `function later(g = auditWindows) { return g; }`,
      `check(); later(); void call;`,
    ].join("\n");
    const scan = comparator.scanSources({ "tests/call-forms/defaults.test.ts": text });
    assert.deepEqual(scan.sites.map((site) => `${site.callee} ${site.line}:${site.column}`), ["formatWindows 3:1", "auditWindows 4:69"]);
    assert.deepEqual(scan.unresolved.map((access) => `${access.callee} ${access.line}:${access.column} ${access.reason}`), [
      "auditWindows 5:23 destructured into a pattern",
      "auditWindows 6:20 not called",
    ]);
  });

  it("reports every access to auditWindows or formatWindows of @cedulon/audit that is not a call site", () => {
    const text = [
      `import * as m from "@cedulon/audit";`,
      `import { auditWindows, formatWindows } from "@cedulon/audit";`,
      `const input = {} as never; const name = "auditWindows" as const;`,
      `const run = (f: unknown) => f;`,
      `run(auditWindows);`,
      `auditWindows.call(undefined, input);`,
      `const api = { formatWindows };`,
      `(m[name] as (x: never) => unknown)(input);`,
      `Object.values(m);`,
      `auditWindows(input);`,
    ].join("\n");
    const scan = comparator.scanSources({ "tests/call-forms/unresolved.test.ts": text });
    assert.deepEqual(
      scan.unresolved.map((access) => `${access.callee} ${access.line}:${access.column}`),
      ["auditWindows 5:5", "auditWindows 6:1", "formatWindows 7:15", "namespace 8:2", "namespace 9:15"],
    );
    assert.deepEqual(scan.sites.map((site) => `${site.callee} ${site.line}:${site.column}`), ["auditWindows 10:1"]);
  });

  it("finds no access in a file whose names only look like the classic functions", () => {
    const text = [
      `import { auditWindowsHybrid } from "@cedulon/audit";`,
      `const local = { auditWindows: (x: unknown) => x };`,
      `local.auditWindows(1);`,
      `const s = "auditWindows(input)"; // auditWindows(input)`,
      `type T = typeof import("@cedulon/audit").auditWindows;`,
      `void auditWindowsHybrid;`,
    ].join("\n");
    const scan = comparator.scanSources({ "tests/call-forms/lookalike.test.ts": text });
    assert.deepEqual(scan.sites, []);
    assert.deepEqual(scan.unresolved, []);
  });

  it("lists typeof, in and name reads of auditWindows or the namespace as inspections, which do not fail the run", () => {
    const text = [
      `import * as m from "@cedulon/audit";`,
      `import { auditWindows } from "@cedulon/audit";`,
      `void (typeof auditWindows);`,
      `void ("formatWindows" in m);`,
      `Object.keys(m);`,
      `Object.hasOwn(m, "auditWindows");`,
    ].join("\n");
    const scan = comparator.scanSources({ "tests/call-forms/inspections.test.ts": text });
    assert.deepEqual(scan.unresolved, []);
    assert.deepEqual(
      scan.inspections.map((access) => `${access.callee} ${access.line}:${access.column} ${access.reason}`),
      ["auditWindows 3:7 typeof", "namespace 4:7 a name tested with in", "namespace 5:1 names read with Object.keys", "namespace 6:1 names read with Object.hasOwn"],
    );
  });

  it("resolves every access in the test files to a call site, and the inventory lists exactly those call sites", () => {
    const found = comparator.callSites();
    assert.deepEqual(found.unresolved, []);
    const inventory = comparator.readInventory(comparator.INVENTORY);
    assert.deepEqual(comparator.inventorySiteMismatch(inventory, found), []);
    const audit = [...found.files.values()].flat();
    assert.equal(audit.length, 109);
    assert.equal(found.files.size, 21);
    assert.equal(inventory.sites.reduce((n, site) => n + site.cases.length, 0), 667);
    assert.equal(inventory.sites.reduce((n, site) => n + site.cases.filter((one) => one.needs === "pq").length, 0), 134);
  });

  it("names a call site that the inventory does not list, and an inventory site that is gone", () => {
    const found = comparator.callSites();
    const inventory = comparator.readInventory(comparator.INVENTORY);
    const [first, ...rest] = inventory.sites;
    const changed: Inventory = { ...inventory, sites: [...rest, { site: "tests/consecutive-windows.test.ts:1:1", text: "gone", cases: [] }] };
    assert.deepEqual(comparator.inventorySiteMismatch(changed, found), [
      `  ${first!.site}: auditWindows call site not in the inventory (${first!.text})`,
      `  tests/consecutive-windows.test.ts:1:1: auditWindows call site of the inventory not found in the test files`,
    ]);
  });
});

const FILE = "tests/x.test.ts";
const SITE: CallSite = { file: FILE, line: 10, column: 5, callee: "auditWindows", text: "auditWindows(input)" };
const KEY = `${FILE}:10:5`;
const returned: Outcome = { kind: "returned", report: { $o: [["ok", true]] }, format: { text: "result\tpass" } };

function childRecord(label: string, cases: Array<[string, number]>, replay: Partial<ChildRecord["replay"]> = {}): ChildRecord {
  const calls: CallRecord[] = cases.map(([context, ordinal]) => ({ site: KEY, context, ordinal, outcome: returned }));
  return { label, calls, values: {}, replay: { replayed: 0, fresh: [], probe: 0, unreplayable: [], ...replay }, maxRssKiB: 0, done: true };
}

function evaluate(expected: InventorySite["cases"], here: ChildRecord, tag: ChildRecord, runtime: "pq" | "no-pq" = "pq") {
  return comparator.evaluateFile({ file: "x.test.ts", sites: [SITE], expected: [{ site: KEY, text: SITE.text, cases: expected }], here, tag, runtime });
}

describe("the case inventory", () => {
  it("fails a run in which both releases lose the same case, and names the file, line and case", () => {
    const { result, lines } = evaluate([{ test: "t", ordinal: 0 }, { test: "t", ordinal: 1 }], childRecord("this tree", [["t", 0]]), childRecord("v0.23.0", [["t", 0]]));
    assert.equal(result.differing, 1);
    assert.deepEqual(lines, [`  ${KEY} case "t" #1: expected by the inventory, not reached on this tree`]);
  });

  it("passes a run that reaches every case of the inventory on both releases", () => {
    const { result, lines } = evaluate([{ test: "t", ordinal: 0 }, { test: "t", ordinal: 1 }], childRecord("this tree", [["t", 0], ["t", 1]]), childRecord("v0.23.0", [["t", 0], ["t", 1]]));
    assert.deepEqual(lines, []);
    assert.equal(result.differing, 0);
    assert.equal(result.compared, 2);
  });

  it("fails a run that reaches a case the inventory does not list", () => {
    const { result, lines } = evaluate([{ test: "t", ordinal: 0 }], childRecord("this tree", [["t", 0], ["u", 0]]), childRecord("v0.23.0", [["t", 0], ["u", 0]]));
    assert.equal(result.differing, 1);
    assert.deepEqual(lines, [`  ${KEY} case "u" #0: reached on this tree, not in the inventory`]);
  });

  it("off a PQ runtime, skips and counts the lost cases that the inventory marks as needing ML-DSA-87", () => {
    const { result, lines } = evaluate(
      [{ test: "t", ordinal: 0 }, { test: "pq", ordinal: 0, needs: "pq" }, { test: "pq", ordinal: 1, needs: "pq" }],
      childRecord("this tree", [["t", 0]]),
      childRecord("v0.23.0", [["t", 0]]),
      "no-pq",
    );
    assert.deepEqual(lines, []);
    assert.equal(result.differing, 0);
    assert.equal(result.skippedCases, 2);
  });

  it("off a PQ runtime, fails a lost case that the inventory does not mark as needing ML-DSA-87", () => {
    const { result, lines } = evaluate(
      [{ test: "t", ordinal: 0 }, { test: "pq", ordinal: 0, needs: "pq" }],
      childRecord("this tree", [["pq", 0]]),
      childRecord("v0.23.0", [["pq", 0]]),
      "no-pq",
    );
    assert.equal(result.differing, 2);
    assert.deepEqual(lines, [
      `  ${KEY} case "pq" #0: reached without ML-DSA-87, but the inventory marks it as needing ML-DSA-87`,
      `  ${KEY} case "t" #0: expected by the inventory, not reached on this tree`,
    ]);
  });

  it("on a PQ runtime, fails a lost case even when the inventory marks it as needing ML-DSA-87", () => {
    const { result, lines } = evaluate([{ test: "t", ordinal: 0 }, { test: "pq", ordinal: 0, needs: "pq" }], childRecord("this tree", [["t", 0]]), childRecord("v0.23.0", [["t", 0]]));
    assert.equal(result.differing, 1);
    assert.equal(result.skippedCases, 0);
    assert.deepEqual(lines, [`  ${KEY} case "pq" #0: expected by the inventory, not reached on this tree`]);
  });
});

describe("values not replayed on the tag", () => {
  const cases: InventorySite["cases"] = [{ test: "t", ordinal: 0 }];

  it("fails a run in which the tag's run made a signature fresh instead of replaying it", () => {
    const { result, lines } = evaluate(cases, childRecord("this tree", [["t", 0]]), childRecord("v0.23.0", [["t", 0]], { fresh: [`sign #0 in "t"`] }));
    assert.equal(result.differing, 1);
    assert.deepEqual(lines, [`  x.test.ts: sign #0 in "t": not replayed on v0.23.0`]);
  });

  it("fails a run in which a value could not be recorded for replay", () => {
    const { result, lines } = evaluate(cases, childRecord("this tree", [["t", 0]], { unreplayable: [`randomBytes with a callback in "t"`] }), childRecord("v0.23.0", [["t", 0]]));
    assert.equal(result.differing, 1);
    assert.deepEqual(lines, [`  x.test.ts: randomBytes with a callback in "t": not replayable on this tree`]);
  });

  it("counts the values of the ML-DSA-87 sign probe apart and passes", () => {
    const { result, lines } = evaluate(cases, childRecord("this tree", [["t", 0]], { probe: 2 }), childRecord("v0.23.0", [["t", 0]], { probe: 2 }));
    assert.deepEqual(lines, []);
    assert.equal(result.differing, 0);
    assert.equal(result.probeValues, 4);
  });
});

describe("formatWindows of a returned report", () => {
  const report = { $o: [["ok", true]] } as const;
  const withFormat = (format: { text: string } | { thrown: string }): Outcome => ({ kind: "returned", report: report as never, format });

  it("is a difference when formatWindows throws on both releases with the same message", () => {
    assert.deepEqual(comparator.compareOutcomes(withFormat({ thrown: "boom" }), withFormat({ thrown: "boom" })), [
      `formatWindows: this tree threw "boom"; v0.23.0 threw "boom"`,
    ]);
  });

  it("is a difference when formatWindows throws on one release only", () => {
    assert.deepEqual(comparator.compareOutcomes(withFormat({ text: "result\tpass" }), withFormat({ thrown: "boom" })), [
      `formatWindows: this tree gave text; v0.23.0 threw "boom"`,
    ]);
  });

  it("is no difference when both releases give the same text", () => {
    assert.deepEqual(comparator.compareOutcomes(withFormat({ text: "result\tpass" }), withFormat({ text: "result\tpass" })), []);
  });
});

describe("rewriting the inventory (--write-inventory)", () => {
  const old = comparator.readInventory(comparator.INVENTORY);
  const snapshotSite = "tests/input-snapshot.test.ts:100:36";
  /** A case reached on both runtimes at a site with other cases, so that losing it leaves the site reached. */
  const sharedSite = old.sites.find((site) => site.cases.filter((one) => one.needs === undefined).length >= 2)!;
  const shared = sharedSite.cases.find((one) => one.needs === undefined)!;
  const fileOf = (site: string): string => /^tests\/(.+):\d+:\d+$/.exec(site)![1]!;

  /** The found sites and the three runs of each file that a full run records when it reaches exactly the cases of `inventory`. */
  function runsOf(inventory: Inventory) {
    const files = new Map<string, CallSite[]>();
    const calls = { pq: new Map<string, CallRecord[]>(), noPq: new Map<string, CallRecord[]>() };
    for (const entry of inventory.sites) {
      const file = fileOf(entry.site);
      const [line, column] = entry.site.split(":").slice(-2).map(Number);
      files.set(file, [...(files.get(file) ?? []), { file: `tests/${file}`, line: line!, column: column!, callee: "auditWindows", text: entry.text }]);
      for (const [runtime, map] of [["pq", calls.pq], ["no-pq", calls.noPq]] as const) {
        const reached = entry.cases.filter((one) => one.needs === undefined || one.needs === runtime);
        map.set(file, [...(map.get(file) ?? []), ...reached.map((one) => ({ site: entry.site, context: one.test, ordinal: one.ordinal, outcome: returned }))]);
      }
    }
    const record = (label: string, list: CallRecord[] | undefined): ChildRecord => ({
      label,
      calls: (list ?? []).map((call) => ({ ...call })),
      values: {},
      replay: { replayed: 0, fresh: [], probe: 0, unreplayable: [] },
      maxRssKiB: 0,
      done: true,
    });
    const found: FoundSites = { files, formatSites: [], unresolved: [], inspections: [] };
    const pqRuns = new Map([...files.keys()].map((file) => [file, record("this tree", calls.pq.get(file))]));
    const tagRuns = new Map([...files.keys()].map((file) => [file, record("v0.23.0", calls.pq.get(file))]));
    const noPqRuns = new Map<string, NoPqRun>([...files.keys()].map((file) => [file, { record: record("this tree", calls.noPq.get(file)), status: 0, testsFailed: "0" }]));
    return { found, pqRuns, tagRuns, noPqRuns };
  }

  /** The write-mode verdict of the full run: each file evaluated without an expected inventory, as `main` does. */
  function passed(runs: ReturnType<typeof runsOf>): boolean {
    const results = [...runs.found.files].map(
      ([file, sites]) => comparator.evaluateFile({ file, sites, expected: undefined, here: runs.pqRuns.get(file)!, tag: runs.tagRuns.get(file)!, runtime: "pq" }).result,
    );
    return comparator.runPassed(results, runs.found, []);
  }

  function rewrite(runs: ReturnType<typeof runsOf>, acceptRemoved = false) {
    return comparator.rewriteInventory({ passed: passed(runs), found: runs.found, pqRuns: runs.pqRuns, noPqRuns: runs.noPqRuns, old, acceptRemoved });
  }

  /** Drops one case from one run of its file. */
  function lose(runs: Map<string, ChildRecord>, site: string, test: string, ordinal: number): void {
    const record = runs.get(fileOf(site))!;
    const at = record.calls.findIndex((call) => call.site === site && call.context === test && call.ordinal === ordinal);
    assert.ok(at >= 0);
    record.calls.splice(at, 1);
  }

  const casesOf = (inventory: Inventory | undefined): number => inventory!.sites.reduce((n, site) => n + site.cases.length, 0);
  const lossLine = `  ${sharedSite.site} case "${shared.test}" #${shared.ordinal}: reached on both runtimes`;

  it("writes the same 667 cases when the run reaches every case as before, with nothing removed, added or changed", () => {
    const { inventory, lines } = rewrite(runsOf(old));
    assert.deepEqual(inventory?.sites, old.sites);
    assert.equal(casesOf(inventory), 667);
    assert.deepEqual(lines, ["cases removed: 0", "cases added: 0", "cases whose ML-DSA-87 need changed: 0"]);
  });

  it("refuses to write when a case is lost on the tag's run only", () => {
    const runs = runsOf(old);
    lose(runs.tagRuns, sharedSite.site, shared.test, shared.ordinal);
    const { inventory, lines } = rewrite(runs, true);
    assert.equal(inventory, undefined);
    assert.equal(lines.at(-1), "inventory not written: the run did not pass");
  });

  it("refuses to write when the same case is lost on both releases and in the run without ML-DSA-87", () => {
    const runs = runsOf(old);
    for (const map of [runs.pqRuns, runs.tagRuns, new Map([...runs.noPqRuns].map(([file, run]) => [file, run.record!]))]) {
      lose(map, sharedSite.site, shared.test, shared.ordinal);
    }
    assert.equal(passed(runs), true);
    const { inventory, lines } = rewrite(runs);
    assert.equal(inventory, undefined);
    assert.deepEqual(lines, [
      "cases removed: 1",
      lossLine,
      "cases added: 0",
      "cases whose ML-DSA-87 need changed: 0",
      "inventory not written: 1 cases removed, 0 cases with a changed ML-DSA-87 need; --accept-removed writes it",
    ]);
  });

  it("writes the inventory without a case lost on both releases only with --accept-removed, and lists the case", () => {
    const runs = runsOf(old);
    for (const map of [runs.pqRuns, runs.tagRuns, new Map([...runs.noPqRuns].map(([file, run]) => [file, run.record!]))]) {
      lose(map, sharedSite.site, shared.test, shared.ordinal);
    }
    const { inventory, lines } = rewrite(runs, true);
    assert.equal(casesOf(inventory), 666);
    assert.deepEqual(lines, [
      "cases removed: 1",
      lossLine,
      "cases added: 0",
      "cases whose ML-DSA-87 need changed: 0",
      "written with --accept-removed: 1 cases removed, 0 cases with a changed ML-DSA-87 need, as listed above",
    ]);
  });

  /** The runs with the shared case renamed: one case of the inventory gone, one new. */
  function replaced() {
    const runs = runsOf(old);
    const records = [runs.pqRuns, runs.tagRuns].map((map) => map.get(fileOf(sharedSite.site))!).concat(runs.noPqRuns.get(fileOf(sharedSite.site))!.record!);
    for (const record of records) {
      const call = record.calls.find((one) => one.site === sharedSite.site && one.context === shared.test && one.ordinal === shared.ordinal)!;
      call.context = `${shared.test} (renamed)`;
    }
    return runs;
  }
  const replacedLines = (verdict: string): string[] => [
    "cases removed: 1",
    lossLine,
    "cases added: 1",
    `  ${sharedSite.site} case "${shared.test} (renamed)" #${shared.ordinal}: reached on both runtimes`,
    "cases whose ML-DSA-87 need changed: 0",
    verdict,
  ];

  it("refuses to write when one case is replaced by another, though the total stays 667", () => {
    const runs = replaced();
    assert.equal(passed(runs), true);
    const { inventory, lines } = rewrite(runs);
    assert.equal(inventory, undefined);
    assert.deepEqual(lines, replacedLines("inventory not written: 1 cases removed, 0 cases with a changed ML-DSA-87 need; --accept-removed writes it"));
  });

  it("writes a replaced case only with --accept-removed, and lists the removed and the added case apart", () => {
    const { inventory, lines } = rewrite(replaced(), true);
    assert.equal(casesOf(inventory), 667);
    assert.deepEqual(lines, replacedLines("written with --accept-removed: 1 cases removed, 0 cases with a changed ML-DSA-87 need, as listed above"));
  });

  /** The runs in which a test of input-snapshot.test.ts fails without ML-DSA-87 and its classic case is not reached there. */
  function failedOffPq() {
    const runs = runsOf(old);
    const entry = old.sites.find((site) => site.site === snapshotSite)!;
    const lost = entry.cases.find((one) => one.needs === undefined)!;
    const run = runs.noPqRuns.get(fileOf(snapshotSite))!;
    lose(new Map([[fileOf(snapshotSite), run.record!]]), snapshotSite, lost.test, lost.ordinal);
    runs.noPqRuns.set(fileOf(snapshotSite), { ...run, status: 1, testsFailed: "1" });
    return { runs, lost };
  }

  it("refuses to write, even with --accept-removed, when a test fails in the run without ML-DSA-87", () => {
    const { runs, lost } = failedOffPq();
    const { inventory, lines } = rewrite(runs, true);
    assert.equal(inventory, undefined);
    assert.deepEqual(lines, [
      "  input-snapshot.test.ts: exit 1 in the run without ML-DSA-87",
      "  input-snapshot.test.ts: 1 failing tests in the run without ML-DSA-87",
      "cases removed: 0",
      "cases added: 0",
      "cases whose ML-DSA-87 need changed: 1",
      `  ${snapshotSite} case "${lost.test}" #${lost.ordinal}: reached on both runtimes before, now needs ML-DSA-87`,
      "inventory not written: the run without ML-DSA-87 did not pass",
    ]);
  });

  it("refuses to write when the run without ML-DSA-87 wrote no record", () => {
    const runs = runsOf(old);
    runs.noPqRuns.set("input-snapshot.test.ts", { record: undefined, status: 0, testsFailed: "0" });
    const { inventory, lines } = rewrite(runs, true);
    assert.equal(inventory, undefined);
    assert.equal(lines[0], "  input-snapshot.test.ts: no record of the run without ML-DSA-87");
    assert.equal(lines.at(-1), "inventory not written: the run without ML-DSA-87 did not pass");
  });

  it("refuses to write when the run without ML-DSA-87 exits non-zero with no failing test counted", () => {
    const runs = runsOf(old);
    runs.noPqRuns.set("input-snapshot.test.ts", { ...runs.noPqRuns.get("input-snapshot.test.ts")!, status: 1 });
    const { inventory, lines } = rewrite(runs, true);
    assert.equal(inventory, undefined);
    assert.deepEqual(lines.filter((line) => line.startsWith("  ")), ["  input-snapshot.test.ts: exit 1 in the run without ML-DSA-87"]);
    assert.equal(lines.at(-1), "inventory not written: the run without ML-DSA-87 did not pass");
  });

  it("refuses to write a case whose ML-DSA-87 need changed with every test passing, and writes it with --accept-removed", () => {
    const runs = runsOf(old);
    const entry = old.sites.find((site) => site.cases.some((one) => one.needs === "pq"))!;
    const pq = entry.cases.find((one) => one.needs === "pq")!;
    runs.noPqRuns.get(fileOf(entry.site))!.record!.calls.push({ site: entry.site, context: pq.test, ordinal: pq.ordinal, outcome: returned });
    const refused = rewrite(runs);
    assert.equal(refused.inventory, undefined);
    assert.deepEqual(refused.lines.slice(2), [
      "cases whose ML-DSA-87 need changed: 1",
      `  ${entry.site} case "${pq.test}" #${pq.ordinal}: needs ML-DSA-87 before, now reached on both runtimes`,
      "inventory not written: 0 cases removed, 1 cases with a changed ML-DSA-87 need; --accept-removed writes it",
    ]);
    const written = rewrite(runs, true);
    assert.equal(written.inventory!.sites.flatMap((site) => site.cases).filter((one) => one.needs === "pq").length, 133);
  });
});
