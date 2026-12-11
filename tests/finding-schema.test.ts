import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { FINDING_CODES, FINDING_OBJECT_VERSION, toFindingObject } from "@cedulon/audit";
import { KILL_GRACE_MS, runBounded } from "../scripts/bounded-run.ts";
import { DOCUMENTED_COMMAND_TIMEOUT_MS, documentedRuns, runDocumentedCommand } from "./doc-runs.ts";
import { npmCli } from "./helpers/npm-cli.ts";

/** `npm run audit -- --json`, measured on Windows at 0.3 s. */
const AUDIT_JSON_TIMEOUT_MS = 30_000;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
import { assertSchema, resolve, schema, validate, type Schema } from "./helpers/finding-schema.ts";

describe("finding object schema", () => {
  it("uses the version the package exports", () => {
    assert.equal(schema.properties?.findingObjectVersion?.const, FINDING_OBJECT_VERSION);
  });

  it("lists every finding code the engine can emit", () => {
    assert.ok(FINDING_CODES.length > 0);
    for (const code of FINDING_CODES) {
      assert.match(code, /^[a-z]+(-[a-z]+)*$/);
    }
    const listed = schema.$defs?.finding?.properties?.code?.enum;
    assert.deepEqual(listed, [...FINDING_CODES]);
  });

  it("a boundary-deferred warning's needs is declared strictly; an unlisted member or evidence outside the list is an error", () => {
    const declared = schema.$defs?.finding?.properties?.needs;
    assert.ok(declared, "finding.needs is not declared");
    const needs = resolve(declared, schema);
    assert.equal(needs.additionalProperties, false);
    assert.deepEqual(needs.required, ["evidence", "ref"]);
    assert.deepEqual(needs.properties?.evidence?.enum, ["previousExtract", "nextExtract", "receipts"]);
    const check = (data: unknown): string[] => {
      const errors: string[] = [];
      validate(data, { $ref: "#/$defs/finding" }, "$", schema, errors);
      return errors;
    };
    const finding = {
      code: "boundary-deferred",
      id: "n-open",
      detail: "deferred",
      severity: "warn",
      needs: { evidence: "previousExtract", ref: "r-open", windowEndMs: 1000, rowFromMs: 0, rowToMs: 1000 },
    };
    assert.deepEqual(check(finding), []);
    assert.deepEqual(check({ ...finding, needs: { evidence: "receipts", ref: "w-open" } }), []);
    assert.ok(check({ ...finding, needs: { ...finding.needs, band: "x" } }).some((e) => /unexpected band/.test(e)));
    assert.ok(check({ ...finding, needs: { evidence: "extract", ref: "r" } }).some((e) => /not in enum/.test(e)));
    assert.ok(check({ ...finding, needs: { evidence: "receipts", ref: "r", rowFromMs: 1.5 } }).some((e) => /expected integer/.test(e)));
  });

  const auditTimeout = DOCUMENTED_COMMAND_TIMEOUT_MS + AUDIT_JSON_TIMEOUT_MS + KILL_GRACE_MS + 10_000;
  it("audit --json matches the schema and leaves human output alone", { timeout: auditTimeout }, async () => {
    const human = await runDocumentedCommand("npm run audit", root);
    const verifier = documentedRuns(
      readFileSync(join(root, "docs", "RUN_AS_VERIFIER.md"), "utf8"),
    ).find((r) => r.command === "npm run audit");
    assert.ok(verifier);
    assert.equal(human, verifier.expected);

    const label = "npm run audit -- --json";
    const { stdout } = await runBounded({
      label,
      ...npmCli(label, "npm", ["run", "audit", "--silent", "--", "--json"]),
      cwd: root,
      timeoutMs: AUDIT_JSON_TIMEOUT_MS,
      maxOutputBytes: 1024 * 1024,
    });
    const parsed = JSON.parse(stdout.toString("utf8")) as ReturnType<typeof toFindingObject>;
    assertSchema(parsed);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.guarantee, "conditional");
    assert.equal(parsed.receipts, 2);
    assert.equal(parsed.findings.length, 0);
    // The demo hands the audit neither root, and the report names both gaps
    // rather than reporting a balance as if it settled the question.
    assert.deepEqual(
      parsed.warnings.map((w) => w.code).sort(),
      ["unauthenticated-extract", "unauthenticated-issuer"],
    );
  });
});
