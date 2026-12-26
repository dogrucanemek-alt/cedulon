/**
 * Compile test of the SHA-512 audit input and options, from the internal
 * entry. A wrong identity, a numeric prevRecordHash, a hybrid wrapper in
 * anchorRecords and a missing profile are compile errors; the valid input
 * compiles.
 */
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const probeFile = join(root, "tests", "hybrid-audit-sha512-type-probe.ts").replaceAll("\\", "/");
const probeLines = [
  'import type { HybridDecisionRecord, SignedDecisionRecord } from "@cedulon/core";',
  'import type { HybridCheckpoint } from "@cedulon/checkpoint";',
  'import { DECISION_PROFILE } from "@cedulon/audit";',
  'import type { HybridSha512AuditInput, HybridSha512RecordOptions } from "@cedulon/audit/hybrid-audit-sha512";',
  "declare const record: HybridDecisionRecord;",
  "declare const classic: SignedDecisionRecord;",
  "declare const checkpoint: HybridCheckpoint;",
  "export const accepted: HybridSha512AuditInput = {",
  "  receipts: [record],",
  "  checkpoints: [checkpoint],",
  "  profile: DECISION_PROFILE,",
  '  prevRecordHash: "a".repeat(128),',
  "  anchorRecords: [classic],",
  "  anchorCheckpoint: checkpoint,",
  "};",
  'export const options: HybridSha512RecordOptions = { identity: "sha512", anchorIssuer: { publicKeyPem: "pem" } };',
  'export const wrongIdentity: HybridSha512RecordOptions = { identity: "SHA512" };',
  "export const numericPrev: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint], profile: DECISION_PROFILE, prevRecordHash: 1 };",
  "export const hybridAnchor: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint], profile: DECISION_PROFILE, anchorRecords: [record] };",
  "export const missingProfile: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint] };",
];

const acceptedStart = probeLines.findIndex((line) => line.startsWith("export const accepted"));
const optionsLine = probeLines.findIndex((line) => line.startsWith("export const options"));
const wrongIdentityLine = probeLines.findIndex((line) => line.startsWith("export const wrongIdentity"));
const numericPrevLine = probeLines.findIndex((line) => line.startsWith("export const numericPrev"));
const hybridAnchorLine = probeLines.findIndex((line) => line.startsWith("export const hybridAnchor"));
const missingProfileLine = probeLines.findIndex((line) => line.startsWith("export const missingProfile"));

let found: Array<{ code: number; line: number }> | undefined;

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

describe("SHA-512 audit: the internal input types", () => {
  it("compiles a valid HybridSha512AuditInput and HybridSha512RecordOptions", () => {
    const onImport = diagnostics().filter((d) => d.line < acceptedStart);
    assert.deepEqual(onImport, []);
    const onAccepted = diagnostics().filter((d) => d.line >= acceptedStart && d.line <= optionsLine);
    assert.deepEqual(onAccepted, []);
  });

  it("refuses identity SHA512 at compile time", () => {
    assert.ok(codesOn(wrongIdentityLine).length > 0);
  });

  it("refuses a numeric prevRecordHash at compile time", () => {
    assert.ok(codesOn(numericPrevLine).length > 0);
  });

  it("refuses a hybrid wrapper in anchorRecords at compile time", () => {
    assert.ok(codesOn(hybridAnchorLine).length > 0);
  });

  it("refuses HybridSha512AuditInput without profile at compile time", () => {
    assert.ok(codesOn(missingProfileLine).length > 0);
  });
});
