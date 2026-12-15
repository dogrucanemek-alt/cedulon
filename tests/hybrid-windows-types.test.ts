/**
 * The public types of a hybrid run over windows, compiled in memory with the
 * repository tsconfig. A hybrid manifest is accepted. `issuerTrust` is not a
 * member. A classic window does not accept a hybrid receipt or a hybrid checkpoint.
 */
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const probeFile = join(root, "tests", "hybrid-windows-type-probe.ts").replaceAll("\\", "/");
const probeLines = [
  'import type { HybridCounterSignedReceipt, HybridWindowsInput, HybridWitnessedInclusionReceipt, WindowsInput } from "@cedulon/audit";',
  'import type { HybridCheckpoint } from "@cedulon/checkpoint";',
  'import type { HybridManifest } from "@cedulon/manifest";',
  'import type { HybridBlindedPresentation, HybridReceipt } from "@cedulon/receipts";',
  'import type { HybridRailExtract, SignedRailExtract } from "@cedulon/x402-adapter";',
  "declare const receipt: HybridReceipt;",
  "declare const counter: HybridCounterSignedReceipt;",
  "declare const holder: HybridBlindedPresentation;",
  "declare const checkpoint: HybridCheckpoint;",
  "declare const extract: HybridRailExtract;",
  "declare const classicExtract: SignedRailExtract;",
  "declare const inclusion: HybridWitnessedInclusionReceipt;",
  "declare const manifest: HybridManifest;",
  "export const accepted: HybridWindowsInput = {",
  "  windows: [",
  "    { receipts: [receipt, counter, holder], checkpoints: [checkpoint], extract },",
  "    { receipts: [receipt], checkpoints: [checkpoint], extract },",
  "  ],",
  "  anchorCheckpoint: checkpoint,",
  "  inclusionReceipts: [inclusion],",
  "  manifest,",
  "};",
  'export const issuerTrustRefused: HybridWindowsInput = { windows: [], issuerTrust: { publicKeyPem: "pem" } };',
  "export const classicReceiptRefused: WindowsInput = { windows: [{ receipts: [receipt], checkpoints: [], extract: classicExtract }] };",
  "export const classicCheckpointRefused: WindowsInput = { windows: [{ receipts: [], checkpoints: [checkpoint], extract: classicExtract }] };",
];

const acceptedStart = probeLines.findIndex((line) => line.startsWith("export const accepted"));
const acceptedEnd = probeLines.findIndex((line) => line.startsWith("export const issuerTrustRefused"));
const issuerLine = probeLines.findIndex((line) => line.startsWith("export const issuerTrustRefused"));
const receiptLine = probeLines.findIndex((line) => line.startsWith("export const classicReceiptRefused"));
const checkpointLine = probeLines.findIndex((line) => line.startsWith("export const classicCheckpointRefused"));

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

describe("hybrid windows: the public input types", () => {
  it("compiles two windows of hybrid receipts, a countersignature, a holder presentation, checkpoints, rail extracts, an anchor, a witnessed inclusion and a hybrid manifest", () => {
    const onAccepted = diagnostics().filter((d) => d.line >= acceptedStart && d.line < acceptedEnd);
    assert.deepEqual(onAccepted, []);
  });

  it("refuses issuerTrust on HybridWindowsInput (TS2353)", () => {
    assert.deepEqual(codesOn(issuerLine), [2353]);
  });

  it("refuses a HybridReceipt as a classic window receipt (TS2322)", () => {
    assert.deepEqual(codesOn(receiptLine), [2322]);
  });

  it("refuses a HybridCheckpoint as a classic window checkpoint (TS2739)", () => {
    assert.deepEqual(codesOn(checkpointLine), [2739]);
  });
});
