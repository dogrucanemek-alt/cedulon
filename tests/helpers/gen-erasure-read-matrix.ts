import { registerHooks } from "node:module";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  MATRIX_APIS,
  buildMatrixMaterial,
  inputFor,
  rowId,
  sortedReads,
  wrapReceipts,
  type MatrixApi,
  type MatrixCase,
  type ReadMap,
} from "./erasure-read-matrix.ts";

type Thrown = { code?: string; message: string };
type FixtureRow = { reads: ReadMap; report?: unknown; thrown?: Thrown; outcomeLimit?: number };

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

// The 0.22.0 audit build (packages/audit/dist/index.js of a v0.22.0 checkout), given as the first argument or
// CEDULON_0220_AUDIT_DIST.
const statusAudit = process.argv[2] ?? process.env.CEDULON_0220_AUDIT_DIST;
if (statusAudit === undefined || statusAudit === "") {
  console.error("usage: node --experimental-strip-types tests/helpers/gen-erasure-read-matrix.ts <0.22.0 audit dist index.js>");
  process.exit(2);
}
// The module wrapped is the one this run was given: the URL its path resolves to, which is the URL the
// import below loads. A folder name in the path does not identify it.
const statusUrl = import.meta.resolve(pathToFileURL(statusAudit).href);
const needle = 'const spendsMoney = (record) => !("outcome" in record.claims && record.claims.outcome === "aborted");';
registerHooks({
  load(url, context, nextLoad) {
    if (url !== statusUrl) return nextLoad(url, context);
    const original = readFileSync(fileURLToPath(url), "utf8");
    if (!original.includes(needle)) return nextLoad(url, context);
    const source = original.replace(
      needle,
      `const spendsMoney = (record) => { if (typeof globalThis.__cedulonSpendsMoneyCalls === "number") globalThis.__cedulonSpendsMoneyCalls += 1; return !("outcome" in record.claims && record.claims.outcome === "aborted"); };`,
    );
    return { format: "module", source: `${source}\nglobalThis.__cedulonSpendsMoneyWrapped = true;\n`, shortCircuit: true };
  },
});
const loaded = (await import(statusUrl)) as {
  audit: (input: never) => unknown;
  auditWindows: (input: never) => unknown;
};
const counter = globalThis as { __cedulonSpendsMoneyCalls?: number; __cedulonSpendsMoneyWrapped?: boolean };
if (counter.__cedulonSpendsMoneyWrapped !== true) {
  console.error("0.22.0 spendsMoney was not wrapped");
  process.exit(1);
}

const material = buildMatrixMaterial();
const rows: Record<string, FixtureRow> = {};

function run(row: MatrixCase, api: MatrixApi, outcomeLimit?: number): FixtureRow {
  const wrapped = wrapReceipts(row.receipts, outcomeLimit);
  const input = inputFor(row, api, wrapped.receipts);
  const outcome = settle(() => (api === "audit" ? loaded.audit(input as never) : loaded.auditWindows(input as never)));
  return { reads: sortedReads(wrapped.reads()), ...outcome, ...(outcomeLimit !== undefined ? { outcomeLimit } : {}) };
}

for (const row of material.cases) {
  for (const api of MATRIX_APIS) {
    const plain = run(row, api);
    rows[rowId(row.kind, row.shape, api)] = plain;
    const limit = plain.reads["0.claims.outcome"] ?? 0;
    rows[rowId(row.kind, row.shape, api, true)] = run(row, api, limit);
  }
}

const hidden = material.cases.find((item) => item.kind === "blinded" && item.shape === "two-hidden-amount");
if (hidden === undefined) throw new Error("two-hidden case missing");
const spends = (api: MatrixApi): number => {
  counter.__cedulonSpendsMoneyCalls = 0;
  const input = inputFor(hidden, api, hidden.receipts);
  if (api === "audit") loaded.audit(input as never);
  else loaded.auditWindows(input as never);
  return counter.__cedulonSpendsMoneyCalls ?? 0;
};
const spendsMoney = { audit: spends("audit"), auditWindows: spends("auditWindows") };

const out = { issuerPublicKeyPem: material.issuerPublicKeyPem, cases: material.cases, rows, spendsMoney };
const target = fileURLToPath(new URL("../fixtures/erasure-read-matrix-0220.json", import.meta.url));
mkdirSync(dirname(target), { recursive: true });
writeFileSync(target, JSON.stringify(out));
console.log(`wrote ${join(target)} rows=${Object.keys(rows).length} spendsMoney=${JSON.stringify(spendsMoney)}`);
