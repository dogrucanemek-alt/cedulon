import { audit, auditWindows } from "@cedulon/audit";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { inputFor, type MatrixCase } from "./erasure-read-matrix.ts";

const counter = globalThis as { __cedulonSpendsMoneyCalls?: number; __cedulonSpendsMoneyWrapped?: boolean };
if (counter.__cedulonSpendsMoneyWrapped !== true) {
  console.error("spendsMoney was not wrapped");
  process.exit(1);
}

const fixture = JSON.parse(
  readFileSync(fileURLToPath(new URL("../fixtures/erasure-read-matrix-0220.json", import.meta.url)), "utf8"),
) as { cases: MatrixCase[] };
const row = fixture.cases.find((item) => item.kind === "blinded" && item.shape === "two-hidden-amount");
if (row === undefined) throw new Error("two-hidden case missing");

const count = (api: "audit" | "auditWindows"): number => {
  counter.__cedulonSpendsMoneyCalls = 0;
  const input = inputFor(row, api, row.receipts);
  if (api === "audit") audit(input as never);
  else auditWindows(input as never);
  return counter.__cedulonSpendsMoneyCalls ?? 0;
};

console.log(JSON.stringify({ audit: count("audit"), auditWindows: count("auditWindows") }));
