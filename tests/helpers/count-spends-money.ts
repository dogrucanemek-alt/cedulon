import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";

/**
 * Counts `spendsMoney` calls inside the audit dist. Load with `node --import`
 * before the entry point. The counter moves only while
 * `__cedulonSpendsMoneyCalls` is a number.
 */
const needle = 'const spendsMoney = (record) => !("outcome" in record.claims && record.claims.outcome === "aborted");';

registerHooks({
  load(url, context, nextLoad) {
    const norm = url.replaceAll("\\", "/");
    if (!norm.includes("/packages/audit/dist/index.js")) return nextLoad(url, context);
    const original = readFileSync(fileURLToPath(url), "utf8");
    if (!original.includes(needle) || original.includes("__cedulonSpendsMoneyWrapped")) return nextLoad(url, context);
    const source = original.replace(
      needle,
      `const spendsMoney = (record) => { if (typeof globalThis.__cedulonSpendsMoneyCalls === "number") globalThis.__cedulonSpendsMoneyCalls += 1; return !("outcome" in record.claims && record.claims.outcome === "aborted"); };`,
    );
    return { format: "module", source: `${source}\nglobalThis.__cedulonSpendsMoneyWrapped = true;\n`, shortCircuit: true };
  },
});
