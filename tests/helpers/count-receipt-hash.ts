import { registerHooks } from "node:module";

/**
 * Counts `receiptHash` calls. Load this module with `node --import` before the
 * entry point, so the hook is in place before `@cedulon/receipts` is fetched.
 * The counter moves only while `__cedulonReceiptHashCalls` is a number.
 */
const needle = "export function receiptHash(signed) {";
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    if (!url.replaceAll("\\", "/").includes("/packages/receipts/dist/index.js")) return loaded;
    const raw = loaded.source;
    const source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    if (source.includes("__cedulonReceiptHashWrapped") || !source.includes(needle)) return loaded;
    const injected = source.replace(
      needle,
      `globalThis.__cedulonReceiptHashWrapped = true;\n${needle}\n    if (typeof globalThis.__cedulonReceiptHashCalls === "number") globalThis.__cedulonReceiptHashCalls += 1;`,
    );
    return { ...loaded, source: injected };
  },
});
