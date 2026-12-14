/**
 * Writes tests/fixtures/dispute-structured-reads-base.json: for every case of
 * the structured-twin compatibility corpus, what verifyDisclosureRecord and
 * verifyDispute returned and the read log they produced, plain and behind
 * logging proxies. The checked-in file was written from the build of the
 * 0.23.0 line before the structured twins (16a913f), whose two dispute
 * modules are those of 0.22.0.
 *
 *   node --experimental-strip-types tests/helpers/gen-dispute-structured-reads.ts [packages-dir] [out-file]
 *
 * With `packages-dir`, every `@cedulon/<name>` import resolves to
 * `<packages-dir>/<name>/dist/index.js`, so the same corpus can be run
 * against another built tree.
 */
import { registerHooks } from "node:module";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const packagesDir = process.argv[2];
const outFile =
  process.argv[3] ?? fileURLToPath(new URL("../fixtures/dispute-structured-reads-base.json", import.meta.url));

if (packagesDir !== undefined && packagesDir !== "") {
  registerHooks({
    resolve(specifier, context, nextResolve) {
      const match = /^@cedulon\/([\w-]+)$/.exec(specifier);
      if (match === null) return nextResolve(specifier, context);
      return { url: pathToFileURL(join(packagesDir, match[1]!, "dist", "index.js")).href, shortCircuit: true };
    },
  });
}

const corpus = await import("./dispute-structured-corpus.ts");
const { verifyDispute } = await import("@cedulon/audit");
const { verifyDisclosureRecord } = await import("@cedulon/receipts");

type Row = { result: unknown; reads: number; readsHash: string };

function row(result: unknown, log: readonly string[]): Row {
  return { result, reads: log.length, readsHash: corpus.logHash(log) };
}

const m = corpus.makeMaterial();
const cases: Record<string, unknown> = {};
for (const c of corpus.buildCorpus(m)) {
  const dispute = {
    plain: (() => {
      const run = corpus.runDispute(c, m.policy, false, verifyDispute);
      return row(JSON.parse(JSON.stringify(run.result)), run.log);
    })(),
    proxied: (() => {
      const run = corpus.runDispute(c, m.policy, true, verifyDispute);
      return row(JSON.parse(JSON.stringify(run.result)), run.log);
    })(),
  };
  let record: unknown = null;
  if (corpus.appliesToRecord(c)) {
    const plain = corpus.runRecord(c, m.policy, false, verifyDisclosureRecord);
    const proxied = corpus.runRecord(c, m.policy, true, verifyDisclosureRecord);
    record = {
      plain: row(corpus.recordSummary(plain.result), plain.log),
      proxied: row(corpus.recordSummary(proxied.result), proxied.log),
    };
  }
  cases[c.id] = { family: c.family, dispute, record };
}
const lines = Object.entries(cases).map(([id, value]) => `${JSON.stringify(id)}:${JSON.stringify(value)}`);
writeFileSync(outFile, `{"cases":{\n${lines.join(",\n")}\n}}\n`);
process.stdout.write(`${Object.keys(cases).length} cases written to ${outFile}\n`);
