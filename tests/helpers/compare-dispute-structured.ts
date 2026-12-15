/**
 * Compares `verifyDisputeStructured` of this tree with the same function of
 * another built tree, for example the tag v0.23.0, on every case of the
 * dispute corpus (`dispute-structured-corpus.ts`), presented plain and behind
 * logging proxies. Each case compares the result (the report and the
 * verified facts) and the read log.
 *
 *   node --experimental-strip-types tests/helpers/compare-dispute-structured.ts <packages-dir>
 *
 * `packages-dir` is the other tree's `packages` directory, built with
 * `npm run build:packages` and with its dependencies installed, so its
 * `@cedulon/*` imports resolve inside that tree. The signed material is made
 * once, by this tree. Each tree verifies under a policy built by its own
 * `createHybridPolicy` from the same pair. Prints each difference and the
 * counts; exits 1 when any comparison differs.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import type { KeyObject } from "node:crypto";

type Structured = (input: never) => unknown;
type CreatePolicy = (config: unknown) => { ok: boolean; policy?: unknown; code?: string };

const otherDir = process.argv[2];
if (otherDir === undefined || otherDir === "") {
  process.stderr.write("usage: compare-dispute-structured.ts <packages-dir of the other built tree>\n");
  process.exit(2);
}

const corpus = await import("./dispute-structured-corpus.ts");
const hereAudit = (await import("@cedulon/audit")) as unknown as { verifyDisputeStructured: Structured };
const hereCose = (await import("@cedulon/cose")) as unknown as { createHybridPolicy: CreatePolicy };
const distOf = (name: string): string => pathToFileURL(join(otherDir, name, "dist", "index.js")).href;
const thereAudit = (await import(distOf("audit"))) as { verifyDisputeStructured: Structured };
const thereCose = (await import(distOf("cose"))) as { createHybridPolicy: CreatePolicy };

function versionOf(dir: string): string {
  return (JSON.parse(readFileSync(join(dir, "audit", "package.json"), "utf8")) as { version: string }).version;
}

const m = corpus.makeMaterial();
const pair = { ed25519Spki: m.issuer.publicKeyPem, mlDsa87Spki: m.pq.publicKeyPem };
const config = { mode: "hybrid", issuerId: "dispute-structured", receiptPairs: [pair], checkpointPairs: [pair] };

function built(create: CreatePolicy, label: string): unknown {
  const created = create(config);
  if (!created.ok) throw new Error(`${label}: createHybridPolicy refused the pair: ${created.code}`);
  return created.policy;
}

const herePolicy = built(hereCose.createHybridPolicy, "this tree");
const therePolicy = built(thereCose.createHybridPolicy, "other tree");

/** A copy of a case's plain tree with the material's policy replaced by `policy`. */
function withPolicy(value: unknown, policy: unknown): unknown {
  if (value === m.policy) return policy;
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => withPolicy(item, policy));
  if (Object.getPrototypeOf(value) !== Object.prototype) return value;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value)) out[key] = withPolicy((value as Record<string, unknown>)[key], policy);
  return out;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const spki = (key: KeyObject): string => key.export({ type: "spki", format: "der" }).toString("hex");

/** The structured result as plain data: octets as hex, keys as their SPKI DER. */
function normal(result: unknown): unknown {
  const r = result as { report: unknown; verified: null | Record<string, unknown> };
  const v = r.verified;
  return {
    keys: Object.keys(r),
    report: JSON.parse(JSON.stringify(r.report)) as unknown,
    verified:
      v === null
        ? null
        : {
            keys: Object.keys(v),
            disclosure: v.disclosure,
            opening: v.opening,
            retention: v.retention,
            coseBytes: hex(v.coseBytes as Uint8Array),
            disclosureRecordHash: v.disclosureRecordHash,
            disclosureRecordHashBytes: hex(v.disclosureRecordHashBytes as Uint8Array),
            pair: {
              edKey: spki((v.pair as { edKey: KeyObject }).edKey),
              pqKey: spki((v.pair as { pqKey: KeyObject }).pqKey),
            },
          },
  };
}

function run(c: (typeof cases)[number], proxy: boolean, side: "here" | "there") {
  const policy = side === "here" ? herePolicy : therePolicy;
  const presented = { ...c, tree: withPolicy(c.tree, policy) };
  const fn = side === "here" ? hereAudit.verifyDisputeStructured : thereAudit.verifyDisputeStructured;
  const outcome = corpus.runDispute(presented, policy as never, proxy, fn);
  return { result: normal(outcome.result), log: outcome.log };
}

const cases = corpus.buildCorpus(m);
let comparisons = 0;
let differences = 0;
let verified = 0;
let reads = 0;
for (const c of cases) {
  for (const proxy of [false, true]) {
    comparisons += 1;
    const here = run(c, proxy, "here");
    const there = run(c, proxy, "there");
    reads += here.log.length;
    if ((here.result as { verified: unknown }).verified !== null) verified += 1;
    const sameResult = isDeepStrictEqual(here.result, there.result);
    const sameLog = isDeepStrictEqual(here.log, there.log);
    if (!sameResult || !sameLog) {
      differences += 1;
      const what = [sameResult ? "" : "result", sameLog ? "" : "reads"].filter((x) => x !== "").join(" and ");
      process.stdout.write(`difference ${c.id} ${proxy ? "proxied" : "plain"}: ${what}\n`);
    }
  }
}
process.stdout.write(
  `verifyDisputeStructured: this tree ${versionOf(join(import.meta.dirname, "..", "..", "packages"))}, other tree ${versionOf(otherDir)}\n` +
    `${cases.length} cases, ${comparisons} comparisons (${cases.length} plain, ${cases.length} proxied), ` +
    `${verified} with verified facts, ${reads} reads logged on this tree, ${differences} differences\n`,
);
process.exit(differences === 0 ? 0 : 1);
