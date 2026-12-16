/**
 * Isolated SLH-DSA probe process. The probe result is cached for the life of
 * a process, so each fault runs here, never in the test process. argv[2] is
 * the configuration: `sha2`, `shake`, `both`, or `none` (no `checkpointSlh`).
 * argv[3] is the optional SLH-DSA fault; `ml-dsa-verify` sets the ML-DSA-87
 * verification fault instead. Prints two policy results and the counts.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHybridPolicy, pqRuntimeAccounting, setPqProbeFaultForTests } from "@cedulon/cose";
import { setSlhProbeFaultForTests, slhRuntimeAccounting } from "../packages/cose/dist/slh-probe.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pins = JSON.parse(readFileSync(join(root, "interop", "pq", "v1", "go-pins.json"), "utf8")) as {
  ed25519SpkiPem: string;
  mlDsa87SpkiPem: string;
};

function slhPin(prefixHex: string, fill: number): { slhDsaSpki: string } {
  const der = Buffer.concat([Buffer.from(prefixHex, "hex"), Buffer.alloc(64, fill)]);
  return { slhDsaSpki: der.toString("base64") };
}

const SHA2 = slhPin("3050300b0609608648016503040318034100", 1);
const SHAKE = slhPin("3050300b060960864801650304031e034100", 2);

function config(set: string) {
  const pair = { ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem };
  const base = { mode: "hybrid" as const, issuerId: "probe", receiptPairs: [pair], checkpointPairs: [pair] };
  if (set === "none") return base;
  const slhPins = set === "sha2" ? [SHA2] : set === "shake" ? [SHAKE] : [SHA2, SHAKE];
  return { ...base, checkpointSlh: { pins: slhPins } };
}

const fault = process.argv[3];
if (fault === "ml-dsa-verify") {
  setPqProbeFaultForTests("verify");
} else if (fault === "slh-dsa-sha2-256s" || fault === "slh-dsa-shake-256s" || fault === "both") {
  setSlhProbeFaultForTests(fault);
}

function view(result: ReturnType<typeof createHybridPolicy>) {
  return result.ok ? { ok: true } : { ok: false, code: result.code, detail: result.detail };
}

const set = process.argv[2] ?? "none";
const first = view(createHybridPolicy(config(set)));
const second = view(createHybridPolicy(config(set)));
console.log(
  JSON.stringify({
    first,
    second,
    pinKeyImports: pqRuntimeAccounting().pinKeyImports,
    verifyProbeAttempts: pqRuntimeAccounting().verifyProbeAttempts,
    slh: slhRuntimeAccounting(),
  }),
);
