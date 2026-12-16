/**
 * `interop/pq/v2/checkpoint-slh`: the fourteen files of the SLH-DSA checkpoint
 * design note (section 6), the three SLH-DSA pin files, their PROVENANCE.md
 * section and SHA256SUMS lines, and the Node writer that writes only a file
 * that is absent. Each file's `expected` is the TypeScript reference result
 * of `verifyHybridCheckpoint`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey } from "node:crypto";
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { decode as decodeCborX } from "cbor-x";
import { createHybridPolicy, type HybridPolicyConfig } from "@cedulon/cose";
import { tempDir } from "./helpers/temp-dir.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";
import * as v2 from "./pq-v2-vectors.ts";
import {
  buildCaller,
  canonicalJson,
  checkExpected,
  listTree,
  PQ_V2,
  readVectorFile,
  RECORD_FILES,
  reproClass,
  statedExpected,
  V2_PINS,
  v2Place,
  VectorFileError,
  type VectorFault,
} from "./pq-v2-vectors.ts";

type Json = Record<string, any>;

const root = fileURLToPath(new URL("..", import.meta.url));
const DIR = "checkpoint-slh";
const WRITER = join(root, "tools", "pq-interop", "sign-node-vector.ts");

/** The SLH-DSA names this part adds, read from the module namespace so that the base build fails by assertion. */
type SlhApi = {
  V2_SLH_KEYS: readonly { name: string; signer: string; set: string; alg: number; spkiSha256: string }[];
  readSlhPinFile(pinsDir: string, name: string): { slhDsaSpkiPem: string; akpCoseKeyHex: string };
  slhPinValue(name: string): { slhDsaSpkiPem: string; akpCoseKeyHex: string };
  slhKeys(name: string): { alg: number; publicKeyPem: string; privateKeyPem: string };
  slhSeedLabel(signer: string, set: string, part: string): string;
};
const api = v2 as unknown as Partial<SlhApi>;

function slh(): SlhApi {
  for (const name of ["V2_SLH_KEYS", "readSlhPinFile", "slhPinValue", "slhKeys", "slhSeedLabel"] as const) {
    assert.ok(api[name] !== undefined, `${name} is exported`);
  }
  return api as SlhApi;
}

/** The SPKI DER SHA-256 of each key, as the OpenSSL derivation gives them and PROVENANCE.md states them. */
const SPKI_SHA256: Readonly<Record<string, string>> = Object.freeze({
  "issuer-slh-sha2": "e994472c37ded329b44b7b3d92dfbfbaaf61d2bb81ad208d8772a22f4fd34c20",
  "issuer-slh-shake": "bed9117cd9e2ee3a2ac2aa33469760b04cc031691820829fa74d7662cff1c490",
  "other-slh-sha2": "2505be3bf1424257ab2bab0e82f98a4333f95099c042fbb666fbc32ab8a9f898",
});
const SLH_PIN_NAMES = Object.keys(SPKI_SHA256);

function files(): string[] {
  assert.ok(Object.hasOwn(RECORD_FILES, DIR), `RECORD_FILES has no ${DIR} row`);
  return Object.keys(RECORD_FILES[DIR]!).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function raw(name: string, dir = PQ_V2): Json {
  return JSON.parse(readFileSync(join(dir, DIR, name), "utf8")) as Json;
}

function evidenceOf(name: string): Json {
  return raw(name).input.evidence as Json;
}

/** The four items of an SLH object's COSE_Sign1: protected header (decoded), payload, signature. */
function coseOf(obj: Json): { header: Map<unknown, unknown> | Json; payload: Uint8Array; signature: Uint8Array; protectedBytes: Uint8Array } {
  const arr = decodeCborX(Buffer.from(obj.slhCoseHex as string, "hex")) as [Uint8Array, unknown, Uint8Array, Uint8Array];
  return { header: decodeCborX(arr[0]) as Json, payload: arr[2], signature: arr[3], protectedBytes: arr[0] };
}

function headerGet(header: Map<unknown, unknown> | Json, key: number | string): unknown {
  return header instanceof Map ? header.get(key) : (header as Json)[String(key)];
}

function classicOf(name: string): { octets: Buffer; payload: Uint8Array } {
  const octets = Buffer.from(evidenceOf(name).checkpoint.checkpoint.coseHex as string, "hex");
  const arr = decodeCborX(octets) as [Uint8Array, unknown, Uint8Array, Uint8Array];
  return { octets, payload: arr[2] };
}

function sha384(bytes: Uint8Array): Buffer {
  return createHash("sha384").update(bytes).digest();
}

function faultOf(run: () => unknown, fault: VectorFault, at?: string): void {
  assert.throws(run, (err: unknown) => {
    assert.ok(err instanceof VectorFileError, String(err));
    assert.equal(err.fault, fault, err.message);
    if (at !== undefined) assert.equal(err.at, at, err.message);
    return true;
  });
}

function vectorBytes(v: Json): Buffer {
  return Buffer.from(JSON.stringify(v));
}

function runWriter(dir: string) {
  return spawnSync(process.execPath, ["--experimental-strip-types", WRITER, dir], { encoding: "utf8", timeout: 300_000 });
}

/** The committed v2 tree in a temporary directory, so the writer finds every file present. */
function treeCopy(t: TestContext): string {
  const dir = tempDir(t, "cedulon-v2-slh-");
  cpSync(PQ_V2, dir, { recursive: true });
  return dir;
}

describe("checkpoint-slh: the argument table", () => {
  it("binds checkpoint-slh to verifyHybridCheckpoint, with evidence checkpoint and slh, in the single-record form", () => {
    const row = v2.argumentRow(DIR);
    assert.ok(row !== undefined, "no argument row for checkpoint-slh");
    assert.deepEqual([row.verify, row.form, [...row.evidence]], ["verifyHybridCheckpoint", "single", ["checkpoint", "slh"]]);
    assert.notEqual(row.call, "pending");
    assert.deepEqual(row.caller, { policy: { kind: "policy", slh: true } });
  });

  it("builds slhPins as checkpointSlh pins and slhRequired as required; without slhPins the configuration has no checkpointSlh", () => {
    if (!requirePositiveRuntime()) return;
    slh();
    const configs: HybridPolicyConfig[] = [];
    const recording = ((config: HybridPolicyConfig) => {
      configs.push(config);
      return createHybridPolicy(config);
    }) as typeof createHybridPolicy;
    for (const name of ["neg-required-absent.json", "positive-shake.json", "unconfigured.json"]) {
      buildCaller(readVectorFile(readFileSync(join(PQ_V2, DIR, name)), `${DIR}/${name}`), V2_PINS, recording);
    }
    const pinOf = (name: string) => JSON.parse(readFileSync(join(V2_PINS, `${name}.json`), "utf8")).slhDsaSpkiPem as string;
    assert.deepEqual(configs[0]!.checkpointSlh, { pins: [{ slhDsaSpki: pinOf("issuer-slh-sha2") }], required: true });
    assert.deepEqual(configs[1]!.checkpointSlh, { pins: [{ slhDsaSpki: pinOf("issuer-slh-shake") }] });
    assert.equal(Object.hasOwn(configs[2]!, "checkpointSlh"), false);
    for (const config of configs) assert.equal(config.checkpointPairs.length, 1);
  });

  it("fails an SLH policy reference naming a pair signer, an empty list, slhRequired without slhPins, or another member", () => {
    const base = raw("positive-sha2.json");
    const withPolicy = (policy: Json) => vectorBytes({ ...base, input: { ...base.input, caller: { policy } } });
    const policy = base.input.caller.policy as Json;
    const read = (policy: Json) => buildCaller(readVectorFile(withPolicy(policy), `${DIR}/x.json`));
    faultOf(() => read({ ...policy, slhPins: ["issuer"] }), "reference", "input.caller.policy.slhPins[0]");
    faultOf(() => read({ ...policy, slhPins: [] }), "reference", "input.caller.policy.slhPins");
    faultOf(() => read({ issuerId: policy.issuerId, pins: policy.pins, slhRequired: true }), "reference", "input.caller.policy.slhRequired");
    faultOf(() => read({ ...policy, slhTrusted: true }), "reference", "input.caller.policy.slhTrusted");
  });

  it("fails an slhRequired other than true as a policy createHybridPolicy refuses; it is never a verdict", () => {
    const base = raw("neg-required-absent.json");
    const v = { ...base, input: { ...base.input, caller: { policy: { ...base.input.caller.policy, slhRequired: "yes" } } } };
    faultOf(() => buildCaller(readVectorFile(vectorBytes(v), `${DIR}/x.json`)), "policy-refused", "input.caller.policy");
  });

  it("accepts slhPins in a checkpoint-slh policy reference and keeps it out of the policy references of the other records", () => {
    if (!requirePositiveRuntime()) return;
    const built = buildCaller(readVectorFile(readFileSync(join(PQ_V2, DIR, "positive-sha2.json")), `${DIR}/positive-sha2.json`));
    assert.ok(Object.hasOwn(built, "policy"));
    const erasure = JSON.parse(readFileSync(join(PQ_V2, "erasure-record", "positive.json"), "utf8")) as Json;
    erasure.input.caller.policy.slhPins = ["issuer-slh-sha2"];
    faultOf(() => buildCaller(readVectorFile(vectorBytes(erasure), "erasure-record/x.json")), "reference", "input.caller.policy.slhPins");
  });
});

describe("checkpoint-slh: the committed files", () => {
  it("commits exactly the fourteen files of the design note's table", () => {
    assert.deepEqual(files(), [
      "absent.json",
      "neg-key-alg.json",
      "neg-members.json",
      "neg-pair-digest.json",
      "neg-pair-value.json",
      "neg-payload.json",
      "neg-required-absent.json",
      "neg-signature-length.json",
      "neg-signature-sha2.json",
      "neg-signature-shake.json",
      "neg-wrong-key.json",
      "positive-sha2.json",
      "positive-shake.json",
      "unconfigured.json",
    ]);
    assert.deepEqual(listTree(PQ_V2).filter((rel) => rel.startsWith(`${DIR}/`)), files().map((name) => `${DIR}/${name}`));
  });

  it("states the design note's result in each file: four accepted, ten refused, each refusal with its slh- detail", () => {
    const counts = { accepted: 0, refused: 0 };
    for (const name of files()) {
      const result = RECORD_FILES[DIR]![name]!;
      const file = readVectorFile(readFileSync(join(PQ_V2, DIR, name)), `${DIR}/${name}`);
      assert.equal(canonicalJson(file.expected), canonicalJson(statedExpected(result)), name);
      if (result !== "accepted") assert.match(result[1] ?? "", /^slh-/, name);
      counts[result === "accepted" ? "accepted" : "refused"] += 1;
    }
    assert.deepEqual(counts, { accepted: 4, refused: 10 });
  });

  it("each file's expected equals the TypeScript reference result", async () => {
    if (!requirePositiveRuntime()) return;
    for (const name of files()) await checkExpected(readVectorFile(readFileSync(join(PQ_V2, DIR, name)), `${DIR}/${name}`));
  });

  it("fails positive-sha2.json when its expected states a refusal", async () => {
    if (!requirePositiveRuntime()) return;
    const v = { ...raw("positive-sha2.json"), expected: { verdict: "refused", code: "pq-signature-bad", detail: "slh-verify" } };
    await assert.rejects(checkExpected(readVectorFile(vectorBytes(v), `${DIR}/positive-sha2.json`)), (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch");
  });

  it("fails neg-pair-digest.json when its expected states slh-payload, the first refusal of different payloads", async () => {
    if (!requirePositiveRuntime()) return;
    const v = { ...raw("neg-pair-digest.json"), expected: { verdict: "refused", code: "pq-suite-mismatch", detail: "slh-payload" } };
    await assert.rejects(checkExpected(readVectorFile(vectorBytes(v), `${DIR}/neg-pair-digest.json`)), (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch");
  });

  it("every file carries one hybrid checkpoint and the issuer pair; the policies name the pins of the table", () => {
    const checkpoint = canonicalJson(evidenceOf("positive-sha2.json").checkpoint);
    const issuerPin = JSON.parse(readFileSync(join(V2_PINS, "issuer.json"), "utf8")).ed25519SpkiPem;
    const policies: Record<string, unknown> = {};
    for (const name of files()) {
      const file = raw(name);
      assert.equal(canonicalJson(file.input.evidence.checkpoint), checkpoint, name);
      assert.equal(file.input.evidence.checkpoint.checkpoint.publicKeyPem, issuerPin, name);
      const { issuerId, pins, ...rest } = file.input.caller.policy as Json;
      assert.deepEqual([issuerId, pins], ["cedulon-pq-v2 issuer", ["issuer"]], name);
      policies[name] = rest;
    }
    const sha2 = { slhPins: ["issuer-slh-sha2"] };
    assert.deepEqual(policies, {
      "absent.json": sha2,
      "neg-key-alg.json": sha2,
      "neg-members.json": sha2,
      "neg-pair-digest.json": sha2,
      "neg-pair-value.json": sha2,
      "neg-payload.json": sha2,
      "neg-required-absent.json": { ...sha2, slhRequired: true },
      "neg-signature-length.json": sha2,
      "neg-signature-sha2.json": sha2,
      "neg-signature-shake.json": { slhPins: ["issuer-slh-shake"] },
      "neg-wrong-key.json": sha2,
      "positive-sha2.json": sha2,
      "positive-shake.json": { slhPins: ["issuer-slh-shake"] },
      "unconfigured.json": {},
    });
    assert.deepEqual(files().filter((name) => !Object.hasOwn(evidenceOf(name), "slh")), ["absent.json", "neg-required-absent.json"]);
  });

  it("the changed objects are the positive objects with one change: a signature octet, a removed octet, an extra member", () => {
    const sha2 = evidenceOf("positive-sha2.json").slh as Json;
    const shake = evidenceOf("positive-shake.json").slh as Json;
    const octetChanged = (changed: Json, from: Json) => {
      const a = Buffer.from(from.slhCoseHex, "hex");
      const b = Buffer.from(changed.slhCoseHex, "hex");
      assert.equal(a.length, b.length);
      const at = [...a.keys()].filter((i) => a[i] !== b[i]);
      assert.equal(at.length, 1);
      assert.ok(at[0]! >= a.length - 29_792, "the changed octet is in the signature");
    };
    octetChanged(evidenceOf("neg-signature-sha2.json").slh, sha2);
    octetChanged(evidenceOf("neg-signature-shake.json").slh, shake);
    assert.deepEqual(evidenceOf("unconfigured.json").slh, evidenceOf("neg-signature-sha2.json").slh);
    const short = coseOf(evidenceOf("neg-signature-length.json").slh);
    const whole = coseOf(sha2);
    assert.equal(short.signature.length, 29_791);
    assert.deepEqual(Buffer.from(short.signature), Buffer.from(whole.signature.subarray(0, 29_791)));
    assert.deepEqual(Buffer.from(short.protectedBytes), Buffer.from(whole.protectedBytes));
    const { slhDsaSpki, ...members } = evidenceOf("neg-members.json").slh as Json;
    assert.deepEqual(members, sha2);
    assert.equal(slhDsaSpki, JSON.parse(readFileSync(join(V2_PINS, "issuer-slh-sha2.json"), "utf8")).slhDsaSpkiPem);
  });

  it("neg-pair-digest.json is bound to another checkpoint with the same payload (binding decision 6); neg-payload.json carries another payload and this digest", () => {
    const classic = classicOf("neg-pair-digest.json");
    const digest = coseOf(evidenceOf("neg-pair-digest.json").slh);
    assert.deepEqual(Buffer.from(digest.payload), Buffer.from(classic.payload));
    const pair = headerGet(digest.header, "cedulon-slh-pair") as [number, number[], Uint8Array];
    assert.notDeepEqual(Buffer.from(pair[2]), sha384(classic.octets));
    const payload = coseOf(evidenceOf("neg-payload.json").slh);
    assert.notDeepEqual(Buffer.from(payload.payload), Buffer.from(classic.payload));
    assert.deepEqual(Buffer.from((headerGet(payload.header, "cedulon-slh-pair") as [number, number[], Uint8Array])[2]), sha384(classic.octets));
  });

  it("neg-key-alg.json names -65538 in alg and the pair under the SHA2 key's kid; neg-pair-value.json names -65538 in the pair only", () => {
    const positive = coseOf(evidenceOf("positive-sha2.json").slh).header;
    const keyAlg = coseOf(evidenceOf("neg-key-alg.json").slh).header;
    const pairValue = coseOf(evidenceOf("neg-pair-value.json").slh).header;
    const view = (h: Map<unknown, unknown> | Json) => [headerGet(h, 1), (headerGet(h, "cedulon-slh-pair") as unknown[])[1], Buffer.from(headerGet(h, 4) as Uint8Array).toString("hex")];
    const kid = view(positive)[2];
    assert.deepEqual(view(positive), [-65537, [-19, -65537], kid]);
    assert.deepEqual(view(keyAlg), [-65538, [-19, -65538], kid]);
    assert.deepEqual(view(pairValue), [-65537, [-19, -65538], kid]);
    assert.notEqual(view(coseOf(evidenceOf("neg-wrong-key.json").slh).header)[2], kid);
    assert.equal(view(coseOf(evidenceOf("positive-shake.json").slh).header)[0], -65538);
  });
});

describe("checkpoint-slh: the SLH-DSA pins", () => {
  it("commits the three SLH-DSA pin files beside the eleven pair pins, each with slhDsaSpkiPem and akpCoseKeyHex", () => {
    const listed = listTree(V2_PINS).filter((rel) => rel.includes("-slh-"));
    assert.deepEqual(listed, SLH_PIN_NAMES.map((name) => `${name}.json`).sort());
    for (const name of SLH_PIN_NAMES) {
      assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(V2_PINS, `${name}.json`), "utf8"))).sort(), ["akpCoseKeyHex", "slhDsaSpkiPem"], name);
      assert.equal(v2Place(`pins/${name}.json`), "pin", name);
      assert.equal(reproClass(`pins/${name}.json`), "bytes", name);
    }
  });

  it("each pin's AKP pub equals the last 64 octets of its SPKI, with kty 7 and the key's alg", () => {
    const algs: Record<string, number> = { "issuer-slh-sha2": -65537, "issuer-slh-shake": -65538, "other-slh-sha2": -65537 };
    for (const name of SLH_PIN_NAMES) {
      const pin = JSON.parse(readFileSync(join(V2_PINS, `${name}.json`), "utf8")) as Json;
      const der = Buffer.from((pin.slhDsaSpkiPem as string).replace(/-----[A-Z ]+-----|\n/g, ""), "base64");
      assert.equal(der.length, 82, name);
      const key = decodeCborX(Buffer.from(pin.akpCoseKeyHex as string, "hex")) as Map<number, unknown> | Json;
      assert.equal(headerGet(key, 1), 7, name);
      assert.equal(headerGet(key, 3), algs[name], name);
      assert.deepEqual(Buffer.from(headerGet(key, -1) as Uint8Array), der.subarray(18), name);
    }
  });

  it("each SPKI DER has the SHA-256 the key's derivation states, and the pin file has the bytes its labels give", () => {
    const { slhPinValue, readSlhPinFile } = slh();
    for (const name of SLH_PIN_NAMES) {
      const text = readFileSync(join(V2_PINS, `${name}.json`), "utf8");
      const der = Buffer.from((JSON.parse(text).slhDsaSpkiPem as string).replace(/-----[A-Z ]+-----|\n/g, ""), "base64");
      assert.equal(createHash("sha256").update(der).digest("hex"), SPKI_SHA256[name], name);
      assert.equal(v2.formatVectorJson(slhPinValue(name)), text, name);
      assert.deepEqual({ ...readSlhPinFile(V2_PINS, name) }, JSON.parse(text), name);
    }
  });

  it("each private key holds the SHA-256 of its three labels, then PK.root, the SPKI's last 32 octets", () => {
    const { V2_SLH_KEYS, slhKeys, slhSeedLabel } = slh();
    assert.deepEqual(V2_SLH_KEYS.map((k) => [k.name, k.signer, k.set, k.alg, k.spkiSha256]), [
      ["issuer-slh-sha2", "issuer", "slh-dsa-sha2-256s", -65537, SPKI_SHA256["issuer-slh-sha2"]],
      ["issuer-slh-shake", "issuer", "slh-dsa-shake-256s", -65538, SPKI_SHA256["issuer-slh-shake"]],
      ["other-slh-sha2", "other", "slh-dsa-sha2-256s", -65537, SPKI_SHA256["other-slh-sha2"]],
    ]);
    for (const k of V2_SLH_KEYS) {
      const keys = slhKeys(k.name);
      const der = createPrivateKey(keys.privateKeyPem).export({ type: "pkcs8", format: "der" });
      const seeds = ["sk.seed", "sk.prf", "pk.seed"].map((part) => createHash("sha256").update(slhSeedLabel(k.signer, k.set, part), "utf8").digest());
      assert.deepEqual(der.subarray(22, 118), Buffer.concat(seeds), k.name);
      const spki = Buffer.from(keys.publicKeyPem.replace(/-----[A-Z ]+-----|\n/g, ""), "base64");
      assert.deepEqual(der.subarray(118), spki.subarray(50), k.name);
    }
    assert.equal(slhSeedLabel("issuer", "slh-dsa-sha2-256s", "sk.seed"), "cedulon-pq-v2 issuer slh-dsa-sha2-256s sk.seed");
  });

  it("refuses a pin file whose AKP pub differs from its SPKI tail, or whose SPKI is the other parameter set", (t) => {
    const { readSlhPinFile } = slh();
    const dir = tempDir(t, "cedulon-v2-slh-pin-");
    const pin = JSON.parse(readFileSync(join(V2_PINS, "issuer-slh-sha2.json"), "utf8")) as Json;
    const hex = pin.akpCoseKeyHex as string;
    writeFileSync(join(dir, "issuer-slh-sha2.json"), JSON.stringify({ ...pin, akpCoseKeyHex: `${hex.slice(0, -2)}${hex.slice(-2) === "00" ? "01" : "00"}` }));
    faultOf(() => readSlhPinFile(dir, "issuer-slh-sha2"), "pin-file", "akpCoseKeyHex");
    const shake = JSON.parse(readFileSync(join(V2_PINS, "issuer-slh-shake.json"), "utf8")) as Json;
    writeFileSync(join(dir, "issuer-slh-sha2.json"), JSON.stringify({ ...pin, slhDsaSpkiPem: shake.slhDsaSpkiPem }));
    faultOf(() => readSlhPinFile(dir, "issuer-slh-sha2"), "pin-file", "slhDsaSpkiPem");
    writeFileSync(join(dir, "issuer-slh-sha2.json"), JSON.stringify({ ...pin, trusted: true }));
    faultOf(() => readSlhPinFile(dir, "issuer-slh-sha2"), "pin-file");
  });
});

describe("checkpoint-slh: provenance and checksums", () => {
  it("PROVENANCE.md states the SLH-DSA labels, each SPKI DER SHA-256, and the reproducibility class once", () => {
    const text = readFileSync(join(PQ_V2, "PROVENANCE.md"), "utf8");
    assert.equal(text.split("### `checkpoint-slh`").length, 2);
    for (const name of SLH_PIN_NAMES) {
      const [signer, , set] = name.split("-");
      const full = set === "sha2" ? "slh-dsa-sha2-256s" : "slh-dsa-shake-256s";
      for (const part of ["sk.seed", "sk.prf", "pk.seed"]) assert.ok(text.includes(`\`cedulon-pq-v2 ${signer} ${full} ${part}\``), `${name} ${part}`);
      assert.ok(text.includes(`| \`${name}\` | \`${signer}\` | \`${full}\` |`), name);
      assert.ok(text.includes(SPKI_SHA256[name]!), name);
    }
    assert.ok(text.replace(/\s+/g, " ").includes("reproducibility: verified, not regenerated. SLH-DSA signing in Node is hedged"));
  });

  it("SHA256SUMS pins each checkpoint-slh file and each SLH-DSA pin; a regeneration compares the files by verdict and the pins by bytes", () => {
    const sums = new Map(readFileSync(join(PQ_V2, "SHA256SUMS"), "utf8").split("\n").filter((l) => l !== "").map((l) => [l.slice(66), l.slice(0, 64)]));
    const rels = [...files().map((name) => `${DIR}/${name}`), ...SLH_PIN_NAMES.map((name) => `pins/${name}.json`)];
    for (const rel of rels) {
      assert.equal(sums.get(rel), createHash("sha256").update(readFileSync(join(PQ_V2, ...rel.split("/")))).digest("hex"), rel);
    }
    for (const name of files()) assert.equal(reproClass(`${DIR}/${name}`), "verdict", name);
  });
});

describe("checkpoint-slh: the Node writer", () => {
  it("leaves every present file in place: a second run over the committed tree changes no byte", (t) => {
    if (!requirePositiveRuntime()) return;
    const dir = treeCopy(t);
    const ran = runWriter(dir);
    assert.equal(ran.status, 0, ran.stderr);
    for (const rel of listTree(PQ_V2)) assert.deepEqual(readFileSync(join(dir, ...rel.split("/"))), readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
    for (const name of files()) assert.match(ran.stdout, new RegExp(`${DIR}/${name.replace(".", "\\.")} already present`), name);
  });

  it("writes an absent file with expected null, from the present positive object, and nothing else", (t) => {
    if (!requirePositiveRuntime()) return;
    const dir = treeCopy(t);
    rmSync(join(dir, DIR, "neg-signature-sha2.json"));
    const ran = runWriter(dir);
    assert.equal(ran.status, 0, ran.stderr);
    assert.match(ran.stdout, /wrote checkpoint-slh\/neg-signature-sha2\.json/);
    const written = raw("neg-signature-sha2.json", dir);
    assert.equal(written.expected, null);
    assert.deepEqual(written.input, raw("neg-signature-sha2.json").input);
    for (const rel of listTree(PQ_V2).filter((r) => r !== `${DIR}/neg-signature-sha2.json`)) {
      assert.deepEqual(readFileSync(join(dir, ...rel.split("/"))), readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
    }
  });

  it("refuses a present SLH-DSA pin that differs from the key its labels derive, and writes no file", (t) => {
    if (!requirePositiveRuntime()) return;
    const dir = treeCopy(t);
    const pin = join(dir, "pins", "other-slh-sha2.json");
    writeFileSync(pin, readFileSync(join(V2_PINS, "issuer-slh-sha2.json")));
    rmSync(join(dir, DIR, "absent.json"));
    const ran = runWriter(dir);
    assert.notEqual(ran.status, 0);
    assert.match(ran.stderr, /pins\/other-slh-sha2\.json differs from the key its labels derive/);
    assert.equal(listTree(dir).includes(`${DIR}/absent.json`), false);
  });
});
