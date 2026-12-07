/**
 * One presented file, two readers. Each case is raw bytes. TypeScript admits
 * them with readPresentedJson (fatal UTF-8, size, depth) and then the hybrid
 * verifier. Go is built here and sees the same bytes. The assertion is accept
 * or refuse, not the refusal string.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import { verifyHybridCheckpoint } from "@cedulon/checkpoint";
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
import {
  PRESENTED_JSON_MAX_BYTES,
  PRESENTED_JSON_MAX_DEPTH,
  readPresentedJson,
} from "../packages/cose/src/presented-json.ts";
import { PQ_V1, ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime, type PinFile } from "./pq-fixtures.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const goDir = join(root, "tools", "pq-interop");
const buildDir = join(root, "build");
const casePath = join(buildDir, "pq-a5-case.json");
const SEED = 20261204;

const TAGS = [
  "case-",
  "repeat-name",
  "num-dot",
  "num-exp",
  "num-negzero",
  "num-large",
  "surrogate-lone",
  "surrogate-reversed",
  "type-signed",
  "type-unsigned",
  "delete-wrapper",
  "add-wrapper",
  "nested-evidence",
  "whitespace",
  "reorder",
  "utf8-invalid",
  "utf8-overlong",
  "bom",
  "depth-ignored",
  "depth-signed",
  "num-huge",
  "num-mantissa",
  "pin-repeat",
  "evidence-shape",
  "size-limit",
];

const RECEIPT_CLAIMS = [
  "payer",
  "payee",
  "amount",
  "currency",
  "policyHash",
  "manifestHash",
  "noManifest",
  "x402PaymentRef",
  "timestampMs",
  "nonce",
  "prevReceiptHash",
  "outcome",
];

const CHECKPOINT_CLAIMS = [
  "epoch",
  "startMs",
  "endMs",
  "receiptCount",
  "chainHeadHash",
  "totals",
  "prevCheckpointHash",
];

type Role = "receipt" | "checkpoint";

type J =
  | { t: "null" }
  | { t: "bool"; v: boolean }
  | { t: "num"; raw: string }
  | { t: "str"; v: string }
  | { t: "arr"; v: J[] }
  | { t: "obj"; fields: Array<{ key: string; value: J }> };

type Doc = {
  name: string;
  value: unknown;
  rawBytes?: Buffer;
  pins: string;
  role: Role;
};

type DiffCase = {
  name: string;
  bytes: Buffer;
  pins: string;
  role: Role;
  expect?: boolean;
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function fromValue(v: unknown): J {
  if (v === null) return { t: "null" };
  if (typeof v === "boolean") return { t: "bool", v };
  if (typeof v === "number") {
    if (Object.is(v, -0)) return { t: "num", raw: "-0" };
    return { t: "num", raw: JSON.stringify(v) };
  }
  if (typeof v === "string") return { t: "str", v };
  if (Array.isArray(v)) return { t: "arr", v: v.map(fromValue) };
  if (typeof v === "object") {
    return {
      t: "obj",
      fields: Object.entries(v).map(([key, value]) => ({ key, value: fromValue(value) })),
    };
  }
  throw new Error("json value");
}

function clone(j: J): J {
  switch (j.t) {
    case "null":
      return { t: "null" };
    case "bool":
      return { t: "bool", v: j.v };
    case "num":
      return { t: "num", raw: j.raw };
    case "str":
      return { t: "str", v: j.v };
    case "arr":
      return { t: "arr", v: j.v.map(clone) };
    case "obj":
      return { t: "obj", fields: j.fields.map((f) => ({ key: f.key, value: clone(f.value) })) };
  }
}

function emit(j: J, gap = ""): string {
  const colon = `:${gap}`;
  const comma = `,${gap}`;
  switch (j.t) {
    case "null":
      return "null";
    case "bool":
      return j.v ? "true" : "false";
    case "num":
      return j.raw;
    case "str":
      return JSON.stringify(j.v);
    case "arr":
      return `[${j.v.map((item) => emit(item, gap)).join(comma)}]`;
    case "obj":
      return `{${j.fields.map((f) => `${JSON.stringify(f.key)}${colon}${emit(f.value, gap)}`).join(comma)}}`;
  }
}

function child(j: J, key: string): J {
  if (j.t !== "obj") throw new Error(key);
  const found = j.fields.find((f) => f.key === key);
  if (found === undefined) throw new Error(key);
  return found.value;
}

function walk(j: J, keys: string[]): J {
  let cur = j;
  for (const key of keys) cur = child(cur, key);
  return cur;
}

function parentOf(j: J, keys: string[]): J {
  return walk(j, keys.slice(0, -1));
}

function setAt(j: J, keys: string[], value: J): void {
  const parent = parentOf(j, keys);
  const key = keys[keys.length - 1]!;
  if (parent.t !== "obj") throw new Error(key);
  const found = parent.fields.find((f) => f.key === key);
  if (found === undefined) throw new Error(key);
  found.value = value;
}

function appendAt(j: J, keys: string[], key: string, value: J): void {
  const parent = keys.length === 0 ? j : walk(j, keys);
  if (parent.t !== "obj") throw new Error(key);
  parent.fields.push({ key, value });
}

function renameAt(j: J, keys: string[], from: string, to: string): void {
  const parent = keys.length === 0 ? j : walk(j, keys);
  if (parent.t !== "obj") throw new Error(from);
  const found = parent.fields.find((f) => f.key === from);
  if (found === undefined) throw new Error(from);
  found.key = to;
}

function deleteAt(j: J, keys: string[]): void {
  const parent = parentOf(j, keys);
  const key = keys[keys.length - 1]!;
  if (parent.t !== "obj") throw new Error(key);
  parent.fields = parent.fields.filter((f) => f.key !== key);
}

function reverseAll(j: J): J {
  if (j.t === "arr") return { t: "arr", v: j.v.map(reverseAll) };
  if (j.t !== "obj") return clone(j);
  return { t: "obj", fields: [...j.fields].reverse().map((f) => ({ key: f.key, value: reverseAll(f.value) })) };
}

function obj(): J {
  return { t: "obj", fields: [] };
}

function num(raw: string): J {
  return { t: "num", raw };
}

function str(v: string): J {
  return { t: "str", v };
}

function pemBody(pem: string): string {
  const lines = pem.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (!lines[0]?.startsWith("-----BEGIN ") || !lines[lines.length - 1]?.startsWith("-----END ")) {
    throw new Error("pem");
  }
  return lines.slice(1, -1).join("");
}

const UTF8_SEQUENCES: Array<{ name: string; bytes: number[] }> = [
  { name: "utf8-invalid-cont", bytes: [0x80] },
  { name: "utf8-invalid-trunc2", bytes: [0xc2] },
  { name: "utf8-invalid-trunc3", bytes: [0xe2, 0x82] },
  { name: "utf8-invalid-ff", bytes: [0xff] },
  { name: "utf8-invalid-fe", bytes: [0xfe] },
  { name: "utf8-invalid-surrogate", bytes: [0xed, 0xa0, 0x80] },
  { name: "utf8-overlong-nul", bytes: [0xc0, 0x80] },
  { name: "utf8-overlong-slash", bytes: [0xc0, 0xaf] },
  { name: "utf8-overlong-3", bytes: [0xe0, 0x80, 0x80] },
  { name: "utf8-overlong-4", bytes: [0xf0, 0x80, 0x80, 0x80] },
];

function nestedArrays(n: number): J {
  let value: J = num("0");
  for (let i = 0; i < n; i += 1) value = { t: "arr", v: [value] };
  return value;
}

/** 63 arrays under the role object put the innermost array at depth 64. */
const IGNORED_ARRAYS_AT_DEPTH_64 = 63;

function emptyNestedArrays(n: number): J {
  let value: J = { t: "arr", v: [] };
  for (let i = 1; i < n; i += 1) value = { t: "arr", v: [value] };
  return value;
}

function pushIgnoredDepthEdges(cases: DiffCase[], doc: Doc): void {
  const empty = fromValue(doc.value);
  appendAt(empty, [doc.role], "extra", emptyNestedArrays(IGNORED_ARRAYS_AT_DEPTH_64));
  pushCase(
    cases,
    `depth-ignored-empty-64-${doc.name}`,
    Buffer.from(emit(empty), "utf8"),
    doc.pins,
    doc.role,
    true,
  );
  const zero = fromValue(doc.value);
  appendAt(zero, [doc.role], "extra", nestedArrays(IGNORED_ARRAYS_AT_DEPTH_64));
  pushCase(
    cases,
    `depth-ignored-zero-65-${doc.name}`,
    Buffer.from(emit(zero), "utf8"),
    doc.pins,
    doc.role,
    false,
  );
}

function insertIgnored(doc: Buffer, role: Role, raw: Buffer): Buffer {
  const needle = Buffer.from(`"${role}":{`);
  const at = doc.indexOf(needle);
  if (at < 0) throw new Error(`insert ${role}`);
  const cut = at + needle.length;
  return Buffer.concat([doc.subarray(0, cut), Buffer.from(`"z":"`), raw, Buffer.from(`",`), doc.subarray(cut)]);
}

function replacePayer(doc: Buffer, raw: Buffer): Buffer | undefined {
  const key = Buffer.from(`"payer":"`);
  const at = doc.indexOf(key);
  if (at < 0) return undefined;
  const start = at + key.length;
  const end = doc.indexOf(0x22, start);
  if (end < 0) return undefined;
  return Buffer.concat([doc.subarray(0, start), raw, doc.subarray(end)]);
}

function padRole(compact: string, role: Role, total: number): Buffer {
  const needle = `"${role}":{`;
  const at = compact.indexOf(needle);
  if (at < 0) throw new Error(`pad ${role}`);
  const cut = at + needle.length;
  const prefix = compact.slice(0, cut);
  const suffix = compact.slice(cut);
  const overhead = Buffer.byteLength(`${prefix}"pad":"",${suffix}`, "utf8");
  const fill = total - overhead;
  if (fill < 0) throw new Error(`pad fill ${fill}`);
  const bytes = Buffer.from(`${prefix}"pad":"${"a".repeat(fill)}",${suffix}`, "utf8");
  if (bytes.length !== total) throw new Error(`pad ${bytes.length} != ${total}`);
  return bytes;
}

function pinFile(raw: Buffer, extra: string, name: string): string {
  const text = raw.toString("utf8").trimEnd();
  if (!text.endsWith("}")) throw new Error("pin");
  const path = join(buildDir, name);
  writeFileSync(path, `${text.slice(0, -1)},${extra}}\n`);
  return path;
}

function padPin(raw: Buffer, total: number, name: string): string {
  const text = raw.toString("utf8").trimEnd();
  if (!text.endsWith("}")) throw new Error("pin");
  const prefix = text.slice(0, -1);
  const overhead = Buffer.byteLength(`${prefix},"pad":""}\n`, "utf8");
  const fill = total - overhead;
  if (fill < 0) throw new Error(`pin fill ${fill}`);
  const path = join(buildDir, name);
  writeFileSync(path, `${prefix},"pad":"${"b".repeat(fill)}"}\n`);
  const written = readFileSync(path);
  if (written.length !== total) throw new Error(`pin size ${written.length} != ${total}`);
  return path;
}

function pushCase(cases: DiffCase[], name: string, bytes: Buffer, pins: string, role: Role, expect?: boolean): void {
  cases.push({ name, bytes, pins, role, expect });
}

function presentedInputKey(evidence: Buffer, pinBytes: Buffer, role: Role): string {
  const evidenceHash = createHash("sha256").update(evidence).digest("hex");
  const pinHash = createHash("sha256").update(pinBytes).digest("hex");
  return `${evidenceHash}\0${pinHash}\0${role}`;
}

function distinctPresented(cases: DiffCase[]): DiffCase[] {
  const distinct: DiffCase[] = [];
  const seen = new Set<string>();
  for (const item of cases) {
    const key = presentedInputKey(item.bytes, readFileSync(item.pins), item.role);
    if (seen.has(key)) continue;
    seen.add(key);
    distinct.push(item);
  }
  return distinct;
}

function addByteCases(cases: DiffCase[], docs: Doc[], goPins: string, pins: PinFile, vectorBytes: Buffer): void {
  const pinRaw = readFileSync(goPins);
  const receiptFile = readFileSync(join(PQ_V1, "go-hybrid-receipt.json"));
  pushCase(cases, "pin-repeat-null", receiptFile, pinFile(pinRaw, `"ed25519SpkiPem":null`, "pq-a5-pin-null.json"), "receipt", false);
  pushCase(
    cases,
    "pin-repeat-same",
    receiptFile,
    pinFile(pinRaw, `"ed25519SpkiPem":${JSON.stringify(pins.ed25519SpkiPem)}`, "pq-a5-pin-same.json"),
    "receipt",
    true,
  );
  pushCase(cases, "pin-repeat-pq-null", receiptFile, pinFile(pinRaw, `"mlDsa87SpkiPem":null`, "pq-a5-pin-pq-null.json"), "receipt", false);
  pushCase(cases, "pin-repeat-number", receiptFile, pinFile(pinRaw, `"ed25519SpkiPem":0`, "pq-a5-pin-number.json"), "receipt", false);
  const firstNull = join(buildDir, "pq-a5-pin-first-null.json");
  const pinText = pinRaw.toString("utf8").trimEnd();
  writeFileSync(firstNull, `{"ed25519SpkiPem":null,${pinText.slice(1)}\n`);
  pushCase(cases, "pin-repeat-first-null", receiptFile, firstNull, "receipt", true);
  pushCase(cases, "size-limit-pin-at", receiptFile, padPin(pinRaw, PRESENTED_JSON_MAX_BYTES, "pq-a5-pin-at.json"), "receipt", true);
  pushCase(cases, "size-limit-pin-over", receiptFile, padPin(pinRaw, PRESENTED_JSON_MAX_BYTES + 1, "pq-a5-pin-over.json"), "receipt", false);

  const go = docs.find((doc) => doc.name === "go-hybrid");
  if (go === undefined) throw new Error("go-hybrid");
  const compactGo = emit(fromValue(go.value));
  pushCase(cases, "evidence-shape-vector", vectorBytes, goPins, "receipt", false);
  pushCase(
    cases,
    "evidence-shape-only",
    Buffer.concat([Buffer.from(`{"evidence":`), Buffer.from(compactGo, "utf8"), Buffer.from(`}`)]),
    goPins,
    "receipt",
    false,
  );
  pushCase(
    cases,
    "evidence-shape-claims",
    Buffer.concat([Buffer.from(`{"claims":{},"evidence":`), Buffer.from(compactGo, "utf8"), Buffer.from(`}`)]),
    goPins,
    "receipt",
    false,
  );
  pushCase(cases, "size-limit-at-go-hybrid", padRole(compactGo, "receipt", PRESENTED_JSON_MAX_BYTES), go.pins, "receipt", true);
  pushCase(cases, "size-limit-over-go-hybrid", padRole(compactGo, "receipt", PRESENTED_JSON_MAX_BYTES + 1), go.pins, "receipt", false);

  const checkpoint = docs.find((doc) => doc.name === "checkpoint");
  if (checkpoint !== undefined) {
    const compactCp = emit(fromValue(checkpoint.value));
    pushCase(cases, "size-limit-at-checkpoint", padRole(compactCp, "checkpoint", PRESENTED_JSON_MAX_BYTES), checkpoint.pins, "checkpoint", true);
    pushCase(
      cases,
      "size-limit-over-checkpoint",
      padRole(compactCp, "checkpoint", PRESENTED_JSON_MAX_BYTES + 1),
      checkpoint.pins,
      "checkpoint",
      false,
    );
  }

  for (let i = 0; i < 40; i += 1) {
    const tree = fromValue(go.value);
    appendAt(tree, ["receipt"], "n", num(String(i)));
    pushCase(cases, `ignored-num-${i}-go-hybrid`, Buffer.from(emit(tree), "utf8"), go.pins, "receipt", true);
  }

  const overflow = `0.${"0".repeat(9999)}1e100000`;
  const cancel = `0.${"0".repeat(100000)}1e100001`;
  const cancel20 = `0.${"0".repeat(20000)}1e20001`;
  const under = `1${"0".repeat(9999)}e-100000`;
  const numberForms: Array<[string, string, boolean]> = [
    ["num-huge-1e100000", "1e100000", false],
    ["num-huge-neg", "-1e100000", false],
    ["num-huge-tiny", "1e-100000", false],
    ["num-huge-neg-tiny", "-1e-100000", false],
    ["num-mantissa-overflow", overflow, false],
    ["num-mantissa-cancel", cancel, true],
    ["num-mantissa-cancel-20k", cancel20, true],
    ["num-mantissa-under", under, false],
    ["num-mantissa-zeros", `1.${"0".repeat(80)}`, true],
    ["num-mantissa-ones", `1.${"1".repeat(40)}`, false],
    ["num-mantissa-neg-overflow", `-${overflow}`, false],
  ];
  for (const doc of docs) {
    if (doc.role !== "receipt" && doc.role !== "checkpoint") continue;
    for (const [name, raw, expect] of numberForms) {
      const tree = fromValue(doc.value);
      setAt(tree, ["hybrid"], num(raw));
      const bytes = Buffer.from(emit(tree), "utf8");
      const admitted = bytes.length <= PRESENTED_JSON_MAX_BYTES ? expect : false;
      pushCase(cases, `${name}-${doc.name}`, bytes, doc.pins, doc.role, admitted);
    }
  }
  const stampTree = fromValue(go.value);
  setAt(stampTree, ["receipt", "claims", "timestampMs"], num(overflow));
  pushCase(cases, "num-mantissa-timestamp-go-hybrid", Buffer.from(emit(stampTree), "utf8"), go.pins, "receipt", false);
  const hugeStamp = fromValue(go.value);
  setAt(hugeStamp, ["receipt", "claims", "timestampMs"], num("1e100000"));
  pushCase(cases, "num-huge-timestamp-go-hybrid", Buffer.from(emit(hugeStamp), "utf8"), go.pins, "receipt", false);

  for (const doc of docs) {
    const compact = Buffer.from(emit(fromValue(doc.value)), "utf8");
    for (const seq of UTF8_SEQUENCES) {
      pushCase(cases, `${seq.name}-ignored-${doc.name}`, insertIgnored(compact, doc.role, Buffer.from(seq.bytes)), doc.pins, doc.role, false);
    }
    pushCase(cases, `bom-leading-${doc.name}`, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), compact]), doc.pins, doc.role, false);
    pushCase(cases, `bom-ignored-${doc.name}`, insertIgnored(compact, doc.role, Buffer.from([0xef, 0xbb, 0xbf])), doc.pins, doc.role, true);
    if (doc.role === "receipt") {
      pushIgnoredDepthEdges(cases, doc);
      for (const seq of UTF8_SEQUENCES) {
        if (!seq.name.includes("overlong") && seq.name !== "utf8-invalid-cont") continue;
        const replaced = replacePayer(compact, Buffer.from(seq.bytes));
        if (replaced === undefined) continue;
        pushCase(cases, `${seq.name}-signed-${doc.name}`, replaced, doc.pins, doc.role, false);
      }
      for (const n of [60, 61, 62, 63, 64]) {
        const tree = fromValue(doc.value);
        appendAt(tree, ["receipt"], "extra", nestedArrays(n));
        pushCase(
          cases,
          `depth-ignored-${n}-${doc.name}`,
          Buffer.from(emit(tree), "utf8"),
          doc.pins,
          doc.role,
          n + 2 <= PRESENTED_JSON_MAX_DEPTH,
        );
      }
      for (const n of [59, 61, 62, 64]) {
        const tree = fromValue(doc.value);
        setAt(tree, ["receipt", "claims", "payer"], nestedArrays(n));
        pushCase(cases, `depth-signed-${n}-${doc.name}`, Buffer.from(emit(tree), "utf8"), doc.pins, doc.role, false);
      }
    } else {
      pushIgnoredDepthEdges(cases, doc);
      for (const n of [60, 61, 62, 63, 64]) {
        const tree = fromValue(doc.value);
        appendAt(tree, ["checkpoint"], "extra", nestedArrays(n));
        pushCase(
          cases,
          `depth-ignored-${n}-${doc.name}`,
          Buffer.from(emit(tree), "utf8"),
          doc.pins,
          doc.role,
          n + 2 <= PRESENTED_JSON_MAX_DEPTH,
        );
      }
    }
  }
}

describe("presented JSON input identity", () => {
  it("counts one input when two pin files have the same bytes", () => {
    mkdirSync(buildDir, { recursive: true });
    const evidence = Buffer.from('{"hybrid":1}\n');
    const pin = Buffer.from('{"ed25519SpkiPem":"a","mlDsa87SpkiPem":"b"}\n');
    const left = join(buildDir, "pq-a6-pins-a.json");
    const right = join(buildDir, "pq-a6-pins-b.json");
    writeFileSync(left, pin);
    writeFileSync(right, pin);
    const counted = distinctPresented([
      { name: "pins-a", bytes: evidence, pins: left, role: "receipt" },
      { name: "pins-b", bytes: evidence, pins: right, role: "receipt" },
    ]);
    assert.equal(counted.length, 1);
    const withRole = distinctPresented([
      { name: "pins-a", bytes: evidence, pins: left, role: "receipt" },
      { name: "pins-b", bytes: evidence, pins: right, role: "receipt" },
      { name: "pins-a-checkpoint", bytes: evidence, pins: left, role: "checkpoint" },
    ]);
    assert.equal(withRole.length, 2);
    const withEvidence = distinctPresented([
      { name: "pins-a", bytes: evidence, pins: left, role: "receipt" },
      { name: "pins-b", bytes: evidence, pins: right, role: "receipt" },
      { name: "other", bytes: Buffer.from('{"hybrid":2}\n'), pins: left, role: "receipt" },
    ]);
    assert.equal(withEvidence.length, 2);
  });
});

describe("presented JSON agrees", () => {
  it("Go and TypeScript give the same answer on each byte input", { timeout: 900_000 }, (t) => {
    // The inputs include keys generated here, so the runtime must have
    // ML-DSA-87. Without it this returns like the other positive PQ tests,
    // and fails instead where CEDULON_REQUIRE_PQ=1 (the pq job).
    if (!requirePositiveRuntime()) return;
    const looked = spawnSync("go", ["version"], { encoding: "utf8" });
    if (looked.error && (looked.error as NodeJS.ErrnoException).code === "ENOENT") {
      t.skip("Go is not installed");
      return;
    }
    assert.equal(looked.status, 0, looked.stderr || looked.error?.message);

    mkdirSync(join(buildDir, "go-cache"), { recursive: true });
    mkdirSync(join(buildDir, "go-mod"), { recursive: true });
    mkdirSync(join(buildDir, "go-tmp"), { recursive: true });
    const bin = join(buildDir, process.platform === "win32" ? "pq-interop-a5.exe" : "pq-interop-a5");
    const goEnv = {
      ...process.env,
      GOTOOLCHAIN: "local",
      GOPROXY: "off",
      GOSUMDB: "off",
      GOCACHE: join(buildDir, "go-cache"),
      GOMODCACHE: join(buildDir, "go-mod"),
      GOTMPDIR: join(buildDir, "go-tmp"),
      TEMP: join(buildDir, "go-tmp"),
      TMP: join(buildDir, "go-tmp"),
      TMPDIR: join(buildDir, "go-tmp"),
    };
    const built = spawnSync("go", ["build", "-o", bin, "."], {
      cwd: goDir,
      env: goEnv,
      encoding: "utf8",
    });
    assert.equal(built.status, 0, built.stderr || built.stdout);

    const goPins = join(PQ_V1, "go-pins.json");
    const nodePins = join(PQ_V1, "node-pins.json");
    const fileDoc = (name: string, file: string, pins: string, role: Role): Doc => {
      const rawBytes = readFileSync(join(PQ_V1, file));
      return { name, value: readPresentedJson(rawBytes), rawBytes, pins, role };
    };
    const docs: Doc[] = [
      fileDoc("go-hybrid", "go-hybrid-receipt.json", goPins, "receipt"),
      fileDoc("node-hybrid", "node-hybrid-receipt.json", nodePins, "receipt"),
      fileDoc("crit", "crit-content-type.json", goPins, "receipt"),
      fileDoc("one-point-zero", "hybrid-one-point-zero.json", goPins, "receipt"),
      fileDoc("signature-copy-ignored", "signature-copy-ignored.json", goPins, "receipt"),
    ];
    const vectorBytes = readFileSync(join(PQ_V1, "go-vector.json"));
    const vectorValue = readPresentedJson(vectorBytes) as { evidence: unknown };
    docs.push({ name: "go-vector", value: vectorValue.evidence, pins: goPins, role: "receipt" });
    const checkpointEnv = readPresentedJson(readFileSync(join(PQ_V1, "neg-checkpoint-claims.json"))) as {
      evidence: { checkpoint: { claims: { receiptCount: number } } };
    };
    const checkpoint = structuredClone(checkpointEnv.evidence);
    checkpoint.checkpoint.claims.receiptCount = 0;
    docs.push({ name: "checkpoint", value: checkpoint, pins: goPins, role: "checkpoint" });

    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const fffdPins = join(buildDir, "pq-a5-fffd-pins.json");
    writeFileSync(fffdPins, `${JSON.stringify({ ed25519SpkiPem: ed.publicKeyPem, mlDsa87SpkiPem: pq.publicKeyPem })}\n`);
    const fffd = signHybridReceipt(
      receiptClaims({ payer: "\uFFFD" }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    docs.push({ name: "fffd", value: fffd, pins: fffdPins, role: "receipt" });

    const cases: DiffCase[] = [];
    const add = (name: string, tree: J, doc: Doc, expect?: boolean, gap = ""): void => {
      const text = gap === "" ? emit(tree) : `\n${emit(tree, gap)}\n`;
      cases.push({
        name: `${name}-${doc.name}`,
        bytes: Buffer.from(text, "utf8"),
        pins: doc.pins,
        role: doc.role,
        expect,
      });
    };

    for (const doc of docs) {
      const base = fromValue(doc.value);
      const roleKey = doc.role;
      const claims = doc.role === "receipt" ? RECEIPT_CLAIMS : CHECKPOINT_CLAIMS;
      add("identity", base, doc, true);
      if (doc.rawBytes !== undefined) {
        cases.push({
          name: `identity-raw-${doc.name}`,
          bytes: doc.rawBytes,
          pins: doc.pins,
          role: doc.role,
          expect: true,
        });
      }

      const encoding = clone(base);
      appendAt(encoding, [roleKey], "Encoding", str("json"));
      add("case-Encoding-extra", encoding, doc, true);

      const pemObj = clone(base);
      setAt(pemObj, [roleKey, "publicKeyPem"], obj());
      add("type-unsigned-publicKeyPem", pemObj, doc, true);

      const pemLone = clone(base);
      setAt(pemLone, [roleKey, "publicKeyPem"], str("\uD800"));
      add("surrogate-lone-publicKeyPem", pemLone, doc, true);

      for (const key of ["encoding", "coseHex", "signature", "publicKeyPem"]) {
        if (doc.role === "checkpoint" && key === "signature") continue;
        const renamed = clone(base);
        const flipped = key[0]!.toUpperCase() + key.slice(1);
        renameAt(renamed, [roleKey], key, flipped);
        // The carried key and the outer signature copy are unsigned surfaces
        // (core-06): renaming them away does not refuse the receipt.
        const keep =
          key === "publicKeyPem" || key === "signature" || (key === "encoding" && doc.role === "checkpoint");
        add(`case-${key}-rename`, renamed, doc, keep ? true : false);
      }
      for (const key of ["hybrid", "pqCoseHex", roleKey]) {
        const renamed = clone(base);
        renameAt(renamed, [], key, key[0]!.toUpperCase() + key.slice(1));
        add(`case-${key}-rename`, renamed, doc, false);
      }

      const encKeep = clone(base);
      appendAt(encKeep, [roleKey], "encoding", str("cose"));
      add("repeat-name-encoding-cose", encKeep, doc, true);
      const encDrop = clone(base);
      appendAt(encDrop, [roleKey], "encoding", str("json"));
      // `encoding` is not read on a checkpoint (core-06, Changes since -05).
      add("repeat-name-encoding-json", encDrop, doc, doc.role === "checkpoint");

      if (doc.role === "receipt") {
        const amount = walk(base, [roleKey, "claims", "amount"]);
        if (amount.t === "str") {
          const same = clone(base);
          appendAt(same, [roleKey, "claims"], "amount", str(amount.v));
          add("repeat-name-amount-same", same, doc, true);
          const other = clone(base);
          appendAt(other, [roleKey, "claims"], "amount", str("999"));
          add("repeat-name-amount-other", other, doc, false);
        }
      }

      const hybridLast = clone(base);
      setAt(hybridLast, ["hybrid"], num("2"));
      appendAt(hybridLast, [], "hybrid", num("1"));
      add("repeat-name-hybrid-last-1", hybridLast, doc, true);
      const hybridFirst = clone(base);
      appendAt(hybridFirst, [], "hybrid", num("2"));
      add("repeat-name-hybrid-last-2", hybridFirst, doc, false);

      const stamp = doc.role === "receipt" ? walk(base, [roleKey, "claims", "timestampMs"]) : undefined;
      if (stamp?.t === "num" && /^-?\d+$/.test(stamp.raw)) {
        const dotted = clone(base);
        setAt(dotted, [roleKey, "claims", "timestampMs"], num(`${stamp.raw}.0`));
        add("num-dot-timestampMs", dotted, doc, true);
        const exp = clone(base);
        setAt(exp, [roleKey, "claims", "timestampMs"], num(`${stamp.raw}e0`));
        add("num-exp-timestampMs", exp, doc, true);
      }
      if (doc.role === "receipt") {
        for (const [name, raw, expect] of [
          ["num-negzero-timestampMs", "-0", false],
          ["num-large-timestampMs", "1e309", false],
          ["num-large-timestampMs-400", "1e400", false],
          ["num-large-timestampMs-tiny", "1e-400", false],
        ] as const) {
          const tree = clone(base);
          setAt(tree, [roleKey, "claims", "timestampMs"], num(raw));
          add(name, tree, doc, expect);
        }
      }
      if (doc.role === "checkpoint") {
        for (const [name, raw, expect] of [
          ["num-negzero-receiptCount", "-0", true],
          ["num-dot-receiptCount", "0.0", true],
          ["num-exp-receiptCount", "0e0", true],
          ["num-large-receiptCount-tiny", "1e-400", true],
          ["num-large-receiptCount", "1e309", false],
          ["num-negzero-epoch", "-0", false],
        ] as const) {
          const tree = clone(base);
          const field = name.includes("epoch") ? "epoch" : "receiptCount";
          setAt(tree, [roleKey, "claims", field], num(raw));
          add(name, tree, doc, expect);
        }
        const sig = clone(base);
        appendAt(sig, [roleKey], "signature", obj());
        add("type-unsigned-signature", sig, doc, true);
      }

      for (const [name, raw, expect] of [
        ["num-dot-hybrid", "1.0", true],
        ["num-exp-hybrid", "1e0", true],
        ["num-negzero-hybrid", "-0", false],
        ["num-large-hybrid", "1e309", false],
      ] as const) {
        const tree = clone(base);
        setAt(tree, ["hybrid"], num(raw));
        add(name, tree, doc, expect);
      }

      if (doc.role === "receipt") {
        const lone = clone(base);
        setAt(lone, [roleKey, "claims", "payer"], str("\uD800"));
        add("surrogate-lone-payer", lone, doc, false);
        const reversed = clone(base);
        setAt(reversed, [roleKey, "claims", "payer"], str("\uDC00\uD800"));
        add("surrogate-reversed-payer", reversed, doc, false);
      }

      const wrong: J[] = [obj(), { t: "arr", v: [] }, { t: "null" }, num("1"), str("x"), { t: "bool", v: false }];
      for (const key of claims) {
        const original = walk(base, [roleKey, "claims", key]);
        for (const value of wrong) {
          if (emit(original) === emit(value)) continue;
          const tree = clone(base);
          setAt(tree, [roleKey, "claims", key], value);
          add(`type-signed-${key}-${value.t}`, tree, doc);
          break;
        }
      }
      for (const key of ["signature", "encoding", "coseHex"]) {
        if (doc.role === "checkpoint" && key === "signature") continue;
        const tree = clone(base);
        setAt(tree, [roleKey, key], obj());
        // A wrong type on the signature copy is still only an unsigned surface.
        // `encoding` is not read on a checkpoint (core-06, Changes since -05).
        add(`type-unsigned-${key}`, tree, doc, key === "signature" || (key === "encoding" && doc.role === "checkpoint"));
      }

      for (const key of ["hybrid", roleKey, "pqCoseHex"]) {
        const tree = clone(base);
        deleteAt(tree, [key]);
        add(`delete-wrapper-${key}`, tree, doc, false);
      }
      const extra = clone(base);
      appendAt(extra, [], "extra", { t: "bool", v: true });
      add("add-wrapper-extra", extra, doc, false);
      const nested = clone(base);
      appendAt(nested, [], "evidence", obj());
      add("nested-evidence", nested, doc, false);
      add("whitespace", base, doc, true, " ");
      add("reorder", reverseAll(base), doc, true);
    }

    const outer = fromValue(readPresentedJson(readFileSync(join(PQ_V1, "neg-outer-evidence.json"))));
    deleteAt(outer, ["hybrid"]);
    cases.push({
      name: "delete-wrapper-outer-hybrid",
      bytes: Buffer.from(emit(outer), "utf8"),
      pins: goPins,
      role: "receipt",
      expect: false,
    });

    const rand = mulberry32(SEED);
    const receipts = docs.filter((doc) => doc.role === "receipt");
    const seedWrong: J[] = [obj(), { t: "arr", v: [] }, { t: "null" }, num("0"), str("nope"), { t: "bool", v: true }];
    for (let i = 0; i < 200; i += 1) {
      const doc = receipts[Math.floor(rand() * receipts.length)]!;
      const key = RECEIPT_CLAIMS[Math.floor(rand() * RECEIPT_CLAIMS.length)]!;
      const value = seedWrong[Math.floor(rand() * seedWrong.length)]!;
      const tree = fromValue(doc.value);
      setAt(tree, ["receipt", "claims", key], value);
      cases.push({
        name: `seed-${i}-type-signed-${key}`,
        bytes: Buffer.from(emit(tree), "utf8"),
        pins: doc.pins,
        role: "receipt",
      });
    }

    const goPinsJson = readPresentedJson(readFileSync(goPins)) as PinFile;
    const barePath = join(buildDir, "pq-a5-spki-bare.json");
    const leadPath = join(buildDir, "pq-a5-spki-lead.json");
    writeFileSync(
      barePath,
      `${JSON.stringify({ ed25519SpkiPem: pemBody(goPinsJson.ed25519SpkiPem), mlDsa87SpkiPem: pemBody(goPinsJson.mlDsa87SpkiPem) })}\n`,
    );
    writeFileSync(
      leadPath,
      `${JSON.stringify({ ed25519SpkiPem: `# test\n${goPinsJson.ed25519SpkiPem}`, mlDsa87SpkiPem: goPinsJson.mlDsa87SpkiPem })}\n`,
    );
    const goRaw = readFileSync(join(PQ_V1, "go-hybrid-receipt.json"));
    cases.push({ name: "spki-bare-base64", bytes: goRaw, pins: barePath, role: "receipt", expect: true });
    cases.push({ name: "spki-leading-text", bytes: goRaw, pins: leadPath, role: "receipt", expect: false });

    addByteCases(cases, docs, goPins, goPinsJson, vectorBytes);

    const distinct = distinctPresented(cases);
    console.log(`pq json differential inputs: ${distinct.length}`);
    assert.ok(distinct.length >= 500, `distinct inputs ${distinct.length}`);
    for (const tag of TAGS) {
      assert.equal(cases.some((item) => item.name.includes(tag)), true, tag);
    }

    const policies = new Map<string, HybridPolicy | null>();
    const policyFor = (pinsPath: string): HybridPolicy | null => {
      const cached = policies.get(pinsPath);
      if (cached !== undefined) return cached;
      let pins: PinFile;
      try {
        const parsed = readPresentedJson(readFileSync(pinsPath));
        if (
          parsed === null ||
          typeof parsed !== "object" ||
          Array.isArray(parsed) ||
          typeof (parsed as PinFile).ed25519SpkiPem !== "string" ||
          typeof (parsed as PinFile).mlDsa87SpkiPem !== "string"
        ) {
          policies.set(pinsPath, null);
          return null;
        }
        pins = parsed as PinFile;
      } catch {
        policies.set(pinsPath, null);
        return null;
      }
      const created = createHybridPolicy({
        mode: "hybrid",
        issuerId: "pq-json",
        receiptPairs: [{ ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem }],
        checkpointPairs: [{ ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem }],
      });
      const policy = created.ok ? created.policy : null;
      policies.set(pinsPath, policy);
      return policy;
    };

    const bad: string[] = [];
    for (const item of distinct) {
      let ts = false;
      try {
        const policy = policyFor(item.pins);
        if (policy !== null) {
          const evidence = readPresentedJson(item.bytes);
          const result = item.role === "checkpoint" ? verifyHybridCheckpoint(evidence, policy) : verifyHybridReceipt(evidence, policy);
          ts = result.ok;
        }
      } catch {
        ts = false;
      }
      writeFileSync(casePath, item.bytes);
      const ran = spawnSync(bin, ["verify", "-receipt", casePath, "-pins", item.pins, "-role", item.role], {
        encoding: "utf8",
        env: goEnv,
        timeout: 30_000,
      });
      const go = ran.status === 0;
      const goErr = (ran.stderr || ran.stdout || ran.error?.message || "").trim();
      if (go !== ts || (item.expect !== undefined && go !== item.expect)) {
        const line = `${item.name}: go=${go} ts=${ts}${item.expect === undefined ? "" : ` expect=${item.expect}`} goErr=${goErr}`;
        bad.push(line);
        console.error(line);
      }
    }
    console.error(`pq json differential disagreements: ${bad.length}`);
    assert.equal(bad.length, 0, `${bad.length} disagreements\n${bad.slice(0, 40).join("\n")}`);

    const vectorPath = join(PQ_V1, "go-vector.json");
    const bareVector = spawnSync(bin, ["verify", "-receipt", vectorPath, "-pins", goPins, "-role", "receipt"], {
      encoding: "utf8",
      env: goEnv,
      timeout: 30_000,
    });
    assert.notEqual(bareVector.status, 0, bareVector.stdout);
    const flagged = spawnSync(bin, ["verify", "-vector", "-receipt", vectorPath, "-pins", goPins, "-role", "receipt"], {
      encoding: "utf8",
      env: goEnv,
      timeout: 30_000,
    });
    assert.equal(flagged.status, 0, flagged.stderr);
    const longFlag = spawnSync(
      bin,
      ["verify", "-vector", "-receipt", join(PQ_V1, "neg-pq-hex-too-long.json"), "-pins", goPins, "-role", "receipt"],
      { encoding: "utf8", env: goEnv, timeout: 30_000 },
    );
    assert.notEqual(longFlag.status, 0);
    assert.match(`${longFlag.stderr}\n${longFlag.stdout}`, /pq-hex-too-long/);
    const nodeOk = spawnSync(
      bin,
      ["verify", "-receipt", join(PQ_V1, "node-hybrid-receipt.json"), "-pins", nodePins, "-role", "receipt"],
      { encoding: "utf8", env: goEnv, timeout: 30_000 },
    );
    assert.equal(nodeOk.status, 0, nodeOk.stderr);
  });
});
