/**
 * One presented file, two readers. Each case is raw bytes. TypeScript admits
 * them with readPresentedJson (fatal UTF-8, size, depth) and then the hybrid
 * verifier. Go is built here and sees the same bytes. The assertion is accept
 * or refuse, not the refusal string.
 */
import assert from "node:assert/strict";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { CTY_KBT, createHybridPolicy, pemPqSigner, pemSigner, signPqCoseSign1, verifyPqHalf, type HybridPolicy } from "@cedulon/cose";
import { verifyHybridCheckpoint } from "@cedulon/checkpoint";
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
import {
  PRESENTED_JSON_MAX_BYTES,
  PRESENTED_JSON_MAX_DEPTH,
  readPresentedJson,
} from "../packages/cose/src/presented-json.ts";
import { requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import { PQ_V1, ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime, type PinFile } from "./pq-fixtures.ts";
import { tempDir } from "./helpers/temp-dir.ts";
import {
  PQ_V2,
  V2_ARGUMENTS,
  V2_PINS,
  VectorFileError,
  checkExpected,
  checkGoResult,
  compareRegenerated,
  formatVectorJson,
  hybridPinOf,
  listTree,
  readPinFile,
  readVectorFile,
  recordInventoryProblems,
  sealedRegenerationGaps,
  signerKeys,
  V2_NODE_RECORDS,
  v2Place,
} from "./pq-v2-vectors.ts";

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

type GoTool = { bin: string; env: NodeJS.ProcessEnv };
let goBuilt: GoTool | undefined;

/**
 * The Go tool, built once per run. Without Go the caller skips; where
 * CEDULON_REQUIRE_PQ=1 (the pq job) a missing Go fails instead, so the job
 * cannot pass by skipping the Go half.
 */
function goTool(t: TestContext): GoTool | null {
  const looked = spawnSync("go", ["version"], { encoding: "utf8" });
  if (looked.error && (looked.error as NodeJS.ErrnoException).code === "ENOENT") {
    if (process.env.CEDULON_REQUIRE_PQ === "1") assert.fail("Go is not installed, and CEDULON_REQUIRE_PQ=1 requires the Go half");
    t.skip("Go is not installed");
    return null;
  }
  assert.equal(looked.status, 0, looked.stderr || looked.error?.message);
  if (goBuilt !== undefined) return goBuilt;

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
  goBuilt = { bin, env: goEnv };
  return goBuilt;
}

describe("presented JSON agrees", () => {
  it("Go and TypeScript give the same answer on each byte input", { timeout: 900_000 }, (t) => {
    // The inputs include keys generated here, so the runtime must have
    // ML-DSA-87. Without it this returns like the other positive PQ tests,
    // and fails instead where CEDULON_REQUIRE_PQ=1 (the pq job).
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const { bin, env: goEnv } = tool;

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

describe("the pq job requires Go", () => {
  it("fails the differential test where CEDULON_REQUIRE_PQ=1 and Go is not installed, and skips it otherwise", (t) => {
    if (!requirePositiveRuntime()) return;
    const noGo = tempDir(t, "cedulon-no-go-");
    const run = (require: boolean) => {
      const env: NodeJS.ProcessEnv = { ...process.env, PATH: noGo };
      delete env.Path;
      // A run inside this test's runner would not run the file.
      delete env.NODE_TEST_CONTEXT;
      if (require) env.CEDULON_REQUIRE_PQ = "1";
      else delete env.CEDULON_REQUIRE_PQ;
      return spawnSync(
        process.execPath,
        [
          "--experimental-strip-types",
          "--test",
          "--test-reporter=tap",
          "--test-name-pattern=Go and TypeScript give the same answer on each byte input",
          join(root, "tests", "pq-json-differential.test.ts"),
        ],
        { env, encoding: "utf8", timeout: 300_000 },
      );
    };
    const required = run(true);
    assert.notEqual(required.status, 0, required.stdout);
    assert.match(required.stdout, /Go is not installed, and CEDULON_REQUIRE_PQ=1 requires the Go half/);
    const optional = run(false);
    assert.equal(optional.status, 0, optional.stdout);
    assert.match(optional.stdout, /# SKIP Go is not installed/);
  });
});

/**
 * The Go subcommand per v2 record: `verify -record` for a single record,
 * `dispute` for a dispute chain, `sealed` for a sealed case. A row stays
 * pending until its subcommand exists; a file of a pending row fails. All
 * thirteen rows are bound.
 */
const verifyRecord = (record: string) => (file: string, pins: string) => ["verify", "-record", record, "-receipt", file, "-pins", pins];
const GO_BOUND: Readonly<Record<string, (file: string, pins: string) => string[]>> = Object.freeze({
  "erasure-record": verifyRecord("erasure-record"),
  "disclosure-record": verifyRecord("disclosure-record"),
  "dispute-opening": verifyRecord("dispute-opening"),
  "recipient-retention": verifyRecord("recipient-retention"),
  manifest: verifyRecord("manifest"),
  "decision-record": verifyRecord("decision-record"),
  "rail-extract": verifyRecord("rail-extract"),
  "effect-extract": verifyRecord("effect-extract"),
  inclusion: verifyRecord("inclusion"),
  countersign: verifyRecord("countersign"),
  "blinded-holder": verifyRecord("blinded-holder"),
  dispute: (file, pins) => ["dispute", "-case", file, "-pins", pins],
  sealed: (file, pins) => ["sealed", "-case", file, "-pins", pins],
});
const GO_SUBCOMMANDS: Readonly<Record<string, ((file: string, pins: string) => string[]) | "pending">> = Object.freeze(
  Object.fromEntries(V2_ARGUMENTS.map((row) => [row.record, Object.hasOwn(GO_BOUND, row.record) ? GO_BOUND[row.record]! : ("pending" as const)])),
);

describe("v2 differential", () => {
  it("names a Go subcommand row for every record of the argument table", () => {
    assert.deepEqual(Object.keys(GO_SUBCOMMANDS), V2_ARGUMENTS.map((row) => row.record));
  });

  it("binds all thirteen records with files; none stays pending", () => {
    const bound = Object.entries(GO_SUBCOMMANDS).filter(([, row]) => row !== "pending").map(([record]) => record);
    assert.equal(bound.length, 13);
    assert.deepEqual(bound, [
      "erasure-record",
      "disclosure-record",
      "dispute-opening",
      "recipient-retention",
      "rail-extract",
      "effect-extract",
      "manifest",
      "decision-record",
      "inclusion",
      "countersign",
      "blinded-holder",
      "dispute",
      "sealed",
    ]);
    assert.deepEqual(Object.entries(GO_SUBCOMMANDS).filter(([, row]) => row === "pending").map(([record]) => record), []);
    const dispute = GO_SUBCOMMANDS.dispute;
    assert.ok(dispute !== undefined && dispute !== "pending");
    assert.deepEqual(dispute("f.json", "pins"), ["dispute", "-case", "f.json", "-pins", "pins"]);
    for (const record of ["dispute-opening", "recipient-retention", "rail-extract", "effect-extract", "manifest", "decision-record", "inclusion", "countersign", "blinded-holder"]) {
      const bound = GO_SUBCOMMANDS[record];
      assert.ok(bound !== undefined && bound !== "pending", record);
      assert.deepEqual(bound("f.json", "pins"), ["verify", "-record", record, "-receipt", "f.json", "-pins", "pins"]);
    }
    const row = GO_SUBCOMMANDS["disclosure-record"];
    assert.ok(row !== undefined && row !== "pending");
    assert.deepEqual(row("f.json", "pins"), ["verify", "-record", "disclosure-record", "-receipt", "f.json", "-pins", "pins"]);
    const sealed = GO_SUBCOMMANDS.sealed;
    assert.ok(sealed !== undefined && sealed !== "pending");
    assert.deepEqual(sealed("f.json", "pins"), ["sealed", "-case", "f.json", "-pins", "pins"]);
  });

  it("fails a Go result whose verdict or code differs from the file's expected, or whose exit status does not match its verdict", () => {
    const read = (rel: string) => readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
    const refused = read("erasure-record/neg-claims.json");
    const accepted = read("disclosure-record/neg-claims.json");
    const go = (status: number, stdout: string) => ({ status, stdout, stderr: "" });
    const fails = (run: () => void, what: string) => assert.throws(run, VectorFileError, what);
    fails(() => checkGoResult(refused, go(0, '{"verdict":"accepted"}\n')), "accepted for a refused file");
    fails(() => checkGoResult(refused, go(1, '{"code":"pq-suite-mismatch","verdict":"refused"}\n')), "another refusal code");
    fails(() => checkGoResult(refused, go(1, '{"verdict":"refused"}\n')), "a refusal without its code");
    fails(() => checkGoResult(refused, go(0, '{"code":"erasure-shape","verdict":"refused"}\n')), "a refusal with exit status 0");
    fails(() => checkGoResult(refused, go(1, "")), "no verdict on stdout");
    fails(() => checkGoResult(refused, go(1, '{"code":"erasure-shape","detail":"claims","verdict":"refused"}\n')), "a member the form does not name");
    fails(() => checkGoResult(accepted, go(1, '{"code":"dispute-shape","verdict":"refused"}\n')), "refused for an accepted file");
    fails(() => checkGoResult(accepted, go(1, '{"verdict":"accepted"}\n')), "acceptance with exit status 1");
    checkGoResult(refused, go(1, '{"code":"erasure-shape","verdict":"refused"}\n'));
    checkGoResult(accepted, go(0, '{"verdict":"accepted"}\n'));
    const opened = read("sealed/positive.json");
    const kid = read("sealed/neg-kid.json");
    const plaintexts = (opened.expected as { plaintexts: unknown }).plaintexts;
    const openedOut = `${JSON.stringify({ plaintexts, verdict: "opened" })}\n`;
    checkGoResult(opened, go(0, openedOut));
    checkGoResult(kid, go(1, '{"code":"disclosure-kid","verdict":"refused"}\n'));
    fails(() => checkGoResult(opened, go(0, `${JSON.stringify({ plaintexts, receipts: [], verdict: "opened" })}\n`)), "a receipts member");
    fails(() => checkGoResult(opened, go(1, openedOut)), "opened with exit status 1");
    fails(() => checkGoResult(kid, go(0, '{"code":"disclosure-kid","verdict":"refused"}\n')), "a refusal with exit status 0");
  });

  it("compares a Go dispute report whole: ok, guarantee, refused present exactly when stated, the ordered codes, and the exit status of ok", () => {
    const read = (rel: string) => readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
    const go = (status: number, report: unknown) => ({ status, stdout: `${JSON.stringify(report)}\n`, stderr: "" });
    const fails = (run: () => void, what: string) => assert.throws(run, VectorFileError, what);
    const positive = read("dispute/positive.json");
    const unstated = read("dispute/no-retention.json");
    const refused = read("dispute/neg-recipient.json");
    const exceeded = read("dispute/claims-exceed.json");
    const accepted = { findings: [], guarantee: "unconditional", ok: true, warnings: [] };
    const warned = { findings: [], guarantee: "conditional", ok: true, warnings: ["recipient-retention-unstated"] };
    const notParty = { findings: [], guarantee: "conditional", ok: false, refused: "recipient-not-party", warnings: [] };
    const finding = { findings: ["recipient-claims-exceed-check"], guarantee: "unconditional", ok: false, warnings: [] };
    checkGoResult(positive, go(0, accepted));
    checkGoResult(unstated, go(0, warned));
    checkGoResult(refused, go(1, notParty));
    checkGoResult(exceeded, go(1, finding));
    fails(() => checkGoResult(positive, go(0, { ...accepted, guarantee: "conditional" })), "another guarantee");
    fails(() => checkGoResult(positive, go(0, { ...accepted, ok: false })), "another ok");
    fails(() => checkGoResult(unstated, go(0, { ...warned, warnings: [] })), "the warning dropped");
    fails(() => checkGoResult(unstated, go(0, { ...accepted, guarantee: "conditional" })), "a conditional report without its warning");
    fails(() => checkGoResult(refused, go(1, { ...notParty, refused: "opening-unverified" })), "another refusal code");
    fails(() => checkGoResult(refused, go(1, { ...notParty, refused: undefined })), "the refusal dropped");
    fails(() => checkGoResult(exceeded, go(1, { ...finding, refused: "retention-claim-undisclosed", guarantee: "conditional", findings: [] })), "the finding turned into a refusal");
    fails(() => checkGoResult(exceeded, go(1, { ...finding, refused: "retention-claim-undisclosed" })), "a refused member beside the finding");
    fails(() => checkGoResult(exceeded, go(1, { ...finding, findings: ["recipient-claims-exceed-check", "recipient-claims-exceed-check"] })), "another finding list");
    fails(() => checkGoResult(exceeded, go(0, finding)), "a finding-only report with exit status 0");
    fails(() => checkGoResult(positive, go(1, accepted)), "an accepted report with exit status 1");
    fails(() => checkGoResult(refused, go(0, notParty)), "a refused report with exit status 0");
    fails(() => checkGoResult(positive, go(0, { ...accepted, detail: "" })), "a member the form does not name");
    fails(() => checkGoResult(positive, { status: 0, stdout: "", stderr: "" }), "no report on stdout");
  });

  it("walks v2 recursively: every file has a place in the layout, and each vector file's expected equals the TypeScript reference", async () => {
    // A missing record directory or a missing required file fails here, before any file is verified.
    assert.deepEqual(recordInventoryProblems(PQ_V2), []);
    let vectors = 0;
    for (const rel of listTree(PQ_V2)) {
      const place = v2Place(rel);
      assert.notEqual(place, null, `${rel} has no place in the v2 layout`);
      if (place !== "vector") continue;
      if (!requirePositiveRuntime()) return;
      const file = readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
      if (file.record === "sealed" && !requirePositiveHpkeRuntime()) continue;
      await checkExpected(file);
      vectors += 1;
    }
    console.log(`pq v2 vector files checked in TypeScript: ${vectors}`);
  });

  it("each v2 vector file gives its expected through its record's Go subcommand", (t) => {
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    assert.deepEqual(recordInventoryProblems(PQ_V2), []);
    let vectors = 0;
    for (const rel of listTree(PQ_V2)) {
      if (v2Place(rel) !== "vector") continue;
      const file = readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
      const row = GO_SUBCOMMANDS[file.record];
      if (row === undefined || row === "pending") assert.fail(`${rel}: no Go subcommand for ${file.record} yet`);
      const ran: SpawnSyncReturns<string> = spawnSync(tool.bin, row(join(PQ_V2, ...rel.split("/")), join(PQ_V2, "pins")), { encoding: "utf8", env: tool.env, timeout: 60_000 });
      assert.equal(ran.error, undefined, `${rel}: ${ran.error?.message}`);
      checkGoResult(file, ran);
      vectors += 1;
    }
    console.log(`pq v2 vector files checked in Go: ${vectors}`);
  });

  it("verify -record: -role checkpoint, -vector, an unknown record, a file of another record, and a missing pins directory are usage errors", (t) => {
    const tool = goTool(t);
    if (tool === null) return;
    const file = join(PQ_V2, "erasure-record", "positive.json");
    const pins = join(PQ_V2, "pins");
    for (const args of [
      ["verify", "-record", "erasure-record", "-role", "checkpoint", "-receipt", file, "-pins", pins],
      ["verify", "-record", "erasure-record", "-vector", "-receipt", file, "-pins", pins],
      ["verify", "-record", "checkpoint", "-receipt", file, "-pins", pins],
      ["verify", "-record", "no-such-record", "-receipt", file, "-pins", pins],
      ["verify", "-record", "sealed", "-receipt", file, "-pins", pins],
      ["verify", "-record", "dispute", "-receipt", join(PQ_V2, "dispute", "positive.json"), "-pins", pins],
      ["verify", "-record", "disclosure-record", "-receipt", file, "-pins", pins],
      ["verify", "-record", "erasure-record", "-receipt", file],
      ["verify", "-record", "erasure-record", "-receipt", file, "-pins", join(PQ_V2, "no-such-pins")],
    ]) {
      const ran = runGo(tool, args);
      assert.equal(ran.status, 2, `${args.join(" ")}: ${ran.stdout}${ran.stderr}`);
      assert.equal(ran.stdout, "", args.join(" "));
    }
    const accepted = runGo(tool, ["verify", "-record", "erasure-record", "-role", "receipt", "-receipt", file, "-pins", pins]);
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.equal(accepted.stdout, '{"verdict":"accepted"}\n');
    const refused = runGo(tool, ["verify", "-record", "erasure-record", "-receipt", join(PQ_V2, "erasure-record", "neg-unpinned-pair.json"), "-pins", pins]);
    assert.equal(refused.status, 1, refused.stderr);
    assert.equal(refused.stdout, '{"code":"unpinned-signer","verdict":"refused"}\n');
    assert.match(refused.stderr, /^pq-interop: unpinned-signer: /);
  });
});

function runGo(tool: GoTool, args: string[]): SpawnSyncReturns<string> {
  return spawnSync(tool.bin, args, { encoding: "utf8", env: tool.env, timeout: 120_000 });
}

/**
 * disclosure-record/positive.json with its presented `createdMs` moved by
 * `delta` and `expected` set to the refusal the reference gives. The signed
 * payload and both signatures are those of the positive file, so only the
 * comparison of the named presented members can refuse it. The input exists
 * only in the tests; the v2 inventory does not change.
 */
function disclosureCreatedMsMoved(delta: number): { readonly name: string; readonly bytes: Buffer } {
  const doc = JSON.parse(readFileSync(join(PQ_V2, "disclosure-record", "positive.json"), "utf8"));
  const claims = doc.input.evidence.record.receipt.claims;
  assert.equal(typeof claims.createdMs, "number");
  claims.createdMs += delta;
  doc.expected = { verdict: "refused", code: "pq-suite-mismatch" };
  const name = `disclosure-record/created-ms-${delta > 0 ? "plus" : "minus"}-${Math.abs(delta)}.json`;
  return { name, bytes: Buffer.from(formatVectorJson(doc)) };
}

/**
 * Dispute chains a caller could pass, each derived from dispute/positive.json
 * with the report stated here. The trust comes from the caller: without
 * recipientPolicy, or with one that pins another pair, the statement is
 * retention-signature; without a statement, recipientPolicy is not needed. A
 * record or statement whose two halves come from two pinned signers is
 * refused.
 * They live only in the tests; the v2 inventory does not change.
 */
/** The record of a committed neg-mixed-pair.json: the Ed25519 half by the record's signer, the ML-DSA-87 half by `other`. */
function mixedPair(record: string, member: string): unknown {
  return JSON.parse(readFileSync(join(PQ_V2, record, "neg-mixed-pair.json"), "utf8")).input.evidence[member];
}

function disputeEdgeCases(): { readonly name: string; readonly bytes: Buffer }[] {
  const refused = (code: string) => ({ ok: false, guarantee: "conditional", refused: code, findings: [], warnings: [] });
  const derived = (name: string, expected: unknown, change: (doc: Record<string, any>) => void) => {
    const doc = JSON.parse(readFileSync(join(PQ_V2, "dispute", "positive.json"), "utf8"));
    change(doc);
    doc.expected = expected;
    return { name: `dispute/${name}.json`, bytes: Buffer.from(formatVectorJson(doc)) };
  };
  return [
    derived("no-recipient-policy", refused("retention-signature"), (doc) => {
      delete doc.input.caller.recipientPolicy;
    }),
    derived("recipient-policy-other", refused("retention-signature"), (doc) => {
      doc.input.caller.recipientPolicy = { issuerId: doc.input.caller.recipientPolicy.issuerId, pins: ["other"] };
    }),
    derived("no-retention-no-recipient-policy", { ok: true, guarantee: "conditional", findings: [], warnings: ["recipient-retention-unstated"] }, (doc) => {
      delete doc.input.evidence.retention;
      delete doc.input.caller.recipientPolicy;
    }),
    // Both halves are compared with one pinned pair: an Ed25519 half of the pinned signer and an ML-DSA-87 half of
    // another pinned signer are not that pair, for the record and for the statement.
    derived("record-mixed-pair", refused("issuer-key-mismatch"), (doc) => {
      doc.input.evidence.disclosure = mixedPair("disclosure-record", "record");
      doc.input.caller.policy = { issuerId: doc.input.caller.policy.issuerId, pins: ["issuer", "other"] };
    }),
    derived("retention-mixed-pair", refused("retention-signature"), (doc) => {
      doc.input.evidence.retention = mixedPair("recipient-retention", "statement");
      doc.input.caller.recipientPolicy = { issuerId: doc.input.caller.recipientPolicy.issuerId, pins: ["recipient", "other"] };
    }),
  ];
}

describe("dispute: the Go subcommand", () => {
  it("TypeScript gives each derived chain its stated report", async () => {
    if (!requirePositiveRuntime()) return;
    for (const input of disputeEdgeCases()) await checkExpected(readVectorFile(input.bytes, input.name));
  });

  it("Go dispute gives each derived chain the same report", (t) => {
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const dir = tempDir(t, "cedulon-v2-dispute-edge-");
    for (const input of disputeEdgeCases()) {
      const path = join(dir, input.name.replace("/", "-"));
      writeFileSync(path, input.bytes);
      checkGoResult(readVectorFile(input.bytes, input.name), runGo(tool, ["dispute", "-case", path, "-pins", join(PQ_V2, "pins")]));
    }
  });

  it("exits 0 for an ok report, 1 for a refusal and for a finding-only report, and 2 with nothing on stdout for a usage error", (t) => {
    const tool = goTool(t);
    if (tool === null) return;
    const pins = join(PQ_V2, "pins");
    const at = (name: string) => join(PQ_V2, "dispute", name);
    const accepted = runGo(tool, ["dispute", "-case", at("positive.json"), "-pins", pins]);
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.equal(accepted.stdout, '{"findings":[],"guarantee":"unconditional","ok":true,"warnings":[]}\n');
    assert.equal(accepted.stderr, "");
    const refused = runGo(tool, ["dispute", "-case", at("neg-retention-signer.json"), "-pins", pins]);
    assert.equal(refused.status, 1, refused.stderr);
    assert.equal(refused.stdout, '{"findings":[],"guarantee":"conditional","ok":false,"refused":"retention-signature","warnings":[]}\n');
    assert.equal(refused.stderr, "pq-interop: issuer-key-mismatch kid\n");
    const exceeded = runGo(tool, ["dispute", "-case", at("claims-exceed.json"), "-pins", pins]);
    assert.equal(exceeded.status, 1, exceeded.stderr);
    assert.equal(exceeded.stdout, '{"findings":["recipient-claims-exceed-check"],"guarantee":"unconditional","ok":false,"warnings":[]}\n');
    assert.equal(exceeded.stderr, "pq-interop: claims payer\n");
    for (const args of [
      ["dispute", "-case", at("positive.json")],
      ["dispute", "-pins", pins],
      ["dispute", "-case", at("positive.json"), "-pins", pins, "extra"],
      ["dispute", "-case", join(PQ_V2, "dispute-opening", "positive.json"), "-pins", pins],
      ["dispute", "-case", at("positive.json"), "-pins", join(PQ_V2, "no-such-pins")],
      ["dispute", "-case", at("no-such-file.json"), "-pins", pins],
    ]) {
      const ran = runGo(tool, args);
      assert.equal(ran.status, 2, `${args.join(" ")}: ${ran.stdout}${ran.stderr}`);
      assert.equal(ran.stdout, "", args.join(" "));
    }
  });
});

describe("disclosure-record: the seven named presented claims are compared with the signed payload", () => {
  const read = (rel: string) => readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);
  const accepted = ["disclosure-record/positive.json", "disclosure-record/neg-claims.json"];
  const moved = [disclosureCreatedMsMoved(1), disclosureCreatedMsMoved(-1)];

  it("TypeScript refuses a presented createdMs one above or one below the signed value with pq-suite-mismatch, and accepts the positive and an extra unsigned member", async () => {
    if (!requirePositiveRuntime()) return;
    for (const rel of accepted) await checkExpected(read(rel));
    for (const input of moved) {
      const file = readVectorFile(input.bytes, input.name);
      assert.deepEqual(file.expected, { verdict: "refused", code: "pq-suite-mismatch" });
      await checkExpected(file);
    }
  });

  it("Go verify -record disclosure-record refuses the same two inputs with pq-suite-mismatch on the claims, and accepts the positive and an extra unsigned member", (t) => {
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const pins = join(PQ_V2, "pins");
    for (const rel of accepted) {
      checkGoResult(read(rel), runGo(tool, verifyRecord("disclosure-record")(join(PQ_V2, ...rel.split("/")), pins)));
    }
    const dir = tempDir(t, "cedulon-v2-created-ms-");
    for (const input of moved) {
      const path = join(dir, input.name.slice(input.name.indexOf("/") + 1));
      writeFileSync(path, input.bytes);
      const ran = runGo(tool, verifyRecord("disclosure-record")(path, pins));
      checkGoResult(readVectorFile(input.bytes, input.name), ran);
      assert.equal(ran.stderr, "pq-interop: pq-suite-mismatch: claims\n", input.name);
    }
  });
});

/**
 * Inputs a caller could pass to the four hybrid records of parts A1, A3 and
 * A5, each derived from a committed positive file with its expected stated
 * here. Both TypeScript and Go must give it. They live only in the tests; the
 * v2 inventory does not change.
 */
type DerivedInput = { readonly record: string; readonly name: string; readonly bytes: Buffer };

function derivedInput(record: string, name: string, expected: unknown, change: (doc: Record<string, any>, presented: Record<string, any>) => void): DerivedInput {
  const doc = JSON.parse(readFileSync(join(PQ_V2, record, "positive.json"), "utf8"));
  change(doc, doc.input.evidence[V2_NODE_RECORDS[record]!.evidence]);
  doc.expected = expected;
  return { record, name: `${record}/${name}.json`, bytes: Buffer.from(formatVectorJson(doc)) };
}

const otherPem = (): string => JSON.parse(readFileSync(join(PQ_V2, "pins", "other.json"), "utf8")).ed25519SpkiPem;
const hybridRecords = ["dispute-opening", "recipient-retention", "manifest", "decision-record"];

function hybridEdgeCases(): DerivedInput[] {
  const accepted = { verdict: "accepted" };
  const wrapperMembers = { verdict: "refused", code: "pq-suite-mismatch", detail: "wrapper-members" };
  return [
    // The pair comes from the caller's pins: a presented PEM of another key is not read.
    ...hybridRecords.map((record) =>
      derivedInput(record, "swapped-public-key-pem", accepted, (_, presented) => {
        presented.receipt.publicKeyPem = otherPem();
      }),
    ),
    // The classic opening and retention statement have no encoding member.
    ...["dispute-opening", "recipient-retention"].map((record) =>
      derivedInput(record, "classic-encoding", { verdict: "refused", code: "dispute-shape", detail: "" }, (_, presented) => {
        presented.receipt.encoding = "cose";
      }),
    ),
    derivedInput("manifest", "classic-claims", wrapperMembers, (_, presented) => {
      presented.receipt.claims = {};
    }),
    derivedInput("decision-record", "classic-signature", wrapperMembers, (_, presented) => {
      presented.receipt.signature = "";
    }),
    // The presented claims must be the signed ones: one millisecond either way is refused.
    ...[1, -1].map((delta) =>
      derivedInput("decision-record", `timestamp-${delta > 0 ? "plus" : "minus"}-1`, { verdict: "refused", code: "pq-suite-mismatch", detail: "claims" }, (_, presented) => {
        presented.receipt.claims.timestampMs += delta;
      }),
    ),
    // Roots are tried in the order issuer, payee: the issuer's pair pinned as the payee root verifies after the issuer root refuses the kid.
    derivedInput("dispute-opening", "issuer-pair-as-payee-root", accepted, (doc) => {
      doc.input.caller.roots = { issuer: { issuerId: "cedulon-pq-v2 issuer", pins: ["other"] }, payee: { issuerId: "cedulon-pq-v2 issuer", pins: ["issuer"] } };
    }),
    derivedInput("dispute-opening", "issuer-root-only", accepted, (doc) => {
      delete doc.input.caller.roots.payee;
    }),
    derivedInput("dispute-opening", "receipt-unheld", { verdict: "refused", code: "receipt-unheld", detail: "" }, (doc) => {
      doc.input.caller.heldReceiptHashes = doc.input.caller.heldReceiptHashes.slice(1);
    }),
    // The statement is bound to the disclosure record's classic octets, not to its wrapper.
    derivedInput("recipient-retention", "disclosure-pq-dropped", accepted, (doc) => {
      delete doc.input.evidence.disclosure.pqCoseHex;
    }),
    derivedInput("recipient-retention", "disclosure-of-another-record", { verdict: "refused", code: "retention-record-hash", detail: "" }, (doc) => {
      // The same claims, signed by the other pair: other classic octets.
      const other = JSON.parse(readFileSync(join(PQ_V2, "disclosure-record", "neg-unpinned-pair.json"), "utf8"));
      doc.input.evidence.disclosure = other.input.evidence.record;
    }),
  ];
}

describe("hybrid opening, retention, manifest and decision record: edge-case inputs", () => {
  it("TypeScript gives each derived input its stated result", async () => {
    if (!requirePositiveRuntime()) return;
    for (const input of hybridEdgeCases()) await checkExpected(readVectorFile(input.bytes, input.name));
  });

  it("Go verify -record gives each derived input the same verdict and code", (t) => {
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const dir = tempDir(t, "cedulon-v2-hybrid-edge-");
    for (const input of hybridEdgeCases()) {
      const path = join(dir, input.name.replace("/", "-"));
      writeFileSync(path, input.bytes);
      checkGoResult(readVectorFile(input.bytes, input.name), runGo(tool, verifyRecord(input.record)(path, join(PQ_V2, "pins"))));
    }
  });
});

/**
 * Inputs a caller could pass to the records of parts A2, A3 and A6, each
 * derived from a committed positive file with its expected stated here, in
 * TypeScript and Go. A named presented member the signed payload decides is
 * compared; a presented key is not read where the pair is the caller's.
 */
const refusedAs = (code: string, detail: string) => ({ verdict: "refused", code, detail });

function siblingEdgeCases(): DerivedInput[] {
  const accepted = { verdict: "accepted" };
  const classicRecord = refusedAs("classic-signature-bad", "classic-record");
  const wrapperMembers = refusedAs("pq-suite-mismatch", "wrapper-members");
  const holderPositive = JSON.parse(readFileSync(join(PQ_V2, "blinded-holder", "positive.json"), "utf8"));
  const holderClaims = JSON.parse(readFileSync(join(PQ_V2, "blinded-holder", "neg-claims.json"), "utf8"));
  const otherMl = signerKeys("other").ml;
  const kbt = Buffer.from(holderPositive.input.evidence.presentation.receipt.coseHex, "hex");
  const otherHolderHalf = Buffer.from(signPqCoseSign1(kbt, pemPqSigner(otherMl.privateKeyPem, otherMl.publicKeyPem), CTY_KBT)).toString("hex");
  return [
    // The payee's pair comes from the caller's pins, not from payeePublicKeyPem.
    derivedInput("countersign", "swapped-payee-key-pem", accepted, (_, presented) => {
      presented.payeePublicKeyPem = otherPem();
    }),
    // The countersignature binds the receipt's own COSE octets.
    derivedInput("countersign", "receipt-octets-changed", classicRecord, (_, presented) => {
      presented.coseHex = `${presented.coseHex.slice(0, -2)}${presented.coseHex.endsWith("00") ? "01" : "00"}`;
    }),
    derivedInput("countersign", "encoding-removed", classicRecord, (_, presented) => {
      delete presented.encoding;
    }),
    derivedInput("countersign", "payee-policy-member", wrapperMembers, (_, presented) => {
      presented.payeePolicy = {};
    }),
    derivedInput("countersign", "pq-half-null", refusedAs("pq-signature-bad", "pq-hex-type"), (_, presented) => {
      presented.counterPqCoseHex = null;
    }),
    // The presented index, tree head, alg and key must be the signed ones and the pinned one.
    derivedInput("inclusion", "index-plus-1", classicRecord, (_, presented) => {
      presented.index += 1;
    }),
    derivedInput("inclusion", "tree-head-of-another", classicRecord, (_, presented) => {
      presented.treeHead = presented.statementHash;
    }),
    derivedInput("inclusion", "swapped-witness-key-pem", classicRecord, (_, presented) => {
      presented.issuerPublicKeyPem = otherPem();
    }),
    derivedInput("inclusion", "alg-removed", classicRecord, (_, presented) => {
      delete presented.alg;
    }),
    derivedInput("inclusion", "witness-policy-member", wrapperMembers, (_, presented) => {
      presented.witnessPolicy = {};
    }),
    // The PQ half binds the carried key: its pair digest is over the anchored octets, which hold it.
    ...["rail-extract", "effect-extract"].flatMap((record) => [
      derivedInput(record, "swapped-public-key-pem", refusedAs("pq-suite-mismatch", "pair-digest"), (_, presented) => {
        presented.publicKeyPem = otherPem();
      }),
      derivedInput(record, "policy-member", wrapperMembers, (_, presented) => {
        presented.policy = {};
      }),
      derivedInput(record, "signature-not-text", refusedAs("classic-signature-bad", "classic-signature-type"), (_, presented) => {
        presented.signature = 1;
      }),
    ]),
    // The shape rule runs before the PQ half is opened.
    derivedInput("rail-extract", "window-reversed", refusedAs("pq-suite-mismatch", "malformed-extract-window"), (_, presented) => {
      presented.body.windowEndMs = presented.body.windowStartMs;
    }),
    derivedInput("effect-extract", "effect-outside-window", refusedAs("pq-suite-mismatch", "effect-outside-window"), (_, presented) => {
      presented.body.effects[0].timestampMs = presented.body.windowEndMs;
    }),
    // The audience is the caller's: another one, or none, is refused.
    derivedInput("blinded-holder", "aud-other", refusedAs("pq-suite-mismatch", "kbt-aud"), (doc) => {
      doc.input.caller.aud = "cedulon-pq-v2 another verifier";
    }),
    derivedInput("blinded-holder", "aud-empty", refusedAs("pq-suite-mismatch", "kbt-aud"), (doc) => {
      doc.input.caller.aud = "";
    }),
    derivedInput("blinded-holder", "issuer-pair-unpinned", refusedAs("issuer-key-mismatch", "kid"), (doc) => {
      doc.input.caller.policy = { issuerId: "cedulon-pq-v2 issuer", pins: ["other"] };
    }),
    // The holder's own PQ half.
    derivedInput("blinded-holder", "holder-half-null", refusedAs("pq-signature-bad", "pq-hex-type"), (_, presented) => {
      presented.receipt.holderPqCoseHex = null;
    }),
    derivedInput("blinded-holder", "holder-half-empty", refusedAs("pq-signature-missing", "pq-absent"), (_, presented) => {
      presented.receipt.holderPqCoseHex = "";
    }),
    derivedInput("blinded-holder", "holder-half-of-another-kbt", refusedAs("pq-suite-mismatch", "pair-digest"), (_, presented) => {
      presented.receipt.holderPqCoseHex = holderClaims.input.evidence.presentation.receipt.holderPqCoseHex;
    }),
    derivedInput("blinded-holder", "holder-half-by-another-key", refusedAs("issuer-key-mismatch", "kid"), (_, presented) => {
      presented.receipt.holderPqCoseHex = otherHolderHalf;
    }),
  ];
}

describe("hybrid countersignature, inclusion, extracts and holder presentation: edge-case inputs", () => {
  it("TypeScript gives each derived input its stated result", async () => {
    if (!requirePositiveRuntime()) return;
    for (const input of siblingEdgeCases()) await checkExpected(readVectorFile(input.bytes, input.name));
  });

  it("Go verify -record gives each derived input the same verdict and code", (t) => {
    if (!requirePositiveRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const dir = tempDir(t, "cedulon-v2-sibling-edge-");
    for (const input of siblingEdgeCases()) {
      const path = join(dir, input.name.replace("/", "-"));
      writeFileSync(path, input.bytes);
      checkGoResult(readVectorFile(input.bytes, input.name), runGo(tool, verifyRecord(input.record)(path, join(PQ_V2, "pins"))));
    }
  });

  it("verifyPqHalf keeps the record label rule on the holder half: the KBT's typ and kcwt are protected-label there", () => {
    if (!requirePositiveRuntime()) return;
    const presentation = readVectorFile(readFileSync(join(PQ_V2, "blinded-holder", "positive.json")), "blinded-holder/positive.json").evidence.presentation as Record<string, any>;
    const holder = readPinFile(V2_PINS, "holder");
    const created = createHybridPolicy({ mode: "hybrid", issuerId: "cedulon-pq-v2 holder", receiptPairs: [hybridPinOf(holder)], checkpointPairs: [hybridPinOf(holder)] });
    assert.ok(created.ok);
    const half = { hybrid: 1, receipt: { coseHex: presentation.receipt.coseHex }, pqCoseHex: presentation.receipt.holderPqCoseHex };
    assert.deepEqual(verifyPqHalf(half, created.policy, "receipt", CTY_KBT), { ok: false, code: "pq-suite-mismatch", detail: "protected-label" });
  });
});

describe("v2 generation, with the Go tool", () => {
  it("regenerates v2 into a temporary directory with the same bytes as every byte-reproduced committed file", async (t) => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const tool = goTool(t);
    if (tool === null) return;
    const out = tempDir(t, "cedulon-v2-gen-");
    const generated = runGo(tool, ["generate", "-set", "v2", "-out", out]);
    assert.equal(generated.status, 0, generated.stderr);
    assert.deepEqual(sealedRegenerationGaps(new Set(listTree(out))), []);
    // Generate, Node signing, expected, checksum: the order PROVENANCE.md states.
    const signed = spawnSync(process.execPath, ["--experimental-strip-types", join(root, "tools", "pq-interop", "sign-node-vector.ts"), out], {
      encoding: "utf8",
      timeout: 300_000,
    });
    assert.equal(signed.status, 0, signed.stderr);
    assert.deepEqual(recordInventoryProblems(out), []);
    const expected = spawnSync(process.execPath, ["--experimental-strip-types", join(root, "tools", "pq-interop", "v2-expected.ts"), out], {
      encoding: "utf8",
      timeout: 300_000,
    });
    assert.equal(expected.status, 0, expected.stderr);
    const sums = runGo(tool, ["checksum", "-dir", out]);
    assert.equal(sums.status, 0, sums.stderr);
    assert.deepEqual(await compareRegenerated(PQ_V2, out), []);
  });

  it("checksum -dir lists the files of every subdirectory by relative path with / separators, sorted by octets, and not the top-level SHA256SUMS", (t) => {
    const tool = goTool(t);
    if (tool === null) return;
    const dir = tempDir(t, "cedulon-v2-sums-");
    const files: Record<string, string> = { "b.txt": "b\n", "A.txt": "A\n", "a/z.txt": "z\n", "a/b/c.txt": "c\n", "a/SHA256SUMS": "nested\n" };
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(join(dir, ...rel.split("/").slice(0, -1)), { recursive: true });
      writeFileSync(join(dir, ...rel.split("/")), body);
    }
    writeFileSync(join(dir, "SHA256SUMS"), "stale\n");
    const ran = runGo(tool, ["checksum", "-dir", dir]);
    assert.equal(ran.status, 0, ran.stderr);
    const order = ["A.txt", "a/SHA256SUMS", "a/b/c.txt", "a/z.txt", "b.txt"];
    const want = order.map((rel) => `${createHash("sha256").update(files[rel]!).digest("hex")}  ${rel}\n`).join("");
    assert.equal(readFileSync(join(dir, "SHA256SUMS"), "utf8"), want);
  });

  it("generate takes -set v1 as the default set, and refuses an unknown -set, and -probe-ts with -set v2, as usage errors", (t) => {
    const tool = goTool(t);
    if (tool === null) return;
    const v1 = tempDir(t, "cedulon-v1-gen-");
    const v1Default = tempDir(t, "cedulon-v1-gen-");
    const probe = tempDir(t, "cedulon-v1-probe-");
    const named = runGo(tool, ["generate", "-set", "v1", "-out", v1, "-probe-ts", join(probe, "set.ts")]);
    assert.equal(named.status, 0, named.stderr);
    const unnamed = runGo(tool, ["generate", "-out", v1Default, "-probe-ts", join(probe, "default.ts")]);
    assert.equal(unnamed.status, 0, unnamed.stderr);
    assert.deepEqual(listTree(v1), listTree(v1Default));
    for (const rel of listTree(v1)) assert.deepEqual(readFileSync(join(v1, rel)), readFileSync(join(v1Default, rel)), rel);
    assert.deepEqual(readFileSync(join(probe, "set.ts")), readFileSync(join(probe, "default.ts")));
    const out = tempDir(t, "cedulon-v2-gen-");
    for (const args of [
      ["generate", "-set", "v3", "-out", out],
      ["generate", "-set", "v2", "-out", out, "-probe-ts", join(out, "probe.ts")],
    ]) {
      const ran = runGo(tool, args);
      assert.equal(ran.status, 2, `${args.join(" ")}: ${ran.stdout}`);
      assert.deepEqual(listTree(out), [], args.join(" "));
    }
  });

  it("generate without -set still writes v1 and the probe constants as committed; only the Go release line of PROVENANCE.md names the toolchain", (t) => {
    const tool = goTool(t);
    if (tool === null) return;
    const out = tempDir(t, "cedulon-v1-gen-");
    cpSync(PQ_V1, out, { recursive: true });
    const probe = join(tempDir(t, "cedulon-v1-probe-"), "pq-probe-vector.ts");
    const ran = runGo(tool, ["generate", "-out", out, "-probe-ts", probe]);
    assert.equal(ran.status, 0, ran.stderr);
    assert.equal(readFileSync(probe, "utf8"), readFileSync(join(root, "packages", "cose", "src", "pq-probe-vector.ts"), "utf8"));
    const goLine = /^- Go go\S+ \S+\/\S+$/m;
    const provenance = (dir: string) => readFileSync(join(dir, "PROVENANCE.md"), "utf8");
    assert.match(provenance(out), goLine);
    assert.equal(provenance(out).replace(goLine, "- Go"), provenance(PQ_V1).replace(goLine, "- Go"));
    const sums = (dir: string) => readFileSync(join(dir, "SHA256SUMS"), "utf8").replace(/^[0-9a-f]{64}  PROVENANCE\.md\n/m, "");
    assert.equal(sums(out), sums(PQ_V1));
    for (const rel of listTree(PQ_V1)) {
      if (rel === "PROVENANCE.md" || rel === "SHA256SUMS") continue;
      assert.deepEqual(readFileSync(join(out, rel)), readFileSync(join(PQ_V1, rel)), rel);
    }
  });
});
