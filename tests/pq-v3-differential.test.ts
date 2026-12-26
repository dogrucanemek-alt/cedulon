/**
 * Seeded TypeScript / Go comparison of the three v3 SHA-512 record kinds.
 * The TypeScript oracle is `readV3VectorFile` plus `referenceV3Expected`.
 * The stored `expected` member is never read as a result.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_SD_ALG,
  COSE_HDR_TYP,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_COUNTERSIGN,
  CTY_DECISION,
  CTY_DECISION_RECORD,
  CTY_DISCLOSURE_RECORD,
  CTY_DISPUTE_OPENING,
  CTY_EFFECT_EXTRACT,
  CTY_ERASURE_RECORD,
  CTY_INCLUSION,
  CTY_KBT,
  CTY_MANIFEST,
  CTY_RAIL_EXTRACT,
  CTY_RECEIPT,
  CTY_RECIPIENT_RETENTION,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  isCborMap,
  kidFromPublicKeyPem,
  pemPqSigner,
  pemSigner,
  sigStructure,
  type CborMap,
  type CborVal,
} from "@cedulon/cose";
import { removeTempDir, tempDir } from "./helpers/temp-dir.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";
import { VectorFileError, canonicalJson } from "./pq-v2-vectors.ts";
import {
  PQ_V3,
  V3_PINS,
  V3_SIGNERS,
  isV3SingleObjectFile,
  readV3VectorFile,
  referenceV3Expected,
  v3SignerKeys,
  type V3Expected,
  type V3RecordKind,
  type V3Signer,
} from "./pq-v3-vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const defaultGoDir = join(root, "tools", "pq-interop");

/** Fixed 32-bit seed of the xorshift32 generator. */
const SEED = 0xb4a2d202;

const SOURCE_FILES = Object.freeze([
  "t.json",
  "t-genesis.json",
  "k-t.json",
  "k-t-full.json",
  "c-last.json",
  "k-t-epoch0.json",
] as const);

const GO_RECORD: Readonly<Record<(typeof SOURCE_FILES)[number], V3RecordKind>> = Object.freeze({
  "t.json": "decision-record-sha512",
  "t-genesis.json": "decision-record-sha512",
  "k-t.json": "checkpoint-sha512",
  "k-t-full.json": "checkpoint-sha512",
  "c-last.json": "decision-record-classic",
  "k-t-epoch0.json": "checkpoint-sha512",
});

const CTY_ALL = Object.freeze([
  CTY_RECEIPT,
  CTY_BLINDED_RECEIPT,
  CTY_KBT,
  CTY_CHECKPOINT,
  CTY_MANIFEST,
  CTY_INCLUSION,
  CTY_DECISION,
  CTY_DECISION_RECORD,
  CTY_COUNTERSIGN,
  CTY_DISPUTE_OPENING,
  CTY_DISCLOSURE_RECORD,
  CTY_ERASURE_RECORD,
  CTY_RECIPIENT_RETENTION,
  CTY_RAIL_EXTRACT,
  CTY_EFFECT_EXTRACT,
]);

const EXTRA_LABELS = Object.freeze([2, 13, 15, 16, 170] as const);

/**
 * Values the final-document check expects for each extra label.
 * Written apart from `extraLabelValue`.
 */
const LABEL_VALUE: Readonly<Record<number, CborVal>> = Object.freeze({
  2: [3],
  13: 1,
  15: 1,
  16: 1,
  170: "sha-256",
});

const DRAW_BOUND = 10_000;

/**
 * Results the seed 0xb4a2d202 reached when this list was written.
 * The comparison fails if any of them is no longer reached, or if a result
 * that is not listed here appears.
 */
const REACHED = Object.freeze([
  "accepted",
  "file-error",
  "pq-signature-bad/cbor-eof",
  "pq-signature-bad/cbor-trailing",
  "pq-signature-bad/cose-protected-header",
  "pq-signature-bad/pq-verify",
  "pq-suite-mismatch/cbor-eof",
  "pq-suite-mismatch/cbor-trailing",
  "pq-suite-mismatch/claims",
  "pq-suite-mismatch/content-type",
  "pq-suite-mismatch/malformed-chain-head-hash",
  "pq-suite-mismatch/malformed-effect-hash",
  "pq-suite-mismatch/malformed-policy-hash",
  "pq-suite-mismatch/malformed-prev-checkpoint-hash",
  "pq-suite-mismatch/malformed-request-hash",
  "pq-suite-mismatch/pair-digest",
  "pq-suite-mismatch/payload",
  "pq-suite-mismatch/protected-label",
  "pq-suite-mismatch/wrapper-type",
  "pq-suite-mismatch/allow-requires-effect-class",
  "pq-suite-mismatch/cbor-invalid-text",
  "pq-suite-mismatch/checkpoint-transition-invalid",
  "refused",
] as const);

const INPUT_FAULTS = Object.freeze([
  "json",
  "member-missing",
  "member-unknown",
  "member-type",
  "record-unknown",
  "verify-mismatch",
  "caller-missing",
  "caller-unknown",
  "evidence-unknown",
  "reference",
  "policy-refused",
] as const);

type JsonObj = Record<string, unknown>;

type AddedLabel = {
  readonly half: "classic" | "pq";
  readonly label: number;
};

type Known = {
  labels: AddedLabel[];
  rawOctet: boolean;
  signedChange: boolean;
};

type Generated = {
  readonly index: number;
  readonly source: (typeof SOURCE_FILES)[number];
  readonly goRecord: V3RecordKind;
  readonly doc: JsonObj;
  readonly rawOctet: boolean;
  readonly resigned: boolean;
  readonly signedChange: boolean;
  readonly notEncodable: boolean;
  readonly missingMaterial: boolean;
  readonly labels: readonly AddedLabel[];
  readonly draws: readonly [number, number];
};

const genStats = {
  drawMax: [0, 0] as [number, number],
  notEncodable: 0,
  missingMaterial: 0,
};

let cachedGoTool: string | null | undefined;
let goBuildDir: string | undefined;
const committedCache = new Map<string, JsonObj>();
const GO_ENV = { ...process.env, GOTOOLCHAIN: "local", GOPROXY: "off" };

after(() => {
  if (goBuildDir !== undefined) {
    removeTempDir(goBuildDir);
    goBuildDir = undefined;
    cachedGoTool = undefined;
  }
});

function goDir(): string {
  return process.env.CEDULON_PQ_INTEROP_DIR ?? defaultGoDir;
}

function buildGoTool(t: TestContext): string | null {
  if (cachedGoTool !== undefined) return cachedGoTool;
  const check = spawnSync("go", ["version"], { encoding: "utf8" });
  if (check.error || check.status !== 0) {
    if (process.env.CEDULON_REQUIRE_PQ === "1") {
      assert.fail("go toolchain is missing under CEDULON_REQUIRE_PQ=1");
    }
    t.skip("go toolchain not installed");
    cachedGoTool = null;
    return null;
  }
  const dir = mkdtempSync(join(tmpdir(), "cedulon-v3-diff-go-"));
  goBuildDir = dir;
  const bin = join(dir, process.platform === "win32" ? "pq-interop.exe" : "pq-interop");
  const built = spawnSync("go", ["build", "-C", goDir(), "-buildvcs=false", "-o", bin, "."], {
    encoding: "utf8",
    env: GO_ENV,
    timeout: 120_000,
  });
  if (built.status !== 0) {
    assert.fail(`go build failed: ${built.stderr}`);
  }
  cachedGoTool = bin;
  return bin;
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

function readCommitted(name: string): JsonObj {
  const hit = committedCache.get(name);
  if (hit !== undefined) return clone(hit);
  const doc = JSON.parse(readFileSync(join(PQ_V3, name), "utf8")) as JsonObj;
  committedCache.set(name, doc);
  return clone(doc);
}

function sha512Hex(b: Uint8Array): string {
  return createHash("sha512").update(b).digest("hex");
}

const keyCache = new Map<V3Signer, ReturnType<typeof v3SignerKeys>>();
function keysOf(signer: V3Signer) {
  const hit = keyCache.get(signer);
  if (hit !== undefined) return hit;
  const keys = v3SignerKeys(signer);
  keyCache.set(signer, keys);
  return keys;
}

class Rng {
  private n: number;
  constructor(seed: number) {
    this.n = seed >>> 0;
    if (this.n === 0) this.n = 0x9e3779b9;
  }
  next(): number {
    let x = this.n;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    this.n = x >>> 0;
    return this.n;
  }
  int(max: number): number {
    return this.next() % max;
  }
  pick<T>(xs: readonly T[]): T {
    return xs[this.int(xs.length)]!;
  }
  bit(): boolean {
    return (this.next() & 1) === 1;
  }
}

function isObject(v: unknown): v is JsonObj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function evidenceOf(doc: JsonObj): JsonObj | null {
  if (!isObject(doc.input) || !isObject(doc.input.evidence)) return null;
  return doc.input.evidence;
}

function callerOf(doc: JsonObj): JsonObj | null {
  if (!isObject(doc.input) || !isObject(doc.input.caller)) return null;
  return doc.input.caller;
}

function hybridWrapper(doc: JsonObj, record: V3RecordKind): JsonObj | null {
  const ev = evidenceOf(doc);
  if (ev === null) return null;
  if (record === "decision-record-sha512") {
    return isObject(ev.record) ? ev.record : null;
  }
  if (record === "checkpoint-sha512") {
    return isObject(ev.checkpoint) ? ev.checkpoint : null;
  }
  return null;
}

function classicRecord(doc: JsonObj): JsonObj | null {
  const ev = evidenceOf(doc);
  if (ev === null) return null;
  return isObject(ev.record) ? ev.record : null;
}

function nestedClassic(wrapper: JsonObj, record: V3RecordKind): JsonObj | null {
  if (record === "decision-record-sha512") {
    return isObject(wrapper.receipt) ? wrapper.receipt : null;
  }
  if (record === "checkpoint-sha512") {
    return isObject(wrapper.checkpoint) ? wrapper.checkpoint : null;
  }
  return wrapper;
}

function hexOf(obj: JsonObj | null, key: string): string | null {
  if (obj === null) return null;
  return typeof obj[key] === "string" ? (obj[key] as string) : null;
}

function bytesFromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function encodeDecisionPayload(claims: Record<string, CborVal>): Uint8Array {
  return encodeCbor(
    cborMap([
      [-70501, claims.decider!],
      [-70502, claims.subject!],
      [-70503, claims.requestHash!],
      [-70504, claims.policyHash!],
      [-70505, claims.inputsHash!],
      [-70506, claims.decision!],
      [-70507, claims.reasonCode!],
      [-70508, claims.ref!],
      [-70509, claims.effectHash!],
      [-70510, claims.timestampMs!],
      [-70511, claims.nonce!],
      [-70512, claims.prevRecordHash!],
      [-70513, claims.effectClass!],
    ]),
  );
}

function encodeCheckpointPayload(claims: Record<string, unknown>, totalsOverride?: CborVal): Uint8Array {
  let totalsVal: CborVal;
  if (totalsOverride !== undefined) {
    totalsVal = totalsOverride;
  } else if (claims.totals === null) {
    totalsVal = null;
  } else if (isObject(claims.totals)) {
    const totalsObj = claims.totals;
    totalsVal = cborMap(Object.keys(totalsObj).sort().map((k) => [k, totalsObj[k] as CborVal]));
  } else {
    throw new Error("totals");
  }
  const map: Array<[CborVal, CborVal]> = [
    [-70101, claims.epoch as CborVal],
    [-70102, claims.startMs as CborVal],
    [-70103, claims.endMs as CborVal],
    [-70104, claims.receiptCount as CborVal],
    [-70105, claims.chainHeadHash as CborVal],
    [-70106, totalsVal],
    [-70107, claims.prevCheckpointHash as CborVal],
  ];
  if (Object.hasOwn(claims, "transition") && claims.transition !== undefined) {
    if (!isObject(claims.transition)) throw new Error("transition");
    const tr = claims.transition;
    map.push([-70113, cborMap(Object.keys(tr).sort().map((k) => [k, tr[k] as CborVal]))]);
  }
  return encodeCbor(cborMap(map));
}

function headerEntries(protectedHeader: Uint8Array): Array<[CborVal, CborVal]> | null {
  try {
    const map = decodeCbor(protectedHeader);
    if (!isCborMap(map)) return null;
    return (map as CborMap).$map.map(([k, v]) => [k, v]);
  } catch {
    return null;
  }
}

function signClassic(opts: {
  payload: Uint8Array;
  signer: V3Signer;
  header: Uint8Array;
}): Uint8Array {
  const k = keysOf(opts.signer);
  const sig = pemSigner(k.ed.privateKeyPem, k.ed.publicKeyPem).sign(sigStructure(opts.header, opts.payload));
  return encodeCoseSign1({
    protectedHeader: opts.header,
    unprotected: {},
    payload: opts.payload,
    signature: sig,
  });
}

function signPq(opts: {
  payload: Uint8Array;
  classicBytes: Uint8Array;
  signer: V3Signer;
  header: Uint8Array;
}): Uint8Array {
  const k = keysOf(opts.signer);
  const sig = pemPqSigner(k.ml.privateKeyPem, k.ml.publicKeyPem).sign(sigStructure(opts.header, opts.payload));
  return encodeCoseSign1({
    protectedHeader: opts.header,
    unprotected: {},
    payload: opts.payload,
    signature: sig,
  });
}

function defaultPqHeader(signer: V3Signer, cty: string, classicBytes: Uint8Array): Uint8Array {
  const k = keysOf(signer);
  return encodeCbor(
    cborMap([
      [1, COSE_ALG_ML_DSA_87],
      [3, cty],
      [4, kidFromPublicKeyPem(k.ml.publicKeyPem)],
      ["cedulon-pair", [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(createHash("sha512").update(classicBytes).digest())]],
    ]),
  );
}

function remakeHeader(
  original: Uint8Array,
  cty: string | null,
  extra: readonly [CborVal, CborVal] | null,
): Uint8Array | null {
  const entries = headerEntries(original);
  if (entries === null) return null;
  const next: Array<[CborVal, CborVal]> = [];
  let sawCty = false;
  for (const [k, v] of entries) {
    if (cty !== null && k === 3) {
      next.push([3, cty]);
      sawCty = true;
    } else if (extra !== null && k === extra[0]) {
      continue;
    } else {
      next.push([k, v]);
    }
  }
  if (cty !== null && !sawCty) next.push([3, cty]);
  if (extra !== null) next.push([extra[0], extra[1]]);
  return encodeCbor(cborMap(next));
}

function extraLabelValue(label: number): CborVal {
  if (label === 2) return [3];
  if (label === 16) return 1;
  if (label === COSE_HDR_SD_ALG) return "sha-256";
  if (label === 13) return 1;
  return 1;
}

function payloadFromClaims(record: V3RecordKind, claims: unknown, totalsOverride?: CborVal): Uint8Array | null {
  if (!isObject(claims)) return null;
  try {
    if (record === "checkpoint-sha512") return encodeCheckpointPayload(claims, totalsOverride);
    return encodeDecisionPayload(claims as Record<string, CborVal>);
  } catch {
    return null;
  }
}

type ResignStatus = "ok" | "missing-material" | "not-encodable";

function resignDoc(doc: JsonObj, record: V3RecordKind, totalsOverride?: CborVal, payloadOverride?: Uint8Array): ResignStatus {
  if (record === "decision-record-classic") {
    const rec = classicRecord(doc);
    if (rec === null) return "missing-material";
    const hex = hexOf(rec, "coseHex");
    const bytes = hex === null ? null : bytesFromHex(hex);
    if (bytes === null) return "missing-material";
    let decoded;
    try {
      decoded = decodeCoseSign1(bytes);
    } catch {
      return "missing-material";
    }
    const payload = payloadFromClaims(record, rec.claims);
    if (payload === null) return "not-encodable";
    const cose = signClassic({ payload, signer: "classic", header: decoded.protectedHeader });
    rec.coseHex = Buffer.from(cose).toString("hex");
    const caller = callerOf(doc);
    if (caller !== null) caller.sha512 = sha512Hex(cose);
    return "ok";
  }
  const wrap = hybridWrapper(doc, record);
  if (wrap === null) return "missing-material";
  const nested = nestedClassic(wrap, record);
  if (nested === null) return "missing-material";
  const hex = hexOf(nested, "coseHex");
  const bytes = hex === null ? null : bytesFromHex(hex);
  if (bytes === null) return "missing-material";
  let decoded;
  try {
    decoded = decodeCoseSign1(bytes);
  } catch {
    return "missing-material";
  }
  const payload = payloadOverride ?? payloadFromClaims(record, nested.claims, totalsOverride);
  if (payload === null) return "not-encodable";
  const cty = record === "checkpoint-sha512" ? CTY_CHECKPOINT : CTY_DECISION_RECORD;
  const classic = signClassic({ payload, signer: "issuer", header: decoded.protectedHeader });
  nested.coseHex = Buffer.from(classic).toString("hex");
  const pqHex = hexOf(wrap, "pqCoseHex");
  const pqBytes = pqHex === null ? null : bytesFromHex(pqHex);
  let pqHeader = defaultPqHeader("issuer", cty, classic);
  if (pqBytes !== null) {
    try {
      pqHeader = decodeCoseSign1(pqBytes).protectedHeader;
      const rebuilt = remakeHeader(pqHeader, null, null);
      if (rebuilt !== null) {
        const entries = headerEntries(rebuilt);
        if (entries !== null) {
          const next = entries.map(([k, v]) =>
            k === "cedulon-pair"
              ? ([k, [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(createHash("sha512").update(classic).digest())]] as [CborVal, CborVal])
              : ([k, v] as [CborVal, CborVal]),
          );
          pqHeader = encodeCbor(cborMap(next));
        }
      }
    } catch {
      pqHeader = defaultPqHeader("issuer", cty, classic);
    }
  }
  wrap.pqCoseHex = Buffer.from(signPq({ payload, classicBytes: classic, signer: "issuer", header: pqHeader })).toString("hex");
  return "ok";
}

function mutateOctets(hex: string, rng: Rng): string | null {
  const bytes = bytesFromHex(hex);
  if (bytes === null || bytes.length === 0) return null;
  const op = rng.int(3);
  if (op === 0) {
    const next = Uint8Array.from(bytes);
    const i = rng.int(next.length);
    next[i] = next[i]! ^ (1 + rng.int(255));
    return Buffer.from(next).toString("hex");
  }
  if (op === 1) {
    const next = new Uint8Array(bytes.length + 1);
    next.set(bytes);
    next[bytes.length] = rng.int(256);
    return Buffer.from(next).toString("hex");
  }
  if (bytes.length === 1) return "";
  const i = rng.int(bytes.length);
  const next = new Uint8Array(bytes.length - 1);
  next.set(bytes.subarray(0, i), 0);
  next.set(bytes.subarray(i + 1), i);
  return Buffer.from(next).toString("hex");
}

function otherType(value: unknown, rng: Rng): unknown {
  const choices: unknown[] = [0, "x", true, null, [], {}];
  const pick = choices[rng.int(choices.length)]!;
  if (typeof value === typeof pick && !Array.isArray(value) && pick !== null && value !== null) {
    return Array.isArray(value) ? {} : [];
  }
  return pick;
}

function memberPaths(doc: JsonObj): string[][] {
  const paths: string[][] = [["record"], ["verify"], ["expected"], ["input"]];
  if (isObject(doc.input)) {
    paths.push(["input", "evidence"], ["input", "caller"]);
    if (isObject(doc.input.evidence)) {
      for (const k of Object.keys(doc.input.evidence)) paths.push(["input", "evidence", k]);
    }
    if (isObject(doc.input.caller)) {
      for (const k of Object.keys(doc.input.caller)) paths.push(["input", "caller", k]);
    }
  }
  return paths;
}

function getAt(doc: JsonObj, path: string[]): unknown {
  let cur: unknown = doc;
  for (const p of path) {
    if (!isObject(cur)) return undefined;
    cur = cur[p];
  }
  return cur;
}

function setAt(doc: JsonObj, path: string[], value: unknown): void {
  let cur: JsonObj = doc;
  for (let i = 0; i < path.length - 1; i += 1) {
    const next = cur[path[i]!];
    if (!isObject(next)) return;
    cur = next;
  }
  cur[path[path.length - 1]!] = value;
}

function deleteAt(doc: JsonObj, path: string[]): void {
  let cur: JsonObj = doc;
  for (let i = 0; i < path.length - 1; i += 1) {
    const next = cur[path[i]!];
    if (!isObject(next)) return;
    cur = next;
  }
  delete cur[path[path.length - 1]!];
}

function claimsOf(doc: JsonObj, record: V3RecordKind): JsonObj | null {
  if (record === "decision-record-classic") {
    const rec = classicRecord(doc);
    return rec !== null && isObject(rec.claims) ? rec.claims : null;
  }
  const wrap = hybridWrapper(doc, record);
  if (wrap === null) return null;
  const nested = nestedClassic(wrap, record);
  return nested !== null && isObject(nested.claims) ? nested.claims : null;
}

function replaceClaim(claims: JsonObj, rng: Rng): void {
  const keys = Object.keys(claims);
  if (keys.length === 0) return;
  const key = rng.pick(keys);
  const op = rng.int(4);
  if (op === 0) claims[key] = otherType(claims[key], rng);
  else if (op === 1) claims[key] = typeof claims[key] === "string" ? `${claims[key]}x` : 1;
  else if (op === 2) claims[key] = null;
  else claims[key] = key.includes("Hash") || key.includes("hash") ? "ab".repeat(32) : "changed";
}

function replacePolicy(caller: JsonObj | null, rng: Rng): void {
  if (caller === null) return;
  if (!isObject(caller.policy)) {
    caller.policy = { issuerId: "", pins: ["issuer"] };
    return;
  }
  const policy = caller.policy;
  const kind = rng.int(10);
  if (kind === 0) policy.issuerId = "";
  else if (kind === 1) policy.issuerId = "a\nb";
  else if (kind === 2) policy.issuerId = "\uD800";
  else if (kind === 3) policy.issuerId = "a".repeat(256);
  else if (kind === 4) policy.issuerId = "a".repeat(257);
  else if (kind === 5) policy.pins = [];
  else if (kind === 6) policy.pins = ["issuer"];
  else if (kind === 7) policy.pins = Array.from({ length: 32 }, () => "issuer");
  else if (kind === 8) policy.pins = Array.from({ length: 33 }, () => "issuer");
  else policy.pins = ["no-such-pin"];
}

function mutateClassicCaller(caller: JsonObj | null, rng: Rng): void {
  if (caller === null) return;
  if (rng.bit()) {
    const op = rng.int(3);
    if (op === 0) caller.issuer = "issuer";
    else if (op === 1) caller.issuer = "no-such-pin";
    else caller.issuer = 1;
  } else {
    const op = rng.int(3);
    if (op === 0) caller.sha512 = "0".repeat(128);
    else if (op === 1) caller.sha512 = "zz";
    else caller.sha512 = 1;
  }
}

function coseHexOfHalf(doc: JsonObj, record: V3RecordKind, half: "classic" | "pq"): string | null {
  if (record === "decision-record-classic") {
    return half === "classic" ? hexOf(classicRecord(doc), "coseHex") : null;
  }
  const wrap = hybridWrapper(doc, record);
  if (wrap === null) return null;
  if (half === "pq") return hexOf(wrap, "pqCoseHex");
  return hexOf(nestedClassic(wrap, record), "coseHex");
}

function headerValueOf(doc: JsonObj, record: V3RecordKind, half: "classic" | "pq", label: number): CborVal | undefined {
  const hex = coseHexOfHalf(doc, record, half);
  const bytes = hex === null ? null : bytesFromHex(hex);
  if (bytes === null) return undefined;
  try {
    const decoded = decodeCoseSign1(bytes);
    const entries = headerEntries(decoded.protectedHeader);
    if (entries === null) return undefined;
    for (const [k, v] of entries) {
      if (k === label) return v;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

function labelsIntact(doc: JsonObj, record: V3RecordKind, labels: readonly AddedLabel[]): boolean {
  for (const added of labels) {
    if (headerValueOf(doc, record, added.half, added.label) === undefined) return false;
  }
  return true;
}

function cborPlain(value: CborVal): unknown {
  if (value instanceof Uint8Array) return Buffer.from(value).toString("hex");
  if (Array.isArray(value)) return value.map((v) => cborPlain(v));
  if (isCborMap(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of value.$map) out[String(k)] = cborPlain(v);
    return out;
  }
  return value;
}

function applyHeaderRemake(doc: JsonObj, record: V3RecordKind, rng: Rng, known: Known): boolean {
  const cty = rng.pick(CTY_ALL);
  let extra: readonly [CborVal, CborVal] | null = null;
  if (rng.bit()) {
    const label = rng.pick(EXTRA_LABELS);
    extra = [label, extraLabelValue(label)];
  }
  const half = record === "decision-record-classic" ? "classic" : rng.bit() ? "classic" : "pq";
  const write = (hexKey: "coseHex" | "pqCoseHex", holder: JsonObj, bytes: Uint8Array): boolean => {
    try {
      const decoded = decodeCoseSign1(bytes);
      const header = remakeHeader(decoded.protectedHeader, cty, extra);
      if (header === null) return false;
      holder[hexKey] = Buffer.from(
        encodeCoseSign1({
          protectedHeader: header,
          unprotected: {},
          payload: decoded.payload,
          signature: decoded.signature,
        }),
      ).toString("hex");
      return true;
    } catch {
      return false;
    }
  };
  if (record === "decision-record-classic") {
    const rec = classicRecord(doc);
    const hex = hexOf(rec, "coseHex");
    const bytes = hex === null ? null : bytesFromHex(hex);
    if (rec === null || bytes === null) return false;
    if (!write("coseHex", rec, bytes)) return false;
  } else {
    const wrap = hybridWrapper(doc, record);
    if (wrap === null) return false;
    if (half === "classic") {
      const nested = nestedClassic(wrap, record);
      const hex = hexOf(nested, "coseHex");
      const bytes = hex === null ? null : bytesFromHex(hex);
      if (nested === null || bytes === null) return false;
      if (!write("coseHex", nested, bytes)) return false;
    } else {
      const hex = hexOf(wrap, "pqCoseHex");
      const bytes = hex === null ? null : bytesFromHex(hex);
      if (bytes === null) return false;
      if (!write("pqCoseHex", wrap, bytes)) return false;
    }
  }
  if (extra !== null) {
    const label = extra[0] as number;
    if (!known.labels.some((x) => x.half === half && x.label === label)) {
      known.labels.push({ half, label });
    }
  }
  return true;
}

function applyOctetChange(doc: JsonObj, record: V3RecordKind, rng: Rng): boolean {
  if (record === "decision-record-classic") {
    const rec = classicRecord(doc);
    const hex = hexOf(rec, "coseHex");
    if (rec === null || hex === null) return false;
    const next = mutateOctets(hex, rng);
    if (next === null) return false;
    rec.coseHex = next;
    return true;
  }
  const wrap = hybridWrapper(doc, record);
  if (wrap === null) return false;
  const usePq = rng.bit() && typeof wrap.pqCoseHex === "string";
  if (usePq) {
    const next = mutateOctets(wrap.pqCoseHex as string, rng);
    if (next === null) return false;
    wrap.pqCoseHex = next;
    return true;
  }
  const nested = nestedClassic(wrap, record);
  const hex = hexOf(nested, "coseHex");
  if (nested === null || hex === null) return false;
  const next = mutateOctets(hex, rng);
  if (next === null) return false;
  nested.coseHex = next;
  return true;
}

function applyMemberChange(doc: JsonObj, rng: Rng): void {
  const path = rng.pick(memberPaths(doc));
  const op = rng.int(3);
  if (op === 0) deleteAt(doc, path);
  else if (op === 1) setAt(doc, path, otherType(getAt(doc, path), rng));
  else {
    const cur = getAt(doc, path);
    if (typeof cur === "string") setAt(doc, path, `${cur}-replaced`);
    else if (typeof cur === "number") setAt(doc, path, cur + 1);
    else setAt(doc, path, otherType(cur, rng));
  }
}

function sameDoc(a: JsonObj, b: JsonObj): boolean {
  return canonicalJson(a) === canonicalJson(b);
}

function tryChange(
  doc: JsonObj,
  record: V3RecordKind,
  rng: Rng,
  known: Known,
): { doc: JsonObj; known: Known } | null {
  const nextDoc = clone(doc);
  const nextKnown: Known = {
    labels: known.labels.map((x) => ({ half: x.half, label: x.label })),
    rawOctet: known.rawOctet,
    signedChange: known.signedChange,
  };
  const kind = rng.int(5);
  if (kind === 0) {
    applyMemberChange(nextDoc, rng);
  } else if (kind === 1) {
    if (!applyOctetChange(nextDoc, record, rng)) return null;
    nextKnown.rawOctet = true;
    nextKnown.signedChange = true;
  } else if (kind === 2) {
    if (!applyHeaderRemake(nextDoc, record, rng, nextKnown)) return null;
    nextKnown.signedChange = true;
  } else if (kind === 3) {
    const claims = claimsOf(nextDoc, record);
    if (claims === null) return null;
    replaceClaim(claims, rng);
    nextKnown.signedChange = true;
  } else if (record === "decision-record-classic") {
    mutateClassicCaller(callerOf(nextDoc), rng);
  } else {
    replacePolicy(callerOf(nextDoc), rng);
  }
  if (sameDoc(nextDoc, doc)) return null;
  if (!labelsIntact(nextDoc, record, nextKnown.labels)) return null;
  return { doc: nextDoc, known: nextKnown };
}

function drawChange(
  doc: JsonObj,
  record: V3RecordKind,
  rng: Rng,
  known: Known,
  slot: 0 | 1,
  index: number,
): { doc: JsonObj; known: Known; draws: number } {
  for (let draws = 1; draws <= DRAW_BOUND; draws += 1) {
    const tried = tryChange(doc, record, rng, known);
    if (tried !== null) return { ...tried, draws };
  }
  assert.fail(`seed input ${index}: change ${slot + 1} stayed unchanged after ${DRAW_BOUND} draws`);
}

function emptyKnown(): Known {
  return { labels: [], rawOctet: false, signedChange: false };
}

function fixedBlinded(index: number): Generated {
  const doc = readCommitted("t.json");
  const wrap = hybridWrapper(doc, "decision-record-sha512")!;
  const nested = nestedClassic(wrap, "decision-record-sha512")!;
  const decoded = decodeCoseSign1(bytesFromHex(nested.coseHex as string)!);
  const header = remakeHeader(decoded.protectedHeader, CTY_BLINDED_RECEIPT, [COSE_HDR_TYP, 1])!;
  nested.coseHex = Buffer.from(
    encodeCoseSign1({
      protectedHeader: header,
      unprotected: {},
      payload: decoded.payload,
      signature: decoded.signature,
    }),
  ).toString("hex");
  return {
    index,
    source: "t.json",
    goRecord: "decision-record-sha512",
    doc,
    rawOctet: false,
    resigned: false,
    signedChange: true,
    notEncodable: false,
    missingMaterial: false,
    labels: [{ half: "classic", label: 16 }],
    draws: [0, 0],
  };
}

function fixedIssuer257(index: number): Generated {
  const doc = readCommitted("t.json");
  (callerOf(doc)!.policy as JsonObj).issuerId = "a".repeat(257);
  return {
    index,
    source: "t.json",
    goRecord: "decision-record-sha512",
    doc,
    rawOctet: false,
    resigned: false,
    signedChange: false,
    notEncodable: false,
    missingMaterial: false,
    labels: [],
    draws: [0, 0],
  };
}

function fixedTotals(index: number): Generated {
  const doc = readCommitted("k-t.json");
  const wrap = hybridWrapper(doc, "checkpoint-sha512")!;
  const nested = nestedClassic(wrap, "checkpoint-sha512")!;
  (nested.claims as JsonObj).totals = {};
  const status = resignDoc(doc, "checkpoint-sha512", 0);
  assert.equal(status, "ok", "fixed totals input must re-sign");
  return {
    index,
    source: "k-t.json",
    goRecord: "checkpoint-sha512",
    doc,
    rawOctet: false,
    resigned: true,
    signedChange: true,
    notEncodable: false,
    missingMaterial: false,
    labels: [],
    draws: [0, 0],
  };
}

function copyKnown(known: Known): Known {
  return {
    labels: known.labels.map((x) => ({ half: x.half, label: x.label })),
    rawOctet: known.rawOctet,
    signedChange: known.signedChange,
  };
}

function fixedPqHeader(index: number): Generated {
  const doc = readCommitted("t.json");
  const wrap = hybridWrapper(doc, "decision-record-sha512")!;
  const decoded = decodeCoseSign1(bytesFromHex(wrap.pqCoseHex as string)!);
  wrap.pqCoseHex = Buffer.from(
    encodeCoseSign1({
      protectedHeader: encodeCbor(42),
      unprotected: {},
      payload: decoded.payload,
      signature: decoded.signature,
    }),
  ).toString("hex");
  return {
    index,
    source: "t.json",
    goRecord: "decision-record-sha512",
    doc,
    rawOctet: false,
    resigned: false,
    signedChange: true,
    notEncodable: false,
    missingMaterial: false,
    labels: [],
    draws: [0, 0],
  };
}

function fixedChainHead(index: number): Generated {
  const doc = readCommitted("k-t.json");
  const wrap = hybridWrapper(doc, "checkpoint-sha512")!;
  const nested = nestedClassic(wrap, "checkpoint-sha512")!;
  (nested.claims as JsonObj).chainHeadHash = "a".repeat(64);
  return {
    index,
    source: "k-t.json",
    goRecord: "checkpoint-sha512",
    doc,
    rawOctet: false,
    resigned: false,
    signedChange: false,
    notEncodable: false,
    missingMaterial: false,
    labels: [],
    draws: [0, 0],
  };
}

function fixedPrevHash(index: number): Generated {
  const doc = readCommitted("k-t.json");
  const wrap = hybridWrapper(doc, "checkpoint-sha512")!;
  const nested = nestedClassic(wrap, "checkpoint-sha512")!;
  (nested.claims as JsonObj).prevCheckpointHash = "a".repeat(64);
  return {
    index,
    source: "k-t.json",
    goRecord: "checkpoint-sha512",
    doc,
    rawOctet: false,
    resigned: false,
    signedChange: false,
    notEncodable: false,
    missingMaterial: false,
    labels: [],
    draws: [0, 0],
  };
}

function generateOne(index: number, rng: Rng): Generated {
  if (index === 0) return fixedBlinded(index);
  if (index === 1) return fixedIssuer257(index);
  if (index === 2) return fixedTotals(index);
  if (index === 3) return fixedPqHeader(index);
  if (index === 4) return fixedChainHead(index);
  if (index === 5) return fixedPrevHash(index);

  const source = rng.pick(SOURCE_FILES);
  const goRecord = GO_RECORD[source];
  const sourceDoc = readCommitted(source);
  let doc = clone(sourceDoc);
  let known = emptyKnown();
  const nMut = rng.bit() ? 1 : 2;
  const draws: [number, number] = [0, 0];
  const lastSlot = (nMut - 1) as 0 | 1;
  if (nMut === 2) {
    const drawn = drawChange(doc, goRecord, rng, known, 0, index);
    doc = drawn.doc;
    known = drawn.known;
    draws[0] = drawn.draws;
    if (drawn.draws > genStats.drawMax[0]!) genStats.drawMax[0] = drawn.draws;
  }
  const beforeLastDoc = clone(doc);
  const beforeLastKnown = copyKnown(known);
  let resigned = false;
  let notEncodable = false;
  let missingMaterial = false;
  let signWanted: boolean | null = null;

  const signAfterChanges = (): void => {
    resigned = false;
    notEncodable = false;
    missingMaterial = false;
    if (!(known.signedChange && !known.rawOctet)) return;
    if (signWanted === null) signWanted = rng.bit();
    if (!signWanted) return;
    const status = resignDoc(doc, goRecord);
    if (status === "ok") resigned = true;
    else if (status === "not-encodable") notEncodable = true;
    else missingMaterial = true;
  };

  for (;;) {
    const drawn = drawChange(doc, goRecord, rng, known, lastSlot, index);
    doc = drawn.doc;
    known = drawn.known;
    draws[lastSlot] += drawn.draws;
    if (draws[lastSlot]! > DRAW_BOUND) {
      assert.fail(`seed input ${index}: change ${lastSlot + 1} stayed unchanged after ${DRAW_BOUND} draws`);
    }
    if (draws[lastSlot]! > genStats.drawMax[lastSlot]!) genStats.drawMax[lastSlot] = draws[lastSlot]!;
    signAfterChanges();
    if (!sameDoc(doc, sourceDoc)) break;
    doc = clone(beforeLastDoc);
    known = copyKnown(beforeLastKnown);
  }

  if (notEncodable) genStats.notEncodable += 1;
  if (missingMaterial) genStats.missingMaterial += 1;
  return {
    index,
    source,
    goRecord,
    doc,
    rawOctet: known.rawOctet,
    resigned,
    signedChange: known.signedChange,
    notEncodable,
    missingMaterial,
    labels: known.labels,
    draws,
  };
}

function generateAll(): Generated[] {
  genStats.drawMax = [0, 0];
  genStats.notEncodable = 0;
  genStats.missingMaterial = 0;
  const rng = new Rng(SEED);
  const out: Generated[] = [];
  for (let i = 0; i < 400; i += 1) out.push(generateOne(i, rng));
  return out;
}

const DECISION_PAYLOAD_KEYS: ReadonlyArray<readonly [number, string]> = [
  [-70501, "decider"],
  [-70502, "subject"],
  [-70503, "requestHash"],
  [-70504, "policyHash"],
  [-70505, "inputsHash"],
  [-70506, "decision"],
  [-70507, "reasonCode"],
  [-70508, "ref"],
  [-70509, "effectHash"],
  [-70510, "timestampMs"],
  [-70511, "nonce"],
  [-70512, "prevRecordHash"],
  [-70513, "effectClass"],
];

const CHECKPOINT_PAYLOAD_KEYS: ReadonlyArray<readonly [number, string]> = [
  [-70101, "epoch"],
  [-70102, "startMs"],
  [-70103, "endMs"],
  [-70104, "receiptCount"],
  [-70105, "chainHeadHash"],
  [-70106, "totals"],
  [-70107, "prevCheckpointHash"],
  [-70108, "retentionUntilMs"],
  [-70109, "disputePeriodMs"],
  [-70110, "countAudience"],
  [-70111, "identifierScope"],
  [-70112, "timingAudience"],
  [-70113, "transition"],
];

/** A byte string stays a byte string: no claim of these records is one, so `sameClaim` refuses it. */
function jsonFromCbor(value: CborVal): unknown {
  if (value instanceof Uint8Array) return value;
  if (Array.isArray(value)) return value.map((v) => jsonFromCbor(v));
  if (isCborMap(value)) {
    const out: JsonObj = {};
    for (const [k, v] of value.$map) {
      if (typeof k !== "string") return null;
      out[k] = jsonFromCbor(v);
    }
    return out;
  }
  return value;
}

function claimsFromPayload(record: V3RecordKind, payload: Uint8Array): JsonObj | null {
  let decoded: CborVal;
  try {
    decoded = decodeCbor(payload);
  } catch {
    return null;
  }
  if (!isCborMap(decoded)) return null;
  const keys = record === "checkpoint-sha512" ? CHECKPOINT_PAYLOAD_KEYS : DECISION_PAYLOAD_KEYS;
  const out: JsonObj = {};
  for (const [k, v] of decoded.$map) {
    const row = keys.find(([n]) => n === k);
    if (row === undefined) return null;
    if (record === "checkpoint-sha512" && (row[1] === "totals" || row[1] === "transition") && v !== null) {
      const plain = jsonFromCbor(v);
      if (plain === null) return null;
      out[row[1]] = plain;
    } else {
      out[row[1]] = jsonFromCbor(v);
    }
  }
  return out;
}

function sameClaim(a: unknown, b: unknown): boolean {
  if (a instanceof Uint8Array || b instanceof Uint8Array) return false;
  if (a === null || b === null) return a === b;
  if (typeof a !== typeof b) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((v, i) => sameClaim(v, b[i]));
  }
  if (typeof a === "object") {
    if (!isObject(a) || !isObject(b)) return false;
    const ak = Object.keys(a).sort();
    const bk = Object.keys(b).sort();
    if (ak.length !== bk.length) return false;
    return ak.every((k, i) => k === bk[i] && sameClaim(a[k], b[k]));
  }
  return a === b;
}

function payloadOfHex(hex: string | null): Uint8Array | null {
  const bytes = hex === null ? null : bytesFromHex(hex);
  if (bytes === null) return null;
  try {
    return decodeCoseSign1(bytes).payload;
  } catch {
    return null;
  }
}

function checkFinalDocuments(inputs: readonly Generated[]): void {
  for (const input of inputs) {
    const source = readCommitted(input.source);
    assert.equal(sameDoc(input.doc, source), false, `seed-${input.index}: input equals its source ${input.source}`);
    for (const added of input.labels) {
      const got = headerValueOf(input.doc, input.goRecord, added.half, added.label);
      assert.notEqual(got, undefined, `seed-${input.index}: added label ${added.label} missing from ${added.half}`);
      assert.equal(
        canonicalJson(cborPlain(got!)),
        canonicalJson(cborPlain(LABEL_VALUE[added.label]!)),
        `seed-${input.index}: label ${added.label} value`,
      );
    }
    if (!input.resigned) continue;
    const presented = claimsOf(input.doc, input.goRecord);
    assert.notEqual(presented, null, `seed-${input.index}: presented claims missing after re-sign`);
    const halves: Array<string | null> = [];
    if (input.goRecord === "decision-record-classic") {
      halves.push(hexOf(classicRecord(input.doc), "coseHex"));
    } else {
      const wrap = hybridWrapper(input.doc, input.goRecord);
      halves.push(hexOf(nestedClassic(wrap!, input.goRecord), "coseHex"));
      halves.push(hexOf(wrap, "pqCoseHex"));
    }
    for (const hex of halves) {
      const payload = payloadOfHex(hex);
      assert.notEqual(payload, null, `seed-${input.index}: signed payload missing after re-sign`);
      const signed = claimsFromPayload(input.goRecord, payload!);
      assert.notEqual(signed, null, `seed-${input.index}: signed payload is not a claim map`);
      if (input.index === 2) {
        assert.deepEqual(presented!.totals, {}, "seed-2: presented totals");
        assert.equal(signed!.totals, 0, "seed-2: signed totals");
        const { totals: _signedTotals, ...signedRest } = signed!;
        const { totals: _presentedTotals, ...presentedRest } = presented!;
        assert.equal(sameClaim(signedRest, presentedRest), true, `seed-${input.index}: signed claims other than totals`);
        continue;
      }
      const names = new Set([...Object.keys(signed!), ...Object.keys(presented!)]);
      for (const name of names) {
        assert.equal(
          sameClaim(signed![name], presented![name]),
          true,
          `seed-${input.index}: claim ${name} signed=${JSON.stringify(signed![name])} presented=${JSON.stringify(presented![name])}`,
        );
      }
    }
  }
}

type TsOutcome =
  | { readonly kind: "file-error"; readonly fault: string; readonly at: string; readonly file: string; readonly message: string }
  | { readonly kind: "result"; readonly expected: V3Expected };

function tsOracle(bytes: Uint8Array, name: string): TsOutcome {
  try {
    const parsed = readV3VectorFile(bytes, name);
    if (!isV3SingleObjectFile(parsed)) {
      throw new VectorFileError(name, "record-unknown", "record", `${parsed.record} is not a v3 single-object file`);
    }
    return { kind: "result", expected: referenceV3Expected(parsed, V3_PINS) };
  } catch (err) {
    if (err instanceof VectorFileError) {
      if (err.fault === "pin-file") {
        assert.fail(`${name}: pin file of the repository is missing or corrupt: ${err.message}`);
      }
      assert.equal(
        (INPUT_FAULTS as readonly string[]).includes(err.fault),
        true,
        `${name}: unexpected TypeScript fault ${err.fault}: ${err.message}`,
      );
      if (err.fault === "policy-refused") {
        const issuer = err.message.includes("issuer-id");
        const pair = err.message.includes("pair-count");
        assert.equal(issuer || pair, true, `${name}: policy-refused is not an input fault: ${err.message}`);
      }
      if (err.fault === "reference" && err.file.startsWith("pins/")) {
        const signer = err.file.slice("pins/".length).replace(/\.json$/, "");
        if ((V3_SIGNERS as readonly string[]).includes(signer)) {
          assert.fail(`${name}: pin file of the repository is missing or corrupt: ${err.message}`);
        }
      }
      return { kind: "file-error", fault: err.fault, at: err.at, file: err.file, message: err.message };
    }
    throw err;
  }
}

function resultKey(record: V3RecordKind, expected: V3Expected): string {
  if (expected.verdict === "accepted") return "accepted";
  if (record === "decision-record-classic") return "refused";
  if ("code" in expected && "detail" in expected) return `${expected.code}/${expected.detail}`;
  return "refused";
}

function goDiagnostic(stderr: string): string {
  const text = stderr.replace(/\r\n/g, "\n");
  assert.equal(text.endsWith("\n"), true, `Go stderr must end with one newline: ${JSON.stringify(stderr)}`);
  assert.equal(text.slice(0, -1).includes("\n"), false, `Go stderr must be one line: ${JSON.stringify(stderr)}`);
  return text.slice(0, -1);
}

const GO_VERIFY: Readonly<Partial<Record<V3RecordKind, string>>> = Object.freeze({
  "decision-record-classic": "verifyDecisionRecord",
  "decision-record-sha512": "verifyHybridDecisionRecordSha512",
  "checkpoint-sha512": "verifyHybridCheckpointSha512",
});

/** A diagnostic that names a signer has to name the one the input holds, and that one is not a v3 signer. */
function checkNamedSigner(msg: string, doc: JsonObj, name: string): void {
  const caller = callerOf(doc);
  const known = V3_SIGNERS as readonly string[];
  const pin = /^input\.caller\.policy\.pins\[(\d+)\]: not a v3 signer$/.exec(msg);
  if (pin !== null) {
    const policy = caller?.policy;
    const pins = isObject(policy) ? policy.pins : undefined;
    const held = Array.isArray(pins) ? (pins[Number(pin[1])] as unknown) : undefined;
    assert.equal(held !== undefined && !known.includes(held as string), true, `${name}: Go names a pin the input does not hold: ${msg}`);
  }
  const issuer = /^input\.caller\.issuer: "(.+)" is not a v3 signer$/.exec(msg);
  if (issuer !== null) {
    assert.equal(issuer[1] === caller?.issuer && !known.includes(issuer[1]!), true, `${name}: Go names an issuer the input does not hold: ${msg}`);
  }
}

function acceptGoFileError(record: V3RecordKind, stderr: string, name: string, doc: JsonObj): void {
  assert.notEqual(stderr, "", `${name}: Go exit 2 with empty stderr`);
  const line = goDiagnostic(stderr);
  if (line.includes("runtime: out of memory") || /\bpanic:/.test(line) || /\bfatal error:/.test(line) || line.includes("goroutine ")) {
    assert.fail(`${name}: Go process failed: ${line}`);
  }
  if (line.includes("pins/")) {
    assert.fail(`${name}: pin file of the repository cannot be read or parsed: ${line}`);
  }
  assert.equal(line.startsWith("pq-interop: "), true, `${name}: Go stderr ${JSON.stringify(stderr)}`);
  const msg = line.slice("pq-interop: ".length);
  const allowed = [
    /^vector file: (presented|presented-too-large|presented-utf8|json)$/,
    /^vector file: not a JSON object$/,
    /^(record|verify|expected|input|input\.evidence|input\.caller): (not a JSON object|a member the format names is absent|a member the format does not name|not a string)$/,
    /^[A-Za-z][A-Za-z0-9]*: a member the format (does not name|names is absent)$/,
    /^input\.evidence\.[A-Za-z0-9._-]+: .+ does not read it$/,
    /^input\.caller\.[A-Za-z0-9_-]+: (a member the format does not name|a member the format names is absent|not a JSON object|not a string)$/,
    /^input\.caller\.policy\.[A-Za-z0-9_-]+: a member the format does not name$/,
    /^input\.caller\.policy: (not a JSON object|a member the format names is absent|a member the format does not name)$/,
    /^input\.caller\.policy\.issuerId: (a member the format names is absent|invalid issuerId)$/,
    /^input\.caller\.policy\.pins: (a member the format names is absent|a list of signer names|at most 32 pins)$/,
    /^input\.caller\.policy\.pins\[\d+\]: not a v3 signer$/,
    /^input\.caller\.issuer: ".+" is not a v3 signer$/,
    /^input\.caller\.issuer: not a string$/,
    /^input\.caller\.sha512: not a string$/,
    new RegExp(`^record: the file is not a ${record} file$`),
    new RegExp(`^verify: ${record} names ${GO_VERIFY[record]}$`),
  ];
  assert.equal(
    allowed.some((re) => re.test(msg)),
    true,
    `${name}: Go exit 2 is not a file error of this input: ${JSON.stringify(stderr)}`,
  );
  checkNamedSigner(msg, doc, name);
}

function parseGo(
  record: V3RecordKind,
  ran: { status: number | null; stdout: string; stderr: string; error?: Error },
  name: string,
  doc: JsonObj,
): { exit2: true } | { exit2: false; expected: V3Expected } {
  if (ran.error) {
    assert.fail(`${name}: Go process failed: ${ran.error.message}`);
  }
  if (ran.status === 2) {
    assert.equal(ran.stdout, "", `${name}: Go exit 2 must write empty stdout`);
    acceptGoFileError(record, ran.stderr, name, doc);
    return { exit2: true };
  }
  if (ran.status !== 0 && ran.status !== 1) {
    assert.fail(`${name}: Go exited ${ran.status}: stdout=${JSON.stringify(ran.stdout)} stderr=${JSON.stringify(ran.stderr)}`);
  }
  const parsed = JSON.parse(ran.stdout) as Record<string, unknown>;
  if (ran.status === 0) {
    assert.deepEqual(parsed, { verdict: "accepted" });
    return { exit2: false, expected: { verdict: "accepted" } };
  }
  if (record === "decision-record-classic") {
    assert.deepEqual(parsed, { verdict: "refused" });
    return { exit2: false, expected: { verdict: "refused" } };
  }
  assert.equal(parsed.verdict, "refused");
  assert.equal(typeof parsed.code, "string");
  assert.equal(typeof parsed.detail, "string");
  return {
    exit2: false,
    expected: { verdict: "refused", code: parsed.code as string, detail: parsed.detail as string },
  };
}

function runGoAsync(
  bin: string,
  args: string[],
): Promise<{ status: number | null; stdout: string; stderr: string; error?: Error }> {
  return new Promise((resolve) => {
    const child = spawn(bin, args, {
      env: GO_ENV,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
    }, 60_000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      resolve({ status: null, stdout, stderr, error });
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

async function mapPool<T, R>(items: readonly T[], n: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  async function worker(): Promise<void> {
    for (;;) {
      const i = next;
      next += 1;
      if (i >= items.length) return;
      out[i] = await fn(items[i]!, i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, () => worker()));
  return out;
}

function checkV3PinSums(): void {
  const raw = readFileSync(join(PQ_V3, "SHA256SUMS"), "utf8");
  const lines = raw.split("\n");
  for (const signer of V3_SIGNERS) {
    const rel = `pins/${signer}.json`;
    const hits = lines.filter((line) => line.endsWith(`  ${rel}`));
    assert.equal(hits.length, 1, `${rel}: SHA256SUMS must have exactly one line`);
    const m = /^([0-9a-f]{64})  (.+)$/.exec(hits[0]!);
    assert.ok(m, hits[0]);
    const digest = createHash("sha256").update(readFileSync(join(V3_PINS, `${signer}.json`))).digest("hex");
    assert.equal(digest, m![1], rel);
  }
}

describe("v3 seeded TypeScript and Go comparison", () => {
  it("refuses totals as a string, totals as an array, and transition as a number", () => {
    const doc = readCommitted("k-t.json");
    const wrap = hybridWrapper(doc, "checkpoint-sha512")!;
    const nested = nestedClassic(wrap, "checkpoint-sha512")!;
    const claims = nested.claims as JsonObj;
    assert.equal(payloadFromClaims("checkpoint-sha512", { ...claims, totals: "x" }), null);
    assert.equal(payloadFromClaims("checkpoint-sha512", { ...claims, totals: [] }), null);
    assert.equal(payloadFromClaims("checkpoint-sha512", { ...claims, transition: 1 }), null);
  });

  it("parseGo fails on empty stderr, out of memory, a stack trace, and a pin-file message", () => {
    const stub = (stderr: string) => ({ status: 2, stdout: "", stderr });
    const doc = readCommitted("t.json");
    assert.throws(
      () => parseGo("decision-record-sha512", stub(""), "seed-0.json", doc),
      (err: unknown) => err instanceof assert.AssertionError,
    );
    assert.throws(
      () => parseGo("decision-record-sha512", stub("runtime: out of memory\n"), "seed-0.json", doc),
      (err: unknown) => err instanceof assert.AssertionError,
    );
    assert.throws(
      () =>
        parseGo(
          "decision-record-sha512",
          stub("goroutine 1 [running]:\nmain.main()\n\tmain.go:1\n"),
          "seed-0.json",
          doc,
        ),
      (err: unknown) => err instanceof assert.AssertionError,
    );
    assert.throws(
      () => parseGo("decision-record-sha512", stub("pq-interop: pins/issuer.json: presented\n"), "seed-0.json", doc),
      (err: unknown) => err instanceof assert.AssertionError,
    );
  });

  it("parseGo fails on a diagnostic that Go does not write or that is not true of the input", () => {
    const stub = (msg: string) => ({ status: 2, stdout: "", stderr: `pq-interop: ${msg}\n` });
    const doc = readCommitted("t.json");
    for (const msg of [
      "input.caller.policy.issuerId: at most 32 pins",
      'input.caller.issuer: "issuer" is not a v3 signer',
      'input.caller.issuer: "no-such-pin" is not a v3 signer',
      "input.caller.policy.pins[0]: not a v3 signer",
      "input.caller.policy.pins[9999]: not a v3 signer",
      "verify: decision-record-sha512 names nonsense",
      "open seed-0.json: The system cannot find the file specified.",
    ]) {
      assert.throws(() => parseGo("decision-record-sha512", stub(msg), "seed-0.json", doc), assert.AssertionError, msg);
    }
    const unknownPin = clone(doc);
    (callerOf(unknownPin)!.policy as JsonObj).pins = ["issuer", "no-such-pin"];
    const second = stub("input.caller.policy.pins[1]: not a v3 signer");
    assert.deepEqual(parseGo("decision-record-sha512", second, "seed-0.json", unknownPin), { exit2: true });
  });

  it("the final-document check fails on a signed byte string and on signed totals other than 0", (t) => {
    if (!requirePositiveRuntime()) return;
    const totals = fixedTotals(2);
    checkFinalDocuments([totals]);

    const doc = readCommitted("t.json");
    const claims = nestedClassic(hybridWrapper(doc, "decision-record-sha512")!, "decision-record-sha512")!.claims as JsonObj;
    claims.subject = "changed";
    const input: Generated = { ...totals, index: 48, source: "t.json", goRecord: "decision-record-sha512", doc };
    assert.equal(resignDoc(doc, input.goRecord), "ok");
    checkFinalDocuments([input]);
    const asBytes = encodeDecisionPayload({
      ...(claims as Record<string, CborVal>),
      requestHash: bytesFromHex(claims.requestHash as string)!,
    });
    assert.equal(resignDoc(doc, input.goRecord, undefined, asBytes), "ok");
    assert.throws(() => checkFinalDocuments([input]), /seed-48: claim requestHash /);

    const cp = hybridWrapper(totals.doc, "checkpoint-sha512")!;
    const signed = decodeCbor(payloadOfHex(hexOf(cp, "pqCoseHex"))!) as CborMap;
    const without = encodeCbor(cborMap(signed.$map.filter(([k]) => k !== -70106)));
    assert.equal(resignDoc(totals.doc, "checkpoint-sha512", undefined, without), "ok");
    assert.throws(() => checkFinalDocuments([totals]), /seed-2: signed totals/);
  });

  it("compares 400 inputs, six fixed and 394 drawn from the seed", { timeout: 300_000 }, async (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    checkV3PinSums();
    const dir = tempDir(t, "cedulon-v3-seeded-");
    const inputs = generateAll();
    assert.equal(inputs.length, 400);
    checkFinalDocuments(inputs);

    const started = Date.now();
    const counts = new Map<string, number>();
    let rawOctet = 0;
    let resigned = 0;
    let leftSigned = 0;
    let notEncodable = 0;
    let missingMaterial = 0;

    const bump = (key: string) => {
      counts.set(key, (counts.get(key) ?? 0) + 1);
    };

    const prepared = inputs.map((input) => {
      const name = `seed-${input.index}.json`;
      const bytes = Buffer.from(`${JSON.stringify(input.doc)}\n`, "utf8");
      const path = join(dir, name);
      writeFileSync(path, bytes);
      if (input.rawOctet) rawOctet += 1;
      else if (input.resigned) resigned += 1;
      else if (input.signedChange) leftSigned += 1;
      if (input.notEncodable) notEncodable += 1;
      if (input.missingMaterial) missingMaterial += 1;
      return { input, name, bytes, path };
    });
    await mapPool(prepared, 4, async ({ input, name, bytes, path }) => {
      const goWait = runGoAsync(bin, ["verify", "-record", input.goRecord, "-receipt", path, "-pins", V3_PINS]);
      const ts = tsOracle(bytes, name);
      const ran = await goWait;
      const go = parseGo(input.goRecord, ran, name, input.doc);

      if (ts.kind === "file-error") {
        assert.equal(go.exit2, true, `${name} (${input.source}): TypeScript file error ${ts.fault}, Go did not exit 2`);
        bump("file-error");
        return;
      }
      assert.equal(go.exit2, false, `${name} (${input.source}): Go exited 2, TypeScript gave ${canonicalJson(ts.expected)}`);
      if (input.goRecord === "decision-record-classic") {
        assert.equal(
          go.expected.verdict,
          ts.expected.verdict,
          `${name} (${input.source}): classic verdict Go ${go.expected.verdict} TypeScript ${ts.expected.verdict}`,
        );
      } else {
        assert.equal(
          canonicalJson(go.expected),
          canonicalJson(ts.expected),
          `${name} (${input.source}): Go ${canonicalJson(go.expected)} TypeScript ${canonicalJson(ts.expected)} stderr=${ran.stderr.trim()}`,
        );
      }
      bump(resultKey(input.goRecord, ts.expected));
    });

    const elapsed = Date.now() - started;

    const blinded = tsOracle(Buffer.from(`${JSON.stringify(inputs[0]!.doc)}\n`, "utf8"), "fixed-blinded.json");
    assert.equal(blinded.kind, "result");
    if (blinded.kind === "result") {
      assert.deepEqual(blinded.expected, { verdict: "refused", code: "pq-suite-mismatch", detail: "content-type" });
    }
    const issuer = tsOracle(Buffer.from(`${JSON.stringify(inputs[1]!.doc)}\n`, "utf8"), "fixed-issuer.json");
    assert.equal(issuer.kind, "file-error");
    const totals = tsOracle(Buffer.from(`${JSON.stringify(inputs[2]!.doc)}\n`, "utf8"), "fixed-totals.json");
    assert.equal(totals.kind, "result");
    if (totals.kind === "result") {
      assert.deepEqual(totals.expected, { verdict: "refused", code: "pq-suite-mismatch", detail: "claims" });
    }

    const report = [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    console.log(
      `seeded comparison seed=0x${SEED.toString(16)} elapsedMs=${elapsed} octetChangesDrawn=${rawOctet} resigned=${resigned} leftSigned=${leftSigned} notEncodable=${notEncodable} missingMaterial=${missingMaterial} drawMax=${JSON.stringify(genStats.drawMax)} counts=${JSON.stringify(Object.fromEntries(report))}`,
    );

    for (const key of REACHED) {
      assert.ok((counts.get(key) ?? 0) > 0, `seed no longer reaches ${key}; saw ${[...counts.keys()].sort().join(", ")}`);
    }
    for (const key of counts.keys()) {
      assert.ok((REACHED as readonly string[]).includes(key), `new result ${key}: add it to REACHED`);
    }
  });
});
