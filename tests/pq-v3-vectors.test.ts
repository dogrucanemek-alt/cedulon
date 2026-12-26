/**
 * `interop/pq/v3` single-object vectors and audit files, PROVENANCE table
 * checks, SHA-512 audits, reproducibility, negative twins, label and
 * policy-reference comparisons, table-driven TypeScript/Go cases
 * (single-fault and two-fault inputs with the first fault repaired), and
 * `v2` output and checksum pins.
 */
import assert from "node:assert/strict";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { DECISION_PROFILE } from "@cedulon/audit";
import { signCheckpoint, verifyCheckpoint } from "@cedulon/checkpoint";
import { checkpointHashSha512, signHybridCheckpointSha512, verifyHybridCheckpointSha512 } from "@cedulon/checkpoint/sha512";
import { decisionRecordHash, signDecisionRecord, verifyDecisionRecord } from "@cedulon/core";
import { decisionRecordHashSha512 } from "@cedulon/core/sha512";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_KCWT,
  COSE_HDR_SD_ALG,
  COSE_HDR_TYP,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_DECISION_RECORD,
  CTY_RECEIPT,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  kidFromPublicKeyPem,
  pemPqSigner,
  pemSigner,
  sigStructure,
  signCoseSign1,
  type CborMap,
  type CborVal,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { effectExtractShapeRefusalSha512, signEffectExtractSha512 } from "@cedulon/effect-extract/sha512";
import { removeTempDir, tempDir } from "./helpers/temp-dir.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";
import {
  PQ_V2,
  V2_PINS,
  V2_SIGNERS,
  VectorFileError,
  canonicalJson,
  formatVectorJson,
  hybridPinOf,
  listTree,
  readPinFile,
  v2Place,
} from "./pq-v2-vectors.ts";
import {
  PQ_V3,
  V3_AUDITS,
  V3_PINS,
  V3_SIGNERS,
  V3_SINGLE_OBJECTS,
  checkV3Expected,
  evaluateEffectExtractV3,
  listV3VectorFiles,
  prepareV3AuditCall,
  projectV3AuditExpected,
  readV3PinFile,
  readV3SingleObjectFile,
  readV3VectorFile,
  referenceV3Expected,
  runV3AuditFile,
  v3AuditCommittedAgrees,
  v3AuditTableAgrees,
  v3SignerKeys,
  writeV3Expected,
  type V3AuditExpected,
  type V3Expected,
  type V3RecordKind,
  type V3Signer,
} from "./pq-v3-vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const goDir = join(root, "tools", "pq-interop");

/**
 * Independent list of the 18 single-object filenames from the table in
 * `tests/pq-v3-vectors.ts`. Kept separate from `V3_SINGLE_OBJECTS` and the Go
 * generator so removing a name from both still fails the inventory test.
 */
const FIXED_V3_SINGLE_OBJECTS: readonly string[] = Object.freeze([
  "c-last.json",
  "k-t-epoch0-full.json",
  "k-t-epoch0.json",
  "k-t-full.json",
  "k-t.json",
  "neg-bare.json",
  "neg-mark-grammar.json",
  "neg-mark-stripped.json",
  "neg-pair-sha384.json",
  "neg-pair-v1.json",
  "neg-stripped.json",
  "neg-t-64hex.json",
  "neg-x-64hex.json",
  "recovery.json",
  "rotation.json",
  "t-genesis.json",
  "t.json",
  "x-t.json",
]);

/**
 * Independent list of the nine audit filenames. Kept separate from
 * `V3_AUDITS` and the Go generator so removing a name from both still
 * fails the inventory test.
 */
const FIXED_V3_AUDITS: readonly string[] = Object.freeze([
  "neg-anchor-count.json",
  "neg-no-effect.json",
  "neg-range-start.json",
  "range-start-epoch0-full.json",
  "range-start-full-unpinned.json",
  "range-start-full.json",
  "range-start-genesis.json",
  "range-start.json",
  "range0-tail.json",
]);

/** SHA-256 of `interop/pq/v2/SHA256SUMS` (published with 0.25.0). */
const V2_SHA256SUMS_SHA256 = "5756e706ef8fbb94b4b35c87794b071035a2b4a11c1d17ff401302ede70d4cbc";

/**
 * SHA-256 of the sorted `(rel, status, stdout, stderr)` stream produced by the
 * standard-library Go runner across all 168 `interop/pq/v2` vector files.
 */
const V2_RUNNER_OUTPUT_SHA256 = "7de6c152a327e3cfe6bcdce4b6c2a238822f611825e97e9a96d99c9463f14dea";

/**
 * Literal COSE_Sign1 hex with `alg: -19`, `cty: CTY_BLINDED_RECEIPT`, empty
 * `kid`, and `typ: 1` (label 16). Classic half gives `content-type`; unchanged
 * as PQ half gives `pair-missing`.
 */
const LITERAL_BLINDED_TYP_HEX =
  "84582ca401320378226170706c69636174696f6e2f636564756c6f6e2d726563656970742b73642d63777404401001a04040";

let cachedGoTool: string | null | undefined;
let goBuildDir: string | undefined;

after(() => {
  if (goBuildDir !== undefined) {
    removeTempDir(goBuildDir);
    goBuildDir = undefined;
    cachedGoTool = undefined;
  }
});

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
  const dir = mkdtempSync(join(tmpdir(), "cedulon-v3-go-"));
  goBuildDir = dir;
  const bin = join(dir, process.platform === "win32" ? "pq-interop.exe" : "pq-interop");
  const built = spawnSync("go", ["build", "-C", goDir, "-o", bin, "."], {
    encoding: "utf8",
    env: { ...process.env, GOTOOLCHAIN: "local", GOPROXY: "off" },
    timeout: 120_000,
  });
  if (built.status !== 0) {
    assert.fail(`go build failed: ${built.stderr}`);
  }
  cachedGoTool = bin;
  return bin;
}

function runGo(bin: string, args: string[]): SpawnSyncReturns<string> {
  return spawnSync(bin, args, {
    encoding: "utf8",
    env: { ...process.env, GOTOOLCHAIN: "local", GOPROXY: "off" },
    timeout: 60_000,
  });
}

type JsonObj = Record<string, unknown>;

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

function readCommitted(name: string): JsonObj {
  return JSON.parse(readFileSync(join(PQ_V3, name), "utf8")) as JsonObj;
}

function sha512Bytes(b: Uint8Array): Buffer {
  return createHash("sha512").update(b).digest();
}

function sha384Bytes(b: Uint8Array): Buffer {
  return createHash("sha384").update(b).digest();
}

function sha256Bytes(b: Uint8Array): Buffer {
  return createHash("sha256").update(b).digest();
}

const v3KeyCache = new Map<V3Signer, ReturnType<typeof v3SignerKeys>>();
function keysOf(signer: V3Signer) {
  let k = v3KeyCache.get(signer);
  if (k === undefined) {
    k = v3SignerKeys(signer);
    v3KeyCache.set(signer, k);
  }
  return k;
}

function flipLastByte(b: Uint8Array): Uint8Array {
  const copy = Uint8Array.from(b);
  copy[copy.length - 1] = copy[copy.length - 1]! ^ 0x01;
  return copy;
}

function replaceSig(cose: Uint8Array, sig: Uint8Array): Uint8Array {
  const msg = decodeCoseSign1(cose);
  return encodeCoseSign1({ protectedHeader: msg.protectedHeader, unprotected: {}, payload: msg.payload, signature: sig });
}

function signCustomCose(opts: {
  payload: Uint8Array;
  signer: V3Signer;
  cty?: CborVal | "omit";
  alg?: CborVal | "omit";
  kid?: CborVal | "omit";
  extra?: Array<[CborVal, CborVal]>;
  headerOverride?: Uint8Array;
  unprotected?: CborVal;
  sigOverride?: Uint8Array;
}): Uint8Array {
  const k = keysOf(opts.signer);
  let header: Uint8Array;
  if (opts.headerOverride !== undefined) {
    header = opts.headerOverride;
  } else {
    const entries: Array<[CborVal, CborVal]> = [];
    if (opts.alg !== "omit") entries.push([1, opts.alg ?? COSE_ALG_ED25519]);
    if (opts.cty !== "omit") entries.push([3, opts.cty ?? CTY_DECISION_RECORD]);
    if (opts.kid !== "omit") entries.push([4, opts.kid ?? kidFromPublicKeyPem(k.ed.publicKeyPem)]);
    for (const e of opts.extra ?? []) entries.push(e);
    header = encodeCbor(cborMap(entries));
  }
  const sig = opts.sigOverride ?? pemSigner(k.ed.privateKeyPem, k.ed.publicKeyPem).sign(sigStructure(header, opts.payload));
  if (opts.unprotected !== undefined) {
    return encodeCbor([header, opts.unprotected, opts.payload, sig]);
  }
  return encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload: opts.payload, signature: sig });
}

function signCustomPqV2(opts: {
  payload: Uint8Array;
  classicBytes: Uint8Array;
  signer: V3Signer;
  cty?: CborVal | "omit";
  alg?: CborVal | "omit";
  kid?: CborVal | "omit";
  pair?: CborVal | "omit";
  extra?: Array<[CborVal, CborVal]>;
  headerOverride?: Uint8Array;
  unprotected?: CborVal;
  sigOverride?: Uint8Array;
}): Uint8Array {
  const k = keysOf(opts.signer);
  let header: Uint8Array;
  if (opts.headerOverride !== undefined) {
    header = opts.headerOverride;
  } else {
    const entries: Array<[CborVal, CborVal]> = [];
    if (opts.alg !== "omit") entries.push([1, opts.alg ?? COSE_ALG_ML_DSA_87]);
    if (opts.cty !== "omit") entries.push([3, opts.cty ?? CTY_DECISION_RECORD]);
    if (opts.kid !== "omit") entries.push([4, opts.kid ?? kidFromPublicKeyPem(k.ml.publicKeyPem)]);
    if (opts.pair !== "omit") {
      entries.push([
        "cedulon-pair",
        opts.pair ?? [2, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(sha512Bytes(opts.classicBytes))],
      ]);
    }
    for (const e of opts.extra ?? []) entries.push(e);
    header = encodeCbor(cborMap(entries));
  }
  const sig =
    opts.sigOverride ??
    pemPqSigner(k.ml.privateKeyPem, k.ml.publicKeyPem).sign(sigStructure(header, opts.payload));
  if (opts.unprotected !== undefined) {
    return encodeCbor([header, opts.unprotected, opts.payload, sig]);
  }
  return encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload: opts.payload, signature: sig });
}

function encodeDecisionPayload(claims: Record<string, CborVal>): Uint8Array {
  const map: Array<[CborVal, CborVal]> = [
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
  ];
  return encodeCbor(cborMap(map));
}

function encodeCheckpointPayload(
  claims: Record<string, unknown>,
  opts?: { transitionCbor?: CborVal; overrides?: Record<number, CborVal> },
): Uint8Array {
  const totalsObj = claims.totals as Record<string, string> | null;
  const totalsVal: CborVal =
    totalsObj === null ? null : cborMap(Object.keys(totalsObj).sort().map((k) => [k, totalsObj[k]!]));
  const overrides = opts?.overrides ?? {};
  const val = (label: number, fallback: CborVal): CborVal =>
    Object.hasOwn(overrides, label) ? overrides[label]! : fallback;
  const map: Array<[CborVal, CborVal]> = [
    [-70101, val(-70101, claims.epoch as CborVal)],
    [-70102, val(-70102, claims.startMs as CborVal)],
    [-70103, val(-70103, claims.endMs as CborVal)],
    [-70104, val(-70104, claims.receiptCount as CborVal)],
    [-70105, val(-70105, claims.chainHeadHash as CborVal)],
    [-70106, val(-70106, totalsVal)],
    [-70107, val(-70107, claims.prevCheckpointHash as CborVal)],
  ];
  if (opts?.transitionCbor !== undefined) {
    map.push([-70113, opts.transitionCbor]);
  } else if (Object.hasOwn(claims, "transition") && claims.transition !== undefined) {
    const tr = claims.transition as Record<string, CborVal>;
    map.push([
      -70113,
      cborMap(Object.keys(tr).sort().map((k) => [k, tr[k]!])),
    ]);
  }
  return encodeCbor(cborMap(map));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  return Uint8Array.from(Buffer.concat(parts.map((p) => Buffer.from(p))));
}

function cborHead(major: number, n: number): Uint8Array {
  const hi = major << 5;
  if (n < 24) return Uint8Array.of(hi | n);
  if (n < 256) return Uint8Array.of(hi | 24, n);
  if (n < 65536) {
    const b = Buffer.alloc(3);
    b[0] = hi | 25;
    b.writeUInt16BE(n, 1);
    return Uint8Array.from(b);
  }
  const b = Buffer.alloc(5);
  b[0] = hi | 26;
  b.writeUInt32BE(n, 1);
  return Uint8Array.from(b);
}

/** Map octets that keep caller order and allow a repeated key (encodeCbor refuses both). */
function rawCborMap(entries: ReadonlyArray<readonly [Uint8Array, Uint8Array]>): Uint8Array {
  return concatBytes(cborHead(5, entries.length), ...entries.flatMap(([k, v]) => [k, v]));
}

function coseFromParts(protectedHeader: Uint8Array, unprotected: CborVal, payload: Uint8Array, signature: CborVal): Uint8Array {
  return encodeCbor([protectedHeader, unprotected, payload, signature]);
}

function withTrailingOctet(bytes: Uint8Array): Uint8Array {
  return concatBytes(bytes, Uint8Array.of(0x00));
}

function fiveMemberCose(protectedHeader: Uint8Array, payload: Uint8Array, signature: CborVal, fifth: CborVal): Uint8Array {
  return encodeCbor([protectedHeader, cborMap([]), payload, signature, fifth]);
}

function parseGoV3Output(record: V3RecordKind, ran: SpawnSyncReturns<string>): V3Expected {
  if (ran.status !== 0 && ran.status !== 1) {
    assert.fail(`Go exited ${ran.status} for ${record}: stdout=${JSON.stringify(ran.stdout)} stderr=${JSON.stringify(ran.stderr)}`);
  }
  const parsed = JSON.parse(ran.stdout) as Record<string, unknown>;
  if (ran.status === 0) {
    assert.deepEqual(parsed, { verdict: "accepted" });
    return { verdict: "accepted" };
  }
  if (record === "decision-record-classic") {
    assert.deepEqual(parsed, { verdict: "refused" });
    return { verdict: "refused" };
  }
  assert.equal(parsed.verdict, "refused");
  assert.equal(typeof parsed.code, "string");
  assert.equal(typeof parsed.detail, "string");
  assert.deepEqual(Object.keys(parsed).sort(), ["code", "detail", "verdict"]);
  return { verdict: "refused", code: parsed.code as string, detail: parsed.detail as string };
}

function assertBothAgree(
  bin: string,
  dir: string,
  caseName: string,
  doc: JsonObj,
  want: V3Expected,
): void {
  const bytes = Buffer.from(`${JSON.stringify(doc, null, 2)}\n`, "utf8");
  const parsed = readV3SingleObjectFile(bytes, `${caseName}.json`);
  const tsGot = referenceV3Expected(parsed, V3_PINS);
  assert.equal(
    canonicalJson(tsGot),
    canonicalJson(want),
    `${caseName}: TypeScript gave ${canonicalJson(tsGot)}, want ${canonicalJson(want)}`,
  );
  const path = join(dir, `${caseName}.json`);
  writeFileSync(path, bytes);
  const ran = runGo(bin, ["verify", "-record", parsed.record, "-receipt", path, "-pins", V3_PINS]);
  const goGot = parseGoV3Output(parsed.record, ran);
  assert.equal(
    canonicalJson(goGot),
    canonicalJson(tsGot),
    `${caseName}: Go gave ${canonicalJson(goGot)}, TypeScript gave ${canonicalJson(tsGot)} (stderr: ${ran.stderr.trim()})`,
  );
}

const refused = (code: string, detail: string): V3Expected => ({ verdict: "refused", code, detail });
const H64 = "a".repeat(64);
const H128Wrong = "b".repeat(128);

type SingleCaseSpec = {
  readonly name: string;
  readonly want: V3Expected;
  readonly build: () => JsonObj;
};

type PairCaseSpec = {
  readonly name: string;
  readonly wantFirst: V3Expected;
  readonly wantSecond: V3Expected;
  readonly buildBoth: () => JsonObj;
  readonly buildSecondOnly: () => JsonObj;
};

function buildDecisionCases(): {
  singleCases: readonly SingleCaseSpec[];
  pairCases: readonly PairCaseSpec[];
  extraCases: ReadonlyArray<readonly [string, () => JsonObj, V3Expected]>;
} {
  const base = readCommitted("t.json");
  const baseRec = ((base.input as JsonObj).evidence as JsonObj).record as JsonObj;
  const baseReceipt = baseRec.receipt as JsonObj;
  const baseClaims = baseReceipt.claims as Record<string, CborVal>;
  const baseClassic = Buffer.from(baseReceipt.coseHex as string, "hex");
  const basePayload = decodeCoseSign1(baseClassic).payload;
  const basePq = Buffer.from(baseRec.pqCoseHex as string, "hex");

  const withRecord = (mut: (doc: JsonObj, rec: JsonObj, receipt: JsonObj) => void): JsonObj => {
    const doc = clone(base);
    const rec = ((doc.input as JsonObj).evidence as JsonObj).record as JsonObj;
    const receipt = rec.receipt as JsonObj;
    mut(doc, rec, receipt);
    return doc;
  };

  // Re-binds PQ pair to classicBytes whenever classic COSE bytes change (unless pqOverride is passed).
  const withClassicAndPq = (
    classicBytes: Uint8Array,
    pqOverride?: Uint8Array,
  ): JsonObj => {
    const pq =
      pqOverride ??
      signCustomPqV2({ payload: basePayload, classicBytes, signer: "issuer", cty: CTY_DECISION_RECORD });
    return withRecord((_d, rec, rcpt) => {
      rcpt.coseHex = Buffer.from(classicBytes).toString("hex");
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
    });
  };

  const resignDecision = (
    signedClaims: Record<string, CborVal>,
    presentedClaims: Record<string, unknown> = signedClaims,
    opts?: { classic?: Uint8Array; pq?: Uint8Array; signer?: V3Signer },
  ): JsonObj => {
    const signer = opts?.signer ?? "issuer";
    const payload = encodeDecisionPayload(signedClaims);
    const classic = opts?.classic ?? signCustomCose({ payload, signer, cty: CTY_DECISION_RECORD });
    const pq = opts?.pq ?? signCustomPqV2({ payload, classicBytes: classic, signer, cty: CTY_DECISION_RECORD });
    return withRecord((_d, rec, receipt) => {
      receipt.claims = presentedClaims;
      receipt.coseHex = Buffer.from(classic).toString("hex");
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
    });
  };

  const classicWith = (opts: Omit<Parameters<typeof signCustomCose>[0], "payload" | "signer">) =>
    signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_DECISION_RECORD, ...opts });
  const pqWith = (
    classicBytes: Uint8Array,
    opts: Omit<Parameters<typeof signCustomPqV2>[0], "payload" | "classicBytes" | "signer">,
  ) => signCustomPqV2({ payload: basePayload, classicBytes, signer: "issuer", cty: CTY_DECISION_RECORD, ...opts });

  const singleCases: SingleCaseSpec[] = [
    {
      name: "d-receipt-extra-member",
      want: refused("pq-suite-mismatch", "wrapper-members"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.extra = 1; }),
    },
    {
      name: "d-wrapper-type",
      want: refused("pq-suite-mismatch", "wrapper-type"),
      build: () => withRecord((d) => { ((d.input as JsonObj).evidence as JsonObj).record = "not-obj"; }),
    },
    {
      name: "d-legacy-object",
      want: refused("pq-signature-missing", "legacy-object"),
      build: () => withRecord((d, r) => { ((d.input as JsonObj).evidence as JsonObj).record = r.receipt; }),
    },
    {
      name: "d-no-hybrid-not-classic",
      want: refused("pq-suite-mismatch", "wrapper-members"),
      build: () => withRecord((d) => { ((d.input as JsonObj).evidence as JsonObj).record = { foo: 1 }; }),
    },
    {
      name: "d-wrapper-version",
      want: refused("pq-suite-mismatch", "wrapper-version"),
      build: () => withRecord((_d, r) => { r.hybrid = 2; }),
    },
    {
      name: "d-wrapper-role-other",
      want: refused("pq-suite-mismatch", "wrapper-role"),
      build: () => withRecord((_d, r) => { r.checkpoint = r.receipt; delete r.receipt; }),
    },
    {
      name: "d-wrapper-extra",
      want: refused("pq-suite-mismatch", "wrapper-members"),
      build: () => withRecord((_d, r) => { r.extra = 1; }),
    },
    {
      name: "d-wrapper-role-bad",
      want: refused("pq-suite-mismatch", "wrapper-role"),
      build: () => withRecord((_d, r) => { r.receipt = 123; }),
    },
    {
      name: "d-pq-absent-empty",
      want: refused("pq-signature-missing", "pq-absent"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = ""; }),
    },
    {
      name: "d-pq-hex-type",
      want: refused("pq-signature-bad", "pq-hex-type"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = 42; }),
    },
    // Too long, odd, and uppercase at once -> pq-hex-too-long before hex-odd or hex-not-lowercase.
    {
      name: "d-pq-hex-too-long-odd-upper",
      want: refused("pq-signature-bad", "pq-hex-too-long"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = "A".repeat(131073); }),
    },
    {
      name: "d-classic-hex-absent",
      want: refused("pq-suite-mismatch", "classic-hex-absent"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = ""; }),
    },
    {
      name: "d-classic-hex-too-long",
      want: refused("pq-suite-mismatch", "classic-hex-too-long"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "a".repeat(131074); }),
    },
    {
      name: "d-classic-hex-odd",
      want: refused("pq-suite-mismatch", "hex-odd"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "abc"; }),
    },
    {
      name: "d-classic-hex-upper",
      want: refused("pq-suite-mismatch", "hex-not-lowercase"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "AABB"; }),
    },
    {
      name: "d-classic-hex-not-hex",
      want: refused("pq-suite-mismatch", "hex-not-hex"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "zzzz"; }),
    },
    {
      name: "d-classic-cbor-trailing",
      want: refused("pq-suite-mismatch", "cbor-trailing"),
      build: () => withClassicAndPq(withTrailingOctet(baseClassic)),
    },
    {
      name: "d-classic-cbor-not-array",
      want: refused("pq-suite-mismatch", "cbor-not-array"),
      build: () => withClassicAndPq(encodeCbor(cborMap([]))),
    },
    {
      name: "d-classic-sign1-length",
      want: refused("pq-suite-mismatch", "cose-sign1-length"),
      build: () => withClassicAndPq(encodeCbor([new Uint8Array(0), cborMap([]), new Uint8Array(0)])),
    },
    {
      name: "d-classic-sign1-protected-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "d-classic-sign1-payload-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), 42, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "d-classic-sign1-signature-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), basePayload, 42])),
    },
    {
      name: "d-classic-sign1-unprotected-type",
      want: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      build: () => withClassicAndPq(classicWith({ unprotected: 42 })),
    },
    {
      name: "d-classic-sign1-unprotected-not-empty",
      want: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      build: () => withClassicAndPq(classicWith({ unprotected: cborMap([[1, 2]]) })),
    },
    {
      name: "d-classic-header-cbor-decode",
      want: refused("pq-suite-mismatch", "cbor-unsupported"),
      build: () => withClassicAndPq(classicWith({ headerOverride: Uint8Array.of(0xff) })),
    },
    {
      name: "d-classic-header-map",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ headerOverride: encodeCbor(42) })),
    },
    {
      name: "d-classic-header-crit-not-array",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, 1]] })),
    },
    {
      name: "d-classic-header-crit-empty",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, []]] })),
    },
    {
      name: "d-classic-header-crit-label-type",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, ["alg"]]] })),
    },
    {
      name: "d-classic-header-crit-unknown",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, [99]]] })),
    },
    {
      name: "d-classic-header-crit-repeated",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, [1, 1]]] })),
    },
    {
      name: "d-classic-header-crit-absent",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "omit", extra: [[2, [1]]] })),
    },
    {
      name: "d-classic-header-alg-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "omit" })),
    },
    {
      name: "d-classic-header-alg-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "ed25519" })),
    },
    {
      name: "d-classic-header-cty-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ cty: "omit" })),
    },
    {
      name: "d-classic-header-cty-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ cty: 42 })),
    },
    {
      name: "d-classic-header-kid-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ kid: "omit" })),
    },
    {
      name: "d-classic-header-kid-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ kid: "not-bytes" })),
    },
    {
      name: "d-pq-hex-odd",
      want: refused("pq-signature-bad", "hex-odd"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = "abc"; }),
    },
    {
      name: "d-pq-hex-upper",
      want: refused("pq-signature-bad", "hex-not-lowercase"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = "AABB"; }),
    },
    {
      name: "d-pq-hex-not-hex",
      want: refused("pq-signature-bad", "hex-not-hex"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = "zzzz"; }),
    },
    {
      name: "d-pq-cbor-trailing",
      want: refused("pq-signature-bad", "cbor-trailing"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(withTrailingOctet(basePq)).toString("hex"); }),
    },
    {
      name: "d-pq-cbor-not-array",
      want: refused("pq-signature-bad", "cbor-not-array"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor(cborMap([]))).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-length",
      want: refused("pq-signature-bad", "cose-sign1-length"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor([new Uint8Array(0), cborMap([]), new Uint8Array(0)])).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-protected-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature])).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-payload-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), 42, decodeCoseSign1(basePq).signature])).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-signature-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), basePayload, 42])).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-unprotected-type",
      want: refused("pq-signature-bad", "cose-sign1-unprotected"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: 42 })).toString("hex"); }),
    },
    {
      name: "d-pq-sign1-unprotected-not-empty",
      want: refused("pq-signature-bad", "cose-sign1-unprotected"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: cborMap([[1, 2]]) })).toString("hex"); }),
    },
    {
      name: "d-pq-header-cbor-decode",
      want: refused("pq-signature-bad", "cbor-unsupported"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: Uint8Array.of(0xff) })).toString("hex"); }),
    },
    {
      name: "d-pq-header-map",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: encodeCbor(42) })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-not-array",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, 1]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-empty",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, []]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-label-type",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, ["alg"]]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-unknown",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [99]]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-repeated",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [1, 1]]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-crit-absent",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "omit", extra: [[2, [1]]] })).toString("hex"); }),
    },
    {
      name: "d-pq-header-alg-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "omit" })).toString("hex"); }),
    },
    {
      name: "d-pq-header-alg-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "ml-dsa-87" })).toString("hex"); }),
    },
    {
      name: "d-pq-header-cty-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: "omit" })).toString("hex"); }),
    },
    {
      name: "d-pq-header-cty-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: 42 })).toString("hex"); }),
    },
    {
      name: "d-pq-header-kid-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { kid: "omit" })).toString("hex"); }),
    },
    {
      name: "d-pq-header-kid-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { kid: "not-bytes" })).toString("hex"); }),
    },
    {
      name: "d-classic-receipt-typ",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] })),
    },
    {
      name: "d-classic-pair-label",
      want: refused("pq-suite-mismatch", "classic-pair-label"),
      build: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
    },
    {
      name: "d-classic-extra-label",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withClassicAndPq(classicWith({ extra: [[99, 1]] })),
    },
    {
      name: "d-pq-extra-label",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[99, 1]] })).toString("hex"); }),
    },
    {
      name: "d-pq-pair-missing",
      want: refused("pq-suite-mismatch", "pair-missing"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit" })).toString("hex"); }),
    },
    {
      name: "d-classic-alg",
      want: refused("pq-suite-mismatch", "classic-alg"),
      build: () => withClassicAndPq(classicWith({ alg: -7 })),
    },
    {
      name: "d-pq-alg",
      want: refused("pq-suite-mismatch", "pq-alg"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: -49 })).toString("hex"); }),
    },
    {
      name: "d-classic-content-type",
      want: refused("pq-suite-mismatch", "content-type"),
      build: () => withClassicAndPq(classicWith({ cty: CTY_CHECKPOINT })),
    },
    {
      name: "d-pq-content-type",
      want: refused("pq-suite-mismatch", "content-type"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: CTY_CHECKPOINT })).toString("hex"); }),
    },
    {
      name: "d-payload-mismatch",
      want: refused("pq-suite-mismatch", "payload"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer" })).toString("hex"); }),
    },
    {
      name: "d-pair-not-array",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: 2 })).toString("hex"); }),
    },
    {
      name: "d-pair-length",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50]] })).toString("hex"); }),
    },
    {
      name: "d-pair-algs-not-array",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, -19, new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-algs-length",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-alg0",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-7, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-alg1",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -49], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-version-other",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [3, [-19, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-digest-type",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], 1] })).toString("hex"); }),
    },
    {
      name: "d-pair-v1-len48",
      want: refused("pq-suite-mismatch", "pair-version"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [1, [-19, -50], new Uint8Array(sha384Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-v1-len-other",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [1, [-19, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-v2-len",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], new Uint8Array(sha384Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-pair-digest",
      want: refused("pq-suite-mismatch", "pair-digest"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "d-claims-payload-decode",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => {
        const payload = withTrailingOctet(basePayload);
        const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_DECISION_RECORD });
        const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
        return withClassicAndPq(classic, pq);
      },
    },
    {
      name: "d-claims-payload-map",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => {
        const payload = encodeCbor([1, 2, 3]);
        const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_DECISION_RECORD });
        const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
        return withClassicAndPq(classic, pq);
      },
    },
    {
      name: "d-claims-decider-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, decider: 7 }),
    },
    {
      name: "d-claims-subject-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, subject: 7 }),
    },
    {
      name: "d-claims-request-hash-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, requestHash: null }),
    },
    {
      name: "d-claims-policy-hash-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, policyHash: 7 }),
    },
    {
      name: "d-claims-inputs-hash-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, inputsHash: 7 }),
    },
    {
      name: "d-claims-decode-decision",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, decision: "maybe" }),
    },
    {
      name: "d-claims-reason-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, reasonCode: 7 }),
    },
    {
      name: "d-claims-ref-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, ref: 7 }),
    },
    {
      name: "d-claims-effect-hash-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, effectHash: 7 }),
    },
    {
      name: "d-claims-timestamp-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, timestampMs: "1" }),
    },
    {
      name: "d-claims-nonce-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, nonce: 7 }),
    },
    {
      name: "d-claims-prev-hash-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, prevRecordHash: 7 }),
    },
    {
      name: "d-claims-effect-class-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignDecision({ ...baseClaims, effectClass: 7 }),
    },
    {
      name: "d-claims-malformed-req",
      want: refused("pq-suite-mismatch", "malformed-request-hash"),
      build: () => resignDecision({ ...baseClaims, requestHash: H64 }),
    },
    {
      name: "d-claims-malformed-pol",
      want: refused("pq-suite-mismatch", "malformed-policy-hash"),
      build: () => resignDecision({ ...baseClaims, policyHash: H64 }),
    },
    {
      name: "d-claims-malformed-inp",
      want: refused("pq-suite-mismatch", "malformed-inputs-hash"),
      build: () => resignDecision({ ...baseClaims, inputsHash: H64 }),
    },
    {
      name: "d-claims-malformed-eff",
      want: refused("pq-suite-mismatch", "malformed-effect-hash"),
      build: () => resignDecision({ ...baseClaims, effectHash: H64 }),
    },
    {
      name: "d-claims-malformed-prev",
      want: refused("pq-suite-mismatch", "malformed-prev-record-hash"),
      build: () => resignDecision({ ...baseClaims, prevRecordHash: H64 }),
    },
    {
      name: "d-claims-negative-ts",
      want: refused("pq-suite-mismatch", "decision-record-timestamp"),
      build: () => resignDecision({ ...baseClaims, timestampMs: -1 }),
    },
    {
      name: "d-claims-allow-no-ref",
      want: refused("pq-suite-mismatch", "allow-requires-ref"),
      build: () => resignDecision({ ...baseClaims, ref: null }),
    },
    {
      name: "d-claims-allow-no-eff",
      want: refused("pq-suite-mismatch", "allow-requires-effect-hash"),
      build: () => resignDecision({ ...baseClaims, effectHash: null }),
    },
    {
      name: "d-claims-allow-no-class",
      want: refused("pq-suite-mismatch", "allow-requires-effect-class"),
      build: () => resignDecision({ ...baseClaims, effectClass: null }),
    },
    {
      name: "d-claims-deny-with-eff",
      want: refused("pq-suite-mismatch", "refusal-carries-effect-hash"),
      build: () => resignDecision({ ...baseClaims, decision: "deny" }),
    },
    {
      name: "d-claims-presented-object",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withRecord((_d, _r, rcpt) => { rcpt.claims = "x"; }),
    },
    {
      name: "d-claims-presented-extra",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withRecord((_d, _r, rcpt) => { (rcpt.claims as JsonObj).extra = "x"; }),
    },
    {
      name: "d-claims-presented-present",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withRecord((_d, _r, rcpt) => {
        const claims = rcpt.claims as JsonObj;
        claims.other = claims.reasonCode;
        delete claims.reasonCode;
      }),
    },
    {
      name: "d-claims-presented-diff",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withRecord((_d, _r, rcpt) => { (rcpt.claims as JsonObj).reasonCode = "tampered"; }),
    },
    {
      name: "d-kid-wrong-pin",
      want: refused("issuer-key-mismatch", "kid"),
      build: () => withRecord((d) => { ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] }; }),
    },
    {
      name: "d-pq-sig-len",
      want: refused("pq-signature-bad", "pq-signature-length"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex"); }),
    },
    {
      name: "d-classic-sig-len",
      want: refused("classic-signature-bad", "classic-signature-length"),
      build: () => withClassicAndPq(replaceSig(baseClassic, new Uint8Array(10))),
    },
    {
      name: "d-classic-verify",
      want: refused("classic-signature-bad", "classic-verify"),
      build: () => withClassicAndPq(replaceSig(baseClassic, flipLastByte(decodeCoseSign1(baseClassic).signature))),
    },
    {
      name: "d-pq-verify",
      want: refused("pq-signature-bad", "pq-verify"),
      build: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(replaceSig(basePq, flipLastByte(decodeCoseSign1(basePq).signature))).toString("hex"); }),
    },
  ];

  const pairCases: PairCaseSpec[] = [
    {
      name: "dp-ver-vs-role-other",
      wantFirst: refused("pq-suite-mismatch", "wrapper-version"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-role"),
      buildBoth: () => withRecord((_d, r) => { r.hybrid = 2; r.checkpoint = r.receipt; delete r.receipt; }),
      buildSecondOnly: () => withRecord((_d, r) => { r.checkpoint = r.receipt; delete r.receipt; }),
    },
    {
      name: "dp-role-other-vs-members",
      wantFirst: refused("pq-suite-mismatch", "wrapper-role"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-members"),
      buildBoth: () => withRecord((_d, r) => { r.checkpoint = r.receipt; delete r.receipt; r.extra = 1; }),
      buildSecondOnly: () => withRecord((_d, r) => { r.extra = 1; }),
    },
    {
      name: "dp-members-vs-role-type",
      wantFirst: refused("pq-suite-mismatch", "wrapper-members"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-role"),
      buildBoth: () => withRecord((_d, r) => { r.extra = 1; r.receipt = 123; }),
      buildSecondOnly: () => withRecord((_d, r) => { r.receipt = 123; }),
    },
    {
      name: "dp-role-type-vs-pq-absent",
      wantFirst: refused("pq-suite-mismatch", "wrapper-role"),
      wantSecond: refused("pq-signature-missing", "pq-absent"),
      buildBoth: () => withRecord((_d, r) => { r.receipt = 123; delete r.pqCoseHex; }),
      buildSecondOnly: () => withRecord((_d, r) => { delete r.pqCoseHex; }),
    },
    {
      name: "dp-pqlen-vs-cabsent",
      wantFirst: refused("pq-signature-bad", "pq-hex-too-long"),
      wantSecond: refused("pq-suite-mismatch", "classic-hex-absent"),
      buildBoth: () => withRecord((_d, r, rcpt) => { r.pqCoseHex = "A".repeat(131073); rcpt.coseHex = ""; }),
      buildSecondOnly: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = ""; }),
    },
    {
      name: "dp-clen-vs-codd",
      wantFirst: refused("pq-suite-mismatch", "classic-hex-too-long"),
      wantSecond: refused("pq-suite-mismatch", "hex-odd"),
      buildBoth: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "a".repeat(131073); }),
      buildSecondOnly: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "aaa"; }),
    },
    {
      name: "dp-codd-vs-clower",
      wantFirst: refused("pq-suite-mismatch", "hex-odd"),
      wantSecond: refused("pq-suite-mismatch", "hex-not-lowercase"),
      buildBoth: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "AAA"; }),
      buildSecondOnly: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "AAAA"; }),
    },
    {
      name: "dp-clower-vs-cchars",
      wantFirst: refused("pq-suite-mismatch", "hex-not-lowercase"),
      wantSecond: refused("pq-suite-mismatch", "hex-not-hex"),
      buildBoth: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "ZZ"; }),
      buildSecondOnly: () => withRecord((_d, _r, rcpt) => { rcpt.coseHex = "zz"; }),
    },
    {
      name: "dp-ckid-vs-pqodd",
      wantFirst: refused("pq-suite-mismatch", "cose-protected-header"),
      wantSecond: refused("pq-signature-bad", "hex-odd"),
      buildBoth: () => withRecord((_d, r, rcpt) => {
        rcpt.coseHex = Buffer.from(classicWith({ kid: "omit" })).toString("hex");
        r.pqCoseHex = "abc";
      }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = "abc"; }),
    },
    {
      name: "dp-pqodd-vs-pqlower",
      wantFirst: refused("pq-signature-bad", "hex-odd"),
      wantSecond: refused("pq-signature-bad", "hex-not-lowercase"),
      buildBoth: () => withRecord((_d, r) => { r.pqCoseHex = "AAA"; }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = "AAAA"; }),
    },
    {
      name: "dp-pqlower-vs-pqchars",
      wantFirst: refused("pq-signature-bad", "hex-not-lowercase"),
      wantSecond: refused("pq-signature-bad", "hex-not-hex"),
      buildBoth: () => withRecord((_d, r) => { r.pqCoseHex = "ZZ"; }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = "zz"; }),
    },
    {
      name: "dp-pqkid-vs-creceipt-pres",
      wantFirst: refused("pq-signature-bad", "cose-protected-header"),
      wantSecond: refused("pq-suite-mismatch", "protected-label"),
      buildBoth: () => {
        const badClassic = classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] });
        return withClassicAndPq(badClassic, pqWith(badClassic, { kid: "omit" }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] })),
    },
    {
      name: "dp-creceipt-pres-vs-cpair",
      wantFirst: refused("pq-suite-mismatch", "protected-label"),
      wantSecond: refused("pq-suite-mismatch", "classic-pair-label"),
      buildBoth: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1], ["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
    },
    {
      name: "dp-cpair-vs-cunknown",
      wantFirst: refused("pq-suite-mismatch", "classic-pair-label"),
      wantSecond: refused("pq-suite-mismatch", "protected-label"),
      // "dedulon-pair" (12 UTF-8 bytes) sorts after "cedulon-pair" in deterministic CBOR.
      buildBoth: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]], ["dedulon-pair", 1]] })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ extra: [["dedulon-pair", 1]] })),
    },
    {
      name: "dp-pqunknown-vs-pairmissing",
      wantFirst: refused("pq-suite-mismatch", "protected-label"),
      wantSecond: refused("pq-suite-mismatch", "pair-missing"),
      buildBoth: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit", extra: [[99, 1]] })).toString("hex"); }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit" })).toString("hex"); }),
    },
    {
      name: "dp-pairmissing-vs-calg",
      wantFirst: refused("pq-suite-mismatch", "pair-missing"),
      wantSecond: refused("pq-suite-mismatch", "classic-alg"),
      buildBoth: () => {
        const badClassic = classicWith({ alg: -7 });
        return withClassicAndPq(badClassic, pqWith(badClassic, { pair: "omit" }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ alg: -7 })),
    },
    {
      name: "dp-calg-vs-pqalg",
      wantFirst: refused("pq-suite-mismatch", "classic-alg"),
      wantSecond: refused("pq-suite-mismatch", "pq-alg"),
      buildBoth: () => {
        const badClassic = classicWith({ alg: -7 });
        return withClassicAndPq(badClassic, pqWith(badClassic, { alg: -49 }));
      },
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: -49 })).toString("hex"); }),
    },
    {
      name: "dp-pqalg-vs-classic-cty",
      wantFirst: refused("pq-suite-mismatch", "pq-alg"),
      wantSecond: refused("pq-suite-mismatch", "content-type"),
      buildBoth: () => {
        const badClassic = classicWith({ cty: CTY_CHECKPOINT });
        return withClassicAndPq(badClassic, pqWith(badClassic, { alg: -49 }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ cty: CTY_CHECKPOINT })),
    },
    {
      name: "dp-pqcty-vs-payload",
      wantFirst: refused("pq-suite-mismatch", "content-type"),
      wantSecond: refused("pq-suite-mismatch", "payload"),
      buildBoth: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_CHECKPOINT })).toString("hex"); }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_DECISION_RECORD })).toString("hex"); }),
    },
    {
      name: "dp-payload-vs-pair",
      wantFirst: refused("pq-suite-mismatch", "payload"),
      wantSecond: refused("pq-suite-mismatch", "pair-value"),
      buildBoth: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", pair: 2 })).toString("hex"); }),
      buildSecondOnly: () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: 2 })).toString("hex"); }),
    },
    {
      name: "dp-pair-vs-claims-decode",
      wantFirst: refused("pq-suite-mismatch", "pair-digest"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => {
        const payload = withTrailingOctet(basePayload);
        const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_DECISION_RECORD });
        const pq = signCustomPqV2({
          payload,
          classicBytes: classic,
          signer: "issuer",
          cty: CTY_DECISION_RECORD,
          pair: [2, [-19, -50], flipLastByte(sha512Bytes(classic))],
        });
        return withClassicAndPq(classic, pq);
      },
      buildSecondOnly: () => {
        const payload = withTrailingOctet(basePayload);
        const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_DECISION_RECORD });
        const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
        return withClassicAndPq(classic, pq);
      },
    },
    {
      name: "dp-req-vs-pol",
      wantFirst: refused("pq-suite-mismatch", "malformed-request-hash"),
      wantSecond: refused("pq-suite-mismatch", "malformed-policy-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, requestHash: H64, policyHash: H64 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, policyHash: H64 }),
    },
    {
      name: "dp-pol-vs-inp",
      wantFirst: refused("pq-suite-mismatch", "malformed-policy-hash"),
      wantSecond: refused("pq-suite-mismatch", "malformed-inputs-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, policyHash: H64, inputsHash: H64 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, inputsHash: H64 }),
    },
    {
      name: "dp-inp-vs-eff",
      wantFirst: refused("pq-suite-mismatch", "malformed-inputs-hash"),
      wantSecond: refused("pq-suite-mismatch", "malformed-effect-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, inputsHash: H64, effectHash: H64 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, effectHash: H64 }),
    },
    {
      name: "dp-eff-vs-prev",
      wantFirst: refused("pq-suite-mismatch", "malformed-effect-hash"),
      wantSecond: refused("pq-suite-mismatch", "malformed-prev-record-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, effectHash: H64, prevRecordHash: H64 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, prevRecordHash: H64 }),
    },
    {
      name: "dp-prev-vs-ts",
      wantFirst: refused("pq-suite-mismatch", "malformed-prev-record-hash"),
      wantSecond: refused("pq-suite-mismatch", "decision-record-timestamp"),
      buildBoth: () => resignDecision({ ...baseClaims, prevRecordHash: H64, timestampMs: -1 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, timestampMs: -1 }),
    },
    // Allow decision branch
    {
      name: "dp-ts-vs-allow-ref",
      wantFirst: refused("pq-suite-mismatch", "decision-record-timestamp"),
      wantSecond: refused("pq-suite-mismatch", "allow-requires-ref"),
      buildBoth: () => resignDecision({ ...baseClaims, timestampMs: -1, ref: null }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, ref: null }),
    },
    {
      name: "dp-allow-ref-vs-eff",
      wantFirst: refused("pq-suite-mismatch", "allow-requires-ref"),
      wantSecond: refused("pq-suite-mismatch", "allow-requires-effect-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, ref: null, effectHash: null }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, effectHash: null }),
    },
    {
      name: "dp-allow-eff-vs-class",
      wantFirst: refused("pq-suite-mismatch", "allow-requires-effect-hash"),
      wantSecond: refused("pq-suite-mismatch", "allow-requires-effect-class"),
      buildBoth: () => resignDecision({ ...baseClaims, effectHash: null, effectClass: null }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, effectClass: null }),
    },
    {
      name: "dp-allow-class-vs-presented",
      wantFirst: refused("pq-suite-mismatch", "allow-requires-effect-class"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => {
        const doc = resignDecision({ ...baseClaims, effectClass: null });
        ((((doc.input as JsonObj).evidence as JsonObj).record as JsonObj).receipt as JsonObj).claims = "x";
        return doc;
      },
      buildSecondOnly: () => withRecord((_d, _r, rcpt) => { rcpt.claims = "x"; }),
    },
    // Refusal (deny/defer) decision branch
    {
      name: "dp-ts-vs-refusal-eff",
      wantFirst: refused("pq-suite-mismatch", "decision-record-timestamp"),
      wantSecond: refused("pq-suite-mismatch", "refusal-carries-effect-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, decision: "deny", timestampMs: -1 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, decision: "deny" }),
    },
    {
      name: "dp-refusal-eff-vs-presented",
      wantFirst: refused("pq-suite-mismatch", "refusal-carries-effect-hash"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => {
        const doc = resignDecision({ ...baseClaims, decision: "deny" });
        ((((doc.input as JsonObj).evidence as JsonObj).record as JsonObj).receipt as JsonObj).claims = "x";
        return doc;
      },
      buildSecondOnly: () => {
        const doc = resignDecision({ ...baseClaims, decision: "deny", effectHash: null });
        ((((doc.input as JsonObj).evidence as JsonObj).record as JsonObj).receipt as JsonObj).claims = "x";
        return doc;
      },
    },
    {
      name: "dp-presented-vs-kid",
      wantFirst: refused("pq-suite-mismatch", "claims"),
      wantSecond: refused("issuer-key-mismatch", "kid"),
      buildBoth: () => withRecord((d, _r, rcpt) => {
        (rcpt.claims as JsonObj).reasonCode = "tampered";
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
      }),
      buildSecondOnly: () => withRecord((d) => {
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
      }),
    },
    {
      name: "dp-kid-vs-pqsiglen",
      wantFirst: refused("issuer-key-mismatch", "kid"),
      wantSecond: refused("pq-signature-bad", "pq-signature-length"),
      buildBoth: () => withRecord((d, r) => {
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
        r.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex");
      }),
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex");
      }),
    },
    {
      name: "dp-pqsiglen-vs-csiglen",
      wantFirst: refused("pq-signature-bad", "pq-signature-length"),
      wantSecond: refused("classic-signature-bad", "classic-signature-length"),
      buildBoth: () => {
        const badClassic = replaceSig(baseClassic, new Uint8Array(10));
        const pq = replaceSig(pqWith(badClassic, {}), new Uint8Array(10));
        return withClassicAndPq(badClassic, pq);
      },
      buildSecondOnly: () => withClassicAndPq(replaceSig(baseClassic, new Uint8Array(10))),
    },
    {
      name: "dp-cverify-vs-pqverify",
      wantFirst: refused("classic-signature-bad", "classic-verify"),
      wantSecond: refused("pq-signature-bad", "pq-verify"),
      buildBoth: () => {
        const badClassic = replaceSig(baseClassic, flipLastByte(decodeCoseSign1(baseClassic).signature));
        const pq = pqWith(badClassic, {});
        const badPq = replaceSig(pq, flipLastByte(decodeCoseSign1(pq).signature));
        return withClassicAndPq(badClassic, badPq);
      },
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(replaceSig(basePq, flipLastByte(decodeCoseSign1(basePq).signature))).toString("hex");
      }),
    },
    {
      name: "dp-classic-len-vs-hdr-type",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-length"),
      wantSecond: refused("pq-suite-mismatch", "cose-sign1-types"),
      buildBoth: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature, 0])),
      buildSecondOnly: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "dp-pq-len-vs-hdr-type",
      wantFirst: refused("pq-signature-bad", "cose-sign1-length"),
      wantSecond: refused("pq-signature-bad", "cose-sign1-types"),
      buildBoth: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature, 0])).toString("hex");
      }),
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature])).toString("hex");
      }),
    },
    {
      name: "dp-classic-sig-vs-unprot",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-types"),
      wantSecond: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      buildBoth: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, 42, basePayload, 42])),
      buildSecondOnly: () => withClassicAndPq(classicWith({ unprotected: 42 })),
    },
    {
      name: "dp-pq-sig-vs-unprot",
      wantFirst: refused("pq-signature-bad", "cose-sign1-types"),
      wantSecond: refused("pq-signature-bad", "cose-sign1-unprotected"),
      buildBoth: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, 42, basePayload, 42])).toString("hex");
      }),
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: 42 })).toString("hex");
      }),
    },
    {
      name: "dp-classic-unprot-vs-hdr-decode",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      wantSecond: refused("pq-suite-mismatch", "cbor-unsupported"),
      buildBoth: () => withClassicAndPq(classicWith({ unprotected: cborMap([[1, 2]]), headerOverride: Uint8Array.of(0xff) })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ headerOverride: Uint8Array.of(0xff) })),
    },
    {
      name: "dp-pq-unprot-vs-hdr-decode",
      wantFirst: refused("pq-signature-bad", "cose-sign1-unprotected"),
      wantSecond: refused("pq-signature-bad", "cbor-unsupported"),
      buildBoth: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: cborMap([[1, 2]]), headerOverride: Uint8Array.of(0xff) })).toString("hex");
      }),
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: Uint8Array.of(0xff) })).toString("hex");
      }),
    },
    {
      name: "dp-effect-class-vs-req-hash",
      wantFirst: refused("pq-suite-mismatch", "claims"),
      wantSecond: refused("pq-suite-mismatch", "malformed-request-hash"),
      buildBoth: () => resignDecision({ ...baseClaims, effectClass: 7, requestHash: H64 }),
      buildSecondOnly: () => resignDecision({ ...baseClaims, requestHash: H64 }),
    },
    {
      name: "dp-pair-v2-len-vs-digest",
      wantFirst: refused("pq-suite-mismatch", "pair-value"),
      wantSecond: refused("pq-suite-mismatch", "pair-digest"),
      buildBoth: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic)).slice(16)] })).toString("hex");
      }),
      buildSecondOnly: () => withRecord((_d, r) => {
        r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic))] })).toString("hex");
      }),
    },
  ];

  const extraCases: Array<readonly [string, () => JsonObj, V3Expected]> = [
    ["d-classic-five-sig-number", () => withClassicAndPq(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, 42, 0)), refused("pq-suite-mismatch", "cose-sign1-length")],
    ["d-classic-four-sig-number", () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), basePayload, 42])), refused("pq-suite-mismatch", "cose-sign1-types")],
    ["d-classic-five-trailing", () => withClassicAndPq(withTrailingOctet(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, decodeCoseSign1(baseClassic).signature, 0))), refused("pq-suite-mismatch", "cbor-trailing")],
    ["d-classic-five-no-trailing", () => withClassicAndPq(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, decodeCoseSign1(baseClassic).signature, 0)), refused("pq-suite-mismatch", "cose-sign1-length")],
    ["d-pq-five-sig-number", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, 42, 0)).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-length")],
    ["d-pq-four-sig-number", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), basePayload, 42])).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-types")],
    ["d-pq-five-trailing", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(withTrailingOctet(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, decodeCoseSign1(basePq).signature, 0))).toString("hex"); }), refused("pq-signature-bad", "cbor-trailing")],
    ["d-pq-five-no-trailing", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, decodeCoseSign1(basePq).signature, 0)).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-length")],
    ["d-label-classic-99", () => withClassicAndPq(classicWith({ extra: [[99, 1], ["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })), refused("pq-suite-mismatch", "protected-label")],
    ["d-label-classic-dedulon", () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]], ["dedulon-pair", 1]] })), refused("pq-suite-mismatch", "classic-pair-label")],
    ["d-label-pq-99", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[99, 1]] })).toString("hex"); }), refused("pq-suite-mismatch", "protected-label")],
    ["d-label-pq-dedulon", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [["dedulon-pair", 1]] })).toString("hex"); }), refused("pq-suite-mismatch", "protected-label")],
    // A two-member pair is refused by the digest rule as well. These inputs are
    // refused by the length rules alone.
    ["d-pair-four-members", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], new Uint8Array(sha512Bytes(baseClassic)), 0] })).toString("hex"); }), refused("pq-suite-mismatch", "pair-value")],
    ["d-pair-three-algs", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50, -8], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }), refused("pq-suite-mismatch", "pair-value")],
    ["d-classic-crit-unknown-present", () => withClassicAndPq(classicWith({ extra: [[2, [99]], [99, 1]] })), refused("pq-suite-mismatch", "cose-protected-header")],
    ["d-pq-crit-unknown-present", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [99]], [99, 1]] })).toString("hex"); }), refused("pq-signature-bad", "cose-protected-header")],
    ["d-classic-crit-alg-accepted", () => withClassicAndPq(classicWith({ extra: [[2, [1]]] })), { verdict: "accepted" }],
    ["d-pq-crit-alg-accepted", () => withRecord((_d, r) => { r.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [1]]] })).toString("hex"); }), { verdict: "accepted" }],
    ["d-allow-empty-ref", () => resignDecision({ ...baseClaims, ref: "" }), refused("pq-suite-mismatch", "allow-requires-ref")],
    ["d-allow-empty-class", () => resignDecision({ ...baseClaims, effectClass: "" }), refused("pq-suite-mismatch", "allow-requires-effect-class")],
    ["d-deny-accepted", () => resignDecision({ ...baseClaims, decision: "deny", effectHash: null, ref: null, effectClass: null }), { verdict: "accepted" }],
    ["d-defer-accepted", () => resignDecision({ ...baseClaims, decision: "defer", effectHash: null, ref: null, effectClass: null }), { verdict: "accepted" }],
    ["d-extra-plain-vs-ver", () => {
      const doc = clone(base);
      const rec = ((doc.input as JsonObj).evidence as JsonObj).record as JsonObj;
      (rec.receipt as JsonObj).extra = 1;
      rec.hybrid = 2;
      return doc;
    }, refused("pq-suite-mismatch", "wrapper-members")],
  ];

  return { singleCases, pairCases, extraCases };
}

function buildCheckpointCases(): {
  singleCases: readonly SingleCaseSpec[];
  pairCases: readonly PairCaseSpec[];
  extraCases: ReadonlyArray<readonly [string, () => JsonObj, V3Expected]>;
} {
  const base = readCommitted("k-t.json");
  const baseWrap = ((base.input as JsonObj).evidence as JsonObj).checkpoint as JsonObj;
  const baseCp = baseWrap.checkpoint as JsonObj;
  const baseClaims = baseCp.claims as Record<string, unknown>;
  const baseClassic = Buffer.from(baseCp.coseHex as string, "hex");
  const basePayload = decodeCoseSign1(baseClassic).payload;
  const basePq = Buffer.from(baseWrap.pqCoseHex as string, "hex");

  const withCp = (mut: (doc: JsonObj, wrap: JsonObj, cp: JsonObj) => void): JsonObj => {
    const doc = clone(base);
    const wrap = ((doc.input as JsonObj).evidence as JsonObj).checkpoint as JsonObj;
    const cp = wrap.checkpoint as JsonObj;
    mut(doc, wrap, cp);
    return doc;
  };

  const withClassicAndPq = (classicBytes: Uint8Array, pqOverride?: Uint8Array): JsonObj => {
    const pq =
      pqOverride ??
      signCustomPqV2({ payload: basePayload, classicBytes, signer: "issuer", cty: CTY_CHECKPOINT });
    return withCp((_d, wrap, cp) => {
      cp.coseHex = Buffer.from(classicBytes).toString("hex");
      wrap.pqCoseHex = Buffer.from(pq).toString("hex");
    });
  };

  const resignCp = (payload: Uint8Array, presentedClaims: Record<string, unknown>): JsonObj => {
    const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_CHECKPOINT });
    const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_CHECKPOINT });
    return withCp((_d, wrap, cp) => {
      cp.claims = presentedClaims;
      cp.coseHex = Buffer.from(classic).toString("hex");
      wrap.pqCoseHex = Buffer.from(pq).toString("hex");
    });
  };

  const classicWith = (opts: Omit<Parameters<typeof signCustomCose>[0], "payload" | "signer">) =>
    signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_CHECKPOINT, ...opts });
  const pqWith = (
    classicBytes: Uint8Array,
    opts: Omit<Parameters<typeof signCustomPqV2>[0], "payload" | "classicBytes" | "signer">,
  ) => signCustomPqV2({ payload: basePayload, classicBytes, signer: "issuer", cty: CTY_CHECKPOINT, ...opts });

  const singleCases: SingleCaseSpec[] = [
    {
      name: "c-wrapper-type",
      want: refused("pq-suite-mismatch", "wrapper-type"),
      build: () => withCp((d) => { ((d.input as JsonObj).evidence as JsonObj).checkpoint = null; }),
    },
    {
      name: "c-legacy-object",
      want: refused("pq-signature-missing", "legacy-object"),
      build: () => withCp((d, w) => { ((d.input as JsonObj).evidence as JsonObj).checkpoint = w.checkpoint; }),
    },
    {
      name: "c-no-hybrid-not-classic",
      want: refused("pq-suite-mismatch", "wrapper-members"),
      build: () => withCp((d) => { ((d.input as JsonObj).evidence as JsonObj).checkpoint = { foo: 1 }; }),
    },
    {
      name: "c-wrapper-version",
      want: refused("pq-suite-mismatch", "wrapper-version"),
      build: () => withCp((_d, w) => { w.hybrid = 2; }),
    },
    {
      name: "c-wrapper-role-other",
      want: refused("pq-suite-mismatch", "wrapper-role"),
      build: () => withCp((_d, w) => { w.receipt = w.checkpoint; delete w.checkpoint; }),
    },
    {
      name: "c-wrapper-extra",
      want: refused("pq-suite-mismatch", "wrapper-members"),
      build: () => withCp((_d, w) => { w.extra = 1; }),
    },
    {
      name: "c-wrapper-role-bad",
      want: refused("pq-suite-mismatch", "wrapper-role"),
      build: () => withCp((_d, w) => { w.checkpoint = 123; }),
    },
    {
      name: "c-pq-absent",
      want: refused("pq-signature-missing", "pq-absent"),
      build: () => withCp((_d, w) => { delete w.pqCoseHex; }),
    },
    {
      name: "c-pq-hex-type",
      want: refused("pq-signature-bad", "pq-hex-type"),
      build: () => withCp((_d, w) => { w.pqCoseHex = false; }),
    },
    {
      name: "c-pq-hex-too-long-odd-upper",
      want: refused("pq-signature-bad", "pq-hex-too-long"),
      build: () => withCp((_d, w) => { w.pqCoseHex = "A".repeat(131073); }),
    },
    {
      name: "c-classic-hex-absent",
      want: refused("pq-suite-mismatch", "classic-hex-absent"),
      build: () => withCp((_d, _w, cp) => { cp.coseHex = ""; }),
    },
    {
      name: "c-classic-hex-too-long",
      want: refused("pq-suite-mismatch", "classic-hex-too-long"),
      build: () => withCp((_d, _w, cp) => { cp.coseHex = "a".repeat(131074); }),
    },
    {
      name: "c-classic-hex-odd",
      want: refused("pq-suite-mismatch", "hex-odd"),
      build: () => withCp((_d, _w, cp) => { cp.coseHex = "abc"; }),
    },
    {
      name: "c-classic-hex-upper",
      want: refused("pq-suite-mismatch", "hex-not-lowercase"),
      build: () => withCp((_d, _w, cp) => { cp.coseHex = "AABB"; }),
    },
    {
      name: "c-classic-hex-not-hex",
      want: refused("pq-suite-mismatch", "hex-not-hex"),
      build: () => withCp((_d, _w, cp) => { cp.coseHex = "zzzz"; }),
    },
    {
      name: "c-classic-cbor-trailing",
      want: refused("pq-suite-mismatch", "cbor-trailing"),
      build: () => withClassicAndPq(withTrailingOctet(baseClassic)),
    },
    {
      name: "c-classic-cbor-not-array",
      want: refused("pq-suite-mismatch", "cbor-not-array"),
      build: () => withClassicAndPq(encodeCbor(cborMap([]))),
    },
    {
      name: "c-classic-sign1-length",
      want: refused("pq-suite-mismatch", "cose-sign1-length"),
      build: () => withClassicAndPq(encodeCbor([new Uint8Array(0), cborMap([]), new Uint8Array(0)])),
    },
    {
      name: "c-classic-sign1-protected-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "c-classic-sign1-payload-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), 42, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "c-classic-sign1-signature-type",
      want: refused("pq-suite-mismatch", "cose-sign1-types"),
      build: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), basePayload, 42])),
    },
    {
      name: "c-classic-sign1-unprotected-type",
      want: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      build: () => withClassicAndPq(classicWith({ unprotected: 42 })),
    },
    {
      name: "c-classic-sign1-unprotected-not-empty",
      want: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      build: () => withClassicAndPq(classicWith({ unprotected: cborMap([[1, 2]]) })),
    },
    {
      name: "c-classic-header-cbor-decode",
      want: refused("pq-suite-mismatch", "cbor-unsupported"),
      build: () => withClassicAndPq(classicWith({ headerOverride: Uint8Array.of(0xff) })),
    },
    {
      name: "c-classic-header-map",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ headerOverride: encodeCbor(42) })),
    },
    {
      name: "c-classic-header-crit-not-array",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, 1]] })),
    },
    {
      name: "c-classic-header-crit-empty",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, []]] })),
    },
    {
      name: "c-classic-header-crit-label-type",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, ["alg"]]] })),
    },
    {
      name: "c-classic-header-crit-unknown",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, [99]]] })),
    },
    {
      name: "c-classic-header-crit-repeated",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ extra: [[2, [1, 1]]] })),
    },
    {
      name: "c-classic-header-crit-absent",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "omit", extra: [[2, [1]]] })),
    },
    {
      name: "c-classic-header-alg-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "omit" })),
    },
    {
      name: "c-classic-header-alg-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ alg: "ed25519" })),
    },
    {
      name: "c-classic-header-cty-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ cty: "omit" })),
    },
    {
      name: "c-classic-header-cty-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ cty: 42 })),
    },
    {
      name: "c-classic-header-kid-missing",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ kid: "omit" })),
    },
    {
      name: "c-classic-header-kid-mistyped",
      want: refused("pq-suite-mismatch", "cose-protected-header"),
      build: () => withClassicAndPq(classicWith({ kid: "not-bytes" })),
    },
    {
      name: "c-pq-hex-odd",
      want: refused("pq-signature-bad", "hex-odd"),
      build: () => withCp((_d, w) => { w.pqCoseHex = "abc"; }),
    },
    {
      name: "c-pq-hex-upper",
      want: refused("pq-signature-bad", "hex-not-lowercase"),
      build: () => withCp((_d, w) => { w.pqCoseHex = "AABB"; }),
    },
    {
      name: "c-pq-hex-not-hex",
      want: refused("pq-signature-bad", "hex-not-hex"),
      build: () => withCp((_d, w) => { w.pqCoseHex = "zzzz"; }),
    },
    {
      name: "c-pq-cbor-trailing",
      want: refused("pq-signature-bad", "cbor-trailing"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(withTrailingOctet(basePq)).toString("hex"); }),
    },
    {
      name: "c-pq-cbor-not-array",
      want: refused("pq-signature-bad", "cbor-not-array"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor(cborMap([]))).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-length",
      want: refused("pq-signature-bad", "cose-sign1-length"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor([new Uint8Array(0), cborMap([]), new Uint8Array(0)])).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-protected-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature])).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-payload-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), 42, decodeCoseSign1(basePq).signature])).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-signature-type",
      want: refused("pq-signature-bad", "cose-sign1-types"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), basePayload, 42])).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-unprotected-type",
      want: refused("pq-signature-bad", "cose-sign1-unprotected"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: 42 })).toString("hex"); }),
    },
    {
      name: "c-pq-sign1-unprotected-not-empty",
      want: refused("pq-signature-bad", "cose-sign1-unprotected"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: cborMap([[1, 2]]) })).toString("hex"); }),
    },
    {
      name: "c-pq-header-cbor-decode",
      want: refused("pq-signature-bad", "cbor-unsupported"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: Uint8Array.of(0xff) })).toString("hex"); }),
    },
    {
      name: "c-pq-header-map",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: encodeCbor(42) })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-not-array",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, 1]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-empty",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, []]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-label-type",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, ["alg"]]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-unknown",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [99]]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-repeated",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [1, 1]]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-crit-absent",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "omit", extra: [[2, [1]]] })).toString("hex"); }),
    },
    {
      name: "c-pq-header-alg-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "omit" })).toString("hex"); }),
    },
    {
      name: "c-pq-header-alg-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: "ml-dsa-87" })).toString("hex"); }),
    },
    {
      name: "c-pq-header-cty-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: "omit" })).toString("hex"); }),
    },
    {
      name: "c-pq-header-cty-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: 42 })).toString("hex"); }),
    },
    {
      name: "c-pq-header-kid-missing",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { kid: "omit" })).toString("hex"); }),
    },
    {
      name: "c-pq-header-kid-mistyped",
      want: refused("pq-signature-bad", "cose-protected-header"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { kid: "not-bytes" })).toString("hex"); }),
    },
    {
      name: "c-classic-receipt-typ",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] })),
    },
    {
      name: "c-classic-pair-label",
      want: refused("pq-suite-mismatch", "classic-pair-label"),
      build: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
    },
    {
      name: "c-classic-extra-label",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withClassicAndPq(classicWith({ extra: [[99, 1]] })),
    },
    {
      name: "c-pq-extra-label",
      want: refused("pq-suite-mismatch", "protected-label"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[99, 1]] })).toString("hex"); }),
    },
    {
      name: "c-pq-pair-missing",
      want: refused("pq-suite-mismatch", "pair-missing"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit" })).toString("hex"); }),
    },
    {
      name: "c-classic-alg",
      want: refused("pq-suite-mismatch", "classic-alg"),
      build: () => withClassicAndPq(classicWith({ alg: -7 })),
    },
    {
      name: "c-pq-alg",
      want: refused("pq-suite-mismatch", "pq-alg"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: -49 })).toString("hex"); }),
    },
    {
      name: "c-classic-content-type",
      want: refused("pq-suite-mismatch", "content-type"),
      build: () => withClassicAndPq(classicWith({ cty: CTY_DECISION_RECORD })),
    },
    {
      name: "c-pq-content-type",
      want: refused("pq-suite-mismatch", "content-type"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { cty: CTY_DECISION_RECORD })).toString("hex"); }),
    },
    {
      name: "c-payload-mismatch",
      want: refused("pq-suite-mismatch", "payload"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_CHECKPOINT })).toString("hex"); }),
    },
    {
      name: "c-pair-not-array",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: 2 })).toString("hex"); }),
    },
    {
      name: "c-pair-length",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50]] })).toString("hex"); }),
    },
    {
      name: "c-pair-algs-not-array",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, -19, new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-algs-length",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-alg0",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-7, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-alg1",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -49], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-version-other",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [3, [-19, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-digest-type",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], 1] })).toString("hex"); }),
    },
    {
      name: "c-pair-v1-len48",
      want: refused("pq-suite-mismatch", "pair-version"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [1, [-19, -50], new Uint8Array(sha384Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-v1-len-other",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [1, [-19, -50], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-v2-len",
      want: refused("pq-suite-mismatch", "pair-value"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], new Uint8Array(sha384Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-pair-digest",
      want: refused("pq-suite-mismatch", "pair-digest"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic))] })).toString("hex"); }),
    },
    {
      name: "c-claims-not-obj",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withCp((_d, _w, cp) => { cp.claims = "x"; }),
    },
    {
      name: "c-claims-totals-array",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).totals = []; }),
    },
    {
      name: "c-malformed-head",
      want: refused("pq-suite-mismatch", "malformed-chain-head-hash"),
      build: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).chainHeadHash = H64; }),
    },
    {
      name: "c-malformed-prev",
      want: refused("pq-suite-mismatch", "malformed-prev-checkpoint-hash"),
      build: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).prevCheckpointHash = H64; }),
    },
    {
      name: "c-tr-presented-one-key",
      want: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      build: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).transition = { v: 1 }; }),
    },
    {
      name: "c-tr-presented-three-keys",
      want: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      build: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).transition = { v: 1, kind: "verax.hybrid-sha512", classicCount: 2 }; }),
    },
    {
      name: "c-tr-presented-neg-count",
      want: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      build: () => withCp((_d, _w, cp) => { ((cp.claims as JsonObj).transition as JsonObj).classicCount = -1; }),
    },
    {
      name: "c-tr-presented-2pow53",
      want: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      build: () => withCp((_d, _w, cp) => { ((cp.claims as JsonObj).transition as JsonObj).classicCount = 9007199254740992; }),
    },
    {
      name: "c-claims-payload-decode",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(withTrailingOctet(basePayload), clone(baseClaims)),
    },
    {
      name: "c-claims-payload-map",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCbor([1, 2, 3]), clone(baseClaims)),
    },
    {
      name: "c-claims-epoch-uint",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70101]: -1 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-start-uint",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70102]: -1 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-end-uint",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70103]: -1 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-count-uint",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70104]: -1 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-head-tstr",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70105]: 1 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-totals-present",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => {
        const map = decodeCbor(basePayload) as { $map: Array<[CborVal, CborVal]> };
        return resignCp(encodeCbor(cborMap(map.$map.filter(([k]) => k !== -70106))), clone(baseClaims));
      },
    },
    {
      name: "c-claims-totals-map",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70106]: 0 } }), clone(baseClaims)),
    },
    {
      name: "c-claims-totals-key-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70106]: cborMap([[1, "0"]]) } }), clone(baseClaims)),
    },
    {
      name: "c-claims-totals-value-type",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70106]: cborMap([["allow", 0]]) } }), clone(baseClaims)),
    },
    {
      name: "c-claims-prev-tstr",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => resignCp(encodeCheckpointPayload(baseClaims, { overrides: { [-70107]: 1 } }), clone(baseClaims)),
    },
    {
      name: "c-tr-signed-2pow53-only",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => {
        const trMap = decodeCbor(encodeCheckpointPayload(baseClaims)) as CborMap;
        const baseMapEntries = trMap.$map.filter(([k]) => k !== -70113);
        const rawOverflowTr = Buffer.concat([
          Buffer.from([0xa4]),
          Buffer.from(encodeCbor("v")),
          Buffer.from(encodeCbor(1)),
          Buffer.from(encodeCbor("kind")),
          Buffer.from(encodeCbor("verax.hybrid-sha512")),
          Buffer.from(encodeCbor("classicCount")),
          Buffer.from([0x1b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
          Buffer.from(encodeCbor("lastClassicSha512")),
          Buffer.from(encodeCbor((baseClaims.transition as JsonObj).lastClassicSha512 as string)),
        ]);
        const sortedEntries = [
          ...baseMapEntries.map(([k, v]) => ({ key: Buffer.from(encodeCbor(k)), val: Buffer.from(encodeCbor(v)) })),
          { key: Buffer.from(encodeCbor(-70113)), val: rawOverflowTr },
        ].sort((a, b) => Buffer.compare(a.key, b.key));
        const payload = Buffer.concat([Buffer.from([0xa8]), ...sortedEntries.flatMap((e) => [e.key, e.val])]);
        const presented = clone(baseClaims);
        (presented.transition as JsonObj).classicCount = 9007199254740991;
        return resignCp(payload, presented);
      },
    },
    {
      name: "c-tr-signed-invalid-grammar",
      want: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      build: () => {
        const badTr = cborMap([
          ["classicCount", 2],
          ["kind", "verax.hybrid-sha512"],
          ["lastClassicSha512", H64],
          ["v", 1],
        ]);
        return resignCp(encodeCheckpointPayload(baseClaims, { transitionCbor: badTr }), clone(baseClaims));
      },
    },
    {
      name: "c-tr-presented-count-2-to-3",
      want: refused("pq-suite-mismatch", "claims"),
      build: () => withCp((_d, _w, cp) => { ((cp.claims as JsonObj).transition as JsonObj).classicCount = 3; }),
    },
    {
      name: "c-kid-wrong-pin",
      want: refused("issuer-key-mismatch", "kid"),
      build: () => withCp((d) => { ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] }; }),
    },
    {
      name: "c-pq-sig-len",
      want: refused("pq-signature-bad", "pq-signature-length"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex"); }),
    },
    {
      name: "c-classic-sig-len",
      want: refused("classic-signature-bad", "classic-signature-length"),
      build: () => withClassicAndPq(replaceSig(baseClassic, new Uint8Array(10))),
    },
    {
      name: "c-classic-verify",
      want: refused("classic-signature-bad", "classic-verify"),
      build: () => withClassicAndPq(replaceSig(baseClassic, flipLastByte(decodeCoseSign1(baseClassic).signature))),
    },
    {
      name: "c-pq-verify",
      want: refused("pq-signature-bad", "pq-verify"),
      build: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(replaceSig(basePq, flipLastByte(decodeCoseSign1(basePq).signature))).toString("hex"); }),
    },
  ];

  const pairCases: PairCaseSpec[] = [
    {
      name: "cp-ver-vs-role-other",
      wantFirst: refused("pq-suite-mismatch", "wrapper-version"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-role"),
      buildBoth: () => withCp((_d, w) => { w.hybrid = 2; w.receipt = w.checkpoint; delete w.checkpoint; }),
      buildSecondOnly: () => withCp((_d, w) => { w.receipt = w.checkpoint; delete w.checkpoint; }),
    },
    {
      name: "cp-role-other-vs-members",
      wantFirst: refused("pq-suite-mismatch", "wrapper-role"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-members"),
      buildBoth: () => withCp((_d, w) => { w.receipt = w.checkpoint; delete w.checkpoint; w.extra = 1; }),
      buildSecondOnly: () => withCp((_d, w) => { w.extra = 1; }),
    },
    {
      name: "cp-members-vs-role-type",
      wantFirst: refused("pq-suite-mismatch", "wrapper-members"),
      wantSecond: refused("pq-suite-mismatch", "wrapper-role"),
      buildBoth: () => withCp((_d, w) => { w.extra = 1; w.checkpoint = 1; }),
      buildSecondOnly: () => withCp((_d, w) => { w.checkpoint = 1; }),
    },
    {
      name: "cp-role-type-vs-pqabsent",
      wantFirst: refused("pq-suite-mismatch", "wrapper-role"),
      wantSecond: refused("pq-signature-missing", "pq-absent"),
      buildBoth: () => withCp((_d, w) => { w.checkpoint = 1; delete w.pqCoseHex; }),
      buildSecondOnly: () => withCp((_d, w) => { delete w.pqCoseHex; }),
    },
    {
      name: "cp-pqlen-vs-cabsent",
      wantFirst: refused("pq-signature-bad", "pq-hex-too-long"),
      wantSecond: refused("pq-suite-mismatch", "classic-hex-absent"),
      buildBoth: () => withCp((_d, w, cp) => { w.pqCoseHex = "A".repeat(131073); cp.coseHex = ""; }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { cp.coseHex = ""; }),
    },
    {
      name: "cp-clen-vs-codd",
      wantFirst: refused("pq-suite-mismatch", "classic-hex-too-long"),
      wantSecond: refused("pq-suite-mismatch", "hex-odd"),
      buildBoth: () => withCp((_d, _w, cp) => { cp.coseHex = "a".repeat(131073); }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { cp.coseHex = "aaa"; }),
    },
    {
      name: "cp-codd-vs-clower",
      wantFirst: refused("pq-suite-mismatch", "hex-odd"),
      wantSecond: refused("pq-suite-mismatch", "hex-not-lowercase"),
      buildBoth: () => withCp((_d, _w, cp) => { cp.coseHex = "AAA"; }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { cp.coseHex = "AAAA"; }),
    },
    {
      name: "cp-clower-vs-cchars",
      wantFirst: refused("pq-suite-mismatch", "hex-not-lowercase"),
      wantSecond: refused("pq-suite-mismatch", "hex-not-hex"),
      buildBoth: () => withCp((_d, _w, cp) => { cp.coseHex = "ZZ"; }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { cp.coseHex = "zz"; }),
    },
    {
      name: "cp-ckid-vs-pqodd",
      wantFirst: refused("pq-suite-mismatch", "cose-protected-header"),
      wantSecond: refused("pq-signature-bad", "hex-odd"),
      buildBoth: () => withCp((_d, w, cp) => {
        cp.coseHex = Buffer.from(classicWith({ kid: "omit" })).toString("hex");
        w.pqCoseHex = "abc";
      }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = "abc"; }),
    },
    {
      name: "cp-pqodd-vs-pqlower",
      wantFirst: refused("pq-signature-bad", "hex-odd"),
      wantSecond: refused("pq-signature-bad", "hex-not-lowercase"),
      buildBoth: () => withCp((_d, w) => { w.pqCoseHex = "AAA"; }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = "AAAA"; }),
    },
    {
      name: "cp-pqlower-vs-pqchars",
      wantFirst: refused("pq-signature-bad", "hex-not-lowercase"),
      wantSecond: refused("pq-signature-bad", "hex-not-hex"),
      buildBoth: () => withCp((_d, w) => { w.pqCoseHex = "ZZ"; }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = "zz"; }),
    },
    {
      name: "cp-pqkid-vs-creceipt-pres",
      wantFirst: refused("pq-signature-bad", "cose-protected-header"),
      wantSecond: refused("pq-suite-mismatch", "protected-label"),
      buildBoth: () => {
        const badClassic = classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] });
        return withClassicAndPq(badClassic, pqWith(badClassic, { kid: "omit" }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1]] })),
    },
    {
      name: "cp-creceipt-pres-vs-cpair",
      wantFirst: refused("pq-suite-mismatch", "protected-label"),
      wantSecond: refused("pq-suite-mismatch", "classic-pair-label"),
      buildBoth: () => withClassicAndPq(classicWith({ cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 1], ["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })),
    },
    {
      name: "cp-cpair-vs-cunknown",
      wantFirst: refused("pq-suite-mismatch", "classic-pair-label"),
      wantSecond: refused("pq-suite-mismatch", "protected-label"),
      buildBoth: () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]], ["dedulon-pair", 1]] })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ extra: [["dedulon-pair", 1]] })),
    },
    {
      name: "cp-pqunknown-vs-pairmissing",
      wantFirst: refused("pq-suite-mismatch", "protected-label"),
      wantSecond: refused("pq-suite-mismatch", "pair-missing"),
      buildBoth: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit", extra: [[99, 1]] })).toString("hex"); }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: "omit" })).toString("hex"); }),
    },
    {
      name: "cp-pairmissing-vs-calg",
      wantFirst: refused("pq-suite-mismatch", "pair-missing"),
      wantSecond: refused("pq-suite-mismatch", "classic-alg"),
      buildBoth: () => {
        const badClassic = classicWith({ alg: -7 });
        return withClassicAndPq(badClassic, pqWith(badClassic, { pair: "omit" }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ alg: -7 })),
    },
    {
      name: "cp-calg-vs-pqalg",
      wantFirst: refused("pq-suite-mismatch", "classic-alg"),
      wantSecond: refused("pq-suite-mismatch", "pq-alg"),
      buildBoth: () => {
        const badClassic = classicWith({ alg: -7 });
        return withClassicAndPq(badClassic, pqWith(badClassic, { alg: -49 }));
      },
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { alg: -49 })).toString("hex"); }),
    },
    {
      name: "cp-pqalg-vs-classic-cty",
      wantFirst: refused("pq-suite-mismatch", "pq-alg"),
      wantSecond: refused("pq-suite-mismatch", "content-type"),
      buildBoth: () => {
        const badClassic = classicWith({ cty: CTY_DECISION_RECORD });
        return withClassicAndPq(badClassic, pqWith(badClassic, { alg: -49 }));
      },
      buildSecondOnly: () => withClassicAndPq(classicWith({ cty: CTY_DECISION_RECORD })),
    },
    {
      name: "cp-pqcty-vs-payload",
      wantFirst: refused("pq-suite-mismatch", "content-type"),
      wantSecond: refused("pq-suite-mismatch", "payload"),
      buildBoth: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_DECISION_RECORD })).toString("hex"); }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_CHECKPOINT })).toString("hex"); }),
    },
    {
      name: "cp-payload-vs-pair",
      wantFirst: refused("pq-suite-mismatch", "payload"),
      wantSecond: refused("pq-suite-mismatch", "pair-value"),
      buildBoth: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(signCustomPqV2({ payload: encodeCbor(cborMap([])), classicBytes: baseClassic, signer: "issuer", cty: CTY_CHECKPOINT, pair: 2 })).toString("hex"); }),
      buildSecondOnly: () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: 2 })).toString("hex"); }),
    },
    {
      name: "cp-pair-vs-claims-shape",
      wantFirst: refused("pq-suite-mismatch", "pair-digest"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => withCp((_d, w, cp) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic))] })).toString("hex");
        cp.claims = "x";
      }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { cp.claims = "x"; }),
    },
    {
      name: "cp-totalsarr-vs-head",
      wantFirst: refused("pq-suite-mismatch", "claims"),
      wantSecond: refused("pq-suite-mismatch", "malformed-chain-head-hash"),
      buildBoth: () => withCp((_d, _w, cp) => {
        (cp.claims as JsonObj).totals = [];
        (cp.claims as JsonObj).chainHeadHash = H64;
      }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).chainHeadHash = H64; }),
    },
    {
      name: "cp-head-vs-prev",
      wantFirst: refused("pq-suite-mismatch", "malformed-chain-head-hash"),
      wantSecond: refused("pq-suite-mismatch", "malformed-prev-checkpoint-hash"),
      buildBoth: () => withCp((_d, _w, cp) => {
        (cp.claims as JsonObj).chainHeadHash = H64;
        (cp.claims as JsonObj).prevCheckpointHash = H64;
      }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).prevCheckpointHash = H64; }),
    },
    {
      name: "cp-prev-vs-pres-tr",
      wantFirst: refused("pq-suite-mismatch", "malformed-prev-checkpoint-hash"),
      wantSecond: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      buildBoth: () => withCp((_d, _w, cp) => {
        (cp.claims as JsonObj).prevCheckpointHash = H64;
        (cp.claims as JsonObj).transition = { v: 2 };
      }),
      buildSecondOnly: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).transition = { v: 2 }; }),
    },
    {
      name: "cp-pres-tr-vs-signed-decode",
      wantFirst: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => {
        const presented = clone(baseClaims);
        presented.transition = { v: 2 };
        return resignCp(withTrailingOctet(basePayload), presented);
      },
      buildSecondOnly: () => resignCp(withTrailingOctet(basePayload), clone(baseClaims)),
    },
    {
      name: "cp-signed-tr-vs-presented",
      wantFirst: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      wantSecond: refused("pq-suite-mismatch", "claims"),
      buildBoth: () => {
        const badTr = cborMap([["classicCount", 2], ["kind", "verax.hybrid-sha512"], ["lastClassicSha512", H64], ["v", 1]]);
        const presented = clone(baseClaims);
        presented.receiptCount = 99;
        return resignCp(encodeCheckpointPayload(baseClaims, { transitionCbor: badTr }), presented);
      },
      buildSecondOnly: () => withCp((_d, _w, cp) => { (cp.claims as JsonObj).receiptCount = 99; }),
    },
    {
      name: "cp-presented-vs-kid",
      wantFirst: refused("pq-suite-mismatch", "claims"),
      wantSecond: refused("issuer-key-mismatch", "kid"),
      buildBoth: () => withCp((d, _w, cp) => {
        (cp.claims as JsonObj).receiptCount = 99;
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
      }),
      buildSecondOnly: () => withCp((d) => {
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
      }),
    },
    {
      name: "cp-kid-vs-pqsiglen",
      wantFirst: refused("issuer-key-mismatch", "kid"),
      wantSecond: refused("pq-signature-bad", "pq-signature-length"),
      buildBoth: () => withCp((d, w) => {
        ((d.input as JsonObj).caller as JsonObj).policy = { issuerId: "wrong", pins: ["recovery"] };
        w.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex");
      }),
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(replaceSig(basePq, new Uint8Array(10))).toString("hex");
      }),
    },
    {
      name: "cp-pqsiglen-vs-csiglen",
      wantFirst: refused("pq-signature-bad", "pq-signature-length"),
      wantSecond: refused("classic-signature-bad", "classic-signature-length"),
      buildBoth: () => {
        const badClassic = replaceSig(baseClassic, new Uint8Array(10));
        const pq = replaceSig(pqWith(badClassic, {}), new Uint8Array(10));
        return withClassicAndPq(badClassic, pq);
      },
      buildSecondOnly: () => withClassicAndPq(replaceSig(baseClassic, new Uint8Array(10))),
    },
    {
      name: "cp-cverify-vs-pqverify",
      wantFirst: refused("classic-signature-bad", "classic-verify"),
      wantSecond: refused("pq-signature-bad", "pq-verify"),
      buildBoth: () => {
        const badClassic = replaceSig(baseClassic, flipLastByte(decodeCoseSign1(baseClassic).signature));
        const pq = pqWith(badClassic, {});
        const badPq = replaceSig(pq, flipLastByte(decodeCoseSign1(pq).signature));
        return withClassicAndPq(badClassic, badPq);
      },
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(replaceSig(basePq, flipLastByte(decodeCoseSign1(basePq).signature))).toString("hex");
      }),
    },
    {
      name: "cp-classic-len-vs-hdr-type",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-length"),
      wantSecond: refused("pq-suite-mismatch", "cose-sign1-types"),
      buildBoth: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature, 0])),
      buildSecondOnly: () => withClassicAndPq(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(baseClassic).signature])),
    },
    {
      name: "cp-pq-len-vs-hdr-type",
      wantFirst: refused("pq-signature-bad", "cose-sign1-length"),
      wantSecond: refused("pq-signature-bad", "cose-sign1-types"),
      buildBoth: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature, 0])).toString("hex");
      }),
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(encodeCbor([42, cborMap([]), basePayload, decodeCoseSign1(basePq).signature])).toString("hex");
      }),
    },
    {
      name: "cp-classic-sig-vs-unprot",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-types"),
      wantSecond: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      buildBoth: () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, 42, basePayload, 42])),
      buildSecondOnly: () => withClassicAndPq(classicWith({ unprotected: 42 })),
    },
    {
      name: "cp-pq-sig-vs-unprot",
      wantFirst: refused("pq-signature-bad", "cose-sign1-types"),
      wantSecond: refused("pq-signature-bad", "cose-sign1-unprotected"),
      buildBoth: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, 42, basePayload, 42])).toString("hex");
      }),
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: 42 })).toString("hex");
      }),
    },
    {
      name: "cp-classic-unprot-vs-hdr-decode",
      wantFirst: refused("pq-suite-mismatch", "cose-sign1-unprotected"),
      wantSecond: refused("pq-suite-mismatch", "cbor-unsupported"),
      buildBoth: () => withClassicAndPq(classicWith({ unprotected: cborMap([[1, 2]]), headerOverride: Uint8Array.of(0xff) })),
      buildSecondOnly: () => withClassicAndPq(classicWith({ headerOverride: Uint8Array.of(0xff) })),
    },
    {
      name: "cp-pq-unprot-vs-hdr-decode",
      wantFirst: refused("pq-signature-bad", "cose-sign1-unprotected"),
      wantSecond: refused("pq-signature-bad", "cbor-unsupported"),
      buildBoth: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { unprotected: cborMap([[1, 2]]), headerOverride: Uint8Array.of(0xff) })).toString("hex");
      }),
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { headerOverride: Uint8Array.of(0xff) })).toString("hex");
      }),
    },
    {
      name: "cp-prev-type-vs-signed-tr",
      wantFirst: refused("pq-suite-mismatch", "claims"),
      wantSecond: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
      buildBoth: () => {
        const badTr = cborMap([
          ["classicCount", 2],
          ["kind", "verax.hybrid-sha512"],
          ["lastClassicSha512", H64],
          ["v", 1],
        ]);
        return resignCp(
          encodeCheckpointPayload({ ...baseClaims, prevCheckpointHash: 1 }, { transitionCbor: badTr }),
          clone(baseClaims),
        );
      },
      buildSecondOnly: () => {
        const badTr = cborMap([
          ["classicCount", 2],
          ["kind", "verax.hybrid-sha512"],
          ["lastClassicSha512", H64],
          ["v", 1],
        ]);
        return resignCp(encodeCheckpointPayload(baseClaims, { transitionCbor: badTr }), clone(baseClaims));
      },
    },
    {
      name: "cp-pair-v2-len-vs-digest",
      wantFirst: refused("pq-suite-mismatch", "pair-value"),
      wantSecond: refused("pq-suite-mismatch", "pair-digest"),
      buildBoth: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic)).slice(16)] })).toString("hex");
      }),
      buildSecondOnly: () => withCp((_d, w) => {
        w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], flipLastByte(sha512Bytes(baseClassic))] })).toString("hex");
      }),
    },
  ];

  // Signs the committed claims with one label set (or left out) and presents the
  // claims with one member set (or left out).
  const resignMember = (label: number, signed: CborVal | "omit", member: string, presented: unknown): JsonObj => {
    const entries = (decodeCbor(basePayload) as CborMap).$map.filter(([k]) => k !== label);
    if (signed !== "omit") entries.push([label, signed]);
    entries.sort(([a], [b]) => (b as number) - (a as number));
    const claims = clone(baseClaims);
    if (presented === "omit") delete claims[member];
    else claims[member] = presented;
    return resignCp(encodeCbor(cborMap(entries)), claims);
  };

  // The optional members: values both languages accept, values both refuse, and
  // a member on one side only.
  const optionalMembers: ReadonlyArray<readonly [string, number, readonly CborVal[], readonly CborVal[]]> = [
    ["retentionUntilMs", -70108, [0, -1], ["1", null]],
    ["disputePeriodMs", -70109, [0, 1], [-1, "1"]],
    ["countAudience", -70110, ["public", "parties", "auditor"], ["global", 1]],
    ["identifierScope", -70111, ["interaction", "domain", "global"], ["public", 1]],
    ["timingAudience", -70112, ["public", "parties", "auditor"], ["global", 1]],
  ];
  const optionalCases: Array<[string, () => JsonObj, V3Expected]> = [];
  for (const [member, label, good, bad] of optionalMembers) {
    for (const v of good) {
      optionalCases.push([`c-${member}-${String(v)}-accepted`, () => resignMember(label, v, member, v), { verdict: "accepted" }]);
    }
    for (const v of bad) {
      optionalCases.push([`c-${member}-${typeof v}-${String(v)}`, () => resignMember(label, v, member, v), refused("pq-suite-mismatch", "claims")]);
    }
    optionalCases.push([`c-${member}-signed-only`, () => resignMember(label, good[0]!, member, "omit"), refused("pq-suite-mismatch", "claims")]);
    optionalCases.push([`c-${member}-presented-only`, () => resignMember(label, "omit", member, good[0]!), refused("pq-suite-mismatch", "claims")]);
  }

  const extraCases: Array<[string, () => JsonObj, V3Expected]> = [
    ["c-classic-five-sig-number", () => withClassicAndPq(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, 42, 0)), refused("pq-suite-mismatch", "cose-sign1-length")],
    ["c-classic-four-sig-number", () => withClassicAndPq(encodeCbor([decodeCoseSign1(baseClassic).protectedHeader, cborMap([]), basePayload, 42])), refused("pq-suite-mismatch", "cose-sign1-types")],
    ["c-classic-five-trailing", () => withClassicAndPq(withTrailingOctet(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, decodeCoseSign1(baseClassic).signature, 0))), refused("pq-suite-mismatch", "cbor-trailing")],
    ["c-classic-five-no-trailing", () => withClassicAndPq(fiveMemberCose(decodeCoseSign1(baseClassic).protectedHeader, basePayload, decodeCoseSign1(baseClassic).signature, 0)), refused("pq-suite-mismatch", "cose-sign1-length")],
    ["c-pq-five-sig-number", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, 42, 0)).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-length")],
    ["c-pq-four-sig-number", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(encodeCbor([decodeCoseSign1(basePq).protectedHeader, cborMap([]), basePayload, 42])).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-types")],
    ["c-pq-five-trailing", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(withTrailingOctet(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, decodeCoseSign1(basePq).signature, 0))).toString("hex"); }), refused("pq-signature-bad", "cbor-trailing")],
    ["c-pq-five-no-trailing", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(fiveMemberCose(decodeCoseSign1(basePq).protectedHeader, basePayload, decodeCoseSign1(basePq).signature, 0)).toString("hex"); }), refused("pq-signature-bad", "cose-sign1-length")],
    ["c-label-classic-99", () => withClassicAndPq(classicWith({ extra: [[99, 1], ["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]]] })), refused("pq-suite-mismatch", "protected-label")],
    ["c-label-classic-dedulon", () => withClassicAndPq(classicWith({ extra: [["cedulon-pair", [2, [-19, -50], new Uint8Array(64)]], ["dedulon-pair", 1]] })), refused("pq-suite-mismatch", "classic-pair-label")],
    ["c-label-pq-99", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[99, 1]] })).toString("hex"); }), refused("pq-suite-mismatch", "protected-label")],
    ["c-label-pq-dedulon", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [["dedulon-pair", 1]] })).toString("hex"); }), refused("pq-suite-mismatch", "protected-label")],
    ["c-dup-transition-key", () => {
      const tr = rawCborMap([
        [encodeCbor("classicCount"), encodeCbor(2)],
        [encodeCbor("kind"), encodeCbor("verax.hybrid-sha512")],
        [encodeCbor("lastClassicSha512"), encodeCbor((baseClaims.transition as JsonObj).lastClassicSha512 as string)],
        [encodeCbor("v"), encodeCbor(1)],
        [encodeCbor("v"), encodeCbor(1)],
      ]);
      const map = decodeCbor(basePayload) as CborMap;
      const entries = map.$map.map(([k, v]) => [encodeCbor(k), k === -70113 ? tr : encodeCbor(v)] as [Uint8Array, Uint8Array]);
      return resignCp(rawCborMap(entries), clone(baseClaims));
    }, refused("pq-suite-mismatch", "checkpoint-transition-invalid")],
    ["c-dup-nested-in-transition", () => {
      const nested = rawCborMap([
        [encodeCbor("a"), encodeCbor(1)],
        [encodeCbor("a"), encodeCbor(2)],
      ]);
      const tr = rawCborMap([
        [encodeCbor("classicCount"), encodeCbor(2)],
        [encodeCbor("kind"), encodeCbor("verax.hybrid-sha512")],
        [encodeCbor("lastClassicSha512"), encodeCbor((baseClaims.transition as JsonObj).lastClassicSha512 as string)],
        [encodeCbor("v"), nested],
      ]);
      const map = decodeCbor(basePayload) as CborMap;
      const entries = map.$map.map(([k, v]) => [encodeCbor(k), k === -70113 ? tr : encodeCbor(v)] as [Uint8Array, Uint8Array]);
      return resignCp(rawCborMap(entries), clone(baseClaims));
    }, refused("pq-suite-mismatch", "checkpoint-transition-invalid")],
    ["c-dup-totals-key", () => {
      const totals = rawCborMap([
        [encodeCbor("allow"), encodeCbor("0")],
        [encodeCbor("allow"), encodeCbor("0")],
        [encodeCbor("defer"), encodeCbor("0")],
        [encodeCbor("deny"), encodeCbor("0")],
      ]);
      const map = decodeCbor(basePayload) as CborMap;
      const entries = map.$map.map(([k, v]) => [encodeCbor(k), k === -70106 ? totals : encodeCbor(v)] as [Uint8Array, Uint8Array]);
      return resignCp(rawCborMap(entries), clone(baseClaims));
    }, refused("pq-suite-mismatch", "claims")],
    ["c-dup-top-transition", () => {
      const map = decodeCbor(basePayload) as CborMap;
      const entries = map.$map.map(([k, v]) => [encodeCbor(k), encodeCbor(v)] as [Uint8Array, Uint8Array]);
      const tr = entries.find(([k]) => Buffer.compare(Buffer.from(k), Buffer.from(encodeCbor(-70113))) === 0);
      assert.ok(tr);
      entries.push(tr);
      return resignCp(rawCborMap(entries), clone(baseClaims));
    }, refused("pq-suite-mismatch", "claims")],
    ["c-pair-four-members", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50], new Uint8Array(sha512Bytes(baseClassic)), 0] })).toString("hex"); }), refused("pq-suite-mismatch", "pair-value")],
    ["c-pair-three-algs", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { pair: [2, [-19, -50, -8], new Uint8Array(sha512Bytes(baseClassic))] })).toString("hex"); }), refused("pq-suite-mismatch", "pair-value")],
    ["c-classic-crit-unknown-present", () => withClassicAndPq(classicWith({ extra: [[2, [99]], [99, 1]] })), refused("pq-suite-mismatch", "cose-protected-header")],
    ["c-pq-crit-unknown-present", () => withCp((_d, w) => { w.pqCoseHex = Buffer.from(pqWith(baseClassic, { extra: [[2, [99]], [99, 1]] })).toString("hex"); }), refused("pq-signature-bad", "cose-protected-header")],
    ["c-totals-integer-key", () => resignMember(-70106, cborMap([[1, "0"]]), "totals", { "1": "0" }), refused("pq-suite-mismatch", "claims")],
    ["c-totals-integer-value", () => resignMember(-70106, cborMap([["USD", 0]]), "totals", { USD: 0 }), refused("pq-suite-mismatch", "claims")],
    ["c-totals-empty-accepted", () => resignMember(-70106, cborMap([]), "totals", {}), { verdict: "accepted" }],
    ["c-totals-null-accepted", () => resignMember(-70106, null, "totals", null), { verdict: "accepted" }],
    ["c-extra-cp-member-accepted", () => withCp((_d, _w, cp) => { cp.extra = 1; }), { verdict: "accepted" }],
    ["c-tr-null-2-accepted", () => {
      const claims = clone(baseClaims);
      (claims.transition as JsonObj).lastClassicSha512 = null;
      return resignCp(encodeCheckpointPayload(claims), claims);
    }, { verdict: "accepted" }],
    ["c-tr-2pow53-minus-1-accepted", () => {
      const claims = clone(baseClaims);
      (claims.transition as JsonObj).classicCount = 9007199254740991;
      return resignCp(encodeCheckpointPayload(claims), claims);
    }, { verdict: "accepted" }],
    ...optionalCases,
  ];

  return { singleCases, pairCases, extraCases };
}

function provenanceSection(md: string, heading: string): string {
  const marker = `## ${heading}\n`;
  const start = md.indexOf(marker);
  assert.ok(start >= 0, `PROVENANCE.md missing ${heading} section`);
  const rest = md.slice(start + marker.length);
  const next = rest.search(/\n## /);
  return (next >= 0 ? rest.slice(0, next) : rest).trim();
}

function sortedNames(names: readonly string[]): string[] {
  return [...names].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

describe("v3 inventory, pins, PROVENANCE table, and checksums", () => {
  it("lists exactly the 18 fixed single-object filenames and the nine audit filenames in both directions", () => {
    const onDisk = listV3VectorFiles(PQ_V3);
    const singles = sortedNames(FIXED_V3_SINGLE_OBJECTS);
    const audits = sortedNames(FIXED_V3_AUDITS);
    const all = sortedNames([...FIXED_V3_SINGLE_OBJECTS, ...FIXED_V3_AUDITS]);
    assert.equal(singles.length, 18);
    assert.equal(audits.length, 9);
    assert.equal(all.length, 27);
    assert.deepEqual(onDisk, all);
    assert.deepEqual(sortedNames(Object.keys(V3_SINGLE_OBJECTS)), singles);
    assert.deepEqual(sortedNames(Object.keys(V3_AUDITS)), audits);
    const topEntries = readdirSync(PQ_V3).sort();
    assert.deepEqual(topEntries, [...all, "PROVENANCE.md", "SHA256SUMS", "pins"].sort());
  });

  it("PROVENANCE.md Single objects table lists every file and matches each file's whole expected result", () => {
    const md = readFileSync(join(PQ_V3, "PROVENANCE.md"), "utf8");
    const section = provenanceSection(md, "Single objects");
    const lines = section.split("\n").map((l) => l.trim()).filter(Boolean);
    assert.equal(lines[0], "| File | Object | Expected |");
    assert.equal(lines[1], "| --- | --- | --- |");
    const rows = lines.slice(2);
    assert.equal(rows.length, FIXED_V3_SINGLE_OBJECTS.length);
    const seenFiles: string[] = [];
    for (const row of rows) {
      const m = /^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`(\{[^`]+\})`\s*\|$/.exec(row);
      assert.ok(m, `unexpected PROVENANCE table row: ${row}`);
      const fileName = m![1]!;
      const desc = m![2]!;
      const tableExpected = JSON.parse(m![3]!) as Record<string, unknown>;
      assert.ok(desc.length > 0, `${fileName}: empty description`);
      const fileObj = readCommitted(fileName);
      assert.deepEqual(tableExpected, fileObj.expected, `${fileName}: PROVENANCE table expected differs from file expected`);
      seenFiles.push(fileName);
    }
    assert.deepEqual(seenFiles, sortedNames(FIXED_V3_SINGLE_OBJECTS));
  });

  it("PROVENANCE.md Audits table lists every audit file and matches each stated result", () => {
    const md = readFileSync(join(PQ_V3, "PROVENANCE.md"), "utf8");
    const section = provenanceSection(md, "Audits");
    const lines = section.split("\n").map((l) => l.trim()).filter(Boolean);
    assert.equal(lines[0], "| File | Audit | Result |");
    assert.equal(lines[1], "| --- | --- | --- |");
    const rows = lines.slice(2);
    assert.equal(rows.length, FIXED_V3_AUDITS.length);
    const seenFiles: string[] = [];
    for (const row of rows) {
      const m = /^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|\s*`(\{[^`]+\})`\s*\|$/.exec(row);
      assert.ok(m, `unexpected PROVENANCE audits row: ${row}`);
      const fileName = m![1]!;
      const desc = m![2]!;
      const tableResult = JSON.parse(m![3]!) as Record<string, unknown>;
      assert.ok(desc.length > 0, `${fileName}: empty description`);
      const spec = V3_AUDITS[fileName]!;
      const stated: Record<string, unknown> = {
        ok: spec.ok,
        findings: spec.findings,
        warnings: spec.warnings,
        guarantee: spec.guarantee,
      };
      if (spec.anchorCoverage !== undefined) stated.anchorCoverage = spec.anchorCoverage;
      assert.deepEqual(tableResult, stated, `${fileName}: PROVENANCE audits result differs from the table`);
      seenFiles.push(fileName);
    }
    assert.deepEqual(seenFiles, sortedNames(FIXED_V3_AUDITS));
  });

  it("SHA256SUMS lists every other file under v3, sorted, LF line ends, with valid digests", () => {
    const raw = readFileSync(join(PQ_V3, "SHA256SUMS"));
    assert.equal(raw.includes(0x0d), false, "LF line ends only");
    const lines = raw.toString("utf8").split("\n");
    assert.equal(lines.pop(), "", "final LF");
    const listed: string[] = [];
    for (const line of lines) {
      const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
      assert.ok(m, line);
      const rel = m![2]!;
      assert.equal(rel.includes("\\"), false, rel);
      const digest = createHash("sha256").update(readFileSync(join(PQ_V3, ...rel.split("/")))).digest("hex");
      assert.equal(digest, m![1], rel);
      listed.push(rel);
    }
    const actual = listTree(PQ_V3).filter((rel) => rel !== "SHA256SUMS");
    assert.deepEqual(listed, actual);
    assert.equal(listed.length, 32);
  });

  it("derives 4 distinct v3 signer pairs matching pins/*.json, reusing no v2 key", () => {
    if (!requirePositiveRuntime()) return;
    assert.deepEqual(listTree(V3_PINS), [...V3_SIGNERS].map((s) => `${s}.json`).sort());
    const v2Ed = new Set(V2_SIGNERS.map((s) => readPinFile(V2_PINS, s).ed25519SpkiPem));
    const v2Ml = new Set(V2_SIGNERS.map((s) => readPinFile(V2_PINS, s).mlDsa87SpkiPem));
    const v3Ed = new Set<string>();
    const v3Ml = new Set<string>();
    for (const signer of V3_SIGNERS) {
      const pin = readV3PinFile(V3_PINS, signer);
      const derived = keysOf(signer);
      assert.equal(pin.ed25519SpkiPem, derived.ed.publicKeyPem, `${signer} ed25519`);
      assert.equal(pin.mlDsa87SpkiPem, derived.ml.publicKeyPem, `${signer} ml-dsa-87`);
      assert.equal(v2Ed.has(pin.ed25519SpkiPem), false, `${signer} ed25519 must not reuse v2`);
      assert.equal(v2Ml.has(pin.mlDsa87SpkiPem), false, `${signer} ml-dsa-87 must not reuse v2`);
      v3Ed.add(pin.ed25519SpkiPem);
      v3Ml.add(pin.mlDsa87SpkiPem);
    }
    assert.equal(v3Ed.size, 4);
    assert.equal(v3Ml.size, 4);
  });

  it("signs with each v3 private key and verifies with the pinned public key", () => {
    if (!requirePositiveRuntime()) return;
    const message = Buffer.from("cedulon-v3-signer-keys");
    for (const signer of V3_SIGNERS) {
      const keys = keysOf(signer);
      const pin = readV3PinFile(V3_PINS, signer);
      const edSig = pemSigner(keys.ed.privateKeyPem, pin.ed25519SpkiPem).sign(message);
      assert.equal(verify(null, message, pin.ed25519SpkiPem, Buffer.from(edSig)), true, `${signer} ed25519`);
      const mlSig = pemPqSigner(keys.ml.privateKeyPem, pin.mlDsa87SpkiPem).sign(message);
      assert.equal(
        verify(null, message, createPublicKey(pin.mlDsa87SpkiPem), Buffer.from(mlSig)),
        true,
        `${signer} ml-dsa-87`,
      );
    }
  });
});

describe("v3 committed vectors: TypeScript reference, Go runner, and CLI messages", () => {
  it("matches every committed file's expected in TypeScript and in Go (16 files), and refuses extract files in Go", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    let goChecked = 0;
    for (const name of FIXED_V3_SINGLE_OBJECTS) {
      const spec = V3_SINGLE_OBJECTS[name]!;
      const bytes = readFileSync(join(PQ_V3, name));
      const parsed = readV3SingleObjectFile(bytes, name);
      assert.equal(parsed.record, spec.record, name);
      assert.equal(parsed.verify, spec.verify, name);
      checkV3Expected(parsed, V3_PINS);
      assert.equal(canonicalJson(parsed.expected), canonicalJson(spec.expected), name);

      if (spec.goRecord !== null) {
        const ran = runGo(bin, ["verify", "-record", spec.goRecord, "-receipt", join(PQ_V3, name), "-pins", V3_PINS]);
        const goGot = parseGoV3Output(spec.record, ran);
        assert.equal(canonicalJson(goGot), canonicalJson(spec.expected), `${name}: Go vs expected`);
        goChecked += 1;
      } else {
        for (const rec of ["effect-extract-sha512", "effect-extract", "decision-record-classic", "decision-record-sha512", "checkpoint-sha512"]) {
          const ran = runGo(bin, ["verify", "-record", rec, "-receipt", join(PQ_V3, name), "-pins", V3_PINS]);
          assert.equal(ran.status, 2, `${name} under -record ${rec} must exit 2`);
          assert.equal(ran.stdout, "", `${name} under -record ${rec} must print no stdout`);
        }
      }
    }
    assert.equal(goChecked, 16);
  });

  it("Go CLI usage and -vector messages name v3 for v3 kinds, keep v2 for v2 kinds, and -record receipt exits 1 on v3 files", (t) => {
    const bin = buildGoTool(t);
    if (bin === null) return;
    for (const rec of ["decision-record-classic", "decision-record-sha512", "checkpoint-sha512"]) {
      const usageRun = runGo(bin, ["verify", "-record", rec]);
      assert.equal(usageRun.status, 2);
      assert.equal(usageRun.stdout, "");
      assert.ok(usageRun.stderr.includes("<v3 vector file>") && usageRun.stderr.includes("<v3 pins directory>"), usageRun.stderr);

      const vecRun = runGo(bin, ["verify", "-record", rec, "-vector", "-receipt", join(PQ_V3, "t.json"), "-pins", V3_PINS]);
      assert.equal(vecRun.status, 2);
      assert.equal(vecRun.stdout, "");
      assert.ok(vecRun.stderr.includes("a v3 vector file"), vecRun.stderr);
    }
    const v2Usage = runGo(bin, ["verify", "-record", "decision-record"]);
    assert.equal(v2Usage.status, 2);
    assert.ok(v2Usage.stderr.includes("<v2 vector file>") && v2Usage.stderr.includes("<v2 pins directory>"), v2Usage.stderr);

    const v1OnV3 = runGo(bin, ["verify", "-record", "receipt", "-receipt", join(PQ_V3, "t.json"), "-pins", join(V3_PINS, "issuer.json")]);
    assert.equal(v1OnV3.status, 1, v1OnV3.stderr);
  });

  it("turns red when expected.detail is changed, and writeV3Expected refuses a mismatch with the table in tests/pq-v3-vectors.ts", (t) => {
    if (!requirePositiveRuntime()) return;
    const altered = readCommitted("neg-pair-v1.json");
    altered.expected = { verdict: "refused", code: "pq-suite-mismatch", detail: "pair-value" };
    const parsed = readV3SingleObjectFile(Buffer.from(formatVectorJson(altered), "utf8"), "neg-pair-v1.json");
    assert.throws(
      () => checkV3Expected(parsed, V3_PINS),
      (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch",
    );

    const copyDir = tempDir(t, "cedulon-v3-exp-");
    cpSync(PQ_V3, copyDir, { recursive: true });
    const rec = JSON.parse(readFileSync(join(copyDir, "recovery.json"), "utf8")) as JsonObj;
    ((rec.input as JsonObj).caller as JsonObj).policy = { issuerId: "cedulon-pq-v3 issuer", pins: ["issuer"] };
    writeFileSync(join(copyDir, "recovery.json"), formatVectorJson(rec));
    assert.throws(
      () => writeV3Expected(copyDir),
      (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch",
    );
  });

  it("evaluateEffectExtractV3 keeps verdict and shapeRefusal independent: accepting verifier states accepted beside shapeRefusal", () => {
    const negX = readCommitted("neg-x-64hex.json");
    const negExtract = ((negX.input as JsonObj).evidence as JsonObj).extract;
    const extractPin = readV3PinFile(V3_PINS, "extract");
    assert.deepEqual(
      evaluateEffectExtractV3(negExtract, extractPin.ed25519SpkiPem, () => true, effectExtractShapeRefusalSha512),
      { verdict: "accepted", shapeRefusal: "malformed-effect-hash" },
    );
    const xT = readCommitted("x-t.json");
    const okExtract = ((xT.input as JsonObj).evidence as JsonObj).extract;
    assert.deepEqual(
      evaluateEffectExtractV3(okExtract, extractPin.ed25519SpkiPem, () => false, effectExtractShapeRefusalSha512),
      { verdict: "refused" },
    );
  });

  it("recovery.json verifies only under the recovery pair and refuses issuer's pair", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-rec-");
    const doc = readCommitted("recovery.json");
    ((doc.input as JsonObj).caller as JsonObj).policy = { issuerId: "cedulon-pq-v3 issuer", pins: ["issuer"] };
    assertBothAgree(bin, dir, "recovery-wrong-pin", doc, {
      verdict: "refused",
      code: "issuer-key-mismatch",
      detail: "kid",
    });
  });

  it("neg-stripped.json has no pqCoseHex member and neg-bare.json is the classic half alone", () => {
    const stripped = readCommitted("neg-stripped.json");
    const rec = ((stripped.input as JsonObj).evidence as JsonObj).record as JsonObj;
    assert.equal(Object.hasOwn(rec, "pqCoseHex"), false, "pqCoseHex must be absent, not empty");
    assert.equal(rec.hybrid, 1);

    const bare = readCommitted("neg-bare.json");
    const bareRec = ((bare.input as JsonObj).evidence as JsonObj).record as JsonObj;
    assert.equal(Object.hasOwn(bareRec, "hybrid"), false);
    assert.equal(Object.hasOwn(bareRec, "pqCoseHex"), false);
    assert.equal(bareRec.encoding, "cose");
  });
});

describe("v3 SHA-512 audits over committed anchors and records", () => {
  it("audits k-t, k-t-full, and k-t-epoch0 with no findings and anchorCoverage passed", (t) => {
    if (!requirePositiveRuntime()) return;
    const issuerPin = readV3PinFile(V3_PINS, "issuer");
    const classicPin = readV3PinFile(V3_PINS, "classic");
    const extractPin = readV3PinFile(V3_PINS, "extract");
    const issuerKeys = keysOf("issuer");
    const policy: HybridPolicyConfig = {
      mode: "hybrid",
      issuerId: "cedulon-pq-v3 issuer",
      receiptPairs: [hybridPinOf(issuerPin)],
      checkpointPairs: [hybridPinOf(issuerPin)],
    };

    const cLast = ((readCommitted("c-last.json").input as JsonObj).evidence as JsonObj).record as never;
    const tRec = ((readCommitted("t.json").input as JsonObj).evidence as JsonObj).record as never;
    const tGenesis = ((readCommitted("t-genesis.json").input as JsonObj).evidence as JsonObj).record as never;
    const xT = ((readCommitted("x-t.json").input as JsonObj).evidence as JsonObj).extract as {
      body: { windowEndMs: number; effects: unknown[] };
    };
    const cLastSha512 = decisionRecordHashSha512(cLast);
    const edSigner = pemSigner(issuerKeys.ed.privateKeyPem, issuerKeys.ed.publicKeyPem);
    const pqSigner = pemPqSigner(issuerKeys.ml.privateKeyPem, issuerKeys.ml.publicKeyPem);

    const auditCases = [
      {
        name: "k-t",
        anchorFile: "k-t.json",
        record: tRec,
        anchorRecords: [] as never[],
        prevRecordHash: cLastSha512 as string | null,
        records: { identity: "sha512" as const, anchorIssuer: { publicKeyPem: classicPin.ed25519SpkiPem } },
        nextEpoch: 2,
      },
      {
        name: "k-t-full",
        anchorFile: "k-t-full.json",
        record: tRec,
        anchorRecords: [cLast] as never[],
        prevRecordHash: cLastSha512 as string | null,
        records: { identity: "sha512" as const, anchorIssuer: { publicKeyPem: classicPin.ed25519SpkiPem } },
        nextEpoch: 2,
      },
      {
        name: "k-t-epoch0",
        anchorFile: "k-t-epoch0.json",
        record: tGenesis,
        anchorRecords: [] as never[],
        prevRecordHash: null as string | null,
        records: { identity: "sha512" as const },
        nextEpoch: 1,
      },
    ];

    for (const tc of auditCases) {
      const anchor = ((readCommitted(tc.anchorFile).input as JsonObj).evidence as JsonObj).checkpoint as {
        checkpoint: { claims: { endMs: number }; coseHex: string };
      };
      const recObj = tc.record as { receipt: Parameters<typeof decisionRecordHashSha512>[0] };
      const laterCp = signHybridCheckpointSha512(
        {
          epoch: tc.nextEpoch,
          startMs: anchor.checkpoint.claims.endMs,
          endMs: xT.body.windowEndMs,
          receiptCount: 1,
          chainHeadHash: decisionRecordHashSha512(recObj.receipt),
          totals: { allow: "1", deny: "0", defer: "0" },
          prevCheckpointHash: checkpointHashSha512(anchor.checkpoint as never),
        },
        edSigner,
        pqSigner,
      );
      const file = {
        record: "range-audit-sha512",
        verify: "auditHybrid",
        input: {
          input: {
            profile: { $ref: "DECISION_PROFILE" },
            receipts: [tc.record],
            checkpoints: [laterCp],
            anchorCheckpoint: anchor,
            anchorRecords: tc.anchorRecords,
            prevRecordHash: tc.prevRecordHash,
            extract: xT,
            settlements: xT.body.effects,
            trust: { publicKeyPem: extractPin.ed25519SpkiPem },
          },
          policy,
          records: tc.records,
        },
        expected: null,
      };
      const report = runV3AuditFile(file);
      assert.deepEqual(report.findings, [], `${tc.name}: unexpected findings: ${JSON.stringify(report.findings)}`);
      assert.equal(report.ok, true, `${tc.name}: expected ok=true`);
      assert.equal(report.anchorCoverage, "passed", `${tc.name}: expected anchorCoverage=passed`);
    }
  });
});

describe("v3 reproducibility", () => {
  it("regenerating in an empty directory reproduces every byte of all 27 files, pins, PROVENANCE.md, and SHA256SUMS", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const out = tempDir(t, "cedulon-v3-repro-");
    const gen = runGo(bin, ["generate", "-set", "v3", "-out", out]);
    assert.equal(gen.status, 0, gen.stderr);
    const exp = spawnSync(
      process.execPath,
      ["--experimental-strip-types", join(root, "tools", "pq-interop", "v3-expected.ts"), out],
      { encoding: "utf8", timeout: 120_000 },
    );
    assert.equal(exp.status, 0, exp.stderr);
    const sums = runGo(bin, ["checksum", "-dir", out]);
    assert.equal(sums.status, 0, sums.stderr);

    const committedFiles = listTree(PQ_V3);
    const regeneratedFiles = listTree(out);
    assert.deepEqual(regeneratedFiles, committedFiles);
    for (const rel of committedFiles) {
      assert.deepEqual(
        readFileSync(join(out, ...rel.split("/"))),
        readFileSync(join(PQ_V3, ...rel.split("/"))),
        `byte mismatch in ${rel}`,
      );
    }
  });
});

describe("v3 negative twins", () => {
  it("fixing each negative file's single fault produces an accepted object (both languages; neg-x-64hex in TypeScript)", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-twins-");
    const tDoc = readCommitted("t.json");
    const tRec = ((tDoc.input as JsonObj).evidence as JsonObj).record as JsonObj;
    const tReceipt = tRec.receipt as JsonObj;
    const tClaims = tReceipt.claims as Record<string, CborVal>;
    const kTDoc = readCommitted("k-t.json");
    const kTCp = (((kTDoc.input as JsonObj).evidence as JsonObj).checkpoint as JsonObj).checkpoint as JsonObj;
    const kTClaims = kTCp.claims as Record<string, unknown>;
    const cLastSha512 = ((readCommitted("c-last.json").input as JsonObj).caller as JsonObj).sha512 as string;

    // 1. neg-x-64hex.json (TypeScript only)
    {
      const negX = readCommitted("neg-x-64hex.json");
      const extract = ((negX.input as JsonObj).evidence as JsonObj).extract as JsonObj;
      const body = clone(extract.body as Record<string, unknown>);
      const effects = body.effects as Array<Record<string, unknown>>;
      effects[0]!.effectHash = tClaims.effectHash;
      const k = keysOf("extract");
      const resigned = signEffectExtractSha512(body as never, k.ed.privateKeyPem, k.ed.publicKeyPem);
      ((negX.input as JsonObj).evidence as JsonObj).extract = resigned;
      negX.expected = { verdict: "accepted" };
      const parsed = readV3SingleObjectFile(Buffer.from(formatVectorJson(negX), "utf8"), "twin-x.json");
      assert.deepEqual(referenceV3Expected(parsed, V3_PINS), { verdict: "accepted" });
    }

    // 2. neg-mark-stripped.json
    {
      const twin = readCommitted("neg-mark-stripped.json");
      const cp = (((twin.input as JsonObj).evidence as JsonObj).checkpoint as JsonObj).checkpoint as JsonObj;
      (cp.claims as JsonObj).transition = clone(kTClaims.transition);
      assertBothAgree(bin, dir, "twin-mark-stripped", twin, { verdict: "accepted" });
    }

    // 3. neg-mark-grammar.json
    {
      const twin = readCommitted("neg-mark-grammar.json");
      const cpWrapper = ((twin.input as JsonObj).evidence as JsonObj).checkpoint as JsonObj;
      const cp = cpWrapper.checkpoint as JsonObj;
      const claims = clone(cp.claims as Record<string, unknown>);
      (claims.transition as Record<string, unknown>).lastClassicSha512 = cLastSha512;
      const payload = encodeCheckpointPayload(claims);
      const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_CHECKPOINT });
      const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_CHECKPOINT });
      cp.claims = claims;
      cp.coseHex = Buffer.from(classic).toString("hex");
      cpWrapper.pqCoseHex = Buffer.from(pq).toString("hex");
      assertBothAgree(bin, dir, "twin-mark-grammar", twin, { verdict: "accepted" });
    }

    // 4. neg-pair-v1.json
    {
      const twin = readCommitted("neg-pair-v1.json");
      const rec = ((twin.input as JsonObj).evidence as JsonObj).record as JsonObj;
      const classic = Buffer.from((rec.receipt as JsonObj).coseHex as string, "hex");
      const msg = decodeCoseSign1(classic);
      const pq = signCustomPqV2({ payload: msg.payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
      assertBothAgree(bin, dir, "twin-pair-v1", twin, { verdict: "accepted" });
    }

    // 5. neg-pair-sha384.json
    {
      const twin = readCommitted("neg-pair-sha384.json");
      const rec = ((twin.input as JsonObj).evidence as JsonObj).record as JsonObj;
      const classic = Buffer.from((rec.receipt as JsonObj).coseHex as string, "hex");
      const msg = decodeCoseSign1(classic);
      const pq = signCustomPqV2({ payload: msg.payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
      assertBothAgree(bin, dir, "twin-pair-sha384", twin, { verdict: "accepted" });
    }

    // 6. neg-t-64hex.json
    {
      const twin = readCommitted("neg-t-64hex.json");
      const rec = ((twin.input as JsonObj).evidence as JsonObj).record as JsonObj;
      const receipt = rec.receipt as JsonObj;
      const claims = clone(receipt.claims as Record<string, CborVal>);
      claims.prevRecordHash = cLastSha512;
      const payload = encodeDecisionPayload(claims);
      const classic = signCustomCose({ payload, signer: "issuer", cty: CTY_DECISION_RECORD });
      const pq = signCustomPqV2({ payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
      receipt.claims = claims;
      receipt.coseHex = Buffer.from(classic).toString("hex");
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
      assertBothAgree(bin, dir, "twin-t-64hex", twin, { verdict: "accepted" });
    }

    // 7. neg-stripped.json
    {
      const twin = readCommitted("neg-stripped.json");
      const rec = ((twin.input as JsonObj).evidence as JsonObj).record as JsonObj;
      const classic = Buffer.from((rec.receipt as JsonObj).coseHex as string, "hex");
      const msg = decodeCoseSign1(classic);
      const pq = signCustomPqV2({ payload: msg.payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
      rec.pqCoseHex = Buffer.from(pq).toString("hex");
      assertBothAgree(bin, dir, "twin-stripped", twin, { verdict: "accepted" });
    }

    // 8. neg-bare.json
    {
      const twin = readCommitted("neg-bare.json");
      const bare = ((twin.input as JsonObj).evidence as JsonObj).record as JsonObj;
      const classic = Buffer.from(bare.coseHex as string, "hex");
      const msg = decodeCoseSign1(classic);
      const pq = signCustomPqV2({ payload: msg.payload, classicBytes: classic, signer: "issuer", cty: CTY_DECISION_RECORD });
      ((twin.input as JsonObj).evidence as JsonObj).record = {
        hybrid: 1,
        receipt: bare,
        pqCoseHex: Buffer.from(pq).toString("hex"),
      };
      assertBothAgree(bin, dir, "twin-bare", twin, { verdict: "accepted" });
    }
  });
});

describe("v3 labels and policy reference parity (TS and Go)", () => {
  it("matches labelProblem for both hybrid kinds and both halves (blinded typ/sd_alg/kcwt, receipt typ, ordinary sd_alg, literal hex)", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-labels-");

    for (const kind of [
      { name: "dec", file: "t.json", evKey: "record", innerKey: "receipt", cty: CTY_DECISION_RECORD },
      { name: "cp", file: "k-t.json", evKey: "checkpoint", innerKey: "checkpoint", cty: CTY_CHECKPOINT },
    ]) {
      const base = readCommitted(kind.file);
      const baseWrap = ((base.input as JsonObj).evidence as JsonObj)[kind.evKey] as JsonObj;
      const baseInner = baseWrap[kind.innerKey] as JsonObj;
      const baseClassic = Buffer.from(baseInner.coseHex as string, "hex");
      const basePayload = decodeCoseSign1(baseClassic).payload;

      const makeClassicCase = (classicHex: string, rebindPq: boolean): JsonObj => {
        const doc = clone(base);
        const wrap = ((doc.input as JsonObj).evidence as JsonObj)[kind.evKey] as JsonObj;
        const inner = wrap[kind.innerKey] as JsonObj;
        inner.coseHex = classicHex;
        if (rebindPq) {
          const classicBytes = Buffer.from(classicHex, "hex");
          wrap.pqCoseHex = Buffer.from(
            signCustomPqV2({ payload: basePayload, classicBytes, signer: "issuer", cty: kind.cty }),
          ).toString("hex");
        }
        return doc;
      };
      const makePqCase = (pqHex: string): JsonObj => {
        const doc = clone(base);
        const wrap = ((doc.input as JsonObj).evidence as JsonObj)[kind.evKey] as JsonObj;
        wrap.pqCoseHex = pqHex;
        return doc;
      };

      const cases: Array<[string, JsonObj, V3Expected]> = [
        // Literal hex on classic half -> content-type; unchanged on PQ half -> pair-missing.
        [`lbl-${kind.name}-literal-classic`, makeClassicCase(LITERAL_BLINDED_TYP_HEX, false), refused("pq-suite-mismatch", "content-type")],
        [`lbl-${kind.name}-literal-pq`, makePqCase(LITERAL_BLINDED_TYP_HEX), refused("pq-suite-mismatch", "pair-missing")],
        // typ alone under blinded content type (classic & PQ) -> content-type.
        [
          `lbl-${kind.name}-blinded-typ-classic`,
          makeClassicCase(Buffer.from(signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_TYP, 293]] })).toString("hex"), true),
          refused("pq-suite-mismatch", "content-type"),
        ],
        [
          `lbl-${kind.name}-blinded-typ-pq`,
          makePqCase(Buffer.from(signCustomPqV2({ payload: basePayload, classicBytes: baseClassic, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_TYP, 293]] })).toString("hex")),
          refused("pq-suite-mismatch", "content-type"),
        ],
        // sd_alg alone under blinded content type (classic & PQ) -> content-type.
        [
          `lbl-${kind.name}-blinded-sdalg-classic`,
          makeClassicCase(Buffer.from(signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_SD_ALG, -16]] })).toString("hex"), true),
          refused("pq-suite-mismatch", "content-type"),
        ],
        [
          `lbl-${kind.name}-blinded-sdalg-pq`,
          makePqCase(Buffer.from(signCustomPqV2({ payload: basePayload, classicBytes: baseClassic, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_SD_ALG, -16]] })).toString("hex")),
          refused("pq-suite-mismatch", "content-type"),
        ],
        // kcwt under blinded content type (classic & PQ) -> protected-label.
        [
          `lbl-${kind.name}-blinded-kcwt-classic`,
          makeClassicCase(Buffer.from(signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_KCWT, new Uint8Array(0)]] })).toString("hex"), true),
          refused("pq-suite-mismatch", "protected-label"),
        ],
        [
          `lbl-${kind.name}-blinded-kcwt-pq`,
          makePqCase(Buffer.from(signCustomPqV2({ payload: basePayload, classicBytes: baseClassic, signer: "issuer", cty: CTY_BLINDED_RECEIPT, extra: [[COSE_HDR_KCWT, new Uint8Array(0)]] })).toString("hex")),
          refused("pq-suite-mismatch", "protected-label"),
        ],
        // typ under receipt content type (classic & PQ) -> protected-label.
        [
          `lbl-${kind.name}-receipt-typ-classic`,
          makeClassicCase(Buffer.from(signCustomCose({ payload: basePayload, signer: "issuer", cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 293]] })).toString("hex"), true),
          refused("pq-suite-mismatch", "protected-label"),
        ],
        [
          `lbl-${kind.name}-receipt-typ-pq`,
          makePqCase(Buffer.from(signCustomPqV2({ payload: basePayload, classicBytes: baseClassic, signer: "issuer", cty: CTY_RECEIPT, extra: [[COSE_HDR_TYP, 293]] })).toString("hex")),
          refused("pq-suite-mismatch", "protected-label"),
        ],
        // sd_alg alone under the kind's ordinary content type (classic & PQ) -> protected-label.
        [
          `lbl-${kind.name}-ordinary-sdalg-classic`,
          makeClassicCase(Buffer.from(signCustomCose({ payload: basePayload, signer: "issuer", cty: kind.cty, extra: [[COSE_HDR_SD_ALG, -16]] })).toString("hex"), true),
          refused("pq-suite-mismatch", "protected-label"),
        ],
        [
          `lbl-${kind.name}-ordinary-sdalg-pq`,
          makePqCase(Buffer.from(signCustomPqV2({ payload: basePayload, classicBytes: baseClassic, signer: "issuer", cty: kind.cty, extra: [[COSE_HDR_SD_ALG, -16]] })).toString("hex")),
          refused("pq-suite-mismatch", "protected-label"),
        ],
      ];

      for (const [name, doc, want] of cases) {
        assertBothAgree(bin, dir, name, doc, want);
      }
    }
  });

  it("matches createHybridPolicy issuerId and pins limits on both hybrid kinds (TS refuses, Go exits 2 with empty stdout)", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-policy-");

    const supp128 = "\u{1F600}".repeat(128); // 256 UTF-16 code units, 512 UTF-8 bytes
    const bmp256ThreeByte = "\u20AC".repeat(256); // 256 UTF-16 code units, 768 UTF-8 bytes (> 512)
    assert.equal(supp128.length, 256);
    assert.equal(Buffer.byteLength(bmp256ThreeByte, "utf8"), 768);
    assert.equal(bmp256ThreeByte.length, 256);

    const policyCases: Array<{
      name: string;
      issuerId: string;
      pins: string[];
      ok: boolean;
    }> = [
      { name: "empty", issuerId: "", pins: ["issuer"], ok: false },
      { name: "lone-high", issuerId: "\uD800", pins: ["issuer"], ok: false },
      { name: "lone-low", issuerId: "\uDC00", pins: ["issuer"], ok: false },
      { name: "lf", issuerId: "a\nb", pins: ["issuer"], ok: false },
      { name: "nul", issuerId: "a\u0000b", pins: ["issuer"], ok: false },
      { name: "us", issuerId: "a\u001fb", pins: ["issuer"], ok: false },
      { name: "del", issuerId: "a\u007fb", pins: ["issuer"], ok: false },
      { name: "256-ascii", issuerId: "a".repeat(256), pins: ["issuer"], ok: true },
      { name: "257-ascii", issuerId: "a".repeat(257), pins: ["issuer"], ok: false },
      { name: "513-ascii", issuerId: "a".repeat(513), pins: ["issuer"], ok: false },
      { name: "256-cu-supp", issuerId: supp128, pins: ["issuer"], ok: true },
      { name: "257-cu-supp", issuerId: `${supp128}a`, pins: ["issuer"], ok: false },
      { name: "258-cu-supp", issuerId: `${supp128}\u{1F600}`, pins: ["issuer"], ok: false },
      { name: "768-utf8-256-cu", issuerId: bmp256ThreeByte, pins: ["issuer"], ok: true },
      { name: "dup-pin", issuerId: "ok", pins: ["issuer", "issuer"], ok: true },
      { name: "32-pins", issuerId: "ok", pins: Array<string>(32).fill("issuer"), ok: true },
      { name: "33-pins", issuerId: "ok", pins: Array<string>(33).fill("issuer"), ok: false },
      { name: "0-pins", issuerId: "ok", pins: [], ok: false },
    ];

    for (const kind of [
      { name: "dec", file: "t.json", record: "decision-record-sha512" as const },
      { name: "cp", file: "k-t.json", record: "checkpoint-sha512" as const },
    ]) {
      const base = readCommitted(kind.file);
      for (const tc of policyCases) {
        const doc = clone(base);
        ((doc.input as JsonObj).caller as JsonObj).policy = { issuerId: tc.issuerId, pins: tc.pins };
        const bytes = Buffer.from(`${JSON.stringify(doc, null, 2)}\n`, "utf8");
        const path = join(dir, `pol-${kind.name}-${tc.name}.json`);
        writeFileSync(path, bytes);
        const parsed = readV3SingleObjectFile(bytes, `${kind.name}-${tc.name}.json`);
        if (tc.ok) {
          assert.deepEqual(referenceV3Expected(parsed, V3_PINS), { verdict: "accepted" }, `${kind.name}/${tc.name}: TS`);
          const ran = runGo(bin, ["verify", "-record", kind.record, "-receipt", path, "-pins", V3_PINS]);
          assert.deepEqual(parseGoV3Output(kind.record, ran), { verdict: "accepted" }, `${kind.name}/${tc.name}: Go`);
        } else {
          assert.throws(
            () => referenceV3Expected(parsed, V3_PINS),
            (err: unknown) => err instanceof VectorFileError && (err.fault === "policy-refused" || err.fault === "reference"),
            `${kind.name}/${tc.name}: TS must refuse policy`,
          );
          const ran = runGo(bin, ["verify", "-record", kind.record, "-receipt", path, "-pins", V3_PINS]);
          assert.equal(ran.status, 2, `${kind.name}/${tc.name}: Go must exit 2, got ${ran.status} (${ran.stderr})`);
          assert.equal(ran.stdout, "", `${kind.name}/${tc.name}: Go must write empty stdout`);
          assert.match(
            ran.stderr,
            /^pq-interop: input\.caller\.policy\.(issuerId: invalid issuerId|pins: (a list of signer names|at most 32 pins)|pins\[\d+\]: not a v3 signer)\r?\n$/,
            `${kind.name}/${tc.name}: Go must name the policy member`,
          );
        }
      }
    }
  });
});

function caseNamesOf(
  single: readonly SingleCaseSpec[],
  pairs: readonly PairCaseSpec[],
  extras: ReadonlyArray<readonly [string, () => JsonObj, V3Expected]>,
): string[] {
  return [
    ...single.map((c) => c.name),
    ...pairs.flatMap((c) => [c.name, `${c.name}-second`]),
    ...extras.map((c) => c[0]),
  ];
}

describe("v3 CBOR decoder refusals on the classic half of decision-record-sha512", () => {
  it("names every reachable decoder refusal once, in TypeScript and Go", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-cbor-");
    const base = readCommitted("t.json");
    const rec = ((base.input as JsonObj).evidence as JsonObj).record as JsonObj;
    const receipt = rec.receipt as JsonObj;
    const classic = Buffer.from(receipt.coseHex as string, "hex");
    const payload = decodeCoseSign1(classic).payload;
    const withClassic = (bytes: Uint8Array): JsonObj => {
      const doc = clone(base);
      const wrap = ((doc.input as JsonObj).evidence as JsonObj).record as JsonObj;
      (wrap.receipt as JsonObj).coseHex = Buffer.from(bytes).toString("hex");
      wrap.pqCoseHex = Buffer.from(
        signCustomPqV2({ payload, classicBytes: bytes, signer: "issuer", cty: CTY_DECISION_RECORD }),
      ).toString("hex");
      return doc;
    };
    const deep = (n: number): Uint8Array => {
      let v: CborVal = 0;
      for (let i = 0; i < n; i += 1) v = [v];
      return encodeCbor(v);
    };
    const cases: Array<[string, Uint8Array, V3Expected]> = [
      ["cbor-trailing", withTrailingOctet(classic), refused("pq-suite-mismatch", "cbor-trailing")],
      ["cbor-eof", classic.subarray(0, classic.length - 1), refused("pq-suite-mismatch", "cbor-eof")],
      ["cbor-unsupported", Uint8Array.of(0xff), refused("pq-suite-mismatch", "cbor-unsupported")],
      ["cbor-invalid-text", concatBytes(Uint8Array.of(0x81, 0x61, 0xff)), refused("pq-suite-mismatch", "cbor-invalid-text")],
      ["cbor-duplicate-key", concatBytes(cborHead(4, 4), encodeCbor(decodeCoseSign1(classic).protectedHeader), rawCborMap([[encodeCbor(1), encodeCbor(1)], [encodeCbor(1), encodeCbor(2)]]), encodeCbor(payload), encodeCbor(decodeCoseSign1(classic).signature)), refused("pq-suite-mismatch", "cbor-duplicate-key")],
      ["cbor-non-deterministic", concatBytes(Uint8Array.of(0x98, 0x04), classic.subarray(1)), refused("pq-suite-mismatch", "cbor-non-deterministic")],
      ["cbor-indefinite", Uint8Array.of(0x9f, 0xff), refused("pq-suite-mismatch", "cbor-indefinite")],
      ["cbor-too-deep", deep(17), refused("pq-suite-mismatch", "cbor-too-deep")],
      ["cbor-too-large-string", concatBytes(cborHead(2, 16385), new Uint8Array(16385)), refused("pq-suite-mismatch", "cbor-too-large")],
    ];
    for (const [name, bytes, want] of cases) {
      assertBothAgree(bin, dir, `dec-cbor-${name}`, withClassic(bytes), want);
    }
  });
});

describe("v3 differential: single-fault and two-fault cases", () => {
  it("every input name is unique, and each kind has the stated number of single cases, pairs and further cases", () => {
    const dec = buildDecisionCases();
    const cp = buildCheckpointCases();
    assert.equal(dec.singleCases.length, 119);
    assert.equal(dec.pairCases.length, 44);
    assert.equal(dec.extraCases.length, 23);
    assert.equal(cp.singleCases.length, 112);
    assert.equal(cp.pairCases.length, 38);
    assert.equal(cp.extraCases.length, 60);
    assert.equal(dec.pairCases.length + cp.pairCases.length, 82);
    const names = [
      ...caseNamesOf(dec.singleCases, dec.pairCases, dec.extraCases),
      ...caseNamesOf(cp.singleCases, cp.pairCases, cp.extraCases),
    ];
    assert.equal(names.length, 478);
    const otherNames = [
      "dec-cbor-cbor-trailing",
      "dec-cbor-cbor-eof",
      "dec-cbor-cbor-unsupported",
      "dec-cbor-cbor-invalid-text",
      "dec-cbor-cbor-duplicate-key",
      "dec-cbor-cbor-non-deterministic",
      "dec-cbor-cbor-indefinite",
      "dec-cbor-cbor-too-deep",
      "dec-cbor-cbor-too-large-string",
      "k-bad-hex",
      "k-empty-hex",
      "k-unprotected",
      "k-wrong-alg",
      "k-wrong-issuer",
      "k-wrong-cty",
      "k-bad-sig",
      "k-128hex-claim",
      "k-presented-claims-mismatch",
      "k-presented-claims-extra",
      "k-wrong-sha512",
      "k-sha256-instead-of-sha512",
    ];
    for (const kind of ["dec", "cp"] as const) {
      otherNames.push(
        `lbl-${kind}-literal-classic`,
        `lbl-${kind}-literal-pq`,
        `lbl-${kind}-blinded-typ-classic`,
        `lbl-${kind}-blinded-typ-pq`,
        `lbl-${kind}-blinded-sdalg-classic`,
        `lbl-${kind}-blinded-sdalg-pq`,
        `lbl-${kind}-blinded-kcwt-classic`,
        `lbl-${kind}-blinded-kcwt-pq`,
        `lbl-${kind}-receipt-typ-classic`,
        `lbl-${kind}-receipt-typ-pq`,
        `lbl-${kind}-ordinary-sdalg-classic`,
        `lbl-${kind}-ordinary-sdalg-pq`,
      );
    }
    for (const kind of ["dec", "cp"] as const) {
      for (const tc of [
        "empty", "lone-high", "lone-low", "lf", "nul", "us", "del",
        "256-ascii", "257-ascii", "513-ascii", "256-cu-supp", "257-cu-supp",
        "258-cu-supp", "768-utf8-256-cu", "dup-pin", "32-pins", "33-pins", "0-pins",
      ]) {
        otherNames.push(`pol-${kind}-${tc}`);
      }
    }
    const seen = new Set<string>();
    for (const name of [...names, ...otherNames]) {
      assert.equal(seen.has(name), false, `duplicate case name ${name}`);
      seen.add(name);
    }
  });

  it("decision-record-sha512: every single case, every two-fault case, and every first-fault-repaired input matches in TS and Go", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-diff-dec-");
    const { singleCases, pairCases, extraCases } = buildDecisionCases();

    for (const sc of singleCases) {
      assertBothAgree(bin, dir, sc.name, sc.build(), sc.want);
    }
    for (const pc of pairCases) {
      assertBothAgree(bin, dir, pc.name, pc.buildBoth(), pc.wantFirst);
      assertBothAgree(bin, dir, `${pc.name}-second`, pc.buildSecondOnly(), pc.wantSecond);
    }
    for (const [name, build, want] of extraCases) {
      assertBothAgree(bin, dir, name, build(), want);
    }
  });

  it("checkpoint-sha512: every single case, every two-fault case, and every first-fault-repaired input matches in TS and Go", (t) => {
    if (!requirePositiveRuntime()) return;
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-diff-cp-");
    const { singleCases, pairCases, extraCases } = buildCheckpointCases();

    for (const sc of singleCases) {
      assertBothAgree(bin, dir, sc.name, sc.build(), sc.want);
    }
    for (const pc of pairCases) {
      assertBothAgree(bin, dir, pc.name, pc.buildBoth(), pc.wantFirst);
      assertBothAgree(bin, dir, `${pc.name}-second`, pc.buildSecondOnly(), pc.wantSecond);
    }
    for (const [name, build, want] of extraCases) {
      assertBothAgree(bin, dir, name, build(), want);
    }
  });

  it("decision-record-classic: twelve single-fault inputs give the same verdict in TS and Go, with sha512 recomputed whenever COSE octets change", (t) => {
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-diff-classic-");
    const base = readCommitted("c-last.json");
    const baseRec = ((base.input as JsonObj).evidence as JsonObj).record as JsonObj;
    const baseClassic = Buffer.from(baseRec.coseHex as string, "hex");
    const baseMsg = decodeCoseSign1(baseClassic);
    const classicRefused: V3Expected = { verdict: "refused" };

    const withClassic = (mut: (doc: JsonObj, rec: JsonObj, caller: JsonObj) => void): JsonObj => {
      const doc = clone(base);
      const input = doc.input as JsonObj;
      mut(doc, (input.evidence as JsonObj).record as JsonObj, input.caller as JsonObj);
      return doc;
    };

    const withClassicCose = (cose: Uint8Array): JsonObj =>
      withClassic((_d, r, c) => {
        r.coseHex = Buffer.from(cose).toString("hex");
        c.sha512 = sha512Bytes(cose).toString("hex");
      });

    const cases: Array<[string, JsonObj, V3Expected]> = [
      ["k-bad-hex", withClassic((_d, r) => { r.coseHex = "zz"; }), classicRefused],
      ["k-empty-hex", withClassic((_d, r) => { r.coseHex = ""; }), classicRefused],
      ["k-unprotected", withClassicCose(signCustomCose({ payload: baseMsg.payload, signer: "classic", unprotected: cborMap([[1, 2]]) })), classicRefused],
      ["k-wrong-alg", withClassicCose(signCustomCose({ payload: baseMsg.payload, signer: "classic", alg: -7 })), classicRefused],
      ["k-wrong-issuer", withClassic((_d, _r, c) => { c.issuer = "issuer"; }), classicRefused],
      ["k-wrong-cty", withClassicCose(signCustomCose({ payload: baseMsg.payload, signer: "classic", cty: CTY_CHECKPOINT })), classicRefused],
      ["k-bad-sig", withClassicCose(encodeCoseSign1({ protectedHeader: baseMsg.protectedHeader, unprotected: {}, payload: baseMsg.payload, signature: flipLastByte(baseMsg.signature) })), classicRefused],
      ["k-128hex-claim", (() => {
        const claims = clone(baseRec.claims as Record<string, CborVal>);
        claims.requestHash = "a".repeat(128);
        const payload = encodeDecisionPayload(claims);
        const cose = signCoseSign1(payload, pemSigner(keysOf("classic").ed.privateKeyPem, keysOf("classic").ed.publicKeyPem), CTY_DECISION_RECORD);
        return withClassic((_d, r, c) => {
          r.claims = claims;
          r.coseHex = Buffer.from(cose).toString("hex");
          c.sha512 = sha512Bytes(cose).toString("hex");
        });
      })(), classicRefused],
      ["k-presented-claims-mismatch", withClassic((_d, r) => { (r.claims as JsonObj).reasonCode = "changed"; }), classicRefused],
      ["k-presented-claims-extra", withClassic((_d, r) => { (r.claims as JsonObj).extra = 1; }), classicRefused],
      ["k-wrong-sha512", withClassic((_d, _r, c) => { c.sha512 = "0".repeat(128); }), classicRefused],
      ["k-sha256-instead-of-sha512", withClassic((_d, _r, c) => { c.sha512 = sha256Bytes(baseClassic).toString("hex"); }), classicRefused],
    ];

    assert.equal(cases.length, 12);
    for (const [name, doc, want] of cases) {
      assertBothAgree(bin, dir, name, doc, want);
    }
  });
});

function sha256Label(label: string): string {
  return createHash("sha256").update(label, "utf8").digest("hex");
}

function coseSha512(coseHex: string): string {
  return createHash("sha512").update(Buffer.from(coseHex, "hex")).digest("hex");
}

function evidenceOf(name: string, member: string): unknown {
  return ((readCommitted(name).input as JsonObj).evidence as JsonObj)[member];
}

function classicThumb(): string {
  const pem = readV3PinFile(V3_PINS, "classic").ed25519SpkiPem;
  const der = createPublicKey(pem).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

function rebuildC0() {
  const keys = keysOf("classic");
  return signDecisionRecord(
    {
      decider: classicThumb(),
      subject: "cedulon-pq-v3 classic subject 0",
      requestHash: sha256Label("cedulon-pq-v3 c-0 request"),
      policyHash: sha256Label("cedulon-pq-v3 c-0 policy"),
      inputsHash: null,
      decision: "deny",
      reasonCode: "policy-deny",
      ref: null,
      effectHash: null,
      timestampMs: 1767225600000,
      nonce: "cedulon-pq-v3-c-0-nonce",
      prevRecordHash: null,
      effectClass: null,
    },
    keys.ed.privateKeyPem,
    keys.ed.publicKeyPem,
  );
}

function rebuildKLastShort(c0: ReturnType<typeof rebuildC0>) {
  const keys = keysOf("classic");
  return signCheckpoint(
    {
      epoch: 0,
      startMs: 1767225600000,
      endMs: 1767225601000,
      receiptCount: 1,
      chainHeadHash: decisionRecordHash(c0),
      totals: { allow: "0", deny: "1", defer: "0" },
      prevCheckpointHash: null,
    },
    keys.ed.privateKeyPem,
    keys.ed.publicKeyPem,
  );
}

function rebuildKLast(c0: ReturnType<typeof rebuildC0>, cLast: { coseHex: string }) {
  const keys = keysOf("classic");
  return signCheckpoint(
    {
      epoch: 0,
      startMs: 1767225600000,
      endMs: 1767225602000,
      receiptCount: 2,
      chainHeadHash: decisionRecordHash(cLast as never),
      totals: { allow: "0", deny: "2", defer: "0" },
      prevCheckpointHash: null,
    },
    keys.ed.privateKeyPem,
    keys.ed.publicKeyPem,
  );
}

function hybridPolicyFromPins(): HybridPolicyConfig {
  const issuer = readV3PinFile(V3_PINS, "issuer");
  const pair = { ed25519Spki: issuer.ed25519SpkiPem, mlDsa87Spki: issuer.mlDsa87SpkiPem };
  return {
    mode: "hybrid",
    issuerId: "cedulon-pq-v3 issuer",
    receiptPairs: [pair],
    checkpointPairs: [{ ed25519Spki: pair.ed25519Spki, mlDsa87Spki: pair.mlDsa87Spki }],
  };
}

function fiveMemberTrust(): JsonObj {
  const extract = evidenceOf("x-t.json", "extract") as { body: JsonObj };
  return {
    publicKeyPem: readV3PinFile(V3_PINS, "extract").ed25519SpkiPem,
    windowStartMs: extract.body.windowStartMs,
    windowEndMs: extract.body.windowEndMs,
    accountId: extract.body.deciderId,
    railId: extract.body.channelId,
  };
}

function pinnedRecords(): JsonObj {
  return {
    identity: "sha512",
    anchorIssuer: { publicKeyPem: readV3PinFile(V3_PINS, "classic").ed25519SpkiPem },
  };
}

function expectedAuditInput(name: string, k1: unknown, c0: unknown, kLastShort: unknown): JsonObj {
  const t = evidenceOf("t.json", "record");
  const tGenesis = evidenceOf("t-genesis.json", "record");
  const cLast = evidenceOf("c-last.json", "record") as { coseHex: string };
  const xT = evidenceOf("x-t.json", "extract") as { body: { effects: unknown[] } };
  const cLastSha512 = ((readCommitted("c-last.json").input as JsonObj).caller as JsonObj).sha512;
  const profile = { $ref: "DECISION_PROFILE" };
  const policy = hybridPolicyFromPins();
  const trust = fiveMemberTrust();
  const row = xT.body.effects;
  if (name === "range0-tail.json") {
    return {
      input: {
        profile,
        receipts: [c0, cLast],
        checkpoints: [kLastShort],
        issuerTrust: { publicKeyPem: readV3PinFile(V3_PINS, "classic").ed25519SpkiPem },
        settlements: [],
      },
    };
  }
  const inner = (over: JsonObj): JsonObj => ({
    profile,
    receipts: [t],
    checkpoints: [k1],
    extract: xT,
    settlements: row,
    trust,
    ...over,
  });
  if (name === "range-start.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t.json", "checkpoint"),
        anchorRecords: [],
        prevRecordHash: cLastSha512,
      }),
      policy,
      records: pinnedRecords(),
    };
  }
  if (name === "range-start-full.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t-full.json", "checkpoint"),
        anchorRecords: [cLast],
        prevRecordHash: cLastSha512,
      }),
      policy,
      records: pinnedRecords(),
    };
  }
  if (name === "range-start-epoch0-full.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t-epoch0-full.json", "checkpoint"),
        anchorRecords: [c0, cLast],
        prevRecordHash: cLastSha512,
      }),
      policy,
      records: pinnedRecords(),
    };
  }
  if (name === "range-start-genesis.json") {
    return {
      input: inner({
        receipts: [tGenesis],
        anchorCheckpoint: evidenceOf("k-t-epoch0.json", "checkpoint"),
        anchorRecords: [],
        prevRecordHash: null,
      }),
      policy,
      records: { identity: "sha512" },
    };
  }
  if (name === "range-start-full-unpinned.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t-full.json", "checkpoint"),
        anchorRecords: [cLast],
        prevRecordHash: cLastSha512,
      }),
      policy,
      records: { identity: "sha512" },
    };
  }
  if (name === "neg-range-start.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t.json", "checkpoint"),
        anchorRecords: [],
        prevRecordHash: decisionRecordHashSha512(c0 as never),
      }),
      policy,
      records: pinnedRecords(),
    };
  }
  if (name === "neg-anchor-count.json") {
    return {
      input: inner({
        anchorCheckpoint: evidenceOf("k-t-full.json", "checkpoint"),
        anchorRecords: [],
        prevRecordHash: cLastSha512,
      }),
      policy,
      records: pinnedRecords(),
    };
  }
  if (name === "neg-no-effect.json") {
    return {
      input: {
        profile,
        receipts: [t],
        checkpoints: [k1],
        anchorCheckpoint: evidenceOf("k-t.json", "checkpoint"),
        anchorRecords: [],
        prevRecordHash: cLastSha512,
        settlements: [],
      },
      policy,
      records: pinnedRecords(),
    };
  }
  throw new Error(`no expected input for ${name}`);
}

function k1Of(name: string): JsonObj {
  const file = readCommitted(name);
  const checkpoints = (((file.input as JsonObj).input as JsonObj).checkpoints as JsonObj[]);
  return checkpoints[0]!;
}

function statedK1(name: string): { epoch: number; prev: string; head: string } {
  const t = evidenceOf("t.json", "record") as { receipt: { coseHex: string } };
  const tGenesis = evidenceOf("t-genesis.json", "record") as { receipt: { coseHex: string } };
  if (name === "range-start.json" || name === "neg-range-start.json" || name === "neg-no-effect.json") {
    const anchor = evidenceOf("k-t.json", "checkpoint") as { checkpoint: { claims: { epoch: number }; coseHex: string } };
    return { epoch: anchor.checkpoint.claims.epoch + 1, prev: coseSha512(anchor.checkpoint.coseHex), head: coseSha512(t.receipt.coseHex) };
  }
  if (name === "range-start-full.json" || name === "range-start-full-unpinned.json" || name === "neg-anchor-count.json") {
    const anchor = evidenceOf("k-t-full.json", "checkpoint") as { checkpoint: { claims: { epoch: number }; coseHex: string } };
    return { epoch: anchor.checkpoint.claims.epoch + 1, prev: coseSha512(anchor.checkpoint.coseHex), head: coseSha512(t.receipt.coseHex) };
  }
  if (name === "range-start-epoch0-full.json") {
    const anchor = evidenceOf("k-t-epoch0-full.json", "checkpoint") as { checkpoint: { claims: { epoch: number }; coseHex: string } };
    return { epoch: anchor.checkpoint.claims.epoch + 1, prev: coseSha512(anchor.checkpoint.coseHex), head: coseSha512(t.receipt.coseHex) };
  }
  const anchor = evidenceOf("k-t-epoch0.json", "checkpoint") as { checkpoint: { claims: { epoch: number }; coseHex: string } };
  return { epoch: anchor.checkpoint.claims.epoch + 1, prev: coseSha512(anchor.checkpoint.coseHex), head: coseSha512(tGenesis.receipt.coseHex) };
}

function projectedOf(name: string): V3AuditExpected {
  return projectV3AuditExpected(runV3AuditFile(readCommitted(name)));
}

function copyAudit(name: string): JsonObj {
  return clone(readCommitted(name));
}

function innerOf(doc: JsonObj): JsonObj {
  return (doc.input as JsonObj).input as JsonObj;
}

describe("v3 committed audit files", () => {
  it("runs each committed audit through prepareV3AuditCall and matches the whole expected, including detail and anchorCoverage presence", () => {
    if (!requirePositiveRuntime()) return;
    for (const name of FIXED_V3_AUDITS) {
      const file = readCommitted(name);
      const parsed = readV3VectorFile(readFileSync(join(PQ_V3, name)), name);
      assert.equal(parsed.record, V3_AUDITS[name]!.record, name);
      assert.equal(parsed.verify, V3_AUDITS[name]!.verify, name);
      const got = projectedOf(name);
      assert.equal(v3AuditCommittedAgrees(got, file.expected), true, `${name}: committed expected`);
      assert.equal(v3AuditTableAgrees(got, V3_AUDITS[name]!), true, `${name}: table`);
      assert.equal(Object.hasOwn(got, "anchorCoverage"), Object.hasOwn(file.expected as JsonObj, "anchorCoverage"), name);
      if (name === "neg-no-effect.json") {
        assert.equal(Object.hasOwn(innerOf(file), "extract"), false);
        assert.equal(Object.hasOwn(innerOf(file), "trust"), false);
        const warning = (file.expected as JsonObj).warnings as Array<{ detail: string }>;
        assert.equal(warning[0]!.detail.startsWith("no effect extract was supplied"), true, warning[0]!.detail);
      }
    }
  });

  it("rebuilds the whole input of each of the nine files from committed objects, pins, and the table's literal differences", (t) => {
    if (!requirePositiveRuntime()) return;
    const c0 = rebuildC0();
    const cLast = evidenceOf("c-last.json", "record") as { claims: { prevRecordHash: string }; coseHex: string };
    const classicPem = readV3PinFile(V3_PINS, "classic").ed25519SpkiPem;
    assert.equal(verifyDecisionRecord(c0, classicPem), true);
    assert.equal(decisionRecordHash(c0), cLast.claims.prevRecordHash);
    const kLastShort = rebuildKLastShort(c0);
    assert.equal(verifyCheckpoint(kLastShort, classicPem), true);
    const kTFull = evidenceOf("k-t-full.json", "checkpoint") as { checkpoint: { claims: { prevCheckpointHash: string } } };
    assert.equal(coseSha512(kLastShort.coseHex), kTFull.checkpoint.claims.prevCheckpointHash);
    const kLast = rebuildKLast(c0, cLast);
    const kT = evidenceOf("k-t.json", "checkpoint") as { checkpoint: { claims: { prevCheckpointHash: string } } };
    assert.equal(verifyCheckpoint(kLast, classicPem), true);
    assert.equal(coseSha512(kLast.coseHex), kT.checkpoint.claims.prevCheckpointHash);

    for (const name of FIXED_V3_AUDITS) {
      const file = readCommitted(name);
      const k1 = name === "range0-tail.json" ? null : k1Of(name);
      if (k1 !== null) {
        const want = statedK1(name);
        const claims = (k1.checkpoint as JsonObj).claims as JsonObj;
        assert.equal(claims.epoch, want.epoch, `${name}: K_1 epoch`);
        assert.equal(claims.startMs, 1767225603000, `${name}: K_1 startMs`);
        assert.equal(claims.endMs, 1767225605000, `${name}: K_1 endMs`);
        assert.equal(claims.receiptCount, 1, `${name}: K_1 receiptCount`);
        assert.equal(claims.chainHeadHash, want.head, `${name}: K_1 head`);
        assert.deepEqual(claims.totals, { allow: "1", deny: "0", defer: "0" }, `${name}: K_1 totals`);
        assert.equal(claims.prevCheckpointHash, want.prev, `${name}: K_1 prev`);
        assert.equal(Object.hasOwn(claims, "transition"), false, `${name}: K_1 has no transition`);
        const created = createHybridPolicy(hybridPolicyFromPins());
        assert.equal(created.ok, true);
        if (created.ok) {
          assert.equal(verifyHybridCheckpointSha512(k1 as never, created.policy).ok, true, `${name}: K_1 signature`);
        }
      }
      assert.deepEqual(file.input, expectedAuditInput(name, k1, c0, kLastShort), `${name}: whole input`);
    }
  });

  it("puts each negative file and range0-tail right and finds ok true without findings", (t) => {
    if (!requirePositiveRuntime()) return;
    const c0 = rebuildC0();
    const cLast = evidenceOf("c-last.json", "record") as { coseHex: string };
    const kLast = rebuildKLast(c0, cLast);
    const xT = evidenceOf("x-t.json", "extract") as { body: { effects: unknown[] } };

    const negStart = copyAudit("neg-range-start.json");
    innerOf(negStart).prevRecordHash = ((readCommitted("c-last.json").input as JsonObj).caller as JsonObj).sha512;
    const startReport = runV3AuditFile(negStart);
    assert.equal(startReport.ok, true);
    assert.deepEqual(startReport.findings, []);

    const negCount = copyAudit("neg-anchor-count.json");
    innerOf(negCount).anchorRecords = [cLast];
    const countReport = runV3AuditFile(negCount);
    assert.equal(countReport.ok, true);
    assert.deepEqual(countReport.findings, []);

    const negEffect = copyAudit("neg-no-effect.json");
    innerOf(negEffect).extract = xT;
    innerOf(negEffect).trust = fiveMemberTrust();
    innerOf(negEffect).settlements = xT.body.effects;
    const effectReport = runV3AuditFile(negEffect);
    assert.equal(effectReport.ok, true);
    assert.deepEqual(effectReport.findings, []);

    const tail = copyAudit("range0-tail.json");
    innerOf(tail).checkpoints = [kLast];
    const tailReport = runV3AuditFile(tail);
    assert.equal(tailReport.ok, true);
    assert.deepEqual(tailReport.findings, []);
  });

  it("changes one member of each ok file and matches the measured findings", () => {
    if (!requirePositiveRuntime()) return;
    const c0 = rebuildC0();
    const cLast = evidenceOf("c-last.json", "record");
    const cases: Array<{ name: string; change: (doc: JsonObj) => void; findings: Array<{ code: string; id: string }>; coverage: string }> = [
      {
        name: "range-start-epoch0-full.json",
        change: (doc) => {
          innerOf(doc).anchorRecords = [cLast];
        },
        findings: [
          { code: "checkpoint-total-mismatch", id: "anchor-count" },
          { code: "checkpoint-total-mismatch", id: "anchor" },
        ],
        coverage: "failed",
      },
      {
        name: "range-start-epoch0-full.json",
        change: (doc) => {
          innerOf(doc).anchorRecords = [c0];
        },
        findings: [
          { code: "checkpoint-total-mismatch", id: "anchor-count" },
          { code: "checkpoint-total-mismatch", id: "anchor" },
          { code: "checkpoint-head-mismatch", id: "anchor-head" },
          { code: "receipt-chain-break", id: "prevRecordHash" },
        ],
        coverage: "failed",
      },
      {
        name: "range-start-epoch0-full.json",
        change: (doc) => {
          innerOf(doc).anchorRecords = [cLast, c0];
        },
        findings: [
          { code: "checkpoint-head-mismatch", id: "anchor-head" },
          { code: "receipt-chain-break", id: "cedulon-pq-v3-c-0-nonce" },
          { code: "receipt-chain-break", id: "prevRecordHash" },
        ],
        coverage: "failed",
      },
      {
        name: "range-start-full.json",
        change: (doc) => {
          innerOf(doc).prevRecordHash = decisionRecordHashSha512(c0 as never);
        },
        findings: [
          { code: "receipt-chain-break", id: "prevRecordHash" },
          { code: "receipt-chain-break", id: "cedulon-pq-v3-t-nonce" },
        ],
        coverage: "failed",
      },
      {
        name: "range-start-genesis.json",
        change: (doc) => {
          innerOf(doc).prevRecordHash = decisionRecordHashSha512(cLast as never);
        },
        findings: [{ code: "receipt-chain-break", id: "cedulon-pq-v3-t-nonce" }],
        coverage: "passed",
      },
    ];
    for (const tc of cases) {
      const doc = copyAudit(tc.name);
      tc.change(doc);
      const report = runV3AuditFile(doc);
      assert.deepEqual(
        report.findings.map((f) => ({ code: f.code, id: f.id })),
        tc.findings,
        `${tc.name}: ${JSON.stringify(report.findings)}`,
      );
      assert.equal(report.anchorCoverage, tc.coverage, tc.name);
    }
  });

  it("links each K_1 to that file's anchor and forms exactly four groups of equal committed wrappers", () => {
    if (!requirePositiveRuntime()) return;
    const names = FIXED_V3_AUDITS.filter((n) => n !== "range0-tail.json");
    const wrappers = names.map((name) => ({ name, k1: k1Of(name) }));
    for (const row of wrappers) {
      const want = statedK1(row.name);
      const claims = (row.k1.checkpoint as JsonObj).claims as JsonObj;
      assert.equal(claims.prevCheckpointHash, want.prev, row.name);
      assert.equal(checkpointHashSha512((row.k1 as { checkpoint: never }).checkpoint), coseSha512((row.k1.checkpoint as JsonObj).coseHex as string));
    }
    const groups = [
      ["range-start.json", "neg-range-start.json", "neg-no-effect.json"],
      ["range-start-full.json", "range-start-full-unpinned.json", "neg-anchor-count.json"],
      ["range-start-epoch0-full.json"],
      ["range-start-genesis.json"],
    ];
    const ids = groups.map((group) => {
      const first = canonicalJson(k1Of(group[0]!));
      for (const name of group) assert.equal(canonicalJson(k1Of(name)), first, name);
      return checkpointHashSha512((k1Of(group[0]!) as { checkpoint: never }).checkpoint);
    });
    assert.equal(new Set(ids).size, 4);
  });
});

describe("v3 prepareV3AuditCall, reader refusals, and Go audit usage errors", () => {
  it("returns the exported DECISION_PROFILE object, leaves the file unchanged, and differs only at input.profile", () => {
    const file = {
      record: "range-audit-sha512",
      verify: "auditHybrid",
      input: {
        input: {
          profile: { $ref: "DECISION_PROFILE" },
          receipts: [],
        },
        policy: { mode: "hybrid" },
        records: { identity: "sha512" },
      },
      expected: { ok: true, findings: [], warnings: [], guarantee: "unconditional", anchorCoverage: "passed" },
    };
    const before = clone(file);
    const call = prepareV3AuditCall(file);
    assert.equal(call.input.profile, DECISION_PROFILE);
    assert.deepEqual(file, before);
    assert.equal("policy" in call && call.policy, file.input.policy);
    assert.equal("records" in call && call.records, file.input.records);
    const restored = clone(call) as { input: JsonObj; policy: unknown; records: unknown };
    restored.input.profile = { $ref: "DECISION_PROFILE" };
    assert.deepEqual(restored.input, file.input.input);
    assert.deepEqual(restored.policy, file.input.policy);
    assert.deepEqual(restored.records, file.input.records);
  });

  it("refuses another $ref value", () => {
    const file = { record: "range-audit-classic", verify: "audit", input: { input: { profile: { $ref: "SPEND_PROFILE" } } }, expected: null };
    assert.throws(() => prepareV3AuditCall(file), (err: unknown) => err instanceof VectorFileError);
  });

  it("refuses a second member beside the right $ref", () => {
    const file = { record: "range-audit-classic", verify: "audit", input: { input: { profile: { $ref: "DECISION_PROFILE", extra: 1 } } }, expected: null };
    assert.throws(() => prepareV3AuditCall(file), (err: unknown) => err instanceof VectorFileError);
  });

  it("refuses a missing profile", () => {
    const file = { record: "range-audit-classic", verify: "audit", input: { input: { receipts: [] } }, expected: null };
    assert.throws(() => prepareV3AuditCall(file), (err: unknown) => err instanceof VectorFileError);
  });

  it("refuses a parsed copy of the real profile", () => {
    const file = { record: "range-audit-classic", verify: "audit", input: { input: { profile: JSON.parse(JSON.stringify(DECISION_PROFILE)) } }, expected: null };
    assert.throws(() => prepareV3AuditCall(file), (err: unknown) => err instanceof VectorFileError);
  });

  it("refuses the right $ref object in a wrong place", () => {
    const ref = { $ref: "DECISION_PROFILE" };
    const places: Array<{ label: string; file: JsonObj }> = [
      { label: "policy", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" } }, policy: ref, records: { identity: "sha512" } }, expected: null } },
      { label: "records", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" } }, policy: {}, records: ref }, expected: null } },
      { label: "records.anchorIssuer", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" } }, policy: {}, records: { identity: "sha512", anchorIssuer: ref } }, expected: null } },
      { label: "trust", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, trust: ref }, policy: {}, records: {} }, expected: null } },
      { label: "extract.body", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, extract: { body: ref } }, policy: {}, records: {} }, expected: null } },
      { label: "receipt claim", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, receipts: [{ receipt: { claims: ref } }] }, policy: {}, records: {} }, expected: null } },
      { label: "checkpoint claim", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, checkpoints: [{ checkpoint: { claims: ref } }] }, policy: {}, records: {} }, expected: null } },
      { label: "anchor record claim", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, anchorRecords: [{ claims: ref }] }, policy: {}, records: {} }, expected: null } },
      { label: "settlements row", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, settlements: [ref] }, policy: {}, records: {} }, expected: null } },
      { label: "issuerTrust", file: { record: "range-audit-classic", verify: "audit", input: { input: { profile: { $ref: "DECISION_PROFILE" }, issuerTrust: ref } }, expected: null } },
      { label: "second profile", file: { record: "range-audit-sha512", verify: "auditHybrid", input: { input: { profile: { $ref: "DECISION_PROFILE" }, extract: { body: { profile: ref } } }, policy: {}, records: {} }, expected: null } },
      { label: "finding", file: { record: "range-audit-classic", verify: "audit", input: { input: { profile: { $ref: "DECISION_PROFILE" } } }, expected: { findings: [ref] } } },
      { label: "warning", file: { record: "range-audit-classic", verify: "audit", input: { input: { profile: { $ref: "DECISION_PROFILE" } } }, expected: { warnings: [ref] } } },
    ];
    for (const place of places) {
      assert.throws(() => prepareV3AuditCall(place.file), (err: unknown) => err instanceof VectorFileError, place.label);
    }
  });

  it("refuses an audit file with evidence or caller, a single-object file with input.input, a member too many, and a member too few", () => {
    const auditEvidence = {
      record: "range-audit-sha512",
      verify: "auditHybrid",
      input: { evidence: {}, input: { profile: { $ref: "DECISION_PROFILE" } }, policy: {}, records: {} },
      expected: null,
    };
    assert.throws(
      () => readV3VectorFile(Buffer.from(formatVectorJson(auditEvidence), "utf8"), "audit-evidence.json"),
      (err: unknown) => err instanceof VectorFileError,
    );
    const auditCaller = {
      record: "range-audit-classic",
      verify: "audit",
      input: { caller: {}, input: { profile: { $ref: "DECISION_PROFILE" } } },
      expected: null,
    };
    assert.throws(
      () => readV3VectorFile(Buffer.from(formatVectorJson(auditCaller), "utf8"), "audit-caller.json"),
      (err: unknown) => err instanceof VectorFileError,
    );
    const single = readCommitted("t.json");
    (single.input as JsonObj).input = { profile: { $ref: "DECISION_PROFILE" } };
    assert.throws(
      () => readV3VectorFile(Buffer.from(formatVectorJson(single), "utf8"), "t.json"),
      (err: unknown) => err instanceof VectorFileError,
    );
    const tooMany = {
      record: "range-audit-classic",
      verify: "audit",
      input: { input: { profile: { $ref: "DECISION_PROFILE" } }, extra: 1 },
      expected: null,
    };
    assert.throws(
      () => readV3VectorFile(Buffer.from(formatVectorJson(tooMany), "utf8"), "audit-extra.json"),
      (err: unknown) => err instanceof VectorFileError,
    );
    const tooFew = {
      record: "range-audit-sha512",
      verify: "auditHybrid",
      input: { input: { profile: { $ref: "DECISION_PROFILE" } }, policy: {} },
      expected: null,
    };
    assert.throws(
      () => readV3VectorFile(Buffer.from(formatVectorJson(tooFew), "utf8"), "audit-missing.json"),
      (err: unknown) => err instanceof VectorFileError,
    );
  });

  it("gives a usage error for one audit file of each kind on each of the three paths, including a copy under a single-object name, and keeps the two audit names unknown as -record values", (t) => {
    const bin = buildGoTool(t);
    if (bin === null) return;
    const dir = tempDir(t, "cedulon-v3-audit-go-");
    const classicPath = join(PQ_V3, "range0-tail.json");
    const hybridPath = join(PQ_V3, "range-start.json");
    const copied = join(dir, "t.json");
    writeFileSync(copied, readFileSync(hybridPath));
    const pinFile = join(V3_PINS, "issuer.json");
    const cases: Array<{ args: string[]; label: string }> = [
      { label: "classic default", args: ["verify", "-receipt", classicPath, "-pins", pinFile] },
      { label: "hybrid default", args: ["verify", "-receipt", hybridPath, "-pins", pinFile] },
      { label: "classic vector", args: ["verify", "-vector", "-receipt", classicPath, "-pins", pinFile] },
      { label: "hybrid vector", args: ["verify", "-vector", "-receipt", hybridPath, "-pins", pinFile] },
      { label: "classic record", args: ["verify", "-record", "decision-record-classic", "-receipt", classicPath, "-pins", V3_PINS] },
      { label: "hybrid record", args: ["verify", "-record", "checkpoint-sha512", "-receipt", hybridPath, "-pins", V3_PINS] },
      { label: "copied name", args: ["verify", "-receipt", copied, "-pins", pinFile] },
    ];
    for (const tc of cases) {
      const ran = runGo(bin, tc.args);
      assert.equal(ran.status, 2, `${tc.label}: ${ran.stderr}`);
      assert.equal(ran.stdout, "", `${tc.label}: stdout`);
      assert.equal(ran.stderr.includes("the file is an audit file which the TypeScript reference runs"), true, `${tc.label}: ${ran.stderr}`);
    }
    // A role that does not exist is said first.
    for (const mode of [[], ["-vector"]]) {
      const role = runGo(bin, ["verify", ...mode, "-role", "invalid", "-receipt", hybridPath, "-pins", pinFile]);
      assert.deepEqual([role.status, role.stdout, role.stderr.trim()], [1, "", "pq-interop: role"], mode.join());
    }
    for (const rec of ["range-audit-sha512", "range-audit-classic"]) {
      const ran = runGo(bin, ["verify", "-record", rec, "-receipt", hybridPath, "-pins", V3_PINS]);
      assert.equal(ran.status, 2, rec);
      assert.equal(ran.stdout, "", rec);
      assert.equal(ran.stderr.includes("unknown -record"), true, ran.stderr);
    }
    const missing = runGo(bin, ["verify"]);
    assert.equal(missing.status, 2);
    assert.equal(missing.stderr.includes("the file is an audit file"), false, missing.stderr);
  });
});

describe("v3 audit comparisons", () => {
  it("fails the committed comparison and the table comparison when a warning, anchorCoverage, or finding order changes, and fails the committed comparison when a detail changes", () => {
    if (!requirePositiveRuntime()) return;
    const covered = projectedOf("range-start.json");
    const tail = projectedOf("range0-tail.json");
    const unpinned = projectedOf("range-start-full-unpinned.json");
    const counted = projectedOf("neg-anchor-count.json");
    const coveredSpec = V3_AUDITS["range-start.json"]!;
    const tailSpec = V3_AUDITS["range0-tail.json"]!;
    const unpinnedSpec = V3_AUDITS["range-start-full-unpinned.json"]!;
    const countedSpec = V3_AUDITS["neg-anchor-count.json"]!;

    const warningRemoved = { ...unpinned, warnings: [] };
    assert.equal(v3AuditCommittedAgrees(warningRemoved, readCommitted("range-start-full-unpinned.json").expected), false);
    assert.equal(v3AuditTableAgrees(warningRemoved, unpinnedSpec), false);

    const warningAdded = { ...covered, warnings: [{ code: "unauthenticated-extract", id: "extract", detail: "added" }] };
    assert.equal(v3AuditCommittedAgrees(warningAdded, readCommitted("range-start.json").expected), false);
    assert.equal(v3AuditTableAgrees(warningAdded, coveredSpec), false);

    const warningAltered = {
      ...unpinned,
      warnings: [{ code: "unauthenticated-issuer", id: "changed", detail: unpinned.warnings[0]!.detail }],
    };
    assert.equal(v3AuditCommittedAgrees(warningAltered, readCommitted("range-start-full-unpinned.json").expected), false);
    assert.equal(v3AuditTableAgrees(warningAltered, unpinnedSpec), false);

    const coverageAdded = { ...tail, anchorCoverage: "passed" as const };
    assert.equal(v3AuditCommittedAgrees(coverageAdded, readCommitted("range0-tail.json").expected), false);
    assert.equal(v3AuditTableAgrees(coverageAdded, tailSpec), false);

    const { anchorCoverage: _removed, ...coverageRemoved } = covered;
    assert.equal(v3AuditCommittedAgrees(coverageRemoved, readCommitted("range-start.json").expected), false);
    assert.equal(v3AuditTableAgrees(coverageRemoved, coveredSpec), false);

    const coverageChanged = { ...covered, anchorCoverage: "failed" as const };
    assert.equal(v3AuditCommittedAgrees(coverageChanged, readCommitted("range-start.json").expected), false);
    assert.equal(v3AuditTableAgrees(coverageChanged, coveredSpec), false);

    const swapped = { ...counted, findings: [counted.findings[1]!, counted.findings[0]!, counted.findings[2]!] };
    assert.equal(v3AuditCommittedAgrees(swapped, readCommitted("neg-anchor-count.json").expected), false);
    assert.equal(v3AuditTableAgrees(swapped, countedSpec), false);

    const findingDetail = {
      ...counted,
      findings: counted.findings.map((f, i) => (i === 0 ? { ...f, detail: `${f.detail} changed` } : f)),
    };
    assert.equal(v3AuditCommittedAgrees(findingDetail, readCommitted("neg-anchor-count.json").expected), false);

    const warningDetail = {
      ...unpinned,
      warnings: unpinned.warnings.map((w) => ({ ...w, detail: `${w.detail} changed` })),
    };
    assert.equal(v3AuditCommittedAgrees(warningDetail, readCommitted("range-start-full-unpinned.json").expected), false);
  });

  it("refuses to write a file whose report differs from the table before it writes that file", (t) => {
    if (!requirePositiveRuntime()) return;
    const copyDir = tempDir(t, "cedulon-v3-audit-exp-");
    cpSync(PQ_V3, copyDir, { recursive: true });
    const path = join(copyDir, "range-start.json");
    const before = readFileSync(path);
    const doc = JSON.parse(before.toString("utf8")) as JsonObj;
    innerOf(doc).prevRecordHash = "0".repeat(128);
    writeFileSync(path, formatVectorJson(doc));
    const altered = readFileSync(path);
    assert.throws(
      () => writeV3Expected(copyDir),
      (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch",
    );
    assert.deepEqual(readFileSync(path), altered);
  });
});

describe("v2 pins: SHA256SUMS digest and exact Go output across all 168 v2 vectors", () => {
  it("pins the SHA-256 of interop/pq/v2/SHA256SUMS", () => {
    const digest = createHash("sha256").update(readFileSync(join(PQ_V2, "SHA256SUMS"))).digest("hex");
    assert.equal(digest, V2_SHA256SUMS_SHA256);
  });

  it("keeps the Go runner exit code, stdout, and stderr identical across all 168 v2 vector files (SLH exit 3 included)", (t) => {
    const bin = buildGoTool(t);
    if (bin === null) return;
    const vectors = listTree(PQ_V2).filter((rel) => v2Place(rel) === "vector");
    assert.equal(vectors.length, 168);
    const counts = { 0: 0, 1: 0, 3: 0 };
    const hash = createHash("sha256");
    for (const rel of vectors) {
      const rec = rel.split("/")[0]!;
      const file = join(PQ_V2, ...rel.split("/"));
      const args =
        rec === "dispute"
          ? ["dispute", "-case", file, "-pins", V2_PINS]
          : rec === "sealed"
            ? ["sealed", "-case", file, "-pins", V2_PINS]
            : ["verify", "-record", rec, "-receipt", file, "-pins", V2_PINS];
      const ran = runGo(bin, args);
      const stdout = ran.stdout.replace(/\r\n/g, "\n");
      const stderr = ran.stderr.replace(/\r\n/g, "\n");
      if (ran.status === 0 || ran.status === 1 || ran.status === 3) {
        counts[ran.status] += 1;
      } else {
        assert.fail(`${rel}: unexpected Go exit status ${ran.status}: ${stderr}`);
      }
      if (ran.status === 1 && rec !== "dispute") {
        const parsed = JSON.parse(stdout) as Record<string, unknown>;
        assert.equal(Object.hasOwn(parsed, "detail"), false, `${rel}: v2 stdout must not include detail`);
      }
      if (ran.status === 3) {
        assert.equal(stdout, "", `${rel}: exit 3 must have empty stdout`);
      }
      hash.update(`${JSON.stringify([rel, ran.status, stdout, stderr])}\n`);
    }
    assert.deepEqual(counts, { 0: 34, 1: 130, 3: 4 });
    assert.equal(hash.digest("hex"), V2_RUNNER_OUTPUT_SHA256);
    assert.ok(goBuildDir !== undefined && existsSync(goBuildDir));
  });
});
