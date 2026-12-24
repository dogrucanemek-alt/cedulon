/**
 * The shared `interop/pq/v3` base: the file format of the 18 single-object
 * files and the nine audit files, their tables and expected results, the
 * TypeScript reference calls, `prepareV3AuditCall`, and the `expected` writer.
 * Both `tools/pq-interop/v3-expected.ts` and `tests/pq-v3-vectors.test.ts`
 * read the same tables. Single objects call `verifyDecisionRecord`,
 * `verifyHybridDecisionRecordSha512` from `@cedulon/core/sha512`,
 * `verifyHybridCheckpointSha512` from `@cedulon/checkpoint/sha512`, and
 * `verifyEffectExtractSha512` + `effectExtractShapeRefusalSha512` from
 * `@cedulon/effect-extract/sha512`. Audits call `audit` or `auditHybrid`.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createHybridPolicy,
  type HybridPolicy,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { verifyDecisionRecord, type SignedDecisionRecord } from "@cedulon/core";
import {
  decisionRecordHashSha512,
  verifyHybridDecisionRecordSha512,
} from "@cedulon/core/sha512";
import { verifyHybridCheckpointSha512 } from "@cedulon/checkpoint/sha512";
import type { SignedEffectExtract } from "@cedulon/effect-extract";
import {
  effectExtractShapeRefusalSha512,
  verifyEffectExtractSha512,
} from "@cedulon/effect-extract/sha512";
import { DECISION_PROFILE, audit, auditHybrid, type AuditReport } from "@cedulon/audit";
import { readPresentedJson } from "../packages/cose/src/presented-json.ts";
import {
  VECTOR_MEMBERS,
  VectorFileError,
  canonicalJson,
  formatVectorJson,
  hybridPinOf,
  seedOf,
  type PinFile,
  type SignerKeys,
  type VectorFault,
} from "./pq-v2-vectors.ts";

const here = dirname(fileURLToPath(import.meta.url));

export const PQ_V3 = join(here, "..", "interop", "pq", "v3");
export const V3_PINS = join(PQ_V3, "pins");

/** Every v3 signer, in the order of `v3/PROVENANCE.md`. */
export const V3_SIGNERS = Object.freeze(["classic", "issuer", "recovery", "extract"] as const);
export type V3Signer = (typeof V3_SIGNERS)[number];

export function v3SeedLabel(signer: V3Signer, alg: "ed25519" | "ml-dsa-87"): string {
  return `cedulon-pq-v3 ${signer} ${alg} seed`;
}

const ED25519_PKCS8_SEED = Buffer.from("302e020100300506032b657004220420", "hex");
const ML_DSA_87_PKCS8_SEED = Buffer.from("3034020100300b060960864801650304031304228020", "hex");

function pkcs8Pem(der: Buffer): string {
  const body = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN PRIVATE KEY-----\n${body.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

/** Both halves of a v3 signer's pair, derived from its two `cedulon-pq-v3` labels. */
export function v3SignerKeys(signer: V3Signer): SignerKeys {
  const pair = (prefix: Buffer, label: string) => {
    const der = Buffer.concat([prefix, seedOf(label)]);
    const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    return {
      publicKeyPem: createPublicKey(key).export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: pkcs8Pem(der),
    };
  };
  return {
    ed: pair(ED25519_PKCS8_SEED, v3SeedLabel(signer, "ed25519")),
    ml: pair(ML_DSA_87_PKCS8_SEED, v3SeedLabel(signer, "ml-dsa-87")),
  };
}

export type V3RecordKind =
  | "decision-record-classic"
  | "decision-record-sha512"
  | "checkpoint-sha512"
  | "effect-extract-sha512";

export type V3Expected =
  | { readonly verdict: "accepted" }
  | { readonly verdict: "accepted"; readonly shapeRefusal: string }
  | { readonly verdict: "refused" }
  | { readonly verdict: "refused"; readonly code: string; readonly detail: string }
  | { readonly verdict: "refused"; readonly shapeRefusal: string };

export type V3SingleObjectSpec = {
  readonly record: V3RecordKind;
  readonly verify: string;
  readonly goRecord: "decision-record-classic" | "decision-record-sha512" | "checkpoint-sha512" | null;
  readonly expected: V3Expected;
};

const accepted = Object.freeze({ verdict: "accepted" as const });
const refused = (code: string, detail: string): V3Expected =>
  Object.freeze({ verdict: "refused" as const, code, detail });

/**
 * Single source of truth for the 18 single-object files of `interop/pq/v3`
 * and their stated results in the table below. Both `v3-expected.ts` and
 * the vector tests read this table; the inventory test keeps its own
 * independent copy of the 18 filenames.
 */
export const V3_SINGLE_OBJECTS: Readonly<Record<string, V3SingleObjectSpec>> = Object.freeze({
  "c-last.json": Object.freeze({
    record: "decision-record-classic",
    verify: "verifyDecisionRecord",
    goRecord: "decision-record-classic",
    expected: accepted,
  }),
  "k-t.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: accepted,
  }),
  "k-t-full.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: accepted,
  }),
  "k-t-epoch0.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: accepted,
  }),
  "k-t-epoch0-full.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: accepted,
  }),
  "t.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: accepted,
  }),
  "t-genesis.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: accepted,
  }),
  "rotation.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: accepted,
  }),
  "recovery.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: accepted,
  }),
  "x-t.json": Object.freeze({
    record: "effect-extract-sha512",
    verify: "verifyEffectExtractSha512",
    goRecord: null,
    expected: accepted,
  }),
  "neg-x-64hex.json": Object.freeze({
    record: "effect-extract-sha512",
    verify: "verifyEffectExtractSha512",
    goRecord: null,
    expected: Object.freeze({ verdict: "refused" as const, shapeRefusal: "malformed-effect-hash" }),
  }),
  "neg-mark-stripped.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: refused("pq-suite-mismatch", "claims"),
  }),
  "neg-mark-grammar.json": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    goRecord: "checkpoint-sha512",
    expected: refused("pq-suite-mismatch", "checkpoint-transition-invalid"),
  }),
  "neg-pair-v1.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: refused("pq-suite-mismatch", "pair-version"),
  }),
  "neg-pair-sha384.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: refused("pq-suite-mismatch", "pair-value"),
  }),
  "neg-t-64hex.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: refused("pq-suite-mismatch", "malformed-prev-record-hash"),
  }),
  "neg-stripped.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: refused("pq-signature-missing", "pq-absent"),
  }),
  "neg-bare.json": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    goRecord: "decision-record-sha512",
    expected: refused("pq-signature-missing", "legacy-object"),
  }),
});

export type V3AuditRecordKind = "range-audit-classic" | "range-audit-sha512";

export type V3AuditCodeId = { readonly code: string; readonly id: string };

export type V3AuditSpec = {
  readonly record: V3AuditRecordKind;
  readonly verify: "audit" | "auditHybrid";
  readonly ok: boolean;
  readonly findings: readonly V3AuditCodeId[];
  readonly warnings: readonly V3AuditCodeId[];
  readonly guarantee: "unconditional" | "conditional";
  readonly anchorCoverage?: "passed" | "failed";
};

const finding = (code: string, id: string): V3AuditCodeId => Object.freeze({ code, id });

/**
 * Single source of truth for the nine audit files of `interop/pq/v3`.
 * Written beside `V3_SINGLE_OBJECTS`. The inventory test keeps its own
 * independent copy of the nine filenames. Findings and warnings are the
 * ordered pairs of code and id; `detail` comes from the TypeScript report.
 */
export const V3_AUDITS: Readonly<Record<string, V3AuditSpec>> = Object.freeze({
  "range0-tail.json": Object.freeze({
    record: "range-audit-classic",
    verify: "audit",
    ok: false,
    findings: Object.freeze([finding("window-coverage", "cedulon-pq-v3-c-last-nonce")]),
    warnings: Object.freeze([finding("unauthenticated-extract", "extract")]),
    guarantee: "conditional",
  }),
  "range-start.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: true,
    findings: Object.freeze([]),
    warnings: Object.freeze([]),
    guarantee: "unconditional",
    anchorCoverage: "passed",
  }),
  "range-start-full.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: true,
    findings: Object.freeze([]),
    warnings: Object.freeze([]),
    guarantee: "unconditional",
    anchorCoverage: "passed",
  }),
  "range-start-epoch0-full.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: true,
    findings: Object.freeze([]),
    warnings: Object.freeze([]),
    guarantee: "unconditional",
    anchorCoverage: "passed",
  }),
  "range-start-genesis.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: true,
    findings: Object.freeze([]),
    warnings: Object.freeze([]),
    guarantee: "unconditional",
    anchorCoverage: "passed",
  }),
  "range-start-full-unpinned.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: true,
    findings: Object.freeze([]),
    warnings: Object.freeze([finding("unauthenticated-issuer", "anchorRecords")]),
    guarantee: "conditional",
    anchorCoverage: "passed",
  }),
  "neg-range-start.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: false,
    findings: Object.freeze([finding("receipt-chain-break", "cedulon-pq-v3-t-nonce")]),
    warnings: Object.freeze([]),
    guarantee: "unconditional",
    anchorCoverage: "passed",
  }),
  "neg-anchor-count.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: false,
    findings: Object.freeze([
      finding("checkpoint-total-mismatch", "anchor-count"),
      finding("checkpoint-total-mismatch", "anchor"),
      finding("checkpoint-head-mismatch", "anchor-head"),
    ]),
    warnings: Object.freeze([]),
    guarantee: "conditional",
    anchorCoverage: "failed",
  }),
  "neg-no-effect.json": Object.freeze({
    record: "range-audit-sha512",
    verify: "auditHybrid",
    ok: false,
    findings: Object.freeze([finding("decision-without-effect", "cedulon-pq-v3-t-nonce")]),
    warnings: Object.freeze([finding("unauthenticated-extract", "extract")]),
    guarantee: "conditional",
    anchorCoverage: "passed",
  }),
});

export function v3ExpectedNames(): string[] {
  return [...Object.keys(V3_SINGLE_OBJECTS), ...Object.keys(V3_AUDITS)].sort((a, b) =>
    Buffer.compare(Buffer.from(a), Buffer.from(b)),
  );
}

type Obj = Record<string, unknown>;

function isObject(v: unknown): v is Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function own<T extends object>(entries: Array<[string, unknown]>): T {
  const out = Object.create(null) as Obj;
  for (const [k, v] of entries) {
    Object.defineProperty(out, k, { value: v, enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze(out) as T;
}

function exactMembers(
  name: string,
  at: string,
  v: unknown,
  names: readonly string[],
  missing: VectorFault,
  unknown: VectorFault,
): Obj {
  if (!isObject(v)) throw new VectorFileError(name, "member-type", at, "not a JSON object");
  for (const key of Object.keys(v)) {
    if (!names.includes(key)) {
      throw new VectorFileError(name, unknown, at === "" ? key : `${at}.${key}`, "a member the format does not name");
    }
  }
  for (const key of names) {
    if (!Object.hasOwn(v, key)) {
      throw new VectorFileError(name, missing, at === "" ? key : `${at}.${key}`, "a member the format names is absent");
    }
  }
  return v;
}

type V3FormatRow = {
  readonly record: V3RecordKind;
  readonly verify: string;
  readonly evidence: readonly string[];
  readonly caller: readonly string[];
};

const V3_FORMAT_ROWS: Readonly<Record<V3RecordKind, V3FormatRow>> = Object.freeze({
  "decision-record-classic": Object.freeze({
    record: "decision-record-classic",
    verify: "verifyDecisionRecord",
    evidence: Object.freeze(["record"]),
    caller: Object.freeze(["issuer", "sha512"]),
  }),
  "decision-record-sha512": Object.freeze({
    record: "decision-record-sha512",
    verify: "verifyHybridDecisionRecordSha512",
    evidence: Object.freeze(["record"]),
    caller: Object.freeze(["policy"]),
  }),
  "checkpoint-sha512": Object.freeze({
    record: "checkpoint-sha512",
    verify: "verifyHybridCheckpointSha512",
    evidence: Object.freeze(["checkpoint"]),
    caller: Object.freeze(["policy"]),
  }),
  "effect-extract-sha512": Object.freeze({
    record: "effect-extract-sha512",
    verify: "verifyEffectExtractSha512",
    evidence: Object.freeze(["extract"]),
    caller: Object.freeze(["signer"]),
  }),
});

export type V3VectorFile = {
  readonly name: string;
  readonly record: V3RecordKind;
  readonly verify: string;
  readonly evidence: Readonly<Obj>;
  readonly caller: Readonly<Obj>;
  readonly expected: unknown;
};

export type V3AuditVectorFile = {
  readonly name: string;
  readonly record: V3AuditRecordKind;
  readonly verify: "audit" | "auditHybrid";
  readonly call: Readonly<Obj>;
  readonly expected: unknown;
};

export type V3AnyVectorFile = V3VectorFile | V3AuditVectorFile;

export function isV3AuditRecord(record: string): record is V3AuditRecordKind {
  return record === "range-audit-classic" || record === "range-audit-sha512";
}

export function isV3SingleObjectFile(file: V3AnyVectorFile): file is V3VectorFile {
  return !isV3AuditRecord(file.record);
}

export function isV3AuditVectorFile(file: V3AnyVectorFile): file is V3AuditVectorFile {
  return isV3AuditRecord(file.record);
}

/** Read a v3 file and refuse it when it is an audit file. */
export function readV3SingleObjectFile(bytes: Uint8Array, name: string): V3VectorFile {
  const file = readV3VectorFile(bytes, name);
  if (!isV3SingleObjectFile(file)) {
    throw new VectorFileError(name, "record-unknown", "record", `${file.record} is an audit file`);
  }
  return file;
}

const V3_AUDIT_FORMAT: Readonly<Record<V3AuditRecordKind, { verify: "audit" | "auditHybrid"; input: readonly string[] }>> =
  Object.freeze({
    "range-audit-classic": Object.freeze({ verify: "audit" as const, input: Object.freeze(["input"]) }),
    "range-audit-sha512": Object.freeze({
      verify: "auditHybrid" as const,
      input: Object.freeze(["input", "policy", "records"]),
    }),
  });

function readV3AuditVectorFile(name: string, top: Obj, record: V3AuditRecordKind): V3AuditVectorFile {
  const row = V3_AUDIT_FORMAT[record];
  if (top.verify !== row.verify) {
    throw new VectorFileError(name, "verify-mismatch", "verify", `the v3 format names ${row.verify} for ${record}`);
  }
  if (isObject(top.input) && (Object.hasOwn(top.input, "evidence") || Object.hasOwn(top.input, "caller"))) {
    const member = Object.hasOwn(top.input, "evidence") ? "evidence" : "caller";
    throw new VectorFileError(name, "member-unknown", `input.${member}`, "an audit file does not hold evidence or caller");
  }
  const call = exactMembers(name, "input", top.input, row.input, "member-missing", "member-unknown");
  if (!isObject(call.input)) throw new VectorFileError(name, "member-type", "input.input", "not a JSON object");
  return Object.freeze({
    name,
    record,
    verify: row.verify,
    call,
    expected: top.expected,
  });
}

/** Read and structurally validate one v3 vector file, single-object or audit. */
export function readV3VectorFile(bytes: Uint8Array, name: string): V3AnyVectorFile {
  let parsed: unknown;
  try {
    parsed = readPresentedJson(bytes);
  } catch (err) {
    throw new VectorFileError(name, "json", "", err instanceof Error ? err.message : String(err));
  }
  const top = exactMembers(name, "", parsed, VECTOR_MEMBERS, "member-missing", "member-unknown");
  if (typeof top.record !== "string") throw new VectorFileError(name, "member-type", "record", "not a string");
  if (typeof top.verify !== "string") throw new VectorFileError(name, "member-type", "verify", "not a string");
  if (isV3AuditRecord(top.record)) {
    return readV3AuditVectorFile(name, top, top.record);
  }
  if (!Object.hasOwn(V3_FORMAT_ROWS, top.record)) {
    throw new VectorFileError(name, "record-unknown", "record", `${JSON.stringify(top.record)} is not a v3 record kind`);
  }
  const row = V3_FORMAT_ROWS[top.record as V3RecordKind];
  if (top.verify !== row.verify) {
    throw new VectorFileError(name, "verify-mismatch", "verify", `the v3 format names ${row.verify} for ${row.record}`);
  }
  if (isObject(top.input) && Object.hasOwn(top.input, "input")) {
    throw new VectorFileError(name, "member-unknown", "input.input", "a single-object file does not hold input.input");
  }
  const input = exactMembers(name, "input", top.input, ["evidence", "caller"], "member-missing", "member-unknown");
  const evidence = input.evidence;
  if (!isObject(evidence)) throw new VectorFileError(name, "member-type", "input.evidence", "not a JSON object");
  for (const key of Object.keys(evidence)) {
    if (!row.evidence.includes(key)) {
      throw new VectorFileError(name, "evidence-unknown", `input.evidence.${key}`, `not named for ${row.record}`);
    }
  }
  const caller = exactMembers(name, "input.caller", input.caller, row.caller, "caller-missing", "caller-unknown");
  return Object.freeze({
    name,
    record: row.record,
    verify: row.verify,
    evidence,
    caller,
    expected: top.expected,
  });
}

/** Read `pins/<signer>.json` from a v3 pins directory. */
export function readV3PinFile(pinsDir: string, signer: string, file = `pins/${signer}.json`): PinFile {
  if (!(V3_SIGNERS as readonly string[]).includes(signer)) {
    throw new VectorFileError(file, "reference", "", `${JSON.stringify(signer)} is not a v3 signer`);
  }
  let parsed: unknown;
  try {
    parsed = readPresentedJson(readFileSync(join(pinsDir, `${signer}.json`)));
  } catch (err) {
    throw new VectorFileError(file, "pin-file", "", err instanceof Error ? err.message : String(err));
  }
  const obj = exactMembers(file, "", parsed, ["ed25519SpkiPem", "mlDsa87SpkiPem"], "pin-file", "pin-file");
  if (typeof obj.ed25519SpkiPem !== "string" || typeof obj.mlDsa87SpkiPem !== "string") {
    throw new VectorFileError(file, "pin-file", "", "both members must be strings");
  }
  return own<PinFile>([
    ["ed25519SpkiPem", obj.ed25519SpkiPem],
    ["mlDsa87SpkiPem", obj.mlDsa87SpkiPem],
  ]);
}

function buildV3Policy(file: string, pinsDir: string, v: unknown, at: string): HybridPolicy {
  const ref = exactMembers(file, at, v, ["issuerId", "pins"], "reference", "reference");
  if (typeof ref.issuerId !== "string") {
    throw new VectorFileError(file, "reference", `${at}.issuerId`, "not a string");
  }
  if (!Array.isArray(ref.pins) || ref.pins.length < 1) {
    throw new VectorFileError(file, "reference", `${at}.pins`, "a list of one or more v3 signer names");
  }
  const pairs = ref.pins.map((name, i) => {
    if (typeof name !== "string" || !(V3_SIGNERS as readonly string[]).includes(name)) {
      throw new VectorFileError(file, "reference", `${at}.pins[${i}]`, `${JSON.stringify(name)} is not a v3 signer`);
    }
    return hybridPinOf(readV3PinFile(pinsDir, name));
  });
  const config: HybridPolicyConfig = {
    mode: "hybrid",
    issuerId: ref.issuerId,
    receiptPairs: pairs,
    checkpointPairs: pairs,
  };
  const created = createHybridPolicy(config);
  if (!created.ok) {
    throw new VectorFileError(file, "policy-refused", at, `${created.code} / ${created.detail}`);
  }
  return created.policy;
}

/**
 * Combine `verifyEffectExtractSha512`'s boolean verdict and
 * `effectExtractShapeRefusalSha512`'s shape refusal independently: neither
 * changes the other.
 */
export function evaluateEffectExtractV3(
  extract: unknown,
  signerPem: string,
  verifyFn: (extract: SignedEffectExtract, publicKeyPem: string) => boolean = verifyEffectExtractSha512,
  shapeFn: (body: unknown) => string | null = effectExtractShapeRefusalSha512,
): V3Expected {
  const verified = extract !== undefined && verifyFn(extract as SignedEffectExtract, signerPem);
  const body = isObject(extract) ? extract.body : undefined;
  const shape = shapeFn(body);
  if (verified) {
    return shape === null ? { verdict: "accepted" } : { verdict: "accepted", shapeRefusal: shape };
  }
  return shape === null ? { verdict: "refused" } : { verdict: "refused", shapeRefusal: shape };
}

/**
 * Evaluate a v3 single-object vector file through its public TypeScript
 * reference verifier and return its `expected` value.
 */
export function referenceV3Expected(file: V3AnyVectorFile, pinsDir: string = V3_PINS): V3Expected {
  if (!isV3SingleObjectFile(file)) {
    throw new VectorFileError(file.name, "record-unknown", "record", `${file.record} is an audit file`);
  }
  switch (file.record) {
    case "decision-record-classic": {
      const issuer = file.caller.issuer;
      if (typeof issuer !== "string") {
        throw new VectorFileError(file.name, "reference", "input.caller.issuer", "not a string");
      }
      const sha512 = file.caller.sha512;
      if (typeof sha512 !== "string") {
        throw new VectorFileError(file.name, "reference", "input.caller.sha512", "not a string");
      }
      const pin = readV3PinFile(pinsDir, issuer);
      const record = file.evidence.record as SignedDecisionRecord;
      let ok = false;
      if (record !== undefined && verifyDecisionRecord(record, pin.ed25519SpkiPem)) {
        try {
          ok = decisionRecordHashSha512(record) === sha512;
        } catch {
          ok = false;
        }
      }
      return ok ? { verdict: "accepted" } : { verdict: "refused" };
    }
    case "decision-record-sha512": {
      const policy = buildV3Policy(file.name, pinsDir, file.caller.policy, "input.caller.policy");
      const res = verifyHybridDecisionRecordSha512(file.evidence.record, policy);
      return res.ok ? { verdict: "accepted" } : { verdict: "refused", code: res.code, detail: res.detail };
    }
    case "checkpoint-sha512": {
      const policy = buildV3Policy(file.name, pinsDir, file.caller.policy, "input.caller.policy");
      const res = verifyHybridCheckpointSha512(file.evidence.checkpoint, policy);
      return res.ok ? { verdict: "accepted" } : { verdict: "refused", code: res.code, detail: res.detail };
    }
    case "effect-extract-sha512": {
      const signer = file.caller.signer;
      if (typeof signer !== "string") {
        throw new VectorFileError(file.name, "reference", "input.caller.signer", "not a string");
      }
      const pin = readV3PinFile(pinsDir, signer);
      return evaluateEffectExtractV3(file.evidence.extract, pin.ed25519SpkiPem);
    }
  }
}

/** Check a v3 file's `expected` member against the TypeScript reference result. */
export function checkV3Expected(file: V3AnyVectorFile, pinsDir: string = V3_PINS): void {
  const got = referenceV3Expected(file, pinsDir);
  if (canonicalJson(got) !== canonicalJson(file.expected)) {
    throw new VectorFileError(
      file.name,
      "expected-mismatch",
      "expected",
      `stated ${canonicalJson(file.expected)}, reference ${canonicalJson(got)}`,
    );
  }
}

/** List the top-level JSON vector files in a v3 directory (excluding pins/, PROVENANCE.md, SHA256SUMS). */
export function listV3VectorFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(".json"))
    .map((e) => e.name)
    .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

export type V3AuditProjectedFinding = { readonly code: string; readonly id: string; readonly detail: string };

export type V3AuditExpected = {
  readonly ok: boolean;
  readonly findings: readonly V3AuditProjectedFinding[];
  readonly warnings: readonly V3AuditProjectedFinding[];
  readonly guarantee: "unconditional" | "conditional";
  readonly anchorCoverage?: "passed" | "failed";
};

export type V3AuditCall =
  | { readonly input: Obj }
  | { readonly input: Obj; readonly policy: unknown; readonly records: unknown };

const PROFILE_REF_PATH = "input.input.profile";

function walkRefs(value: unknown, path: string, hits: Array<{ path: string; value: unknown; keys: string[] }>): void {
  if (Array.isArray(value)) {
    value.forEach((item, i) => walkRefs(item, `${path}[${i}]`, hits));
    return;
  }
  if (!isObject(value)) return;
  if (Object.hasOwn(value, "$ref")) {
    hits.push({ path, value: value.$ref, keys: Object.keys(value) });
  }
  for (const key of Object.keys(value)) {
    const child = path === "" ? key : `${path}.${key}`;
    walkRefs(value[key], child, hits);
  }
}

/**
 * Turn a parsed v3 audit file into the audit call. The one `$ref` object at
 * `input.input.profile` is replaced with the exported `DECISION_PROFILE`
 * object. The file object is not changed.
 */
export function prepareV3AuditCall(file: unknown): V3AuditCall {
  const name = "v3-audit";
  if (!isObject(file)) throw new VectorFileError(name, "member-type", "", "not a JSON object");
  const hits: Array<{ path: string; value: unknown; keys: string[] }> = [];
  walkRefs(file, "", hits);
  if (hits.length > 1) {
    throw new VectorFileError(name, "reference", hits[1]!.path, "exactly one $ref is allowed");
  }
  if (hits.length === 1 && hits[0]!.path !== PROFILE_REF_PATH) {
    throw new VectorFileError(name, "reference", hits[0]!.path, "$ref is not at input.input.profile");
  }
  if (!isObject(file.input) || !isObject(file.input.input)) {
    throw new VectorFileError(name, "reference", "input.input.profile", "profile is absent");
  }
  const profile = file.input.input.profile;
  if (profile === undefined) {
    throw new VectorFileError(name, "reference", "input.input.profile", "profile is absent");
  }
  if (hits.length !== 1) {
    throw new VectorFileError(name, "reference", "input.input.profile", "profile is not the DECISION_PROFILE $ref object");
  }
  const hit = hits[0]!;
  if (hit.value !== "DECISION_PROFILE") {
    throw new VectorFileError(name, "reference", `${PROFILE_REF_PATH}.$ref`, "the $ref value is not DECISION_PROFILE");
  }
  if (hit.keys.length !== 1 || hit.keys[0] !== "$ref") {
    throw new VectorFileError(name, "reference", PROFILE_REF_PATH, "profile holds a member other than $ref");
  }
  if (!isObject(profile) || profile.$ref !== "DECISION_PROFILE" || Object.keys(profile).length !== 1) {
    throw new VectorFileError(name, "reference", "input.input.profile", "profile is not the DECISION_PROFILE $ref object");
  }
  const input = { ...file.input.input, profile: DECISION_PROFILE };
  if (file.record === "range-audit-classic" || file.verify === "audit") {
    return { input };
  }
  return { input, policy: file.input.policy, records: file.input.records };
}

function projectFinding(item: { code: string; id: string; detail: string }): V3AuditProjectedFinding {
  return { code: item.code, id: item.id, detail: item.detail };
}

/** Project an audit report onto the members a v3 audit file states. */
export function projectV3AuditExpected(report: AuditReport): V3AuditExpected {
  const projected: {
    ok: boolean;
    findings: V3AuditProjectedFinding[];
    warnings: V3AuditProjectedFinding[];
    guarantee: "unconditional" | "conditional";
    anchorCoverage?: "passed" | "failed";
  } = {
    ok: report.ok,
    findings: report.findings.map(projectFinding),
    warnings: report.warnings.map(projectFinding),
    guarantee: report.guarantee,
  };
  if (Object.hasOwn(report, "anchorCoverage") && report.anchorCoverage !== undefined) {
    projected.anchorCoverage = report.anchorCoverage;
  }
  return projected;
}

function codeIds(items: readonly { code: string; id: string }[]): string {
  return canonicalJson(items.map((item) => ({ code: item.code, id: item.id })));
}

/** Compare a projected audit result with a committed file's `expected`, details included. */
export function v3AuditCommittedAgrees(got: V3AuditExpected, stated: unknown): boolean {
  if (!isObject(stated)) return false;
  if (got.ok !== stated.ok) return false;
  if (got.guarantee !== stated.guarantee) return false;
  if (canonicalJson(got.findings) !== canonicalJson(stated.findings)) return false;
  if (canonicalJson(got.warnings) !== canonicalJson(stated.warnings)) return false;
  const gotHas = Object.hasOwn(got, "anchorCoverage");
  const statedHas = Object.hasOwn(stated, "anchorCoverage");
  if (gotHas !== statedHas) return false;
  if (gotHas && got.anchorCoverage !== stated.anchorCoverage) return false;
  const gotKeys = Object.keys(got).sort();
  const statedKeys = Object.keys(stated).sort();
  if (canonicalJson(gotKeys) !== canonicalJson(statedKeys)) return false;
  return true;
}

/** Compare a projected audit result with `V3_AUDITS`: ok, code/id order, warnings, guarantee, anchorCoverage. */
export function v3AuditTableAgrees(got: V3AuditExpected, spec: V3AuditSpec): boolean {
  if (got.ok !== spec.ok) return false;
  if (got.guarantee !== spec.guarantee) return false;
  if (codeIds(got.findings) !== codeIds(spec.findings)) return false;
  if (codeIds(got.warnings) !== codeIds(spec.warnings)) return false;
  const gotHas = Object.hasOwn(got, "anchorCoverage");
  const specHas = spec.anchorCoverage !== undefined;
  if (gotHas !== specHas) return false;
  if (specHas && got.anchorCoverage !== spec.anchorCoverage) return false;
  return true;
}

/** Run the audit of a parsed v3 audit file through `prepareV3AuditCall`. */
export function runV3AuditFile(file: unknown): AuditReport {
  const call = prepareV3AuditCall(file);
  if (!("policy" in call)) {
    return audit(call.input as never);
  }
  return auditHybrid(call.input as never, call.policy as HybridPolicyConfig, call.records as never);
}

/**
 * Write each v3 vector file's `expected` member from the TypeScript
 * reference. Refuses to write any file whose result differs from
 * `V3_SINGLE_OBJECTS` or `V3_AUDITS`, or if any file in the directory is
 * missing or unlisted.
 */
export function writeV3Expected(dir: string): { written: string[]; unchanged: string[] } {
  const pinsDir = join(dir, "pins");
  const present = listV3VectorFiles(dir);
  const expectedNames = v3ExpectedNames();
  const missing = expectedNames.filter((n) => !present.includes(n));
  const extra = present.filter((n) => !expectedNames.includes(n));
  if (missing.length > 0 || extra.length > 0) {
    throw new Error(
      `v3 inventory mismatch: missing=[${missing.join(", ")}] extra=[${extra.join(", ")}]`,
    );
  }
  const written: string[] = [];
  const unchanged: string[] = [];
  for (const name of expectedNames) {
    const filePath = join(dir, name);
    const bytes = readFileSync(filePath);
    const parsed = readV3VectorFile(bytes, name);
    const whole = readPresentedJson(bytes) as Obj;
    let got: unknown;
    if (isV3AuditVectorFile(parsed)) {
      const spec = V3_AUDITS[name];
      if (spec === undefined) {
        throw new VectorFileError(name, "record-unknown", "record", "audit file has no row in V3_AUDITS");
      }
      if (parsed.record !== spec.record) {
        throw new VectorFileError(name, "record-unknown", "record", `got ${parsed.record}, table states ${spec.record}`);
      }
      if (parsed.verify !== spec.verify) {
        throw new VectorFileError(name, "verify-mismatch", "verify", `got ${parsed.verify}, table states ${spec.verify}`);
      }
      const projected = projectV3AuditExpected(runV3AuditFile(whole));
      if (!v3AuditTableAgrees(projected, spec)) {
        throw new VectorFileError(
          name,
          "expected-mismatch",
          "expected",
          `reference ${canonicalJson(projected)} differs from the table in tests/pq-v3-vectors.ts`,
        );
      }
      got = projected;
    } else {
      const spec = V3_SINGLE_OBJECTS[name]!;
      if (parsed.record !== spec.record) {
        throw new VectorFileError(name, "record-unknown", "record", `got ${parsed.record}, table states ${spec.record}`);
      }
      if (parsed.verify !== spec.verify) {
        throw new VectorFileError(name, "verify-mismatch", "verify", `got ${parsed.verify}, table states ${spec.verify}`);
      }
      const single = referenceV3Expected(parsed, pinsDir);
      if (canonicalJson(single) !== canonicalJson(spec.expected)) {
        throw new VectorFileError(
          name,
          "expected-mismatch",
          "expected",
          `reference ${canonicalJson(single)} differs from the table in tests/pq-v3-vectors.ts ${canonicalJson(spec.expected)}`,
        );
      }
      got = single;
    }
    const text = formatVectorJson({ ...whole, expected: got });
    if (Buffer.from(text, "utf8").equals(bytes)) {
      unchanged.push(name);
    } else {
      writeFileSync(filePath, text);
      written.push(name);
    }
  }
  return { written, unchanged };
}
