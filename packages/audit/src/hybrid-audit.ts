import { createHash } from "node:crypto";
import { types } from "node:util";
import {
  CBOR_MAX_BYTES,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_DECISION_RECORD,
  CTY_RECEIPT,
  HybridPolicy,
  isBlindedHybridClassic,
  isPinnedPolicy,
  policyHasCheckpointSlh,
  policyRequiresCheckpointSlh,
  readCheckpointSlh,
  SLH_DETAILS,
  verifyPqHalf,
  type CheckpointSlhReading,
  type CheckpointSlhSignature,
  type HybridPolicyConfig,
  type HybridVerifyResult,
  type SlhDetail,
} from "@cedulon/cose";
import {
  strictHexBytes,
  verifyHybridInclusionEnvelope,
  type HybridCheckpoint,
  type InclusionReceipt,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import type { HybridDecisionRecord, SignedDecisionRecord } from "@cedulon/core";
import type { HybridSha512AuditInput, HybridSha512RecordOptions } from "./hybrid-audit-sha512.ts";
import { verifyHybridEffectExtract, type HybridEffectExtract } from "@cedulon/effect-extract";
import { verifyHybridManifest, type HybridManifest, type SignedManifest } from "@cedulon/manifest";
import {
  sha256Hex,
  verifyHybridCounterSignature,
  verifyHybridHolderPresentation,
  type HybridBlindedPresentation,
  type HybridReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import { verifyHybridRailExtract, type HybridRailExtract } from "@cedulon/x402-adapter";
import type { AuditInput, AuditReport, PresentedExtract } from "./index.ts";
import { ownField, presentErasureRecords } from "./erasure-review.ts";
import type { WindowsReport } from "./windows.ts";
import { DECISION_PROFILE } from "./profiles/decision.ts";
import { stampIntentionalThrow } from "./intentional-throw.ts";

/** Hex characters, classic and PQ together, before any evidence decode. */
export const HYBRID_AUDIT_HEX_BUDGET = 64 * 1024 * 1024;

/** One issuer envelope, in hex characters. Same cap as `@cedulon/cose`. */
const ENVELOPE_HEX_MAX = 2 * CBOR_MAX_BYTES;

export type HybridSpendReceipt = HybridReceipt | SignedReceipt;
export type HybridSpendCheckpoint = HybridCheckpoint | SignedCheckpoint;

/** Inclusion receipt whose attached body may be a hybrid checkpoint. The witness envelope stays classic. */
export type HybridInclusionReceipt = Omit<InclusionReceipt, "checkpoint"> & {
  checkpoint?: HybridSpendCheckpoint;
};

/**
 * A hybrid receipt the payee countersigned: the PQ half of the payee's
 * countersignature beside `counterCoseHex`. The member is optional so that a
 * stripped record is refused by name.
 */
export type HybridCounterSignedReceipt = Omit<HybridReceipt, "receipt"> & {
  receipt: SignedReceipt & { counterPqCoseHex?: string };
};

/**
 * An inclusion receipt with the PQ half of the witness envelope beside the
 * receipt's `coseHex`. The member is optional so that a stripped envelope is
 * refused by name.
 */
export type HybridWitnessedInclusionReceipt = HybridInclusionReceipt & { witnessPqCoseHex?: string };

/**
 * Spend-only audit input. `profile` and `issuerTrust` are absent on purpose:
 * the issuer root for the window is the `HybridPolicyConfig` passed beside it.
 * Classic objects are accepted so a stripped or legacy half can be refused by name.
 */
export type HybridAuditInput = Omit<
  AuditInput,
  "receipts" | "checkpoints" | "anchorCheckpoint" | "inclusionReceipts" | "profile" | "issuerTrust"
> & {
  receipts: HybridSpendReceipt[];
  checkpoints: HybridSpendCheckpoint[];
  anchorCheckpoint?: HybridSpendCheckpoint;
  inclusionReceipts?: HybridInclusionReceipt[];
  /**
   * The SLH-DSA signatures presented for `checkpoints`. Read only under a
   * policy with `checkpointSlh`: then the member is absent or a list of at
   * most `AUDIT_MAX_CHECKPOINTS` objects, and each `slhCoseHex` is charged to
   * `HYBRID_AUDIT_HEX_BUDGET`. Each object is then judged against the
   * accepted checkpoints of this input (see `prepareHybridLayer`).
   */
  checkpointSlh?: CheckpointSlhSignature[];
  /** The SLH-DSA signature presented for `anchorCheckpoint`, read as `checkpointSlh` is. */
  anchorCheckpointSlh?: CheckpointSlhSignature;
};

/** An extract as a records audit reads it: the classic form, or the hybrid form with `pqCoseHex` beside `signature`. */
export type HybridPresentedExtract = PresentedExtract | HybridRailExtract | HybridEffectExtract;

/**
 * Every receipt form a hybrid records audit reads. Under `DECISION_PROFILE`
 * the receipts are decision records; the classic form is accepted in the
 * types so that a stripped record is refused by name.
 */
export type HybridRecordReceipt =
  | HybridSpendReceipt
  | HybridCounterSignedReceipt
  | HybridBlindedPresentation
  | HybridDecisionRecord
  | SignedDecisionRecord;

/**
 * The input of `auditHybrid`. The sibling members are optional in the types
 * so that a stripped record is refused by name. `issuerTrust` stays absent,
 * as in `HybridAuditInput`. `profile` takes the exported `DECISION_PROFILE`
 * object itself, and nothing else.
 */
export type HybridRecordsAuditInput = Omit<
  HybridAuditInput,
  "receipts" | "inclusionReceipts" | "extract" | "previousExtract" | "nextExtract" | "manifest"
> & {
  receipts: HybridRecordReceipt[];
  inclusionReceipts?: HybridWitnessedInclusionReceipt[];
  extract?: HybridPresentedExtract;
  previousExtract?: HybridPresentedExtract;
  nextExtract?: HybridPresentedExtract;
  /** A hybrid manifest, or a classic one so that a stripped manifest is refused by name. */
  manifest?: SignedManifest | HybridManifest;
  profile?: typeof DECISION_PROFILE;
};

/**
 * The caller's pairs for the records a hybrid audit reads, beside the
 * receipt and checkpoint pairs of the policy. Each pair member is a
 * `HybridPolicy` that `createHybridPolicy` built. `holder` and `strict` are
 * the literal `true`; `strict` implies `holder`.
 */
export type HybridRecordOptions = {
  rail?: HybridPolicy;
  effect?: HybridPolicy;
  manifest?: HybridPolicy;
  witness?: HybridPolicy;
  payee?: HybridPolicy;
  holder?: true;
  strict?: true;
};

/** `HybridRecordOptions` as read once: absent pairs are undefined, and `holder` is on when `strict` is. */
export type HybridRecordPairs = Readonly<{
  rail: HybridPolicy | undefined;
  effect: HybridPolicy | undefined;
  manifest: HybridPolicy | undefined;
  witness: HybridPolicy | undefined;
  payee: HybridPolicy | undefined;
  holder: boolean;
  strict: boolean;
}>;

/** A finding the hybrid layer adds in front of the classic report. */
export type HybridFinding = {
  code: "pq-signature-missing" | "pq-signature-bad" | "pq-suite-mismatch" | "pq-unsupported-runtime" | "issuer-key-mismatch";
  id: string;
  detail: string;
};

type Malformed = { code: "presented-object-malformed"; id: string; detail: string };

export type HybridLayer =
  | { ok: false; finding: Malformed }
  | {
      ok: true;
      /** The classic audit input: the caller's members, accepted classic objects, the policy's Ed25519 keys. */
      classic: AuditInput;
      findings: HybridFinding[];
      submittedReceipts: number;
      /** No receipt, checkpoint, anchor or attached checkpoint body: what the empty-evidence refusal decides on. */
      empty: boolean;
    };

/**
 * The record types the hybrid layer verifies under a pair of `records`, each
 * with its verifier. Each verifier takes the record as presented and the
 * caller's pair, and returns a `HybridVerifyResult`; none throws. The holder
 * presentation is not one of them: its verifier also takes the audience, and
 * it runs under the issuer's pair of the policy (see `prepareHybridLayer`).
 */
const RECORD_VERIFIERS = {
  rail: verifyHybridRailExtract,
  effect: verifyHybridEffectExtract,
  manifest: verifyHybridManifest,
  witness: verifyHybridInclusionEnvelope,
  payee: verifyHybridCounterSignature,
} as const satisfies Record<string, (record: unknown, pair: HybridPolicy) => HybridVerifyResult>;

export type HybridRecordKind = keyof typeof RECORD_VERIFIERS;

/**
 * What the inputs of one run share. A single audit makes its own. A run over
 * several inputs makes one and passes it to the layer for each input:
 *
 * - `hex`: the hex characters charged so far, so the hybrid hex budget is
 *   one budget for the whole run;
 * - `pqVerdicts`: the PQ-half verdicts, keyed as `verifyPqHalf` keys them
 *   (the policy is part of the key), so a checkpoint presented to several
 *   inputs is verified once;
 * - `recordVerdicts`: the record verdicts, by record type and by the record
 *   object presented, with the pair that gave them, so a record object
 *   presented to several inputs (a neighbour extract) is verified once;
 * - `slhVerdicts`: the SLH-DSA verdicts (steps S6 to S9), by the classic hex
 *   of the checkpoint and the object's `slhCoseHex`, with the policy that
 *   gave them, so an object is verified once per run;
 * - `emptyEvidence`: `"refuse"` refuses an input without evidence, as a
 *   single audit does; `"report"` only reports it in `empty`, so that the
 *   run decides once over all its inputs.
 */
export type HybridRun = {
  readonly hex: { charged: number };
  readonly pqVerdicts: Map<string, HybridVerifyResult>;
  readonly recordVerdicts: Map<HybridRecordKind, Map<unknown, { pair: HybridPolicy; verdict: HybridVerifyResult }>>;
  readonly slhVerdicts: Map<string, { policy: HybridPolicy; verdict: HybridVerifyResult }>;
  readonly emptyEvidence: "refuse" | "report";
};

export function createHybridRun(options: { emptyEvidence?: "refuse" | "report" } = {}): HybridRun {
  return {
    hex: { charged: 0 },
    pqVerdicts: new Map(),
    recordVerdicts: new Map(),
    slhVerdicts: new Map(),
    emptyEvidence: options.emptyEvidence === "report" ? "report" : "refuse",
  };
}

/**
 * One record under the caller's pair for its type, verified once per run: a
 * record object the run already judged under the same pair gives the same
 * verdict without a second verification.
 */
export function verifyHybridRecord(
  kind: HybridRecordKind,
  record: unknown,
  pair: HybridPolicy,
  run?: HybridRun,
): HybridVerifyResult {
  const known = run?.recordVerdicts.get(kind)?.get(record);
  if (known !== undefined && known.pair === pair) return known.verdict;
  const verdict = RECORD_VERIFIERS[kind](record, pair);
  if (run !== undefined) {
    let byRecord = run.recordVerdicts.get(kind);
    if (byRecord === undefined) {
      byRecord = new Map();
      run.recordVerdicts.set(kind, byRecord);
    }
    byRecord.set(record, { pair, verdict });
  }
  return verdict;
}

type Role = "receipt" | "checkpoint";

const EVIDENCE_KEYS = new Set(["receipts", "checkpoints", "anchorCheckpoint", "inclusionReceipts"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** An own data property, read once. An accessor is not called and an inherited member is absent. */
function ownData(value: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  return desc !== undefined && "value" in desc ? desc.value : undefined;
}

function presentOnChain(value: object, key: string): boolean {
  for (
    let cur: object | null = value;
    cur !== null && cur !== Object.prototype;
    cur = Object.getPrototypeOf(cur) as object | null
  ) {
    if (Object.hasOwn(cur, key)) return true;
  }
  return false;
}

function malformed(id: string, detail: string): { ok: false; finding: Malformed } {
  return { ok: false, finding: { code: "presented-object-malformed", id, detail } };
}

const RECORD_PAIR_MEMBERS = ["rail", "effect", "manifest", "witness", "payee"] as const;
const RECORD_FLAG_MEMBERS = ["holder", "strict"] as const;
const RECORD_MEMBERS: ReadonlySet<string> = new Set([...RECORD_PAIR_MEMBERS, ...RECORD_FLAG_MEMBERS]);
/** The seven members of today, plus `identity` and `anchorIssuer`. */
export const HYBRID_RECORD_MEMBERS_SHA512: ReadonlySet<string> = new Set([...RECORD_MEMBERS, "identity", "anchorIssuer"]);

/**
 * A `HybridPolicy` that `createHybridPolicy` built. The pinned set is asked
 * first: it runs no caller code, and only a built policy reaches `instanceof`.
 */
function isBuiltPolicy(value: unknown): value is HybridPolicy {
  return isPinnedPolicy(value as HybridPolicy) && value instanceof HybridPolicy;
}

/**
 * The record pairs of `auditHybrid`, read once before any evidence. Every
 * member is taken from its own data descriptor: a getter is never called.
 * Refused as `records` / `hybrid-policy-invalid`, as an invalid policy is:
 * a value that is not a plain object (or is a proxy), a key other than the
 * members of `members` (a symbol key included), a member that is an accessor
 * or not enumerable, a pair member that is not a `HybridPolicy` built by
 * `createHybridPolicy`, and `holder` or `strict` other than `true`. A member
 * whose value is `undefined` is absent. `strict` implies `holder`. The
 * default set is the seven members of today. `auditHybrid` passes the set
 * that also holds `identity` and `anchorIssuer`.
 */
export function readHybridRecordOptions(
  records: unknown,
  members: ReadonlySet<string> = RECORD_MEMBERS,
):
  | { ok: true; pairs: HybridRecordPairs; identity: unknown; anchorIssuer: unknown }
  | { ok: false; finding: Malformed } {
  if (records === null || typeof records !== "object" || types.isProxy(records)) {
    return malformed("records", "hybrid-policy-invalid");
  }
  const proto = Object.getPrototypeOf(records) as unknown;
  if (proto !== Object.prototype && proto !== null) return malformed("records", "hybrid-policy-invalid");
  const read = new Map<string, unknown>();
  for (const key of Reflect.ownKeys(records)) {
    if (typeof key !== "string" || !members.has(key)) return malformed("records", "hybrid-policy-invalid");
    const desc = Object.getOwnPropertyDescriptor(records, key);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) {
      return malformed("records", "hybrid-policy-invalid");
    }
    if (desc.value !== undefined) read.set(key, desc.value);
  }
  for (const key of RECORD_PAIR_MEMBERS) {
    if (read.has(key) && !isBuiltPolicy(read.get(key))) return malformed("records", "hybrid-policy-invalid");
  }
  for (const key of RECORD_FLAG_MEMBERS) {
    if (read.has(key) && read.get(key) !== true) return malformed("records", "hybrid-policy-invalid");
  }
  const pair = (key: (typeof RECORD_PAIR_MEMBERS)[number]): HybridPolicy | undefined =>
    read.get(key) as HybridPolicy | undefined;
  const strict = read.get("strict") === true;
  const pairs: HybridRecordPairs = Object.freeze({
    rail: pair("rail"),
    effect: pair("effect"),
    manifest: pair("manifest"),
    witness: pair("witness"),
    payee: pair("payee"),
    holder: strict || read.get("holder") === true,
    strict,
  });
  return {
    ok: true,
    pairs,
    identity: members.has("identity") ? read.get("identity") : undefined,
    anchorIssuer: members.has("anchorIssuer") ? read.get("anchorIssuer") : undefined,
  };
}

/**
 * Whether the input names `records`, as an own member of any kind or on its
 * prototype chain below `Object.prototype`. Nothing here runs caller code:
 * the walk stops at a proxy, which the plain-data check then refuses.
 */
function carriesRecordPairs(input: unknown): boolean {
  let cur: unknown = input;
  while (cur !== null && typeof cur === "object" && cur !== Object.prototype && !types.isProxy(cur)) {
    if (Object.hasOwn(cur, "records")) return true;
    cur = Object.getPrototypeOf(cur);
  }
  return false;
}

/**
 * Whether `strict` counts a record as presented: the own member is there and
 * its value is not `undefined`. `""` and `null` are presented. A member whose
 * value is `undefined` is absent, as in the caller's option objects, and a
 * member that is only inherited is not presented. The input already passed
 * the plain-data check, so the member is data and reading it runs no caller
 * code.
 */
function presentsMember(value: object, key: string): boolean {
  return ownData(value, key) !== undefined;
}

const EXTRACT_KEYS = ["extract", "previousExtract", "nextExtract"] as const;

/**
 * The hex members of the records `auditHybrid` reads, each as own data and
 * classic and PQ together: `counterCoseHex`, `counterPqCoseHex` and
 * `holderPqCoseHex` on a receipt or its classic object, `coseHex` and
 * `witnessPqCoseHex` on an inclusion receipt, `pqCoseHex` on each extract,
 * and the manifest's `coseHex`, `pqCoseHex` and classic `receipt.coseHex`.
 */
function recordHexValues(
  receiptItems: unknown[],
  inclusionItems: unknown[],
  classic: Record<string, unknown>,
): unknown[] {
  const out: unknown[] = [];
  receiptRecordHex(receiptItems, out);
  inclusionRecordHex(inclusionItems, out);
  for (const key of EXTRACT_KEYS) extractRecordHex(ownData(classic, key), out);
  manifestRecordHex(ownData(classic, "manifest"), out);
  return out;
}

/** `counterCoseHex`, `counterPqCoseHex` and `holderPqCoseHex` of each receipt and of its classic object. */
function receiptRecordHex(receiptItems: unknown[], out: unknown[]): void {
  for (const evidence of receiptItems) {
    if (!isRecord(evidence)) continue;
    const inner = ownData(evidence, "receipt");
    for (const holder of [evidence, inner]) {
      if (!isRecord(holder)) continue;
      out.push(ownData(holder, "counterCoseHex"), ownData(holder, "counterPqCoseHex"), ownData(holder, "holderPqCoseHex"));
    }
  }
}

/** `coseHex` and `witnessPqCoseHex` of each inclusion receipt. */
function inclusionRecordHex(inclusionItems: unknown[], out: unknown[]): void {
  for (const rec of inclusionItems) {
    if (isRecord(rec)) out.push(ownData(rec, "coseHex"), ownData(rec, "witnessPqCoseHex"));
  }
}

/** `pqCoseHex` of one extract. */
function extractRecordHex(extract: unknown, out: unknown[]): void {
  if (isRecord(extract)) out.push(ownData(extract, "pqCoseHex"));
}

/** The manifest's `coseHex`, `pqCoseHex` and classic `receipt.coseHex`. */
function manifestRecordHex(manifest: unknown, out: unknown[]): void {
  if (!isRecord(manifest)) return;
  out.push(ownData(manifest, "coseHex"), ownData(manifest, "pqCoseHex"));
  const inner = ownData(manifest, "receipt");
  if (isRecord(inner)) out.push(ownData(inner, "coseHex"));
}

/**
 * A receipt that presents a payee countersignature: an own `counterCoseHex`
 * member whose value is not `undefined`, on itself or on its classic object.
 */
function isCountersigned(evidence: unknown): boolean {
  if (!isRecord(evidence)) return false;
  if (presentsMember(evidence, "counterCoseHex")) return true;
  const inner = ownData(evidence, "receipt");
  return isRecord(inner) && presentsMember(inner, "counterCoseHex");
}

/**
 * Under `strict`, the first record type the input presents without its pair,
 * in the order of `HybridRecordOptions`. Receipts and checkpoints are paired
 * by the policy, and so are decision records under the decision profile.
 * `holder` is never unpaired, because `strict` implies it. An extract is of
 * `extractKind`: an effect extract under the decision profile, a rail
 * extract otherwise.
 */
function strictUnpaired(
  pairs: HybridRecordPairs,
  extractKind: ExtractKind,
  presents: { extract: boolean; manifest: boolean; witness: boolean; countersignature: boolean },
): ExtractKind | "manifest" | "witness" | "payee" | undefined {
  if (presents.extract && pairs[extractKind] === undefined) return extractKind;
  if (presents.manifest && pairs.manifest === undefined) return "manifest";
  if (presents.witness && pairs.witness === undefined) return "witness";
  if (presents.countersignature && pairs.payee === undefined) return "payee";
  return undefined;
}

/** Bounds on the data walk: nesting depth and objects visited. */
const DATA_DEPTH_MAX = 256;
const DATA_OBJECTS_MAX = 4_000_000;

function throwDataTooLarge(axis: string, count: number, max: number): never {
  const err = new Error(`audit-too-large: hybrid-${axis} ${count} > ${max}; split the window`) as Error & {
    code: string;
  };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

/**
 * The hybrid audit takes data: plain objects (prototype `Object.prototype` or
 * `null`), arrays, and primitives, each member an own data property. No proxy,
 * accessor, function, symbol key or other prototype is accepted, so no caller
 * code runs while the audit reads, and every value read is the value judged.
 * JSON input within the walk bounds always passes. `setAside` names one
 * member of the root that the caller already read as own data and judged
 * itself; it is not walked.
 */
function isPlainData(root: unknown, setAside?: string): boolean {
  const seen = new Set<object>();
  const stack: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop()!;
    if (typeof value === "function") return false;
    if (value === null || typeof value !== "object") continue;
    if (types.isProxy(value)) return false;
    if (seen.has(value)) continue;
    seen.add(value);
    if (seen.size > DATA_OBJECTS_MAX) throwDataTooLarge("objects", seen.size, DATA_OBJECTS_MAX);
    if (depth > DATA_DEPTH_MAX) throwDataTooLarge("depth", depth, DATA_DEPTH_MAX);
    const proto = Object.getPrototypeOf(value) as unknown;
    if (Array.isArray(value)) {
      if (proto !== Array.prototype) return false;
      if (value.length > DATA_OBJECTS_MAX) throwDataTooLarge("array-length", value.length, DATA_OBJECTS_MAX);
    } else if (proto !== Object.prototype && proto !== null) {
      return false;
    }
    const array = Array.isArray(value);
    for (const key of Reflect.ownKeys(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key)!;
      if (!("value" in desc)) return false;
      // JSON has no symbol keys.
      if (typeof key !== "string") return false;
      // A JSON array has indices and `length`, nothing named: a named member
      // could later be read by name without its PQ half being judged.
      if (array && key !== "length" && !isArrayIndex(key)) return false;
      if (value === root && key === setAside) continue;
      stack.push({ value: desc.value, depth: depth + 1 });
    }
  }
  return true;
}

/**
 * Whether the input's own `profile` member is the exported `DECISION_PROFILE`
 * object itself, read once from its descriptor before the plain-data check.
 * Only an own, enumerable data member counts, the kind the copy of the
 * caller's members carries to the classic stage. A getter is not called, and
 * a proxy or an array is not read: those, and every other value, go through
 * the 0.23.0 order.
 */
function setsDecisionProfile(input: unknown): boolean {
  if (input === null || typeof input !== "object" || Array.isArray(input) || types.isProxy(input)) return false;
  const desc = Object.getOwnPropertyDescriptor(input, "profile");
  return desc !== undefined && "value" in desc && desc.enumerable === true && desc.value === DECISION_PROFILE;
}

function isArrayIndex(key: string): boolean {
  return /^(?:0|[1-9][0-9]*)$/.test(key) && Number(key) < 4294967295;
}

function throwHybridTooLarge(count: number): never {
  const err = new Error(
    `audit-too-large: hybrid-hex ${count} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
  ) as Error & { code: string };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

/**
 * An evidence list, read once and the way the classic audit reads it, an
 * inherited member included. `"absent"` for undefined or null.
 */
function memberList(input: Record<string, unknown>, key: string): unknown[] | "absent" | "not-array" {
  return listOf(input[key]);
}

/**
 * Every index of a list as own data, holes included as undefined. Not
 * `Array.prototype.map`: it skips holes and reads an inherited index with a get.
 */
function ownItems(list: unknown[]): unknown[] {
  const out: unknown[] = [];
  for (let index = 0; index < list.length; index += 1) {
    out.push(ownData(list, String(index)));
  }
  return out;
}

/**
 * A member read before the plain-data walk: own data only, so no accessor is
 * called, and nothing at all on a Proxy, whose traps are caller code. The
 * walk that follows refuses every value this leaves out.
 */
function ownDataBeforeWalk(value: unknown, key: string): unknown {
  if (value === null || typeof value !== "object" || types.isProxy(value)) return undefined;
  return ownData(value, key);
}

/** A list read before the plain-data walk: an array that is not a Proxy, or undefined. */
function listBeforeWalk(value: unknown): unknown[] | undefined {
  if (value === null || typeof value !== "object" || types.isProxy(value)) return undefined;
  return Array.isArray(value) ? value : undefined;
}

/**
 * Under a policy with `checkpointSlh`, the SLH-DSA object list of one audit
 * input is bounded before the plain-data walk inspects any element, so that
 * `audit-too-large` comes before any element read. The list is the member
 * the copy of the caller's members holds: an own, enumerable data property.
 * Only its length is read.
 */
function boundInputSlhList(input: unknown, bound: (count: number) => void): void {
  if (input === null || typeof input !== "object" || types.isProxy(input)) return;
  const desc = Object.getOwnPropertyDescriptor(input, "checkpointSlh");
  if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return;
  const list = listBeforeWalk(desc.value);
  if (list !== undefined) bound(list.length);
}

/**
 * The same bound over a run: each window's own `checkpointSlh` list, read as
 * the layer reads the window's other lists. This pass reads each window, so
 * the window count is bounded first. Only lengths are read.
 */
function boundWindowSlhLists(input: unknown, bounds: HybridWindowsBounds): void {
  const windowList = listBeforeWalk(ownDataBeforeWalk(input, "windows"));
  if (windowList === undefined) return;
  bounds.windows(windowList.length);
  for (let index = 0; index < windowList.length; index += 1) {
    const list = listBeforeWalk(ownDataBeforeWalk(ownData(windowList, String(index)), "checkpointSlh"));
    if (list !== undefined) bounds.checkpointSlh(list.length);
  }
}

/**
 * A `checkpointSlh` member after the walk: no object when it is absent, each
 * index as own data when it is a list, and `"not-array"` for any other value,
 * `null` included.
 */
function slhItemsOf(value: unknown): unknown[] | "not-array" {
  if (value === undefined) return [];
  return Array.isArray(value) ? ownItems(value) : "not-array";
}

/** The `slhCoseHex` of each SLH-DSA object that is an object, for the hex budget. */
function slhRecordHex(objects: readonly unknown[], out: unknown[]): void {
  for (const object of objects) {
    if (isRecord(object)) out.push(ownData(object, "slhCoseHex"));
  }
}

/** Erasure records are charged on the same hex budget as the other evidence. An empty list is nothing. */
function erasureChargeItems(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.length === 0 ? [] : ownItems(value);
  return [value];
}

/** The same object with one member replaced or removed, keeping its prototype and other members. */
function withMember(rec: Record<string, unknown>, key: string, value: unknown, keep: boolean): Record<string, unknown> {
  const out = Object.create(Object.getPrototypeOf(rec)) as Record<string, unknown>;
  const descs = Object.getOwnPropertyDescriptors(rec);
  delete (descs as Record<string, PropertyDescriptor>)[key];
  Object.defineProperties(out, descs);
  if (keep) {
    Object.defineProperty(out, key, { value, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** The record without its body, an inherited `checkpoint` shadowed by own undefined data. */
function stripBody(rec: Record<string, unknown>): Record<string, unknown> {
  return withMember(rec, "checkpoint", undefined, true);
}

/**
 * A refusal of the hybrid layer or of a record verifier as an audit finding,
 * with the `id` of the record. Five codes are finding codes and stay. The
 * other three are not: `classic-signature-bad` (both halves verified under
 * the pair, and the classic record fails its 0.23.0 check under the pair's
 * Ed25519 key), `hybrid-policy-invalid` and `hybrid-pin-invalid` become
 * `pq-suite-mismatch`. The detail stays as the verifier gave it, so the
 * cause is still named. No finding code is added.
 */
export function hybridFindingOf(verdict: Exclude<HybridVerifyResult, { ok: true }>, id: string): HybridFinding {
  switch (verdict.code) {
    case "pq-signature-missing":
    case "pq-signature-bad":
    case "pq-suite-mismatch":
    case "pq-unsupported-runtime":
    case "issuer-key-mismatch":
      return { code: verdict.code, id, detail: verdict.detail };
    case "classic-signature-bad":
    case "hybrid-policy-invalid":
    case "hybrid-pin-invalid":
      return { code: "pq-suite-mismatch", id, detail: verdict.detail };
  }
}

/** The members a countersignature adds to a receipt's classic object. */
const COUNTERSIGNATURE_MEMBERS = ["counterCoseHex", "counterPqCoseHex", "payeePublicKeyPem"] as const;

/**
 * The object that carries a receipt's countersignature, as `verifyHybridCounterSignature`
 * takes it: the classic object of a wrapper, or the receipt itself.
 */
function countersignedObjectOf(evidence: unknown): unknown {
  if (!isRecord(evidence)) return undefined;
  const inner = ownData(evidence, "receipt");
  return isRecord(inner) ? inner : evidence;
}

/** The same object without the named members, keeping its prototype and its other members. */
function withoutMembers(rec: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> {
  const out = Object.create(Object.getPrototypeOf(rec)) as Record<string, unknown>;
  const descs = Object.getOwnPropertyDescriptors(rec) as Record<string, PropertyDescriptor>;
  for (const key of keys) delete descs[key];
  Object.defineProperties(out, descs);
  return out;
}

/** An own data member, set without running an inherited setter. */
function defineOwn(rec: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(rec, key, { value, writable: true, enumerable: true, configurable: true });
}

/**
 * The extract members under the pair of their type, each as presented. An
 * accepted extract stays in the classic copy, which the classic stage then
 * reads as at 0.23.0. A refused extract is removed from the copy, so the
 * classic stage does not read it, and its refusal, named by the member, is
 * the finding. `extract`, `previousExtract` and `nextExtract` each go through
 * this check, in that order.
 */
export function verifyHybridExtracts(
  classic: Record<string, unknown>,
  kind: "rail" | "effect",
  pair: HybridPolicy,
  findings: HybridFinding[],
  run?: HybridRun,
): void {
  for (const key of EXTRACT_KEYS) {
    if (!presentsMember(classic, key)) continue;
    if (judgeRecord(kind, ownData(classic, key), pair, key, findings, run)) continue;
    delete classic[key];
  }
}

/** One record under its pair, once per run. A refusal, named `id`, is pushed to `findings`. */
function judgeRecord(
  kind: HybridRecordKind,
  record: unknown,
  pair: HybridPolicy,
  id: string,
  findings: HybridFinding[],
  run?: HybridRun,
): boolean {
  const verdict = verifyHybridRecord(kind, record, pair, run);
  if (verdict.ok) return true;
  findings.push(hybridFindingOf(verdict, id));
  return false;
}

/**
 * The type of the extracts of an audit. The classic audit reads every extract
 * as an effect extract under the decision profile and as a rail extract
 * otherwise, so the extracts here follow `records.effect` under the decision
 * profile, which `auditHybrid` and `auditWindowsHybrid` take, and `records.rail`
 * otherwise.
 */
type ExtractKind = "rail" | "effect";

/**
 * The classic COSE octets of one checkpoint envelope, decoded from the hex
 * already read: at most one issuer envelope, then `strictHexBytes`, which
 * refuses upper case, an odd length and a suffix it cannot read. Null otherwise.
 */
function octetsOfHex(hex: unknown): Buffer | null {
  if (typeof hex !== "string" || hex.length === 0 || hex.length > ENVELOPE_HEX_MAX) return null;
  return strictHexBytes(hex);
}

/** The same octets: the lengths first, then every octet. */
function sameOctets(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return false;
  }
  return true;
}

function isWrapperShape(body: Record<string, unknown>): boolean {
  return Object.hasOwn(body, "hybrid") || Object.hasOwn(body, "pqCoseHex") || isRecord(ownData(body, "checkpoint"));
}

/**
 * Sum the issuer hex envelopes, classic and PQ, and stop before any decode
 * once the budget is crossed. Witness COSE is not an issuer envelope.
 */
export function chargeHexBudget(objects: unknown[], recordHex: unknown[], hex: { charged: number }): void {
  const add = (value: unknown): void => {
    if (typeof value !== "string") return;
    hex.charged += value.length;
    if (hex.charged > HYBRID_AUDIT_HEX_BUDGET) throwHybridTooLarge(hex.charged);
  };
  for (const evidence of objects) {
    if (!isRecord(evidence)) continue;
    add(ownData(evidence, "coseHex"));
    add(ownData(evidence, "pqCoseHex"));
    for (const key of ["receipt", "checkpoint"]) {
      const nested = ownData(evidence, key);
      if (isRecord(nested)) add(ownData(nested, "coseHex"));
    }
  }
  for (const value of recordHex) add(value);
}

/** The pre-evidence state both hybrid paths share, after today's refusals. */
export type HybridLayerPreEvidence = {
  ok: true;
  decision: boolean;
  source: Record<string, unknown>;
  classic: Record<string, unknown>;
  receipts: unknown[];
  checkpoints: unknown[];
  inclusions: unknown[] | "absent" | "not-array";
  receiptItems: unknown[];
  checkpointItems: unknown[];
  inclusionItems: unknown[];
  inclusionBodies: unknown[];
  anchor: unknown;
  slh: boolean;
  slhItems: unknown[];
  anchorSlh: unknown;
  extractKind: ExtractKind;
  records: HybridRecordPairs | undefined;
  run: HybridRun;
  policy: HybridPolicy;
  empty: boolean;
  presentedRecords: unknown;
};

/**
 * The thin hybrid layer. It reads the caller's input once, applies the classic
 * count caps and the hybrid hex budget before anything is decoded, judges only
 * the post-quantum half of each object, and returns the classic audit input:
 * the caller's other members as read, the classic object of every accepted
 * wrapper by reference, the refused ones left out, and the policy's Ed25519
 * keys as the issuer pin. The classic audit then decides everything classic.
 *
 * `records` is given by `auditHybrid` only, already read. With it, an input
 * that names `records` is refused before anything else, an own `profile`
 * that is the exported `DECISION_PROFILE` object itself is set aside before
 * the plain-data check and selects the decision records and effect extracts
 * (see `auditHybrid`), a `profile` only `Object.prototype` holds is refused,
 * the hex of the
 * record types is charged to the same budget, and under `strict` a presented
 * record type without its pair refuses the audit before any verification and
 * before the refusal of empty evidence. Then each record type whose pair is
 * given is verified under it, as presented: the payee countersignature of
 * every receipt that presents one, the witness envelope of every inclusion
 * receipt, each extract member, and the manifest. Under `records.holder`,
 * which `strict` implies, every blinded presentation the issuer's pair
 * accepted is verified under that pair with the audience of the input's
 * `presentationAudience`. A refused record does not reach the classic stage,
 * and its refusal, named by the record's original index or member, is the
 * finding:
 *
 * - a refused holder presentation is left out of the classic receipts
 *   (`receipts[<i>].holder`);
 * - a receipt whose countersignature is refused stays, without the
 *   countersignature members, so the classic stage reads it as a receipt
 *   without a countersignature (`receipts[<i>].counter`);
 * - a refused inclusion receipt is left out of the classic list
 *   (`inclusionReceipts[<i>]`); every other finding keeps the index of the
 *   caller's list;
 * - a refused extract member is left out of the classic input (`extract`,
 *   `previousExtract`, `nextExtract`);
 * - a refused manifest is left out of the classic input (`manifest`); an
 *   accepted one is replaced by its classic half, which the classic stage
 *   checks under `manifestTrust`.
 *
 * `run` is shared by the inputs of one run (see `HybridRun`); a single audit
 * leaves it out. `carriedAnchor` is the classic half of a checkpoint the run
 * already accepted: an input without an anchor of its own receives it as its
 * anchor, and it is not verified again.
 *
 * Under a policy with `checkpointSlh`, and only then, the input's
 * `checkpointSlh` and `anchorCheckpointSlh` are read, as own data of the
 * copy of the caller's members, by `audit(input, policy)` and `auditHybrid`
 * alike: the list's length is checked with `checkpointSlhBound` before the
 * plain-data walk inspects any element, a value other than an absent member
 * or a list is refused as `checkpoints` is, by its name, and each
 * `slhCoseHex` is charged to the hex budget with the other evidence. The
 * objects are judged after the checkpoints, and the anchor's object after
 * the anchor, by `judgeSlhObjects`: a failing object is a finding on its own
 * name and leaves its checkpoint accepted; under a policy that requires the
 * signature, a checkpoint or anchor without an accepted object is also
 * `slh-absent` and is not handed to the classic audit, and an inclusion body
 * is kept only when its classic octets are those of a checkpoint accepted
 * with its object.
 */
export function prepareHybridLayer(
  input: unknown,
  policy: HybridPolicy,
  assertBounds: (input: AuditInput) => void,
  records?: HybridRecordPairs,
  run: HybridRun = createHybridRun(),
  carriedAnchor?: Record<string, unknown>,
  checkpointSlhBound?: (count: number) => void,
): HybridLayer {
  const pre = prepareHybridLayerPreEvidence(input, policy, assertBounds, records, run, checkpointSlhBound);
  if (!pre.ok) return pre;
  return finishHybridLayer(pre, carriedAnchor);
}

/**
 * Today's refusals before evidence, in today's order. `extraBeforeWalk` runs
 * in the same place as the SLH-DSA list bound, before the plain-data walk.
 */
export function prepareHybridLayerPreEvidence(
  input: unknown,
  policy: HybridPolicy,
  assertBounds: (input: AuditInput) => void,
  records?: HybridRecordPairs,
  run: HybridRun = createHybridRun(),
  checkpointSlhBound?: (count: number) => void,
  extraBeforeWalk?: () => void,
): HybridLayerPreEvidence | { ok: false; finding: Malformed } {
  const slh = policyHasCheckpointSlh(policy);
  if (slh && checkpointSlhBound === undefined) throw new Error("prepareHybridLayer: no bound for checkpointSlh");
  const beforeWalk =
    slh || extraBeforeWalk !== undefined
      ? () => {
          if (slh) boundInputSlhList(input, checkpointSlhBound!);
          extraBeforeWalk?.();
        }
      : undefined;
  const checked = checkLayerInput(input, records, beforeWalk);
  if (!checked.ok) return checked;
  const { decision } = checked;
  const source = checked.input;
  const extractKind: ExtractKind = decision ? "effect" : "rail";
  const receipts = memberList(source, "receipts");
  if (!Array.isArray(receipts)) return malformed("receipts", "not-array");
  const checkpoints = memberList(source, "checkpoints");
  if (!Array.isArray(checkpoints)) return malformed("checkpoints", "not-array");
  // A witness list that is not a list carries no evidence: the classic audit
  // receives it as presented and answers as it does without a policy.
  const inclusions = memberList(source, "inclusionReceipts");
  // The classic audit uses an anchor only when the member is truthy.
  const anchorValue = source.anchorCheckpoint;
  const anchor = anchorValue ? anchorValue : undefined;

  const classic = copyMembers(source, decision, EVIDENCE_KEYS);

  // The pair is the second argument. A policy field on the copy is not a way
  // to name a different one. A field the copy lacks was not presented.
  if (Object.hasOwn(classic, "erasurePolicy")) return malformed("erasurePolicy", "erasure-policy-not-input");

  // Under a policy with `checkpointSlh`, its members of the copy: the list is
  // absent or a list, already bounded before the walk.
  const slhItems = slh ? slhItemsOf(ownField(classic, "checkpointSlh")) : [];
  if (slhItems === "not-array") return malformed("checkpointSlh", "not-array");
  const anchorSlh = slh ? ownField(classic, "anchorCheckpointSlh") : undefined;
  const slhHex: unknown[] = [];
  if (slh) slhRecordHex([...slhItems, anchorSlh], slhHex);

  // Counts before anything is decoded, hashed or verified.
  assertBounds({
    ...classic,
    receipts,
    checkpoints,
    ...(Array.isArray(inclusions) ? { inclusionReceipts: inclusions } : {}),
  } as unknown as AuditInput);

  const receiptItems = ownItems(receipts);
  const checkpointItems = ownItems(checkpoints);
  const inclusionItems = Array.isArray(inclusions) ? ownItems(inclusions) : [];
  const inclusionBodies = inclusionBodiesOf(inclusionItems);

  const empty =
    receiptItems.length === 0 && checkpointItems.length === 0 && anchor === undefined && !carriesBody(inclusionBodies);
  // Under `strict`, a record type presented without its pair is named first:
  // that check follows the hex budget below, and empty evidence is refused
  // after it. Without `strict` the refusal stays here, as at 0.23.0.
  const strict = records !== undefined && records.strict;
  const refuseEmpty = empty && run.emptyEvidence === "refuse";
  if (refuseEmpty && !strict) return malformed("input", "hybrid-evidence-empty");

  const presentedRecords = presentCopyErasureRecords(classic);
  // A HybridPolicy is a class. It stays off the caller's object, which the
  // plain-data walk already accepted, and is attached here for the classic
  // review of erasure records. defineProperty does not run an inherited setter.
  const recordsPresent =
    presentedRecords !== undefined && !(Array.isArray(presentedRecords) && presentedRecords.length === 0);
  if (recordsPresent) {
    Object.defineProperty(classic, "erasurePolicy", {
      value: policy,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  chargeHexBudget(
    [...receiptItems, ...checkpointItems, anchor, ...inclusionBodies, ...erasureChargeItems(presentedRecords)],
    [...(records === undefined ? [] : recordHexValues(receiptItems, inclusionItems, classic)), ...slhHex],
    run.hex,
  );

  if (strict && records !== undefined) {
    // Each record is presented by its own member, read on the values the
    // classic audit receives: the copy of the caller's other members and the
    // receipt items. Each index of the witness list is an inclusion receipt.
    const unpaired = strictUnpaired(records, extractKind, {
      extract: EXTRACT_KEYS.some((key) => presentsMember(classic, key)),
      manifest: presentsMember(classic, "manifest"),
      witness: inclusions === "not-array" || inclusionItems.length > 0,
      countersignature: receiptItems.some(isCountersigned),
    });
    if (unpaired !== undefined) return malformed(`records.${unpaired}`, "strict-unpaired");
    if (refuseEmpty) return malformed("input", "hybrid-evidence-empty");
  }

  return {
    ok: true,
    decision,
    source,
    classic,
    receipts,
    checkpoints,
    inclusions,
    receiptItems,
    checkpointItems,
    inclusionItems,
    inclusionBodies,
    anchor,
    slh,
    slhItems,
    anchorSlh,
    extractKind,
    records,
    run,
    policy,
    empty,
    presentedRecords,
  };
}

function finishHybridLayer(pre: HybridLayerPreEvidence, carriedAnchor?: Record<string, unknown>): HybridLayer {
  const { decision, source, classic, inclusions, receiptItems, checkpointItems, inclusionItems, inclusionBodies, anchor, slh, slhItems, anchorSlh, extractKind, records, run, policy, empty } = pre;
  // Under `records.holder` (or `strict`), the audience is the copy's own
  // `presentationAudience`, read once here: the classic audit receives the
  // same value from the same copy.
  const holder = records !== undefined && records.holder;
  const verdicts = startVerdicts(policy, records, run, decision, holder ? ownData(classic, "presentationAudience") : undefined);
  const findings: HybridFinding[] = [];
  const judgedReceipts = judgeReceipts(verdicts, receiptItems, findings);
  const acceptedCheckpoints: AcceptedCheckpoint[] = [];
  let classicCheckpoints = judgeCheckpoints(verdicts, checkpointItems, findings, undefined, slh ? acceptedCheckpoints : undefined);
  // Under a policy with `checkpointSlh`, phase (b) of "The audit" in the
  // SLH-DSA checkpoint design: the objects of `checkpointSlh` after the
  // checkpoints, and the anchor's object after the anchor. A checkpoint
  // refused as `slh-absent` is not handed to the classic audit.
  const slhAccepted = new Set<string>();
  if (slh) {
    const judged = judgeSlhObjects(verdicts, slhItems, acceptedCheckpoints, SLH_IDS, findings);
    classicCheckpoints = keptOnly(classicCheckpoints, judged.keep);
    for (const digest of judged.withObject) slhAccepted.add(digest);
  }

  if (anchor !== undefined) {
    const judgedAnchor = judgeAnchor(verdicts, anchor, findings);
    const kept = !slh || judgeAnchorSlh(verdicts, anchorSlh, judgedAnchor.classicCoseBytes, findings, slhAccepted);
    if (judgedAnchor.inner && kept) classic.anchorCheckpoint = judgedAnchor.inner;
  } else if (slh) {
    judgeAnchorSlh(verdicts, anchorSlh, undefined, findings, slhAccepted);
  }
  if (anchor === undefined && carriedAnchor !== undefined) {
    // Accepted earlier in the run: it already has the hybrid assurance, and as
    // a classic object it would be refused here as legacy-object.
    defineOwn(classic, "anchorCheckpoint", carriedAnchor);
    rememberCheckpoint(verdicts, carriedAnchor);
  }

  if (Array.isArray(inclusions)) {
    const judged = judgeInclusions(
      verdicts,
      inclusionItems,
      inclusionBodies,
      findings,
      undefined,
      policyRequiresCheckpointSlh(policy) ? slhAccepted : undefined,
    );
    if (judged.refused) defineOwn(classic, "inclusionReceipts", judged.list);
    else classic.inclusionReceipts = judged.list;
  }

  const extractPair = records?.[extractKind];
  if (extractPair !== undefined) verifyHybridExtracts(classic, extractKind, extractPair, findings, run);

  judgeManifest(verdicts, classic, findings);

  if (inclusions === "not-array") classic.inclusionReceipts = source.inclusionReceipts;
  classic.receipts = judgedReceipts.classic;
  classic.checkpoints = classicCheckpoints;
  classic.issuerTrust = { publicKeyPem: policy.classicIssuerKeys() };

  return {
    ok: true,
    classic: classic as unknown as AuditInput,
    findings,
    submittedReceipts: judgedReceipts.submitted,
    empty,
  };
}

/** Today's hybrid layer from a pre-evidence state, for a run that is not SHA-512. */
export function finishHybridLayerToday(pre: HybridLayerPreEvidence): HybridLayer {
  return finishHybridLayer(pre);
}

/**
 * The input checks that one layer call and one run over windows share, in
 * A4's order, up to the evidence lists: `records` carried by the input, the
 * decision profile set aside, the plain-data walk over the whole input, then
 * `issuerTrust` and `profile`. One walk over a run counts every window.
 * `beforeWalk` runs right before the walk. It bounds `checkpointSlh` under a
 * policy with that member, and `anchorRecords` in the SHA-512 stage.
 */
function checkLayerInput(
  input: unknown,
  records: HybridRecordPairs | undefined,
  beforeWalk?: () => void,
): { ok: false; finding: Malformed } | { ok: true; input: Record<string, unknown>; decision: boolean } {
  // The pairs are the third argument. Any value under that name on the input,
  // own or inherited, is refused, whether or not it is data.
  if (records !== undefined && carriesRecordPairs(input)) return malformed("records", "record-pairs-not-input");
  // The decision profile joins through `auditHybrid` and `auditWindowsHybrid`.
  // The own member is read once, here: the exported object holds functions, so
  // it is set aside before the plain-data check of the rest. Any other value,
  // and any value on `audit(input, policy)`, keeps the 0.23.0 order below.
  const decision = records !== undefined && setsDecisionProfile(input);
  // Under a policy with `checkpointSlh`, its lists are bounded before the walk
  // inspects any element, and so is `anchorRecords` in the SHA-512 stage.
  // Without either this is not given.
  if (beforeWalk !== undefined) beforeWalk();
  // Data first: after this check nothing the audit reads can run caller code.
  if (!isPlainData(input, decision ? "profile" : undefined)) return malformed("input", "not-data");
  if (!isRecord(input)) throw new TypeError("hybrid audit input is not an object");
  if (presentOnChain(input, "issuerTrust")) return malformed("issuerTrust", "hybrid-issuer-trust");
  if (!decision && presentOnChain(input, "profile")) return malformed("profile", "hybrid-profile");
  // The classic stage reads `profile` on the copy below, a plain object that
  // inherits from `Object.prototype`. A profile only that prototype holds is
  // one this layer does not see, so the two stages would audit the input
  // under two profiles: `auditHybrid` refuses it before any evidence.
  if (records !== undefined && !decision && Object.hasOwn(Object.prototype, "profile")) {
    return malformed("input", "hybrid-profile");
  }
  return { ok: true, input, decision };
}

/**
 * The one read of the caller's other members, as a spread would read them.
 * The classic audit receives these values, not the caller's object. The
 * members in `skip` are read on their own as evidence and not again here.
 */
function copyMembers(source: Record<string, unknown>, decision: boolean, skip: ReadonlySet<string>): Record<string, unknown> {
  const classic: Record<string, unknown> = {};
  for (const key of Object.keys(source)) {
    if (skip.has(key)) continue;
    Object.defineProperty(classic, key, {
      // The decision profile was read once above and is not read again.
      value: decision && key === "profile" ? DECISION_PROFILE : source[key],
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  return classic;
}

/**
 * Each attached body, read once, the way the classic witness check reads it,
 * an inherited or computed member included. What is judged is what the
 * classic audit receives: the record is rebuilt with that value as data
 * whenever the caller's member is not already own data.
 */
function inclusionBodiesOf(inclusionItems: unknown[]): unknown[] {
  return inclusionItems.map((rec) => (isRecord(rec) ? rec.checkpoint : undefined));
}

/** Whether an attached body is evidence: the empty-evidence rule counts an object body. */
function carriesBody(inclusionBodies: unknown[]): boolean {
  return !inclusionBodies.every((body) => !isRecord(body));
}

/** The copy's `erasureRecords`, length once, then own data. The charge and the classic review both see this list. */
function presentCopyErasureRecords(classic: Record<string, unknown>): unknown {
  const presentedRecords = presentErasureRecords(ownField(classic, "erasureRecords"));
  if (presentedRecords !== undefined) {
    Object.defineProperty(classic, "erasureRecords", {
      value: presentedRecords,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  return presentedRecords;
}

/**
 * What the verdict steps of one layer call, or of one run over windows,
 * share: the policy, the pairs, the run's caches, the profile, the holder's
 * audience, and the checkpoints accepted so far, each by the SHA-256 of its
 * classic COSE octets. What is kept is the hex value read, already charged to
 * the hex budget, so nothing is copied or held beyond it; its octets are
 * decoded again only to be compared. The digest only finds the candidates in
 * one lookup instead of a scan; equal octets decide.
 */
export type Verdicts = {
  readonly policy: HybridPolicy;
  readonly records: HybridRecordPairs | undefined;
  readonly run: HybridRun;
  readonly decision: boolean;
  /** Under `records.holder`, which `strict` implies, every holder presentation the issuer's pair accepted is verified. */
  readonly holder: boolean;
  /** A value that is absent or not a text is refused by the holder verifier as `kbt-aud`, as an empty one is. */
  readonly audience: string;
  /**
   * One holder verdict per presentation object, for a windows run. The run has
   * one audience, so the verdict does not cross audiences or runs. Absent for
   * one layer call: `auditHybrid` verifies every accepted presentation again.
   */
  readonly holderByPresentation?: Map<object, HybridVerifyResult>;
  readonly accepted: Map<string, string[]>;
};

export function startVerdicts(
  policy: HybridPolicy,
  records: HybridRecordPairs | undefined,
  run: HybridRun,
  decision: boolean,
  audienceValue: unknown,
  holderByPresentation?: Map<object, HybridVerifyResult>,
): Verdicts {
  return {
    policy,
    records,
    run,
    decision,
    holder: records !== undefined && records.holder,
    audience: typeof audienceValue === "string" ? audienceValue : "",
    ...(holderByPresentation !== undefined ? { holderByPresentation } : {}),
    accepted: new Map(),
  };
}

/**
 * The holder verdict of one presentation. A windows run keeps it for that
 * object; a second window that presents the same object does not verify it
 * again. One layer call passes no map and verifies every time.
 */
function holderVerdict(v: Verdicts, evidence: unknown): HybridVerifyResult {
  const cache = v.holderByPresentation;
  if (cache !== undefined && evidence !== null && typeof evidence === "object") {
    const known = cache.get(evidence);
    if (known !== undefined) return known;
    const verdict = verifyHybridHolderPresentation(evidence, v.policy, v.audience);
    cache.set(evidence, verdict);
    return verdict;
  }
  return verifyHybridHolderPresentation(evidence, v.policy, v.audience);
}

/**
 * The PQ half of one receipt or checkpoint under the policy's pairs, once per
 * run. Under the decision profile every receipt is a decision record, under
 * the receipt pairs of the policy, which pin the decider.
 */
function takeEvidence(
  v: Verdicts,
  evidence: unknown,
  role: Role,
  id: string,
  findings: HybridFinding[],
): Record<string, unknown> | undefined {
  return takeVerified(v, evidence, role, id, findings)?.inner;
}

/** `takeEvidence`, with the classic octets that the PQ half's one read of `coseHex` verified. */
function takeVerified(
  v: Verdicts,
  evidence: unknown,
  role: Role,
  id: string,
  findings: HybridFinding[],
): { inner: Record<string, unknown>; classicCoseBytes: Uint8Array } | undefined {
  const expectedContentType =
    role === "checkpoint"
      ? CTY_CHECKPOINT
      : v.decision
        ? CTY_DECISION_RECORD
        : isBlindedHybridClassic(evidence)
          ? CTY_BLINDED_RECEIPT
          : CTY_RECEIPT;
  const verdict = verifyPqHalf(evidence, v.policy, role, expectedContentType, v.run.pqVerdicts);
  if (!verdict.ok) {
    findings.push(hybridFindingOf(verdict, id));
    return undefined;
  }
  // isPlainData already refused accessors and proxies. The classic audit
  // receives this object by reference, including an own "__proto__" member.
  return { inner: verdict.inner, classicCoseBytes: verdict.classicOctets };
}

/** The classic COSE hex read once, and remembered when those octets decode. */
function rememberCheckpoint(v: Verdicts, inner: Record<string, unknown>): string | undefined {
  const hex = ownData(inner, "coseHex");
  if (typeof hex !== "string") return undefined;
  const octets = octetsOfHex(hex);
  if (octets === null) return hex;
  const digest = sha256Hex(octets);
  const known = v.accepted.get(digest);
  if (known === undefined) v.accepted.set(digest, [hex]);
  else known.push(hex);
  return hex;
}

function isVerifiedCheckpoint(v: Verdicts, octets: Buffer | null): boolean {
  if (octets === null) return false;
  const known = v.accepted.get(sha256Hex(octets));
  if (known === undefined) return false;
  return known.some((hex) => {
    const verified = octetsOfHex(hex);
    return verified !== null && sameOctets(verified, octets);
  });
}

type ReceiptVerdicts = {
  /** The accepted classic receipts, a refused countersignature stripped. */
  classic: unknown[];
  /** The receipts presented as objects, refused ones included. */
  submitted: number;
  /**
   * Under `records.holder`, the index of each holder presentation whose
   * issuer pair accepted it, whatever the holder's own verdict.
   */
  presentations: number[];
};

function judgeReceipts(v: Verdicts, receiptItems: unknown[], findings: HybridFinding[]): ReceiptVerdicts {
  const classic: unknown[] = [];
  const presentations: number[] = [];
  let submitted = 0;
  const payee = v.records?.payee;
  receiptItems.forEach((evidence, index) => {
    if (isRecord(evidence)) submitted += 1;
    let inner = takeEvidence(v, evidence, "receipt", `receipts[${index}]`, findings);
    // Under `records.holder`, every blinded presentation the issuer's pair
    // accepted is verified with the holder's pair it names, under the same
    // issuer pair and the audience. A refused one does not reach the classic
    // stage. A presentation the issuer's pair refused is already out, and the
    // holder verifier would only repeat that refusal. A windows run keeps the
    // verdict for the presentation object; one layer call does not.
    if (v.holder && inner !== undefined && isBlindedHybridClassic(evidence)) {
      presentations.push(index);
      const verdict = holderVerdict(v, evidence);
      if (!verdict.ok) {
        findings.push(hybridFindingOf(verdict, `receipts[${index}].holder`));
        inner = undefined;
      }
    }
    // Under `records.payee`, every receipt that presents a countersignature
    // on its classic object has it verified under the payee's pair. A refused
    // countersignature is absent at the classic stage, which therefore does
    // not verify it; the receipt itself stays when its own pair accepted it.
    const countersigned = payee === undefined ? undefined : countersignedObjectOf(evidence);
    if (payee !== undefined && isRecord(countersigned) && presentsMember(countersigned, "counterCoseHex")) {
      const verdict = verifyHybridRecord("payee", countersigned, payee, v.run);
      if (!verdict.ok) {
        findings.push(hybridFindingOf(verdict, `receipts[${index}].counter`));
        if (inner) inner = withoutMembers(inner, COUNTERSIGNATURE_MEMBERS);
      }
    }
    if (inner) classic.push(inner);
  });
  return { classic, submitted, presentations };
}

/** An accepted checkpoint as the SLH-DSA step sees it: its index in the presented list and its verified classic octets. */
export type AcceptedCheckpoint = { readonly index: number; readonly classicCoseBytes: Uint8Array };

/**
 * The PQ half of each checkpoint. `accepted`, given only under a policy with
 * `checkpointSlh`, receives one entry per accepted checkpoint, in the order
 * of the returned list, with the octets the PQ half verified.
 */
function judgeCheckpoints(
  v: Verdicts,
  checkpointItems: unknown[],
  findings: HybridFinding[],
  hexes?: string[],
  accepted?: AcceptedCheckpoint[],
): unknown[] {
  const classic: unknown[] = [];
  checkpointItems.forEach((evidence, index) => {
    const verified = takeVerified(v, evidence, "checkpoint", `checkpoints[${index}]`, findings);
    if (!verified) return;
    const { inner } = verified;
    classic.push(inner);
    const hex = rememberCheckpoint(v, inner);
    if (hexes) hexes.push(hex ?? "");
    if (accepted) accepted.push({ index, classicCoseBytes: verified.classicCoseBytes });
  });
  return classic;
}

function judgeAnchor(
  v: Verdicts,
  anchor: unknown,
  findings: HybridFinding[],
): { inner: Record<string, unknown> | undefined; hex: string | undefined; classicCoseBytes: Uint8Array | undefined } {
  const verified = takeVerified(v, anchor, "checkpoint", "anchor", findings);
  const inner = verified?.inner;
  const hex = inner ? rememberCheckpoint(v, inner) : undefined;
  return { inner, hex, classicCoseBytes: verified?.classicCoseBytes };
}

function sha384Hex(bytes: Uint8Array): string {
  return createHash("sha384").update(bytes).digest("hex");
}

/** The finding for an SLH-DSA detail that the audit itself decides, with the code `SLH_DETAILS` gives it. */
function slhFinding(detail: Extract<SlhDetail, "slh-pair-digest" | "slh-duplicate" | "slh-absent">, id: string): HybridFinding {
  return { code: SLH_DETAILS[detail], id, detail };
}

/** The SLH-DSA step of one list of objects, and which of its accepted checkpoints keep their place. */
type SlhJudged = {
  /** One entry per accepted checkpoint, in order: false when it is refused as `slh-absent`. */
  readonly keep: readonly boolean[];
  /** SHA-384 of the classic octets of each checkpoint accepted with its object, as lowercase hex. */
  readonly withObject: readonly string[];
};

/**
 * Phase (b) steps 1 to 4 of "The audit" in the SLH-DSA checkpoint design, for
 * the objects presented for one window's checkpoints, or for the anchor:
 *
 * 1. S1 to S5 give the digest. The index of the accepted checkpoints by
 *    SHA-384 of their verified classic octets is built once, and only when
 *    objects are presented or the signature is required. An object whose
 *    digest names none of them is `slh-pair-digest`.
 * 2. Objects with different `slhCoseHex` that name one checkpoint are each
 *    `slh-duplicate`, and none of them is verified. Identical strings are one
 *    object.
 * 3. S6 to S9 under the policy's SLH-DSA pins, once per run (`slhVerdicts`).
 * 4. When the signature is required, each accepted checkpoint without an
 *    accepted object is `slh-absent`, in index order, and does not keep its
 *    place.
 *
 * The object findings come in index order j, then the `slh-absent` ones. Each
 * checkpoint here is one the PQ layer accepted; the classic walk still decides
 * it, so an accepted object never makes a checkpoint final on its own.
 */
export function judgeSlhObjects(
  v: Verdicts,
  objects: readonly unknown[],
  accepted: readonly AcceptedCheckpoint[],
  ids: { object: (j: number) => string; checkpoint: (index: number) => string },
  findings: HybridFinding[],
): SlhJudged {
  const required = policyRequiresCheckpointSlh(v.policy);
  if (objects.length === 0 && !required) return { keep: accepted.map(() => true), withObject: [] };
  const digests = accepted.map((checkpoint) => sha384Hex(checkpoint.classicCoseBytes));
  const index = new Map<string, number>();
  digests.forEach((digest, at) => {
    if (!index.has(digest)) index.set(digest, at);
  });
  const objectFindings: Array<HybridFinding | undefined> = new Array(objects.length);
  const named = new Map<string, Array<{ j: number; reading: Extract<CheckpointSlhReading, { ok: true }> }>>();
  objects.forEach((object, j) => {
    const reading = readCheckpointSlh(object, v.policy);
    if (!reading.ok) {
      objectFindings[j] = hybridFindingOf(reading, ids.object(j));
      return;
    }
    const at = reading.pairDigest === undefined ? undefined : index.get(reading.pairDigest);
    const bound = reading.bind(at === undefined ? undefined : accepted[at]!.classicCoseBytes);
    if (!bound.ok || at === undefined) {
      objectFindings[j] = bound.ok
        ? slhFinding("slh-pair-digest", ids.object(j))
        : hybridFindingOf(bound, ids.object(j));
      return;
    }
    const digest = digests[at]!;
    const list = named.get(digest);
    if (list === undefined) named.set(digest, [{ j, reading }]);
    else list.push({ j, reading });
  });
  const withObject = new Set<string>();
  for (const [digest, candidates] of named) {
    const distinct = new Set(candidates.map((candidate) => candidate.reading.slhCoseHex));
    if (distinct.size > 1) {
      for (const { j } of candidates) {
        objectFindings[j] = slhFinding("slh-duplicate", ids.object(j));
      }
      continue;
    }
    const verdict = slhVerdict(v, accepted[index.get(digest)!]!.classicCoseBytes, candidates[0]!.reading);
    if (verdict.ok) {
      withObject.add(digest);
      continue;
    }
    for (const { j } of candidates) objectFindings[j] = hybridFindingOf(verdict, ids.object(j));
  }
  for (const finding of objectFindings) {
    if (finding !== undefined) findings.push(finding);
  }
  const keep = digests.map((digest) => !required || withObject.has(digest));
  keep.forEach((kept, at) => {
    if (!kept) {
      findings.push(slhFinding("slh-absent", ids.checkpoint(accepted[at]!.index)));
    }
  });
  return { keep, withObject: [...withObject] };
}

/**
 * Steps S6 to S9 of one object for the checkpoint with these classic octets,
 * once per run: the verdict is kept under the policy, the classic hex and the
 * object's `slhCoseHex`, as `pqVerdicts` keeps the ML-DSA-87 verdicts.
 */
function slhVerdict(
  v: Verdicts,
  classicCoseBytes: Uint8Array,
  reading: Extract<CheckpointSlhReading, { ok: true }>,
): HybridVerifyResult {
  const key = `${Buffer.from(classicCoseBytes).toString("hex")}\u0000${reading.slhCoseHex}`;
  const known = v.run.slhVerdicts.get(key);
  if (known !== undefined && known.policy === v.policy) return known.verdict;
  const verdict = reading.verify();
  v.run.slhVerdicts.set(key, { policy: v.policy, verdict });
  return verdict;
}

/** The entries of `list` whose `keep` entry is true. */
function keptOnly<T>(list: readonly T[], keep: readonly boolean[]): T[] {
  return list.filter((_, at) => keep[at] === true);
}

/** The ids of the SLH-DSA findings on an input's or a window's own lists. */
export const SLH_IDS = { object: (j: number) => `checkpointSlh[${j}]`, checkpoint: (index: number) => `checkpoints[${index}]` };

/** The ids of the SLH-DSA findings on the anchor and its object. */
export const ANCHOR_SLH_IDS = { object: () => "anchorCheckpointSlh", checkpoint: () => "anchor" };

/**
 * The anchor's object, as a list of one judged against the anchor alone, when
 * the PQ layer accepted it (`classicCoseBytes`), or against no checkpoint. An
 * absent member presents no object. Adds the anchor's digest to `withObject`
 * when its object is accepted, and returns false when the anchor is refused
 * as `slh-absent`.
 */
export function judgeAnchorSlh(
  v: Verdicts,
  anchorSlh: unknown,
  classicCoseBytes: Uint8Array | undefined,
  findings: HybridFinding[],
  withObject: Set<string>,
): boolean {
  const judged = judgeSlhObjects(
    v,
    anchorSlh === undefined ? [] : [anchorSlh],
    classicCoseBytes === undefined ? [] : [{ index: 0, classicCoseBytes }],
    ANCHOR_SLH_IDS,
    findings,
  );
  for (const digest of judged.withObject) withObject.add(digest);
  return judged.keep.every((kept) => kept);
}

/**
 * The inclusion receipts: under `records.witness`, every inclusion receipt
 * carries the witness envelope under the witness's pair, and a refused one is
 * left out of the classic list without its attached body being judged. Each
 * wrapper body is judged under the checkpoint pairs. A classic body is kept
 * as presented when its COSE octets equal those of a checkpoint accepted so
 * far, and stripped with a finding otherwise. Every finding keeps the index
 * of the caller's list.
 */
/** Where an accepted inclusion body came from, so each window can choose its own use. */
export type InclusionOrigin =
  | { readonly kind: "shared" }
  | { readonly kind: "wrapper"; readonly coseHex: string }
  | { readonly kind: "classic"; readonly coseHex: string };

/** The run findings of (b), in the order the report states them. */
export type RunFindingRole = "anchor" | "witness" | "wrapper" | "classic" | "manifest";

const RUN_FINDING_ORDER: Record<RunFindingRole, number> = {
  anchor: 0,
  witness: 1,
  wrapper: 2,
  classic: 3,
  manifest: 4,
};

/** Run findings in the report's order. The layer's own order is unchanged for one audit. */
export function orderRunFindings(findings: readonly HybridFinding[], roles: readonly RunFindingRole[]): HybridFinding[] {
  return findings
    .map((finding, index) => ({ finding, index, role: roles[index] ?? "manifest" }))
    .sort((a, b) => RUN_FINDING_ORDER[a.role] - RUN_FINDING_ORDER[b.role] || a.index - b.index)
    .map((item) => item.finding);
}

/**
 * `slhAccepted`, given only when the policy requires the SLH-DSA signature,
 * holds SHA-384 of the classic octets of each checkpoint the run accepted
 * with its object. A wrapper or classic body that the 0.24.0 rules accept is
 * then kept only when its classic octets are those of such a checkpoint, and
 * is `pq-signature-missing` / `slh-absent` otherwise, stripped.
 */
function judgeInclusions(
  v: Verdicts,
  inclusionItems: unknown[],
  inclusionBodies: unknown[],
  findings: HybridFinding[],
  roles?: RunFindingRole[],
  slhAccepted?: ReadonlySet<string>,
): { list: Array<Record<string, unknown> | undefined>; refused: boolean; origins: InclusionOrigin[] } {
  const entries: Array<Record<string, unknown> | undefined> = new Array(inclusionItems.length);
  const slotOrigins: Array<InclusionOrigin | undefined> = new Array(inclusionItems.length);
  const classicBodies: number[] = [];
  const witness = v.records?.witness;
  const refused = new Set<number>();
  const mark = (role: RunFindingRole): void => {
    if (roles === undefined) return;
    while (roles.length < findings.length) roles.push(role);
  };
  inclusionItems.forEach((rec, index) => {
    if (witness !== undefined) {
      const verdict = verifyHybridRecord("witness", rec, witness, v.run);
      if (!verdict.ok) {
        findings.push(hybridFindingOf(verdict, `inclusionReceipts[${index}]`));
        mark("witness");
        refused.add(index);
        return;
      }
    }
    // A record or body that is not an object carries no checkpoint. The
    // classic audit reads it as it would without a policy.
    const body = inclusionBodies[index];
    if (!isRecord(rec) || !isRecord(body)) {
      entries[index] = rec as Record<string, unknown> | undefined;
      slotOrigins[index] = { kind: "shared" };
      return;
    }
    const id = `inclusionReceipts[${index}].checkpoint`;
    if (!isWrapperShape(body)) {
      classicBodies.push(index);
      return;
    }
    const verified = takeVerified(v, body, "checkpoint", id, findings);
    let inner = verified?.inner;
    if (verified && slhAccepted !== undefined && !slhAccepted.has(sha384Hex(verified.classicCoseBytes))) {
      findings.push(slhFinding("slh-absent", id));
      inner = undefined;
    }
    mark("wrapper");
    if (inner) {
      const hex = rememberCheckpoint(v, inner);
      entries[index] = withMember(rec, "checkpoint", inner, true);
      slotOrigins[index] = { kind: "wrapper", coseHex: hex ?? "" };
    } else {
      entries[index] = stripBody(rec);
      slotOrigins[index] = { kind: "shared" };
    }
  });
  // A classic body whose COSE octets equal those of a checkpoint whose PQ
  // half verified is that checkpoint, and stays as presented. Any other
  // classic body has no PQ half and is not used. Which window uses it is
  // decided later, from the origin kept beside this list.
  for (const index of classicBodies) {
    const rec = inclusionItems[index] as Record<string, unknown>;
    const body = inclusionBodies[index] as Record<string, unknown>;
    const id = `inclusionReceipts[${index}].checkpoint`;
    const hex = ownData(body, "coseHex");
    const octets = typeof hex === "string" ? octetsOfHex(hex) : null;
    if (typeof hex === "string" && isVerifiedCheckpoint(v, octets)) {
      if (slhAccepted !== undefined && !slhAccepted.has(sha384Hex(octets!))) {
        findings.push(slhFinding("slh-absent", id));
        mark("classic");
        entries[index] = stripBody(rec);
        slotOrigins[index] = { kind: "shared" };
        continue;
      }
      entries[index] = rec;
      slotOrigins[index] = { kind: "classic", coseHex: hex };
      continue;
    }
    findings.push(
      typeof hex === "string" && hex.length > ENVELOPE_HEX_MAX
        ? { code: "pq-suite-mismatch", id, detail: "classic-hex-too-long" }
        : { code: "pq-signature-missing", id, detail: "legacy-object" },
    );
    mark("classic");
    entries[index] = stripBody(rec);
    slotOrigins[index] = { kind: "shared" };
  }
  const originsOf = (indexes: number[]): InclusionOrigin[] =>
    indexes.map((index) => slotOrigins[index] ?? { kind: "shared" });
  if (refused.size === 0) {
    return { list: entries, refused: false, origins: originsOf(entries.map((_, index) => index)) };
  }
  const kept: Array<Record<string, unknown> | undefined> = [];
  const keptIndexes: number[] = [];
  for (let index = 0; index < entries.length; index += 1) {
    if (!refused.has(index)) {
      kept.push(entries[index]);
      keptIndexes.push(index);
    }
  }
  return { list: kept, refused: true, origins: originsOf(keptIndexes) };
}

function hexOctetsEqual(left: string, right: string): boolean {
  const a = octetsOfHex(left);
  const b = octetsOfHex(right);
  return a !== null && b !== null && sameOctets(a, b);
}

/**
 * The inclusion list window i uses. A wrapper body is in every window. A
 * classic body stays only when its COSE octets equal a checkpoint in that
 * window's set; otherwise it is stripped, and that strip is not a finding.
 */
export function inclusionBodiesForWindow(
  list: unknown,
  origins: readonly InclusionOrigin[],
  ownHexes: readonly string[],
  anchorHex: string | undefined,
  wrapperHexes: readonly string[],
): unknown {
  if (!Array.isArray(list)) return list;
  const candidates = anchorHex === undefined ? [...ownHexes, ...wrapperHexes] : [...ownHexes, ...wrapperHexes, anchorHex];
  let changed = false;
  const next = list.map((entry, index) => {
    const origin = origins[index];
    if (origin === undefined || origin.kind !== "classic") return entry;
    if (candidates.some((hex) => hexOctetsEqual(origin.coseHex, hex))) return entry;
    changed = true;
    return isRecord(entry) ? stripBody(entry) : entry;
  });
  return changed ? next : list;
}

/**
 * Under `records.manifest`, the presented manifest is verified as presented.
 * The classic stage receives the accepted wrapper's classic half, its
 * `receipt`, and checks it under `manifestTrust` as at 0.23.0: the wrapper
 * itself is not a manifest that key verifies. A refused manifest is left out
 * of the copy, and its refusal, named `manifest`, is the finding.
 */
export function judgeManifest(
  v: Pick<Verdicts, "records" | "run">,
  classic: Record<string, unknown>,
  findings: HybridFinding[],
): void {
  const manifestPair = v.records?.manifest;
  if (manifestPair === undefined || !presentsMember(classic, "manifest")) return;
  const manifest = ownData(classic, "manifest");
  const verdict = verifyHybridRecord("manifest", manifest, manifestPair, v.run);
  if (verdict.ok) {
    // Accepted, it is a wrapper, and its `receipt` is the classic manifest.
    defineOwn(classic, "manifest", ownData(manifest as object, "receipt"));
  } else {
    findings.push(hybridFindingOf(verdict, "manifest"));
    delete classic.manifest;
  }
}

/** One window of a hybrid run. Classic objects are accepted so that a stripped or legacy half is refused by name. */
export type HybridWindowInput = {
  receipts: HybridRecordReceipt[];
  checkpoints: HybridSpendCheckpoint[];
  /** The SLH-DSA signatures presented for this window's `checkpoints`, read as `HybridAuditInput.checkpointSlh` is. */
  checkpointSlh?: CheckpointSlhSignature[];
  extract: HybridPresentedExtract;
};

/** The input of a hybrid run over windows: the members of `HybridRecordsAuditInput` that a run holds once, and its windows. */
export type HybridWindowsInput = Omit<
  HybridRecordsAuditInput,
  "receipts" | "checkpoints" | "checkpointSlh" | "extract" | "previousExtract" | "nextExtract" | "settlements"
> & {
  windows: HybridWindowInput[];
};

/**
 * The count checks of a run over windows. The package entry gives them, as
 * it gives `assertAuditBounds` to one layer call. Each throws `audit-too-large`.
 */
export type HybridWindowsBounds = {
  /** The window count. */
  readonly windows: (count: number) => void;
  /** One window's receipts, then its checkpoints. */
  readonly evidence: (receipts: unknown[], checkpoints: unknown[]) => void;
  /** The rows of one window's extract, whose own `body` is an object. */
  readonly extractRows: (extract: object, decision: boolean) => void;
  /** The run members the classic audit bounds: the inclusion receipts, the time anchors, the extract anchors. */
  readonly members: (copy: Record<string, unknown>, inclusionReceipts: unknown[] | undefined) => void;
  /** The length of one SLH-DSA object list, under a policy with `checkpointSlh`. */
  readonly checkpointSlh: (count: number) => void;
};

/** One window after the hybrid verdicts: what the layer accepted of it, and its own findings. */
export type HybridWindowVerdicts = {
  /** The window's findings, each with the `id` A4 gives it. */
  readonly findings: HybridFinding[];
  /** `R_i`: the accepted classic receipts, a refused countersignature stripped. */
  readonly receipts: unknown[];
  /** `C_i`: the accepted classic checkpoints. */
  readonly checkpoints: unknown[];
  /** The classic COSE hex of each accepted checkpoint, read once, in the same order as `checkpoints`. */
  readonly checkpointHexes: readonly string[];
  /** `E_i`: the extract as presented, when accepted or without its pair; undefined when refused or not presented. */
  readonly extract: unknown;
  /** The receipts the window presented as objects, refused ones included. */
  readonly submittedReceipts: number;
  /** Under `records.holder`, the receipt index of each holder presentation the issuer's pair accepted. */
  readonly presentations: readonly number[];
};

export type HybridWindowsLayer =
  | { ok: false; finding: Malformed }
  | {
      ok: true;
      /**
       * The run copy: the caller's members other than `windows`, the anchor
       * and the inclusion receipts, read once. Its `erasureRecords` is the
       * presented list. Under `records.manifest`, a refused manifest is left
       * out of it, and an accepted one is replaced by its classic half.
       */
      classic: Record<string, unknown>;
      decision: boolean;
      /** The copy's own `presentationAudience`, read once for the run. */
      audience: unknown;
      /** `A`: the classic half of the accepted anchor, or undefined. */
      anchor: Record<string, unknown> | undefined;
      /** The classic COSE hex of `anchor`, read once. Absent when the anchor was refused or not presented. */
      anchorHex: string | undefined;
      /** The Ed25519 keys of the policy, read once. The classic walk pins `issuerTrust` to these. */
      issuerKeys: readonly string[];
      /** The policy this run was given. The erasure review uses this object and does not read the caller again. */
      policy: HybridPolicy;
      /**
       * The inclusion list without the entries the witness pair refused, each
       * wrapper body replaced by its accepted classic half or stripped, and
       * each classic body that matches no checkpoint the run accepted
       * stripped. A value that is not a list is kept as presented.
       */
      inclusionReceipts: unknown;
      /** One origin per entry of `inclusionReceipts` when that value is a list. */
      inclusionOrigins: readonly InclusionOrigin[];
      /** The classic COSE hex of each accepted wrapper body. Every window's set includes these. */
      wrapperHexes: readonly string[];
      /** The run findings, in the order the layer produced them. `findingRoles` names each one. */
      findings: HybridFinding[];
      /** One role per run finding, so the report can state witness refusals before wrapper refusals. */
      findingRoles: readonly RunFindingRole[];
      windows: HybridWindowVerdicts[];
      /** The deferral findings, decided after (b), in the order of the design's table. The run goes on only when it is empty. */
      deferrals: Malformed[];
    };

/** The members of a run input read on their own: the windows and the run's evidence. */
const RUN_EVIDENCE_KEYS: ReadonlySet<string> = new Set(["windows", "anchorCheckpoint", "inclusionReceipts"]);

/** An evidence list as the layer reads it: `"absent"` for undefined or null. */
function listOf(value: unknown): unknown[] | "absent" | "not-array" {
  if (value === undefined || value === null) return "absent";
  return Array.isArray(value) ? value : "not-array";
}

/**
 * A presented extract the run can count: an object whose own `body` is an
 * object. No truthiness test: `null`, `false`, `0` and `""` are presented
 * values and are refused here.
 */
function hasObjectBody(extract: unknown): extract is object {
  if (extract === null || typeof extract !== "object") return false;
  const body = ownData(extract, "body");
  return body !== null && typeof body === "object";
}

/**
 * Phases (a) and (b) of a hybrid run over windows ("The run, step by step"
 * in the design of `auditWindowsHybrid`). Nothing is deferred after (b):
 * the classic walk follows.
 *
 * (a) reads the run once, before anything of any window is decoded, hashed or
 * verified: the input checks of the layer over the whole input (one data
 * walk, so the object bound counts the whole run), `windows` and each
 * window's lists, `erasurePolicy`, the audience, the bounds (the window
 * count, each window's counts and the body of its own extract, then the run
 * members), the empty-evidence rule over the run, the hex budget over the run
 * (each run member once, each window's own records once, a neighbour's
 * extract never again), and `strict` over the run. A window's own `extract`
 * that is absent or `undefined` is not presented; any other value must be an
 * object with an object `body`.
 *
 * Under a policy with `checkpointSlh`, and only then, (a) also reads the
 * SLH-DSA members: right before the walk, the window count and the length of
 * each window's `checkpointSlh` list are bounded, so that `audit-too-large`
 * comes before any element is inspected; with each window's lists, a
 * `checkpointSlh` other than an absent member or a list is refused as
 * `checkpoints` is, by its name; and the hex budget charges each
 * `slhCoseHex` of a window's list with that window, and that of the run's
 * `anchorCheckpointSlh` with the run members.
 *
 * (b) verifies each object once under one shared run, in order: the anchor
 * and, under `checkpointSlh`, its object; each window's receipts,
 * checkpoints, SLH-DSA objects (matched against that window's accepted
 * checkpoints only) and own extract; the inclusion receipts; the manifest. A
 * window is never handed a neighbour's extract. Under a policy that requires
 * the SLH-DSA signature, a checkpoint without an accepted object leaves its
 * window's accepted set, and the anchor without one is not used.
 *
 * The verdicts of (b) are what the walk reads. A holder verdict kept for this
 * run does not replace one of them.
 */
export function prepareHybridWindowsLayer(
  input: unknown,
  policy: HybridPolicy,
  records: HybridRecordPairs,
  bounds: HybridWindowsBounds,
  run: HybridRun = createHybridRun(),
): HybridWindowsLayer {
  // Under a policy with `checkpointSlh`, its lists are bounded before the walk
  // of (a) 3 inspects any element. Without it they are not read.
  const slh = policyHasCheckpointSlh(policy);
  // (a) 3. The run input, in A4's order, once over the whole input.
  const checked = checkLayerInput(input, records, slh ? () => boundWindowSlhLists(input, bounds) : undefined);
  if (!checked.ok) return checked;
  const { decision } = checked;
  const source = checked.input;
  const extractKind: ExtractKind = decision ? "effect" : "rail";
  const windowList = ownData(source, "windows");
  if (!Array.isArray(windowList)) return malformed("windows", "not-array");
  const windows: Array<{ receipts: unknown[]; checkpoints: unknown[]; checkpointSlh: unknown[]; extract: unknown }> = [];
  for (const [index, window] of ownItems(windowList).entries()) {
    const receipts = isRecord(window) ? ownData(window, "receipts") : undefined;
    if (!Array.isArray(receipts)) return malformed(`windows[${index}].receipts`, "not-array");
    const checkpoints = ownData(window as object, "checkpoints");
    if (!Array.isArray(checkpoints)) return malformed(`windows[${index}].checkpoints`, "not-array");
    const checkpointSlh = slh ? slhItemsOf(ownData(window as object, "checkpointSlh")) : [];
    if (checkpointSlh === "not-array") return malformed(`windows[${index}].checkpointSlh`, "not-array");
    windows.push({ receipts, checkpoints, checkpointSlh, extract: ownData(window as object, "extract") });
  }
  const inclusionValue = source.inclusionReceipts;
  const inclusions = listOf(inclusionValue);
  const anchorValue = source.anchorCheckpoint;
  const anchor = anchorValue ? anchorValue : undefined;
  const classic = copyMembers(source, decision, RUN_EVIDENCE_KEYS);
  if (Object.hasOwn(classic, "erasurePolicy")) return malformed("erasurePolicy", "erasure-policy-not-input");

  // (a) 4. The audience, read once for the run.
  const audience = ownData(classic, "presentationAudience");

  // (a) 5. The bounds: the window count, each window in index order, then the run members.
  bounds.windows(windows.length);
  for (const [index, window] of windows.entries()) {
    bounds.evidence(window.receipts, window.checkpoints);
    if (window.extract === undefined) continue;
    if (!hasObjectBody(window.extract)) return malformed(`windows[${index}].extract`, "extract-body-not-object");
    bounds.extractRows(window.extract, decision);
  }
  bounds.members(classic, Array.isArray(inclusions) ? inclusions : undefined);
  const presentedRecords = presentCopyErasureRecords(classic);

  const items = windows.map((window) => ({
    receipts: ownItems(window.receipts),
    checkpoints: ownItems(window.checkpoints),
    checkpointSlh: window.checkpointSlh,
    extract: window.extract,
  }));
  const inclusionItems = Array.isArray(inclusions) ? ownItems(inclusions) : [];
  const inclusionBodies = inclusionBodiesOf(inclusionItems);

  // (a) 6. Empty evidence over the run: no window has a receipt or a
  // checkpoint, and the run has no anchor and no attached inclusion body.
  const empty =
    items.every((window) => window.receipts.length === 0 && window.checkpoints.length === 0) &&
    anchor === undefined &&
    !carriesBody(inclusionBodies);
  if (empty && !records.strict) return malformed("input", "hybrid-evidence-empty");

  // (a) 7. The hex budget over the run: each run member once, then each
  // window's receipts, checkpoints, SLH-DSA objects and own extract, once,
  // with that window. The anchor's SLH-DSA object is a run member.
  const memberHex: unknown[] = [];
  inclusionRecordHex(inclusionItems, memberHex);
  manifestRecordHex(ownData(classic, "manifest"), memberHex);
  const anchorSlh = slh ? ownField(classic, "anchorCheckpointSlh") : undefined;
  if (slh) slhRecordHex([anchorSlh], memberHex);
  chargeHexBudget([anchor, ...inclusionBodies, ...erasureChargeItems(presentedRecords)], memberHex, run.hex);
  for (const window of items) {
    const windowHex: unknown[] = [];
    receiptRecordHex(window.receipts, windowHex);
    slhRecordHex(window.checkpointSlh, windowHex);
    extractRecordHex(window.extract, windowHex);
    chargeHexBudget([...window.receipts, ...window.checkpoints], windowHex, run.hex);
  }

  // (a) 8. `strict` over the run, then the empty-evidence refusal under it.
  if (records.strict) {
    const unpaired = strictUnpaired(records, extractKind, {
      extract: items.some((window) => window.extract !== undefined),
      manifest: presentsMember(classic, "manifest"),
      witness: inclusions === "not-array" || inclusionItems.length > 0,
      countersignature: items.some((window) => window.receipts.some(isCountersigned)),
    });
    if (unpaired !== undefined) return malformed(`records.${unpaired}`, "strict-unpaired");
    if (empty) return malformed("input", "hybrid-evidence-empty");
  }

  // (b) The hybrid verdicts, each object once in the run. The holder map
  // belongs to this run and its one audience.
  const verdicts = startVerdicts(policy, records, run, decision, audience, new Map());
  const findings: HybridFinding[] = [];
  const findingRoles: RunFindingRole[] = [];
  const markRun = (role: RunFindingRole): void => {
    while (findingRoles.length < findings.length) findingRoles.push(role);
  };
  const judgedAnchor = anchor === undefined ? undefined : judgeAnchor(verdicts, anchor, findings);
  // Under a policy with `checkpointSlh`, the anchor's object right after the
  // anchor's own findings, in the anchor's role. Under a required signature,
  // an anchor without an accepted object is refused, and no window uses it.
  const slhAccepted = new Set<string>();
  const anchorKept = !slh || judgeAnchorSlh(verdicts, anchorSlh, judgedAnchor?.classicCoseBytes, findings, slhAccepted);
  markRun("anchor");
  const acceptedAnchor = anchorKept ? judgedAnchor?.inner : undefined;
  const anchorHex = anchorKept ? judgedAnchor?.hex : undefined;
  const extractPair = records[extractKind];
  const windowVerdicts: HybridWindowVerdicts[] = items.map((window) => {
    const own: HybridFinding[] = [];
    const receipts = judgeReceipts(verdicts, window.receipts, own);
    let checkpointHexes: string[] = [];
    const acceptedCheckpoints: AcceptedCheckpoint[] = [];
    let checkpoints = judgeCheckpoints(
      verdicts,
      window.checkpoints,
      own,
      checkpointHexes,
      slh ? acceptedCheckpoints : undefined,
    );
    // Under a policy with `checkpointSlh`, the window's SLH-DSA objects after
    // its checkpoints and before its extract, matched against this window's
    // accepted checkpoints only. A checkpoint refused as `slh-absent` leaves
    // the window's accepted set and its hexes: the classic walk does not
    // receive it, and the next window does not anchor on it.
    if (slh) {
      const judged = judgeSlhObjects(verdicts, window.checkpointSlh, acceptedCheckpoints, SLH_IDS, own);
      checkpoints = keptOnly(checkpoints, judged.keep);
      checkpointHexes = keptOnly(checkpointHexes, judged.keep);
      for (const digest of judged.withObject) slhAccepted.add(digest);
    }
    // Without its pair the extract is taken as presented, as in A4.
    const accepted =
      window.extract !== undefined &&
      (extractPair === undefined || judgeRecord(extractKind, window.extract, extractPair, "extract", own, run));
    return {
      findings: own,
      receipts: receipts.classic,
      checkpoints,
      checkpointHexes,
      extract: accepted ? window.extract : undefined,
      submittedReceipts: receipts.submitted,
      presentations: receipts.presentations,
    };
  });
  const judgedInclusions = Array.isArray(inclusions)
    ? judgeInclusions(
        verdicts,
        inclusionItems,
        inclusionBodies,
        findings,
        findingRoles,
        policyRequiresCheckpointSlh(policy) ? slhAccepted : undefined,
      )
    : undefined;
  const inclusionReceipts = judgedInclusions
    ? judgedInclusions.list
    : inclusions === "not-array"
      ? inclusionValue
      : undefined;
  const inclusionOrigins = judgedInclusions?.origins ?? [];
  const wrapperHexes = inclusionOrigins.flatMap((origin) => (origin.kind === "wrapper" ? [origin.coseHex] : []));
  judgeManifest(verdicts, classic, findings);
  markRun("manifest");
  const issuerKeys = policy.classicIssuerKeys();

  // No deferral remains. A missing extract keeps its gap, and presented erasure
  // records are reviewed once, on the walk.
  const deferrals: Malformed[] = [];

  return {
    ok: true,
    classic,
    decision,
    audience,
      anchor: acceptedAnchor,
      anchorHex,
      issuerKeys,
      policy,
      inclusionReceipts,
      inclusionOrigins,
      wrapperHexes,
      findings,
      findingRoles,
      windows: windowVerdicts,
    deferrals,
  };
}

/** What phases (a) and (b) of a run over windows give. */
export type HybridWindowsPrecheck =
  | {
      /** A refusal of (a) or the safety net: the run ends here. */
      readonly ended: true;
      readonly report: WindowsReport;
    }
  | {
      /** No refusal and no deferral: the run goes on to the classic walk. */
      readonly ended: false;
      readonly layer: Extract<HybridWindowsLayer, { ok: true }>;
    };

type WindowsPrecheck = (input: unknown, policy: unknown, records: unknown) => HybridWindowsPrecheck;
let windowsPrecheck: WindowsPrecheck | undefined;

/** The package entry, which holds the classic bounds and reports, registers the run's phases (a) and (b) here once when it loads. */
export function registerWindowsPrecheck(run: WindowsPrecheck): void {
  if (windowsPrecheck === undefined) windowsPrecheck = run;
}

/**
 * Phases (a) and (b) of the hybrid audit over windows, with the real count
 * checks of the package entry. `policy` and `records`
 * are those of `auditHybrid`, read once for the run. The package entry does
 * not export this function: the classic walk and the run report come later.
 */
export function prepareHybridWindowsRun(
  input: HybridWindowsInput,
  policy: HybridPolicyConfig,
  records: HybridRecordOptions,
): HybridWindowsPrecheck {
  if (windowsPrecheck === undefined) throw new Error("prepareHybridWindowsRun: the audit entry module is not loaded");
  return windowsPrecheck(input, policy, records);
}

type RecordsAudit = (input: unknown, policy: unknown, records: unknown) => AuditReport;
let recordsAudit: RecordsAudit | undefined;

/** The package entry, which holds the classic audit, registers its records audit here once when it loads. */
export function registerRecordsAudit(run: RecordsAudit): void {
  if (recordsAudit === undefined) recordsAudit = run;
}

/** The classic audit core, reached with one identity argument. Registered by the package entry. */
export type Sha512CoreFns = {
  defaultIdentity: object;
  /** Throws when the walk throws. Called inside the caller's throw scope. */
  runCore: (input: AuditInput, identity: object) => AuditReport;
  sameTotals: (a: Record<string, string>, b: Record<string, string>) => boolean;
  refusedReport: (finding: { code: string; id: string; detail: string }) => AuditReport;
  safetyNetReport: () => AuditReport;
  reportGuarantee: (
    warnings: Array<{ code: string; id: string; detail: string; severity?: "fail" | "warn" }>,
    hard: Array<{ code: string; id: string; detail: string; severity?: "fail" | "warn" }>,
  ) => AuditReport["guarantee"];
  withHybridFindings: (
    report: AuditReport,
    pq: HybridFinding[],
    submittedReceipts: number,
    profile: { words: { row: string; record: string }; codes: { rowWithoutRecord: string } },
  ) => AuditReport;
  helpers: {
    recordPrevHash: (record: unknown, pop: unknown, identity: object) => string | null;
    recordDigest: (record: unknown, pop: unknown, identity: object) => string | null;
    recordAttestedByPins: (r: unknown, pins: readonly string[], pop: unknown, identity: object) => boolean;
    chainSegmentStart: (
      cp: unknown,
      checkpoints: readonly unknown[],
      expectedRootPrev: string | null,
      expectedFirstPrevCheckpoint: string | null,
      identity: object,
    ) => string | null | undefined;
    receiptsOnAuthenticatedChain: (
      receipts: readonly unknown[],
      cp: unknown,
      checkpoints: readonly unknown[],
      expectedRootPrev: string | null,
      expectedFirstPrevCheckpoint: string | null,
      pop: unknown,
      identity: object,
    ) => { records: unknown[] | null; reason: string | null };
    checkpointAttestedByPins: (cp: unknown, pins: readonly string[], identity: object) => boolean;
  };
};

let sha512Core: Sha512CoreFns | undefined;

/** The package entry registers the core the SHA-512 identity run calls. */
export function registerSha512Core(fns: Sha512CoreFns): void {
  if (sha512Core === undefined) sha512Core = fns;
}

export function sha512CoreFns(): Sha512CoreFns {
  if (sha512Core === undefined) throw new Error("auditHybridSha512: the audit entry module is not loaded");
  return sha512Core;
}

/**
 * The hybrid audit with record pairs: `audit(input, policy)` plus `records`,
 * read once and checked before any evidence. Each record type whose pair is
 * given is verified under it (the extracts, the manifest, the witness
 * envelopes, the payee countersignatures), and `holder` (or `strict`)
 * verifies every blinded presentation with the audience of
 * `input.presentationAudience`. A spend audit reads every extract as a rail
 * extract, under `records.rail`.
 *
 * `profile` may be the exported `DECISION_PROFILE` object itself, which
 * `audit(input, policy)` refuses. Then the receipts are hybrid decision
 * records under the receipt pairs of `policy`, which pin the decider, the
 * checkpoints are under its checkpoint pairs, a classic decision record is
 * `pq-signature-missing` / `legacy-object`, and the extracts are effect
 * extracts under `records.effect`. Any other `profile` value is refused as
 * in `audit(input, policy)`, and so is a `profile` that only
 * `Object.prototype` holds (`input` / `hybrid-profile`).
 *
 * With `records` empty, the report is the one `audit(input, policy)` gives
 * when all of these hold: the input has no `profile` member, own or
 * inherited, and `Object.prototype` holds none either (here that one is
 * `input` / `hybrid-profile`, and `audit(input, policy)` audits under it);
 * the input has no `records` member (here `record-pairs-not-input`, and
 * `audit(input, policy)` does not read it); and the hex of the record
 * members stays within `HYBRID_AUDIT_HEX_BUDGET` with the other evidence
 * (here it is charged and past the budget `audit-too-large` is thrown;
 * `audit(input, policy)` does not charge it). The package entry exports
 * this function and registers its records audit here when it loads.
 *
 * When `records` holds a value other than `undefined` under `identity` or
 * `anchorIssuer`, the run is the SHA-512 audit. Otherwise it is today's
 * audit. The SHA-512 overload is first; today's is last, so
 * `Parameters<typeof auditHybrid>` stays today's tuple.
 */
export function auditHybrid(
  input: HybridSha512AuditInput,
  policy: HybridPolicyConfig,
  records: HybridSha512RecordOptions,
): AuditReport;
export function auditHybrid(
  input: HybridRecordsAuditInput,
  policy: HybridPolicyConfig,
  records: HybridRecordOptions,
): AuditReport;
export function auditHybrid(
  input: HybridRecordsAuditInput,
  policy: HybridPolicyConfig,
  records: HybridRecordOptions,
): AuditReport {
  if (recordsAudit === undefined) throw new Error("auditHybrid: the audit entry module is not loaded");
  return recordsAudit(input, policy, records);
}
