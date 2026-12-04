import {
  CBOR_MAX_BYTES,
  decodeCoseSign1,
  decodeProtectedHeader,
  hexToBytes,
  kidFromPublicKeyPem,
  sameSpkiKey,
  type HybridPolicy,
  type HybridPolicyConfig,
  type HybridVerifyResult,
} from "@cedulon/cose";
import {
  statementHashOfCheckpoint,
  verifyHybridCheckpoint,
  type HybridCheckpoint,
  type InclusionReceipt,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { canonical } from "@cedulon/core";
import { verifyHybridReceipt, type HybridReceipt, type SignedReceipt } from "@cedulon/receipts";
import type { AuditInput } from "./index.ts";
import { stampIntentionalThrow } from "./intentional-throw.ts";

/** Hex characters, classic and PQ together, before any evidence decode. */
export const HYBRID_AUDIT_HEX_BUDGET = 64 * 1024 * 1024;

/** One issuer or witness envelope, in hex characters. Same cap as `@cedulon/cose`. */
const CLASSIC_ENVELOPE_HEX_MAX = 2 * CBOR_MAX_BYTES;

export type HybridSpendReceipt = HybridReceipt | SignedReceipt;
export type HybridSpendCheckpoint = HybridCheckpoint | SignedCheckpoint;

/** Inclusion receipt whose attached body may be a hybrid checkpoint. The witness envelope stays classic. */
export type HybridInclusionReceipt = Omit<InclusionReceipt, "checkpoint"> & {
  checkpoint?: HybridSpendCheckpoint;
};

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
};

type HybridNote = {
  code:
    | "pq-signature-missing"
    | "pq-signature-bad"
    | "pq-suite-mismatch"
    | "pq-unsupported-runtime"
    | "issuer-key-mismatch"
    | "receipt-chain-break"
    | "checkpoint-total-mismatch"
    | "carried-key-mismatch";
  id: string;
  detail: string;
  severity?: "warn";
};

export type HybridPrelude = {
  receipts: WeakSet<SignedReceipt>;
  checkpoints: WeakSet<SignedCheckpoint>;
  findings: HybridNote[];
  warnings: HybridNote[];
  submittedReceipts: number;
  forceConditional: boolean;
  /** Classic statement hashes whose hybrid checkpoint verified, whatever log carried the body. */
  verifiedCheckpointHashes: ReadonlySet<string>;
  verifiedCheckpointByHash: ReadonlyMap<string, SignedCheckpoint>;
};

export type PreparedHybrid = {
  receipts: SignedReceipt[];
  checkpoints: SignedCheckpoint[];
  anchor?: SignedCheckpoint;
  inclusions?: InclusionReceipt[];
  prelude: HybridPrelude;
};

type Role = "receipt" | "checkpoint";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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
 * Sum the issuer hex envelopes and stop before any decode once the budget is crossed.
 * Witness COSE is not an issuer envelope and is not counted.
 */
export function chargeHybridHexBudget(input: unknown): void {
  const total = { n: 0 };
  const add = (value: unknown): void => {
    if (typeof value !== "string") return;
    total.n += value.length;
    if (total.n > HYBRID_AUDIT_HEX_BUDGET) throwHybridTooLarge(total.n);
  };
  const addRole = (evidence: unknown, _role: Role): void => {
    if (!isRecord(evidence)) return;
    add(evidence.coseHex);
    add(evidence.pqCoseHex);
    for (const key of ["receipt", "checkpoint"]) {
      const nested = evidence[key];
      if (!isRecord(nested)) continue;
      add(nested.coseHex);
      add(nested.pqCoseHex);
    }
  };
  if (!isRecord(input)) return;
  if (Array.isArray(input.receipts)) {
    for (const item of input.receipts) addRole(item, "receipt");
  }
  if (Array.isArray(input.checkpoints)) {
    for (const item of input.checkpoints) addRole(item, "checkpoint");
  }
  if (input.anchorCheckpoint !== undefined) addRole(input.anchorCheckpoint, "checkpoint");
  if (Array.isArray(input.inclusionReceipts)) {
    for (const rec of input.inclusionReceipts) {
      if (isRecord(rec) && rec.checkpoint !== undefined) addRole(rec.checkpoint, "checkpoint");
    }
  }
}

export function hybridEvidenceEmpty(input: unknown): boolean {
  if (!isRecord(input)) return true;
  const receipts = Array.isArray(input.receipts) ? input.receipts.length : 0;
  const checkpoints = Array.isArray(input.checkpoints) ? input.checkpoints.length : 0;
  if (receipts !== 0 || checkpoints !== 0 || input.anchorCheckpoint !== undefined) return false;
  if (!Array.isArray(input.inclusionReceipts) || input.inclusionReceipts.length === 0) return true;
  for (let index = 0; index < input.inclusionReceipts.length; index += 1) {
    const rec = input.inclusionReceipts[index];
    // A hole is not an empty list: the index still has to be refused by name.
    if (!isRecord(rec)) return false;
    if (rec.checkpoint !== undefined) return false;
  }
  return true;
}

/** An evidence slot the boundary already refused. Later passes must not read it. */
const OMITTED: unique symbol = Symbol("omitted-evidence");

function isOmitted(value: unknown): boolean {
  return value === OMITTED;
}

const HEX_KEYS = new Set(["coseHex", "pqCoseHex", "counterCoseHex"]);

const PASS_THROUGH = [
  "settlements",
  "extract",
  "trust",
  "witnessTrust",
  "payeeTrust",
  "manifest",
  "manifestTrust",
  "nextExtract",
  "previousExtract",
  "layer2",
] as const;

export type HybridInputLimits = {
  maxReceipts: number;
  maxCheckpoints: number;
  maxInclusions: number;
  maxSettlements: number;
};

export type HybridBoundaryFailure = {
  ok: false;
  finding: { code: "presented-object-malformed"; id: string; detail: string };
};

export type HybridBoundaryOk = {
  ok: true;
  input: HybridAuditInput;
  notes: HybridNote[];
};

function chargeHex(hex: string, total: { n: number }): "ok" | "over" {
  total.n += hex.length;
  if (total.n > HYBRID_AUDIT_HEX_BUDGET) throwHybridTooLarge(total.n);
  return hex.length > CLASSIC_ENVELOPE_HEX_MAX ? "over" : "ok";
}

function hexRefusal(key: string): HybridNote {
  if (key === "pqCoseHex") return { code: "pq-signature-bad", id: "", detail: "pq-hex-too-long" };
  return { code: "pq-suite-mismatch", id: "", detail: "classic-hex-too-long" };
}

function canonicalKey(value: unknown): string | undefined {
  try {
    return canonical(value);
  } catch {
    return undefined;
  }
}

/** Keep the first copy of each canonical record. Holes and refused slots stay put. */
function dedupeRecords(items: unknown[]): unknown[] {
  const seen = new Set<string>();
  const out: unknown[] = [];
  for (const item of items) {
    if (item === undefined || isOmitted(item)) {
      out.push(item);
      continue;
    }
    const key = canonicalKey(item);
    if (key !== undefined && seen.has(key)) continue;
    if (key !== undefined) seen.add(key);
    out.push(item);
  }
  return out;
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

function notArray(id: string): HybridBoundaryFailure {
  return { ok: false, finding: { code: "presented-object-malformed", id, detail: "not-array" } };
}

function throwAuditCount(axis: string, count: number, max: number): never {
  const err = new Error(`audit-too-large: ${axis} ${count} > ${max}; split the window`) as Error & {
    code: string;
  };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

function takeArray(
  source: object,
  key: string,
  required: boolean,
  max: number,
  axis: string,
): { array: unknown[] } | { absent: true } | HybridBoundaryFailure {
  if (!Object.hasOwn(source, key)) {
    return required ? notArray(key) : { absent: true };
  }
  const value = (source as Record<string, unknown>)[key];
  if (value === undefined || value === null) {
    return required ? notArray(key) : { absent: true };
  }
  if (!Array.isArray(value)) return notArray(key);
  if (value.length > max) throwAuditCount(axis, value.length, max);
  return { array: value };
}

function copyRecord(
  value: Record<string, unknown>,
  path: string,
  total: { n: number },
  notes: HybridNote[],
  depth: number,
  stack: WeakSet<object>,
): unknown {
  if (stack.has(value)) throw new TypeError("hybrid input is cyclic");
  stack.add(value);
  try {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      const child = value[key];
      const childPath = path === "" ? key : `${path}.${key}`;
      if (HEX_KEYS.has(key) && typeof child === "string") {
        if (chargeHex(child, total) === "over") {
          const refusal = hexRefusal(key);
          notes.push({ ...refusal, id: path });
          return OMITTED;
        }
        out[key] = child;
        continue;
      }
      if (key === "receipt" || key === "checkpoint") {
        const copied = copyEvidenceElement(child, childPath, total, notes, depth + 1, stack);
        if (copied !== OMITTED) out[key] = copied;
        continue;
      }
      const copied = copyAny(child, childPath, total, notes, depth + 1, stack);
      if (copied !== OMITTED) out[key] = copied;
    }
    return out;
  } finally {
    stack.delete(value);
  }
}

/**
 * One evidence object, own enumerable fields only. An over-cap PQ string is
 * refused before the nested classic envelope is read.
 */
function copyEvidenceElement(
  value: unknown,
  path: string,
  total: { n: number },
  notes: HybridNote[],
  depth: number,
  stack: WeakSet<object>,
): unknown {
  if (!isRecord(value)) return value;
  if (typeof value.pqCoseHex === "string" && value.pqCoseHex.length > CLASSIC_ENVELOPE_HEX_MAX) {
    chargeHex(value.pqCoseHex, total);
    notes.push({ code: "pq-signature-bad", id: path, detail: "pq-hex-too-long" });
    return OMITTED;
  }
  if (typeof value.coseHex === "string" && value.coseHex.length > CLASSIC_ENVELOPE_HEX_MAX) {
    if (typeof value.pqCoseHex === "string") chargeHex(value.pqCoseHex, total);
    chargeHex(value.coseHex, total);
    notes.push({ code: "pq-suite-mismatch", id: path, detail: "classic-hex-too-long" });
    return OMITTED;
  }
  return copyRecord(value, path, total, notes, depth, stack);
}

function copyAny(
  value: unknown,
  path: string,
  total: { n: number },
  notes: HybridNote[],
  depth: number,
  stack: WeakSet<object>,
): unknown {
  if (value === null || typeof value !== "object") return value;
  if (depth > 40) throw new TypeError("hybrid input is too deep");
  if (Array.isArray(value)) {
    const out = new Array<unknown>(value.length);
    for (let i = 0; i < value.length; i += 1) {
      if (!Object.hasOwn(value, String(i))) {
        out[i] = undefined;
        continue;
      }
      out[i] = copyAny(value[i], `${path}[${i}]`, total, notes, depth + 1, stack);
    }
    return out;
  }
  if (!isRecord(value)) return value;
  return copyRecord(value, path, total, notes, depth, stack);
}

function copyInclusion(
  value: unknown,
  index: number,
  total: { n: number },
  notes: HybridNote[],
  stack: WeakSet<object>,
): unknown {
  const path = `inclusionReceipts[${index}]`;
  if (!isRecord(value)) {
    notes.push({ code: "pq-suite-mismatch", id: path, detail: "wrapper-type" });
    return OMITTED;
  }
  if (typeof value.coseHex === "string" && value.coseHex.length > CLASSIC_ENVELOPE_HEX_MAX) {
    chargeHex(value.coseHex, total);
    notes.push({ code: "pq-suite-mismatch", id: path, detail: "classic-hex-too-long" });
    return OMITTED;
  }
  if (stack.has(value)) throw new TypeError("hybrid input is cyclic");
  stack.add(value);
  try {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      if (key === "checkpoint") {
        const body = value.checkpoint;
        if (body === undefined) continue;
        if (!isRecord(body)) {
          notes.push({ code: "pq-suite-mismatch", id: `${path}.checkpoint`, detail: "wrapper-type" });
          continue;
        }
        const copied = copyEvidenceElement(body, `${path}.checkpoint`, total, notes, 1, stack);
        if (copied !== OMITTED) out.checkpoint = copied;
        continue;
      }
      if (key === "coseHex" && typeof value.coseHex === "string") {
        chargeHex(value.coseHex, total);
        out.coseHex = value.coseHex;
        continue;
      }
      const copied = copyAny(value[key], `${path}.${key}`, total, notes, 1, stack);
      if (copied !== OMITTED) out[key] = copied;
    }
    return out;
  } finally {
    stack.delete(value);
  }
}

function copyEvidenceList(
  items: unknown[],
  prefix: string,
  total: { n: number },
  notes: HybridNote[],
  stack: WeakSet<object>,
): unknown[] {
  const out = new Array<unknown>(items.length);
  for (let i = 0; i < items.length; i += 1) {
    if (!Object.hasOwn(items, String(i))) {
      out[i] = undefined;
      continue;
    }
    out[i] = copyEvidenceElement(items[i], `${prefix}[${i}]`, total, notes, 0, stack);
  }
  return dedupeRecords(out);
}

/**
 * Read the caller's hybrid input once. The result is a plain snapshot: own
 * enumerable properties, real arrays, no holes and no inherited indices.
 * Counts and hex lengths are bounded here, before any scan, decode, or hash.
 */
export function readHybridInput(input: unknown, limits: HybridInputLimits): HybridBoundaryOk | HybridBoundaryFailure {
  if (!isRecord(input)) throw new TypeError("hybrid audit input is not an object");
  if (presentOnChain(input, "issuerTrust")) {
    return { ok: false, finding: { code: "presented-object-malformed", id: "issuerTrust", detail: "hybrid-issuer-trust" } };
  }
  if (presentOnChain(input, "profile")) {
    return { ok: false, finding: { code: "presented-object-malformed", id: "profile", detail: "hybrid-profile" } };
  }
  const receipts = takeArray(input, "receipts", true, limits.maxReceipts, "receipts");
  if ("finding" in receipts) return receipts;
  if (!("array" in receipts)) return notArray("receipts");
  const checkpoints = takeArray(input, "checkpoints", true, limits.maxCheckpoints, "checkpoints");
  if ("finding" in checkpoints) return checkpoints;
  if (!("array" in checkpoints)) return notArray("checkpoints");
  const inclusions = takeArray(input, "inclusionReceipts", false, limits.maxInclusions, "inclusions");
  if ("finding" in inclusions) return inclusions;
  const total = { n: 0 };
  const notes: HybridNote[] = [];
  const stack = new WeakSet<object>();
  const snapshot: Record<string, unknown> = {
    receipts: copyEvidenceList(receipts.array, "receipts", total, notes, stack),
    checkpoints: copyEvidenceList(checkpoints.array, "checkpoints", total, notes, stack),
  };
  if (Object.hasOwn(input, "anchorCheckpoint") && input.anchorCheckpoint !== undefined) {
    const copied = copyEvidenceElement(input.anchorCheckpoint, "anchor", total, notes, 0, stack);
    if (copied !== OMITTED) snapshot.anchorCheckpoint = copied;
  }
  if ("array" in inclusions) {
    const copied = new Array<unknown>(inclusions.array.length);
    for (let i = 0; i < inclusions.array.length; i += 1) {
      if (!Object.hasOwn(inclusions.array, String(i))) {
        copied[i] = undefined;
        continue;
      }
      copied[i] = copyInclusion(inclusions.array[i], i, total, notes, stack);
    }
    snapshot.inclusionReceipts = dedupeRecords(copied);
  }
  for (const key of PASS_THROUGH) {
    if (!Object.hasOwn(input, key)) continue;
    const value = input[key];
    if (value === undefined) continue;
    if (key === "settlements") {
      if (value === null || !Array.isArray(value)) return notArray("settlements");
      if (value.length > limits.maxSettlements) throwAuditCount("settlements", value.length, limits.maxSettlements);
      const copied = copyAny(value, "settlements", total, notes, 0, stack);
      snapshot.settlements = dedupeRecords(copied as unknown[]);
      continue;
    }
    const copied = copyAny(value, key, total, notes, 0, stack);
    if (copied !== OMITTED) snapshot[key] = copied;
  }
  return { ok: true, input: snapshot as HybridAuditInput, notes };
}

function refusalFinding(
  result: Exclude<HybridVerifyResult, { ok: true }>,
  id: string,
  kind: Role,
): HybridNote {
  if (result.code === "classic-signature-bad") {
    return {
      code: kind === "receipt" ? "receipt-chain-break" : "checkpoint-total-mismatch",
      id,
      detail: "signature failed",
    };
  }
  if (result.code === "issuer-key-mismatch") {
    return { code: "issuer-key-mismatch", id, detail: result.detail };
  }
  if (
    result.code === "pq-signature-missing" ||
    result.code === "pq-signature-bad" ||
    result.code === "pq-suite-mismatch" ||
    result.code === "pq-unsupported-runtime"
  ) {
    return { code: result.code, id, detail: result.detail };
  }
  return { code: "pq-suite-mismatch", id, detail: result.detail };
}

function innerReceipt(evidence: unknown): SignedReceipt | undefined {
  if (!isRecord(evidence) || evidence.hybrid !== 1 || !isRecord(evidence.receipt)) return undefined;
  return evidence.receipt as SignedReceipt;
}

function innerCheckpoint(evidence: unknown): SignedCheckpoint | undefined {
  if (!isRecord(evidence) || evidence.hybrid !== 1 || !isRecord(evidence.checkpoint)) return undefined;
  return evidence.checkpoint as SignedCheckpoint;
}

function isWrapper(evidence: unknown, role: Role): boolean {
  if (!isRecord(evidence)) return false;
  const key = role === "receipt" ? "receipt" : "checkpoint";
  return evidence.hybrid !== undefined || evidence.pqCoseHex !== undefined || isRecord(evidence[key]);
}

function carriedDrift(coseHex: string, carried: unknown, pins: readonly string[]): boolean {
  let kid: Uint8Array;
  try {
    kid = decodeProtectedHeader(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader).kid;
  } catch {
    return false;
  }
  for (const pin of pins) {
    let pinKid: Uint8Array;
    try {
      pinKid = kidFromPublicKeyPem(pin);
    } catch {
      continue;
    }
    if (pinKid.length !== kid.length || pinKid.some((byte, i) => byte !== kid[i])) continue;
    return !(typeof carried === "string" && sameSpkiKey(carried, pin));
  }
  return false;
}

function snapshotEd(config: HybridPolicyConfig, key: "receiptPairs" | "checkpointPairs"): string[] {
  return config[key].map((pair) => pair.ed25519Spki.slice());
}

/**
 * Verify each submitted issuer object once. Rejected objects are omitted from
 * the classic working set. A later inclusion of the same object reuses the verdict.
 */
export function prepareHybridEvidence(
  input: HybridAuditInput,
  policy: HybridPolicy,
  config: HybridPolicyConfig,
  priorNotes: HybridNote[] = [],
): PreparedHybrid {
  const receiptEd = snapshotEd(config, "receiptPairs");
  const checkpointEd = snapshotEd(config, "checkpointPairs");
  const receipts = new WeakSet<SignedReceipt>();
  const checkpoints = new WeakSet<SignedCheckpoint>();
  const findings: HybridNote[] = [];
  const warnings: HybridNote[] = [];
  const byHash = new Map<string, SignedCheckpoint>();
  const seenReceiptKey = new Map<string, HybridVerifyResult>();
  const seenCheckpointKey = new Map<string, HybridVerifyResult>();
  const seenReceiptObj = new WeakMap<object, HybridVerifyResult>();
  const seenCheckpointObj = new WeakMap<object, HybridVerifyResult>();
  let forceConditional = false;

  const pushHard = (note: HybridNote): void => {
    findings.push(note);
    forceConditional = true;
  };
  for (const note of priorNotes) pushHard(note);

  const remember = (cp: SignedCheckpoint): void => {
    try {
      const hash = statementHashOfCheckpoint(cp);
      if (!byHash.has(hash)) byHash.set(hash, cp);
    } catch {
      // A pair-verified checkpoint has a readable classic hash. Ignore a throw.
    }
  };

  const judge = (evidence: unknown, role: Role): { result: HybridVerifyResult; fresh: boolean } => {
    const verify = role === "receipt" ? verifyHybridReceipt : verifyHybridCheckpoint;
    if (!isRecord(evidence)) return { result: verify(evidence, policy), fresh: true };
    const key = canonicalKey(evidence);
    const byKey = role === "receipt" ? seenReceiptKey : seenCheckpointKey;
    const byObj = role === "receipt" ? seenReceiptObj : seenCheckpointObj;
    if (key !== undefined) {
      const hit = byKey.get(key);
      if (hit) return { result: hit, fresh: false };
    } else {
      const hit = byObj.get(evidence);
      if (hit) return { result: hit, fresh: false };
    }
    const result = verify(evidence, policy);
    if (key !== undefined) byKey.set(key, result);
    else byObj.set(evidence, result);
    return { result, fresh: true };
  };

  const warnReceipt = (signed: SignedReceipt): void => {
    if (typeof signed.coseHex !== "string") return;
    if (!carriedDrift(signed.coseHex, signed.publicKeyPem, receiptEd)) return;
    warnings.push({
      code: "carried-key-mismatch",
      id: signed.claims.nonce,
      severity: "warn",
      detail: `receipt nonce=${signed.claims.nonce} verifies under a pinned issuer key but the carried publicKeyPem is not that key`,
    });
  };

  const warnCheckpoint = (signed: SignedCheckpoint, id: string, detail: string): void => {
    if (typeof signed.coseHex !== "string") return;
    if (!carriedDrift(signed.coseHex, signed.publicKeyPem, checkpointEd)) return;
    warnings.push({ code: "carried-key-mismatch", id, severity: "warn", detail });
  };

  const acceptedReceipts: SignedReceipt[] = [];
  const acceptedReceiptKeys = new Set<string>();
  let submittedReceipts = 0;
  for (let index = 0; index < input.receipts.length; index += 1) {
    const evidence = input.receipts[index];
    const id = `receipts[${index}]`;
    if (isOmitted(evidence)) continue;
    if (!isRecord(evidence)) {
      const result = verifyHybridReceipt(evidence, policy);
      if (!result.ok) pushHard(refusalFinding(result, id, "receipt"));
      continue;
    }
    const recordKey = canonicalKey(evidence);
    if (recordKey !== undefined && acceptedReceiptKeys.has(recordKey)) continue;
    if (recordKey !== undefined) acceptedReceiptKeys.add(recordKey);
    submittedReceipts += 1;
    const { result, fresh } = judge(evidence, "receipt");
    if (!result.ok) {
      if (fresh) pushHard(refusalFinding(result, id, "receipt"));
      continue;
    }
    const inner = innerReceipt(evidence);
    if (!inner) {
      if (fresh) pushHard({ code: "pq-suite-mismatch", id, detail: "wrapper-role" });
      continue;
    }
    receipts.add(inner);
    acceptedReceipts.push(inner);
    warnReceipt(inner);
  }

  const acceptedCheckpoints: SignedCheckpoint[] = [];
  const acceptedCheckpointKeys = new Set<string>();
  for (let index = 0; index < input.checkpoints.length; index += 1) {
    const evidence = input.checkpoints[index];
    const id = `checkpoints[${index}]`;
    if (isOmitted(evidence)) continue;
    if (!isRecord(evidence)) {
      const result = verifyHybridCheckpoint(evidence, policy);
      if (!result.ok) pushHard(refusalFinding(result, id, "checkpoint"));
      continue;
    }
    const recordKey = canonicalKey(evidence);
    if (recordKey !== undefined && acceptedCheckpointKeys.has(recordKey)) continue;
    if (recordKey !== undefined) acceptedCheckpointKeys.add(recordKey);
    const { result, fresh } = judge(evidence, "checkpoint");
    if (!result.ok) {
      if (fresh) pushHard(refusalFinding(result, id, "checkpoint"));
      continue;
    }
    const inner = innerCheckpoint(evidence);
    if (!inner) {
      if (fresh) pushHard({ code: "pq-suite-mismatch", id, detail: "wrapper-role" });
      continue;
    }
    checkpoints.add(inner);
    acceptedCheckpoints.push(inner);
    remember(inner);
    warnCheckpoint(
      inner,
      `epoch-${inner.claims.epoch}`,
      `checkpoint epoch ${inner.claims.epoch} verifies under a pinned issuer key but the carried publicKeyPem is not that key`,
    );
  }

  let anchor: SignedCheckpoint | undefined;
  if (input.anchorCheckpoint !== undefined) {
    const { result, fresh } = judge(input.anchorCheckpoint, "checkpoint");
    if (!result.ok) {
      if (fresh) pushHard(refusalFinding(result, "anchor", "checkpoint"));
    } else {
      const inner = innerCheckpoint(input.anchorCheckpoint);
      if (!inner) {
        if (fresh) pushHard({ code: "pq-suite-mismatch", id: "anchor", detail: "wrapper-role" });
      } else {
        anchor = inner;
        checkpoints.add(inner);
        remember(inner);
        warnCheckpoint(
          inner,
          "anchor",
          "anchor checkpoint verifies under a pinned issuer key but the carried publicKeyPem is not that key",
        );
      }
    }
  }

  const stripBody = (rec: HybridInclusionReceipt): InclusionReceipt => {
    const copy = { ...rec };
    delete copy.checkpoint;
    return copy as InclusionReceipt;
  };

  let inclusions: InclusionReceipt[] | undefined;
  if (input.inclusionReceipts !== undefined) {
    const list = input.inclusionReceipts;
    const seenInc = new Set<string>();
    const skipInc = new Set<number>();
    for (let index = 0; index < list.length; index += 1) {
      const rec = list[index];
      if (isOmitted(rec) || !isRecord(rec)) continue;
      const key = canonicalKey(rec);
      if (key === undefined) continue;
      if (seenInc.has(key)) skipInc.add(index);
      else seenInc.add(key);
    }
    const wrappers: Array<{ index: number; rec: HybridInclusionReceipt; inner?: SignedCheckpoint }> = [];
    inclusions = [];
    for (let index = 0; index < list.length; index += 1) {
      const rec = list[index];
      if (skipInc.has(index) || isOmitted(rec)) continue;
      if (!isRecord(rec)) {
        pushHard({ code: "pq-suite-mismatch", id: `inclusionReceipts[${index}]`, detail: "wrapper-type" });
        continue;
      }
      if (rec.checkpoint === undefined || !isWrapper(rec.checkpoint, "checkpoint")) continue;
      const id = `inclusionReceipts[${index}].checkpoint`;
      const { result, fresh } = judge(rec.checkpoint, "checkpoint");
      if (!result.ok) {
        if (fresh) pushHard(refusalFinding(result, id, "checkpoint"));
        wrappers.push({ index, rec });
        continue;
      }
      const inner = innerCheckpoint(rec.checkpoint);
      if (!inner) {
        if (fresh) pushHard({ code: "pq-suite-mismatch", id, detail: "wrapper-role" });
        wrappers.push({ index, rec });
        continue;
      }
      checkpoints.add(inner);
      remember(inner);
      wrappers.push({ index, rec, inner });
    }
    const wrapped = new Map(wrappers.map((row) => [row.index, row]));
    for (let index = 0; index < list.length; index += 1) {
      const rec = list[index];
      if (skipInc.has(index) || isOmitted(rec)) continue;
      if (!isRecord(rec)) continue;
      const prior = wrapped.get(index);
      if (prior) {
        inclusions.push(prior.inner ? ({ ...rec, checkpoint: prior.inner } as InclusionReceipt) : stripBody(rec));
        continue;
      }
      if (rec.checkpoint === undefined) {
        inclusions.push(rec as InclusionReceipt);
        continue;
      }
      const body = rec.checkpoint;
      const id = `inclusionReceipts[${index}].checkpoint`;
      const classicHex = (body as { coseHex?: unknown }).coseHex;
      if (typeof classicHex === "string" && classicHex.length > CLASSIC_ENVELOPE_HEX_MAX) {
        pushHard({ code: "pq-suite-mismatch", id, detail: "classic-hex-too-long" });
        inclusions.push(stripBody(rec));
        continue;
      }
      let hash: string | null = null;
      try {
        hash = statementHashOfCheckpoint(body as SignedCheckpoint);
      } catch {
        hash = null;
      }
      const verified = hash === null ? undefined : byHash.get(hash);
      if (verified) {
        inclusions.push(stripBody(rec));
        continue;
      }
      const { result, fresh } = judge(body, "checkpoint");
      if (!result.ok) {
        if (fresh) pushHard(refusalFinding(result, id, "checkpoint"));
        inclusions.push(stripBody(rec));
        continue;
      }
      const inner = innerCheckpoint(body);
      if (!inner) {
        if (fresh) pushHard({ code: "pq-suite-mismatch", id, detail: "wrapper-role" });
        inclusions.push(stripBody(rec));
        continue;
      }
      checkpoints.add(inner);
      remember(inner);
      inclusions.push({ ...rec, checkpoint: inner } as InclusionReceipt);
    }
  }

  return {
    receipts: acceptedReceipts,
    checkpoints: acceptedCheckpoints,
    ...(anchor ? { anchor } : {}),
    ...(inclusions ? { inclusions } : {}),
    prelude: {
      receipts,
      checkpoints,
      findings,
      warnings,
      submittedReceipts,
      forceConditional,
      verifiedCheckpointHashes: new Set(byHash.keys()),
      verifiedCheckpointByHash: byHash,
    },
  };
}
