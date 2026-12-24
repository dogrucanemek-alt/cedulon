/**
 * Checkpoint SHA-512 operation. Content type is fixed to the checkpoint's.
 * Pair version 2 is required. The SHA-512 claim rules run here: before
 * signing, and in verification after the pair check and before the key
 * match and the signature checks. A caller cannot skip or replace them.
 *
 * This is not a generic pair-version-2 signer: it signs and checks only a
 * checkpoint, under that content type, and it applies those claim rules
 * itself.
 */
import { canonical } from "./canonical-local.ts";
import {
  asMap,
  cborMap,
  decodeCborSha512CheckpointPayload,
  encodeCbor,
  mapGet,
  type CborMap,
  type CborVal,
} from "./cbor.ts";
import { CTY_CHECKPOINT, signCoseSign1 } from "./cose.ts";
import {
  assertHybridPayloadBound,
  fail,
  signPqCoseSign1Version2,
  verifyHybridEnvelopeWithClassicVersion2,
  type HybridEnvelopeClassicResult,
  type HybridVerifyResult,
} from "./pq-cose.ts";
import type { HybridPolicy } from "./pq-policy.ts";
import type { PqSigner, Signer } from "./signer.ts";

/** CWT private-use labels of a checkpoint, the same numbers as the SHA-256 checkpoint. */
export const CHECKPOINT_CLAIM_SHA512 = {
  epoch: -70101,
  startMs: -70102,
  endMs: -70103,
  receiptCount: -70104,
  chainHeadHash: -70105,
  totals: -70106,
  prevCheckpointHash: -70107,
  retentionUntilMs: -70108,
  disputePeriodMs: -70109,
  countAudience: -70110,
  identifierScope: -70111,
  timingAudience: -70112,
  transition: -70113,
} as const;

type CountAudience = "public" | "parties" | "auditor";
type IdentifierScope = "interaction" | "domain" | "global";

export type CheckpointTransitionSha512 = {
  v: 1;
  kind: string;
  lastClassicSha512: string | null;
  classicCount: number;
};

export type CheckpointClaimsSha512 = {
  epoch: number;
  startMs: number;
  endMs: number;
  receiptCount: number;
  chainHeadHash: string | null;
  /**
   * Per-currency settled totals for the window. `null` means the issuer published
   * the checkpoint with its totals withheld. The distinction is inside the signature:
   * an empty object is an honest zero, `null` is a redaction the issuer signed for.
   */
  totals: Record<string, string> | null;
  prevCheckpointHash: string | null;
  /** Instant until which the issuer keeps the window's receipts and this checkpoint. Omitted when unstated. */
  retentionUntilMs?: number;
  /** Dispute period the issuer assumed, in milliseconds. Omitted when unstated. */
  disputePeriodMs?: number;
  /** Who may see receiptCount and the totals. Omitted when unstated. */
  countAudience?: CountAudience;
  /** How far an identifier is scoped. Omitted when unstated. */
  identifierScope?: IdentifierScope;
  /** Who may see per-receipt timestamps. Omitted when unstated. */
  timingAudience?: CountAudience;
  /** Signed transition mark. Omitted when unstated. */
  transition?: CheckpointTransitionSha512;
};

const TRANSITION_KEYS = ["classicCount", "kind", "lastClassicSha512", "v"] as const;
const HASH_HEX_SHA512_RE = /^[0-9a-f]{128}$/;
const KIND_MAX_UTF8 = 128;

function isCountAudience(value: unknown): value is CountAudience {
  return value === "public" || value === "parties" || value === "auditor";
}

function isIdentifierScope(value: unknown): value is IdentifierScope {
  return value === "interaction" || value === "domain" || value === "global";
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function hasLoneSurrogate(value: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(value);
}

/**
 * Why these claims must not be signed, or null when they may.
 * A retention instant below endMs is not a refusal: the signature can carry it.
 */
function checkpointClaimRefusal(claims: CheckpointClaimsSha512): string | null {
  if (claims.retentionUntilMs !== undefined && !isSafeInt(claims.retentionUntilMs)) {
    return "retention-until-invalid";
  }
  if (
    claims.disputePeriodMs !== undefined &&
    (!isSafeInt(claims.disputePeriodMs) || claims.disputePeriodMs < 0)
  ) {
    return "dispute-period-invalid";
  }
  if (claims.countAudience !== undefined && !isCountAudience(claims.countAudience)) {
    return "count-audience-invalid";
  }
  if (claims.identifierScope !== undefined && !isIdentifierScope(claims.identifierScope)) {
    return "identifier-scope-invalid";
  }
  if (claims.timingAudience !== undefined && !isCountAudience(claims.timingAudience)) {
    return "timing-audience-invalid";
  }
  return null;
}

function totalsToCbor(totals: Record<string, string>): CborMap {
  return cborMap(Object.keys(totals).sort().map((k) => [k, totals[k]] as [CborVal, CborVal]));
}

function totalsFromCbor(value: CborVal): Record<string, string> {
  const map = asMap(value);
  const out: Record<string, string> = {};
  for (const [k, v] of map.$map) {
    if (typeof k !== "string" || typeof v !== "string") {
      throw new Error("totals-types");
    }
    // A currency named "__proto__" must stay an own enumerable property through a decode.
    Object.defineProperty(out, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function isCheckpointUint(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Epoch, startMs, endMs, and receiptCount: safe non-negative integers. */
function assertCheckpointUints(claims: CheckpointClaimsSha512): void {
  if (
    !isCheckpointUint(claims.epoch) ||
    !isCheckpointUint(claims.startMs) ||
    !isCheckpointUint(claims.endMs) ||
    !isCheckpointUint(claims.receiptCount)
  ) {
    throw new Error("checkpoint-uint");
  }
}

function optionalInt(value: CborVal | undefined, refusal: string, nonNegative: boolean): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || (nonNegative && value < 0)) {
    throw new Error(refusal);
  }
  return value;
}

/** An own data property. Assignment would call a setter inherited from Object.prototype. */
function defineClaim(target: object, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

function isPlainRecord(value: unknown): value is object {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * The four-key grammar of a transition mark. A missing key, another key,
 * or a value outside the row is `checkpoint-transition-invalid`.
 */
function transitionRefusal(value: unknown): string | null {
  if (!isPlainRecord(value)) return "checkpoint-transition-invalid";
  const keys = Reflect.ownKeys(value);
  if (keys.length !== TRANSITION_KEYS.length) return "checkpoint-transition-invalid";
  for (const key of keys) {
    if (typeof key !== "string" || !(TRANSITION_KEYS as readonly string[]).includes(key)) {
      return "checkpoint-transition-invalid";
    }
  }
  const record = value as Record<string, unknown>;
  if (record.v !== 1) return "checkpoint-transition-invalid";
  if (typeof record.kind !== "string" || record.kind.length === 0 || hasLoneSurrogate(record.kind)) {
    return "checkpoint-transition-invalid";
  }
  const kindBytes = Buffer.byteLength(record.kind, "utf8");
  if (kindBytes < 1 || kindBytes > KIND_MAX_UTF8) return "checkpoint-transition-invalid";
  if (record.lastClassicSha512 !== null) {
    if (typeof record.lastClassicSha512 !== "string" || !HASH_HEX_SHA512_RE.test(record.lastClassicSha512)) {
      return "checkpoint-transition-invalid";
    }
  }
  if (!isCheckpointUint(record.classicCount)) return "checkpoint-transition-invalid";
  return null;
}

function assertTransition(value: unknown): asserts value is CheckpointTransitionSha512 {
  const refusal = transitionRefusal(value);
  if (refusal) throw new Error(refusal);
}

function transitionToCbor(transition: CheckpointTransitionSha512): CborMap {
  return cborMap([
    ["classicCount", transition.classicCount],
    ["kind", transition.kind],
    ["lastClassicSha512", transition.lastClassicSha512],
    ["v", transition.v],
  ]);
}

function transitionFromCbor(value: CborVal): CheckpointTransitionSha512 {
  if (!isCborMapValue(value)) throw new Error("checkpoint-transition-invalid");
  const keys: string[] = [];
  const members: Record<string, unknown> = Object.create(null);
  for (const [k, v] of value.$map) {
    if (typeof k !== "string") throw new Error("checkpoint-transition-invalid");
    keys.push(k);
    defineClaim(members, k, v);
  }
  if (keys.length !== TRANSITION_KEYS.length) throw new Error("checkpoint-transition-invalid");
  assertTransition(members);
  return members;
}

function isCborMapValue(value: CborVal): value is CborMap {
  return typeof value === "object" && value !== null && !Array.isArray(value) && "$map" in value;
}

/** An own `transition` member is held even when its value is `undefined`. */
function presentedTransition(claims: object): { held: false } | { held: true; value: unknown } {
  if (!Object.hasOwn(claims, "transition")) return { held: false };
  return { held: true, value: (claims as { transition: unknown }).transition };
}

/**
 * Called directly, this reads an own `transition` member twice on the
 * caller's object (`Object.hasOwn` then a property get); the signer path
 * reads it once through `pinClaims`.
 */
export function checkpointToCborSha512(claims: CheckpointClaimsSha512): Uint8Array {
  assertCheckpointUints(claims);
  const refusal = checkpointClaimRefusal(claims);
  if (refusal) throw new Error(refusal);
  const entries: Array<[CborVal, CborVal]> = [
    [CHECKPOINT_CLAIM_SHA512.epoch, claims.epoch],
    [CHECKPOINT_CLAIM_SHA512.startMs, claims.startMs],
    [CHECKPOINT_CLAIM_SHA512.endMs, claims.endMs],
    [CHECKPOINT_CLAIM_SHA512.receiptCount, claims.receiptCount],
    [CHECKPOINT_CLAIM_SHA512.chainHeadHash, claims.chainHeadHash],
    [CHECKPOINT_CLAIM_SHA512.totals, claims.totals === null ? null : totalsToCbor(claims.totals)],
    [CHECKPOINT_CLAIM_SHA512.prevCheckpointHash, claims.prevCheckpointHash],
  ];
  // Absent claims are omitted. Null is not a redaction of an optional claim.
  if (claims.retentionUntilMs !== undefined) {
    entries.push([CHECKPOINT_CLAIM_SHA512.retentionUntilMs, claims.retentionUntilMs]);
  }
  if (claims.disputePeriodMs !== undefined) {
    entries.push([CHECKPOINT_CLAIM_SHA512.disputePeriodMs, claims.disputePeriodMs]);
  }
  if (claims.countAudience !== undefined) entries.push([CHECKPOINT_CLAIM_SHA512.countAudience, claims.countAudience]);
  if (claims.identifierScope !== undefined) {
    entries.push([CHECKPOINT_CLAIM_SHA512.identifierScope, claims.identifierScope]);
  }
  if (claims.timingAudience !== undefined) {
    entries.push([CHECKPOINT_CLAIM_SHA512.timingAudience, claims.timingAudience]);
  }
  const presented = presentedTransition(claims);
  if (presented.held) {
    assertTransition(presented.value);
    entries.push([
      CHECKPOINT_CLAIM_SHA512.transition,
      transitionToCbor(presented.value as CheckpointTransitionSha512),
    ]);
  }
  return encodeCbor(cborMap(entries));
}

/** The seven structural labels. A later label is not read here, whatever its value. */
function readStructuralClaims(map: CborMap): CheckpointClaimsSha512 {
  const num = (key: number): number => {
    const v = mapGet(map, key);
    if (!isCheckpointUint(v)) {
      throw new Error("checkpoint-uint");
    }
    return v;
  };
  const textOrNull = (key: number): string | null => {
    const v = mapGet(map, key);
    if (v === null) return null;
    if (typeof v !== "string") throw new Error("checkpoint-tstr");
    return v;
  };
  const totalsVal = mapGet(map, CHECKPOINT_CLAIM_SHA512.totals);
  if (totalsVal === undefined) throw new Error("checkpoint-totals");
  const claims = Object.create(null) as CheckpointClaimsSha512;
  defineClaim(claims, "epoch", num(CHECKPOINT_CLAIM_SHA512.epoch));
  defineClaim(claims, "startMs", num(CHECKPOINT_CLAIM_SHA512.startMs));
  defineClaim(claims, "endMs", num(CHECKPOINT_CLAIM_SHA512.endMs));
  defineClaim(claims, "receiptCount", num(CHECKPOINT_CLAIM_SHA512.receiptCount));
  defineClaim(claims, "chainHeadHash", textOrNull(CHECKPOINT_CLAIM_SHA512.chainHeadHash));
  defineClaim(claims, "totals", totalsVal === null ? null : totalsFromCbor(totalsVal));
  defineClaim(claims, "prevCheckpointHash", textOrNull(CHECKPOINT_CLAIM_SHA512.prevCheckpointHash));
  return claims;
}

export function checkpointFromCborSha512(bytes: Uint8Array): CheckpointClaimsSha512 {
  const map = asMap(decodeCborSha512CheckpointPayload(bytes));
  const claims = readStructuralClaims(map);
  const retention = optionalInt(mapGet(map, CHECKPOINT_CLAIM_SHA512.retentionUntilMs), "retention-until-invalid", false);
  if (retention !== undefined) defineClaim(claims, "retentionUntilMs", retention);
  const period = optionalInt(mapGet(map, CHECKPOINT_CLAIM_SHA512.disputePeriodMs), "dispute-period-invalid", true);
  if (period !== undefined) defineClaim(claims, "disputePeriodMs", period);
  const audienceVal = mapGet(map, CHECKPOINT_CLAIM_SHA512.countAudience);
  if (audienceVal !== undefined) {
    if (!isCountAudience(audienceVal)) throw new Error("count-audience-invalid");
    defineClaim(claims, "countAudience", audienceVal);
  }
  const scopeVal = mapGet(map, CHECKPOINT_CLAIM_SHA512.identifierScope);
  if (scopeVal !== undefined) {
    if (!isIdentifierScope(scopeVal)) throw new Error("identifier-scope-invalid");
    defineClaim(claims, "identifierScope", scopeVal);
  }
  const timingVal = mapGet(map, CHECKPOINT_CLAIM_SHA512.timingAudience);
  if (timingVal !== undefined) {
    if (!isCountAudience(timingVal)) throw new Error("timing-audience-invalid");
    defineClaim(claims, "timingAudience", timingVal);
  }
  const transitionVal = mapGet(map, CHECKPOINT_CLAIM_SHA512.transition);
  if (transitionVal !== undefined) {
    defineClaim(claims, "transition", transitionFromCbor(transitionVal));
  }
  return claims;
}

type HashField = "chainHeadHash" | "prevCheckpointHash";

function malformedHashCode(field: HashField): string {
  const kebab = field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
  return `malformed-${kebab}`;
}

function hashClaimRefusalSha512(field: HashField, value: unknown): string | null {
  if (value === null) return null;
  return typeof value === "string" && HASH_HEX_SHA512_RE.test(value) ? null : malformedHashCode(field);
}

function assertCheckpointHashesSha512(claims: CheckpointClaimsSha512): void {
  const head = hashClaimRefusalSha512("chainHeadHash", claims.chainHeadHash);
  if (head) throw new Error(head);
  const prev = hashClaimRefusalSha512("prevCheckpointHash", claims.prevCheckpointHash);
  if (prev) throw new Error(prev);
}

/**
 * SHA-512 claim rules of a checkpoint. The integer and optional-member
 * rules are the SHA-256 rules. Each hash that is not null is 128 lowercase
 * hex. `chainHeadHash` is checked before `prevCheckpointHash`. A present
 * transition is checked after the hashes. Called directly, this reads an
 * own `transition` member twice on the caller's object (`Object.hasOwn`
 * then a property get); the signer path reads it once through `pinClaims`.
 */
export function assertCheckpointClaimsSha512(claims: CheckpointClaimsSha512): void {
  assertCheckpointUints(claims);
  const refusal = checkpointClaimRefusal(claims);
  if (refusal) throw new Error(refusal);
  assertCheckpointHashesSha512(claims);
  const presented = presentedTransition(claims);
  if (presented.held) assertTransition(presented.value);
}

/**
 * Own enumerable data members with string keys, one `ownKeys` pass and one
 * descriptor read each. Null for a symbol key, an accessor, a non-enumerable
 * member, or a trap that throws. A getter is not called. A member held on
 * the prototype is not copied.
 */
function copyOwnData(value: object): Record<string, unknown> | null {
  const out: Record<string, unknown> = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") return null;
    const desc = Reflect.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
    defineClaim(out, key, desc.value);
  }
  return out;
}

function claimsFailure(): HybridVerifyResult {
  return fail("pq-suite-mismatch", "claims");
}

function transitionFailure(): HybridVerifyResult {
  return fail("pq-suite-mismatch", "checkpoint-transition-invalid");
}

/**
 * One read of `nested.claims` as own data, then a plain copy of the claims,
 * of an object `totals`, and of an object `transition`. Hash grammar runs
 * on that copy, then the presented transition grammar, then the decoder
 * and the canonical comparison.
 */
function checkpointClaimsOkSha512(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  try {
    const desc = Object.getOwnPropertyDescriptor(nested, "claims");
    if (desc === undefined || !("value" in desc)) return claimsFailure();
    const presented = desc.value;
    if (!isPlainRecord(presented)) return claimsFailure();
    const copy = copyOwnData(presented);
    if (copy === null) return claimsFailure();
    if (copy.totals !== null && typeof copy.totals === "object") {
      const totals = copyOwnData(copy.totals);
      if (totals === null) return claimsFailure();
      defineClaim(copy, "totals", totals);
    }
    if (Object.hasOwn(copy, "transition") && isPlainRecord(copy.transition)) {
      const transition = copyOwnData(copy.transition);
      if (transition === null) return transitionFailure();
      defineClaim(copy, "transition", transition);
    }
    const head = hashClaimRefusalSha512("chainHeadHash", copy.chainHeadHash);
    if (head) return fail("pq-suite-mismatch", head);
    const prev = hashClaimRefusalSha512("prevCheckpointHash", copy.prevCheckpointHash);
    if (prev) return fail("pq-suite-mismatch", prev);
    if (Object.hasOwn(copy, "transition") && transitionRefusal(copy.transition)) {
      return transitionFailure();
    }
    let decoded: CheckpointClaimsSha512;
    try {
      decoded = checkpointFromCborSha512(payload);
    } catch (err) {
      if (err instanceof Error && err.message === "checkpoint-transition-invalid") {
        return transitionFailure();
      }
      return claimsFailure();
    }
    if (canonical(decoded) !== canonical(copy)) return claimsFailure();
    return null;
  } catch {
    return claimsFailure();
  }
}

function readDescriptor(
  target: object,
  key: PropertyKey,
): { threw: true } | { threw: false; desc: PropertyDescriptor | undefined } {
  try {
    return { threw: false, desc: Reflect.getOwnPropertyDescriptor(target, key) };
  } catch {
    return { threw: true };
  }
}

function pinClaims(claims: CheckpointClaimsSha512): CheckpointClaimsSha512 {
  const copied: Record<string, unknown> = Object.create(null);
  let copyFailed = false;
  let transitionInvalid = false;
  let keys: Array<string | symbol>;
  try {
    keys = Reflect.ownKeys(claims);
  } catch {
    throw new Error("claims");
  }
  for (const key of keys) {
    const read = readDescriptor(claims, key);
    if (read.threw) {
      if (key === "transition" && !copyFailed) transitionInvalid = true;
      copyFailed = true;
      continue;
    }
    const desc = read.desc;
    const bad =
      typeof key !== "string" || desc === undefined || !("value" in desc) || desc.enumerable !== true;
    if (bad) {
      if (key === "transition") transitionInvalid = true;
      copyFailed = true;
      continue;
    }
    if (!copyFailed) defineClaim(copied, key, desc.value);
  }
  if (transitionInvalid) throw new Error("checkpoint-transition-invalid");
  if (copyFailed) throw new Error("claims");
  const terms = copied as CheckpointClaimsSha512;
  try {
    if (terms.totals !== null && isPlainRecord(terms.totals)) {
      const totalsCopy = copyOwnData(terms.totals);
      if (totalsCopy === null) throw new Error("claims");
      const totals: Record<string, string> = Object.create(null);
      for (const key of Object.keys(totalsCopy)) {
        defineClaim(totals, key, totalsCopy[key]);
      }
      defineClaim(terms, "totals", totals);
    }
  } catch {
    throw new Error("claims");
  }
  try {
    if (Object.hasOwn(terms, "transition") && isPlainRecord(terms.transition)) {
      const transition = copyOwnData(terms.transition);
      if (transition === null) throw new Error("checkpoint-transition-invalid");
      defineClaim(terms, "transition", transition);
    }
  } catch {
    throw new Error("checkpoint-transition-invalid");
  }
  return terms;
}

export type SignedCheckpointHalvesSha512 = {
  claims: CheckpointClaimsSha512;
  publicKeyPem: string;
  classicBytes: Uint8Array;
  pqBytes: Uint8Array;
};

/**
 * Sign a SHA-512 checkpoint. The payload is encoded and bounded, then the
 * hash rules run, and only then are the classic half and the pair version 2
 * PQ half signed, both under the checkpoint content type. A hash that is
 * not 128 lowercase hex or null throws before either signer is called.
 * Throws a named error and publishes nothing on failure.
 *
 * Claims are copied from own enumerable data members. A Proxy trap that
 * throws while a claims member is copied, with no earlier copy fault, is
 * `claims`, or `checkpoint-transition-invalid` when it throws while the
 * `transition` member is copied. After the first copy fault the walk still
 * reads each remaining member's descriptor once. A `transition` fault keeps
 * its priority. An exception from a later trap does not change a refusal
 * code already found.
 */
export function signHybridCheckpointSha512(
  claims: CheckpointClaimsSha512,
  signer: Signer,
  pqSigner: PqSigner,
): SignedCheckpointHalvesSha512 {
  const terms = pinClaims(claims);
  const payload = checkpointToCborSha512(terms);
  assertHybridPayloadBound(payload);
  assertCheckpointHashesSha512(terms);
  const presented = presentedTransition(terms);
  if (presented.held) assertTransition(presented.value);
  const edPem = signer.publicKeyPem;
  const pqPem = pqSigner.publicKeyPem;
  const classicSigner: Signer = { publicKeyPem: edPem, sign: (bytes) => signer.sign(bytes) };
  const pqHalfSigner: PqSigner = { alg: pqSigner.alg, publicKeyPem: pqPem, sign: (bytes) => pqSigner.sign(bytes) };
  const classicBytes = new Uint8Array(signCoseSign1(payload, classicSigner, CTY_CHECKPOINT));
  const pqBytes = new Uint8Array(signPqCoseSign1Version2(classicBytes, pqHalfSigner, CTY_CHECKPOINT));
  return { claims: terms, publicKeyPem: edPem, classicBytes, pqBytes };
}

/**
 * Verify a SHA-512 checkpoint wrapper under the checkpoint pairs of
 * `policy`. Pair version 2. The claim rules of this module run after the
 * pair check. On success the result carries the classic octets that
 * verification read. Returns a result and does not throw.
 */
export function verifyHybridCheckpointSha512(evidence: unknown, policy: HybridPolicy): HybridEnvelopeClassicResult {
  return verifyHybridEnvelopeWithClassicVersion2(
    evidence,
    policy,
    "checkpoint",
    CTY_CHECKPOINT,
    checkpointClaimsOkSha512,
  );
}
