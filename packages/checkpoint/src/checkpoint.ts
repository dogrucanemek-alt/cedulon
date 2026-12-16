import { createHash } from "node:crypto";
import { types } from "node:util";
import { canonical, hashClaimRefusal, isValidAmountText } from "@cedulon/core";
import {
  CBOR_MAX_BYTES,
  CTY_CHECKPOINT,
  asMap,
  assertHybridPayloadBound,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  mapGet,
  asSigner,
  sameSpkiKey,
  signCoseSign1,
  signPqCoseSign1,
  policyHasCheckpointSlh,
  signSlhCoseSign1,
  verifyCheckpointSlh,
  verifyCoseSign1,
  verifyHybridEnvelopeWithClassic,
  type CborMap,
  type CborVal,
  type CheckpointSlhSignature,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
  type SlhSigner,
} from "@cedulon/cose";
import { receiptHash, type SignedReceipt } from "@cedulon/receipts";
import { strictHexBytes } from "./transparency.ts";

export const CHECKPOINT_CLAIM = {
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
} as const;

/** Who may see receiptCount and the totals. Order is public, then parties, then auditor. */
export const COUNT_AUDIENCES = ["public", "parties", "auditor"] as const;
export type CountAudience = (typeof COUNT_AUDIENCES)[number];

const AUDIENCE_RANK: Record<CountAudience, number> = {
  public: 0,
  parties: 1,
  auditor: 2,
};

const CLAIM_FIELDS = new Set([
  "epoch",
  "startMs",
  "endMs",
  "receiptCount",
  "chainHeadHash",
  "totals",
  "prevCheckpointHash",
  "retentionUntilMs",
  "disputePeriodMs",
  "countAudience",
  "identifierScope",
  "timingAudience",
]);

export type CheckpointClaims = {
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
  /**
   * Instant until which the issuer keeps the window's receipts and this checkpoint.
   * Omitted when unstated. Never null: null is not a redaction of this claim.
   */
  retentionUntilMs?: number;
  /** Dispute period the issuer assumed, in milliseconds. Omitted when unstated. */
  disputePeriodMs?: number;
  /** Who may see receiptCount and the totals. Omitted when unstated. */
  countAudience?: CountAudience;
  /**
   * How far an identifier is scoped: one interaction, the domain, or global.
   * Omitted when unstated. Never null: null is not a redaction of this claim.
   */
  identifierScope?: IdentifierScope;
  /** Who may see per-receipt timestamps. Omitted when unstated. Never null. */
  timingAudience?: CountAudience;
};

/** How far a scoped identifier reaches. Order is interaction, then domain, then global. */
export const IDENTIFIER_SCOPES = ["interaction", "domain", "global"] as const;
export type IdentifierScope = (typeof IDENTIFIER_SCOPES)[number];

export function isCountAudience(value: unknown): value is CountAudience {
  return value === "public" || value === "parties" || value === "auditor";
}

export function isIdentifierScope(value: unknown): value is IdentifierScope {
  return value === "interaction" || value === "domain" || value === "global";
}

/**
 * True when a stated role may not see per-receipt timestamps.
 * An absent audience, or no role, is not an exclusion. A role outside the
 * three is outside a stated audience.
 */
export function verifierOutsideTimingAudience(claims: CheckpointClaims, role: unknown): boolean {
  if (!isCountAudience(claims.timingAudience) || role === undefined) return false;
  if (!isCountAudience(role)) return true;
  return AUDIENCE_RANK[role] < AUDIENCE_RANK[claims.timingAudience];
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

/**
 * Why these claims must not be signed, or null when they may.
 * A retention instant below endMs is not a refusal: the signature can carry it,
 * and the audit reports `retention-before-window-end`.
 */
export function checkpointClaimRefusal(claims: CheckpointClaims): string | null {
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

export type CheckpointReview = {
  code:
    | "retention-before-window-end"
    | "retention-short"
    | "retention-unstated"
    | "count-audience-unstated"
    | "count-audience-exceeded"
    | "identifier-scope-unstated"
    | "identifier-scope-global"
    | "timing-audience-exceeded";
  severity: "fail" | "warn";
  detail: string;
};

export type CheckpointReviewOptions = {
  /** Caller-set dispute period. No default. A value that is not a non-negative safe integer is not known. */
  disputePeriodMs?: number;
  verifierRole?: CountAudience;
  requireRetention?: boolean;
  requireCountAudience?: boolean;
  requireIdentifierScope?: boolean;
};

function knownDisputePeriod(value: unknown): number | undefined {
  if (!isSafeInt(value) || value < 0) return undefined;
  return value;
}

function retentionIsShort(until: number, endMs: number, period: number): boolean {
  if (period > Number.MAX_SAFE_INTEGER - endMs) return true;
  return until < endMs + period;
}

/** Retention and count-audience notes for one already-verified checkpoint. */
export function reviewCheckpointRetention(
  claims: CheckpointClaims,
  options: CheckpointReviewOptions = {},
): CheckpointReview[] {
  const notes: CheckpointReview[] = [];
  const epoch = claims.epoch;
  if (isSafeInt(claims.retentionUntilMs) && isSafeInt(claims.endMs)) {
    const until = claims.retentionUntilMs;
    const endMs = claims.endMs;
    if (until < endMs) {
      notes.push({
        code: "retention-before-window-end",
        severity: "fail",
        detail: `checkpoint epoch ${epoch} states retentionUntilMs ${until}, which is before the window end ${endMs}`,
      });
    }
    const periods = [knownDisputePeriod(options.disputePeriodMs), knownDisputePeriod(claims.disputePeriodMs)].filter(
      (period): period is number => period !== undefined,
    );
    if (periods.length > 0) {
      const period = Math.max(...periods);
      if (retentionIsShort(until, endMs, period)) {
        notes.push({
          code: "retention-short",
          severity: "fail",
          detail: `checkpoint epoch ${epoch} states retentionUntilMs ${until}, which is before endMs ${endMs} plus dispute period ${period}`,
        });
      }
    }
  } else if (options.requireRetention === true && claims.retentionUntilMs === undefined) {
    notes.push({
      code: "retention-unstated",
      severity: "warn",
      detail: `checkpoint epoch ${epoch} does not state retentionUntilMs, so retention is unstated and the completeness guarantee is conditional`,
    });
  }
  if (options.requireCountAudience === true && claims.countAudience === undefined) {
    notes.push({
      code: "count-audience-unstated",
      severity: "warn",
      detail: `checkpoint epoch ${epoch} does not state countAudience, so who may see the count is unstated and the completeness guarantee is conditional`,
    });
  }
  if (isCountAudience(claims.countAudience) && options.verifierRole !== undefined) {
    const role = options.verifierRole;
    const allowed = isCountAudience(role) && AUDIENCE_RANK[role] >= AUDIENCE_RANK[claims.countAudience];
    if (!allowed) {
      notes.push({
        code: "count-audience-exceeded",
        severity: "warn",
        detail: `checkpoint epoch ${epoch} states countAudience ${claims.countAudience}, and verifier role ${role} is outside that audience`,
      });
    }
  }
  if (options.requireIdentifierScope === true && claims.identifierScope === undefined) {
    notes.push({
      code: "identifier-scope-unstated",
      severity: "warn",
      detail: `checkpoint epoch ${epoch} does not state identifierScope, so the identifier scope is unstated and the completeness guarantee is conditional`,
    });
  }
  if (options.requireIdentifierScope === true && claims.identifierScope === "global") {
    notes.push({
      code: "identifier-scope-global",
      severity: "warn",
      detail: `checkpoint epoch ${epoch} states identifierScope global, so AUDIT item 2 is not met and the completeness guarantee is conditional`,
    });
  }
  if (verifierOutsideTimingAudience(claims, options.verifierRole)) {
    notes.push({
      code: "timing-audience-exceeded",
      severity: "warn",
      detail: `checkpoint epoch ${epoch} states timingAudience ${claims.timingAudience}, and verifier role ${options.verifierRole} is outside that audience`,
    });
  }
  return notes;
}

export type SignedCheckpoint = {
  claims: CheckpointClaims;
  publicKeyPem: string;
  encoding: "cose";
  coseHex: string;
};

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function totalsFromDecisionRecords(
  records: ReadonlyArray<{ claims: { decision: string } }>,
): Record<string, string> {
  const acc = { allow: 0, deny: 0, defer: 0 };
  for (const r of records) {
    const d = r.claims.decision;
    if (d === "allow" || d === "deny" || d === "defer") {
      acc[d] += 1;
    }
  }
  return { allow: String(acc.allow), deny: String(acc.deny), defer: String(acc.defer) };
}

export function totalsFromReceipts(receipts: SignedReceipt[]): Record<string, string> {
  const acc = new Map<string, bigint>();
  for (const r of receipts) {
    if (r.claims.outcome === "aborted") {
      continue;
    }
    // BigInt accepts "0x10" and "01". The amount grammar does not, and a
    // spelling it rejects must not be summed into the totals (MUST-T10-13).
    if (!isValidAmountText(r.claims.amount)) {
      throw new Error("malformed-amount");
    }
    const prev = acc.get(r.claims.currency) ?? 0n;
    acc.set(r.claims.currency, prev + BigInt(r.claims.amount));
  }
  const out: Record<string, string> = {};
  for (const [k, v] of [...acc.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    // [[Set]] of "__proto__" changes the prototype instead of storing the
    // currency, so that total would vanish. Define the own property directly.
    Object.defineProperty(out, k, {
      value: v.toString(),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

export function buildCheckpointClaims<T = SignedReceipt>(
  epoch: number,
  receipts: T[],
  startMs: number,
  endMs: number,
  prevCheckpointHash: string | null,
  totalsFn: (records: T[]) => Record<string, string> = totalsFromReceipts as (records: T[]) => Record<string, string>,
  headHashFn: (record: T) => string = receiptHash as (record: T) => string,
): CheckpointClaims {
  return {
    epoch,
    startMs,
    endMs,
    receiptCount: receipts.length,
    chainHeadHash: receipts.length === 0 ? null : headHashFn(receipts[receipts.length - 1]),
    totals: totalsFn(receipts),
    prevCheckpointHash,
  };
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
    // Same reason as totalsFromReceipts: a currency named "__proto__" must
    // stay an own enumerable property through a decode.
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
function assertCheckpointUints(claims: CheckpointClaims): void {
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

/**
 * Copy one claim only when the source owns a defined value. The value is read
 * once. Explicit undefined is not copied: 0.22.0 omitted that claim. A name
 * held by a prototype is not signed.
 */
function copyOwnClaim(target: object, source: object, key: string): void {
  if (!Object.hasOwn(source, key)) return;
  const value = (source as Record<string, unknown>)[key];
  if (value === undefined) return;
  defineClaim(target, key, value);
}

export function checkpointToCbor(claims: CheckpointClaims): Uint8Array {
  assertCheckpointUints(claims);
  const refusal = checkpointClaimRefusal(claims);
  if (refusal) throw new Error(refusal);
  const entries: Array<[CborVal, CborVal]> = [
    [CHECKPOINT_CLAIM.epoch, claims.epoch],
    [CHECKPOINT_CLAIM.startMs, claims.startMs],
    [CHECKPOINT_CLAIM.endMs, claims.endMs],
    [CHECKPOINT_CLAIM.receiptCount, claims.receiptCount],
    [CHECKPOINT_CLAIM.chainHeadHash, claims.chainHeadHash],
    [CHECKPOINT_CLAIM.totals, claims.totals === null ? null : totalsToCbor(claims.totals)],
    [CHECKPOINT_CLAIM.prevCheckpointHash, claims.prevCheckpointHash],
  ];
  // Absent claims are omitted. Null is not a redaction of an optional claim.
  if (claims.retentionUntilMs !== undefined) entries.push([CHECKPOINT_CLAIM.retentionUntilMs, claims.retentionUntilMs]);
  if (claims.disputePeriodMs !== undefined) entries.push([CHECKPOINT_CLAIM.disputePeriodMs, claims.disputePeriodMs]);
  if (claims.countAudience !== undefined) entries.push([CHECKPOINT_CLAIM.countAudience, claims.countAudience]);
  if (claims.identifierScope !== undefined) entries.push([CHECKPOINT_CLAIM.identifierScope, claims.identifierScope]);
  if (claims.timingAudience !== undefined) entries.push([CHECKPOINT_CLAIM.timingAudience, claims.timingAudience]);
  return encodeCbor(cborMap(entries));
}

/** The seven checkpoint-02 labels. A later label is not read here, whatever its value. */
function readStructuralClaims(map: CborMap): CheckpointClaims {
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
  const totalsVal = mapGet(map, CHECKPOINT_CLAIM.totals);
  if (totalsVal === undefined) throw new Error("checkpoint-totals");
  return {
    epoch: num(CHECKPOINT_CLAIM.epoch),
    startMs: num(CHECKPOINT_CLAIM.startMs),
    endMs: num(CHECKPOINT_CLAIM.endMs),
    receiptCount: num(CHECKPOINT_CLAIM.receiptCount),
    chainHeadHash: textOrNull(CHECKPOINT_CLAIM.chainHeadHash),
    totals: totalsVal === null ? null : totalsFromCbor(totalsVal),
    prevCheckpointHash: textOrNull(CHECKPOINT_CLAIM.prevCheckpointHash),
  };
}

export function checkpointFromCbor(bytes: Uint8Array): CheckpointClaims {
  const map = asMap(decodeCbor(bytes));
  const claims = readStructuralClaims(map);
  const retention = optionalInt(mapGet(map, CHECKPOINT_CLAIM.retentionUntilMs), "retention-until-invalid", false);
  if (retention !== undefined) defineClaim(claims, "retentionUntilMs", retention);
  const period = optionalInt(mapGet(map, CHECKPOINT_CLAIM.disputePeriodMs), "dispute-period-invalid", true);
  if (period !== undefined) defineClaim(claims, "disputePeriodMs", period);
  const audienceVal = mapGet(map, CHECKPOINT_CLAIM.countAudience);
  if (audienceVal !== undefined) {
    if (!isCountAudience(audienceVal)) throw new Error("count-audience-invalid");
    defineClaim(claims, "countAudience", audienceVal);
  }
  const scopeVal = mapGet(map, CHECKPOINT_CLAIM.identifierScope);
  if (scopeVal !== undefined) {
    if (!isIdentifierScope(scopeVal)) throw new Error("identifier-scope-invalid");
    defineClaim(claims, "identifierScope", scopeVal);
  }
  const timingVal = mapGet(map, CHECKPOINT_CLAIM.timingAudience);
  if (timingVal !== undefined) {
    if (!isCountAudience(timingVal)) throw new Error("timing-audience-invalid");
    defineClaim(claims, "timingAudience", timingVal);
  }
  return claims;
}

/** Checkpoint-02: the seven structural claims only. Every other label is ignored. */
function checkpoint02FromCbor(bytes: Uint8Array): CheckpointClaims {
  return readStructuralClaims(asMap(decodeCbor(bytes)));
}

function structuralClaims(claims: CheckpointClaims): CheckpointClaims {
  return {
    epoch: claims.epoch,
    startMs: claims.startMs,
    endMs: claims.endMs,
    receiptCount: claims.receiptCount,
    chainHeadHash: claims.chainHeadHash,
    totals: claims.totals,
    prevCheckpointHash: claims.prevCheckpointHash,
  };
}

function claimsForVerify(claims: CheckpointClaims, ignoreFurtherLabels: boolean): CheckpointClaims {
  if (ignoreFurtherLabels) return structuralClaims(claims);
  const out = structuralClaims(claims);
  copyOwnClaim(out, claims, "retentionUntilMs");
  copyOwnClaim(out, claims, "disputePeriodMs");
  copyOwnClaim(out, claims, "countAudience");
  copyOwnClaim(out, claims, "identifierScope");
  copyOwnClaim(out, claims, "timingAudience");
  return out;
}

function hasUnknownClaimField(claims: CheckpointClaims): boolean {
  return Object.keys(claims).some((key) => !CLAIM_FIELDS.has(key));
}

function assertCheckpointHashes(claims: CheckpointClaims): void {
  const head = hashClaimRefusal("chainHeadHash", claims.chainHeadHash, true);
  if (head) throw new Error(head);
  const prev = hashClaimRefusal("prevCheckpointHash", claims.prevCheckpointHash, true);
  if (prev) throw new Error(prev);
}

/** Sign `payload`. Callers encode the claims once and pass those bytes. */
function signedCoseCheckpoint(claims: CheckpointClaims, payload: Uint8Array, signer: Signer): SignedCheckpoint {
  const cose = signCoseSign1(payload, signer, CTY_CHECKPOINT);
  return {
    claims,
    publicKeyPem: signer.publicKeyPem,
    encoding: "cose",
    coseHex: Buffer.from(cose).toString("hex"),
  };
}

export function signCheckpoint(
  claims: CheckpointClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedCheckpoint;
export function signCheckpoint(claims: CheckpointClaims, signer: Signer): SignedCheckpoint;
export function signCheckpoint(
  claims: CheckpointClaims,
  key: string | Signer,
  publicKeyPem?: string,
): SignedCheckpoint {
  const signer = asSigner(key, publicKeyPem);
  assertCheckpointHashes(claims);
  const refusal = checkpointClaimRefusal(claims);
  if (refusal) throw new Error(refusal);
  return signedCoseCheckpoint(claims, checkpointToCbor(claims), signer);
}

/**
 * Publish a checkpoint with its totals withheld. The redaction is part of what
 * gets signed, so it cannot be asserted — or undone — after the fact.
 */
export function redactCheckpointTotals(claims: CheckpointClaims): CheckpointClaims {
  return { ...claims, totals: null };
}

/** A presented checkpoint object. Anything else does not verify and must not throw. */
function isPresentedCheckpoint(value: unknown): value is SignedCheckpoint {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Own data, read once. An accessor is refused rather than sampled again. */
function ownCheckpointField(signed: object, key: string): unknown {
  try {
    const desc = Object.getOwnPropertyDescriptor(signed, key);
    if (desc === undefined || desc.get !== undefined || !("value" in desc)) return undefined;
    return desc.value;
  } catch {
    return undefined;
  }
}

/**
 * The carried totals in the form 0.21.0 compared: their canonical text, made
 * here once from the value read once and parsed back to plain data. An array
 * stays an array, which never equals a signed map or null; any other object
 * counts by its own enumerable string keys, so a Date or an empty Map is `{}`.
 * A getter inside runs here, once. One that throws, or an array without its
 * `map`, throws here; the caller refuses.
 */
function carriedTotals(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  return JSON.parse(canonical(value));
}

/**
 * The presented claims, copied once. The spread runs each enumerable getter
 * once. A getter that throws, here or inside `totals`, is a refusal (null),
 * as in 0.21.0, not an exception.
 */
function copyPresentedClaims(claims: object): CheckpointClaims | null {
  try {
    const copied = { ...(claims as CheckpointClaims) };
    // A known claim held as own data that is not enumerable is still that claim:
    // 0.21.0 read it by name. Each is read once, as data. A non-enumerable
    // `totals` getter runs once, on the caller's object: 0.21.0 accepted it.
    // A field that is not a claim stays out, as before.
    for (const key of CLAIM_FIELDS) {
      if (Object.hasOwn(copied, key)) continue;
      const desc = Object.getOwnPropertyDescriptor(claims, key);
      if (desc === undefined) continue;
      if (!("value" in desc) && key !== "totals") continue;
      const value = "value" in desc ? desc.value : Reflect.get(claims, key);
      Object.defineProperty(copied, key, { value, enumerable: true, writable: true, configurable: true });
    }
    if (Object.hasOwn(copied, "totals")) {
      const totals = carriedTotals(copied.totals);
      Object.defineProperty(copied, "totals", { value: totals, enumerable: true, writable: true, configurable: true });
    }
    return copied;
  } catch {
    return null;
  }
}

/**
 * One copy of the fields verification reads. The pin is snapshotted by the
 * caller. Claims are copied so a later read of the caller's object is not
 * the value this function returns.
 */
function snapshotCheckpoint(signed: unknown): SignedCheckpoint | null {
  if (!isPresentedCheckpoint(signed)) return null;
  const coseHex = ownCheckpointField(signed, "coseHex");
  const publicKeyPem = ownCheckpointField(signed, "publicKeyPem");
  const claims = ownCheckpointField(signed, "claims");
  if (typeof coseHex !== "string") return null;
  if (claims === null || typeof claims !== "object" || Array.isArray(claims)) return null;
  const copied = copyPresentedClaims(claims);
  if (copied === null) return null;
  // A missing or non-text carried key differs from a pin. It is not a reason
  // to skip the signature. A getter is not called; the captured value is absent.
  const pem = typeof publicKeyPem === "string" ? publicKeyPem : "";
  return { coseHex, publicKeyPem: pem, claims: copied, encoding: "cose" };
}

function pinText(expectedIssuerKeyPem: string | undefined): string | undefined {
  return expectedIssuerKeyPem === undefined ? undefined : String(expectedIssuerKeyPem);
}

/**
 * Hash claims are part of verifying, the same grammar the signer refuses.
 * A body that is not a claim object does not verify. It must not throw:
 * a witness receipt keeps its hash when the body beside it is unusable.
 */
function checkpointHashGrammarOk(claims: unknown): boolean {
  if (claims === null || typeof claims !== "object" || Array.isArray(claims)) return false;
  const record = claims as CheckpointClaims;
  return (
    hashClaimRefusal("chainHeadHash", record.chainHeadHash, true) === null &&
    hashClaimRefusal("prevCheckpointHash", record.prevCheckpointHash, true) === null
  );
}

/**
 * Compare the presented claims with the signed payload.
 * A field the presenter added beside the signed labels is not a signed claim.
 * The checkpoint-02 path reads only the seven structural labels and ignores
 * every other label, whatever its value. It does not validate claims it
 * does not know, including a later audience it would refuse by name.
 */
function payloadClaimsMatch(bytes: Uint8Array, claims: CheckpointClaims, ignoreFurtherLabels: boolean): boolean {
  return matchedPayloadClaims(bytes, claims, ignoreFurtherLabels) !== null;
}

/** The claims decoded from the payload when they match the presented claims, and null otherwise. */
function matchedPayloadClaims(
  bytes: Uint8Array,
  claims: CheckpointClaims,
  ignoreFurtherLabels: boolean,
): CheckpointClaims | null {
  if (!ignoreFurtherLabels && hasUnknownClaimField(claims)) return null;
  try {
    const msg = decodeCoseSign1(bytes);
    const decoded = ignoreFurtherLabels ? checkpoint02FromCbor(msg.payload) : checkpointFromCbor(msg.payload);
    const same =
      canonical(claimsForVerify(decoded, ignoreFurtherLabels)) ===
      canonical(claimsForVerify(claims, ignoreFurtherLabels));
    return same ? decoded : null;
  } catch {
    return null;
  }
}

/**
 * `expectedIssuerKeyPem` is the key the verifier holds out of band. Without it
 * the checkpoint is checked against the key it carries, which proves internal
 * consistency and nothing about who published the epoch.
 */
export function verifyCheckpoint(signed: SignedCheckpoint, expectedIssuerKeyPem?: string): boolean {
  const snap = snapshotCheckpoint(signed);
  if (snap === null) return false;
  if (!checkpointHashGrammarOk(snap.claims)) return false;
  // The carried PEM is unsigned. A non-string value differs; it must not throw
  // before the signature question is asked. The pin and the PEM are each read once.
  const pin = pinText(expectedIssuerKeyPem);
  if (pin !== undefined && !sameSpkiKey(snap.publicKeyPem, pin)) return false;
  const bytes = strictHexBytes(snap.coseHex);
  if (!bytes || !verifyCoseSign1(bytes, snap.publicKeyPem, CTY_CHECKPOINT)) return false;
  return payloadClaimsMatch(bytes, snap.claims, false);
}

/**
 * The seven structural claims decoded from the verified payload, and null
 * otherwise. The returned object is not the caller's claims: retention,
 * dispute period, audiences and later labels are absent, and `totals` is
 * the map from the COSE bytes.
 */
export function verifiedStructuralClaims(
  signed: SignedCheckpoint,
  expectedIssuerKeyPem?: string,
): CheckpointClaims | null {
  const snap = snapshotCheckpoint(signed);
  if (snap === null) return null;
  const pin = pinText(expectedIssuerKeyPem);
  if (!verifyCheckpointIgnoringFurtherLabels(snap, pin)) return null;
  const bytes = strictHexBytes(snap.coseHex);
  if (!bytes) return null;
  try {
    const decoded = structuralClaims(checkpoint02FromCbor(decodeCoseSign1(bytes).payload));
    if (decoded.totals !== null && typeof decoded.totals === "object") decoded.totals = { ...decoded.totals };
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Checkpoint-02 verification: a further signed label is ignored. The signature
 * is still over the whole payload, so a changed structural claim fails, and a
 * changed retention or audience claim does not, because this path does not read it.
 */
export function verifyCheckpointIgnoringFurtherLabels(
  signed: SignedCheckpoint,
  expectedIssuerKeyPem?: string,
): boolean {
  const snap = snapshotCheckpoint(signed);
  if (snap === null) return false;
  if (!checkpointHashGrammarOk(snap.claims)) return false;
  const pin = pinText(expectedIssuerKeyPem);
  if (pin !== undefined && !sameSpkiKey(snap.publicKeyPem, pin)) return false;
  const bytes = strictHexBytes(snap.coseHex);
  if (!bytes || !verifyCoseSign1(bytes, snap.publicKeyPem, CTY_CHECKPOINT)) return false;
  return payloadClaimsMatch(bytes, snap.claims, true);
}

/**
 * Signature under this pin, ignoring the carried PEM. Same question as receipts.
 * `onVerified` is called once, after the answer is true, with the claims decoded
 * from the bytes that verified. It is not called when the answer is false.
 */
export function verifyCheckpointUnderPin(
  signed: SignedCheckpoint,
  pinPem: string,
  onVerified?: (claims: CheckpointClaims) => void,
): boolean {
  const snap = snapshotCheckpoint(signed);
  if (snap === null) return false;
  if (!checkpointHashGrammarOk(snap.claims)) return false;
  const pin = String(pinPem);
  const bytes = strictHexBytes(snap.coseHex);
  if (!bytes || !verifyCoseSign1(bytes, pin, CTY_CHECKPOINT)) return false;
  const decoded = matchedPayloadClaims(bytes, snap.claims, false);
  if (decoded === null) return false;
  onVerified?.(decoded);
  return true;
}

const CLAIMS_FOR_0210 = ["retentionUntilMs", "disputePeriodMs", "countAudience"] as const;

/**
 * An own data value, or absent when no link of the chain has the name.
 * Anything else is malformed: an own accessor, a property found further along
 * the chain, or a proxy. The value is never read. A proxy is recognised before
 * its descriptor is read, because a proxy can answer a get without a descriptor.
 */
function readViewField(claims: object, key: string): "absent" | "malformed" | { value: unknown } {
  let current: object | null = claims;
  let origin = true;
  let own: { value: unknown } | undefined;
  while (current !== null) {
    if (types.isProxy(current)) return "malformed";
    const desc = Object.getOwnPropertyDescriptor(current, key);
    if (desc !== undefined) {
      const data = desc.get === undefined && desc.set === undefined && "value" in desc;
      if (origin) {
        if (!data) return "malformed";
        own = { value: desc.value };
      } else if (own === undefined) {
        return "malformed";
      }
    }
    origin = false;
    current = Object.getPrototypeOf(current);
  }
  return own ?? "absent";
}

type ViewField = "absent" | "malformed" | { value: unknown };

/**
 * A claims object both verifiers refuse. The hash claims are not hashes, so
 * verification stops at the hash grammar. The type stays `CheckpointClaims`.
 */
function claimsVerifierRefuses(): CheckpointClaims {
  return {
    epoch: 0,
    startMs: 0,
    endMs: 0,
    receiptCount: 0,
    chainHeadHash: "",
    totals: null,
    prevCheckpointHash: "",
  };
}

/**
 * True when the two looks are not the same absence or the same own data value.
 * An accessor, an inherited name, or a proxy is a different kind from own data.
 * The value is the descriptor's value (`Object.is`, so a repeated NaN is not a change).
 */
function viewFieldChanged(before: ViewField, after: ViewField): boolean {
  if (before === "malformed" || after === "malformed") return true;
  if (before === "absent" || after === "absent") return before !== after;
  return !Object.is(before.value, after.value);
}

/**
 * Claims a released 0.21.0 verifier can be shown. `identifierScope` and
 * `timingAudience` are omitted. The signed bytes are unchanged.
 * 0.21.0 `verifyCheckpoint`, `verifyCheckpointUnderPin` and `verifyHybridCheckpoint`
 * refuse a checkpoint object that still carries either field.
 * `verifyCheckpointIgnoringFurtherLabels` accepts the object as presented.
 * Each of `retentionUntilMs`, `disputePeriodMs` and `countAudience` is taken
 * from one descriptor walk before any value is read. Own data is copied from
 * that walk. A name absent from the whole chain is omitted. An own accessor,
 * a property on a later link, or a proxy is not a claim. The same walk runs
 * again after the structural fields are read; `epoch` is still read then.
 * If one of the three appeared, disappeared, or changed kind or value, the
 * claims changed while they were read and the returned object fails verification.
 * A value that changes and changes back before that second walk is not visible:
 * the copy is built only from the first walk.
 */
export function checkpointClaimsFor0210Verifier(claims: CheckpointClaims): CheckpointClaims {
  if (claims === null || typeof claims !== "object") return claimsVerifierRefuses();
  const first: ViewField[] = [];
  for (const key of CLAIMS_FOR_0210) first.push(readViewField(claims, key));
  const copied = first.some((read) => read === "malformed") ? undefined : structuralClaims(claims);
  if (copied !== undefined) {
    for (let i = 0; i < CLAIMS_FOR_0210.length; i += 1) {
      const read = first[i];
      if (typeof read === "object") defineClaim(copied, CLAIMS_FOR_0210[i], read.value);
    }
  }
  const second: ViewField[] = [];
  for (const key of CLAIMS_FOR_0210) second.push(readViewField(claims, key));
  for (let i = 0; i < CLAIMS_FOR_0210.length; i += 1) {
    const before = first[i];
    const after = second[i];
    if (before === undefined || after === undefined || viewFieldChanged(before, after)) {
      return claimsVerifierRefuses();
    }
  }
  if (copied === undefined) return claimsVerifierRefuses();
  return copied;
}

export function checkpointHash(signed: SignedCheckpoint): string {
  const bytes = strictHexBytes(signed.coseHex);
  if (!bytes) {
    throw new Error("cose-hex");
  }
  return sha256Hex(bytes);
}

export type ChainBreak = { index: number; reason: string };

/**
 * Walks `chain` in the order given; the caller supplies epoch order when that
 * is the walk the document requires.
 */
export function findCheckpointChainBreak(
  chain: SignedCheckpoint[],
  expectedIssuerKeyPem?: string,
  /** Expected `prevCheckpointHash` of the first checkpoint. Default: genesis (`null`). */
  expectedFirstPrevHash: string | null = null,
  verify: (cp: SignedCheckpoint) => boolean = (cp) => verifyCheckpoint(cp, expectedIssuerKeyPem),
): ChainBreak | null {
  for (let i = 0; i < chain.length; i += 1) {
    if (!verify(chain[i])) {
      return { index: i, reason: "bad-signature" };
    }
    const expectedPrev = i === 0 ? expectedFirstPrevHash : checkpointHash(chain[i - 1]);
    if (chain[i].claims.prevCheckpointHash !== expectedPrev) {
      return { index: i, reason: "broken-link" };
    }
  }
  return null;
}

export type Equivocation = { epoch: number; hashes: string[] };

/**
 * `expectedIssuerKeyPem` names whose epochs these are. Two issuers signing one
 * epoch number is not one issuer equivocating, and without the key this cannot
 * tell those apart.
 */
export function findEquivocation(
  checkpoints: SignedCheckpoint[],
  expectedIssuerKeyPem?: string,
  verify: (cp: SignedCheckpoint) => boolean = (cp) => verifyCheckpoint(cp, expectedIssuerKeyPem),
): Equivocation | null {
  const byEpoch = new Map<number, Set<string>>();
  for (const cp of checkpoints) {
    if (!verify(cp)) {
      continue;
    }
    const h = checkpointHash(cp);
    const set = byEpoch.get(cp.claims.epoch) ?? new Set<string>();
    set.add(h);
    byEpoch.set(cp.claims.epoch, set);
  }
  for (const [epoch, hashes] of byEpoch) {
    if (hashes.size > 1) {
      return { epoch, hashes: [...hashes].sort() };
    }
  }
  return null;
}

export type { CheckpointSlhSignature, HybridVerifyResult } from "@cedulon/cose";

/** Classic checkpoint plus the ML-DSA-87 COSE_Sign1 that binds its bytes. */
export type HybridCheckpoint = {
  hybrid: 1;
  checkpoint: SignedCheckpoint;
  pqCoseHex: string;
};

/**
 * Sign the classic checkpoint, then the PQ half over those exact bytes.
 * Returned only after both halves verify. A failure throws and publishes nothing.
 */
export function signHybridCheckpoint(
  claims: CheckpointClaims,
  classicSigner: Signer,
  pqSigner: PqSigner,
): HybridCheckpoint {
  const payload = checkpointToCbor(claims);
  assertHybridPayloadBound(payload);
  assertCheckpointHashes(claims);
  const checkpoint = signedCoseCheckpoint(claims, payload, classicSigner);
  const pq = signPqCoseSign1(hexToBytes(checkpoint.coseHex), pqSigner, CTY_CHECKPOINT);
  const hybrid: HybridCheckpoint = {
    hybrid: 1,
    checkpoint,
    pqCoseHex: Buffer.from(pq).toString("hex"),
  };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "signing-self-check",
    receiptPairs: [{ ed25519Spki: classicSigner.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: classicSigner.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
  });
  if (!created.ok) {
    throw new Error(created.code);
  }
  const verified = verifyHybridCheckpoint(hybrid, created.policy);
  if (!verified.ok) {
    throw new Error("pq-signer-failed");
  }
  return hybrid;
}

/**
 * Evidence verification of an object the caller has already parsed.
 * Malformed input and a missing runtime return a result. The size, UTF-8,
 * depth, and top-level shape checks apply to evidence presented as bytes
 * or a file. TypeScript reads those bytes through `readPresentedJson`.
 * A byte limit cannot apply to an object. Read a file through
 * `readPresentedJson` before calling this function.
 *
 * `slh` is the optional SLH-DSA signature of the checkpoint, a
 * `CheckpointSlhSignature` presented beside it. Under a policy without
 * `checkpointSlh` it is never read, and the result is the result without it.
 * Under a policy with `checkpointSlh`, the nine hybrid steps run first and
 * their refusal is the result. Then `verifyCheckpointSlh` checks the object
 * against the classic octets those steps verified, as the hybrid verifier
 * returns them: `coseHex` is read once, by the hybrid steps. An absent object
 * is `slh-absent` when the policy requires the signature. A present object
 * that fails is refused whether or not the signature is required.
 */
export function verifyHybridCheckpoint(evidence: unknown, policy: HybridPolicy, slh?: unknown): HybridVerifyResult {
  const verified = verifyHybridEnvelopeWithClassic(evidence, policy, "checkpoint", CTY_CHECKPOINT, (payload, nested) =>
    checkpointClaimsOk(payload, nested),
  );
  if (!verified.ok) {
    return verified;
  }
  if (!policyHasCheckpointSlh(policy)) {
    // The object is not read, and the result is the hybrid result.
    return { ok: true };
  }
  return verifyCheckpointSlh(verified.classicOctets, slh, policy);
}

/**
 * The optional SLH-DSA signature of a hybrid checkpoint, made separately
 * from `signHybridCheckpoint`, so an issuer can add it later, or in a
 * worker, to a checkpoint already published. The wrapper is opened with
 * the reads and refusals of the hybrid verifier's opener. The signature is
 * over the classic payload, and `cedulon-slh-pair` binds it to SHA-384 of
 * the exact classic COSE_Sign1 octets (`signSlhCoseSign1`). The pair is not
 * verified, because no policy is given. The returned object's SLH-DSA
 * signature has verified under the signer's declared key, and the hybrid
 * checkpoint is not changed. For a wrapper the opener refuses, the error
 * message is that refusal's detail. The signer's failures throw as in
 * `signSlhCoseSign1`.
 */
export function signCheckpointSlh(checkpoint: HybridCheckpoint, slhSigner: SlhSigner): CheckpointSlhSignature {
  const classic = hybridClassicOctets(checkpoint);
  const signed = signSlhCoseSign1(classic, slhSigner, CTY_CHECKPOINT);
  return { slh: 1, slhCoseHex: Buffer.from(signed).toString("hex") };
}

/** The hybrid verifier's bound on each COSE hex string: twice the CBOR byte bound. */
const HYBRID_HEX_MAX = 2 * CBOR_MAX_BYTES;

const WRAPPER_MEMBERS: ReadonlySet<string> = new Set(["hybrid", "checkpoint", "pqCoseHex"]);

/** The members whose presence marks a classic checkpoint presented without its wrapper. */
const CLASSIC_MEMBERS = ["claims", "coseHex", "encoding", "signature", "publicKeyPem"] as const;

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * The classic COSE_Sign1 octets of a hybrid checkpoint wrapper. The reads
 * follow the order of the hybrid verifier's wrapper opener and its checks
 * of the classic hex. Every member is read once as own data, and an
 * accessor is never called. Throws the detail the verifier returns for the
 * same wrapper.
 */
function hybridClassicOctets(wrapper: unknown): Uint8Array {
  if (!isObjectRecord(wrapper)) {
    throw new Error("wrapper-type");
  }
  for (const key of Object.keys(wrapper)) {
    const desc = Object.getOwnPropertyDescriptor(wrapper, key);
    if (desc !== undefined && !("value" in desc)) {
      throw new Error("wrapper-members");
    }
  }
  const hybrid = Object.getOwnPropertyDescriptor(wrapper, "hybrid");
  if (hybrid === undefined || !("value" in hybrid)) {
    const classicAlone = CLASSIC_MEMBERS.some((name) => Object.hasOwn(wrapper, name));
    throw new Error(classicAlone ? "legacy-object" : "wrapper-members");
  }
  if (hybrid.value !== 1) {
    throw new Error("wrapper-version");
  }
  if (Object.hasOwn(wrapper, "receipt") && !Object.hasOwn(wrapper, "checkpoint")) {
    throw new Error("wrapper-role");
  }
  for (const key of Object.keys(wrapper)) {
    if (!WRAPPER_MEMBERS.has(key)) {
      throw new Error("wrapper-members");
    }
  }
  const nested = ownCheckpointField(wrapper, "checkpoint");
  if (!isObjectRecord(nested)) {
    throw new Error("wrapper-role");
  }
  const pqHex = ownCheckpointField(wrapper, "pqCoseHex");
  if (pqHex === undefined || pqHex === "") {
    throw new Error("pq-absent");
  }
  if (typeof pqHex !== "string") {
    throw new Error("pq-hex-type");
  }
  // The PQ length is decided before the classic hex is read, as in the verifier.
  if (pqHex.length > HYBRID_HEX_MAX) {
    throw new Error("pq-hex-too-long");
  }
  const classicHex = ownCheckpointField(nested, "coseHex");
  if (typeof classicHex !== "string" || classicHex.length === 0) {
    throw new Error("classic-hex-absent");
  }
  if (classicHex.length > HYBRID_HEX_MAX) {
    throw new Error("classic-hex-too-long");
  }
  // hex-odd, hex-not-lowercase and hex-not-hex, in the verifier's order.
  return hexToBytes(classicHex);
}

function checkpointClaimsOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  // `encoding` is an acceptance condition of a Spend Receipt and is not read
  // on a checkpoint (core-06, Changes since -05).
  const claims = nested.claims;
  if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  const presented = claims as CheckpointClaims;
  const head = hashClaimRefusal("chainHeadHash", presented.chainHeadHash, true);
  if (head) {
    return { ok: false, code: "pq-suite-mismatch", detail: head };
  }
  const prev = hashClaimRefusal("prevCheckpointHash", presented.prevCheckpointHash, true);
  if (prev) {
    return { ok: false, code: "pq-suite-mismatch", detail: prev };
  }
  try {
    const decoded = checkpointFromCbor(payload);
    if (canonical(decoded) !== canonical(presented)) {
      return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    }
  } catch {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  return null;
}
