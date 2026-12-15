/**
 * Dispute opening, disclosure record, and recipient retention statement.
 * A sender hands these objects to a recipient. This module has no query.
 *
 * The disclosure record is a pq-hybrid envelope in the receipt slot. Its
 * content type is not a spend receipt. draft-ietf-hpke-pq and COSE-HPKE
 * are not applied here; encryption is a later task.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { canonical, isUintClaim, isValidHashText } from "@cedulon/core";
import {
  CTY_DISCLOSURE_RECORD,
  CTY_DISPUTE_OPENING,
  CTY_RECIPIENT_RETENTION,
  asSigner,
  assertHybridPayloadBound,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  decodeProtectedHeader,
  encodeCbor,
  CBOR_MAX_BYTES,
  CBOR_MAX_ELEMENTS,
  HybridPolicy,
  hexToBytes,
  isCborMap,
  isPinnedPolicy,
  mapGet,
  signCoseSign1,
  signPqCoseSign1,
  toSpkiDer,
  verifyCoseSign1,
  verifyHybridEnvelope,
  verifyHybridEnvelopeWithPair,
  type CborMap,
  type CborVal,
  type HybridVerifiedPair,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";

const OPENING = {
  disputeId: -70601,
  receiptHashes: -70602,
  opener: -70603,
  parties: -70604,
  claims: -70605,
  checks: -70606,
} as const;

const DISCLOSURE = {
  disputeId: -70701,
  recipient: -70702,
  receiptHashes: -70703,
  claims: -70704,
  createdMs: -70705,
  retentionUntilMs: -70706,
  openingHash: -70707,
} as const;

const RETENTION = {
  thumbprint: -70801,
  disputeId: -70802,
  claims: -70803,
  retentionUntilMs: -70804,
  checks: -70805,
  disclosureHash: -70806,
} as const;

const STRUCTURAL_CLAIMS = new Set([
  "policyHash",
  "manifestHash",
  "noManifest",
  "timestampMs",
  "nonce",
  "prevReceiptHash",
  "outcome",
]);

/**
 * Redactable receipt claims each control-field row reads.
 * Structural claims stay off this map: disclosing one is `structural-claim`
 * even when the check reads it. `receipt-payload` is the shared receipt
 * payload-equality row, and it is the row that reads `payer`.
 * Names are the rows in `spec/notes/control-fields.md`.
 */
/** Frozen with its rows: the verifier reads its decisions from this table. */
export const DISPUTE_CHECK_CLAIMS: Readonly<Record<string, readonly string[]>> = freezeTable({
  chain: [],
  window: [],
  count: [],
  totals: ["amount", "currency"],
  "checkpoint-head": [],
  "checkpoint-chain": [],
  equivocation: [],
  "manifest-terms": ["amount", "currency", "payee"],
  "manifest-cover": [],
  "manifest-pin": [],
  "manifest-body": [],
  "hash-grammar": [],
  "ref-sieve": ["x402PaymentRef"],
  boundary: ["amount", "currency", "x402PaymentRef"],
  "duplicate-ref": ["x402PaymentRef"],
  "duplicate-nonce": ["x402PaymentRef"],
  "step-8-match": ["amount", "currency", "x402PaymentRef"],
  "step-8-completeness": ["x402PaymentRef"],
  "repeated-ref": ["amount", "currency", "x402PaymentRef"],
  beneficiary: ["payee"],
  "counterparty-unbound": [],
  countersign: ["payee"],
  delivery: [],
  aborted: [],
  "extract-rows": [],
  "extract-signature": [],
  "extract-scope": [],
  "issuer-pin": [],
  "retention-audience": [],
  "checkpoint-time-anchor": [],
  "extract-time-anchor": [],
  witness: [],
  "receipt-payload": ["amount", "currency", "payee", "payer", "x402PaymentRef"],
  "decision-match": [],
  "decision-expects-row": [],
  "decision-duplicate-ref": [],
  "decision-aggregate": [],
  "decision-chain": [],
  "decision-window": [],
});

function freezeTable(table: Record<string, string[]>): Readonly<Record<string, readonly string[]>> {
  for (const row of Object.values(table)) Object.freeze(row);
  return Object.freeze(table);
}

export type ClaimRow = {
  receiptHash: string;
  claims: readonly string[];
};

export type DisputeOpeningClaims = {
  disputeId: string;
  receiptHashes: readonly string[];
  opener: string;
  parties: readonly string[];
  claims: readonly ClaimRow[];
  checks: readonly string[];
};

export type DisputeOpening = {
  claims: DisputeOpeningClaims;
  coseHex: string;
  publicKeyPem: string;
  signature: string;
};

export type DisclosureClaims = {
  disputeId: string;
  recipient: string;
  receiptHashes: readonly string[];
  claims: readonly ClaimRow[];
  createdMs: number;
  retentionUntilMs: number;
  openingHash: string;
};

export type DisclosureRecord = {
  hybrid: 1;
  receipt: {
    claims: DisclosureClaims;
    coseHex: string;
    publicKeyPem: string;
    encoding: "cose";
    signature: string;
  };
  pqCoseHex: string;
};

export type RetentionClaims = {
  thumbprint: string;
  disputeId: string;
  claims: readonly string[];
  retentionUntilMs: number;
  checks: readonly string[];
  disclosureHash: string;
};

export type RecipientRetention = {
  claims: RetentionClaims;
  coseHex: string;
  publicKeyPem: string;
  signature: string;
};

/** core-08 Section 11 roots, plus arbiter keys the verifier pins. */
export type DisputeRoots = {
  issuerRootPem: string | readonly string[];
  payeeRootPem: string | readonly string[];
  arbiterPem: string | readonly string[];
};

export type OpeningVerifyResult =
  | { ok: true; claims: DisputeOpeningClaims; openingHash: string }
  | { ok: false; code: string };

export type DisclosureVerifyResult =
  | {
      ok: true;
      claims: DisclosureClaims;
      opening: DisputeOpeningClaims;
      coseBytes: Uint8Array;
      disclosureHash: string;
    }
  | { ok: false; code: string };

/**
 * `verifyDisclosureRecordWithPair`: on success the 0.22.x result and the pair
 * that verified the record; on failure the code `verifyDisclosureRecord`
 * returns for the same input.
 */
export type DisclosurePairResult =
  | {
      ok: true;
      claims: DisclosureClaims;
      opening: DisputeOpeningClaims;
      coseBytes: Uint8Array;
      disclosureHash: string;
      /** The Ed25519 and ML-DSA-87 keys that verified both halves of the record, as the policy holds them. */
      pair: HybridVerifiedPair;
    }
  | { ok: false; code: string };

/** The disclosure a retention statement is bound to, taken from one read. */
export type DisclosureBinding = {
  claims: DisclosureClaims;
  coseBytes: Uint8Array;
  disclosureHash: string;
};

export type RetentionVerifyResult =
  | { ok: true; claims: RetentionClaims }
  | { ok: false; code: string; claims?: RetentionClaims };

/** A dispute opening in the hybrid wrapper: the classic opening and an ML-DSA-87 half over its COSE_Sign1 octets. */
export type HybridDisputeOpening = {
  hybrid: 1;
  receipt: DisputeOpening;
  pqCoseHex: string;
};

/** A recipient retention statement in the hybrid wrapper. */
export type HybridRecipientRetention = {
  hybrid: 1;
  receipt: RecipientRetention;
  pqCoseHex: string;
};

/**
 * The caller's pairs for a hybrid opening, each a policy `createHybridPolicy`
 * built: the paying side, the paid side, and the arbiter. Only the `receipt`
 * role pairs are read.
 */
export type HybridDisputeRoots = {
  issuer: HybridPolicy;
  payee?: HybridPolicy;
  arbiter?: HybridPolicy;
};

/**
 * The 0.23.0 opening result with `detail`: the hybrid layer's detail for its
 * own codes, the empty string for a dispute code.
 */
export type HybridOpeningVerifyResult =
  | { ok: true; claims: DisputeOpeningClaims; openingHash: string }
  | { ok: false; code: string; detail: string };

/**
 * The 0.23.0 retention result with `detail`. `claims` is set on a refusal
 * only for `retention-until-exceeded` and `retention-claim-undisclosed`, after
 * both halves of the statement verified.
 */
export type HybridRetentionVerifyResult =
  | { ok: true; claims: RetentionClaims }
  | { ok: false; code: string; detail: string; claims?: RetentionClaims };

type Norm<T> = { ok: true; value: T } | { ok: false; code: string };

const MAX_ROWS = 256;
const MAX_NAMES = 32;

export function keyThumbprint(publicKeyPem: string): string {
  const der = toSpkiDer(publicKeyPem);
  if (der === null) throw new Error("cose-key-type");
  return createHash("sha256").update(der).digest("hex");
}

export function claimsReadByChecks(checks: readonly string[]): ReadonlySet<string> {
  const out = new Set<string>();
  for (const check of checks) {
    if (!Object.hasOwn(DISPUTE_CHECK_CLAIMS, check)) continue;
    const row = DISPUTE_CHECK_CLAIMS[check];
    for (const name of row) out.add(name);
  }
  return out;
}

export function disputeOpeningHash(opening: DisputeOpening): string {
  return sha256Hex(hexToBytes(opening.coseHex));
}

export function disclosureRecordHash(record: DisclosureRecord): string {
  return sha256Hex(hexToBytes(record.receipt.coseHex));
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sameHash(left: string, right: string): boolean {
  if (!isValidHashText(left) || !isValidHashText(right)) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function wellFormed(value: string): boolean {
  return (value as unknown as { isWellFormed(): boolean }).isWellFormed();
}

function textOk(value: string, max: number): boolean {
  if (value.length < 1 || value.length > max || !wellFormed(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

function claimNameOk(value: string): boolean {
  return /^[A-Za-z][A-Za-z0-9]*$/.test(value) && value.length <= 64;
}

function thrownCode(err: unknown): string {
  const message = err instanceof Error ? err.message : "";
  return /^[a-z0-9]+(-[a-z0-9]+)*$/.test(message) ? message : "dispute-shape";
}

function fail(code: string): Norm<never> {
  return { ok: false, code };
}

function pinList(value: string | readonly string[]): readonly string[] {
  return typeof value === "string" ? [value] : value;
}

function sortedCopy(values: readonly string[]): string[] | null {
  if (values.length > MAX_ROWS) return null;
  const copy = [...values];
  copy.sort();
  for (let i = 1; i < copy.length; i += 1) {
    if (copy[i] === copy[i - 1]) return null;
  }
  return copy;
}

function hashesOf(values: readonly string[]): Norm<string[]> {
  if (!Array.isArray(values) || values.length < 1) return fail("dispute-shape");
  for (const value of values) {
    if (!isValidHashText(value)) return fail("malformed-receipt-hash");
  }
  const sorted = sortedCopy(values);
  return sorted === null ? fail("dispute-shape") : { ok: true, value: sorted };
}

function thumbprintsOf(values: readonly string[], allowEmpty: boolean): Norm<string[]> {
  if (!Array.isArray(values)) return fail("dispute-shape");
  if (values.length === 0 && allowEmpty) return { ok: true, value: [] };
  for (const value of values) {
    if (!isValidHashText(value)) return fail("malformed-thumbprint");
  }
  const sorted = sortedCopy(values);
  return sorted === null ? fail("dispute-shape") : { ok: true, value: sorted };
}

function checksOf(values: readonly string[]): Norm<string[]> {
  if (!Array.isArray(values)) return fail("dispute-shape");
  for (const value of values) {
    if (typeof value !== "string" || !textOk(value, 64)) return fail("dispute-shape");
    if (!Object.hasOwn(DISPUTE_CHECK_CLAIMS, value)) return fail("unknown-check");
  }
  const sorted = sortedCopy(values);
  return sorted === null ? fail("dispute-shape") : { ok: true, value: sorted };
}

function namesOf(values: readonly string[]): Norm<string[]> {
  if (!Array.isArray(values) || values.length > MAX_NAMES) return fail("dispute-shape");
  for (const value of values) {
    if (typeof value !== "string" || !claimNameOk(value)) return fail("dispute-shape");
  }
  const sorted = sortedCopy(values);
  return sorted === null ? fail("dispute-shape") : { ok: true, value: sorted };
}

function rowsOf(rows: readonly ClaimRow[], receiptHashes: readonly string[]): Norm<ClaimRow[]> {
  if (!Array.isArray(rows) || rows.length !== receiptHashes.length) return fail("dispute-shape");
  const out: ClaimRow[] = [];
  for (const row of rows) {
    if (row === null || typeof row !== "object") return fail("dispute-shape");
    if (!isValidHashText(row.receiptHash)) return fail("malformed-receipt-hash");
    const names = namesOf(row.claims);
    if (!names.ok) return names;
    out.push({ receiptHash: row.receiptHash, claims: names.value });
  }
  out.sort((a, b) => (a.receiptHash < b.receiptHash ? -1 : a.receiptHash > b.receiptHash ? 1 : 0));
  for (let i = 1; i < out.length; i += 1) {
    if (out[i]!.receiptHash === out[i - 1]!.receiptHash) return fail("dispute-shape");
  }
  const seen = new Set(out.map((row) => row.receiptHash));
  for (const hash of receiptHashes) {
    if (!seen.has(hash)) return fail("dispute-shape");
  }
  return { ok: true, value: out };
}

function disputeIdOf(value: unknown, allowEmpty: boolean): Norm<string> {
  if (typeof value !== "string" || value === "") {
    return allowEmpty && value === "" ? { ok: true, value: "" } : fail("missing-dispute-id");
  }
  if (!textOk(value, 256)) return fail("dispute-shape");
  return { ok: true, value };
}

function ordered(raw: readonly string[], sorted: readonly string[]): boolean {
  if (raw.length !== sorted.length) return false;
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] !== sorted[i]) return false;
  }
  return true;
}

function orderedRows(raw: readonly ClaimRow[], sorted: readonly ClaimRow[]): boolean {
  if (raw.length !== sorted.length) return false;
  for (let i = 0; i < raw.length; i += 1) {
    const left = raw[i];
    const right = sorted[i];
    if (left === undefined || right === undefined) return false;
    if (left.receiptHash !== right.receiptHash || !ordered(left.claims, right.claims)) return false;
  }
  return true;
}

function samePlain(left: unknown, right: unknown): boolean {
  try {
    return canonical(left) === canonical(right);
  } catch {
    return false;
  }
}

function copiedStrings(values: readonly string[]): string[] | null {
  if (!Array.isArray(values)) return null;
  const out: string[] = [];
  for (const value of values) {
    if (typeof value !== "string") return null;
    out.push(value);
  }
  return out;
}

function copiedRows(rows: readonly ClaimRow[]): Array<{ receiptHash: string; claims: string[] }> | null {
  if (!Array.isArray(rows)) return null;
  const out: Array<{ receiptHash: string; claims: string[] }> = [];
  for (const row of rows) {
    if (row === null || typeof row !== "object") return null;
    if (typeof row.receiptHash !== "string") return null;
    const names = copiedStrings(row.claims);
    if (names === null) return null;
    out.push({ receiptHash: row.receiptHash, claims: names });
  }
  return out;
}

/** Own data, one read. A getter is not called. */
function ownData(value: object, key: string): { ok: true; value: unknown } | { ok: false } {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  if (desc === undefined || desc.get !== undefined || !("value" in desc)) return { ok: false };
  return { ok: true, value: desc.value };
}

function plainOpening(claims: DisputeOpeningClaims): Record<string, unknown> | null {
  if (claims === null || typeof claims !== "object") return null;
  const disputeId = ownData(claims, "disputeId");
  const receiptHashesRaw = ownData(claims, "receiptHashes");
  const opener = ownData(claims, "opener");
  const partiesRaw = ownData(claims, "parties");
  const rowsRaw = ownData(claims, "claims");
  const checksRaw = ownData(claims, "checks");
  if (!disputeId.ok || !receiptHashesRaw.ok || !opener.ok || !partiesRaw.ok || !rowsRaw.ok || !checksRaw.ok) return null;
  const receiptHashes = copiedStrings(receiptHashesRaw.value as readonly string[]);
  const parties = copiedStrings(partiesRaw.value as readonly string[]);
  const checks = copiedStrings(checksRaw.value as readonly string[]);
  const rows = copiedRows(rowsRaw.value as readonly ClaimRow[]);
  if (receiptHashes === null || parties === null || checks === null || rows === null) return null;
  return { disputeId: disputeId.value, receiptHashes, opener: opener.value, parties, claims: rows, checks };
}

function plainDisclosure(claims: DisclosureClaims): Record<string, unknown> | null {
  if (claims === null || typeof claims !== "object") return null;
  const disputeId = ownData(claims, "disputeId");
  const recipient = ownData(claims, "recipient");
  const receiptHashesRaw = ownData(claims, "receiptHashes");
  const rowsRaw = ownData(claims, "claims");
  const createdMs = ownData(claims, "createdMs");
  const retentionUntilMs = ownData(claims, "retentionUntilMs");
  const openingHash = ownData(claims, "openingHash");
  if (
    !disputeId.ok ||
    !recipient.ok ||
    !receiptHashesRaw.ok ||
    !rowsRaw.ok ||
    !createdMs.ok ||
    !retentionUntilMs.ok ||
    !openingHash.ok
  ) {
    return null;
  }
  const receiptHashes = copiedStrings(receiptHashesRaw.value as readonly string[]);
  const rows = copiedRows(rowsRaw.value as readonly ClaimRow[]);
  if (receiptHashes === null || rows === null) return null;
  return {
    disputeId: disputeId.value,
    recipient: recipient.value,
    receiptHashes,
    claims: rows,
    createdMs: createdMs.value,
    retentionUntilMs: retentionUntilMs.value,
    openingHash: openingHash.value,
  };
}

function plainRetention(claims: RetentionClaims): Record<string, unknown> | null {
  if (claims === null || typeof claims !== "object") return null;
  const thumbprint = ownData(claims, "thumbprint");
  const disputeId = ownData(claims, "disputeId");
  const namesRaw = ownData(claims, "claims");
  const retentionUntilMs = ownData(claims, "retentionUntilMs");
  const checksRaw = ownData(claims, "checks");
  const disclosureHash = ownData(claims, "disclosureHash");
  if (!thumbprint.ok || !disputeId.ok || !namesRaw.ok || !retentionUntilMs.ok || !checksRaw.ok || !disclosureHash.ok) {
    return null;
  }
  const names = copiedStrings(namesRaw.value as readonly string[]);
  const checks = copiedStrings(checksRaw.value as readonly string[]);
  if (names === null || checks === null) return null;
  return {
    thumbprint: thumbprint.value,
    disputeId: disputeId.value,
    claims: names,
    retentionUntilMs: retentionUntilMs.value,
    checks,
    disclosureHash: disclosureHash.value,
  };
}

function normalizeOpening(input: DisputeOpeningClaims, allowEmptyId: boolean): Norm<DisputeOpeningClaims> {
  const disputeId = disputeIdOf(input.disputeId, allowEmptyId);
  if (!disputeId.ok) return disputeId;
  const receiptHashes = hashesOf(input.receiptHashes);
  if (!receiptHashes.ok) return receiptHashes;
  if (!isValidHashText(input.opener)) return fail("malformed-thumbprint");
  const parties = thumbprintsOf(input.parties, true);
  if (!parties.ok) return parties;
  const rows = rowsOf(input.claims, receiptHashes.value);
  if (!rows.ok) return rows;
  const checks = checksOf(input.checks);
  if (!checks.ok) return checks;
  return {
    ok: true,
    value: {
      disputeId: disputeId.value,
      receiptHashes: receiptHashes.value,
      opener: input.opener,
      parties: parties.value,
      claims: rows.value,
      checks: checks.value,
    },
  };
}

function normalizeDisclosure(input: DisclosureClaims, allowEmptyId: boolean, refuseStructural: boolean): Norm<DisclosureClaims> {
  const disputeId = disputeIdOf(input.disputeId, allowEmptyId);
  if (!disputeId.ok) return disputeId;
  if (!isValidHashText(input.recipient)) return fail("malformed-thumbprint");
  const receiptHashes = hashesOf(input.receiptHashes);
  if (!receiptHashes.ok) return receiptHashes;
  const rows = rowsOf(input.claims, receiptHashes.value);
  if (!rows.ok) return rows;
  if (refuseStructural) {
    for (const row of rows.value) {
      for (const name of row.claims) {
        if (STRUCTURAL_CLAIMS.has(name)) return fail("structural-claim");
      }
    }
  }
  if (!isUintClaim(input.createdMs) || !isUintClaim(input.retentionUntilMs)) return fail("dispute-shape");
  if (!isValidHashText(input.openingHash)) return fail("dispute-shape");
  return {
    ok: true,
    value: {
      disputeId: disputeId.value,
      recipient: input.recipient,
      receiptHashes: receiptHashes.value,
      claims: rows.value,
      createdMs: input.createdMs,
      retentionUntilMs: input.retentionUntilMs,
      openingHash: input.openingHash,
    },
  };
}

function normalizeRetention(input: RetentionClaims): Norm<RetentionClaims> {
  if (!isValidHashText(input.thumbprint)) return fail("malformed-thumbprint");
  const disputeId = disputeIdOf(input.disputeId, false);
  if (!disputeId.ok) return disputeId;
  const claims = namesOf(input.claims);
  if (!claims.ok) return claims;
  if (!isUintClaim(input.retentionUntilMs)) return fail("dispute-shape");
  const checks = checksOf(input.checks);
  if (!checks.ok) return checks;
  if (!isValidHashText(input.disclosureHash)) return fail("dispute-shape");
  return {
    ok: true,
    value: {
      thumbprint: input.thumbprint,
      disputeId: disputeId.value,
      claims: claims.value,
      retentionUntilMs: input.retentionUntilMs,
      checks: checks.value,
      disclosureHash: input.disclosureHash,
    },
  };
}

function encodeRows(rows: readonly ClaimRow[]): CborVal[] {
  return rows.map((row) => [row.receiptHash, [...row.claims]]);
}

function encodeOpening(claims: DisputeOpeningClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [OPENING.disputeId, claims.disputeId],
      [OPENING.receiptHashes, [...claims.receiptHashes]],
      [OPENING.opener, claims.opener],
      [OPENING.parties, [...claims.parties]],
      [OPENING.claims, encodeRows(claims.claims)],
      [OPENING.checks, [...claims.checks]],
    ]),
  );
}

function encodeDisclosure(claims: DisclosureClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [DISCLOSURE.disputeId, claims.disputeId],
      [DISCLOSURE.recipient, claims.recipient],
      [DISCLOSURE.receiptHashes, [...claims.receiptHashes]],
      [DISCLOSURE.claims, encodeRows(claims.claims)],
      [DISCLOSURE.createdMs, claims.createdMs],
      [DISCLOSURE.retentionUntilMs, claims.retentionUntilMs],
      [DISCLOSURE.openingHash, claims.openingHash],
    ]),
  );
}

function encodeRetention(claims: RetentionClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [RETENTION.thumbprint, claims.thumbprint],
      [RETENTION.disputeId, claims.disputeId],
      [RETENTION.claims, [...claims.claims]],
      [RETENTION.retentionUntilMs, claims.retentionUntilMs],
      [RETENTION.checks, [...claims.checks]],
      [RETENTION.disclosureHash, claims.disclosureHash],
    ]),
  );
}

function textList(value: CborVal | undefined): string[] | null {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) return null;
  return value as string[];
}

function rowList(value: CborVal | undefined): ClaimRow[] | null {
  if (!Array.isArray(value)) return null;
  const rows: ClaimRow[] = [];
  for (const item of value) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== "string") return null;
    const names = textList(item[1]);
    if (names === null) return null;
    rows.push({ receiptHash: item[0], claims: names });
  }
  return rows;
}

function exactLabels(map: CborMap, labels: readonly number[]): boolean {
  if (map.$map.length !== labels.length) return false;
  for (const label of labels) {
    if (!map.$map.some(([key]) => key === label)) return false;
  }
  return true;
}

function readPayload(coseHex: string, contentType: string): Norm<{ payload: Uint8Array; bytes: Uint8Array }> {
  if (coseHex.length > 2 * CBOR_MAX_BYTES) return fail("cbor-too-large");
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(coseHex);
    const msg = decodeCoseSign1(bytes);
    const header = decodeProtectedHeader(msg.protectedHeader);
    if (header.contentType !== contentType) return fail("dispute-shape");
    return { ok: true, value: { payload: msg.payload, bytes } };
  } catch (err) {
    return fail(thrownCode(err));
  }
}

function openingFromPayload(payload: Uint8Array): Norm<DisputeOpeningClaims> {
  let map: CborMap;
  try {
    const decoded = decodeCbor(payload);
    if (!isCborMap(decoded)) return fail("dispute-shape");
    map = decoded;
  } catch (err) {
    return fail(thrownCode(err));
  }
  const id = mapGet(map, OPENING.disputeId);
  if (typeof id !== "string" || id === "") return fail("missing-dispute-id");
  if (!exactLabels(map, Object.values(OPENING))) return fail("dispute-shape");
  const receiptHashes = textList(mapGet(map, OPENING.receiptHashes));
  const parties = textList(mapGet(map, OPENING.parties));
  const rows = rowList(mapGet(map, OPENING.claims));
  const checks = textList(mapGet(map, OPENING.checks));
  const opener = mapGet(map, OPENING.opener);
  if (receiptHashes === null || parties === null || rows === null || checks === null || typeof opener !== "string") {
    return fail("dispute-shape");
  }
  const raw: DisputeOpeningClaims = { disputeId: id, receiptHashes, opener, parties, claims: rows, checks };
  const normalized = normalizeOpening(raw, false);
  if (!normalized.ok) return normalized;
  if (
    !ordered(raw.receiptHashes, normalized.value.receiptHashes) ||
    !ordered(raw.parties, normalized.value.parties) ||
    !ordered(raw.checks, normalized.value.checks) ||
    !orderedRows(raw.claims, normalized.value.claims)
  ) {
    return fail("dispute-shape");
  }
  return normalized;
}

function disclosureFromPayload(payload: Uint8Array, allowEmpty = false): Norm<DisclosureClaims> {
  let map: CborMap;
  try {
    const decoded = decodeCbor(payload);
    if (!isCborMap(decoded)) return fail("dispute-shape");
    map = decoded;
  } catch (err) {
    return fail(thrownCode(err));
  }
  const id = mapGet(map, DISCLOSURE.disputeId);
  if (typeof id !== "string") return fail("missing-dispute-id");
  if (id === "" && !allowEmpty) return fail("missing-dispute-id");
  if (!exactLabels(map, Object.values(DISCLOSURE))) return fail("dispute-shape");
  const recipient = mapGet(map, DISCLOSURE.recipient);
  const receiptHashes = textList(mapGet(map, DISCLOSURE.receiptHashes));
  const rows = rowList(mapGet(map, DISCLOSURE.claims));
  const checks = mapGet(map, DISCLOSURE.createdMs);
  const until = mapGet(map, DISCLOSURE.retentionUntilMs);
  const openingHash = mapGet(map, DISCLOSURE.openingHash);
  if (
    typeof recipient !== "string" ||
    receiptHashes === null ||
    rows === null ||
    typeof openingHash !== "string" ||
    typeof checks !== "number" ||
    typeof until !== "number"
  ) {
    return fail("dispute-shape");
  }
  const raw: DisclosureClaims = {
    disputeId: id,
    recipient,
    receiptHashes,
    claims: rows,
    createdMs: checks,
    retentionUntilMs: until,
    openingHash,
  };
  const normalized = normalizeDisclosure(raw, allowEmpty, false);
  if (!normalized.ok) return normalized;
  if (!ordered(raw.receiptHashes, normalized.value.receiptHashes) || !orderedRows(raw.claims, normalized.value.claims)) {
    return fail("dispute-shape");
  }
  return normalized;
}

function retentionFromPayload(payload: Uint8Array): Norm<RetentionClaims> {
  let map: CborMap;
  try {
    const decoded = decodeCbor(payload);
    if (!isCborMap(decoded)) return fail("dispute-shape");
    map = decoded;
  } catch (err) {
    return fail(thrownCode(err));
  }
  const id = mapGet(map, RETENTION.disputeId);
  if (typeof id !== "string" || id === "") return fail("retention-dispute-mismatch");
  if (!exactLabels(map, Object.values(RETENTION))) return fail("dispute-shape");
  const thumbprint = mapGet(map, RETENTION.thumbprint);
  const claims = textList(mapGet(map, RETENTION.claims));
  const until = mapGet(map, RETENTION.retentionUntilMs);
  const checks = textList(mapGet(map, RETENTION.checks));
  const disclosureHash = mapGet(map, RETENTION.disclosureHash);
  if (
    typeof thumbprint !== "string" ||
    claims === null ||
    typeof until !== "number" ||
    checks === null ||
    typeof disclosureHash !== "string"
  ) {
    return fail("dispute-shape");
  }
  const raw: RetentionClaims = {
    thumbprint,
    disputeId: id,
    claims,
    retentionUntilMs: until,
    checks,
    disclosureHash,
  };
  const normalized = normalizeRetention(raw);
  if (!normalized.ok) return normalized;
  if (
    !ordered(raw.claims, normalized.value.claims) ||
    !ordered(raw.checks, normalized.value.checks)
  ) {
    return fail("dispute-shape");
  }
  return normalized;
}

function sealOpening(claims: DisputeOpeningClaims, signer: Signer): DisputeOpening {
  const payload = encodeOpening(claims);
  const cose = signCoseSign1(payload, signer, CTY_DISPUTE_OPENING);
  const msg = decodeCoseSign1(cose);
  return {
    claims,
    coseHex: Buffer.from(cose).toString("hex"),
    publicKeyPem: signer.publicKeyPem,
    signature: Buffer.from(msg.signature).toString("base64"),
  };
}

function sealRetention(claims: RetentionClaims, signer: Signer): RecipientRetention {
  const payload = encodeRetention(claims);
  const cose = signCoseSign1(payload, signer, CTY_RECIPIENT_RETENTION);
  const msg = decodeCoseSign1(cose);
  return {
    claims,
    coseHex: Buffer.from(cose).toString("hex"),
    publicKeyPem: signer.publicKeyPem,
    signature: Buffer.from(msg.signature).toString("base64"),
  };
}

type PinSnap = {
  issuerRootPem: readonly string[];
  payeeRootPem: readonly string[];
  arbiterPem: readonly string[];
};

/** One copy of a pin list. A string and an array are both accepted; a later read is not. */
function copyPinList(value: unknown): string[] | null {
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) return null;
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") out.push(item);
  }
  return out;
}

/** Each pin field is read once. The copies are what every later check uses. */
function snapshotRoots(pins: DisputeRoots): PinSnap | null {
  if (pins === null || typeof pins !== "object") return null;
  const issuerRootPem = copyPinList(pins.issuerRootPem);
  const payeeRootPem = copyPinList(pins.payeeRootPem);
  const arbiterPem = copyPinList(pins.arbiterPem);
  if (issuerRootPem === null || payeeRootPem === null || arbiterPem === null) return null;
  return { issuerRootPem, payeeRootPem, arbiterPem };
}

/** One iteration of the caller's list. Later membership tests use the copy. */
function snapshotHeld(held: readonly string[]): string[] | null {
  if (!Array.isArray(held)) return null;
  const out: string[] = [];
  for (const item of held) {
    if (typeof item !== "string") return null;
    out.push(item);
  }
  return out;
}

function pinThatVerifies(bytes: Uint8Array, contentType: string, pins: PinSnap): string | null {
  for (const list of [pins.issuerRootPem, pins.payeeRootPem, pins.arbiterPem]) {
    for (const pem of pinList(list)) {
      if (typeof pem === "string" && verifyCoseSign1(bytes, pem, contentType)) return pem;
    }
  }
  return null;
}

function thumbOrNull(pem: string): string | null {
  try {
    return keyThumbprint(pem);
  } catch {
    return null;
  }
}

export function signDisputeOpening(
  claims: DisputeOpeningClaims,
  key: string | Signer,
  publicKeyPem?: string,
): DisputeOpening {
  const signer = asSigner(key, publicKeyPem);
  const normalized = normalizeOpening(claims, false);
  if (!normalized.ok) throw new Error(normalized.code);
  if (normalized.value.opener !== keyThumbprint(signer.publicKeyPem)) throw new Error("opener-mismatch");
  return sealOpening(normalized.value, signer);
}

/** Adversary helper. Signs a body the honest opener refuses. */
export function signDisputeOpeningUnchecked(
  claims: DisputeOpeningClaims,
  key: string | Signer,
  publicKeyPem?: string,
): DisputeOpening {
  const signer = asSigner(key, publicKeyPem);
  const normalized = normalizeOpening(claims, true);
  if (!normalized.ok) throw new Error(normalized.code);
  return sealOpening(normalized.value, signer);
}

export function verifyDisputeOpening(
  opening: DisputeOpening,
  pins: DisputeRoots,
  heldReceiptHashes: readonly string[],
): OpeningVerifyResult {
  try {
    const pinSnap = snapshotRoots(pins);
    const heldSnap = snapshotHeld(heldReceiptHashes);
    if (pinSnap === null || heldSnap === null) return { ok: false, code: "dispute-shape" };
    return verifyDisputeOpeningInner(opening, pinSnap, heldSnap);
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

function snapshotOpening(opening: unknown): { coseHex: string; claims: DisputeOpeningClaims } | null {
  if (opening === null || typeof opening !== "object") return null;
  const coseHex = ownData(opening, "coseHex");
  const claims = ownData(opening, "claims");
  if (!coseHex.ok || typeof coseHex.value !== "string") return null;
  if (!claims.ok || claims.value === null || typeof claims.value !== "object") return null;
  return { coseHex: coseHex.value, claims: claims.value as DisputeOpeningClaims };
}

/**
 * Whether a disclosure record has a wrapper member other than `hybrid`,
 * `receipt` and `pqCoseHex`, as pq-hybrid-01 reads a wrapper: an enumerable
 * own string key (`Object.keys`). It runs after the record's shape is read,
 * and reads the key list once; only a key outside the three is read again,
 * for its enumerability.
 */
function hasExtraWrapperMember(record: object): boolean {
  // An index loop and plain comparisons: no iterator, no Set method, nothing
  // read from a prototype the caller may have changed.
  const keys = Reflect.ownKeys(record);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key !== "string" || key === "hybrid" || key === "receipt" || key === "pqCoseHex") continue;
    const desc = Reflect.getOwnPropertyDescriptor(record, key);
    if (desc !== undefined && desc.enumerable === true) return true;
  }
  return false;
}

function snapshotDisclosureRecord(record: unknown): DisclosureRecord | null {
  if (record === null || typeof record !== "object") return null;
  const hybrid = ownData(record, "hybrid");
  const pq = ownData(record, "pqCoseHex");
  const receipt = ownData(record, "receipt");
  if (!hybrid.ok || hybrid.value !== 1 || !pq.ok || typeof pq.value !== "string") return null;
  if (!receipt.ok || receipt.value === null || typeof receipt.value !== "object") return null;
  const body = receipt.value as object;
  const claims = ownData(body, "claims");
  const coseHex = ownData(body, "coseHex");
  const publicKeyPem = ownData(body, "publicKeyPem");
  const encoding = ownData(body, "encoding");
  const signature = ownData(body, "signature");
  if (!claims.ok || claims.value === null || typeof claims.value !== "object") return null;
  if (!coseHex.ok || typeof coseHex.value !== "string") return null;
  if (!publicKeyPem.ok || typeof publicKeyPem.value !== "string") return null;
  if (!encoding.ok || encoding.value !== "cose") return null;
  if (!signature.ok || typeof signature.value !== "string") return null;
  return {
    hybrid: 1,
    pqCoseHex: pq.value,
    receipt: {
      claims: claims.value as DisclosureClaims,
      coseHex: coseHex.value,
      publicKeyPem: publicKeyPem.value,
      encoding: "cose",
      signature: signature.value,
    },
  };
}

function snapshotRetention(statement: unknown): { coseHex: string; publicKeyPem: string; claims: RetentionClaims } | null {
  if (statement === null || typeof statement !== "object") return null;
  const coseHex = ownData(statement, "coseHex");
  const publicKeyPem = ownData(statement, "publicKeyPem");
  const claims = ownData(statement, "claims");
  if (!coseHex.ok || typeof coseHex.value !== "string") return null;
  if (!publicKeyPem.ok || typeof publicKeyPem.value !== "string") return null;
  if (!claims.ok || claims.value === null || typeof claims.value !== "object") return null;
  return { coseHex: coseHex.value, publicKeyPem: publicKeyPem.value, claims: claims.value as RetentionClaims };
}

/** The disclosure inside these bytes. The caller's claims are not the source. */
function disclosureFromCoseBytes(coseBytes: Uint8Array): Norm<{ claims: DisclosureClaims; hash: string }> {
  if (!(coseBytes instanceof Uint8Array)) return fail("dispute-shape");
  if (coseBytes.byteLength > CBOR_MAX_BYTES) return fail("cbor-too-large");
  try {
    const msg = decodeCoseSign1(coseBytes);
    const header = decodeProtectedHeader(msg.protectedHeader);
    if (header.contentType !== CTY_DISCLOSURE_RECORD) return fail("dispute-shape");
    const decoded = disclosureFromPayload(msg.payload);
    if (!decoded.ok) return decoded;
    return { ok: true, value: { claims: decoded.value, hash: sha256Hex(coseBytes) } };
  } catch (err) {
    return fail(thrownCode(err));
  }
}

function verifyDisputeOpeningInner(
  opening: DisputeOpening,
  pins: PinSnap,
  heldReceiptHashes: readonly string[],
): OpeningVerifyResult {
  const snap = snapshotOpening(opening);
  if (snap === null) return { ok: false, code: "dispute-shape" };
  const opened = readPayload(snap.coseHex, CTY_DISPUTE_OPENING);
  if (!opened.ok) return opened;
  const decoded = openingFromPayload(opened.value.payload);
  if (!decoded.ok) return decoded;
  const presented = plainOpening(snap.claims);
  const signed = plainOpening(decoded.value);
  if (presented === null || signed === null || !samePlain(presented, signed)) {
    return { ok: false, code: "dispute-shape" };
  }
  const signerPem = pinThatVerifies(opened.value.bytes, CTY_DISPUTE_OPENING, pins);
  if (signerPem === null) return { ok: false, code: "unpinned-signer" };
  if (keyThumbprint(signerPem) !== decoded.value.opener) return { ok: false, code: "opener-mismatch" };
  const held = new Set(heldReceiptHashes);
  for (const hash of decoded.value.receiptHashes) {
    if (!held.has(hash)) return { ok: false, code: "receipt-unheld" };
  }
  return { ok: true, claims: decoded.value, openingHash: sha256Hex(opened.value.bytes) };
}

function disclosurePayloadOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  if (nested.encoding !== "cose") return { ok: false, code: "pq-suite-mismatch", detail: "encoding" };
  const presented = nested.claims;
  if (presented === null || typeof presented !== "object" || Array.isArray(presented)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  const decoded = disclosureFromPayload(payload, true);
  if (!decoded.ok) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  const signedClaims = plainDisclosure(decoded.value);
  const presentedClaims = plainDisclosure(presented as DisclosureClaims);
  if (signedClaims === null || presentedClaims === null || !samePlain(signedClaims, presentedClaims)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  return null;
}

function sealDisclosure(claims: DisclosureClaims, signer: Signer, pqSigner: PqSigner): DisclosureRecord {
  const payload = encodeDisclosure(claims);
  assertHybridPayloadBound(payload);
  const cose = signCoseSign1(payload, signer, CTY_DISCLOSURE_RECORD);
  const pq = signPqCoseSign1(cose, pqSigner, CTY_DISCLOSURE_RECORD);
  const msg = decodeCoseSign1(cose);
  const record: DisclosureRecord = {
    hybrid: 1,
    receipt: {
      claims,
      coseHex: Buffer.from(cose).toString("hex"),
      publicKeyPem: signer.publicKeyPem,
      encoding: "cose",
      signature: Buffer.from(msg.signature).toString("base64"),
    },
    pqCoseHex: Buffer.from(pq).toString("hex"),
  };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "disclosure-self-check",
    receiptPairs: [{ ed25519Spki: signer.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: signer.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
  });
  if (!created.ok) throw new Error(created.code);
  const verified = verifyHybridEnvelope(record, created.policy, "receipt", CTY_DISCLOSURE_RECORD, disclosurePayloadOk);
  if (!verified.ok) throw new Error("pq-signer-failed");
  return record;
}

export function signDisclosureRecord(
  claims: DisclosureClaims,
  signer: Signer,
  pqSigner: PqSigner,
): DisclosureRecord {
  const normalized = normalizeDisclosure(claims, false, true);
  if (!normalized.ok) throw new Error(normalized.code);
  return sealDisclosure(normalized.value, signer, pqSigner);
}

/** Adversary helper. Signs a disclosure the honest signer refuses. */
export function signDisclosureRecordUnchecked(
  claims: DisclosureClaims,
  signer: Signer,
  pqSigner: PqSigner,
): DisclosureRecord {
  const normalized = normalizeDisclosure(claims, true, false);
  if (!normalized.ok) throw new Error(normalized.code);
  return sealDisclosure(normalized.value, signer, pqSigner);
}

/**
 * A disclosed claim is refused by the first name that applies:
 * structural, then outside the opening's request, then outside the
 * claims the opening's checks read.
 */
function claimRefusal(name: string, requested: ReadonlySet<string>, readable: ReadonlySet<string>): string | null {
  if (STRUCTURAL_CLAIMS.has(name)) return "structural-claim";
  if (!requested.has(name)) return "claim-not-requested";
  if (!readable.has(name)) return "claim-outside-check";
  return null;
}

function allowedRecipients(opening: DisputeOpeningClaims, pins: PinSnap): Set<string> {
  const allowed = new Set<string>(opening.parties);
  allowed.add(opening.opener);
  for (const pem of pinList(pins.arbiterPem)) {
    if (typeof pem !== "string") continue;
    const thumb = thumbOrNull(pem);
    if (thumb !== null) allowed.add(thumb);
  }
  return allowed;
}

export function verifyDisclosureRecord(
  record: DisclosureRecord,
  opening: DisputeOpening,
  policy: HybridPolicy,
  pins: DisputeRoots,
  heldReceiptHashes: readonly string[],
): DisclosureVerifyResult {
  try {
    const pinSnap = snapshotRoots(pins);
    const heldSnap = snapshotHeld(heldReceiptHashes);
    if (pinSnap === null || heldSnap === null) return { ok: false, code: "dispute-shape" };
    return verifyDisclosureRecordInner(record, opening, policy, pinSnap, heldSnap);
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

/**
 * `verifyDisclosureRecord` that also returns the pair that verified the
 * record. The same inputs, the same reads and the same refusal codes, through
 * the same inner path; the pair is the one `verifyHybridEnvelopeWithPair`
 * returned for the copy that path verified, and the record is not read again.
 */
export function verifyDisclosureRecordWithPair(
  record: DisclosureRecord,
  opening: DisputeOpening,
  policy: HybridPolicy,
  pins: DisputeRoots,
  heldReceiptHashes: readonly string[],
): DisclosurePairResult {
  try {
    const pinSnap = snapshotRoots(pins);
    const heldSnap = snapshotHeld(heldReceiptHashes);
    if (pinSnap === null || heldSnap === null) return { ok: false, code: "dispute-shape" };
    const box: PairBox = { pair: null };
    const verified = verifyDisclosureRecordInner(record, opening, policy, pinSnap, heldSnap, box);
    if (!verified.ok) return verified;
    // The inner path fills the box before any success; an empty box is not a success.
    if (box.pair === null) return { ok: false, code: "dispute-shape" };
    return {
      ok: true,
      claims: verified.claims,
      opening: verified.opening,
      coseBytes: verified.coseBytes,
      disclosureHash: verified.disclosureHash,
      pair: box.pair,
    };
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

/** Where the inner path puts the pair that verified the record, for the caller that made the box. */
type PairBox = { pair: HybridVerifiedPair | null };

function verifyDisclosureRecordInner(
  record: DisclosureRecord,
  opening: DisputeOpening,
  policy: HybridPolicy,
  pins: PinSnap,
  heldReceiptHashes: readonly string[],
  box?: PairBox,
): DisclosureVerifyResult {
  const snap = snapshotDisclosureRecord(record);
  if (snap === null) return { ok: false, code: "dispute-shape" };
  if (hasExtraWrapperMember(record as object)) return { ok: false, code: "pq-suite-mismatch" };
  const hybrid = verifyHybridEnvelopeWithPair(snap, policy, "receipt", CTY_DISCLOSURE_RECORD, disclosurePayloadOk);
  if (!hybrid.ok) return { ok: false, code: hybrid.code };
  if (box !== undefined) {
    Object.defineProperty(box, "pair", { value: hybrid.pair, enumerable: true, writable: true, configurable: true });
  }
  const opened = readPayload(snap.receipt.coseHex, CTY_DISCLOSURE_RECORD);
  if (!opened.ok) return opened;
  const decoded = disclosureFromPayload(opened.value.payload);
  if (!decoded.ok) return decoded;
  const verifiedOpening = verifyDisputeOpeningInner(opening, pins, heldReceiptHashes);
  if (!verifiedOpening.ok || !sameHash(decoded.value.openingHash, verifiedOpening.openingHash)) {
    return { ok: false, code: "opening-unverified" };
  }
  const refusal = bindToOpening(
    decoded.value,
    verifiedOpening.claims,
    allowedRecipients(verifiedOpening.claims, pins),
    heldReceiptHashes,
  );
  if (refusal !== null) return { ok: false, code: refusal };
  return {
    ok: true,
    claims: decoded.value,
    opening: verifiedOpening.claims,
    coseBytes: opened.value.bytes,
    disclosureHash: sha256Hex(opened.value.bytes),
  };
}

/**
 * The record's signed claims against the verified opening: the dispute, the
 * recipient, and each claim row. The refusal code, or null when the record is
 * bound to the opening.
 */
function bindToOpening(
  disclosed: DisclosureClaims,
  opening: DisputeOpeningClaims,
  allowed: ReadonlySet<string>,
  heldReceiptHashes: readonly string[],
): string | null {
  if (disclosed.disputeId !== opening.disputeId) return "dispute-id-mismatch";
  if (!allowed.has(disclosed.recipient)) return "recipient-not-party";
  const requestedByHash = new Map(opening.claims.map((row) => [row.receiptHash, new Set(row.claims)]));
  const readable = claimsReadByChecks(opening.checks);
  const openedHashes = new Set(opening.receiptHashes);
  const held = new Set(heldReceiptHashes);
  for (const row of disclosed.claims) {
    if (!openedHashes.has(row.receiptHash) || !held.has(row.receiptHash)) return "receipt-unheld";
    const requested = requestedByHash.get(row.receiptHash);
    for (const name of row.claims) {
      const refusal = claimRefusal(name, requested ?? new Set<string>(), readable);
      if (refusal !== null) return refusal;
    }
  }
  return null;
}

export function signRecipientRetention(
  claims: RetentionClaims,
  key: string | Signer,
  publicKeyPem?: string,
): RecipientRetention {
  const signer = asSigner(key, publicKeyPem);
  const normalized = normalizeRetention(claims);
  if (!normalized.ok) throw new Error(normalized.code);
  if (normalized.value.thumbprint !== keyThumbprint(signer.publicKeyPem)) {
    throw new Error("retention-thumbprint-mismatch");
  }
  return sealRetention(normalized.value, signer);
}

function disclosureCoseHex(disclosure: DisclosureRecord): string | null {
  if (disclosure === null || typeof disclosure !== "object") return null;
  const receipt = Object.getOwnPropertyDescriptor(disclosure, "receipt");
  const receiptValue = receipt !== undefined && "value" in receipt ? receipt.value : receipt?.get?.call(disclosure);
  if (receiptValue === null || typeof receiptValue !== "object") return null;
  const hex = Object.getOwnPropertyDescriptor(receiptValue, "coseHex");
  const value = hex !== undefined && "value" in hex ? hex.value : hex?.get?.call(receiptValue);
  return typeof value === "string" ? value : null;
}

export function verifyRecipientRetention(
  statement: RecipientRetention,
  disclosure: DisclosureRecord,
): RetentionVerifyResult {
  try {
    const coseHex = disclosureCoseHex(disclosure);
    if (coseHex === null) return { ok: false, code: "dispute-shape" };
    const disclosed = readPayload(coseHex, CTY_DISCLOSURE_RECORD);
    if (!disclosed.ok) return disclosed;
    const disclosedClaims = disclosureFromPayload(disclosed.value.payload);
    if (!disclosedClaims.ok) return { ok: false, code: "dispute-shape" };
    return verifyRecipientRetentionBound(statement, {
      claims: disclosedClaims.value,
      coseBytes: disclosed.value.bytes,
      disclosureHash: sha256Hex(disclosed.value.bytes),
    });
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

/**
 * Judge a retention statement against a disclosure already read once.
 * Does not touch the disclosure object again.
 */
export function verifyRecipientRetentionBound(
  statement: RecipientRetention,
  bound: DisclosureBinding,
): RetentionVerifyResult {
  try {
    const snap = snapshotRetention(statement);
    if (snap === null || bound === null || typeof bound !== "object") return { ok: false, code: "dispute-shape" };
    const coseBytes = ownData(bound, "coseBytes");
    const disclosureHash = ownData(bound, "disclosureHash");
    const presentedClaims = ownData(bound, "claims");
    if (!coseBytes.ok || !(coseBytes.value instanceof Uint8Array)) return { ok: false, code: "dispute-shape" };
    if (!disclosureHash.ok || typeof disclosureHash.value !== "string") return { ok: false, code: "dispute-shape" };
    if (!presentedClaims.ok || presentedClaims.value === null || typeof presentedClaims.value !== "object") {
      return { ok: false, code: "dispute-shape" };
    }
    const derived = disclosureFromCoseBytes(coseBytes.value);
    if (!derived.ok) return derived;
    if (!sameHash(derived.value.hash, disclosureHash.value)) return { ok: false, code: "retention-record-hash" };
    const callerPlain = plainDisclosure(presentedClaims.value as DisclosureClaims);
    const derivedPlain = plainDisclosure(derived.value.claims);
    if (callerPlain === null || derivedPlain === null || !samePlain(callerPlain, derivedPlain)) {
      return { ok: false, code: "dispute-shape" };
    }
    const opened = readPayload(snap.coseHex, CTY_RECIPIENT_RETENTION);
    if (!opened.ok) return opened;
    const decoded = retentionFromPayload(opened.value.payload);
    if (!decoded.ok) return decoded;
    const presented = plainRetention(snap.claims);
    const signed = plainRetention(decoded.value);
    if (presented === null || signed === null || !samePlain(presented, signed)) {
      return { ok: false, code: "dispute-shape" };
    }
    const pem = snap.publicKeyPem;
    if (decoded.value.disputeId !== derived.value.claims.disputeId) {
      return { ok: false, code: "retention-dispute-mismatch" };
    }
    if (decoded.value.thumbprint !== derived.value.claims.recipient) {
      return { ok: false, code: "retention-thumbprint-mismatch" };
    }
    if (!verifyCoseSign1(opened.value.bytes, pem, CTY_RECIPIENT_RETENTION)) {
      return { ok: false, code: "retention-signature" };
    }
    if (keyThumbprint(pem) !== decoded.value.thumbprint) {
      return { ok: false, code: "retention-thumbprint-mismatch" };
    }
    if (!sameHash(decoded.value.disclosureHash, derived.value.hash)) {
      return { ok: false, code: "retention-record-hash" };
    }
    if (decoded.value.retentionUntilMs > derived.value.claims.retentionUntilMs) {
      return { ok: false, code: "retention-until-exceeded", claims: decoded.value };
    }
    const disclosedNames = new Set<string>();
    for (const row of derived.value.claims.claims) {
      for (const name of row.claims) disclosedNames.add(name);
    }
    for (const name of decoded.value.claims) {
      if (!disclosedNames.has(name)) return { ok: false, code: "retention-claim-undisclosed", claims: decoded.value };
    }
    return { ok: true, claims: decoded.value };
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

type HybridDisputeRefusal = { ok: false; code: string; detail: string };

function refuse(code: string, detail = ""): HybridDisputeRefusal {
  return { ok: false, code, detail };
}

/** The hybrid layer's claims hook. The dispute grammar is checked after both halves verified. */
function noClaimsCheck(): null {
  return null;
}

/**
 * A policy `createHybridPolicy` built: pinned, and an instance of the class.
 * Nothing on the value is read or called.
 */
function builtPolicy(value: unknown): value is HybridPolicy {
  if (value === null || typeof value !== "object") return false;
  return isPinnedPolicy(value as HybridPolicy) && value instanceof HybridPolicy;
}

function plainPrototype(value: object): boolean {
  const proto = Reflect.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Every own member of a presented object, each read once by its descriptor.
 * A symbol key, an accessor, or a non-enumerable member refuses the object;
 * a getter is never called.
 */
function dataMembers(value: object): Map<string, unknown> | null {
  const out = new Map<string, unknown>();
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") return null;
    const desc = Reflect.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
    out.set(key, desc.value);
  }
  return out;
}

function dataCopy(members: ReadonlyMap<string, unknown>): Record<string, unknown> {
  const copy = Object.create(null) as Record<string, unknown>;
  for (const [key, value] of members) {
    Object.defineProperty(copy, key, { value, enumerable: true, writable: false, configurable: false });
  }
  return copy;
}

/**
 * A copy of presented claims as plain data: objects with a plain prototype and
 * data members only, arrays of index members only and at most
 * `CBOR_MAX_ELEMENTS` long, checked before their elements are read.
 */
function plainCopy(value: unknown, depth: number): { ok: true; value: unknown } | { ok: false } {
  if (value === null || typeof value !== "object") return { ok: true, value };
  if (depth === 0) return { ok: false };
  if (Array.isArray(value)) {
    if (Reflect.getPrototypeOf(value) !== Array.prototype) return { ok: false };
    const length = Reflect.getOwnPropertyDescriptor(value, "length");
    if (length === undefined || typeof length.value !== "number" || length.value > CBOR_MAX_ELEMENTS) return { ok: false };
    const count = length.value;
    if (Reflect.ownKeys(value).length !== count + 1) return { ok: false };
    const items: unknown[] = [];
    for (let i = 0; i < count; i += 1) {
      const desc = Reflect.getOwnPropertyDescriptor(value, String(i));
      if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return { ok: false };
      const item = plainCopy(desc.value, depth - 1);
      if (!item.ok) return item;
      items.push(item.value);
    }
    return { ok: true, value: items };
  }
  if (!plainPrototype(value)) return { ok: false };
  const members = dataMembers(value);
  if (members === null) return { ok: false };
  const out: Record<string, unknown> = {};
  for (const [key, member] of members) {
    const item = plainCopy(member, depth - 1);
    if (!item.ok) return item;
    Object.defineProperty(out, key, { value: item.value, enumerable: true, writable: true, configurable: true });
  }
  return { ok: true, value: out };
}

/** The members of the classic opening and of the classic retention statement. */
const CLASSIC_MEMBERS = new Set(["claims", "coseHex", "publicKeyPem", "signature"]);

/** The depth of the presented claims: an object of rows, a row, and its list of names. */
const CLAIMS_DEPTH = 4;

/**
 * The classic half, copied once. Its members are the classic record's;
 * `publicKeyPem` and `signature` are unsigned and are not acceptance
 * conditions, the pair comes from the caller's policy.
 */
function readClassicHalf(value: object): Record<string, unknown> | null {
  if (!plainPrototype(value)) return null;
  const members = dataMembers(value);
  if (members === null) return null;
  for (const [key, member] of members) {
    if (!CLASSIC_MEMBERS.has(key)) return null;
    if ((key === "publicKeyPem" || key === "signature") && typeof member !== "string") return null;
  }
  if (members.has("claims")) {
    const claims = plainCopy(members.get("claims"), CLAIMS_DEPTH);
    if (!claims.ok) return null;
    members.set("claims", claims.value);
  }
  return dataCopy(members);
}

type WrapperCopy = { ok: true; copy: Record<string, unknown> } | HybridDisputeRefusal;

/**
 * The presented wrapper, copied once before the hybrid layer reads it. The
 * copy keeps the wrapper's own shape, so the hybrid layer decides by that
 * shape: a bare classic record is `legacy-object`, a wrapper without its PQ
 * half is `pq-absent`, and another member is `wrapper-members`.
 */
function readWrapper(evidence: unknown): WrapperCopy {
  let members: Map<string, unknown> | null;
  try {
    if (evidence === null || typeof evidence !== "object" || Array.isArray(evidence) || !plainPrototype(evidence)) {
      return refuse("pq-suite-mismatch", "wrapper-type");
    }
  } catch {
    return refuse("pq-suite-mismatch", "wrapper-type");
  }
  try {
    members = dataMembers(evidence);
  } catch {
    members = null;
  }
  if (members === null) return refuse("pq-suite-mismatch", "wrapper-members");
  const receipt = members.get("receipt");
  if (receipt !== null && typeof receipt === "object" && !Array.isArray(receipt)) {
    const classic = readClassicHalf(receipt);
    if (classic === null) return refuse("dispute-shape");
    members.set("receipt", classic);
  }
  return { ok: true, copy: dataCopy(members) };
}

/** Both halves under one policy's `receipt` pairs; the pair that verified them. */
function bothHalves(
  copy: Record<string, unknown>,
  policy: HybridPolicy,
  contentType: string,
): { ok: true; pair: HybridVerifiedPair } | HybridDisputeRefusal {
  const verified = verifyHybridEnvelopeWithPair(copy, policy, "receipt", contentType, noClaimsCheck);
  if (verified.ok) return { ok: true, pair: verified.pair };
  return refuse(verified.code, verified.detail);
}

/** The thumbprint of the Ed25519 half of a verified pair: SHA-256 of its SPKI DER. */
function pairThumbprint(pair: HybridVerifiedPair): string {
  return sha256Hex(pair.edKey.export({ type: "spki", format: "der" }));
}

/** The classic half of a copy that passed the hybrid layer. */
function classicOf(copy: Record<string, unknown>): { coseHex: string; claims: unknown } {
  const receipt = copy.receipt as Record<string, unknown>;
  return { coseHex: receipt.coseHex as string, claims: receipt.claims };
}

function sealHybrid<T extends { coseHex: string }>(
  classic: T,
  signer: Signer,
  pqSigner: PqSigner,
  contentType: string,
): { hybrid: 1; receipt: T; pqCoseHex: string } {
  const pq = signPqCoseSign1(hexToBytes(classic.coseHex), pqSigner, contentType);
  const record = { hybrid: 1 as const, receipt: classic, pqCoseHex: Buffer.from(pq).toString("hex") };
  const pair = { ed25519Spki: signer.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "dispute-self-check",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  });
  if (!created.ok) throw new Error(created.code);
  const verified = verifyHybridEnvelope(record, created.policy, "receipt", contentType, noClaimsCheck);
  if (!verified.ok) throw new Error("pq-signer-failed");
  return record;
}

/**
 * The hybrid dispute opening: the classic opening `signDisputeOpening` makes,
 * and an ML-DSA-87 half over its octets, both with the dispute opening content
 * type. `openingHash` stays the hash of the classic octets.
 */
export function signHybridDisputeOpening(
  claims: DisputeOpeningClaims,
  signer: Signer,
  pqSigner: PqSigner,
): HybridDisputeOpening {
  const normalized = normalizeOpening(claims, false);
  if (!normalized.ok) throw new Error(normalized.code);
  if (normalized.value.opener !== keyThumbprint(signer.publicKeyPem)) throw new Error("opener-mismatch");
  assertHybridPayloadBound(encodeOpening(normalized.value));
  return sealHybrid(sealOpening(normalized.value, signer), signer, pqSigner, CTY_DISPUTE_OPENING);
}

/** The hybrid retention statement, signed by the recipient's pair. */
export function signHybridRecipientRetention(
  claims: RetentionClaims,
  signer: Signer,
  pqSigner: PqSigner,
): HybridRecipientRetention {
  const normalized = normalizeRetention(claims);
  if (!normalized.ok) throw new Error(normalized.code);
  if (normalized.value.thumbprint !== keyThumbprint(signer.publicKeyPem)) {
    throw new Error("retention-thumbprint-mismatch");
  }
  assertHybridPayloadBound(encodeRetention(normalized.value));
  return sealHybrid(sealRetention(normalized.value, signer), signer, pqSigner, CTY_RECIPIENT_RETENTION);
}

const ROOT_NAMES = ["issuer", "payee", "arbiter"] as const;

/**
 * `roots` read once, before any evidence: a plain object whose own keys are
 * `issuer`, `payee`, and `arbiter` only, each an own data member (a getter is
 * never called), `issuer` present, and each present member a policy
 * `createHybridPolicy` built. `undefined` counts as absent. The policies are
 * returned in that order.
 */
type RootsRead = { ok: true; policies: HybridPolicy[]; arbiter: HybridPolicy | undefined };

function readRoots(roots: unknown): RootsRead | HybridDisputeRefusal {
  try {
    return readRootsOnce(roots);
  } catch {
    return refuse("hybrid-policy-invalid", "roots");
  }
}

function readRootsOnce(roots: unknown): RootsRead | HybridDisputeRefusal {
  if (roots === null || typeof roots !== "object" || !plainPrototype(roots)) return refuse("hybrid-policy-invalid", "roots");
  const keys = Reflect.ownKeys(roots);
  for (const key of keys) {
    if (typeof key !== "string" || !(ROOT_NAMES as readonly string[]).includes(key)) {
      return refuse("hybrid-policy-invalid", "roots");
    }
  }
  const values = new Map<string, unknown>();
  for (const name of ROOT_NAMES) {
    if (!keys.includes(name)) continue;
    const desc = Reflect.getOwnPropertyDescriptor(roots, name);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) {
      return refuse("hybrid-policy-invalid", `roots.${name}`);
    }
    if (desc.value !== undefined) values.set(name, desc.value);
  }
  if (!values.has("issuer")) return refuse("hybrid-policy-invalid", "roots.issuer");
  const policies: HybridPolicy[] = [];
  for (const name of ROOT_NAMES) {
    if (!values.has(name)) continue;
    const value = values.get(name);
    if (!builtPolicy(value)) return refuse("hybrid-policy-invalid", `roots.${name}`);
    policies.push(value);
  }
  const arbiter = values.get("arbiter");
  return { ok: true, policies, arbiter: arbiter === undefined ? undefined : (arbiter as HybridPolicy) };
}

/**
 * Both halves under the roots, in the order issuer, payee, arbiter. A pair no
 * root pins moves to the next root; any other refusal is the result, since it
 * does not depend on the root. The signatures are checked under one root only.
 */
function verifyUnderRoots(
  copy: Record<string, unknown>,
  policies: readonly HybridPolicy[],
): { ok: true; pair: HybridVerifiedPair } | HybridDisputeRefusal {
  let last = refuse("issuer-key-mismatch", "kid");
  for (const policy of policies) {
    const verified = bothHalves(copy, policy, CTY_DISPUTE_OPENING);
    if (verified.ok) return verified;
    if (verified.code !== "issuer-key-mismatch" || verified.detail !== "kid") return verified;
    last = verified;
  }
  return last;
}

/**
 * A hybrid dispute opening under the caller's roots. Both halves must verify
 * under one pair of `roots`, and `opener` must be the thumbprint of that pair's
 * Ed25519 key. A bare classic opening is `pq-signature-missing` /
 * `legacy-object`; a wrapper without its PQ half is `pq-signature-missing` /
 * `pq-absent`. The dispute codes keep their 0.23.0 names. Does not throw.
 */
export function verifyHybridDisputeOpening(
  opening: HybridDisputeOpening,
  roots: HybridDisputeRoots,
  heldReceiptHashes: readonly string[],
): HybridOpeningVerifyResult {
  try {
    const read = readRoots(roots);
    if (!read.ok) return read;
    const held = snapshotHeld(heldReceiptHashes);
    if (held === null) return refuse("dispute-shape");
    return hybridOpeningUnder(opening, read.policies, held);
  } catch {
    return refuse("dispute-shape");
  }
}

/** The opening checks after the roots and the held list were read: the wrapper, both halves, then the 0.23.0 grammar. */
function hybridOpeningUnder(
  opening: unknown,
  policies: readonly HybridPolicy[],
  held: readonly string[],
): HybridOpeningVerifyResult {
  const wrapper = readWrapper(opening);
  if (!wrapper.ok) return wrapper;
  const verified = verifyUnderRoots(wrapper.copy, policies);
  if (!verified.ok) return verified;
  const classic = classicOf(wrapper.copy);
  const opened = readPayload(classic.coseHex, CTY_DISPUTE_OPENING);
  if (!opened.ok) return refuse(opened.code);
  const decoded = openingFromPayload(opened.value.payload);
  if (!decoded.ok) return refuse(decoded.code);
  const presented = plainOpening(classic.claims as DisputeOpeningClaims);
  const signed = plainOpening(decoded.value);
  if (presented === null || signed === null || !samePlain(presented, signed)) return refuse("dispute-shape");
  if (pairThumbprint(verified.pair) !== decoded.value.opener) return refuse("opener-mismatch");
  const heldSet = new Set(held);
  for (const hash of decoded.value.receiptHashes) {
    if (!heldSet.has(hash)) return refuse("receipt-unheld");
  }
  return { ok: true, claims: decoded.value, openingHash: sha256Hex(opened.value.bytes) };
}

/**
 * Who may receive a disclosure bound to a hybrid opening: a party, the opener,
 * or the arbiter, by the thumbprint of an Ed25519 key in the `receipt` role of
 * `roots.arbiter`. A key `roots.arbiter` pins only in its `checkpoint` role is
 * not the arbiter's. The keys are read through the class's own method, never
 * through a member of the policy object.
 */
function hybridRecipients(opening: DisputeOpeningClaims, arbiter: HybridPolicy | undefined): Set<string> {
  const allowed = new Set<string>(opening.parties);
  allowed.add(opening.opener);
  if (arbiter === undefined) return allowed;
  for (const pem of HybridPolicy.prototype.classicIssuerKeys.call(arbiter, "receipt")) {
    const thumb = thumbOrNull(pem);
    if (thumb !== null) allowed.add(thumb);
  }
  return allowed;
}

/**
 * `verifyDisclosureRecordWithPair` for a dispute with a hybrid opening. The
 * record is verified under `policy` as that function verifies it; the opening
 * is verified under `roots` as `verifyHybridDisputeOpening` verifies it; and
 * the record is bound to the classic octets inside that verified wrapper:
 * its `openingHash` must be their hash, then its dispute, recipient, and claim
 * rows are checked as in 0.23.0. An opening the hybrid verifier refuses gives
 * that verifier's code (a stripped opening is `pq-signature-missing`); an
 * `openingHash` of another opening is `opening-unverified`. On success the
 * result carries the pair that verified the record. Does not throw.
 */
export function verifyDisclosureRecordWithHybridOpening(
  record: DisclosureRecord,
  opening: HybridDisputeOpening,
  policy: HybridPolicy,
  roots: HybridDisputeRoots,
  heldReceiptHashes: readonly string[],
): DisclosurePairResult {
  try {
    const read = readRoots(roots);
    if (!read.ok) return { ok: false, code: read.code };
    const held = snapshotHeld(heldReceiptHashes);
    if (held === null) return { ok: false, code: "dispute-shape" };
    const snap = snapshotDisclosureRecord(record);
    if (snap === null) return { ok: false, code: "dispute-shape" };
    const hybrid = verifyHybridEnvelopeWithPair(snap, policy, "receipt", CTY_DISCLOSURE_RECORD, disclosurePayloadOk);
    if (!hybrid.ok) return { ok: false, code: hybrid.code };
    const opened = readPayload(snap.receipt.coseHex, CTY_DISCLOSURE_RECORD);
    if (!opened.ok) return opened;
    const decoded = disclosureFromPayload(opened.value.payload);
    if (!decoded.ok) return decoded;
    const verifiedOpening = hybridOpeningUnder(opening, read.policies, held);
    if (!verifiedOpening.ok) return { ok: false, code: verifiedOpening.code };
    if (!sameHash(decoded.value.openingHash, verifiedOpening.openingHash)) return { ok: false, code: "opening-unverified" };
    const refusal = bindToOpening(decoded.value, verifiedOpening.claims, hybridRecipients(verifiedOpening.claims, read.arbiter), held);
    if (refusal !== null) return { ok: false, code: refusal };
    return {
      ok: true,
      claims: decoded.value,
      opening: verifiedOpening.claims,
      coseBytes: opened.value.bytes,
      disclosureHash: sha256Hex(opened.value.bytes),
      pair: hybrid.pair,
    };
  } catch {
    return { ok: false, code: "dispute-shape" };
  }
}

/** The disclosure's classic octets, own data only: a getter is never called. */
function disclosureCoseHexOwn(disclosure: unknown): string | null {
  if (disclosure === null || typeof disclosure !== "object") return null;
  const receipt = ownData(disclosure, "receipt");
  if (!receipt.ok || receipt.value === null || typeof receipt.value !== "object") return null;
  const coseHex = ownData(receipt.value, "coseHex");
  return coseHex.ok && typeof coseHex.value === "string" ? coseHex.value : null;
}

/**
 * The 0.23.0 retention checks on a statement whose halves verified under the
 * recipient's pair. Every value that decides is the signed one.
 */
function retentionAgainst(
  classic: { coseHex: string; claims: unknown },
  signerThumbprint: string,
  disclosed: { claims: DisclosureClaims; hash: string },
): HybridRetentionVerifyResult {
  const opened = readPayload(classic.coseHex, CTY_RECIPIENT_RETENTION);
  if (!opened.ok) return refuse(opened.code);
  const decoded = retentionFromPayload(opened.value.payload);
  if (!decoded.ok) return refuse(decoded.code);
  const presented = plainRetention(classic.claims as RetentionClaims);
  const signed = plainRetention(decoded.value);
  if (presented === null || signed === null || !samePlain(presented, signed)) return refuse("dispute-shape");
  if (decoded.value.disputeId !== disclosed.claims.disputeId) return refuse("retention-dispute-mismatch");
  if (decoded.value.thumbprint !== disclosed.claims.recipient) return refuse("retention-thumbprint-mismatch");
  if (signerThumbprint !== decoded.value.thumbprint) return refuse("retention-thumbprint-mismatch");
  if (!sameHash(decoded.value.disclosureHash, disclosed.hash)) return refuse("retention-record-hash");
  if (decoded.value.retentionUntilMs > disclosed.claims.retentionUntilMs) {
    return { ok: false, code: "retention-until-exceeded", detail: "", claims: decoded.value };
  }
  const disclosedNames = new Set<string>();
  for (const row of disclosed.claims.claims) {
    for (const name of row.claims) disclosedNames.add(name);
  }
  for (const name of decoded.value.claims) {
    if (!disclosedNames.has(name)) {
      return { ok: false, code: "retention-claim-undisclosed", detail: "", claims: decoded.value };
    }
  }
  return { ok: true, claims: decoded.value };
}

/**
 * A hybrid retention statement under the recipient's pair, bound to the
 * disclosure record's classic octets. A bare classic statement is
 * `pq-signature-missing` / `legacy-object`; a wrapper without its PQ half is
 * `pq-signature-missing` / `pq-absent`. The dispute codes keep their 0.23.0
 * names. Does not throw.
 */
export function verifyHybridRecipientRetention(
  statement: HybridRecipientRetention,
  disclosure: DisclosureRecord,
  recipientPolicy: HybridPolicy,
): HybridRetentionVerifyResult {
  try {
    if (!builtPolicy(recipientPolicy)) return refuse("hybrid-policy-invalid", "recipientPolicy");
    const wrapper = readWrapper(statement);
    if (!wrapper.ok) return wrapper;
    const verified = bothHalves(wrapper.copy, recipientPolicy, CTY_RECIPIENT_RETENTION);
    if (!verified.ok) return verified;
    const coseHex = disclosureCoseHexOwn(disclosure);
    if (coseHex === null) return refuse("dispute-shape");
    const disclosed = readPayload(coseHex, CTY_DISCLOSURE_RECORD);
    if (!disclosed.ok) return refuse(disclosed.code);
    const disclosedClaims = disclosureFromPayload(disclosed.value.payload);
    if (!disclosedClaims.ok) return refuse("dispute-shape");
    return retentionAgainst(classicOf(wrapper.copy), pairThumbprint(verified.pair), {
      claims: disclosedClaims.value,
      hash: sha256Hex(disclosed.value.bytes),
    });
  } catch {
    return refuse("dispute-shape");
  }
}
