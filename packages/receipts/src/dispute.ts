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
  hexToBytes,
  isCborMap,
  mapGet,
  signCoseSign1,
  signPqCoseSign1,
  toSpkiDer,
  verifyCoseSign1,
  verifyHybridEnvelope,
  type CborMap,
  type CborVal,
  type HybridPolicy,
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
export const DISPUTE_CHECK_CLAIMS: Readonly<Record<string, readonly string[]>> = {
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
  "ref-sieve": [],
  boundary: ["amount", "currency", "x402PaymentRef"],
  "duplicate-ref": ["x402PaymentRef"],
  "duplicate-nonce": ["x402PaymentRef"],
  "step-8-match": ["amount", "currency", "x402PaymentRef"],
  "step-8-completeness": ["amount", "currency", "x402PaymentRef"],
  "repeated-ref": ["amount", "x402PaymentRef"],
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
};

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
  | { ok: true; claims: DisclosureClaims; opening: DisputeOpeningClaims }
  | { ok: false; code: string };

export type RetentionVerifyResult =
  | { ok: true; claims: RetentionClaims }
  | { ok: false; code: string };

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

function plainOpening(claims: DisputeOpeningClaims): Record<string, unknown> {
  return {
    disputeId: claims.disputeId,
    receiptHashes: [...claims.receiptHashes],
    opener: claims.opener,
    parties: [...claims.parties],
    claims: claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
    checks: [...claims.checks],
  };
}

function plainDisclosure(claims: DisclosureClaims): Record<string, unknown> {
  return {
    disputeId: claims.disputeId,
    recipient: claims.recipient,
    receiptHashes: [...claims.receiptHashes],
    claims: claims.claims.map((row) => ({ receiptHash: row.receiptHash, claims: [...row.claims] })),
    createdMs: claims.createdMs,
    retentionUntilMs: claims.retentionUntilMs,
    openingHash: claims.openingHash,
  };
}

function plainRetention(claims: RetentionClaims): Record<string, unknown> {
  return {
    thumbprint: claims.thumbprint,
    disputeId: claims.disputeId,
    claims: [...claims.claims],
    retentionUntilMs: claims.retentionUntilMs,
    checks: [...claims.checks],
    disclosureHash: claims.disclosureHash,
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

function pinThatVerifies(bytes: Uint8Array, contentType: string, pins: DisputeRoots): string | null {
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
  if (typeof opening.coseHex !== "string" || opening.claims === null || typeof opening.claims !== "object") {
    return { ok: false, code: "dispute-shape" };
  }
  const opened = readPayload(opening.coseHex, CTY_DISPUTE_OPENING);
  if (!opened.ok) return opened;
  const decoded = openingFromPayload(opened.value.payload);
  if (!decoded.ok) return decoded;
  if (!samePlain(plainOpening(opening.claims), plainOpening(decoded.value))) {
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
  if (!samePlain(plainDisclosure(decoded.value), plainDisclosure(presented as DisclosureClaims))) {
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

function allowedRecipients(opening: DisputeOpeningClaims, pins: DisputeRoots): Set<string> {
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
  const hybrid = verifyHybridEnvelope(record, policy, "receipt", CTY_DISCLOSURE_RECORD, disclosurePayloadOk);
  if (!hybrid.ok) return { ok: false, code: hybrid.code };
  const opened = readPayload(record.receipt.coseHex, CTY_DISCLOSURE_RECORD);
  if (!opened.ok) return opened;
  const decoded = disclosureFromPayload(opened.value.payload);
  if (!decoded.ok) return decoded;
  const verifiedOpening = verifyDisputeOpening(opening, pins, heldReceiptHashes);
  if (!verifiedOpening.ok || !sameHash(decoded.value.openingHash, verifiedOpening.openingHash)) {
    return { ok: false, code: "opening-unverified" };
  }
  if (decoded.value.disputeId !== verifiedOpening.claims.disputeId) {
    return { ok: false, code: "dispute-id-mismatch" };
  }
  if (!allowedRecipients(verifiedOpening.claims, pins).has(decoded.value.recipient)) {
    return { ok: false, code: "recipient-not-party" };
  }
  const requestedByHash = new Map(verifiedOpening.claims.claims.map((row) => [row.receiptHash, new Set(row.claims)]));
  const readable = claimsReadByChecks(verifiedOpening.claims.checks);
  for (const row of decoded.value.claims) {
    const requested = requestedByHash.get(row.receiptHash);
    for (const name of row.claims) {
      const refusal = claimRefusal(name, requested ?? new Set<string>(), readable);
      if (refusal !== null) return { ok: false, code: refusal };
    }
  }
  return { ok: true, claims: decoded.value, opening: verifiedOpening.claims };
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

export function verifyRecipientRetention(
  statement: RecipientRetention,
  disclosure: DisclosureRecord,
): RetentionVerifyResult {
  if (
    typeof statement.coseHex !== "string" ||
    typeof statement.publicKeyPem !== "string" ||
    statement.claims === null ||
    typeof statement.claims !== "object" ||
    typeof disclosure.receipt?.coseHex !== "string"
  ) {
    return { ok: false, code: "dispute-shape" };
  }
  const disclosed = readPayload(disclosure.receipt.coseHex, CTY_DISCLOSURE_RECORD);
  if (!disclosed.ok) return disclosed;
  const disclosedClaims = disclosureFromPayload(disclosed.value.payload);
  if (!disclosedClaims.ok) return { ok: false, code: "dispute-shape" };
  const opened = readPayload(statement.coseHex, CTY_RECIPIENT_RETENTION);
  if (!opened.ok) return opened;
  const decoded = retentionFromPayload(opened.value.payload);
  if (!decoded.ok) return decoded;
  if (!samePlain(plainRetention(statement.claims), plainRetention(decoded.value))) {
    return { ok: false, code: "dispute-shape" };
  }
  if (decoded.value.disputeId !== disclosedClaims.value.disputeId) {
    return { ok: false, code: "retention-dispute-mismatch" };
  }
  if (decoded.value.thumbprint !== disclosedClaims.value.recipient) {
    return { ok: false, code: "retention-thumbprint-mismatch" };
  }
  if (!verifyCoseSign1(opened.value.bytes, statement.publicKeyPem, CTY_RECIPIENT_RETENTION)) {
    return { ok: false, code: "retention-signature" };
  }
  if (keyThumbprint(statement.publicKeyPem) !== decoded.value.thumbprint) {
    return { ok: false, code: "retention-thumbprint-mismatch" };
  }
  if (!sameHash(decoded.value.disclosureHash, sha256Hex(disclosed.value.bytes))) {
    return { ok: false, code: "retention-record-hash" };
  }
  if (decoded.value.retentionUntilMs > disclosedClaims.value.retentionUntilMs) {
    return { ok: false, code: "retention-until-exceeded" };
  }
  const disclosedNames = new Set<string>();
  for (const row of disclosedClaims.value.claims) {
    for (const name of row.claims) disclosedNames.add(name);
  }
  for (const name of decoded.value.claims) {
    if (!disclosedNames.has(name)) return { ok: false, code: "retention-claim-undisclosed" };
  }
  return { ok: true, claims: decoded.value };
}
