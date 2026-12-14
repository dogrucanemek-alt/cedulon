/**
 * Erasure record. The holder that destroyed disclosures signs what it
 * destroyed. This module has no query. A sender hands the record over.
 *
 * The record is a pq-hybrid envelope in the receipt slot, the same shape as
 * a disclosure record. Its content type is not a spend receipt.
 */
import { createHash } from "node:crypto";
import { isUintClaim, isValidHashText } from "@cedulon/core";
import {
  CBOR_MAX_BYTES,
  CTY_ERASURE_RECORD,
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
  verifyCoseSign1,
  verifyHybridEnvelope,
  type CborMap,
  type CborVal,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { keyThumbprint } from "./dispute.ts";

const ERASURE = {
  receiptHashes: -70901,
  claims: -70902,
  erasedAtMs: -70903,
  basis: -70904,
  signer: -70905,
} as const;

const BASIS: Record<string, true> = Object.create(null);
BASIS["retention-ended"] = true;
BASIS["subject-request"] = true;
Object.freeze(BASIS);

const ERASABLE: Record<string, true> = Object.create(null);
ERASABLE.amount = true;
ERASABLE.currency = true;
ERASABLE.payee = true;
ERASABLE.payer = true;
ERASABLE.x402PaymentRef = true;
Object.freeze(ERASABLE);

export const ERASURE_BASES = ["retention-ended", "subject-request"] as const;
export type ErasureBasis = (typeof ERASURE_BASES)[number];

export type ErasureClaimRow = {
  receiptHash: string;
  claims: readonly string[];
};

export type ErasureClaims = {
  receiptHashes: readonly string[];
  claims: readonly ErasureClaimRow[];
  erasedAtMs: number;
  basis: ErasureBasis;
  signer: string;
};

export type ErasureRecord = {
  hybrid: 1;
  receipt: {
    claims: ErasureClaims;
    coseHex: string;
    publicKeyPem: string;
    encoding: "cose";
    signature: string;
  };
  pqCoseHex: string;
};

export type ErasureVerifyResult =
  | { ok: true; claims: ErasureClaims }
  | { ok: false; code: string };

type Norm<T> = { ok: true; value: T } | { ok: false; code: string };

const MAX_ROWS = 256;
const MAX_NAMES = 32;

function fail(code: string): Norm<never> {
  return { ok: false, code };
}

function shapeCode(err: unknown): string {
  const message = err instanceof Error ? err.message : "";
  return message === "cbor-too-large" ? message : "erasure-shape";
}

/** Own data, one read. A getter is not called. An inherited field is absent. */
function ownData(value: object, key: string): { ok: true; value: unknown } | { ok: false } {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  if (desc === undefined || desc.get !== undefined || !("value" in desc)) return { ok: false };
  return { ok: true, value: desc.value };
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function dataObject(value: unknown): value is object {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function dataArray(value: unknown): value is unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) return false;
  for (const key of Reflect.ownKeys(value)) {
    if (key === "length") continue;
    if (typeof key !== "string" || !/^(?:0|[1-9][0-9]*)$/.test(key)) return false;
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || desc.enumerable !== true || !("value" in desc)) return false;
  }
  return true;
}

function readIndex(list: unknown[], index: number): { ok: true; value: unknown } | { ok: false } {
  const desc = Object.getOwnPropertyDescriptor(list, String(index));
  if (desc === undefined || !("value" in desc)) return { ok: false };
  return { ok: true, value: desc.value };
}

function hasAccessor(value: object): boolean {
  for (const key of Reflect.ownKeys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc !== undefined && !("value" in desc)) return true;
  }
  return false;
}

function onlyKeys(value: object, allowed: readonly string[]): boolean {
  const names = new Set<PropertyKey>(allowed);
  for (const key of Reflect.ownKeys(value)) {
    if (!names.has(key)) return false;
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || desc.enumerable !== true || !("value" in desc)) return false;
  }
  return true;
}

function orderedText(raw: readonly string[], sorted: readonly string[]): boolean {
  if (raw.length !== sorted.length) return false;
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] !== sorted[i]) return false;
  }
  return true;
}

function copyPins(value: string | readonly string[]): string[] | null {
  if (typeof value === "string") return [value];
  if (!Array.isArray(value)) return null;
  const out: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(value, String(i));
    if (desc === undefined || desc.get !== undefined || !("value" in desc) || typeof desc.value !== "string") {
      return null;
    }
    out.push(desc.value);
  }
  return out;
}

function readStrings(value: unknown, min: number, max: number): Norm<string[]> {
  if (!dataArray(value) || value.length < min || value.length > max) return fail("erasure-shape");
  const out: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    const item = readIndex(value, i);
    if (!item.ok || typeof item.value !== "string") return fail("erasure-shape");
    out.push(item.value);
  }
  return { ok: true, value: out };
}

function hashesOf(values: unknown, requireOrdered: boolean): Norm<string[]> {
  const raw = readStrings(values, 1, MAX_ROWS);
  if (!raw.ok) return raw;
  for (const value of raw.value) {
    if (!isValidHashText(value)) return fail("erasure-shape");
  }
  const sorted = [...raw.value].sort(compareText);
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i] === sorted[i - 1]) return fail("erasure-shape");
  }
  if (requireOrdered && !orderedText(raw.value, sorted)) return fail("erasure-shape");
  return { ok: true, value: requireOrdered ? raw.value : sorted };
}

function namesOf(values: unknown, requireOrdered: boolean): Norm<string[]> {
  const raw = readStrings(values, 1, MAX_NAMES);
  if (!raw.ok) return raw;
  for (const value of raw.value) {
    if (!Object.hasOwn(ERASABLE, value)) return fail("erasure-shape");
  }
  const sorted = [...raw.value].sort(compareText);
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i] === sorted[i - 1]) return fail("erasure-shape");
  }
  if (requireOrdered && !orderedText(raw.value, sorted)) return fail("erasure-shape");
  return { ok: true, value: requireOrdered ? raw.value : sorted };
}

function rowsOf(
  rows: unknown,
  receiptHashes: readonly string[],
  requireOrdered: boolean,
): Norm<ErasureClaimRow[]> {
  if (!dataArray(rows) || rows.length !== receiptHashes.length) return fail("erasure-shape");
  const out: ErasureClaimRow[] = [];
  for (let i = 0; i < rows.length; i += 1) {
    const item = readIndex(rows, i);
    if (!item.ok || !dataObject(item.value) || hasAccessor(item.value)) return fail("erasure-shape");
    if (!onlyKeys(item.value, ["receiptHash", "claims"])) return fail("erasure-shape");
    const hash = ownData(item.value, "receiptHash");
    const namesRaw = ownData(item.value, "claims");
    if (!hash.ok || !namesRaw.ok) return fail("erasure-shape");
    if (!isValidHashText(hash.value)) return fail("erasure-shape");
    const names = namesOf(namesRaw.value, requireOrdered);
    if (!names.ok) return names;
    out.push({ receiptHash: hash.value, claims: names.value });
  }
  const sorted = [...out].sort((a, b) => compareText(a.receiptHash, b.receiptHash));
  for (let i = 1; i < sorted.length; i += 1) {
    if (sorted[i]!.receiptHash === sorted[i - 1]!.receiptHash) return fail("erasure-shape");
  }
  if (requireOrdered) {
    for (let i = 0; i < out.length; i += 1) {
      if (out[i]!.receiptHash !== sorted[i]!.receiptHash) return fail("erasure-shape");
      if (!orderedText(out[i]!.claims, sorted[i]!.claims)) return fail("erasure-shape");
    }
  }
  const seen = new Set(sorted.map((row) => row.receiptHash));
  for (const hash of receiptHashes) {
    if (!seen.has(hash)) return fail("erasure-shape");
  }
  return { ok: true, value: requireOrdered ? out : sorted };
}

function normalize(input: ErasureClaims, requireOrdered: boolean): Norm<ErasureClaims> {
  if (!dataObject(input) || hasAccessor(input)) return fail("erasure-shape");
  if (!onlyKeys(input, ["receiptHashes", "claims", "erasedAtMs", "basis", "signer"])) return fail("erasure-shape");
  const hashesRaw = ownData(input, "receiptHashes");
  const rowsRaw = ownData(input, "claims");
  const erasedAt = ownData(input, "erasedAtMs");
  const basis = ownData(input, "basis");
  const signer = ownData(input, "signer");
  if (!hashesRaw.ok || !rowsRaw.ok || !erasedAt.ok || !basis.ok || !signer.ok) return fail("erasure-shape");
  const receiptHashes = hashesOf(hashesRaw.value, requireOrdered);
  if (!receiptHashes.ok) return receiptHashes;
  const rows = rowsOf(rowsRaw.value, receiptHashes.value, requireOrdered);
  if (!rows.ok) return rows;
  if (!isUintClaim(erasedAt.value)) return fail("erasure-shape");
  if (typeof basis.value !== "string" || !Object.hasOwn(BASIS, basis.value)) return fail("erasure-shape");
  if (!isValidHashText(signer.value)) return fail("erasure-shape");
  return {
    ok: true,
    value: {
      receiptHashes: receiptHashes.value,
      claims: rows.value,
      erasedAtMs: erasedAt.value,
      basis: basis.value as ErasureBasis,
      signer: signer.value,
    },
  };
}

function encodeRows(rows: readonly ErasureClaimRow[]): CborVal[] {
  return rows.map((row) => [row.receiptHash, [...row.claims]]);
}

function encodeErasure(claims: ErasureClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [ERASURE.receiptHashes, [...claims.receiptHashes]],
      [ERASURE.claims, encodeRows(claims.claims)],
      [ERASURE.erasedAtMs, claims.erasedAtMs],
      [ERASURE.basis, claims.basis],
      [ERASURE.signer, claims.signer],
    ]),
  );
}

function textList(value: CborVal | undefined): string[] | null {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) return null;
  return value as string[];
}

function rowList(value: CborVal | undefined): ErasureClaimRow[] | null {
  if (!Array.isArray(value)) return null;
  const rows: ErasureClaimRow[] = [];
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

function sameClaims(left: ErasureClaims, right: ErasureClaims): boolean {
  if (left.erasedAtMs !== right.erasedAtMs || left.basis !== right.basis || left.signer !== right.signer) return false;
  if (left.receiptHashes.length !== right.receiptHashes.length || left.claims.length !== right.claims.length) return false;
  for (let i = 0; i < left.receiptHashes.length; i += 1) {
    if (left.receiptHashes[i] !== right.receiptHashes[i]) return false;
  }
  for (let i = 0; i < left.claims.length; i += 1) {
    const a = left.claims[i]!;
    const b = right.claims[i]!;
    if (a.receiptHash !== b.receiptHash || a.claims.length !== b.claims.length) return false;
    for (let j = 0; j < a.claims.length; j += 1) {
      if (a.claims[j] !== b.claims[j]) return false;
    }
  }
  return true;
}

function fromPayload(payload: Uint8Array): Norm<ErasureClaims> {
  let map: CborMap;
  try {
    const decoded = decodeCbor(payload);
    if (!isCborMap(decoded)) return fail("erasure-shape");
    map = decoded;
  } catch (err) {
    return fail(shapeCode(err));
  }
  if (!exactLabels(map, Object.values(ERASURE))) return fail("erasure-shape");
  const receiptHashes = textList(mapGet(map, ERASURE.receiptHashes));
  const rows = rowList(mapGet(map, ERASURE.claims));
  const erasedAtMs = mapGet(map, ERASURE.erasedAtMs);
  const basis = mapGet(map, ERASURE.basis);
  const signer = mapGet(map, ERASURE.signer);
  if (receiptHashes === null || rows === null || typeof basis !== "string" || typeof signer !== "string") {
    return fail("erasure-shape");
  }
  if (typeof erasedAtMs !== "number") return fail("erasure-shape");
  const raw: ErasureClaims = {
    receiptHashes,
    claims: rows,
    erasedAtMs,
    basis: basis as ErasureBasis,
    signer,
  };
  return normalize(raw, true);
}

function payloadOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  if (nested.encoding !== "cose") return { ok: false, code: "pq-suite-mismatch", detail: "encoding" };
  const presented = nested.claims;
  if (presented === null || typeof presented !== "object" || Array.isArray(presented)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  const decoded = fromPayload(payload);
  if (!decoded.ok) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  const presentedNorm = normalize(presented as ErasureClaims, false);
  if (!presentedNorm.ok || !sameClaims(presentedNorm.value, decoded.value)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  return null;
}

function snapshot(record: unknown): ErasureRecord | null {
  if (!dataObject(record) || hasAccessor(record)) return null;
  if (!onlyKeys(record, ["hybrid", "receipt", "pqCoseHex"])) return null;
  if (!Object.hasOwn(record, "hybrid") || !Object.hasOwn(record, "receipt")) return null;
  const hybrid = ownData(record, "hybrid");
  const pq = ownData(record, "pqCoseHex");
  const receipt = ownData(record, "receipt");
  if (!hybrid.ok || hybrid.value !== 1) return null;
  if (!receipt.ok) return null;
  if (pq.ok && typeof pq.value !== "string") return null;
  const pqText = pq.ok && typeof pq.value === "string" ? pq.value : "";
  if (!dataObject(receipt.value) || hasAccessor(receipt.value)) return null;
  if (!onlyKeys(receipt.value, ["claims", "coseHex", "publicKeyPem", "encoding", "signature"])) return null;
  const body = receipt.value;
  const claims = ownData(body, "claims");
  const coseHex = ownData(body, "coseHex");
  const publicKeyPem = ownData(body, "publicKeyPem");
  const encoding = ownData(body, "encoding");
  const signature = ownData(body, "signature");
  if (!claims.ok || !dataObject(claims.value)) return null;
  if (!coseHex.ok || typeof coseHex.value !== "string") return null;
  if (!publicKeyPem.ok || typeof publicKeyPem.value !== "string") return null;
  if (!encoding.ok || encoding.value !== "cose") return null;
  if (!signature.ok || typeof signature.value !== "string") return null;
  return {
    hybrid: 1,
    pqCoseHex: pqText,
    receipt: {
      claims: claims.value as ErasureClaims,
      coseHex: coseHex.value,
      publicKeyPem: publicKeyPem.value,
      encoding: "cose",
      signature: signature.value,
    },
  };
}

function readClassic(coseHex: string): Norm<{ payload: Uint8Array; bytes: Uint8Array }> {
  if (coseHex.length > 2 * CBOR_MAX_BYTES) return fail("cbor-too-large");
  try {
    const bytes = hexToBytes(coseHex);
    const msg = decodeCoseSign1(bytes);
    const header = decodeProtectedHeader(msg.protectedHeader);
    if (header.contentType !== CTY_ERASURE_RECORD) return fail("erasure-shape");
    return { ok: true, value: { payload: msg.payload, bytes } };
  } catch (err) {
    return fail(shapeCode(err));
  }
}

function sameTextList(left: readonly string[], right: unknown): boolean {
  if (!Array.isArray(right) || left.length !== right.length) return false;
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

/** Self-check for an adversary body. Order and repeats stay as signed. */
function loosePayloadOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  if (nested.encoding !== "cose") return { ok: false, code: "pq-suite-mismatch", detail: "encoding" };
  const presented = nested.claims;
  if (!dataObject(presented)) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  let map: CborMap;
  try {
    const decoded = decodeCbor(payload);
    if (!isCborMap(decoded)) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    map = decoded;
  } catch {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  const hashes = textList(mapGet(map, ERASURE.receiptHashes));
  const rows = rowList(mapGet(map, ERASURE.claims));
  const erasedAtMs = mapGet(map, ERASURE.erasedAtMs);
  const basis = mapGet(map, ERASURE.basis);
  const signer = mapGet(map, ERASURE.signer);
  const pHashes = ownData(presented, "receiptHashes");
  const pRows = ownData(presented, "claims");
  const pErased = ownData(presented, "erasedAtMs");
  const pBasis = ownData(presented, "basis");
  const pSigner = ownData(presented, "signer");
  if (hashes === null || rows === null || !pHashes.ok || !pRows.ok || !pErased.ok || !pBasis.ok || !pSigner.ok) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  if (!sameTextList(hashes, pHashes.value) || !Array.isArray(pRows.value) || rows.length !== pRows.value.length) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  for (let i = 0; i < rows.length; i += 1) {
    const row = pRows.value[i];
    if (row === null || typeof row !== "object") return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    const hash = ownData(row, "receiptHash");
    const names = ownData(row, "claims");
    if (!hash.ok || hash.value !== rows[i]!.receiptHash || !names.ok || !sameTextList(rows[i]!.claims, names.value)) {
      return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    }
  }
  if (erasedAtMs !== pErased.value || basis !== pBasis.value || signer !== pSigner.value) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  return null;
}

function rawClaims(input: ErasureClaims): ErasureClaims | null {
  if (!dataObject(input) || hasAccessor(input)) return null;
  const hashesRaw = ownData(input, "receiptHashes");
  const rowsRaw = ownData(input, "claims");
  const erasedAt = ownData(input, "erasedAtMs");
  const basis = ownData(input, "basis");
  const signer = ownData(input, "signer");
  if (!hashesRaw.ok || !rowsRaw.ok || !erasedAt.ok || !basis.ok || !signer.ok) return null;
  const hashes = readStrings(hashesRaw.value, 1, MAX_ROWS);
  if (!hashes.ok || !dataArray(rowsRaw.value) || rowsRaw.value.length !== hashes.value.length) return null;
  const rows: ErasureClaimRow[] = [];
  for (let i = 0; i < rowsRaw.value.length; i += 1) {
    const item = readIndex(rowsRaw.value, i);
    if (!item.ok || !dataObject(item.value) || hasAccessor(item.value)) return null;
    const hash = ownData(item.value, "receiptHash");
    const namesRaw = ownData(item.value, "claims");
    if (!hash.ok || typeof hash.value !== "string" || !namesRaw.ok) return null;
    const names = readStrings(namesRaw.value, 1, MAX_NAMES);
    if (!names.ok) return null;
    rows.push({ receiptHash: hash.value, claims: names.value });
  }
  if (!isUintClaim(erasedAt.value) || typeof basis.value !== "string" || typeof signer.value !== "string") return null;
  return {
    receiptHashes: hashes.value,
    claims: rows,
    erasedAtMs: erasedAt.value,
    basis: basis.value as ErasureBasis,
    signer: signer.value,
  };
}

function seal(
  claims: ErasureClaims,
  signer: Signer,
  pqSigner: PqSigner,
  check: (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null,
): ErasureRecord {
  const payload = encodeErasure(claims);
  assertHybridPayloadBound(payload);
  const cose = signCoseSign1(payload, signer, CTY_ERASURE_RECORD);
  const pq = signPqCoseSign1(cose, pqSigner, CTY_ERASURE_RECORD);
  const msg = decodeCoseSign1(cose);
  const record: ErasureRecord = {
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
    issuerId: "erasure-self-check",
    receiptPairs: [{ ed25519Spki: signer.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: signer.publicKeyPem, mlDsa87Spki: pqSigner.publicKeyPem }],
  });
  if (!created.ok) throw new Error(created.code);
  const verified = verifyHybridEnvelope(record, created.policy, "receipt", CTY_ERASURE_RECORD, check);
  if (!verified.ok) throw new Error("pq-signer-failed");
  return record;
}

export function signErasureRecord(claims: ErasureClaims, signer: Signer, pqSigner: PqSigner): ErasureRecord {
  const normalized = normalize(claims, true);
  if (!normalized.ok) throw new Error(normalized.code);
  let thumb: string;
  try {
    thumb = keyThumbprint(signer.publicKeyPem);
  } catch {
    throw new Error("erasure-shape");
  }
  if (normalized.value.signer !== thumb) throw new Error("signer-mismatch");
  return seal(normalized.value, signer, pqSigner, payloadOk);
}

/** Adversary helper. Signs an erasure body the honest signer refuses. */
export function signErasureRecordUnchecked(
  claims: ErasureClaims,
  signer: Signer,
  pqSigner: PqSigner,
): ErasureRecord {
  const raw = rawClaims(claims);
  if (raw === null) throw new Error("erasure-shape");
  return seal(raw, signer, pqSigner, loosePayloadOk);
}

/**
 * The carried `publicKeyPem` is not the trust decision. The classic signature
 * must verify under an issuer root the caller already pins. The hybrid policy
 * binds that root's ML-DSA-87 key. Shape failures are `erasure-shape`.
 */
export function verifyErasureRecord(
  record: unknown,
  issuerRootPem: string | readonly string[],
  policy: HybridPolicy,
): ErasureVerifyResult {
  try {
    const snap = snapshot(record);
    if (snap === null) return { ok: false, code: "erasure-shape" };
    const pins = copyPins(issuerRootPem);
    if (pins === null) return { ok: false, code: "erasure-shape" };
    const opened = readClassic(snap.receipt.coseHex);
    if (!opened.ok) return opened;
    const decoded = fromPayload(opened.value.payload);
    if (!decoded.ok) return decoded;
    const presented = normalize(snap.receipt.claims, true);
    if (!presented.ok || !sameClaims(presented.value, decoded.value)) return { ok: false, code: "erasure-shape" };
    let signerPem: string | null = null;
    for (const pem of pins) {
      if (verifyCoseSign1(opened.value.bytes, pem, CTY_ERASURE_RECORD)) {
        signerPem = pem;
        break;
      }
    }
    if (signerPem === null) return { ok: false, code: "unpinned-signer" };
    let thumb: string;
    try {
      thumb = keyThumbprint(signerPem);
    } catch {
      return { ok: false, code: "erasure-shape" };
    }
    if (thumb !== decoded.value.signer) return { ok: false, code: "signer-mismatch" };
    const hybrid = verifyHybridEnvelope(snap, policy, "receipt", CTY_ERASURE_RECORD, payloadOk);
    if (!hybrid.ok) return { ok: false, code: hybrid.code };
    return { ok: true, claims: decoded.value };
  } catch {
    return { ok: false, code: "erasure-shape" };
  }
}

export function erasureRecordHash(record: ErasureRecord): string {
  return createHash("sha256").update(hexToBytes(record.receipt.coseHex)).digest("hex");
}
