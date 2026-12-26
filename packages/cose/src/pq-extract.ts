import { createHash } from "node:crypto";
import { CBOR_MAX_STRING, mapGet, type CborMap } from "./cbor.ts";
import {
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_EFFECT_EXTRACT,
  CTY_RAIL_EXTRACT,
  sigStructure,
} from "./cose.ts";
import {
  COSE_ALG_ML_DSA_87,
  HYBRID_HEX_MAX,
  PAIR,
  bytesEqual,
  cryptoOk,
  fail,
  openCose,
  pairProblem,
  pairProblemVersion2,
  readHex,
  signPqHalf,
  signPqHalfWithVersion,
  type HybridVerifyFailure,
  type HybridVerifyResult,
  type PairVersion,
} from "./pq-cose.ts";
import {
  ED25519_SIG_LEN,
  ML_DSA_87_SIG_LEN,
  ensureVerifyProbe,
  noteClassicEvidenceVerify,
  notePqEvidenceVerify,
} from "./pq-probe.ts";
import { HybridPolicy, isPinnedPolicy, pinnedPair } from "./pq-policy.ts";
import { kidFromDer, parsePublicSpki } from "./pq-spki.ts";
import { PRESENTED_JSON_MAX_DEPTH } from "./presented-json.ts";
import { ensureSignProbe, type PqSigner } from "./signer.ts";

/**
 * A hybrid extract is the 0.23.0 extract `{ body, signature, publicKeyPem }`
 * with one more member, `pqCoseHex`: an ML-DSA-87 COSE_Sign1 whose payload is
 * the RFC 8785 octets of `body` (the octets `signature` covers) and whose
 * `cedulon-pair` digest is SHA-384 of the anchored extract octets, so the PQ
 * half binds the classic signature and the carried key. The extract has no
 * classic COSE_Sign1, so these are the extract variants of `signPqCoseSign1`
 * and of the hybrid envelope check.
 */
const EXTRACT_CONTENT_TYPES: ReadonlySet<string> = new Set([CTY_RAIL_EXTRACT, CTY_EFFECT_EXTRACT]);
const MEMBERS: ReadonlySet<PropertyKey> = new Set(["body", "signature", "publicKeyPem", "pqCoseHex"]);

/** The classic members, read once as own data. `body` is a plain-data copy, or undefined when absent. */
export type HybridExtractMembers = {
  readonly body: unknown;
  readonly signature: string;
  readonly publicKeyPem: string;
};

/**
 * What the extract's own package derives from the classic members: the RFC
 * 8785 octets of `body` after its shape rule, and `anchoredExtractOctets` of
 * the three members. A refusal is returned as it is.
 */
export type HybridExtractClassic =
  | { ok: true; payload: Uint8Array; anchoredOctets: Uint8Array }
  | HybridVerifyFailure;

/**
 * The ML-DSA-87 half of a hybrid extract. `payload` is the RFC 8785 octets of
 * the body and `anchoredOctets` the octets `anchoredExtractOctets` returns for
 * the classic extract; the pair digest is SHA-384 of the latter. The result is
 * returned only after it verifies under the signer's declared key.
 */
export function signPqExtractSign1(
  payload: Uint8Array,
  anchoredOctets: Uint8Array,
  pqSigner: PqSigner,
  expectedContentType: string,
): Uint8Array {
  if (!EXTRACT_CONTENT_TYPES.has(expectedContentType)) {
    throw new Error("pq-suite-mismatch");
  }
  if (pqSigner.alg !== -50) {
    throw new Error("cose-key-type");
  }
  const parsed = parsePublicSpki(pqSigner.publicKeyPem, "ml-dsa-87");
  if (!parsed.ok) {
    throw new Error("cose-key-type");
  }
  if (!ensureSignProbe()) {
    throw new Error("pq-unsupported-runtime");
  }
  const digest = createHash("sha384").update(anchoredOctets).digest();
  return signPqHalf(Uint8Array.from(payload), digest, parsed.der, pqSigner, expectedContentType);
}

/**
 * Internal version 2 extract PQ half. The payload length is checked alone
 * (`payload.length > CBOR_MAX_STRING`); the RFC 8785 octets are not CBOR, so
 * they are not decoded. The pair digest is SHA-512 of `anchoredOctets`.
 * Not a package export.
 */
export function signPqExtractSign1Version2(
  payload: Uint8Array,
  anchoredOctets: Uint8Array,
  pqSigner: PqSigner,
  expectedContentType: string,
): Uint8Array {
  if (payload.length > CBOR_MAX_STRING) {
    throw new Error("cbor-too-large");
  }
  if (!EXTRACT_CONTENT_TYPES.has(expectedContentType)) {
    throw new Error("pq-suite-mismatch");
  }
  if (pqSigner.alg !== -50) {
    throw new Error("cose-key-type");
  }
  const parsed = parsePublicSpki(pqSigner.publicKeyPem, "ml-dsa-87");
  if (!parsed.ok) {
    throw new Error("cose-key-type");
  }
  if (!ensureSignProbe()) {
    throw new Error("pq-unsupported-runtime");
  }
  const digest = createHash("sha512").update(anchoredOctets).digest();
  return signPqHalfWithVersion(Uint8Array.from(payload), digest, parsed.der, pqSigner, expectedContentType, 2);
}

/**
 * Both halves of a hybrid extract under the caller's policy, `receipt` role.
 * One own-data snapshot of the four members is taken; nothing is read from
 * the extract after it. A classic extract (no `pqCoseHex`) and a hybrid one
 * without `signature` are `pq-signature-missing` / `legacy-object`; an empty
 * `pqCoseHex` is `pq-absent`. `readClassic` applies the extract's shape rule
 * and forms its octets from the snapshot. The carried key must be the pinned
 * pair's Ed25519 key, and the PQ half's kid that pair's ML-DSA-87 key.
 * Malformed input returns a result and does not throw.
 */
export function verifyHybridExtractEnvelope(
  extract: unknown,
  policy: HybridPolicy,
  expectedContentType: string,
  readClassic: (members: HybridExtractMembers) => HybridExtractClassic,
): HybridVerifyResult {
  try {
    return verifyExtractInner(extract, policy, expectedContentType, readClassic, 1);
  } catch {
    return fail("pq-signature-bad", "pq-verify");
  }
}

/**
 * Internal version 2 extract envelope check. The required pair version is 2,
 * taken from this function, not from the header. Not a package export.
 */
export function verifyHybridExtractEnvelopeVersion2(
  extract: unknown,
  policy: HybridPolicy,
  expectedContentType: string,
  readClassic: (members: HybridExtractMembers) => HybridExtractClassic,
): HybridVerifyResult {
  try {
    return verifyExtractInner(extract, policy, expectedContentType, readClassic, 2);
  } catch {
    return fail("pq-signature-bad", "pq-verify");
  }
}

type Snapshot = {
  body: { has: boolean; value: unknown };
  signature: { has: boolean; value: unknown };
  publicKeyPem: { has: boolean; value: unknown };
  pqCoseHex: { has: boolean; value: unknown };
};

function verifyExtractInner(
  extract: unknown,
  policy: HybridPolicy,
  expectedContentType: string,
  readClassic: (members: HybridExtractMembers) => HybridExtractClassic,
  pairVersion: PairVersion,
): HybridVerifyResult {
  if (!(policy instanceof HybridPolicy) || !isPinnedPolicy(policy)) {
    return fail("hybrid-policy-invalid", "policy");
  }
  if (!EXTRACT_CONTENT_TYPES.has(expectedContentType)) {
    return fail("pq-suite-mismatch", "content-type");
  }
  if (!ensureVerifyProbe()) {
    return fail("pq-unsupported-runtime", "runtime");
  }
  const read = snapshotMembers(extract);
  if (!read.ok) return read.result;
  const members = read.members;
  // Decided by the object's own shape: without `pqCoseHex` it is the 0.23.0
  // classic form, and without `signature` it has no classic half.
  if (!members.pqCoseHex.has || !members.signature.has) {
    return fail("pq-signature-missing", "legacy-object");
  }
  const pqHex = members.pqCoseHex.value;
  if (pqHex === "") {
    return fail("pq-signature-missing", "pq-absent");
  }
  if (typeof pqHex !== "string") {
    return fail("pq-signature-bad", "pq-hex-type");
  }
  // The envelope cap is decided before the string is scanned or decoded.
  if (pqHex.length > HYBRID_HEX_MAX) {
    return fail("pq-signature-bad", "pq-hex-too-long");
  }
  const signature = members.signature.value;
  if (typeof signature !== "string") {
    return fail("classic-signature-bad", "classic-signature-type");
  }
  const carried = members.publicKeyPem.value;
  const carriedKey = typeof carried === "string" ? parsePublicSpki(carried, "ed25519") : null;
  if (typeof carried !== "string" || carriedKey === null || !carriedKey.ok) {
    return fail("issuer-key-mismatch", "carried-key");
  }
  const body = members.body.has ? plainDataCopy(members.body.value) : undefined;
  if (body === NOT_DATA) {
    return fail("pq-suite-mismatch", "body-not-data");
  }
  const classic = readClassic(Object.freeze({ body, signature, publicKeyPem: carried }));
  if (!classic.ok) {
    return classic;
  }
  const classicSig = Uint8Array.from(Buffer.from(signature, "base64"));
  const pqBytes = readHex(pqHex, "pq-hex-too-long");
  if (!pqBytes.ok) {
    return fail("pq-signature-bad", pqBytes.detail);
  }
  const pq = openCose(pqBytes.bytes);
  if (!pq.ok) {
    return fail("pq-signature-bad", pq.detail);
  }
  const profile = extractProfileProblem(pq.header, pq.msg.payload, classic, expectedContentType, pairVersion);
  if (profile !== null) {
    return fail("pq-suite-mismatch", profile);
  }
  const pqKid = mapGet(pq.header, COSE_HDR_KID);
  if (!(pqKid instanceof Uint8Array)) {
    return fail("pq-suite-mismatch", "cose-protected-header");
  }
  // The pair is named by both halves: the carried Ed25519 key and the PQ kid.
  const pair = pinnedPair(policy, "receipt", kidFromDer(carriedKey.der), pqKid);
  if (pair === undefined) {
    return fail("issuer-key-mismatch", "kid");
  }
  const pinnedEd = Buffer.from(pair.edKey.export({ type: "spki", format: "der" }));
  if (!bytesEqual(pinnedEd, carriedKey.der)) {
    return fail("issuer-key-mismatch", "kid");
  }
  if (pq.msg.signature.length !== ML_DSA_87_SIG_LEN) {
    return fail("pq-signature-bad", "pq-signature-length");
  }
  if (classicSig.length !== ED25519_SIG_LEN) {
    return fail("classic-signature-bad", "classic-signature-length");
  }
  noteClassicEvidenceVerify();
  if (!cryptoOk(pair.edKey, classic.payload, classicSig)) {
    return fail("classic-signature-bad", "classic-verify");
  }
  notePqEvidenceVerify();
  if (!cryptoOk(pair.pqKey, sigStructure(pq.msg.protectedHeader, pq.msg.payload), pq.msg.signature)) {
    return fail("pq-signature-bad", "pq-verify");
  }
  return { ok: true };
}

/**
 * The four members as own enumerable data, each read once from its
 * descriptor; a getter is never called. Any other own member, an accessor, a
 * hidden member, or a symbol key is `wrapper-members`: a policy, pair, or key
 * carried in the extract is not the caller's. A name only on the prototype is
 * not presented.
 */
function snapshotMembers(
  extract: unknown,
): { ok: true; members: Snapshot } | { ok: false; result: HybridVerifyFailure } {
  if (extract === null || typeof extract !== "object" || Array.isArray(extract)) {
    return { ok: false, result: fail("pq-suite-mismatch", "wrapper-type") };
  }
  try {
    const proto = Object.getPrototypeOf(extract) as unknown;
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, result: fail("pq-suite-mismatch", "wrapper-type") };
    }
    const members: Snapshot = {
      body: { has: false, value: undefined },
      signature: { has: false, value: undefined },
      publicKeyPem: { has: false, value: undefined },
      pqCoseHex: { has: false, value: undefined },
    };
    for (const key of Reflect.ownKeys(extract)) {
      if (!MEMBERS.has(key)) {
        return { ok: false, result: fail("pq-suite-mismatch", "wrapper-members") };
      }
      const desc = Reflect.getOwnPropertyDescriptor(extract, key);
      if (desc === undefined || !Object.hasOwn(desc, "value") || desc.enumerable !== true) {
        return { ok: false, result: fail("pq-suite-mismatch", "wrapper-members") };
      }
      members[key as keyof Snapshot] = { has: true, value: desc.value };
    }
    return { ok: true, members };
  } catch {
    return { ok: false, result: fail("pq-suite-mismatch", "wrapper-members") };
  }
}

const NOT_DATA = Symbol("not-data");

/**
 * A copy of a JSON value made from own enumerable data only, each read once
 * from its descriptor. Objects in the copy have a null prototype and arrays
 * own data elements, so no inherited value or setter is involved. An
 * accessor, a symbol key, a hidden member, an array hole, another prototype,
 * a non-JSON type, or a depth past the presented-JSON bound is not data.
 */
function plainDataCopy(value: unknown): unknown {
  try {
    return copyValue(value, 0);
  } catch {
    return NOT_DATA;
  }
}

function copyValue(value: unknown, depth: number): unknown {
  if (depth > PRESENTED_JSON_MAX_DEPTH) return NOT_DATA;
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value !== "object") return NOT_DATA;
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) return NOT_DATA;
    const lengthDesc = Reflect.getOwnPropertyDescriptor(value, "length");
    const length: unknown = lengthDesc?.value;
    if (typeof length !== "number") return NOT_DATA;
    const keys = Reflect.ownKeys(value);
    if (keys.length !== length + 1) return NOT_DATA;
    const out: unknown[] = [];
    for (let i = 0; i < length; i += 1) {
      const item = ownItem(value, String(i), depth);
      if (item === NOT_DATA) return NOT_DATA;
      Object.defineProperty(out, i, { value: item, writable: true, enumerable: true, configurable: true });
    }
    return out;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  if (proto !== Object.prototype && proto !== null) return NOT_DATA;
  const out = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") return NOT_DATA;
    const item = ownItem(value, key, depth);
    if (item === NOT_DATA) return NOT_DATA;
    Object.defineProperty(out, key, { value: item, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

function ownItem(container: object, key: string, depth: number): unknown {
  const desc = Reflect.getOwnPropertyDescriptor(container, key);
  if (desc === undefined || !Object.hasOwn(desc, "value") || desc.enumerable !== true) return NOT_DATA;
  return copyValue(desc.value, depth + 1);
}

/**
 * The extract PQ half's protected header: exactly alg, content type, kid, and
 * `cedulon-pair`; alg -50; the extract's content type; the payload the RFC
 * 8785 octets of the body; the pair digest over the anchored octets.
 */
function extractProfileProblem(
  header: CborMap,
  pqPayload: Uint8Array,
  classic: { payload: Uint8Array; anchoredOctets: Uint8Array },
  expectedContentType: string,
  pairVersion: PairVersion,
): string | null {
  let sawPair = false;
  for (const [key] of header.$map) {
    if (key === COSE_HDR_ALG || key === COSE_HDR_CONTENT_TYPE || key === COSE_HDR_KID) continue;
    if (key === PAIR) {
      sawPair = true;
      continue;
    }
    return "protected-label";
  }
  if (!sawPair) {
    return "pair-missing";
  }
  if (mapGet(header, COSE_HDR_ALG) !== COSE_ALG_ML_DSA_87) {
    return "pq-alg";
  }
  if (mapGet(header, COSE_HDR_CONTENT_TYPE) !== expectedContentType) {
    return "content-type";
  }
  if (!bytesEqual(pqPayload, classic.payload)) {
    return "payload";
  }
  const pair = mapGet(header, PAIR);
  if (pairVersion === 2) {
    return pairProblemVersion2(pair, classic.anchoredOctets);
  }
  const digest = createHash("sha384").update(classic.anchoredOctets).digest();
  return pairProblem(pair, digest);
}
