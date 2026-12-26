import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import {
  CBOR_MAX_BYTES,
  CBOR_MAX_STRING,
  cborMap,
  decodeCbor,
  encodeCbor,
  isCborMap,
  mapGet,
  namedDecodeRefusal,
  type CborMap,
  type CborVal,
} from "./cbor.ts";
import {
  COSE_ALG_ED25519,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KCWT,
  COSE_HDR_KID,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_KBT,
  CTY_RECEIPT,
  COSE_HDR_SD_ALG,
  COSE_HDR_TYP,
  KBT_TYP,
  SD_ALG_SHA256,
  SD_CWT_TYP,
  decodeCoseSign1,
  decodeCoseSign1AllowingUnprotected,
  decodeCoseSign1WithSignatureBound,
  decodeProtectedHeader,
  encodeCoseSign1,
  sigStructure,
} from "./cose.ts";
import {
  ED25519_SIG_LEN,
  ML_DSA_87_SIG_LEN,
  ensureVerifyProbe,
  noteClassicEvidenceVerify,
  notePqEvidenceVerify,
} from "./pq-probe.ts";
import { HybridPolicy, isPinnedPolicy, pinnedPair, type HybridRole } from "./pq-policy.ts";
import { kidFromDer, parsePublicSpki } from "./pq-spki.ts";
import { ensureSignProbe, type PqSigner } from "./signer.ts";

/** COSE algorithm identifier for ML-DSA-87 (RFC 9964). */
export const COSE_ALG_ML_DSA_87 = -50;
export const PAIR = "cedulon-pair";

/** Each envelope, before any hex scan or CBOR decode. */
export const HYBRID_HEX_MAX = 2 * CBOR_MAX_BYTES;

export type HybridVerifyResult =
  | { ok: true }
  | {
      ok: false;
      code:
        | "hybrid-policy-invalid"
        | "hybrid-pin-invalid"
        | "pq-unsupported-runtime"
        | "pq-signature-missing"
        | "pq-suite-mismatch"
        | "pq-signature-bad"
        | "issuer-key-mismatch"
        | "classic-signature-bad";
      detail: string;
    };

/** A refusal from the hybrid verifier: the failure half of `HybridVerifyResult`. */
export type HybridVerifyFailure = Exclude<HybridVerifyResult, { ok: true }>;

/**
 * The pair a hybrid envelope verified under: the Ed25519 key that verified the
 * classic half and the ML-DSA-87 key that verified the PQ half, as the policy
 * holds them.
 */
export type HybridVerifiedPair = {
  readonly edKey: KeyObject;
  readonly pqKey: KeyObject;
};

/**
 * `verifyHybridEnvelopeWithPair`: on success the pair that verified, on failure
 * the code and detail `verifyHybridEnvelope` returns for the same input.
 */
export type HybridEnvelopePairResult = { ok: true; pair: HybridVerifiedPair } | HybridVerifyFailure;

/**
 * `verifyHybridEnvelopeWithClassic`: on success the pair that verified and
 * `classicOctets`, the classic COSE_Sign1 octets that this verification read
 * once and accepted; on failure the code and detail `verifyHybridEnvelope`
 * returns for the same input.
 */
export type HybridEnvelopeClassicResult =
  | { ok: true; pair: HybridVerifiedPair; classicOctets: Uint8Array }
  | HybridVerifyFailure;

export function fail(code: HybridVerifyFailure["code"], detail: string): HybridVerifyFailure {
  return { ok: false, code, detail };
}

/**
 * What one run of the shared path decided. Success is the pair this call
 * verified and the classic octets it verified, written into a box the call
 * itself made; a failure is the refusal as the path produced it, which may be
 * the object the claims callback returned. Nothing outside the call can make
 * a failure read as success, and a callback refusal's `ok` is read once, as
 * in 0.22.0.
 */
type SharedOutcome =
  | { pair: HybridVerifiedPair; classicOctets: Uint8Array }
  | { pair: null; result: HybridVerifyFailure };

/** What a successful run writes into its box, on its last line. */
type VerifiedHalves = { pair: HybridVerifiedPair; classicOctets: Uint8Array };

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * An own data property, read once. An inherited member is absent, and an
 * accessor is never called: its getter could answer differently on each read.
 */
function ownData(value: Record<string, unknown>, key: string): { has: boolean; value: unknown } {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  if (desc === undefined || !("value" in desc)) {
    return { has: false, value: undefined };
  }
  return { has: true, value: desc.value };
}

function hasAccessor(value: Record<string, unknown>): boolean {
  for (const key of Object.keys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc !== undefined && !("value" in desc)) {
      return true;
    }
  }
  return false;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let d = 0;
  for (let i = 0; i < a.length; i += 1) {
    d |= a[i]! ^ b[i]!;
  }
  return d === 0;
}

export function readHex(hex: string, tooLong: string): { ok: true; bytes: Uint8Array } | { ok: false; detail: string } {
  if (hex.length > HYBRID_HEX_MAX) {
    return { ok: false, detail: tooLong };
  }
  if (hex.length % 2 !== 0) {
    return { ok: false, detail: "hex-odd" };
  }
  if (hex !== hex.toLowerCase()) {
    return { ok: false, detail: "hex-not-lowercase" };
  }
  if (!/^[0-9a-f]+$/.test(hex)) {
    return { ok: false, detail: "hex-not-hex" };
  }
  return { ok: true, bytes: Uint8Array.from(Buffer.from(hex, "hex")) };
}

function looksClassic(value: Record<string, unknown>): boolean {
  return (
    Object.hasOwn(value, "claims") ||
    Object.hasOwn(value, "coseHex") ||
    Object.hasOwn(value, "encoding") ||
    Object.hasOwn(value, "signature") ||
    Object.hasOwn(value, "publicKeyPem")
  );
}

type Opened = {
  nested: Record<string, unknown>;
  /** The classic COSE_Sign1 octets the pair label binds and the classic signature is checked over. */
  classicBytes: Uint8Array;
  classicProtected: Uint8Array;
  pqProtected: Uint8Array;
  payload: Uint8Array;
  classicHeader: CborMap;
  pqHeader: CborMap;
  classicSig: Uint8Array;
  pqSig: Uint8Array;
};

/**
 * One hybrid verification. The claims callback keeps each role's grammar, and
 * the signature is checked once. A prepared policy is the verifier's; a plain
 * object is refused before the runtime probe. Malformed evidence returns a
 * result and does not throw.
 */
type ClaimsCheck = (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null;

/** The content type 0.21.0 used when the caller did not pass one. */
export function defaultHybridContentType(role: HybridRole): string {
  return role === "receipt" ? CTY_RECEIPT : CTY_CHECKPOINT;
}

/**
 * `expectedContentType` is optional. 0.21.0 called this with the claims
 * callback in that position; a string there is the content type, and a
 * function there is the old call. The default is the 0.21.0 role default.
 */
export function verifyHybridEnvelope(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: ClaimsCheck,
): HybridVerifyResult;
export function verifyHybridEnvelope(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  checkClaims: ClaimsCheck,
): HybridVerifyResult;
export function verifyHybridEnvelope(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCheck: string | ClaimsCheck,
  checkClaims?: ClaimsCheck,
): HybridVerifyResult {
  const outcome = verifyHybridShared(evidence, policy, role, expectedContentTypeOrCheck, checkClaims, 1);
  return outcome.pair !== null ? { ok: true } : outcome.result;
}

/**
 * Internal version 2 envelope check. Same inputs as `verifyHybridEnvelope`;
 * the required pair version is 2, taken from this function, not from the
 * header. Not a package export.
 */
export function verifyHybridEnvelopeVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: ClaimsCheck,
): HybridVerifyResult;
export function verifyHybridEnvelopeVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  checkClaims: ClaimsCheck,
): HybridVerifyResult;
export function verifyHybridEnvelopeVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCheck: string | ClaimsCheck,
  checkClaims?: ClaimsCheck,
): HybridVerifyResult {
  const outcome = verifyHybridShared(evidence, policy, role, expectedContentTypeOrCheck, checkClaims, 2);
  return outcome.pair !== null ? { ok: true } : outcome.result;
}

/**
 * The same inputs and the same checks as `verifyHybridEnvelope`, through the
 * same inner path. On success it also returns the pair that verified both
 * halves, taken from the verification that produced the result; the input is
 * not read again. On failure it returns the code and detail
 * `verifyHybridEnvelope` returns for the same input.
 */
export function verifyHybridEnvelopeWithPair(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: ClaimsCheck,
): HybridEnvelopePairResult;
export function verifyHybridEnvelopeWithPair(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  checkClaims: ClaimsCheck,
): HybridEnvelopePairResult;
export function verifyHybridEnvelopeWithPair(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCheck: string | ClaimsCheck,
  checkClaims?: ClaimsCheck,
): HybridEnvelopePairResult {
  const outcome = verifyHybridShared(evidence, policy, role, expectedContentTypeOrCheck, checkClaims);
  return outcome.pair !== null ? { ok: true, pair: outcome.pair } : outcome.result;
}

/**
 * The same inputs, checks, reads and refusals as `verifyHybridEnvelope`,
 * through the same inner path. On success it also returns the pair that
 * verified both halves and `classicOctets`: the classic COSE_Sign1 octets
 * that path read from `coseHex` once, bound to the PQ half by
 * `cedulon-pair` and checked under the classic signature. A caller that
 * needs those octets after verification (an SLH-DSA binding, a digest
 * index) takes them from here and does not read `coseHex` again. Under the
 * blinded-receipt content type they are the issued SD-CWT octets that
 * verification used. Each call returns an array of its own. On failure it
 * returns the code and detail `verifyHybridEnvelope` returns for the same
 * input.
 */
export function verifyHybridEnvelopeWithClassic(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: ClaimsCheck,
): HybridEnvelopeClassicResult {
  const outcome = verifyHybridShared(evidence, policy, role, expectedContentType, checkClaims);
  return outcome.pair !== null
    ? { ok: true, pair: outcome.pair, classicOctets: outcome.classicOctets }
    : outcome.result;
}

/**
 * The version 2 counterpart of `verifyHybridEnvelopeWithClassic`. Same
 * inputs, checks, reads and refusals, through the same inner path, with
 * pair version 2 required by this function rather than by the header. On
 * success it returns the pair and the classic octets that path verified.
 * Not a package export.
 */
export function verifyHybridEnvelopeWithClassicVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: ClaimsCheck,
): HybridEnvelopeClassicResult {
  const outcome = verifyHybridShared(evidence, policy, role, expectedContentType, checkClaims, 2);
  return outcome.pair !== null
    ? { ok: true, pair: outcome.pair, classicOctets: outcome.classicOctets }
    : outcome.result;
}

/** Pair version the caller requires. Version 1 is SHA-384; version 2 is SHA-512. */
export type PairVersion = 1 | 2;

/** The one path both public functions run. */
function verifyHybridShared(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCheck: string | ClaimsCheck,
  checkClaims: ClaimsCheck | undefined,
  pairVersion: PairVersion = 1,
): SharedOutcome {
  const expectedContentType =
    typeof expectedContentTypeOrCheck === "string" ? expectedContentTypeOrCheck : defaultHybridContentType(role);
  const check = typeof expectedContentTypeOrCheck === "function" ? expectedContentTypeOrCheck : checkClaims;
  if (check === undefined) return { pair: null, result: fail("pq-suite-mismatch", "content-type") };
  const box: { verified: VerifiedHalves | null } = { verified: null };
  let failure: HybridVerifyFailure | null;
  try {
    failure = verifyHybridInner(evidence, policy, role, expectedContentType, check, box, pairVersion);
  } catch {
    return { pair: null, result: fail("pq-signature-bad", "pq-verify") };
  }
  // `box.verified` is written only on the last line of a successful run of this call.
  if (box.verified !== null) return { pair: box.verified.pair, classicOctets: box.verified.classicOctets };
  return { pair: null, result: failure ?? fail("pq-signature-bad", "pq-verify") };
}

/** Returns the refusal, or null after writing the verified pair and classic octets into `box`. */
function verifyHybridInner(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  checkClaims: (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null,
  box: { verified: VerifiedHalves | null },
  pairVersion: PairVersion,
): HybridVerifyFailure | null {
  if (!(policy instanceof HybridPolicy) || !isPinnedPolicy(policy)) {
    return fail("hybrid-policy-invalid", "policy");
  }
  if (!ensureVerifyProbe()) {
    return fail("pq-unsupported-runtime", "runtime");
  }
  const wrapped = openWrapper(evidence, role);
  if (!wrapped.ready) {
    return wrapped.result;
  }
  const opened = openHalves(wrapped.nested, wrapped.pqHex, expectedContentType, undefined, pairVersion);
  if (!opened.ok) {
    return opened.result;
  }
  const claims = checkClaims(opened.value.payload, opened.value.nested);
  if (claims !== null && !claims.ok) {
    return claims;
  }
  const pair = findPair(opened.value, policy, role);
  if (!pair.ok) {
    return pair.result;
  }
  if (opened.value.pqSig.length !== ML_DSA_87_SIG_LEN) {
    return fail("pq-signature-bad", "pq-signature-length");
  }
  if (opened.value.classicSig.length !== ED25519_SIG_LEN) {
    return fail("classic-signature-bad", "classic-signature-length");
  }
  const classicTbs = sigStructure(opened.value.classicProtected, opened.value.payload);
  noteClassicEvidenceVerify();
  if (!cryptoOk(pair.edKey, classicTbs, opened.value.classicSig)) {
    return fail("classic-signature-bad", "classic-verify");
  }
  // The outer base64 `signature` copy is not an acceptance condition (core-06,
  // Changes since -05): it is an unsigned surface and is not read here.
  const verdict = pqVerify(opened.value, pair.pqKey);
  if (!verdict.ok) return verdict;
  // The keys that just verified both halves, as the policy holds them, and
  // the classic octets both halves were checked against. `openHalves` made
  // that array from this call's one read of coseHex; nothing else holds it.
  box.verified = {
    pair: Object.freeze({ edKey: pair.edKey, pqKey: pair.pqKey }),
    classicOctets: opened.value.classicBytes,
  };
  return null;
}

function pqVerify(opened: Opened, pqKey: KeyObject): HybridVerifyResult {
  const pqTbs = sigStructure(opened.pqProtected, opened.payload);
  notePqEvidenceVerify();
  if (!cryptoOk(pqKey, pqTbs, opened.pqSig)) {
    return fail("pq-signature-bad", "pq-verify");
  }
  return { ok: true };
}

const POLICY_KEYS = new WeakMap<HybridPolicy, number>();
let nextPolicyKey = 0;

/** A number per policy object, for cache keys. Two policies never share one. */
function policyKey(policy: HybridPolicy): number {
  let key = POLICY_KEYS.get(policy);
  if (key === undefined) {
    nextPolicyKey += 1;
    key = nextPolicyKey;
    POLICY_KEYS.set(policy, key);
  }
  return key;
}

/**
 * Verdict objects this module made, each tied to the key it was computed for.
 * The caller's map stays the store and is used through its own get and set, so
 * its eviction and clearing apply: an entry it drops is computed again. An entry
 * changed, planted or moved to another key is not one of these objects for that
 * key, so it is never trusted.
 */
const OWN_VERDICTS = new WeakMap<object, string>();

function trustedCacheGet(
  cache: Map<string, HybridVerifyResult> | undefined,
  key: string,
): HybridVerifyResult | undefined {
  if (cache === undefined) return undefined;
  let entry: unknown;
  try {
    entry = cache.get(key);
  } catch {
    return undefined;
  }
  if (entry === null || typeof entry !== "object") return undefined;
  return OWN_VERDICTS.get(entry) === key ? (entry as HybridVerifyResult) : undefined;
}

function trustedCacheSet(
  cache: Map<string, HybridVerifyResult> | undefined,
  key: string,
  result: HybridVerifyResult,
): void {
  if (cache === undefined) return;
  const verdict = Object.freeze({ ...result }) as HybridVerifyResult;
  OWN_VERDICTS.set(verdict, key);
  try {
    cache.set(key, verdict);
  } catch {
    // A cache that refuses the write is computed again next time.
  }
}

export type PqHalfResult =
  | {
      ok: true;
      inner: Record<string, unknown>;
      /**
       * The classic COSE_Sign1 octets the verdict covers, from the one read of
       * `coseHex`. For a receipt or a checkpoint they are those octets. For a
       * blinded receipt they are the issued SD-CWT: a holder presentation's
       * `kcwt` restored to that COSE_Sign1 with an empty unprotected header,
       * or an issued SD-CWT returned with an empty unprotected header. A
       * caller takes them here and does not read `coseHex` again. A cache hit
       * returns the same octets.
       */
      classicOctets: Uint8Array;
    }
  | { ok: false; code: Exclude<HybridVerifyResult, { ok: true }>["code"]; detail: string };

/**
 * The post-quantum half of a hybrid object and nothing else: the wrapper
 * shape, alg -50, the `cedulon-pair` header bound to the exact classic COSE
 * bytes, the role, the pinned pair named by both kids, and the ML-DSA-87
 * signature. The classic signature, the presented claims, `encoding` and the
 * signature copy are the classic verifier's questions and are not asked here.
 * A caller that accepts the result hands `inner` to the classic verifier.
 * `inner` is the presented object as given: an `ok` here says nothing about
 * its `claims`, and no amount or party is read from it before the classic
 * verifier accepts it.
 *
 * `cache` keys the verdict by role, the expected content type, and the two
 * COSE hex strings. Those are the bytes and the API argument the verdict
 * depends on beyond the wrapper shape.
 */
/**
 * `expectedContentType` is optional. 0.21.0 passed the cache in that
 * position. A string is the content type; a map is the old cache argument.
 * The default content type is the 0.21.0 role default.
 */
export function verifyPqHalf(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult;
export function verifyPqHalf(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult;
export function verifyPqHalf(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCache?: string | Map<string, HybridVerifyResult>,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult {
  const expectedContentType =
    typeof expectedContentTypeOrCache === "string" ? expectedContentTypeOrCache : defaultHybridContentType(role);
  const resolvedCache = typeof expectedContentTypeOrCache === "string" ? cache : expectedContentTypeOrCache;
  try {
    return verifyPqHalfInner(evidence, policy, role, expectedContentType, resolvedCache, 1);
  } catch {
    return { ok: false, code: "pq-signature-bad", detail: "pq-verify" };
  }
}

/** Internal version 2 PQ-half check. Not a package export. */
export function verifyPqHalfVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult;
export function verifyPqHalfVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult;
export function verifyPqHalfVersion2(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentTypeOrCache?: string | Map<string, HybridVerifyResult>,
  cache?: Map<string, HybridVerifyResult>,
): PqHalfResult {
  const expectedContentType =
    typeof expectedContentTypeOrCache === "string" ? expectedContentTypeOrCache : defaultHybridContentType(role);
  const resolvedCache = typeof expectedContentTypeOrCache === "string" ? cache : expectedContentTypeOrCache;
  try {
    return verifyPqHalfInner(evidence, policy, role, expectedContentType, resolvedCache, 2);
  } catch {
    return { ok: false, code: "pq-signature-bad", detail: "pq-verify" };
  }
}

function verifyPqHalfInner(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  expectedContentType: string,
  cache: Map<string, HybridVerifyResult> | undefined,
  pairVersion: PairVersion = 1,
): PqHalfResult {
  if (!(policy instanceof HybridPolicy) || !isPinnedPolicy(policy)) {
    return { ok: false, code: "hybrid-policy-invalid", detail: "policy" };
  }
  if (!ensureVerifyProbe()) {
    return { ok: false, code: "pq-unsupported-runtime", detail: "runtime" };
  }
  const wrapped = openWrapper(evidence, role);
  if (!wrapped.ready) {
    return wrapped.result.ok ? { ok: false, code: "pq-suite-mismatch", detail: "wrapper" } : wrapped.result;
  }
  // Both lengths are decided before either string is scanned or used as a key.
  if (wrapped.pqHex.length > HYBRID_HEX_MAX) {
    return { ok: false, code: "pq-signature-bad", detail: "pq-hex-too-long" };
  }
  const classicHex = ownData(wrapped.nested, "coseHex").value;
  // The verdict depends on the pins, so the key names the policy: a cache
  // shared across policies never hands one policy's verdict to another.
  const key =
    typeof classicHex === "string" && classicHex.length <= HYBRID_HEX_MAX
      ? pairVersion === 1
        ? `${policyKey(policy)}\u0000${role}\u0000${expectedContentType}\u0000${classicHex}\u0000${wrapped.pqHex}`
        : `${policyKey(policy)}\u0000${role}\u0000${expectedContentType}\u0000${classicHex}\u0000${wrapped.pqHex}\u0000v2`
      : undefined;
  let result = key === undefined ? undefined : trustedCacheGet(cache, key);
  if (result === undefined) {
    result = pqHalfVerdict(wrapped.nested, wrapped.pqHex, role, expectedContentType, policy, classicHex, pairVersion);
    if (key !== undefined) trustedCacheSet(cache, key, result);
  }
  if (!result.ok) return result;
  // The inner object goes to the classic verifier by reference. Its coseHex is
  // read once above for the key and the check; a caller's cache get or set ran
  // since, so the object must still hold those bytes when it is handed over.
  if (ownData(wrapped.nested, "coseHex").value !== classicHex) {
    return { ok: false, code: "pq-suite-mismatch", detail: "classic-hex-changed" };
  }
  // The verdict covers the issued classic COSE_Sign1. For a blinded
  // presentation that is not the presented KBT. A cache hit returns it too.
  if (typeof classicHex !== "string") {
    return { ok: false, code: "pq-suite-mismatch", detail: "classic-hex-absent" };
  }
  const parsed = readHex(classicHex, "classic-hex-too-long");
  if (!parsed.ok) {
    return { ok: false, code: "pq-suite-mismatch", detail: parsed.detail };
  }
  const issued = classicBytesOf(parsed.bytes, expectedContentType);
  return {
    ok: true,
    inner: wrapped.nested,
    classicOctets: issued === parsed.bytes ? parsed.bytes : Uint8Array.from(issued),
  };
}

/** Issued SD-CWT octets when the content type is a blinded receipt; otherwise the octets themselves. */
function classicBytesOf(classicHexBytes: Uint8Array, expectedContentType: string): Uint8Array {
  if (expectedContentType !== CTY_BLINDED_RECEIPT) return classicHexBytes;
  const blinded = classifyBlindedClassic(classicHexBytes);
  return blinded.kind === "other" ? classicHexBytes : blinded.issued;
}

function pqHalfVerdict(
  nested: Record<string, unknown>,
  pqHex: string,
  role: HybridRole,
  expectedContentType: string,
  policy: HybridPolicy,
  classicValue: unknown,
  pairVersion: PairVersion,
): HybridVerifyResult {
  const opened = openHalves(nested, pqHex, expectedContentType, { value: classicValue }, pairVersion);
  if (!opened.ok) {
    return opened.result;
  }
  const pair = findPair(opened.value, policy, role);
  if (!pair.ok) {
    return pair.result;
  }
  if (opened.value.pqSig.length !== ML_DSA_87_SIG_LEN) {
    return fail("pq-signature-bad", "pq-signature-length");
  }
  return pqVerify(opened.value, pair.pqKey);
}

function findPair(
  opened: Opened,
  policy: HybridPolicy,
  role: HybridRole,
): { ok: true; edKey: KeyObject; pqKey: KeyObject } | { ok: false; result: HybridVerifyFailure } {
  const edKid = mapGet(opened.classicHeader, COSE_HDR_KID);
  const pqKid = mapGet(opened.pqHeader, COSE_HDR_KID);
  if (!(edKid instanceof Uint8Array) || !(pqKid instanceof Uint8Array)) {
    return { ok: false, result: fail("pq-suite-mismatch", "cose-protected-header") };
  }
  const pair = pinnedPair(policy, role, edKid, pqKid);
  if (pair === undefined) {
    return { ok: false, result: fail("issuer-key-mismatch", "kid") };
  }
  return { ok: true, edKey: pair.edKey, pqKey: pair.pqKey };
}

export function cryptoOk(key: KeyObject, tbs: Uint8Array, signature: Uint8Array): boolean {
  try {
    return verify(null, Buffer.from(tbs), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

function openWrapper(
  evidence: unknown,
  role: HybridRole,
): { ready: true; nested: Record<string, unknown>; pqHex: string } | { ready: false; result: HybridVerifyFailure } {
  if (!isRecord(evidence)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-type") };
  }
  const roleKey = role === "receipt" ? "receipt" : "checkpoint";
  const otherKey = role === "receipt" ? "checkpoint" : "receipt";
  // Every wrapper member is read once as own data. An accessor could answer
  // one way here and another way to the classic verifier.
  if (hasAccessor(evidence)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-members") };
  }
  const hybrid = ownData(evidence, "hybrid");
  if (!hybrid.has) {
    if (looksClassic(evidence)) {
      return { ready: false, result: fail("pq-signature-missing", "legacy-object") };
    }
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-members") };
  }
  if (hybrid.value !== 1) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-version") };
  }
  if (Object.hasOwn(evidence, otherKey) && !Object.hasOwn(evidence, roleKey)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-role") };
  }
  const allowed = new Set(["hybrid", roleKey, "pqCoseHex"]);
  for (const key of Object.keys(evidence)) {
    if (!allowed.has(key)) {
      return { ready: false, result: fail("pq-suite-mismatch", "wrapper-members") };
    }
  }
  const nested = ownData(evidence, roleKey).value;
  if (!isRecord(nested)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-role") };
  }
  const pqHex = ownData(evidence, "pqCoseHex").value;
  if (pqHex === undefined || pqHex === "") {
    return { ready: false, result: fail("pq-signature-missing", "pq-absent") };
  }
  if (typeof pqHex !== "string") {
    return { ready: false, result: fail("pq-signature-bad", "pq-hex-type") };
  }
  return { ready: true, nested, pqHex };
}

export type BlindedClassicParse =
  | { kind: "presentation"; issued: Uint8Array }
  | { kind: "issued"; issued: Uint8Array }
  | { kind: "other" };

/**
 * One classification of classic COSE bytes, shared with `verifyBlindedReceipt`.
 * A presentation is a KBT only when both `typ` and the content type name a
 * KBT. `typ` alone, or a bare `kcwt`, on a twelve-label receipt does not
 * unwrap. An issued SD-CWT is the bytes with an empty unprotected header.
 * Anything else is not a blinded receipt.
 */
export function classifyBlindedClassic(bytes: Uint8Array): BlindedClassicParse {
  try {
    const msg = decodeCoseSign1AllowingUnprotected(bytes);
    const header = decodeCbor(msg.protectedHeader);
    if (!isCborMap(header)) return { kind: "other" };
    const typ = mapGet(header, COSE_HDR_TYP);
    const contentType = mapGet(header, COSE_HDR_CONTENT_TYPE);
    if (typ === KBT_TYP && contentType === CTY_KBT) {
      const kcwt = mapGet(header, COSE_HDR_KCWT);
      if (!Array.isArray(kcwt) || kcwt.length !== 4) return { kind: "other" };
      if (!(kcwt[0] instanceof Uint8Array) || !(kcwt[2] instanceof Uint8Array) || !(kcwt[3] instanceof Uint8Array)) {
        return { kind: "other" };
      }
      return { kind: "presentation", issued: encodeCbor([kcwt[0], cborMap([]), kcwt[2], kcwt[3]]) };
    }
    if (typ === SD_CWT_TYP || contentType === CTY_BLINDED_RECEIPT) {
      if (msg.unprotected.$map.length === 0) return { kind: "issued", issued: bytes };
      return {
        kind: "issued",
        issued: encodeCbor([msg.protectedHeader, cborMap([]), msg.payload, msg.signature]),
      };
    }
    return { kind: "other" };
  } catch {
    return { kind: "other" };
  }
}

/** Issued octets of a blinded receipt or a KBT over one; null otherwise. */
export function classicBlindedIssuedOctets(bytes: Uint8Array): Uint8Array | null {
  const parsed = classifyBlindedClassic(bytes);
  return parsed.kind === "other" ? null : parsed.issued;
}

/**
 * A hybrid receipt whose classic half is an SD-CWT or a KBT over one.
 * `receipt` is read once, inside this function's try. A throwing getter
 * is not a blinded receipt.
 */
export function isBlindedHybridClassic(evidence: unknown): boolean {
  try {
    if (!isRecord(evidence)) return false;
    const receipt = Object.hasOwn(evidence, "receipt") ? evidence.receipt : undefined;
    const nested = isRecord(receipt) ? receipt : evidence;
    const hex = ownData(nested, "coseHex").value;
    if (typeof hex !== "string" || hex.length === 0 || hex.length > HYBRID_HEX_MAX) return false;
    const parsed = readHex(hex, "classic-hex-too-long");
    if (!parsed.ok) return false;
    return classicBlindedIssuedOctets(parsed.bytes) !== null;
  } catch {
    return false;
  }
}

function openHalves(
  nested: Record<string, unknown>,
  pqHex: string,
  expectedContentType: string,
  classicRead?: { value: unknown },
  pairVersion: PairVersion = 1,
): { ok: true; value: Opened } | { ok: false; result: HybridVerifyFailure } {
  // PQ length is a property of the wrapper string. It is decided before the classic
  // envelope is read, scanned, or decoded.
  if (pqHex.length > HYBRID_HEX_MAX) {
    return { ok: false, result: fail("pq-signature-bad", "pq-hex-too-long") };
  }
  // Own data only: the bytes the PQ half is bound to are the bytes the
  // classic verifier will read next, not an inherited or computed value. They
  // are read after the PQ length is decided; a caller that already read them
  // passes that one value (even undefined), so they are read once.
  const classicValue = classicRead !== undefined ? classicRead.value : ownData(nested, "coseHex").value;
  if (typeof classicValue !== "string" || classicValue.length === 0) {
    return { ok: false, result: fail("pq-suite-mismatch", "classic-hex-absent") };
  }
  if (classicValue.length > HYBRID_HEX_MAX) {
    return { ok: false, result: fail("pq-suite-mismatch", "classic-hex-too-long") };
  }
  const classicHex = readHex(classicValue, "classic-hex-too-long");
  if (!classicHex.ok) {
    return { ok: false, result: fail("pq-suite-mismatch", classicHex.detail) };
  }
  const classicBytes = classicBytesOf(classicHex.bytes, expectedContentType);
  const classic = openCose(classicBytes);
  if (!classic.ok) {
    return { ok: false, result: fail("pq-suite-mismatch", classic.detail) };
  }
  const pqParsed = readHex(pqHex, "pq-hex-too-long");
  if (!pqParsed.ok) {
    return { ok: false, result: fail("pq-signature-bad", pqParsed.detail) };
  }
  const pq = openCose(pqParsed.bytes);
  if (!pq.ok) {
    return { ok: false, result: fail("pq-signature-bad", pq.detail) };
  }
  const profile = profileProblem(
    classic.header,
    pq.header,
    classic.msg.payload,
    pq.msg.payload,
    classicBytes,
    expectedContentType,
    "record",
    pairVersion,
  );
  if (profile !== null) {
    return { ok: false, result: fail("pq-suite-mismatch", profile) };
  }
  return {
    ok: true,
    value: {
      nested,
      classicBytes,
      classicProtected: classic.msg.protectedHeader,
      pqProtected: pq.msg.protectedHeader,
      payload: classic.msg.payload,
      classicHeader: classic.header,
      pqHeader: pq.header,
      classicSig: classic.msg.signature,
      pqSig: pq.msg.signature,
    },
  };
}

/**
 * `maxSignature` is the signature bound: `CBOR_MAX_STRING`, the bound of every
 * string, unless the caller decodes an SLH-DSA signature.
 */
export function openCose(
  bytes: Uint8Array,
  maxSignature: number = CBOR_MAX_STRING,
): { ok: true; msg: ReturnType<typeof decodeCoseSign1>; header: CborMap } | { ok: false; detail: string } {
  try {
    const msg = decodeCoseSign1WithSignatureBound(bytes, maxSignature);
    decodeProtectedHeader(msg.protectedHeader);
    const header = decodeCbor(msg.protectedHeader);
    if (!isCborMap(header)) {
      return { ok: false, detail: "cose-protected-header" };
    }
    return { ok: true, msg, header };
  } catch (err) {
    return { ok: false, detail: namedDecodeRefusal(err) ?? "cose-protected-header" };
  }
}

/**
 * `classicLabels` names the label rule of the classic half: "record" for every
 * hybrid record and for `verifyPqHalf`, "kbt" only on the holder PQ half's own
 * path, whose classic half is a Key Binding Token.
 */
function profileProblem(
  classicHeader: CborMap,
  pqHeader: CborMap,
  classicPayload: Uint8Array,
  pqPayload: Uint8Array,
  classicBytes: Uint8Array,
  expectedContentType: string,
  classicLabels: "record" | "kbt",
  pairVersion: PairVersion = 1,
): string | null {
  const classicProblem = classicLabels === "kbt" ? kbtLabelProblem(classicHeader) : labelProblem(classicHeader, false);
  const labels = classicProblem ?? labelProblem(pqHeader, true);
  if (labels !== null) {
    return labels;
  }
  if (mapGet(classicHeader, COSE_HDR_ALG) !== COSE_ALG_ED25519) {
    return "classic-alg";
  }
  if (mapGet(pqHeader, COSE_HDR_ALG) !== COSE_ALG_ML_DSA_87) {
    return "pq-alg";
  }
  const classicCt = mapGet(classicHeader, COSE_HDR_CONTENT_TYPE);
  if (classicCt !== expectedContentType || mapGet(pqHeader, COSE_HDR_CONTENT_TYPE) !== expectedContentType) {
    return "content-type";
  }
  if (
    expectedContentType === CTY_BLINDED_RECEIPT &&
    (mapGet(classicHeader, COSE_HDR_TYP) !== SD_CWT_TYP || mapGet(classicHeader, COSE_HDR_SD_ALG) !== SD_ALG_SHA256)
  ) {
    return "protected-label";
  }
  if (!bytesEqual(classicPayload, pqPayload)) {
    return "payload";
  }
  const pair = mapGet(pqHeader, PAIR);
  if (pairVersion === 2) {
    return pairProblemVersion2(pair, classicBytes);
  }
  const digest = createHash("sha384").update(classicBytes).digest();
  return pairProblem(pair, digest);
}

function labelProblem(header: CborMap, pq: boolean): string | null {
  const contentType = mapGet(header, COSE_HDR_CONTENT_TYPE);
  // A twelve-label receipt keeps the receipt content type. `typ` and `kcwt`
  // are presentation labels; carrying either is not that receipt.
  if (
    !pq &&
    contentType === CTY_RECEIPT &&
    (mapGet(header, COSE_HDR_TYP) !== undefined || mapGet(header, COSE_HDR_KCWT) !== undefined)
  ) {
    return "protected-label";
  }
  const blinded = contentType === CTY_BLINDED_RECEIPT;
  let sawPair = false;
  for (const [key] of header.$map) {
    if (key === COSE_HDR_ALG || key === 2 || key === COSE_HDR_CONTENT_TYPE || key === COSE_HDR_KID) {
      continue;
    }
    if (key === PAIR) {
      sawPair = true;
      if (!pq) {
        return "classic-pair-label";
      }
      continue;
    }
    if (blinded && (key === COSE_HDR_TYP || key === COSE_HDR_SD_ALG)) {
      continue;
    }
    return "protected-label";
  }
  if (pq && !sawPair) {
    return "pair-missing";
  }
  return null;
}

/**
 * The label rule of a Key Binding Token as the classic half: the labels every
 * classic half may carry, plus `typ` 294 and `kcwt`, which make it a KBT
 * (draft-ietf-spice-sd-cwt-09 section 8.1). Only the holder PQ half's path
 * applies it; `verifyPqHalf` keeps the record rule above.
 */
function kbtLabelProblem(header: CborMap): string | null {
  for (const [key, value] of header.$map) {
    if (key === COSE_HDR_ALG || key === 2 || key === COSE_HDR_CONTENT_TYPE || key === COSE_HDR_KID) {
      continue;
    }
    if (key === COSE_HDR_KCWT || (key === COSE_HDR_TYP && value === KBT_TYP)) {
      continue;
    }
    if (key === PAIR) {
      return "classic-pair-label";
    }
    return "protected-label";
  }
  return null;
}

/**
 * The holder's PQ half of a blinded presentation, on a verification path of
 * its own. `kbt` is the Key Binding Token octets the classic verifier accepted
 * under the credential's `cnf` key, and `holderKey` is the ML-DSA-87 key the
 * caller read from claim -71101 of the credential the issuer's pair verified;
 * neither comes from the half itself. The half is laid out as
 * `signPqCoseSign1(kbt, holderPq, CTY_KBT)` lays it out: alg -50, the KBT's
 * content type and payload, the pair digest over the KBT octets, and the kid
 * of `holderKey`. It carries no `typ` and no `kcwt`: it is not a KBT. The hex
 * is bounded before it is scanned. Returns a result and does not throw.
 */
export function verifyHolderPqHalf(kbt: Uint8Array, holderPqCoseHex: unknown, holderKey: KeyObject): HybridVerifyResult {
  try {
    return verifyHolderPqHalfInner(kbt, holderPqCoseHex, holderKey, 1);
  } catch {
    return fail("pq-signature-bad", "pq-verify");
  }
}

/** Internal version 2 holder PQ-half check. Not a package export. */
export function verifyHolderPqHalfVersion2(
  kbt: Uint8Array,
  holderPqCoseHex: unknown,
  holderKey: KeyObject,
): HybridVerifyResult {
  try {
    return verifyHolderPqHalfInner(kbt, holderPqCoseHex, holderKey, 2);
  } catch {
    return fail("pq-signature-bad", "pq-verify");
  }
}

function verifyHolderPqHalfInner(
  kbt: Uint8Array,
  holderPqCoseHex: unknown,
  holderKey: KeyObject,
  pairVersion: PairVersion = 1,
): HybridVerifyResult {
  if (holderPqCoseHex === undefined || holderPqCoseHex === "") {
    return fail("pq-signature-missing", "pq-absent");
  }
  if (typeof holderPqCoseHex !== "string") {
    return fail("pq-signature-bad", "pq-hex-type");
  }
  if (holderPqCoseHex.length > HYBRID_HEX_MAX) {
    return fail("pq-signature-bad", "pq-hex-too-long");
  }
  if (!ensureVerifyProbe()) {
    return fail("pq-unsupported-runtime", "runtime");
  }
  if (holderKey.type !== "public" || (holderKey.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
    return fail("pq-suite-mismatch", "holder-key");
  }
  const classic = openCose(kbt);
  if (!classic.ok) {
    return fail("pq-suite-mismatch", classic.detail);
  }
  const pqParsed = readHex(holderPqCoseHex, "pq-hex-too-long");
  if (!pqParsed.ok) {
    return fail("pq-signature-bad", pqParsed.detail);
  }
  const pq = openCose(pqParsed.bytes);
  if (!pq.ok) {
    return fail("pq-signature-bad", pq.detail);
  }
  const profile = profileProblem(
    classic.header,
    pq.header,
    classic.msg.payload,
    pq.msg.payload,
    kbt,
    CTY_KBT,
    "kbt",
    pairVersion,
  );
  if (profile !== null) {
    return fail("pq-suite-mismatch", profile);
  }
  const kid = mapGet(pq.header, COSE_HDR_KID);
  if (!(kid instanceof Uint8Array)) {
    return fail("pq-suite-mismatch", "cose-protected-header");
  }
  if (!bytesEqual(kid, kidFromDer(holderKey.export({ type: "spki", format: "der" })))) {
    return fail("issuer-key-mismatch", "kid");
  }
  if (pq.msg.signature.length !== ML_DSA_87_SIG_LEN) {
    return fail("pq-signature-bad", "pq-signature-length");
  }
  notePqEvidenceVerify();
  if (!cryptoOk(holderKey, sigStructure(pq.msg.protectedHeader, pq.msg.payload), pq.msg.signature)) {
    return fail("pq-signature-bad", "pq-verify");
  }
  return { ok: true };
}

export function pairProblem(value: CborVal | undefined, digest: Uint8Array): string | null {
  if (!Array.isArray(value) || value.length !== 3 || value[0] !== 1) {
    return "pair-value";
  }
  const algs = value[1];
  if (!Array.isArray(algs) || algs.length !== 2 || algs[0] !== COSE_ALG_ED25519 || algs[1] !== COSE_ALG_ML_DSA_87) {
    return "pair-value";
  }
  const got = value[2];
  if (!(got instanceof Uint8Array) || got.length !== digest.length) {
    return "pair-value";
  }
  if (!bytesEqual(got, digest)) {
    return "pair-digest";
  }
  return null;
}

/**
 * Version 2 pair check. The required version comes from the caller, never
 * from the header. One result per value, in this order: shape and algorithms
 * and a first item other than 1 or 2 are `pair-value`; first item 1 with a
 * 48-octet digest is `pair-version`; first item 1 with any other length is
 * `pair-value`; first item 2 with a digest that is not 64 octets is
 * `pair-value`; first item 2, 64 octets, not the SHA-512 of `classicBytes`
 * is `pair-digest`.
 */
export function pairProblemVersion2(value: CborVal | undefined, classicBytes: Uint8Array): string | null {
  if (!Array.isArray(value) || value.length !== 3) {
    return "pair-value";
  }
  const algs = value[1];
  if (!Array.isArray(algs) || algs.length !== 2 || algs[0] !== COSE_ALG_ED25519 || algs[1] !== COSE_ALG_ML_DSA_87) {
    return "pair-value";
  }
  const version = value[0];
  if (version !== 1 && version !== 2) {
    return "pair-value";
  }
  const got = value[2];
  if (!(got instanceof Uint8Array)) {
    return "pair-value";
  }
  if (version === 1) {
    return got.length === 48 ? "pair-version" : "pair-value";
  }
  if (got.length !== 64) {
    return "pair-value";
  }
  const digest = createHash("sha512").update(classicBytes).digest();
  if (!bytesEqual(got, digest)) {
    return "pair-digest";
  }
  return null;
}

/**
 * PQ COSE_Sign1 over the payload of an existing classic COSE_Sign1. The pair
 * digest is SHA-384 of those classic bytes, signature included. The classic
 * header is not rewritten, and the result is returned only after it verifies
 * under the signer's declared public key.
 */
export function signPqCoseSign1(
  classicCoseBytes: Uint8Array,
  pqSigner: PqSigner,
  expectedContentType: string,
): Uint8Array {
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
  const payload = Uint8Array.from(classicPayload(classicCoseBytes, expectedContentType));
  const digest = createHash("sha384").update(classicCoseBytes).digest();
  return signPqHalf(payload, digest, parsed.der, pqSigner, expectedContentType);
}

/**
 * Internal version 2 signer: SHA-512 of the entire classic COSE_Sign1, pair
 * `[2, [-19, -50], digest]`. Not a package export.
 */
export function signPqCoseSign1Version2(
  classicCoseBytes: Uint8Array,
  pqSigner: PqSigner,
  expectedContentType: string,
): Uint8Array {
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
  const payload = Uint8Array.from(classicPayload(classicCoseBytes, expectedContentType));
  const digest = createHash("sha512").update(classicCoseBytes).digest();
  return signPqHalfWithVersion(payload, digest, parsed.der, pqSigner, expectedContentType, 2);
}

/**
 * The PQ COSE_Sign1 both signing variants lay out: alg -50, the content type,
 * kid, and the `cedulon-pair` header holding `digest`, over `payload`. It is
 * returned only after it verifies under `pqDer`, the signer's declared key.
 */
export function signPqHalf(
  payload: Uint8Array,
  digest: Uint8Array,
  pqDer: Buffer,
  pqSigner: PqSigner,
  expectedContentType: string,
): Uint8Array {
  return signPqHalfWithVersion(payload, digest, pqDer, pqSigner, expectedContentType, 1);
}

/** Internal PQ half writer. `pairVersion` is the caller's, never read from a header. */
export function signPqHalfWithVersion(
  payload: Uint8Array,
  digest: Uint8Array,
  pqDer: Buffer,
  pqSigner: PqSigner,
  expectedContentType: string,
  pairVersion: PairVersion,
): Uint8Array {
  const header = Uint8Array.from(
    encodeCbor(
      cborMap([
        [COSE_HDR_ALG, COSE_ALG_ML_DSA_87],
        [COSE_HDR_CONTENT_TYPE, expectedContentType],
        [COSE_HDR_KID, kidFromDer(pqDer)],
        [PAIR, [pairVersion, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(digest)]],
      ]),
    ),
  );
  const signature = takeSignature(pqSigner, Uint8Array.from(sigStructure(header, payload)));
  if (!ensureVerifyProbe()) {
    throw new Error("pq-unsupported-runtime");
  }
  let key: KeyObject;
  try {
    key = createPublicKey({ key: pqDer, format: "der", type: "spki" });
  } catch {
    throw new Error("cose-key-type");
  }
  let ok = false;
  try {
    ok = verify(null, Buffer.from(sigStructure(header, payload)), key, Buffer.from(signature));
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new Error("pq-signer-failed");
  }
  return encodeCoseSign1({
    protectedHeader: header,
    unprotected: {},
    payload,
    signature,
  });
}

/** Refuse a payload the COSE limits would refuse, before a signer is called. */
export function assertHybridPayloadBound(payload: Uint8Array): void {
  if (payload.length > CBOR_MAX_STRING) {
    throw new Error("cbor-too-large");
  }
  decodeCbor(payload);
}

export function classicPayload(classicCoseBytes: Uint8Array, expectedContentType: string): Uint8Array {
  try {
    const msg = decodeCoseSign1(classicCoseBytes);
    const header = decodeProtectedHeader(msg.protectedHeader);
    const raw = decodeCbor(msg.protectedHeader);
    if (header.alg !== COSE_ALG_ED25519 || header.contentType !== expectedContentType) {
      throw new Error("pq-suite-mismatch");
    }
    if (isCborMap(raw) && mapGet(raw, PAIR) !== undefined) {
      throw new Error("pq-suite-mismatch");
    }
    return msg.payload;
  } catch (err) {
    if (err instanceof Error && err.message === "pq-suite-mismatch") {
      throw err;
    }
    throw new Error(namedDecodeRefusal(err) ?? "classic-cose");
  }
}

function takeSignature(pqSigner: PqSigner, tbs: Uint8Array): Uint8Array {
  try {
    const signed = pqSigner.sign(tbs);
    if (!(signed instanceof Uint8Array) || signed.length !== ML_DSA_87_SIG_LEN) {
      throw new Error("pq-signer-failed");
    }
    return signed;
  } catch (err) {
    if (err instanceof Error && err.message === "pq-signer-failed") {
      throw err;
    }
    throw new Error("pq-signer-failed");
  }
}
