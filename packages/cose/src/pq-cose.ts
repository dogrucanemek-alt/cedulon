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
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  decodeCoseSign1,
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
import { HybridPolicy, type HybridRole } from "./pq-policy.ts";
import { kidFromDer, parsePublicSpki } from "./pq-spki.ts";
import { ensureSignProbe, type PqSigner } from "./signer.ts";

/** COSE algorithm identifier for ML-DSA-87 (RFC 9964). */
export const COSE_ALG_ML_DSA_87 = -50;
const PAIR = "cedulon-pair";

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

function fail(code: Exclude<HybridVerifyResult, { ok: true }>["code"], detail: string): HybridVerifyResult {
  return { ok: false, code, detail };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let d = 0;
  for (let i = 0; i < a.length; i += 1) {
    d |= a[i]! ^ b[i]!;
  }
  return d === 0;
}

function readHex(hex: string, tooLong: string): { ok: true; bytes: Uint8Array } | { ok: false; detail: string } {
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
export function verifyHybridEnvelope(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  checkClaims: (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null,
): HybridVerifyResult {
  try {
    return verifyHybridInner(evidence, policy, role, checkClaims);
  } catch {
    return fail("pq-signature-bad", "pq-verify");
  }
}

function verifyHybridInner(
  evidence: unknown,
  policy: HybridPolicy,
  role: HybridRole,
  checkClaims: (payload: Uint8Array, nested: Record<string, unknown>) => HybridVerifyResult | null,
): HybridVerifyResult {
  if (!(policy instanceof HybridPolicy)) {
    return fail("hybrid-policy-invalid", "policy");
  }
  if (!ensureVerifyProbe()) {
    return fail("pq-unsupported-runtime", "runtime");
  }
  const wrapped = openWrapper(evidence, role);
  if (!wrapped.ready) {
    return wrapped.result;
  }
  const opened = openHalves(wrapped.nested, wrapped.pqHex, role);
  if (!opened.ok) {
    return opened.result;
  }
  const claims = checkClaims(opened.value.payload, opened.value.nested);
  if (claims !== null && !claims.ok) {
    return claims;
  }
  const edKid = mapGet(opened.value.classicHeader, COSE_HDR_KID);
  const pqKid = mapGet(opened.value.pqHeader, COSE_HDR_KID);
  if (!(edKid instanceof Uint8Array) || !(pqKid instanceof Uint8Array)) {
    return fail("pq-suite-mismatch", "cose-protected-header");
  }
  const pair = policy.find(role, edKid, pqKid);
  if (pair === undefined) {
    return fail("issuer-key-mismatch", "kid");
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
  if (role === "receipt" && !signatureCopyOk(opened.value.nested.signature, opened.value.classicSig)) {
    return fail("classic-signature-bad", "signature-copy");
  }
  const pqTbs = sigStructure(opened.value.pqProtected, opened.value.payload);
  notePqEvidenceVerify();
  if (!cryptoOk(pair.pqKey, pqTbs, opened.value.pqSig)) {
    return fail("pq-signature-bad", "pq-verify");
  }
  return { ok: true };
}

function cryptoOk(key: KeyObject, tbs: Uint8Array, signature: Uint8Array): boolean {
  try {
    return verify(null, Buffer.from(tbs), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

function openWrapper(
  evidence: unknown,
  role: HybridRole,
): { ready: true; nested: Record<string, unknown>; pqHex: string } | { ready: false; result: HybridVerifyResult } {
  if (!isRecord(evidence)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-type") };
  }
  const roleKey = role === "receipt" ? "receipt" : "checkpoint";
  const otherKey = role === "receipt" ? "checkpoint" : "receipt";
  if (!Object.hasOwn(evidence, "hybrid")) {
    if (looksClassic(evidence)) {
      return { ready: false, result: fail("pq-signature-missing", "legacy-object") };
    }
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-members") };
  }
  if (evidence.hybrid !== 1) {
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
  if (!Object.hasOwn(evidence, roleKey) || !isRecord(evidence[roleKey])) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-role") };
  }
  if (!Object.hasOwn(evidence, "pqCoseHex") || evidence.pqCoseHex === undefined || evidence.pqCoseHex === "") {
    return { ready: false, result: fail("pq-signature-missing", "pq-absent") };
  }
  if (typeof evidence.pqCoseHex !== "string") {
    return { ready: false, result: fail("pq-signature-bad", "pq-hex-type") };
  }
  return { ready: true, nested: evidence[roleKey] as Record<string, unknown>, pqHex: evidence.pqCoseHex };
}

function openHalves(
  nested: Record<string, unknown>,
  pqHex: string,
  role: HybridRole,
): { ok: true; value: Opened } | { ok: false; result: HybridVerifyResult } {
  // PQ length is a property of the wrapper string. It is decided before the classic
  // envelope is read, scanned, or decoded.
  if (pqHex.length > HYBRID_HEX_MAX) {
    return { ok: false, result: fail("pq-signature-bad", "pq-hex-too-long") };
  }
  if (typeof nested.coseHex !== "string" || nested.coseHex.length === 0) {
    return { ok: false, result: fail("pq-suite-mismatch", "classic-hex-absent") };
  }
  if (nested.coseHex.length > HYBRID_HEX_MAX) {
    return { ok: false, result: fail("pq-suite-mismatch", "classic-hex-too-long") };
  }
  const classicHex = readHex(nested.coseHex, "classic-hex-too-long");
  if (!classicHex.ok) {
    return { ok: false, result: fail("pq-suite-mismatch", classicHex.detail) };
  }
  const classic = openCose(classicHex.bytes);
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
    classicHex.bytes,
    role,
  );
  if (profile !== null) {
    return { ok: false, result: fail("pq-suite-mismatch", profile) };
  }
  return {
    ok: true,
    value: {
      nested,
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

function openCose(
  bytes: Uint8Array,
): { ok: true; msg: ReturnType<typeof decodeCoseSign1>; header: CborMap } | { ok: false; detail: string } {
  try {
    const msg = decodeCoseSign1(bytes);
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

function profileProblem(
  classicHeader: CborMap,
  pqHeader: CborMap,
  classicPayload: Uint8Array,
  pqPayload: Uint8Array,
  classicBytes: Uint8Array,
  role: HybridRole,
): string | null {
  const labels = labelProblem(classicHeader, false) ?? labelProblem(pqHeader, true);
  if (labels !== null) {
    return labels;
  }
  if (mapGet(classicHeader, COSE_HDR_ALG) !== COSE_ALG_ED25519) {
    return "classic-alg";
  }
  if (mapGet(pqHeader, COSE_HDR_ALG) !== COSE_ALG_ML_DSA_87) {
    return "pq-alg";
  }
  const expected = role === "receipt" ? CTY_RECEIPT : CTY_CHECKPOINT;
  if (
    mapGet(classicHeader, COSE_HDR_CONTENT_TYPE) !== expected ||
    mapGet(pqHeader, COSE_HDR_CONTENT_TYPE) !== expected
  ) {
    return "content-type";
  }
  if (!bytesEqual(classicPayload, pqPayload)) {
    return "payload";
  }
  const digest = createHash("sha384").update(classicBytes).digest();
  return pairProblem(mapGet(pqHeader, PAIR), digest);
}

function labelProblem(header: CborMap, pq: boolean): string | null {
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
    return "protected-label";
  }
  if (pq && !sawPair) {
    return "pair-missing";
  }
  return null;
}

function pairProblem(value: CborVal | undefined, digest: Uint8Array): string | null {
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

function signatureCopyOk(presented: unknown, signature: Uint8Array): boolean {
  if (typeof presented !== "string" || presented.length === 0 || presented.length > 256) {
    return false;
  }
  const again = Buffer.from(presented, "base64").toString("base64");
  return again === presented && again === Buffer.from(signature).toString("base64");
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
  const header = Uint8Array.from(
    encodeCbor(
      cborMap([
        [COSE_HDR_ALG, COSE_ALG_ML_DSA_87],
        [COSE_HDR_CONTENT_TYPE, expectedContentType],
        [COSE_HDR_KID, kidFromDer(parsed.der)],
        [PAIR, [1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(digest)]],
      ]),
    ),
  );
  const signature = takeSignature(pqSigner, Uint8Array.from(sigStructure(header, payload)));
  if (!ensureVerifyProbe()) {
    throw new Error("pq-unsupported-runtime");
  }
  let key: KeyObject;
  try {
    key = createPublicKey({ key: parsed.der, format: "der", type: "spki" });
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

function classicPayload(classicCoseBytes: Uint8Array, expectedContentType: string): Uint8Array {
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
