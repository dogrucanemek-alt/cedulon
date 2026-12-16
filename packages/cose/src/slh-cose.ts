import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { CBOR_MAX_BYTES, cborMap, encodeCbor, mapGet, type CborMap } from "./cbor.ts";
import {
  COSE_ALG_ED25519,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  encodeCoseSign1,
  sigStructure,
} from "./cose.ts";
import { ownMembers } from "./plain-members.ts";
import {
  bytesEqual,
  classicPayload,
  fail,
  openCose,
  readHex,
  type HybridVerifyFailure,
  type HybridVerifyResult,
} from "./pq-cose.ts";
import { HybridPolicy, isPinnedPolicy, pinnedSlhRole } from "./pq-policy.ts";
import { kidFromDer, parsePublicSpki, slhDsaKindOfAlg } from "./pq-spki.ts";
import { slhDetailNamed, slhRefusal, type SlhResultDetail, type SlhThrownDetail } from "./slh-details.ts";
import { SLH_DSA_SIG_LEN, ensureSlhVerifyProbe, noteSlhObjectVerify } from "./slh-probe.ts";
import type { SlhSigner } from "./signer.ts";

/** The protected text label that binds the SLH-DSA signature to the classic COSE_Sign1. */
export const SLH_PAIR = "cedulon-slh-pair";

/** What the signer throws when its result is refused. */
const SIGNER_FAILED = "slh-signer-failed" satisfies SlhThrownDetail;

/**
 * The optional third signature of a hybrid checkpoint, presented beside it.
 * `slhCoseHex` is the lowercase hex of an untagged COSE_Sign1 over the
 * checkpoint's classic payload. The object names its checkpoint only through
 * the signed SHA-384 digest of the classic octets in `cedulon-slh-pair`.
 */
export type CheckpointSlhSignature = {
  slh: 1;
  slhCoseHex: string;
};

/**
 * The SLH-DSA signature of a hybrid checkpoint, checked after the checkpoint
 * passed under the policy's pair. `classicCoseBytes` are the exact classic
 * COSE_Sign1 octets that verification accepted; the binding is SHA-384 of
 * those octets, not of a re-encoding, the wrapper or the PQ half.
 *
 * Under a policy without `checkpointSlh`, `slh` is not read and the result is
 * `{ ok: true }`. `slh` undefined is an absent object: `slh-absent` when the
 * policy requires the signature, `{ ok: true }` when it does not. A present
 * object runs the steps S1 to S9 in order and returns at the first failure,
 * whether or not the signature is required. The key is the policy's pinned
 * SLH-DSA key named by the protected `kid`; nothing in the object supplies
 * one. Returns a result and does not throw.
 */
export function verifyCheckpointSlh(classicCoseBytes: Uint8Array, slh: unknown, policy: HybridPolicy): HybridVerifyResult {
  try {
    return verifyCheckpointSlhInner(classicCoseBytes, slh, policy);
  } catch {
    return slhRefusal("slh-verify");
  }
}

function verifyCheckpointSlhInner(classicCoseBytes: Uint8Array, slh: unknown, policy: HybridPolicy): HybridVerifyResult {
  if (!(policy instanceof HybridPolicy) || !isPinnedPolicy(policy)) {
    return fail("hybrid-policy-invalid", "policy");
  }
  const role = pinnedSlhRole(policy);
  if (role === undefined) {
    return { ok: true };
  }
  if (slh === undefined) {
    return role.required ? slhRefusal("slh-absent") : { ok: true };
  }
  const read = readSlhObject(slh);
  if (!read.ok) {
    return read;
  }
  const bound = bindSlhObject(read, classicCoseBytes);
  if (!bound.ok) {
    return bound;
  }
  return verifySlhObject(read, role);
}

/**
 * A presented SLH-DSA object after steps S1 to S4, for a verifier that finds
 * the checkpoint from the object itself, as the audit does:
 *
 * - `slhCoseHex` is the member as read once;
 * - `pairDigest` is the SHA-384 digest that the object's `cedulon-slh-pair`
 *   names, as lowercase hex, or undefined when the binding does not have its
 *   shape. It only selects a candidate: `bind` decides the binding;
 * - `bind(classicCoseBytes)` runs S5 against the exact classic octets of the
 *   checkpoint the digest names, in the order `verifyCheckpointSlh` runs it.
 *   With no octets, no checkpoint is named: the checks of S5 that need none
 *   run, and the result is `slh-pair-value` or `slh-pair-digest`;
 * - `verify()` runs S6 to S9 under the policy's pinned SLH-DSA keys.
 *
 * These are the steps of `verifyCheckpointSlh`, which calls the same code, so
 * there is one reading and one set of refusals. A failure of S1 to S4 is the
 * result itself. The policy must carry `checkpointSlh`. Nothing here throws.
 */
export type CheckpointSlhReading =
  | HybridVerifyFailure
  | {
      readonly ok: true;
      readonly slhCoseHex: string;
      readonly pairDigest: string | undefined;
      bind(classicCoseBytes?: Uint8Array): HybridVerifyResult;
      verify(): HybridVerifyResult;
    };

export function readCheckpointSlh(slh: unknown, policy: HybridPolicy): CheckpointSlhReading {
  try {
    if (!(policy instanceof HybridPolicy) || !isPinnedPolicy(policy)) {
      return fail("hybrid-policy-invalid", "policy");
    }
    const role = pinnedSlhRole(policy);
    if (role === undefined) {
      return fail("hybrid-policy-invalid", "policy");
    }
    const read = readSlhObject(slh);
    if (!read.ok) {
      return read;
    }
    const digest = pairDigestOf(read.opened.header);
    return {
      ok: true,
      slhCoseHex: read.hex,
      pairDigest: digest === undefined ? undefined : Buffer.from(digest).toString("hex"),
      bind: (classicCoseBytes?: Uint8Array) => {
        try {
          return bindSlhObject(read, classicCoseBytes);
        } catch {
          return slhRefusal("slh-verify");
        }
      },
      verify: () => {
        try {
          return verifySlhObject(read, role);
        } catch {
          return slhRefusal("slh-verify");
        }
      },
    };
  } catch {
    return slhRefusal("slh-verify");
  }
}

type SlhRead = { ok: true; hex: string; opened: Extract<ReturnType<typeof openCose>, { ok: true }> };

/** Steps S1 to S4 on a presented object. */
function readSlhObject(slh: unknown): SlhRead | HybridVerifyFailure {
  // S1: exactly two own enumerable data members, each read once; an accessor
  // is not called, and a member answering through the prototype is refused.
  const members = ownMembers(slh, ["slh", "slhCoseHex"], false);
  if (members === null || !members.has("slh")) {
    return slhRefusal("slh-members");
  }
  if (members.get("slh") !== 1) {
    return slhRefusal("slh-version");
  }
  const hex = members.get("slhCoseHex");
  if (hex === undefined || hex === "") {
    return slhRefusal("slh-absent");
  }
  if (typeof hex !== "string") {
    return slhRefusal("slh-hex-type");
  }
  // S2 and S3: readHex decides the length against HYBRID_HEX_MAX before any
  // scan, then the characters. Each of its names has its detail; a name
  // without one would be the generic hex refusal.
  const parsed = readHex(hex, "hex-too-long");
  if (!parsed.ok) {
    return slhRefusal(slhDetailNamed(parsed.detail) ?? "slh-hex-not-hex");
  }
  // S4: an untagged COSE_Sign1 with an empty unprotected map.
  // The signature is 29,792 octets, longer than the 16,384-octet bound of
  // every other string, so only the object's size bounds it here and S8
  // decides its length. The protected header and the payload keep the bound.
  // Each name the decoder returns has its detail; a name without one would
  // be the decoder's own name for an unnamed refusal.
  const opened = openCose(parsed.bytes, CBOR_MAX_BYTES);
  if (!opened.ok) {
    return slhRefusal(slhDetailNamed(opened.detail) ?? "slh-cose-protected-header");
  }
  return { ok: true, hex, opened };
}

/** Step S5: the profile, then the binding to the classic octets, or to none. */
function bindSlhObject(read: SlhRead, classicCoseBytes: Uint8Array | undefined): HybridVerifyResult {
  let classicPayloadBytes: Uint8Array | undefined;
  if (classicCoseBytes !== undefined) {
    const classic = openCose(classicCoseBytes);
    if (!classic.ok) {
      return fail("pq-suite-mismatch", classic.detail);
    }
    classicPayloadBytes = classic.msg.payload;
  }
  const profile = slhProfileProblem(read.opened.header, read.opened.msg.payload, classicPayloadBytes, classicCoseBytes);
  return profile === null ? { ok: true } : slhRefusal(profile);
}

/** Steps S6 to S9 under the policy's pinned SLH-DSA keys. */
function verifySlhObject(read: SlhRead, role: NonNullable<ReturnType<typeof pinnedSlhRole>>): HybridVerifyResult {
  const { header, msg } = read.opened;
  // S6: the key comes from the policy, named by the protected kid, which the
  // COSE decoder has checked is a byte string.
  const kid = mapGet(header, COSE_HDR_KID);
  const pinned = kid instanceof Uint8Array ? role.key(kid) : undefined;
  if (pinned === undefined) {
    return slhRefusal("slh-kid");
  }
  // S7: the pinned key's parameter set is the one alg names.
  if (slhDsaKindOfAlg(mapGet(header, COSE_HDR_ALG)) !== pinned.kind) {
    return slhRefusal("slh-key-alg");
  }
  // S8 and S9.
  const problem = slhSignatureProblem(pinned.key, sigStructure(msg.protectedHeader, msg.payload), msg.signature);
  if (problem !== null) {
    return slhRefusal(problem);
  }
  return { ok: true };
}

/**
 * Step S5: the protected labels (alg, crit, content type, kid and
 * `cedulon-slh-pair` only), alg -65537 or -65538, the checkpoint content
 * type, the classic payload, the binding's shape `[1, [-19, alg], digest]`
 * with alg equal to label 1, and the digest: SHA-384 of the classic octets.
 * `crit` was checked by the COSE decoder: it lists integer labels only.
 * Without classic octets no checkpoint is named: the payload is not compared,
 * and a binding of the right shape is `slh-pair-digest`.
 */
function slhProfileProblem(
  header: CborMap,
  payload: Uint8Array,
  classicPayloadBytes: Uint8Array | undefined,
  classicCoseBytes: Uint8Array | undefined,
): SlhS5Detail | null {
  let sawPair = false;
  for (const [key] of header.$map) {
    if (key === COSE_HDR_ALG || key === 2 || key === COSE_HDR_CONTENT_TYPE || key === COSE_HDR_KID) {
      continue;
    }
    if (key === SLH_PAIR) {
      sawPair = true;
      continue;
    }
    return "slh-protected-label";
  }
  if (!sawPair) {
    return "slh-pair-missing";
  }
  const alg = mapGet(header, COSE_HDR_ALG);
  if (slhDsaKindOfAlg(alg) === undefined) {
    return "slh-alg";
  }
  if (mapGet(header, COSE_HDR_CONTENT_TYPE) !== CTY_CHECKPOINT) {
    return "slh-content-type";
  }
  if (classicPayloadBytes !== undefined && !bytesEqual(payload, classicPayloadBytes)) {
    return "slh-payload";
  }
  const got = pairDigestOf(header);
  if (got === undefined) {
    return "slh-pair-value";
  }
  if (classicCoseBytes === undefined || !bytesEqual(got, createHash("sha384").update(classicCoseBytes).digest())) {
    return "slh-pair-digest";
  }
  return null;
}

/** The details of S5, all `pq-suite-mismatch`. */
type SlhS5Detail = Extract<
  SlhResultDetail,
  "slh-protected-label" | "slh-pair-missing" | "slh-alg" | "slh-content-type" | "slh-payload" | "slh-pair-value" | "slh-pair-digest"
>;

/** The digest of a binding of the shape `[1, [-19, alg], digest]`, alg equal to label 1, digest 48 octets; else undefined. */
function pairDigestOf(header: CborMap): Uint8Array | undefined {
  const value = mapGet(header, SLH_PAIR);
  if (!Array.isArray(value) || value.length !== 3 || value[0] !== 1) {
    return undefined;
  }
  const algs = value[1];
  if (!Array.isArray(algs) || algs.length !== 2 || algs[0] !== COSE_ALG_ED25519 || algs[1] !== mapGet(header, COSE_HDR_ALG)) {
    return undefined;
  }
  const got = value[2];
  return got instanceof Uint8Array && got.length === SLH_PAIR_DIGEST_LEN ? got : undefined;
}

/** SHA-384 output length. */
const SLH_PAIR_DIGEST_LEN = 48;

/**
 * Steps S8 and S9: the signature length, then pure SLH-DSA (FIPS 205, not
 * HashSLH-DSA) over `tbs` with the empty context, Node's default. A
 * verification that throws is a failed verification.
 */
export function slhSignatureProblem(
  key: KeyObject,
  tbs: Uint8Array,
  signature: Uint8Array,
): Extract<SlhResultDetail, "slh-signature-length" | "slh-verify"> | null {
  if (signature.length !== SLH_DSA_SIG_LEN) {
    return "slh-signature-length";
  }
  noteSlhObjectVerify();
  try {
    return verify(null, Buffer.from(tbs), key, Buffer.from(signature)) ? null : "slh-verify";
  } catch {
    return "slh-verify";
  }
}

/**
 * SLH-DSA COSE_Sign1 over the payload of an existing classic COSE_Sign1, laid
 * out as `verifyCheckpointSlh` reads it: alg, the content type, the kid of the
 * signer's declared key, and `cedulon-slh-pair` holding SHA-384 of the classic
 * bytes, signature included. The classic header is not rewritten. The signer
 * must return 29,792 octets, and the result is returned only after it
 * verifies under the declared key (`slh-signer-failed` otherwise). The signer
 * is called once, with the Sig_structure; it signs with the empty context.
 */
export function signSlhCoseSign1(
  classicCoseBytes: Uint8Array,
  slhSigner: SlhSigner,
  expectedContentType: string,
): Uint8Array {
  const alg = slhSigner.alg;
  const publicKeyPem = slhSigner.publicKeyPem;
  const kind = slhDsaKindOfAlg(alg);
  if (kind === undefined) {
    throw new Error("cose-key-type");
  }
  const parsed = parsePublicSpki(publicKeyPem, kind);
  if (!parsed.ok) {
    throw new Error("cose-key-type");
  }
  if (!ensureSlhVerifyProbe(kind)) {
    throw new Error("pq-unsupported-runtime");
  }
  const payload = Uint8Array.from(classicPayload(classicCoseBytes, expectedContentType));
  const digest = createHash("sha384").update(classicCoseBytes).digest();
  const header = Uint8Array.from(
    encodeCbor(
      cborMap([
        [COSE_HDR_ALG, alg],
        [COSE_HDR_CONTENT_TYPE, expectedContentType],
        [COSE_HDR_KID, kidFromDer(parsed.der)],
        [SLH_PAIR, [1, [COSE_ALG_ED25519, alg], new Uint8Array(digest)]],
      ]),
    ),
  );
  const tbs = Uint8Array.from(sigStructure(header, payload));
  const signature = takeSlhSignature(slhSigner, Uint8Array.from(tbs));
  let key: KeyObject;
  try {
    key = createPublicKey({ key: parsed.der, format: "der", type: "spki" });
  } catch {
    throw new Error("cose-key-type");
  }
  if (slhSignatureProblem(key, tbs, signature) !== null) {
    throw new Error(SIGNER_FAILED);
  }
  return encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload, signature });
}

/** The signer's result, copied before it is checked, so the caller cannot change it afterwards. */
function takeSlhSignature(slhSigner: SlhSigner, tbs: Uint8Array): Uint8Array {
  let signed: unknown;
  try {
    signed = slhSigner.sign(tbs);
  } catch {
    throw new Error(SIGNER_FAILED);
  }
  if (!(signed instanceof Uint8Array) || signed.length !== SLH_DSA_SIG_LEN) {
    throw new Error(SIGNER_FAILED);
  }
  return Uint8Array.from(signed);
}
