/**
 * SCITT envelope around a bare Cedulon checkpoint COSE_Sign1.
 *
 * Not a published package. Cedulon checkpoints stay untagged COSE_Sign1
 * with no CWT Claims. This module wraps those bytes as an RFC 9943 Signed
 * Statement and issues an RFC 9942 inclusion Receipt. Tag 18 is applied
 * only here: `@cedulon/cose` decodeCbor rejects every CBOR tag.
 */
import { createHash, createPublicKey, verify } from "node:crypto";

import {
  rfc9162InclusionProof,
  rfc9162LeafHash,
  rfc9162NodeHash,
  rfc9162Root,
  rfc9162VerifyInclusion,
  type InclusionProof,
} from "@cedulon/checkpoint";
import {
  COSE_ALG_ED25519,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  CTY_CHECKPOINT,
  asArray,
  bytesToHex,
  cborMap,
  decodeCbor,
  encodeCbor,
  hexToBytes,
  isCborMap,
  kidFromPublicKeyPem,
  mapGet,
  sigStructure,
  toSpkiDer,
  type CborMap,
  type CborVal,
  type Signer,
} from "@cedulon/cose";

/** COSE_Sign1 tag 18, one-byte preferred form: major type 6, value 18. */
const COSE_SIGN1_TAG = 0xd2;

/** RFC 9597 CWT Claims, carried in the protected header. */
const HDR_CWT_CLAIMS = 15;
const CWT_ISS = 1;
const CWT_SUB = 2;
/** RFC 9052 crit. It is accepted only in the protected header. */
const HDR_CRIT = 2;
/** RFC 9942 verifiable data structure. 1 is RFC9162_SHA256. */
const HDR_VDS = 395;
/** RFC 9942 verifiable data proofs. */
const HDR_VDP = 396;
const VDP_INCLUSION_PROOFS = -1;
const VDS_RFC9162_SHA256 = 1;

/**
 * Protected labels `verifySignedStatement` reads. A crit array may name
 * only these. crit itself is in the set because this verifier checks it.
 */
const STATEMENT_UNDERSTOOD_LABELS: ReadonlySet<number> = new Set([
  COSE_HDR_ALG,
  HDR_CRIT,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KID,
  HDR_CWT_CLAIMS,
]);

/**
 * Protected labels `verifyReceipt` reads. verifiable-data-proofs (396)
 * is unprotected, so a crit array that names it is not accepted.
 */
const RECEIPT_UNDERSTOOD_LABELS: ReadonlySet<number> = new Set([
  COSE_HDR_ALG,
  HDR_CRIT,
  COSE_HDR_KID,
  HDR_CWT_CLAIMS,
  HDR_VDS,
]);

export const TAMPERED_INCLUSION_PATH = "TAMPERED_INCLUSION_PATH";
export const UNSUPPORTED_VDS = "UNSUPPORTED_VDS";
export const BAD_STATEMENT_SIGNATURE = "BAD_STATEMENT_SIGNATURE";
export const BAD_RECEIPT_SIGNATURE = "BAD_RECEIPT_SIGNATURE";
export const MISSING_TAG = "MISSING_TAG";
export const NESTED_TAG = "NESTED_TAG";
export const MALFORMED = "MALFORMED";
export const UNPROTECTED_NOT_EMPTY = "UNPROTECTED_NOT_EMPTY";
export const MISSING_CWT_CLAIMS = "MISSING_CWT_CLAIMS";
export const MISSING_ISS = "MISSING_ISS";
export const MISSING_SUB = "MISSING_SUB";
export const MISSING_KID = "MISSING_KID";
export const KID_MISMATCH = "KID_MISMATCH";
export const BAD_ALG = "BAD_ALG";
export const MISSING_CONTENT_TYPE = "MISSING_CONTENT_TYPE";
export const PAYLOAD_NOT_ATTACHED = "PAYLOAD_NOT_ATTACHED";
export const PAYLOAD_NOT_DETACHED = "PAYLOAD_NOT_DETACHED";
export const MISSING_VDS = "MISSING_VDS";
export const MISSING_VDP = "MISSING_VDP";
export const BAD_INCLUSION_PROOF = "BAD_INCLUSION_PROOF";
export const UNKNOWN_CRITICAL_HEADER = "UNKNOWN_CRITICAL_HEADER";
export const DUPLICATE_HEADER = "DUPLICATE_HEADER";
export const TREE_HEAD_MISMATCH = "TREE_HEAD_MISMATCH";

export const TREE_SIZE = 8;
export const STATEMENT_LEAF_INDEX = 2;
export const TEST_ISS = "https://test-vectors.cedulon.invalid";

/** Name scitt-cose reports for COSE alg -19 when that code point is registered. */
export const ALG_NAME_ED25519 = "Ed25519";

export type SignedStatementResult = {
  ok: boolean;
  code?: string;
  iss?: string;
  sub?: string;
  contentType?: string;
  payload?: Uint8Array;
};

/**
 * A tree head the caller has already authenticated. This module does not
 * decide how. `rootHex` is the 32-byte Merkle root as hex.
 */
export type TrustedTreeHead = {
  treeSize: number;
  rootHex: string;
};

export type ReceiptVerifyResult = {
  ok: boolean;
  code?: string;
  root?: string;
  /**
   * Copied from the unprotected inclusion proof. Not authenticated unless
   * `positionAuthenticated` is true.
   */
  treeSize?: number;
  /**
   * Copied from the unprotected inclusion proof. Not authenticated unless
   * `positionAuthenticated` is true.
   */
  leafIndex?: number;
  /**
   * True only when `trustedTreeHead` was passed and the proof's tree size
   * and rebuilt root equal it. Without that argument, `ok` means the log
   * key signed the root rebuilt from this leaf and path, and `treeSize`
   * and `leafIndex` are not authenticated.
   */
  positionAuthenticated?: boolean;
};

export type OpenedSign1 = {
  protectedHeader: CborMap;
  protectedHeaderBytes: Uint8Array;
  unprotected: CborMap;
  payload: Uint8Array | null;
  signature: Uint8Array;
};

export type OpenSign1Result = { ok: true; message: OpenedSign1 } | { ok: false; code: string };

export function testSubject(vectorId: string): string {
  return `urn:cedulon:test-vectors:scitt:v1:${vectorId}`;
}

/** SHA-256 of the complete tagged Signed Statement. This is the log entry, not the RFC 9162 leaf hash. */
export function leafEntry(statementBytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(statementBytes).digest());
}

export function leafEntryHex(statementBytes: Uint8Array): string {
  return bytesToHex(leafEntry(statementBytes));
}

/** Filler log entry i: SHA-256 of the ASCII label. Not used at STATEMENT_LEAF_INDEX. */
export function fillerLeafEntry(vectorId: string, index: number): Uint8Array {
  const text = `cedulon scitt test vectors v1 :: ${vectorId} :: filler leaf ${index}`;
  return new Uint8Array(createHash("sha256").update(Buffer.from(text, "ascii")).digest());
}

/** tree_size entries. Index STATEMENT_LEAF_INDEX is SHA-256(statementBytes); every other index is a filler entry. */
export function logLeafEntries(vectorId: string, statementBytes: Uint8Array): Uint8Array[] {
  const statementLeaf = leafEntry(statementBytes);
  const entries: Uint8Array[] = [];
  for (let i = 0; i < TREE_SIZE; i += 1) {
    entries.push(i === STATEMENT_LEAF_INDEX ? statementLeaf : fillerLeafEntry(vectorId, i));
  }
  return entries;
}

/**
 * RFC 9162 tree over log entries. Leaf and node hashes come from
 * `@cedulon/checkpoint` (`rfc9162LeafHash` / `rfc9162Root` / `rfc9162InclusionProof`).
 */
export function merkleOverEntries(
  entries: readonly Uint8Array[],
  leafIndex = STATEMENT_LEAF_INDEX,
): {
  rootHex: string;
  leafHashes: string[];
  proof: InclusionProof & { treeSize: number; alg: "rfc9162-sha256" };
} {
  const leafHashes = entries.map((entry) => rfc9162LeafHash(entry));
  const proof = rfc9162InclusionProof(leafHashes, leafIndex);
  return { rootHex: rfc9162Root(leafHashes), leafHashes, proof };
}

export function buildSignedStatement(args: {
  payload: Uint8Array;
  iss: string;
  sub: string;
  signer: Signer;
}): Uint8Array {
  const protectedHeader = encodeProtected({
    alg: COSE_ALG_ED25519,
    contentType: CTY_CHECKPOINT,
    kid: kidFromPublicKeyPem(args.signer.publicKeyPem),
    iss: args.iss,
    sub: args.sub,
  });
  return signTagged(protectedHeader, cborMap([]), args.payload, args.payload, args.signer);
}

export function verifySignedStatement(bytes: Uint8Array, issuerPublicKeyPem: string): SignedStatementResult {
  try {
    const opened = openTaggedSign1(bytes);
    if (!opened.ok) return { ok: false, code: opened.code };
    const { protectedHeader, protectedHeaderBytes, unprotected, payload, signature } = opened.message;
    const headerCode = coseHeaderRules(protectedHeader, unprotected, STATEMENT_UNDERSTOOD_LABELS);
    if (headerCode !== null) return { ok: false, code: headerCode };
    if (!(payload instanceof Uint8Array)) return { ok: false, code: PAYLOAD_NOT_ATTACHED };
    if (unprotected.$map.length !== 0) return { ok: false, code: UNPROTECTED_NOT_EMPTY };

    const contentType = mapGet(protectedHeader, COSE_HDR_CONTENT_TYPE);
    if (typeof contentType !== "string") return { ok: false, code: MISSING_CONTENT_TYPE };
    const alg = mapGet(protectedHeader, COSE_HDR_ALG);
    if (alg !== COSE_ALG_ED25519) return { ok: false, code: BAD_ALG };
    const kid = mapGet(protectedHeader, COSE_HDR_KID);
    if (!(kid instanceof Uint8Array)) return { ok: false, code: MISSING_KID };
    const claims = mapGet(protectedHeader, HDR_CWT_CLAIMS);
    if (claims === undefined || !isCborMap(claims)) return { ok: false, code: MISSING_CWT_CLAIMS };
    const iss = mapGet(claims, CWT_ISS);
    if (typeof iss !== "string") return { ok: false, code: MISSING_ISS };
    const sub = mapGet(claims, CWT_SUB);
    if (typeof sub !== "string") return { ok: false, code: MISSING_SUB };
    if (!kidMatches(issuerPublicKeyPem, kid)) return { ok: false, code: KID_MISMATCH, iss, sub, contentType, payload };
    if (!ed25519Verify(issuerPublicKeyPem, protectedHeaderBytes, payload, signature)) {
      return { ok: false, code: BAD_STATEMENT_SIGNATURE, iss, sub, contentType, payload };
    }
    return { ok: true, iss, sub, contentType, payload };
  } catch {
    return { ok: false, code: MALFORMED };
  }
}

export function issueReceipt(args: {
  leafEntries: readonly Uint8Array[];
  leafIndex: number;
  logSigner: Signer;
  iss: string;
  sub: string;
  /** Written at label 395. Default 1 (RFC9162_SHA256). */
  vds?: number;
}): Uint8Array {
  if (!Number.isSafeInteger(args.leafIndex) || args.leafIndex < 0 || args.leafIndex >= args.leafEntries.length) {
    throw new Error("leaf-index");
  }
  const { rootHex, proof } = merkleOverEntries(args.leafEntries, args.leafIndex);
  if (!rfc9162VerifyInclusion(rfc9162LeafHash(args.leafEntries[args.leafIndex]!), proof, rootHex)) {
    throw new Error("inclusion-proof");
  }
  const vds = args.vds ?? VDS_RFC9162_SHA256;
  const protectedHeader = encodeReceiptProtected({
    kid: kidFromPublicKeyPem(args.logSigner.publicKeyPem),
    iss: args.iss,
    sub: args.sub,
    vds,
  });
  const inclusion = encodeCbor([
    args.leafEntries.length,
    args.leafIndex,
    proof.siblings.map((hex) => hexToBytes(hex)),
  ]);
  const unprotected = cborMap([
    [HDR_VDP, cborMap([[VDP_INCLUSION_PROOFS, [inclusion]]])],
  ]);
  // The COSE payload slot is nil. Sig_structure carries the Merkle root.
  return signTagged(protectedHeader, unprotected, null, hexToBytes(rootHex), args.logSigner);
}

export function verifyReceipt(
  receiptBytes: Uint8Array,
  leafEntryHexValue: string,
  logPublicKeyPem: string,
  trustedTreeHead?: TrustedTreeHead,
): ReceiptVerifyResult {
  try {
    const opened = openTaggedSign1(receiptBytes);
    if (!opened.ok) return { ok: false, code: opened.code };
    const { protectedHeader, protectedHeaderBytes, unprotected, payload, signature } = opened.message;
    const headerCode = coseHeaderRules(protectedHeader, unprotected, RECEIPT_UNDERSTOOD_LABELS);
    if (headerCode !== null) return { ok: false, code: headerCode };
    if (payload !== null) return { ok: false, code: PAYLOAD_NOT_DETACHED };

    const vds = mapGet(protectedHeader, HDR_VDS);
    if (typeof vds !== "number") return { ok: false, code: MISSING_VDS };
    // Reject before rebuilding a root. vds 2 is not RFC9162_SHA256 here.
    if (vds !== VDS_RFC9162_SHA256) return { ok: false, code: UNSUPPORTED_VDS };

    const alg = mapGet(protectedHeader, COSE_HDR_ALG);
    if (alg !== COSE_ALG_ED25519) return { ok: false, code: BAD_ALG };
    const kid = mapGet(protectedHeader, COSE_HDR_KID);
    if (!(kid instanceof Uint8Array)) return { ok: false, code: MISSING_KID };
    const claims = mapGet(protectedHeader, HDR_CWT_CLAIMS);
    if (claims === undefined || !isCborMap(claims)) return { ok: false, code: MISSING_CWT_CLAIMS };
    if (typeof mapGet(claims, CWT_ISS) !== "string") return { ok: false, code: MISSING_ISS };
    if (typeof mapGet(claims, CWT_SUB) !== "string") return { ok: false, code: MISSING_SUB };

    const proof = readInclusionProof(unprotected);
    if (proof === null) return { ok: false, code: BAD_INCLUSION_PROOF };
    if (!/^[0-9a-f]{64}$/.test(leafEntryHexValue)) return { ok: false, code: MALFORMED };
    const leafHash = rfc9162LeafHash(hexToBytes(leafEntryHexValue));
    const root = rootFromInclusion(leafHash, proof.leafIndex, proof.treeSize, proof.siblings);
    if (root === null) return { ok: false, code: BAD_INCLUSION_PROOF };

    // Size and index stay unauthenticated until a trusted head matches both
    // the proof's tree size and this rebuilt root.
    const position = { treeSize: proof.treeSize, leafIndex: proof.leafIndex, positionAuthenticated: false };
    if (!ed25519Verify(logPublicKeyPem, protectedHeaderBytes, hexToBytes(root), signature)) {
      // The root is detached, so a signature miss over the rebuilt root does
      // not say whether the path or the signing key is wrong. This set
      // separates them by kid, which the signature covers: the tampered-path
      // vector keeps the log kid, and the wrong-key vector carries that
      // key's kid. RFC 9942 §5.2.1 step 2 fails both.
      const code = kidMatches(logPublicKeyPem, kid) ? TAMPERED_INCLUSION_PATH : BAD_RECEIPT_SIGNATURE;
      return { ok: false, code, ...position };
    }
    if (!kidMatches(logPublicKeyPem, kid)) return { ok: false, code: KID_MISMATCH, ...position };
    if (trustedTreeHead !== undefined && !treeHeadMatches(trustedTreeHead, proof.treeSize, root)) {
      return { ok: false, code: TREE_HEAD_MISMATCH, root, ...position };
    }
    return {
      ok: true,
      root,
      treeSize: proof.treeSize,
      leafIndex: proof.leafIndex,
      positionAuthenticated: trustedTreeHead !== undefined,
    };
  } catch {
    return { ok: false, code: MALFORMED };
  }
}

export function openTaggedSign1(bytes: Uint8Array): OpenSign1Result {
  try {
    if (bytes.length < 2 || bytes[0] !== COSE_SIGN1_TAG) return { ok: false, code: MISSING_TAG };
    if (bytes[1] === COSE_SIGN1_TAG) return { ok: false, code: NESTED_TAG };
    const value = decodeCbor(bytes.subarray(1));
    const arr = asArray(value);
    if (arr.length !== 4) return { ok: false, code: MALFORMED };
    const protectedHeaderBytes = arr[0];
    const unprotected = arr[1];
    const payloadSlot = arr[2];
    const signature = arr[3];
    if (!(protectedHeaderBytes instanceof Uint8Array) || !(signature instanceof Uint8Array)) {
      return { ok: false, code: MALFORMED };
    }
    if (!isCborMap(unprotected)) return { ok: false, code: MALFORMED };
    const payload = payloadSlot === null ? null : payloadSlot instanceof Uint8Array ? payloadSlot : undefined;
    if (payload === undefined) return { ok: false, code: MALFORMED };
    const protectedHeader = decodeCbor(protectedHeaderBytes);
    if (!isCborMap(protectedHeader)) return { ok: false, code: MALFORMED };
    return {
      ok: true,
      message: {
        protectedHeader,
        protectedHeaderBytes,
        unprotected,
        payload,
        signature,
      },
    };
  } catch {
    return { ok: false, code: MALFORMED };
  }
}

function encodeProtected(header: {
  alg: number;
  contentType: string;
  kid: Uint8Array;
  iss: string;
  sub: string;
}): Uint8Array {
  return encodeCbor(
    cborMap([
      [COSE_HDR_ALG, header.alg],
      [COSE_HDR_CONTENT_TYPE, header.contentType],
      [COSE_HDR_KID, header.kid],
      [HDR_CWT_CLAIMS, cborMap([[CWT_ISS, header.iss], [CWT_SUB, header.sub]])],
    ]),
  );
}

function encodeReceiptProtected(header: { kid: Uint8Array; iss: string; sub: string; vds: number }): Uint8Array {
  return encodeCbor(
    cborMap([
      [COSE_HDR_ALG, COSE_ALG_ED25519],
      [COSE_HDR_KID, header.kid],
      [HDR_CWT_CLAIMS, cborMap([[CWT_ISS, header.iss], [CWT_SUB, header.sub]])],
      [HDR_VDS, header.vds],
    ]),
  );
}

function signTagged(
  protectedHeader: Uint8Array,
  unprotected: CborMap,
  payloadSlot: Uint8Array | null,
  signedPayload: Uint8Array,
  signer: Signer,
): Uint8Array {
  const signature = signer.sign(sigStructure(protectedHeader, signedPayload));
  return withTag18(encodeCbor([protectedHeader, unprotected, payloadSlot, signature]));
}

function withTag18(body: Uint8Array): Uint8Array {
  const out = new Uint8Array(body.length + 1);
  out[0] = COSE_SIGN1_TAG;
  out.set(body, 1);
  return out;
}

function kidMatches(publicKeyPem: string, kid: Uint8Array): boolean {
  return bytesEqual(kid, kidFromPublicKeyPem(publicKeyPem));
}

function ed25519Verify(
  publicKeyPem: string,
  protectedHeader: Uint8Array,
  payload: Uint8Array,
  signature: Uint8Array,
): boolean {
  const der = toSpkiDer(publicKeyPem);
  if (der === null) return false;
  const key = createPublicKey({ key: der, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ed25519") return false;
  const toBeSigned = sigStructure(protectedHeader, payload);
  return verify(null, Buffer.from(toBeSigned), key, Buffer.from(signature));
}

/**
 * RFC 9052 §3. crit (label 2) in the protected header is accepted only
 * as a non-empty array whose every label this verifier understands and
 * checks. crit in the unprotected header is rejected. A label that
 * appears in both header maps is rejected.
 */
function coseHeaderRules(
  protectedHeader: CborMap,
  unprotected: CborMap,
  understood: ReadonlySet<number>,
): string | null {
  if (mapGet(unprotected, HDR_CRIT) !== undefined) return UNKNOWN_CRITICAL_HEADER;
  if (sharedHeaderLabel(protectedHeader, unprotected)) return DUPLICATE_HEADER;
  const crit = mapGet(protectedHeader, HDR_CRIT);
  if (crit === undefined) return null;
  if (!Array.isArray(crit) || crit.length === 0) return UNKNOWN_CRITICAL_HEADER;
  for (const label of crit) {
    if (typeof label !== "number" || !Number.isSafeInteger(label)) return UNKNOWN_CRITICAL_HEADER;
    if (!understood.has(label)) return UNKNOWN_CRITICAL_HEADER;
  }
  return null;
}

function sharedHeaderLabel(protectedHeader: CborMap, unprotected: CborMap): boolean {
  const labels = new Set<string>();
  for (const [key] of protectedHeader.$map) {
    const id = headerLabelId(key);
    if (id !== null) labels.add(id);
  }
  for (const [key] of unprotected.$map) {
    const id = headerLabelId(key);
    if (id !== null && labels.has(id)) return true;
  }
  return false;
}

function headerLabelId(key: CborVal): string | null {
  if (typeof key === "number" && Number.isSafeInteger(key)) return `n:${key}`;
  if (typeof key === "string") return `t:${key}`;
  if (key instanceof Uint8Array) return `b:${bytesToHex(key)}`;
  return null;
}

function treeHeadMatches(head: TrustedTreeHead, treeSize: number, root: string): boolean {
  if (typeof head.rootHex !== "string" || !Number.isSafeInteger(head.treeSize)) return false;
  return head.treeSize === treeSize && head.rootHex.toLowerCase() === root;
}

function readInclusionProof(unprotected: CborMap): { treeSize: number; leafIndex: number; siblings: string[] } | null {
  const vdp = mapGet(unprotected, HDR_VDP);
  if (vdp === undefined || !isCborMap(vdp)) return null;
  const proofs = mapGet(vdp, VDP_INCLUSION_PROOFS);
  if (!Array.isArray(proofs) || proofs.length !== 1 || !(proofs[0] instanceof Uint8Array)) return null;
  let decoded: ReturnType<typeof asArray>;
  try {
    decoded = asArray(decodeCbor(proofs[0]));
  } catch {
    return null;
  }
  if (decoded.length !== 3) return null;
  const treeSize = decoded[0];
  const leafIndex = decoded[1];
  const path = decoded[2];
  if (typeof treeSize !== "number" || typeof leafIndex !== "number" || !Array.isArray(path)) return null;
  if (!Number.isSafeInteger(treeSize) || !Number.isSafeInteger(leafIndex)) return null;
  const siblings: string[] = [];
  for (const node of path) {
    if (!(node instanceof Uint8Array) || node.length !== 32) return null;
    siblings.push(bytesToHex(node));
  }
  return { treeSize, leafIndex, siblings };
}

/**
 * Same sibling walk as `rfc9162VerifyInclusion`, which returns a boolean.
 * The package does not export a root-returning fold. The result is kept
 * only when that function accepts it.
 */
export function rootFromInclusion(leafHash: string, leafIndex: number, treeSize: number, siblings: string[]): string | null {
  if (!Number.isSafeInteger(treeSize) || !Number.isSafeInteger(leafIndex)) return null;
  if (treeSize < 1 || treeSize > 0xffffffff || leafIndex < 0 || leafIndex >= treeSize) return null;
  if (siblings.length !== rfc9162PathLength(treeSize, leafIndex)) return null;
  let fn = leafIndex;
  let sn = treeSize - 1;
  let r = leafHash;
  for (const sibling of siblings) {
    if (!/^[0-9a-f]{64}$/.test(sibling)) return null;
    if (sn === 0) return null;
    if ((fn & 1) === 1 || fn === sn) {
      r = rfc9162NodeHash(sibling, r);
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      }
    } else {
      r = rfc9162NodeHash(r, sibling);
    }
    fn >>>= 1;
    sn >>>= 1;
  }
  if (sn !== 0) return null;
  const proof: InclusionProof = { leafIndex, siblings, treeSize, alg: "rfc9162-sha256" };
  if (!rfc9162VerifyInclusion(leafHash, proof, r)) return null;
  return r;
}

function rfc9162PathLength(treeSize: number, leafIndex: number): number {
  let n = treeSize;
  let m = leafIndex;
  let len = 0;
  while (n > 1) {
    let k = 1;
    while (k * 2 < n) k *= 2;
    len += 1;
    if (m < k) n = k;
    else {
      m -= k;
      n -= k;
    }
  }
  return len;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
