/**
 * Blinded spend receipt: an SD-CWT (draft-ietf-spice-sd-cwt-09, 30 Oct 2026)
 * whose chain identity is the issued octets, not a presentation.
 * The classic twelve-label receipt is a separate profile and is not produced here.
 */
import { createHash, createPublicKey, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import { AMOUNT_RE, hashClaimRefusal, isUintClaim } from "@cedulon/core";
import {
  CBOR_MAX_BYTES,
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_ALG,
  COSE_HDR_CONTENT_TYPE,
  COSE_HDR_KCWT,
  COSE_HDR_KID,
  COSE_HDR_SD_ALG,
  COSE_HDR_SD_CLAIMS,
  COSE_HDR_TYP,
  CTY_BLINDED_RECEIPT,
  CTY_KBT,
  KBT_TYP,
  SD_ALG_SHA256,
  SD_CWT_TYP,
  asMap,
  bytesToHex,
  classicBlindedIssuedOctets,
  classifyBlindedClassic,
  cborMap,
  hexToBytes,
  cborSimple,
  decodeCbor,
  decodeCoseSign1,
  decodeCoseSign1AllowingUnprotected,
  encodeCbor,
  isCborMap,
  kidFromPublicKeyPem,
  mapGet,
  mapGetSimple,
  signCoseSign1WithHeader,
  signPqCoseSign1,
  toSpkiDer,
  verifyCoseSign1,
  verifyHolderPqHalf,
  verifyHybridEnvelopeWithPair,
  type CborMap,
  type CborVal,
  type HybridPolicy,
  type HybridVerifiedPair,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";

const CWT_ISS = 1;
const CWT_SUB = 2;
const CWT_AUD = 3;
const CWT_IAT = 6;
const CWT_CTI = 7;
const CWT_CNF = 8;
/** draft-ietf-spice-sd-cwt-09 §4.1: redacted_claim_keys is simple value 59. */
const REDACTED_CLAIM_KEYS = 59;
/** draft §10: decoys are optional. Two hide how many claims were redacted. */
const DECOY_COUNT = 2;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/**
 * Claim `pq-cnf`: the holder's ML-DSA-87 key, with the syntax and semantics of
 * `cnf` (RFC 8747 section 3.1), so `cnf` keeps its one key. A private-use
 * claim key (RFC 8392 section 9.1.1).
 */
const CWT_PQ_CNF = -71101;
/** AKP COSE_Key (RFC 9964): kty 7, the public key under label -1. */
const COSE_KEY_KTY = 1;
const COSE_KEY_ALG = 3;
const COSE_KTY_AKP = 7;
const COSE_KEY_AKP_PUB = -1;
const ML_DSA_87_SPKI_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
const ML_DSA_87_PUBLIC_LEN = 2592;
/** The per-envelope hex cap of the hybrid layer (`HYBRID_HEX_MAX`). */
const HOLDER_PQ_HEX_MAX = 2 * CBOR_MAX_BYTES;
/** The member beside `coseHex` that carries the holder PQ half. */
const HOLDER_PQ_MEMBER = "holderPqCoseHex";

const CLAIM = {
  payer: -70001,
  payee: -70002,
  amount: -70003,
  currency: -70004,
  policyHash: -70005,
  manifestHash: -70006,
  noManifest: -70007,
  x402PaymentRef: -70008,
  timestampMs: -70009,
  nonce: -70010,
  prevReceiptHash: -70011,
  outcome: -70012,
} as const;

const REDACTABLE: Record<string, number> = {
  payer: CLAIM.payer,
  payee: CLAIM.payee,
  amount: CLAIM.amount,
  currency: CLAIM.currency,
  x402PaymentRef: CLAIM.x402PaymentRef,
};

const REDACTABLE_KEYS = new Set<number>(Object.values(REDACTABLE));

export type BlindedSpendClaims = {
  payer: string;
  payee: string;
  amount: string;
  currency: string;
  policyHash: string;
  manifestHash: string | null;
  noManifest: boolean;
  x402PaymentRef: string | null;
  timestampMs: number;
  nonce: string;
  prevReceiptHash: string | null;
  outcome: "settled" | "aborted";
};

export type BlindedSignOptions = {
  /** Claim names that may be redacted. A structural name is refused. */
  redactable?: readonly string[];
  /** The issuer keeps no clear twelve-label copy. Asking for one is refused. */
  retainClearCopy?: boolean;
};

export type BlindedReceipt = {
  /** SD-CWT with an empty unprotected header. This byte string is the receipt. */
  issued: Uint8Array;
  /** Salted disclosures for the holder. Not part of the issued octets. */
  disclosures: Uint8Array[];
  /** Decoy disclosures. A verifier that is shown one learns no claim. */
  decoys: Uint8Array[];
  /** SHA-256 of `issued`. */
  receiptHash: string;
};

/** The five claims a holder may leave undisclosed. */
type HideableClaim = "payer" | "payee" | "amount" | "currency" | "x402PaymentRef";

/**
 * Claims a verifier gets back: a claim named in `gaps` was not disclosed and
 * is absent here, so the five hideable claims are optional.
 */
export type BlindedVerifiedClaims = Omit<BlindedSpendClaims, HideableClaim> &
  Partial<Pick<BlindedSpendClaims, HideableClaim>>;

export type BlindedVerifyResult =
  | { ok: true; claims: BlindedVerifiedClaims; gaps: ReadonlySet<string> }
  | { ok: false; code: string };

/**
 * What the presentation reader verified, kept where it verified it: the
 * issuer-signed payload and the claims the disclosures revealed, beside the
 * result `verifyBlindedReceipt` returns.
 */
type BlindedPresentationVerified = {
  ok: true;
  claims: BlindedVerifiedClaims;
  gaps: ReadonlySet<string>;
  payload: CborMap;
  revealed: ReadonlyMap<number, CborVal>;
};

/** One verified claim of a blinded presentation. */
export type HybridBlindedClaim = {
  /** The claim name, as `BlindedSpendClaims` and a disclosure record's rows name it. */
  readonly name: string;
  /** The CBOR claim key the issuer signed the claim under. */
  readonly key: number;
  readonly value: string | number | boolean | null;
  /** True when a disclosure revealed the claim; false when it was clear in the signed payload. */
  readonly disclosed: boolean;
};

/**
 * A refusal of `verifyHybridBlindedReceiptStructured`: the code and detail
 * `verifyHybridBlindedReceipt` returns for the same input with `aud`, and the
 * cause by where the refusal came from. The envelope: its code. The
 * presentation reader (`verifyBlindedReceipt`): its code. A check of the hybrid
 * blinded verifier itself: its detail.
 */
export type HybridBlindedStructuredFailure = Exclude<HybridVerifyResult, { ok: true }> & { cause: string };

/** Internal: the structured result before the receipt hash, which `src/index.ts` adds. */
export type HybridBlindedPresentationResult =
  | {
      ok: true;
      claims: readonly HybridBlindedClaim[];
      gaps: ReadonlySet<string>;
      pair: HybridVerifiedPair;
      coseHex: string;
    }
  | HybridBlindedStructuredFailure;

/**
 * SHA-256 of the CBOR encoding of the disclosure bstr, bstr head included.
 * draft-ietf-spice-sd-cwt-09 §3.2, Figures 7 and 8.
 */
export function sdCwtRedactedClaimHash(disclosureInner: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(encodeCbor(disclosureInner)).digest());
}

/** Issued octets when `bytes` are a blinded presentation or SD-CWT; otherwise null. */
export function blindedIssuedOctets(bytes: Uint8Array): Uint8Array | null {
  return classicBlindedIssuedOctets(bytes);
}

function assertText(value: unknown, name: string): void {
  if (typeof value !== "string") throw new Error(`${name}-tstr`);
}

function assertSpendClaims(claims: BlindedSpendClaims): void {
  assertText(claims.payer, "payer");
  assertText(claims.payee, "payee");
  assertText(claims.currency, "currency");
  assertText(claims.nonce, "nonce");
  if (claims.x402PaymentRef !== null) assertText(claims.x402PaymentRef, "x402PaymentRef");
  if (claims.noManifest !== (claims.manifestHash === null)) {
    throw new Error("noManifest flag must match missing manifestHash");
  }
  if (claims.outcome !== "settled" && claims.outcome !== "aborted") {
    throw new Error("outcome must be settled or aborted");
  }
  if (claims.outcome === "settled" && claims.x402PaymentRef === null) {
    throw new Error("settled receipt requires rail ref");
  }
  if (typeof claims.amount !== "string" || !AMOUNT_RE.test(claims.amount)) {
    throw new Error("amount grammar");
  }
  if (Buffer.byteLength(claims.nonce, "utf8") < 16) throw new Error("nonce-too-short");
  if (!isUintClaim(claims.timestampMs)) throw new Error("malformed-timestampMs");
  const policy = hashClaimRefusal("policyHash", claims.policyHash);
  if (policy) throw new Error(policy);
  const manifest = hashClaimRefusal("manifestHash", claims.manifestHash, true);
  if (manifest) throw new Error(manifest);
  const prev = hashClaimRefusal("prevReceiptHash", claims.prevReceiptHash, true);
  if (prev) throw new Error(prev);
}

function assertNotDerivable(claims: BlindedSpendClaims): void {
  if (typeof claims.x402PaymentRef === "string" && claims.x402PaymentRef.includes(claims.nonce)) {
    throw new Error("derivable-ref");
  }
}

function selectedRedactable(options: BlindedSignOptions | undefined): string[] {
  const names = options?.redactable ?? Object.keys(REDACTABLE);
  for (const name of names) {
    if (!Object.hasOwn(REDACTABLE, name)) throw new Error("redactable-structural");
  }
  // A name listed twice would make two disclosures of one claim, which the
  // verifier refuses as duplicate-disclosure: each claim is redactable once.
  return [...new Set(names)];
}

/** Fresh 16-byte salt. draft §4.1 fixes the length; §6.1 requires 128 bits. */
function freshSalt(used: Set<string>): Uint8Array {
  for (;;) {
    const salt = randomBytes(16);
    const hex = Buffer.from(salt).toString("hex");
    if (used.has(hex)) continue;
    used.add(hex);
    return salt;
  }
}

function identity(prefix: string, pem: string): string {
  const der = toSpkiDer(pem);
  if (der === null) throw new Error("cnf-key");
  return prefix + createHash("sha256").update(der).digest("hex");
}

/** An issued `aud` may be absent, one recipient, or a list of recipients. */
function audienceAdmits(aud: CborVal | undefined, expected: string): boolean {
  if (aud === undefined) return true;
  if (typeof aud === "string") return aud === expected;
  if (Array.isArray(aud) && aud.every((item) => typeof item === "string")) return aud.includes(expected);
  return false;
}

function holderCoseKey(pem: string): CborMap {
  const der = toSpkiDer(pem);
  if (der === null || der.length !== ED25519_SPKI_PREFIX.length + 32) throw new Error("cnf-key");
  if (!der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)) throw new Error("cnf-key");
  const raw = new Uint8Array(der.subarray(ED25519_SPKI_PREFIX.length));
  return cborMap([
    [
      1,
      cborMap([
        [1, 1],
        [-1, 6],
        [-2, raw],
      ]),
    ],
  ]);
}

function pemFromCoseKey(key: CborVal): string | null {
  if (!isCborMap(key)) return null;
  if (mapGet(key, 1) !== 1 || mapGet(key, -1) !== 6) return null;
  const raw = mapGet(key, -2);
  if (!(raw instanceof Uint8Array) || raw.length !== 32) return null;
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(raw)]);
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
  } catch {
    return null;
  }
}

/**
 * The `pq-cnf` value for an ML-DSA-87 SPKI: a map whose only member, 1, is the
 * key as an AKP COSE_Key (kty 7, alg -50, pub). Throws `holder-key` for any
 * other key.
 */
function holderPqConfirmation(pem: string): CborMap {
  const der = toSpkiDer(pem);
  if (der === null || der.length !== ML_DSA_87_SPKI_PREFIX.length + ML_DSA_87_PUBLIC_LEN) throw new Error("holder-key");
  if (!der.subarray(0, ML_DSA_87_SPKI_PREFIX.length).equals(ML_DSA_87_SPKI_PREFIX)) throw new Error("holder-key");
  const raw = new Uint8Array(der.subarray(ML_DSA_87_SPKI_PREFIX.length));
  return cborMap([
    [
      1,
      cborMap([
        [COSE_KEY_KTY, COSE_KTY_AKP],
        [COSE_KEY_ALG, COSE_ALG_ML_DSA_87],
        [COSE_KEY_AKP_PUB, raw],
      ]),
    ],
  ]);
}

/**
 * The holder's ML-DSA-87 key from a `pq-cnf` value: a map whose only member,
 * 1, is an AKP COSE_Key with exactly kty 7, alg -50 and a 2592-octet pub.
 * Null for any other value.
 */
function holderPqKeyFromConfirmation(value: CborVal): KeyObject | null {
  if (!isCborMap(value) || value.$map.length !== 1) return null;
  const key = mapGet(value, 1);
  if (key === undefined || !isCborMap(key) || key.$map.length !== 3) return null;
  if (mapGet(key, COSE_KEY_KTY) !== COSE_KTY_AKP || mapGet(key, COSE_KEY_ALG) !== COSE_ALG_ML_DSA_87) return null;
  const raw = mapGet(key, COSE_KEY_AKP_PUB);
  if (!(raw instanceof Uint8Array) || raw.length !== ML_DSA_87_PUBLIC_LEN) return null;
  try {
    const imported = createPublicKey({
      key: Buffer.concat([ML_DSA_87_SPKI_PREFIX, Buffer.from(raw)]),
      format: "der",
      type: "spki",
    });
    return (imported.asymmetricKeyType as string | undefined) === "ml-dsa-87" ? imported : null;
  } catch {
    return null;
  }
}

/**
 * The credential names its issuer: `iss` is the identity of the key that
 * verified the issued octets. One rule for an issued credential and for a
 * presentation.
 */
function issuerBound(payload: CborMap, verifyingPin: string): boolean {
  const iss = claimValue(payload, CWT_ISS);
  if (typeof iss !== "string") return false;
  try {
    return iss === identity("cedulon:issuer:", verifyingPin);
  } catch {
    return false;
  }
}

/**
 * The credential's holder: `cnf` carries an Ed25519 COSE_Key and `sub` is that
 * key's identity. Returns the holder key, or null when the two do not agree.
 */
function boundHolder(payload: CborMap): string | null {
  const sub = claimValue(payload, CWT_SUB);
  if (typeof sub !== "string") return null;
  const confirmation = mapGet(payload, CWT_CNF);
  if (confirmation === undefined || !isCborMap(confirmation)) return null;
  const coseKey = mapGet(confirmation, 1);
  const holderPem = coseKey === undefined ? null : pemFromCoseKey(coseKey);
  if (holderPem === null) return null;
  try {
    return sub === identity("cedulon:holder:", holderPem) ? holderPem : null;
  } catch {
    return null;
  }
}

/** The first pin under which these issued octets verify, or undefined. */
function verifyingPinOf(issued: Uint8Array, pins: readonly unknown[]): string | undefined {
  for (const pin of pins) {
    if (typeof pin !== "string") continue;
    try {
      if (verifyCoseSign1(issued, pin, CTY_BLINDED_RECEIPT)) return pin;
    } catch {
      // A pin that cannot verify is not the issuer of these octets.
    }
  }
  return undefined;
}

function digestListed(list: CborVal, hash: Uint8Array): boolean {
  if (!Array.isArray(list)) return false;
  const want = Buffer.from(hash);
  for (const item of list) {
    if (!(item instanceof Uint8Array) || item.length !== want.length) continue;
    if (timingSafeEqual(Buffer.from(item), want)) return true;
  }
  return false;
}

function claimValue(map: CborMap, label: number): CborVal | undefined {
  return mapGet(map, label);
}

export function signBlindedReceipt(
  claims: BlindedSpendClaims,
  signer: Signer,
  holderPublicKeyPem: string,
  options?: BlindedSignOptions,
): BlindedReceipt {
  return signBlinded(claims, signer, holderPublicKeyPem, undefined, options);
}

/** The body of `signBlindedReceipt`; a hybrid holder adds claim -71101 beside `cnf`. */
function signBlinded(
  claims: BlindedSpendClaims,
  signer: Signer,
  holderPublicKeyPem: string,
  pqConfirmation: CborMap | undefined,
  options: BlindedSignOptions | undefined,
): BlindedReceipt {
  if (options?.retainClearCopy === true) throw new Error("blinded-clear-copy");
  const redactable = selectedRedactable(options);
  assertSpendClaims(claims);
  assertNotDerivable(claims);
  const used = new Set<string>();
  const disclosures: Uint8Array[] = [];
  const digests: Uint8Array[] = [];
  for (const name of redactable) {
    const label = REDACTABLE[name]!;
    const value = claims[name as keyof BlindedSpendClaims] as CborVal;
    const inner = encodeCbor([freshSalt(used), value, label]);
    disclosures.push(inner);
    digests.push(sdCwtRedactedClaimHash(inner));
  }
  const decoys: Uint8Array[] = [];
  for (let i = 0; i < DECOY_COUNT; i += 1) {
    const inner = encodeCbor([freshSalt(used)]);
    decoys.push(inner);
    digests.push(sdCwtRedactedClaimHash(inner));
  }
  digests.sort((a, b) => Buffer.compare(a, b));
  const selected = new Set(redactable);
  const clearBusiness: Array<[CborVal, CborVal]> = [];
  for (const name of Object.keys(REDACTABLE)) {
    if (selected.has(name)) continue;
    clearBusiness.push([REDACTABLE[name]!, claims[name as keyof BlindedSpendClaims] as CborVal]);
  }
  const payload = encodeCbor(
    cborMap([
      ...clearBusiness,
      [CLAIM.policyHash, claims.policyHash],
      [CLAIM.manifestHash, claims.manifestHash],
      [CLAIM.noManifest, claims.noManifest],
      [CLAIM.timestampMs, claims.timestampMs],
      [CLAIM.nonce, claims.nonce],
      [CLAIM.prevReceiptHash, claims.prevReceiptHash],
      [CLAIM.outcome, claims.outcome],
      [CWT_ISS, identity("cedulon:issuer:", signer.publicKeyPem)],
      [CWT_SUB, identity("cedulon:holder:", holderPublicKeyPem)],
      [CWT_CNF, holderCoseKey(holderPublicKeyPem)],
      ...(pqConfirmation === undefined ? [] : [[CWT_PQ_CNF, pqConfirmation] as [CborVal, CborVal]]),
      [cborSimple(REDACTED_CLAIM_KEYS), digests],
    ]),
  );
  const protectedHeader = encodeCbor(
    cborMap([
      [COSE_HDR_ALG, COSE_ALG_ED25519],
      [COSE_HDR_CONTENT_TYPE, CTY_BLINDED_RECEIPT],
      [COSE_HDR_KID, kidFromPublicKeyPem(signer.publicKeyPem)],
      [COSE_HDR_TYP, SD_CWT_TYP],
      [COSE_HDR_SD_ALG, SD_ALG_SHA256],
    ]),
  );
  const issued = signCoseSign1WithHeader(payload, signer, protectedHeader);
  return {
    issued,
    disclosures,
    decoys,
    receiptHash: createHash("sha256").update(issued).digest("hex"),
  };
}

export function presentBlindedReceipt(
  issued: Uint8Array,
  disclosures: readonly Uint8Array[],
  holder: Signer,
  opts: { aud: string; iat?: number },
): Uint8Array {
  if (typeof opts.aud !== "string" || opts.aud.length === 0) throw new Error("kbt-aud");
  const msg = decodeCoseSign1(issued);
  const unprotected =
    disclosures.length === 0
      ? cborMap([])
      : cborMap([[COSE_HDR_SD_CLAIMS, disclosures.map((item) => new Uint8Array(item))]]);
  const presentation: CborVal[] = [msg.protectedHeader, unprotected, msg.payload, msg.signature];
  const kbtClaims: Array<[CborVal, CborVal]> = [[CWT_AUD, opts.aud]];
  if (opts.iat !== undefined) {
    if (!isUintClaim(opts.iat)) throw new Error("kbt-time");
    kbtClaims.push([CWT_IAT, opts.iat]);
  } else {
    kbtClaims.push([CWT_CTI, randomBytes(16)]);
  }
  const protectedHeader = encodeCbor(
    cborMap([
      [COSE_HDR_ALG, COSE_ALG_ED25519],
      [COSE_HDR_CONTENT_TYPE, CTY_KBT],
      [COSE_HDR_KID, kidFromPublicKeyPem(holder.publicKeyPem)],
      [COSE_HDR_TYP, KBT_TYP],
      [COSE_HDR_KCWT, presentation],
    ]),
  );
  return signCoseSign1WithHeader(encodeCbor(cborMap(kbtClaims)), holder, protectedHeader);
}

function headerMap(bytes: Uint8Array): CborMap | null {
  try {
    const decoded = decodeCbor(bytes);
    return isCborMap(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

export function verifyBlindedReceipt(
  presentation: Uint8Array,
  opts: { aud: string; pins: readonly string[] },
): BlindedVerifyResult {
  const verified = verifyBlindedPresentation(presentation, opts);
  if (!verified.ok) return verified;
  return { ok: true, claims: verified.claims, gaps: verified.gaps };
}

/** The body of `verifyBlindedReceipt`, which also keeps the payload and the revealed claims it verified. */
function verifyBlindedPresentation(
  presentation: Uint8Array,
  opts: { aud: string; pins: readonly string[] },
): BlindedPresentationVerified | { ok: false; code: string } {
  // Same presentation rule as classifyBlindedClassic: both typ and content type.
  if (classifyBlindedClassic(presentation).kind !== "presentation") {
    return { ok: false, code: "missing-kbt" };
  }
  let outer;
  try {
    outer = decodeCoseSign1AllowingUnprotected(presentation);
  } catch {
    return { ok: false, code: "missing-kbt" };
  }
  const outerHeader = headerMap(outer.protectedHeader);
  if (outerHeader === null) return { ok: false, code: "missing-kbt" };
  const kcwt = mapGet(outerHeader, COSE_HDR_KCWT);
  if (!Array.isArray(kcwt) || kcwt.length !== 4) return { ok: false, code: "missing-kbt" };
  if (!(kcwt[0] instanceof Uint8Array) || !(kcwt[2] instanceof Uint8Array) || !(kcwt[3] instanceof Uint8Array)) {
    return { ok: false, code: "missing-kbt" };
  }
  if (!isCborMap(kcwt[1])) return { ok: false, code: "missing-kbt" };
  const issued = encodeCbor([kcwt[0], cborMap([]), kcwt[2], kcwt[3]]);
  // The options are the caller's object: each field is read once, and one that
  // throws while it is read is a named refusal.
  let aud: unknown;
  try {
    aud = opts.aud;
  } catch {
    return { ok: false, code: "kbt-aud" };
  }
  if (typeof aud !== "string") return { ok: false, code: "kbt-aud" };
  let pins: unknown[];
  try {
    pins = Array.from(opts.pins);
  } catch {
    return { ok: false, code: "issuer-signature" };
  }
  const verifyingPin = verifyingPinOf(issued, pins);
  if (verifyingPin === undefined) return { ok: false, code: "issuer-signature" };

  let payload: CborMap;
  try {
    payload = asMap(decodeCbor(kcwt[2]));
  } catch {
    return { ok: false, code: "issuer-signature" };
  }
  const innerHeader = headerMap(kcwt[0]);
  if (
    innerHeader === null ||
    mapGet(innerHeader, COSE_HDR_TYP) !== SD_CWT_TYP ||
    mapGet(innerHeader, COSE_HDR_SD_ALG) !== SD_ALG_SHA256 ||
    mapGet(innerHeader, COSE_HDR_CONTENT_TYPE) !== CTY_BLINDED_RECEIPT
  ) {
    return { ok: false, code: "issuer-signature" };
  }
  if (typeof claimValue(payload, CWT_SUB) !== "string") return { ok: false, code: "issuer-signature" };
  if (!issuerBound(payload, verifyingPin)) return { ok: false, code: "issuer-signature" };
  if (!audienceAdmits(claimValue(payload, CWT_AUD), aud)) return { ok: false, code: "kbt-aud" };

  let kbtPayload: CborMap;
  try {
    kbtPayload = asMap(decodeCbor(outer.payload));
  } catch {
    return { ok: false, code: "kbt-claims" };
  }
  if (mapGet(kbtPayload, CWT_ISS) !== undefined || mapGet(kbtPayload, CWT_SUB) !== undefined) {
    return { ok: false, code: "kbt-claims" };
  }
  if (mapGet(kbtPayload, CWT_AUD) !== aud) return { ok: false, code: "kbt-aud" };
  const hasIat = mapGet(kbtPayload, CWT_IAT) !== undefined;
  const hasCti = mapGet(kbtPayload, CWT_CTI) !== undefined;
  if (hasIat === hasCti) return { ok: false, code: "kbt-time" };
  if (hasIat && !isUintClaim(mapGet(kbtPayload, CWT_IAT))) return { ok: false, code: "kbt-time" };
  if (hasCti && !(mapGet(kbtPayload, CWT_CTI) instanceof Uint8Array)) return { ok: false, code: "kbt-time" };

  const holderPem = boundHolder(payload);
  if (holderPem === null || !verifyCoseSign1(presentation, holderPem, CTY_KBT)) {
    return { ok: false, code: "kbt-cnf" };
  }

  const digests = mapGetSimple(payload, REDACTED_CLAIM_KEYS);
  if (!Array.isArray(digests)) return { ok: false, code: "issuer-signature" };
  for (const item of digests) {
    if (!(item instanceof Uint8Array) || item.length !== 32) return { ok: false, code: "issuer-signature" };
  }
  const sd = mapGet(kcwt[1], COSE_HDR_SD_CLAIMS);
  const revealed = new Map<number, CborVal>();
  if (sd !== undefined) {
    if (!Array.isArray(sd) || sd.length === 0) return { ok: false, code: "sd-claims-empty" };
    const seenDigest = new Set<string>();
    const seenKey = new Set<number>();
    for (const item of sd) {
      if (!(item instanceof Uint8Array)) return { ok: false, code: "disclosure-digest-mismatch" };
      const hash = sdCwtRedactedClaimHash(item);
      const hex = bytesToHex(hash);
      if (seenDigest.has(hex)) return { ok: false, code: "duplicate-disclosure" };
      seenDigest.add(hex);
      let decoded: CborVal;
      try {
        decoded = decodeCbor(item);
      } catch {
        return { ok: false, code: "disclosure-digest-mismatch" };
      }
      if (!Array.isArray(decoded)) return { ok: false, code: "disclosure-digest-mismatch" };
      const salt = decoded[0];
      if (!(salt instanceof Uint8Array) || salt.length !== 16) {
        return { ok: false, code: "disclosure-digest-mismatch" };
      }
      if (decoded.length === 1) {
        if (!digestListed(digests, hash)) return { ok: false, code: "disclosure-digest-mismatch" };
        continue;
      }
      if (decoded.length !== 3 || typeof decoded[2] !== "number") {
        return { ok: false, code: "disclosure-digest-mismatch" };
      }
      if (!REDACTABLE_KEYS.has(decoded[2])) return { ok: false, code: "disclosure-structural" };
      if (claimValue(payload, decoded[2]) !== undefined) return { ok: false, code: "disclosure-structural" };
      if (seenKey.has(decoded[2])) return { ok: false, code: "duplicate-disclosure" };
      seenKey.add(decoded[2]);
      if (!digestListed(digests, hash)) return { ok: false, code: "disclosure-digest-mismatch" };
      revealed.set(decoded[2], decoded[1]);
    }
  }

  const textOrNull = (label: number): string | null | undefined => {
    const value = claimValue(payload, label);
    if (value === null || typeof value === "string") return value;
    return undefined;
  };
  const policyHash = textOrNull(CLAIM.policyHash);
  const manifestHash = textOrNull(CLAIM.manifestHash);
  const nonce = textOrNull(CLAIM.nonce);
  const prev = textOrNull(CLAIM.prevReceiptHash);
  const outcome = textOrNull(CLAIM.outcome);
  const noManifest = claimValue(payload, CLAIM.noManifest);
  const timestampMs = claimValue(payload, CLAIM.timestampMs);
  if (
    typeof policyHash !== "string" ||
    (manifestHash !== null && typeof manifestHash !== "string") ||
    typeof nonce !== "string" ||
    (prev !== null && typeof prev !== "string") ||
    (outcome !== "settled" && outcome !== "aborted") ||
    typeof noManifest !== "boolean" ||
    typeof timestampMs !== "number"
  ) {
    return { ok: false, code: "issuer-signature" };
  }
  const rebuilt: Partial<BlindedSpendClaims> = {
    policyHash,
    manifestHash,
    noManifest,
    timestampMs,
    nonce,
    prevReceiptHash: prev,
    outcome,
  };
  const gaps = new Set<string>();
  for (const [name, label] of Object.entries(REDACTABLE)) {
    const disclosed = revealed.has(label);
    const clear = claimValue(payload, label);
    if (!disclosed && clear === undefined) {
      gaps.add(name);
      continue;
    }
    const value = disclosed ? revealed.get(label) : clear;
    if (name === "x402PaymentRef") {
      if (value !== null && typeof value !== "string") return { ok: false, code: "disclosure-digest-mismatch" };
      rebuilt.x402PaymentRef = value as string | null;
      continue;
    }
    if (typeof value !== "string") return { ok: false, code: "disclosure-digest-mismatch" };
    if (name === "payer") rebuilt.payer = value;
    else if (name === "payee") rebuilt.payee = value;
    else if (name === "amount") rebuilt.amount = value;
    else if (name === "currency") rebuilt.currency = value;
  }
  if (!isUintClaim(timestampMs)) return { ok: false, code: "issuer-signature" };
  if (Buffer.byteLength(nonce, "utf8") < 16) return { ok: false, code: "issuer-signature" };
  if (noManifest !== (manifestHash === null)) return { ok: false, code: "issuer-signature" };
  if (hashClaimRefusal("policyHash", policyHash) !== null) return { ok: false, code: "issuer-signature" };
  if (hashClaimRefusal("manifestHash", manifestHash, true) !== null) return { ok: false, code: "issuer-signature" };
  if (hashClaimRefusal("prevReceiptHash", prev, true) !== null) return { ok: false, code: "issuer-signature" };
  if (typeof rebuilt.amount === "string" && !AMOUNT_RE.test(rebuilt.amount)) {
    return { ok: false, code: "issuer-signature" };
  }
  if (outcome === "settled" && rebuilt.x402PaymentRef === null) return { ok: false, code: "issuer-signature" };
  return { ok: true, claims: rebuilt as BlindedSpendClaims, gaps, payload, revealed };
}

/**
 * The verified claims as a list, in claim-key table order, each with its claim
 * key and whether a disclosure revealed it. The values come from what the
 * presentation reader verified (the revealed claims, else the signed payload),
 * with the same disclosed-or-clear rule as its gap loop; a gap is not listed.
 * Elements and entries are own data, so no prototype setter runs.
 */
function verifiedClaimList(verified: BlindedPresentationVerified): readonly HybridBlindedClaim[] {
  const names = Object.keys(CLAIM) as Array<keyof typeof CLAIM>;
  const list: HybridBlindedClaim[] = [];
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i]!;
    const key: number = CLAIM[name];
    const disclosed = verified.revealed.has(key);
    const clear = claimValue(verified.payload, key);
    if (!disclosed && clear === undefined) continue;
    const value = (disclosed ? verified.revealed.get(key) : clear) as HybridBlindedClaim["value"];
    const entry: HybridBlindedClaim = Object.freeze({ name, key, value, disclosed });
    Object.defineProperty(list, list.length, { value: entry, enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze(list);
}

export function signHybridBlindedReceipt(
  claims: BlindedSpendClaims,
  signer: Signer,
  holderPublicKeyPem: string,
  pqSigner: PqSigner,
  options?: BlindedSignOptions,
): BlindedReceipt & { pqCoseHex: string } {
  const signed = signBlindedReceipt(claims, signer, holderPublicKeyPem, options);
  const pq = signPqCoseSign1(signed.issued, pqSigner, CTY_BLINDED_RECEIPT);
  return { ...signed, pqCoseHex: bytesToHex(pq) };
}

/**
 * A blinded presentation with the issuer's PQ half. The holder's PQ half
 * sits beside `coseHex`. It is optional in the type so that a presentation
 * from a 0.23.0 wallet is refused by name, as `pq-signature-missing` /
 * `pq-absent`.
 */
export type HybridBlindedPresentation = {
  hybrid: 1;
  receipt: { encoding: "cose"; coseHex: string; holderPqCoseHex?: string };
  pqCoseHex: string;
};

/** One own, enumerable data member of the caller's holder keys, read once. */
function holderKeyText(holder: object, name: "ed25519Spki" | "mlDsa87Spki"): string {
  const desc = Object.getOwnPropertyDescriptor(holder, name);
  if (desc === undefined || !("value" in desc) || desc.enumerable !== true || typeof desc.value !== "string") {
    throw new Error("holder-key");
  }
  return desc.value;
}

/**
 * `signHybridBlindedReceipt` for a hybrid holder: `cnf` keeps the holder's
 * Ed25519 key as its one member, and claim -71101 (`pq-cnf`) carries the
 * holder's ML-DSA-87 key as an AKP COSE_Key. `sub` stays the Ed25519 key's
 * identity. Both issuer halves cover the issued octets, so they bind both
 * holder keys. A holder that is not two own SPKI texts, or whose `mlDsa87Spki`
 * is not an ML-DSA-87 key, throws `holder-key`.
 */
export function signHybridHolderBlindedReceipt(
  claims: BlindedSpendClaims,
  signer: Signer,
  holder: { ed25519Spki: string; mlDsa87Spki: string },
  pqSigner: PqSigner,
  options?: BlindedSignOptions,
): BlindedReceipt & { pqCoseHex: string } {
  if (holder === null || typeof holder !== "object") throw new Error("holder-key");
  const ed25519Spki = holderKeyText(holder, "ed25519Spki");
  const mlDsa87Spki = holderKeyText(holder, "mlDsa87Spki");
  const signed = signBlinded(claims, signer, ed25519Spki, holderPqConfirmation(mlDsa87Spki), options);
  const pq = signPqCoseSign1(signed.issued, pqSigner, CTY_BLINDED_RECEIPT);
  return { ...signed, pqCoseHex: bytesToHex(pq) };
}

/**
 * The KBT exactly as `presentBlindedReceipt` makes it, signed by the `cnf`
 * key, then the holder PQ half: an ML-DSA-87 COSE_Sign1 over the KBT's
 * payload with the KBT's content type and the pair digest over the KBT
 * octets. It carries no `typ` and no `kcwt`, so it is not a KBT. Returns the
 * presented classic object; the caller wraps it with the issuer's
 * `pqCoseHex` as a `HybridBlindedPresentation`.
 */
export function presentHybridBlindedReceipt(
  issued: Uint8Array,
  disclosures: readonly Uint8Array[],
  holder: Signer,
  holderPq: PqSigner,
  opts: { aud: string; iat?: number },
): { encoding: "cose"; coseHex: string; holderPqCoseHex: string } {
  const kbt = presentBlindedReceipt(issued, disclosures, holder, opts);
  const pq = signPqCoseSign1(kbt, holderPq, CTY_KBT);
  return { encoding: "cose", coseHex: bytesToHex(kbt), holderPqCoseHex: bytesToHex(pq) };
}

/**
 * A blinded presentation with a hybrid holder (`HybridBlindedPresentation`,
 * typed `unknown`). Every check of `verifyHybridBlindedReceipt` with `aud`
 * runs first, the KBT under the `cnf` key included. The holder's ML-DSA-87
 * key is then read from claim -71101 of the payload the issuer's pair
 * verified, never from a disclosure, from `cnf`, or from the presented object,
 * and `holderPqCoseHex` beside `coseHex` is verified under it on a path of its
 * own. A credential without the claim is `pq-signature-missing` /
 * `legacy-object`; a claim that is not one AKP ML-DSA-87 key is
 * `pq-suite-mismatch` / `holder-key`; a missing or empty `holderPqCoseHex` is
 * `pq-signature-missing` / `pq-absent`. `holderPqCoseHex` must be own,
 * enumerable data, and its length is bounded before any signature is checked.
 * Returns a result and does not throw.
 */
export function verifyHybridHolderPresentation(evidence: unknown, policy: HybridPolicy, aud: string): HybridVerifyResult {
  try {
    const holderField: HolderField = { value: undefined };
    const outcome = verifyHybridBlindedShared(evidence, policy, aud, true, holderField);
    if (!outcome.ok) return outcome.refusal;
    const confirmation = claimValue(outcome.presented.verified.payload, CWT_PQ_CNF);
    if (confirmation === undefined) return { ok: false, code: "pq-signature-missing", detail: "legacy-object" };
    const holderKey = holderPqKeyFromConfirmation(confirmation);
    if (holderKey === null) return { ok: false, code: "pq-suite-mismatch", detail: "holder-key" };
    return verifyHolderPqHalf(hexToBytes(outcome.presented.coseHex), holderField.value, holderKey);
  } catch {
    return { ok: false, code: "pq-signature-bad", detail: "pq-verify" };
  }
}

/**
 * Own data, one read each, on a prototype-less object. An accessor is not a
 * presentation this function will trust twice. An own `__proto__` key is refused.
 */
function snapshotOwn(value: unknown, hidden?: Set<string>): Record<string, unknown> | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const out = Object.create(null) as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(value)) {
    if (key === "__proto__") return null;
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || desc.get !== undefined || !("value" in desc)) return null;
    // Only the hybrid holder asks: it notes the non-enumerable names from the same descriptor read.
    if (hidden !== undefined && desc.enumerable !== true) hidden.add(key);
    out[key] = desc.value;
  }
  return out;
}

/** `holderPqCoseHex` as the copy of the presented `receipt` holds it, for the hybrid holder only. */
type HolderField = { value: unknown };

/**
 * Both halves of a blinded receipt. An issued SD-CWT needs no audience.
 * When the caller supplies `aud`, only a presentation is accepted; an issued
 * SD-CWT is `missing-kbt`. The classic hex is `receipt.coseHex`, the field
 * the envelope verified, copied once. A top-level `coseHex` is not that field.
 * Payer or amount left in the clear by a redactable subset is not a
 * twelve-label clear copy.
 */
export function verifyHybridBlindedReceipt(
  evidence: unknown,
  policy: HybridPolicy,
  aud?: string,
): HybridVerifyResult {
  const outcome = verifyHybridBlindedShared(evidence, policy, aud, false);
  return outcome.ok ? { ok: true } : outcome.refusal;
}

/**
 * `verifyHybridBlindedReceipt` with `aud`, through the same path, keeping what
 * it verified: the claims as a list, the gaps as the presentation reader built
 * them, the pair that verified the envelope and the classic hex both verifiers
 * read. The issued-receipt path without `aud` is not part of it: `aud` is
 * required. Not exported from the package entry; `src/index.ts` adds the
 * receipt hash.
 */
export function verifyHybridBlindedPresentation(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string,
): HybridBlindedPresentationResult {
  const outcome = verifyHybridBlindedShared(evidence, policy, aud, true);
  if (!outcome.ok) return { ok: false, code: outcome.refusal.code, detail: outcome.refusal.detail, cause: outcome.cause };
  return {
    ok: true,
    claims: verifiedClaimList(outcome.presented.verified),
    gaps: outcome.presented.verified.gaps,
    pair: outcome.pair,
    coseHex: outcome.presented.coseHex,
  };
}

type HybridBlindedRefused = { ok: false; refusal: Exclude<HybridVerifyResult, { ok: true }>; cause: string };

type HybridBlindedOutcome =
  | {
      ok: true;
      pair: HybridVerifiedPair;
      presented?: { verified: BlindedPresentationVerified; coseHex: string };
    }
  | HybridBlindedRefused;

/** The `aud` branch always ends in a refusal or in what the presentation reader verified. */
type HybridBlindedPresented =
  | {
      ok: true;
      pair: HybridVerifiedPair;
      presented: { verified: BlindedPresentationVerified; coseHex: string };
    }
  | HybridBlindedRefused;

/**
 * The holder PQ half's member, decided on the copy before any signature is
 * checked: own enumerable data, and a present string within the per-envelope
 * hex cap. Absence and the empty string are left to the signed credential,
 * which decides between `legacy-object` and `pq-absent`.
 */
function holderFieldShape(receipt: Record<string, unknown>, hidden: ReadonlySet<string>): HybridBlindedRefused | null {
  if (!Object.hasOwn(receipt, HOLDER_PQ_MEMBER)) return null;
  if (hidden.has(HOLDER_PQ_MEMBER)) return ownRefusal("presented-object");
  const value = receipt[HOLDER_PQ_MEMBER];
  if (value === undefined || value === "") return null;
  if (typeof value !== "string") return pqHexRefusal("pq-hex-type");
  if (value.length > HOLDER_PQ_HEX_MAX) return pqHexRefusal("pq-hex-too-long");
  return null;
}

function pqHexRefusal(detail: string): HybridBlindedRefused {
  return { ok: false, refusal: { ok: false, code: "pq-signature-bad", detail }, cause: detail };
}

/** A refusal by a check of this verifier itself: the cause is its detail. */
function ownRefusal(detail: string): HybridBlindedRefused {
  return { ok: false, refusal: { ok: false, code: "pq-suite-mismatch", detail }, cause: detail };
}

/**
 * The one path of both hybrid blinded verifiers. `presentationOnly` takes the
 * `aud` branch whatever `aud` is; without it, the branch is taken as 0.22.0
 * takes it, when `aud` is supplied.
 */
function verifyHybridBlindedShared(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string,
  presentationOnly: true,
  holderField?: HolderField,
): HybridBlindedPresented;
function verifyHybridBlindedShared(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string | undefined,
  presentationOnly: false,
): HybridBlindedOutcome;
function verifyHybridBlindedShared(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string | undefined,
  presentationOnly: boolean,
  holderField?: HolderField,
): HybridBlindedOutcome {
  // A presented object that throws while it is copied (a hostile Proxy) is a named refusal, not an exception.
  let receipt: Record<string, unknown>;
  const envelope = Object.create(null) as Record<string, unknown>;
  const hidden = holderField === undefined ? undefined : new Set<string>();
  try {
    const snap = snapshotOwn(evidence);
    if (snap === null) return ownRefusal("presented-object");
    const inner = snapshotOwn(snap.receipt, hidden);
    if (inner === null) return ownRefusal("presented-object");
    receipt = inner;
    for (const key of Object.getOwnPropertyNames(snap)) {
      envelope[key] = key === "receipt" ? receipt : snap[key];
    }
  } catch {
    return ownRefusal("presented-object");
  }
  if (holderField !== undefined && hidden !== undefined) {
    const shape = holderFieldShape(receipt, hidden);
    if (shape !== null) return shape;
    holderField.value = Object.hasOwn(receipt, HOLDER_PQ_MEMBER) ? receipt[HOLDER_PQ_MEMBER] : undefined;
  }
  const hybrid = verifyHybridEnvelopeWithPair(envelope, policy, "receipt", CTY_BLINDED_RECEIPT, (payload) => {
    try {
      const map = asMap(decodeCbor(payload));
      if (!isCborMap(mapGet(map, CWT_CNF) as CborVal)) {
        return { ok: false, code: "pq-suite-mismatch", detail: "cnf" };
      }
      if (typeof mapGet(map, CWT_ISS) !== "string" || typeof mapGet(map, CWT_SUB) !== "string") {
        return { ok: false, code: "pq-suite-mismatch", detail: "iss" };
      }
      return null;
    } catch {
      return { ok: false, code: "pq-suite-mismatch", detail: "payload" };
    }
  });
  if (!hybrid.ok) return { ok: false, refusal: hybrid, cause: hybrid.code };
  // The envelope verified receipt.coseHex. A top-level coseHex is a different field.
  const coseHex = receipt.coseHex;
  if (typeof coseHex !== "string") return ownRefusal("classic-hex");
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(coseHex);
  } catch {
    return ownRefusal("classic-hex");
  }
  const kind = classifyBlindedClassic(bytes).kind;
  if (presentationOnly || aud !== undefined) {
    if (kind !== "presentation") return ownRefusal("missing-kbt");
    if (typeof aud !== "string" || aud.length === 0) {
      return ownRefusal("kbt-aud");
    }
    const full = verifyBlindedPresentation(bytes, { aud, pins: policy.classicIssuerKeys() });
    if (!full.ok) {
      return { ok: false, refusal: { ok: false, code: "pq-suite-mismatch", detail: full.code }, cause: full.code };
    }
    return { ok: true, pair: hybrid.pair, presented: { verified: full, coseHex } };
  }
  if (kind === "presentation") return ownRefusal("kbt-aud");
  // An issued credential is held to the presentation's identity rule: iss names
  // the classic key that verified these octets, and sub is the cnf key.
  let issuedPayload: CborMap;
  let pin: string | undefined;
  try {
    const msg = decodeCoseSign1AllowingUnprotected(bytes);
    const issuedOctets = encodeCbor([msg.protectedHeader, cborMap([]), msg.payload, msg.signature]);
    pin = verifyingPinOf(issuedOctets, policy.classicIssuerKeys());
    issuedPayload = asMap(decodeCbor(msg.payload));
  } catch {
    return ownRefusal("issuer-signature");
  }
  if (pin === undefined || !issuerBound(issuedPayload, pin)) {
    return ownRefusal("issuer-signature");
  }
  if (boundHolder(issuedPayload) === null) return ownRefusal("kbt-cnf");
  return { ok: true, pair: hybrid.pair };
}
