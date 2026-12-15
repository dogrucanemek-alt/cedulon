import { createHash, createHmac, generateKeyPairSync, verify } from "node:crypto";
import { AMOUNT_RE, canonical, hashClaimRefusal, isUintClaim, isValidHashText, jcsEncodeRefusal } from "@cedulon/core";
import {
  CTY_COUNTERSIGN,
  CTY_RECEIPT,
  asMap,
  asSigner,
  assertHybridPayloadBound,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  mapGet,
  openHybridSibling,
  sameSpkiKey,
  signCoseSign1,
  signPqCoseSign1,
  verifyCoseSign1,
  verifyHybridEnvelope,
  type HybridPolicy,
  type HybridSiblingForm,
  type HybridVerifiedPair,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  blindedIssuedOctets,
  verifyHybridBlindedPresentation,
  type HybridBlindedClaim,
  type HybridBlindedStructuredFailure,
} from "./blinded.ts";

export { blindedIssuedOctets };

export { pemSigner, type Signer } from "@cedulon/cose";

export type ReceiptOutcome = "settled" | "aborted";

/** CWT private-use labels (less than -65536) for Spend Receipt claims. */
export const RECEIPT_CLAIM = {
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

/** CWT private-use labels for a detached payee countersignature payload. */
export const COUNTERSIGN_CLAIM = {
  receiptCose: -70401,
  /** SHA-256 of the bytes the payee says were delivered, signed with the receipt. */
  deliveredHash: -70402,
} as const;

// The grammar lives in @cedulon/core so every boundary checks one spelling
// of the rule; re-exported here to keep this package's surface unchanged.
export { AMOUNT_RE, hashClaimRefusal, isValidHashText };
export const NONCE_MIN_BYTES = 16;

export type ReceiptEncoding = "cose" | "json";

export type SpendReceiptClaims = {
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
  outcome: ReceiptOutcome;
};

export type SignedReceipt = {
  claims: SpendReceiptClaims;
  signature: string;
  publicKeyPem: string;
  encoding: ReceiptEncoding;
  coseHex?: string;
  counterCoseHex?: string;
  payeePublicKeyPem?: string;
};

export type PrivacyMode = "full" | "public-hash";

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function isValidAmount(amount: string): boolean {
  return typeof amount === "string" && AMOUNT_RE.test(amount);
}

function assertTextClaim(value: unknown, name: string): void {
  if (typeof value !== "string") {
    throw new Error(`${name}-tstr`);
  }
}

export function isValidNonce(nonce: string): boolean {
  return Buffer.byteLength(nonce, "utf8") >= NONCE_MIN_BYTES;
}

/**
 * HMAC-SHA-256 of a fixed encoding of role and interaction id, lowercase hex.
 * A string key is UTF-8. A byte key is the raw HMAC key. Only the domain
 * that holds the key can resolve the text.
 */
export function scopedIdentifier(
  domainKey: string | Uint8Array,
  role: "payer" | "payee",
  interactionId: string,
): string {
  const keyBytes = typeof domainKey === "string" ? Buffer.from(domainKey, "utf8") : Buffer.from(domainKey);
  if (keyBytes.length === 0) throw new Error("scoped-identifier-key-empty");
  if (role !== "payer" && role !== "payee") throw new Error("scoped-identifier-role-invalid");
  if (interactionId === "") throw new Error("scoped-identifier-interaction-empty");
  // Refuse before UTF-8 encoding. Buffer.from maps an unpaired surrogate to U+FFFD,
  // so two different ids would otherwise share one HMAC message.
  if (!(interactionId as unknown as { isWellFormed(): boolean }).isWellFormed()) {
    throw new Error("scoped-identifier-interaction-malformed");
  }
  const id = Buffer.from(interactionId, "utf8");
  const message = Buffer.concat([
    Buffer.from("cedulon-scoped-identifier-v1", "ascii"),
    Buffer.from([0x00, role === "payer" ? 0x01 : 0x02, 0x00]),
    Buffer.from([(id.length >>> 24) & 0xff, (id.length >>> 16) & 0xff, (id.length >>> 8) & 0xff, id.length & 0xff]),
    id,
  ]);
  return createHmac("sha256", keyBytes).update(message).digest("hex");
}

export function generateReceiptKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function claimsToCbor(claims: SpendReceiptClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [RECEIPT_CLAIM.payer, claims.payer],
      [RECEIPT_CLAIM.payee, claims.payee],
      [RECEIPT_CLAIM.amount, claims.amount],
      [RECEIPT_CLAIM.currency, claims.currency],
      [RECEIPT_CLAIM.policyHash, claims.policyHash],
      [RECEIPT_CLAIM.manifestHash, claims.manifestHash],
      [RECEIPT_CLAIM.noManifest, claims.noManifest],
      [RECEIPT_CLAIM.x402PaymentRef, claims.x402PaymentRef],
      [RECEIPT_CLAIM.timestampMs, claims.timestampMs],
      [RECEIPT_CLAIM.nonce, claims.nonce],
      [RECEIPT_CLAIM.prevReceiptHash, claims.prevReceiptHash],
      [RECEIPT_CLAIM.outcome, claims.outcome],
    ]),
  );
}

export function claimsFromCbor(bytes: Uint8Array): SpendReceiptClaims {
  const map = asMap(decodeCbor(bytes));
  const text = (key: number): string => {
    const v = mapGet(map, key);
    if (typeof v !== "string") throw new Error("claim-tstr");
    return v;
  };
  const textOrNull = (key: number): string | null => {
    const v = mapGet(map, key);
    if (v === null) return null;
    if (typeof v !== "string") throw new Error("claim-tstr-or-null");
    return v;
  };
  const ts = mapGet(map, RECEIPT_CLAIM.timestampMs);
  const noMan = mapGet(map, RECEIPT_CLAIM.noManifest);
  const outcome = mapGet(map, RECEIPT_CLAIM.outcome);
  if (typeof ts !== "number" || typeof noMan !== "boolean") {
    throw new Error("claim-types");
  }
  if (!isUintClaim(ts)) {
    throw new Error("malformed-timestampMs");
  }
  if (outcome !== "settled" && outcome !== "aborted") {
    throw new Error("claim-outcome");
  }
  return {
    payer: text(RECEIPT_CLAIM.payer),
    payee: text(RECEIPT_CLAIM.payee),
    amount: text(RECEIPT_CLAIM.amount),
    currency: text(RECEIPT_CLAIM.currency),
    policyHash: text(RECEIPT_CLAIM.policyHash),
    manifestHash: textOrNull(RECEIPT_CLAIM.manifestHash),
    noManifest: noMan,
    x402PaymentRef: textOrNull(RECEIPT_CLAIM.x402PaymentRef),
    timestampMs: ts,
    nonce: text(RECEIPT_CLAIM.nonce),
    prevReceiptHash: textOrNull(RECEIPT_CLAIM.prevReceiptHash),
    outcome,
  };
}

function assertClaimConsistency(claims: SpendReceiptClaims): void {
  assertTextClaim(claims.payer, "payer");
  assertTextClaim(claims.payee, "payee");
  assertTextClaim(claims.currency, "currency");
  assertTextClaim(claims.nonce, "nonce");
  if (claims.x402PaymentRef !== null) {
    assertTextClaim(claims.x402PaymentRef, "x402PaymentRef");
  }
  if (claims.noManifest !== (claims.manifestHash === null)) {
    throw new Error("noManifest flag must match missing manifestHash");
  }
  if (claims.outcome !== "settled" && claims.outcome !== "aborted") {
    throw new Error("outcome must be settled or aborted");
  }
  if (claims.outcome === "settled" && claims.x402PaymentRef === null) {
    throw new Error("settled receipt requires rail ref");
  }
  if (!isValidAmount(claims.amount)) {
    throw new Error("amount grammar");
  }
  if (!isValidNonce(claims.nonce)) {
    throw new Error("nonce-too-short");
  }
  const policy = hashClaimRefusal("policyHash", claims.policyHash);
  if (policy) throw new Error(policy);
  const manifest = hashClaimRefusal("manifestHash", claims.manifestHash, true);
  if (manifest) throw new Error(manifest);
  const prev = hashClaimRefusal("prevReceiptHash", claims.prevReceiptHash, true);
  if (prev) throw new Error(prev);
}

/**
 * @deprecated The JSON encoding is outside the core profile (MUST-T4-1);
 * the profile's verifiers refuse it as receipt-not-cose.
 */
export function signReceiptJson(
  claims: SpendReceiptClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedReceipt;
export function signReceiptJson(claims: SpendReceiptClaims, signer: Signer): SignedReceipt;
export function signReceiptJson(
  claims: SpendReceiptClaims,
  key: string | Signer,
  publicKeyPem?: string,
): SignedReceipt {
  const signer = asSigner(key, publicKeyPem);
  assertClaimConsistency(claims);
  const payload = Buffer.from(canonical(claims), "utf8");
  const signature = Buffer.from(signer.sign(payload)).toString("base64");
  return { claims, signature, publicKeyPem: signer.publicKeyPem, encoding: "json" };
}

/** Why encoding this receipt's claims would refuse, or null when it would not. */
export function receiptEncodeRefusal(signed: SignedReceipt): string | null {
  return jcsEncodeRefusal(signed.claims);
}

/** Missing or null claims are unverifiable. Reading them must not throw. */
function presentedClaimsAreObject(claims: unknown): boolean {
  return claims !== null && typeof claims === "object";
}

/** Own data, one read. An accessor is absent, so a later check cannot see a different value. */
function ownPresented(signed: object, key: string): unknown {
  try {
    const desc = Object.getOwnPropertyDescriptor(signed, key);
    if (desc === undefined || desc.get !== undefined || !("value" in desc)) return undefined;
    return desc.value;
  } catch {
    return undefined;
  }
}

/**
 * @deprecated The JSON encoding is outside the core profile (MUST-T4-1);
 * the profile's verifiers refuse it as receipt-not-cose. Only the padded
 * base64 spelling of the signature verifies here: its receiptHash covers the
 * signature text, so a second spelling would be a second identity.
 */
export function verifyReceiptJson(signed: SignedReceipt, expectedIssuerKeyPem?: string): boolean {
  // The carried PEM is unsigned. A non-string value differs; it must not throw
  // before the signature question is asked. The pin and the PEM are each read once.
  if (signed === null || typeof signed !== "object") return false;
  const pin = expectedIssuerKeyPem === undefined ? undefined : String(expectedIssuerKeyPem);
  const publicKeyPem = ownPresented(signed, "publicKeyPem");
  const claims = ownPresented(signed, "claims");
  const sig = ownPresented(signed, "signature");
  if (typeof publicKeyPem !== "string") return false;
  if (pin !== undefined && !sameSpkiKey(publicKeyPem, pin)) return false;
  if (!presentedClaimsAreObject(claims)) return false;
  const presented = claims as SpendReceiptClaims;
  if (presented.noManifest !== (presented.manifestHash === null)) return false;
  if (typeof sig !== "string" || sig === "" || Buffer.from(sig, "base64").toString("base64") !== sig) return false;
  try {
    // Same reason the COSE sibling encodes inside its try: a claim set
    // carrying a value RFC 8785 cannot encode is unverifiable, and this
    // function's contract is to say so rather than to throw.
    const payload = Buffer.from(canonical(presented), "utf8");
    return verify(null, payload, publicKeyPem, Buffer.from(sig, "base64"));
  } catch {
    return false;
  }
}

/** Sign `payload`. Callers encode the claims once and pass those bytes. */
function signedCoseReceipt(claims: SpendReceiptClaims, payload: Uint8Array, signer: Signer): SignedReceipt {
  const cose = signCoseSign1(payload, signer, CTY_RECEIPT);
  const msg = decodeCoseSign1(cose);
  return {
    claims,
    signature: Buffer.from(msg.signature).toString("base64"),
    publicKeyPem: signer.publicKeyPem,
    encoding: "cose",
    coseHex: Buffer.from(cose).toString("hex"),
  };
}

function prepareReceipt(claims: SpendReceiptClaims, payload: Uint8Array, signer: Signer): SignedReceipt {
  assertClaimConsistency(claims);
  // Label -70009 is a CBOR uint; the deprecated JSON encoding has no such type.
  if (!isUintClaim(claims.timestampMs)) {
    throw new Error("malformed-timestampMs");
  }
  return signedCoseReceipt(claims, payload, signer);
}

export function signReceiptCose(
  claims: SpendReceiptClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedReceipt;
export function signReceiptCose(claims: SpendReceiptClaims, signer: Signer): SignedReceipt;
export function signReceiptCose(
  claims: SpendReceiptClaims,
  key: string | Signer,
  publicKeyPem?: string,
): SignedReceipt {
  const signer = asSigner(key, publicKeyPem);
  if (!isUintClaim(claims.timestampMs)) {
    throw new Error("malformed-timestampMs");
  }
  return prepareReceipt(claims, claimsToCbor(claims), signer);
}

export function verifyReceiptCose(signed: SignedReceipt, expectedIssuerKeyPem?: string): boolean {
  // The carried PEM is unsigned. A non-string value differs; it must not throw
  // before the signature question is asked. The pin and the PEM are each read once.
  if (signed === null || typeof signed !== "object") return false;
  const pin = expectedIssuerKeyPem === undefined ? undefined : String(expectedIssuerKeyPem);
  const publicKeyPem = ownPresented(signed, "publicKeyPem");
  const coseHex = ownPresented(signed, "coseHex");
  const claims = ownPresented(signed, "claims");
  if (typeof publicKeyPem !== "string") return false;
  if (pin !== undefined && !sameSpkiKey(publicKeyPem, pin)) return false;
  if (typeof coseHex !== "string" || coseHex.length === 0) return false;
  if (!presentedClaimsAreObject(claims)) return false;
  const presented = claims as SpendReceiptClaims;
  if (presented.noManifest !== (presented.manifestHash === null)) return false;
  try {
    const bytes = hexToBytes(coseHex);
    if (!verifyCoseSign1(bytes, publicKeyPem, CTY_RECEIPT)) return false;
    const msg = decodeCoseSign1(bytes);
    const decoded = claimsFromCbor(msg.payload);
    // The signer refuses a nonce under 16 UTF-8 bytes. The same shape is a
    // verification rule: a COSE object that already carries a short nonce
    // does not verify. Eight U+00E9 characters are 16 UTF-8 bytes and pass.
    return canonical(decoded) === canonical(presented) && isValidNonce(decoded.nonce);
  } catch {
    // Anything unreadable is unverified, which is fail-closed on its own.
    // A caller that wants to say why asks coseDecodeRefusalHex; see the note
    // on that function for why this no longer rethrows.
    return false;
  }
}

/**
 * The `"json"` encoding is deprecated: it is outside the core profile
 * (MUST-T4-1), and the profile's verifiers refuse it as receipt-not-cose.
 */
export function signReceipt(
  claims: SpendReceiptClaims,
  privateKeyPem: string,
  publicKeyPem: string,
  encoding?: ReceiptEncoding,
): SignedReceipt;
export function signReceipt(
  claims: SpendReceiptClaims,
  signer: Signer,
  encoding?: ReceiptEncoding,
): SignedReceipt;
export function signReceipt(
  claims: SpendReceiptClaims,
  key: string | Signer,
  publicKeyOrEncoding?: string,
  encoding: ReceiptEncoding = "cose",
): SignedReceipt {
  if (typeof key === "string") {
    return encoding === "json"
      ? signReceiptJson(claims, key, publicKeyOrEncoding as string)
      : signReceiptCose(claims, key, publicKeyOrEncoding as string);
  }
  const enc =
    publicKeyOrEncoding === "json" || publicKeyOrEncoding === "cose"
      ? publicKeyOrEncoding
      : "cose";
  return enc === "json" ? signReceiptJson(claims, key) : signReceiptCose(claims, key);
}

/** Adversary/test helper: signs claims that an issuer MUST reject. */
export function signReceiptUnchecked(
  claims: SpendReceiptClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedReceipt;
export function signReceiptUnchecked(claims: SpendReceiptClaims, signer: Signer): SignedReceipt;
export function signReceiptUnchecked(
  claims: SpendReceiptClaims,
  key: string | Signer,
  publicKeyPem?: string,
): SignedReceipt {
  const signer = asSigner(key, publicKeyPem);
  const payload = claimsToCbor(claims);
  const cose = signCoseSign1(payload, signer, CTY_RECEIPT);
  const msg = decodeCoseSign1(cose);
  return {
    claims,
    signature: Buffer.from(msg.signature).toString("base64"),
    publicKeyPem: signer.publicKeyPem,
    encoding: "cose",
    coseHex: Buffer.from(cose).toString("hex"),
  };
}

/**
 * Verifying against `signed.publicKeyPem` alone proves the receipt is internally
 * consistent: any key can sign any body, including its own. Pass the issuer key
 * the verifier holds out of band to ask the question that matters - whether this
 * issuer signed it. The parameter is optional so existing callers keep their
 * behaviour; an audit that omits it is told so in its report.
 */
export function verifyReceipt(signed: SignedReceipt, expectedIssuerKeyPem?: string): boolean {
  if (signed.encoding !== "cose") {
    return false;
  }
  return verifyReceiptCose(signed, expectedIssuerKeyPem);
}

/**
 * Whether the signature verifies under this pin, ignoring the carried PEM.
 * Attestation follows this question, not the unsigned `publicKeyPem` field.
 * `onVerified` is called once, after the answer is true, with the bytes that
 * verified and the claims decoded from them. It is not called when the answer
 * is false.
 */
export function verifyReceiptUnderPin(
  signed: SignedReceipt,
  pinPem: string,
  onVerified?: (bytes: Uint8Array, claims: SpendReceiptClaims) => void,
): boolean {
  if (signed === null || typeof signed !== "object") return false;
  const pin = String(pinPem);
  const encoding = ownPresented(signed, "encoding");
  const claims = ownPresented(signed, "claims");
  const coseHex = ownPresented(signed, "coseHex");
  if (encoding !== "cose") return false;
  if (!presentedClaimsAreObject(claims)) return false;
  const presented = claims as SpendReceiptClaims;
  if (presented.noManifest !== (presented.manifestHash === null)) return false;
  if (typeof coseHex !== "string" || coseHex.length === 0) return false;
  let bytes: Uint8Array;
  let decoded: SpendReceiptClaims;
  try {
    bytes = hexToBytes(coseHex);
    if (!verifyCoseSign1(bytes, pin, CTY_RECEIPT)) return false;
    const msg = decodeCoseSign1(bytes);
    decoded = claimsFromCbor(msg.payload);
    if (canonical(decoded) !== canonical(presented) || !isValidNonce(decoded.nonce)) return false;
  } catch {
    return false;
  }
  onVerified?.(bytes, decoded);
  return true;
}

function issuerCoseBytes(signed: SignedReceipt): Uint8Array {
  if (!signed.coseHex) {
    throw new Error("countersign-requires-cose");
  }
  return hexToBytes(signed.coseHex);
}

/**
 * `expectedIssuerKeyPem` is the issuer key the payee holds. Without it this
 * checks the receipt against the key it travels with, which is not the question
 * a payee answers by putting their name on it.
 */
export function counterSign(
  signed: SignedReceipt,
  payeePrivateKeyPem: string,
  payeePublicKeyPem: string,
  expectedIssuerKeyPem?: string,
  deliveredHash?: string | Uint8Array,
): SignedReceipt {
  if (!verifyReceipt(signed, expectedIssuerKeyPem)) {
    throw new Error("countersign-unsigned-receipt");
  }
  const entries: Array<[number, Uint8Array]> = [
    [COUNTERSIGN_CLAIM.receiptCose, issuerCoseBytes(signed)],
  ];
  if (deliveredHash !== undefined) {
    const bytes =
      typeof deliveredHash === "string"
        ? Buffer.from(deliveredHash, "hex")
        : Buffer.from(deliveredHash);
    if (typeof deliveredHash === "string") {
      const refused = hashClaimRefusal("deliveredHash", deliveredHash);
      if (refused) throw new Error(refused);
    } else if (bytes.length !== 32) {
      throw new Error("malformed-delivered-hash");
    }
    entries.push([COUNTERSIGN_CLAIM.deliveredHash, new Uint8Array(bytes)]);
  }
  const payload = encodeCbor(cborMap(entries));
  const cose = signCoseSign1(payload, payeePrivateKeyPem, CTY_COUNTERSIGN);
  return {
    ...signed,
    counterCoseHex: Buffer.from(cose).toString("hex"),
    payeePublicKeyPem,
  };
}

/**
 * The payload `counterSign` signs, for `counterSignHybrid`: the receipt's
 * classic COSE octets, and the delivered hash when given. `counterSign` keeps
 * its 0.23.0 body; a test holds the two classic halves byte-equal.
 */
function countersignPayload(receiptCose: Uint8Array, deliveredHash: string | Uint8Array | undefined): Uint8Array {
  const entries: Array<[number, Uint8Array]> = [[COUNTERSIGN_CLAIM.receiptCose, receiptCose]];
  if (deliveredHash !== undefined) {
    const bytes =
      typeof deliveredHash === "string"
        ? Buffer.from(deliveredHash, "hex")
        : Buffer.from(deliveredHash);
    if (typeof deliveredHash === "string") {
      const refused = hashClaimRefusal("deliveredHash", deliveredHash);
      if (refused) throw new Error(refused);
    } else if (bytes.length !== 32) {
      throw new Error("malformed-delivered-hash");
    }
    entries.push([COUNTERSIGN_CLAIM.deliveredHash, new Uint8Array(bytes)]);
  }
  return encodeCbor(cborMap(entries));
}

/** Hex SHA-256 of `-70402` when the countersignature carries it; otherwise null. */
export function countersignDeliveredHashHex(signed: SignedReceipt): string | null {
  if (!signed.counterCoseHex) {
    return null;
  }
  try {
    const msg = decodeCoseSign1(hexToBytes(signed.counterCoseHex));
    const map = asMap(decodeCbor(msg.payload));
    const raw = mapGet(map, COUNTERSIGN_CLAIM.deliveredHash);
    if (!(raw instanceof Uint8Array)) {
      return null;
    }
    const hex = Buffer.from(raw).toString("hex");
    return isValidHashText(hex) ? hex : null;
  } catch {
    return null;
  }
}

export function verifyCounterSignature(signed: SignedReceipt, payeePublicKeyPem?: string): boolean {
  // A countersignature approves the receipt it covers, and a receipt outside
  // COSE does not verify under the profile (MUST-T4-1).
  if (signed.encoding !== "cose" || !signed.counterCoseHex) {
    return false;
  }
  const key = payeePublicKeyPem ?? signed.payeePublicKeyPem;
  if (!key || !signed.coseHex) {
    return false;
  }
  try {
    const bytes = hexToBytes(signed.counterCoseHex);
    if (!verifyCoseSign1(bytes, key, CTY_COUNTERSIGN)) {
      return false;
    }
    const msg = decodeCoseSign1(bytes);
    const map = asMap(decodeCbor(msg.payload));
    const bound = mapGet(map, COUNTERSIGN_CLAIM.receiptCose);
    if (!(bound instanceof Uint8Array)) {
      return false;
    }
    const issuer = issuerCoseBytes(signed);
    if (bound.length !== issuer.length) {
      return false;
    }
    let d = 0;
    for (let i = 0; i < bound.length; i += 1) {
      d |= bound[i] ^ issuer[i];
    }
    return d === 0;
  } catch {
    return false;
  }
}

/** The members of a presented receipt that `verifyHybridCounterSignature` reads, each once. */
const COUNTERSIGNED_FORM: HybridSiblingForm = {
  members: ["encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"],
  classicMember: "counterCoseHex",
  pqMember: "counterPqCoseHex",
  policyMember: "payeePolicy",
  boundedMembers: ["coseHex"],
};

/**
 * The payee's hybrid countersignature. The classic half is the 0.23.0
 * countersignature `counterSign` makes, over the receipt's classic COSE
 * octets, so every 0.23.0 reader keeps its result. Beside it,
 * `counterPqCoseHex` is an ML-DSA-87 COSE_Sign1 over the classic
 * countersignature octets. Both halves carry
 * `application/cedulon-countersign+cbor`. For a `HybridReceipt`, countersign
 * its `receipt` and keep the wrapper:
 * `{ ...hybrid, receipt: counterSignHybrid(hybrid.receipt, ...) }`.
 * Returned only after both halves verify under the signers' public keys.
 * A failure throws a named error and returns nothing.
 */
export function counterSignHybrid(
  signed: SignedReceipt,
  payeeSigner: Signer,
  payeePqSigner: PqSigner,
  expectedIssuerKeyPem?: string,
  deliveredHash?: string | Uint8Array,
): SignedReceipt & { counterCoseHex: string; payeePublicKeyPem: string; counterPqCoseHex: string } {
  if (!verifyReceipt(signed, expectedIssuerKeyPem)) {
    throw new Error("countersign-unsigned-receipt");
  }
  const receiptCose = issuerCoseBytes(signed);
  const payload = countersignPayload(receiptCose, deliveredHash);
  assertHybridPayloadBound(payload);
  const classic = signCoseSign1(payload, payeeSigner, CTY_COUNTERSIGN);
  const pq = signPqCoseSign1(classic, payeePqSigner, CTY_COUNTERSIGN);
  const counterCoseHex = Buffer.from(classic).toString("hex");
  const counterPqCoseHex = Buffer.from(pq).toString("hex");
  const pin = { ed25519Spki: payeeSigner.publicKeyPem, mlDsa87Spki: payeePqSigner.publicKeyPem };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "signing-self-check",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) {
    throw new Error(created.code);
  }
  // The signers are checked on what they produced, not on the caller's other members.
  const produced = {
    encoding: "cose",
    coseHex: Buffer.from(receiptCose).toString("hex"),
    counterCoseHex,
    counterPqCoseHex,
  };
  if (!verifyHybridCounterSignature(produced, created.policy).ok) {
    throw new Error("pq-signer-failed");
  }
  return { ...signed, counterCoseHex, payeePublicKeyPem: payeeSigner.publicKeyPem, counterPqCoseHex };
}

/**
 * Verifies the payee's hybrid countersignature on `signed`, the receipt that
 * carries `counterCoseHex`; for a `HybridCounterSignedReceipt` that is its
 * `receipt`. The issuer's signature is not verified here.
 *
 * The pair is the caller's `payeePolicy`, `receipt` role. The 0.23.0 member
 * `payeePublicKeyPem` does not decide. Trust carried on the receipt is
 * refused by name as `pq-suite-mismatch` / `wrapper-members`: an own member
 * `policy`, `payeePolicy`, `receiptPairs`, `checkpointPairs`, `ed25519Spki`,
 * or `mlDsa87Spki`, or a `HybridPolicy` under any name. A receipt without `counterPqCoseHex` is the 0.23.0 classic form and is
 * `pq-signature-missing` / `legacy-object`; the member as the empty string is
 * `pq-signature-missing` / `pq-absent`. Both halves must verify under one
 * pinned pair, and the classic half must then be the 0.23.0 countersignature
 * of this receipt under that pair's Ed25519 key, or the result is
 * `classic-signature-bad` / `classic-record`. Each member is read once as
 * own data; no getter is called. Returns a result and does not throw.
 */
export function verifyHybridCounterSignature(signed: unknown, payeePolicy: HybridPolicy): HybridVerifyResult {
  try {
    const opened = openHybridSibling(signed, COUNTERSIGNED_FORM, payeePolicy, CTY_COUNTERSIGN);
    if (!opened.ok) return opened;
    if (!verifyCounterSignature(opened.members as SignedReceipt, opened.classicPem)) {
      return { ok: false, code: "classic-signature-bad", detail: "classic-record" };
    }
    return { ok: true };
  } catch {
    return { ok: false, code: "pq-signature-bad", detail: "pq-verify" };
  }
}

/**
 * SHA-256 of the receipt's COSE octets, the receiptHash the core profile
 * defines. For a receipt in the deprecated JSON encoding it returns the legacy
 * hash of `{ claims, signature }` in the canonical encoding, which is outside
 * the profile: no verifier of the profile accepts that receipt (MUST-T4-1),
 * so the value only links legacy JSON chains to each other.
 */
export function receiptHash(signed: SignedReceipt): string {
  if (signed.encoding === "cose" && signed.coseHex) {
    return coseReceiptHashHex(signed.coseHex);
  }
  return sha256Hex(canonical({ claims: signed.claims, signature: signed.signature }));
}

/**
 * The receiptHash of a receipt given as its COSE octets in hex, the COSE branch
 * of `receiptHash`. Not exported from the package entry.
 */
function coseReceiptHashHex(coseHex: string): string {
  const bytes = hexToBytes(coseHex);
  // A blinded presentation hashes to the issued SD-CWT. A classic receipt
  // hashes its own bytes; blindedIssuedOctets returns null for that profile.
  const issued = blindedIssuedOctets(bytes);
  return sha256Hex(Buffer.from(issued ?? bytes));
}

export type HybridBlindedStructuredResult =
  | {
      ok: true;
      /** The verified claims, each with its claim key and whether it was disclosed or clear. */
      claims: readonly HybridBlindedClaim[];
      /** The hideable claims neither disclosed nor clear, as the presentation reader built them. */
      gaps: ReadonlySet<string>;
      /** The Ed25519 and ML-DSA-87 keys that verified the envelope, as the policy holds them. */
      pair: HybridVerifiedPair;
      /** The receiptHash a disclosure record lists for this receipt: SHA-256 of the issued SD-CWT octets. */
      receiptHash: string;
    }
  | HybridBlindedStructuredFailure;

/**
 * `verifyHybridBlindedReceipt` with `aud` (the presentation path), returning
 * what it verified instead of `{ ok: true }`: the claims as a list, the gaps,
 * the pair that verified and the receipt hash, all from the one copy it
 * verified. A refusal has the code and detail `verifyHybridBlindedReceipt`
 * returns for the same input, and a `cause`: the envelope's code, the
 * presentation reader's code, or the detail of a check of the hybrid blinded
 * verifier itself.
 */
export function verifyHybridBlindedReceiptStructured(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string,
): HybridBlindedStructuredResult {
  const verified = verifyHybridBlindedPresentation(evidence, policy, aud);
  if (!verified.ok) return verified;
  return {
    ok: true,
    claims: verified.claims,
    gaps: verified.gaps,
    pair: verified.pair,
    receiptHash: coseReceiptHashHex(verified.coseHex),
  };
}

export function publicAnchorEncoding(
  signed: SignedReceipt,
  mode: PrivacyMode,
): Record<string, unknown> {
  if (mode === "public-hash") {
    return {
      policyHash: signed.claims.policyHash,
      manifestHash: signed.claims.manifestHash,
      receiptHash: receiptHash(signed),
      timestampMs: signed.claims.timestampMs,
    };
  }
  return { claims: signed.claims };
}

export function assertNoPiiFields(obj: Record<string, unknown>): void {
  const banned = ["pan", "governmentId", "streetAddress"];
  for (const key of Object.keys(obj)) {
    if (banned.includes(key)) {
      throw new Error("pii-field");
    }
  }
}

export type ScittAnchorStub = {
  statementHash: string;
  anchored: false;
  note: "stub-no-transparency-service";
};

export function scittAnchorStub(signed: SignedReceipt): ScittAnchorStub {
  return {
    statementHash: receiptHash(signed),
    anchored: false,
    note: "stub-no-transparency-service",
  };
}

export type DisputeEvidenceBundle = {
  kind: "dispute-evidence";
  manifestCanonical: string;
  receiptCanonical: string;
  deliveryHash: string;
  acceptanceCriteriaHash: string;
  matchesAcceptance: boolean;
};

export function makeDisputeBundle(input: {
  manifestCanonical: string;
  receiptCanonical: string;
  deliveryBytes: Buffer;
  acceptanceCriteriaHash: string;
}): DisputeEvidenceBundle {
  const deliveryHash = sha256Hex(input.deliveryBytes);
  return {
    kind: "dispute-evidence",
    manifestCanonical: input.manifestCanonical,
    receiptCanonical: input.receiptCanonical,
    deliveryHash,
    acceptanceCriteriaHash: input.acceptanceCriteriaHash,
    matchesAcceptance: deliveryHash === input.acceptanceCriteriaHash,
  };
}

export type { HybridVerifyResult } from "@cedulon/cose";

/** Classic receipt plus the ML-DSA-87 COSE_Sign1 that binds its bytes. */
export type HybridReceipt = {
  hybrid: 1;
  receipt: SignedReceipt;
  pqCoseHex: string;
};

/**
 * Sign the classic receipt, then the PQ half over those exact bytes.
 * Returned only after both halves verify under the signers' public keys.
 * A failure throws a named error and publishes nothing.
 */
export function signHybridReceipt(
  claims: SpendReceiptClaims,
  classicSigner: Signer,
  pqSigner: PqSigner,
): HybridReceipt {
  const payload = claimsToCbor(claims);
  assertHybridPayloadBound(payload);
  const receipt = prepareReceipt(claims, payload, classicSigner);
  if (!receipt.coseHex) {
    throw new Error("pq-suite-mismatch");
  }
  const pq = signPqCoseSign1(hexToBytes(receipt.coseHex), pqSigner, CTY_RECEIPT);
  const hybrid: HybridReceipt = {
    hybrid: 1,
    receipt,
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
  const verified = verifyHybridReceipt(hybrid, created.policy);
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
 */
export function verifyHybridReceipt(evidence: unknown, policy: HybridPolicy): HybridVerifyResult {
  return verifyHybridEnvelope(evidence, policy, "receipt", CTY_RECEIPT, (payload, nested) =>
    receiptClaimsOk(payload, nested),
  );
}

function receiptClaimsOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  if (nested.encoding !== "cose") {
    return { ok: false, code: "pq-suite-mismatch", detail: "receipt-encoding" };
  }
  const claims = nested.claims;
  if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  const presented = claims as SpendReceiptClaims;
  if (presented.noManifest !== (presented.manifestHash === null)) {
    return { ok: false, code: "pq-suite-mismatch", detail: "no-manifest" };
  }
  const policyHash = hashClaimRefusal("policyHash", presented.policyHash);
  if (policyHash) {
    return { ok: false, code: "pq-suite-mismatch", detail: policyHash };
  }
  const manifest = hashClaimRefusal("manifestHash", presented.manifestHash, true);
  if (manifest) {
    return { ok: false, code: "pq-suite-mismatch", detail: manifest };
  }
  const prev = hashClaimRefusal("prevReceiptHash", presented.prevReceiptHash, true);
  if (prev) {
    return { ok: false, code: "pq-suite-mismatch", detail: prev };
  }
  try {
    const decoded = claimsFromCbor(payload);
    if (canonical(decoded) !== canonical(presented)) {
      return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    }
    if (!isValidNonce(decoded.nonce)) {
      return { ok: false, code: "pq-suite-mismatch", detail: "nonce-too-short" };
    }
  } catch {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  return null;
}

export function verifyDisputeBundle(bundle: DisputeEvidenceBundle): boolean {
  return (
    bundle.kind === "dispute-evidence" &&
    bundle.matchesAcceptance ===
      (bundle.deliveryHash === bundle.acceptanceCriteriaHash) &&
    bundle.manifestCanonical.length > 0 &&
    bundle.receiptCanonical.length > 0
  );
}

export {
  presentBlindedReceipt,
  presentHybridBlindedReceipt,
  sdCwtRedactedClaimHash,
  signBlindedReceipt,
  signHybridBlindedReceipt,
  signHybridHolderBlindedReceipt,
  verifyBlindedReceipt,
  verifyHybridBlindedReceipt,
  verifyHybridHolderPresentation,
  type BlindedReceipt,
  type BlindedSignOptions,
  type BlindedSpendClaims,
  type BlindedVerifiedClaims,
  type BlindedVerifyResult,
  type HybridBlindedClaim,
  type HybridBlindedPresentation,
  type HybridBlindedStructuredFailure,
} from "./blinded.ts";
export {
  DISPUTE_CHECK_CLAIMS,
  claimsReadByChecks,
  disclosureRecordHash,
  disputeOpeningHash,
  keyThumbprint,
  signDisclosureRecord,
  signDisclosureRecordUnchecked,
  signDisputeOpening,
  signDisputeOpeningUnchecked,
  signHybridDisputeOpening,
  signHybridRecipientRetention,
  signRecipientRetention,
  verifyDisclosureRecord,
  verifyDisclosureRecordWithHybridOpening,
  verifyDisclosureRecordWithPair,
  verifyDisputeOpening,
  verifyHybridDisputeOpening,
  verifyHybridRecipientRetention,
  verifyRecipientRetention,
  verifyRecipientRetentionBound,
  type DisclosureBinding,
  type DisclosureClaims,
  type DisclosurePairResult,
  type DisclosureRecord,
  type DisclosureVerifyResult,
  type DisputeOpening,
  type DisputeOpeningClaims,
  type DisputeRoots,
  type HybridDisputeOpening,
  type HybridDisputeRoots,
  type HybridOpeningVerifyResult,
  type HybridRecipientRetention,
  type HybridRetentionVerifyResult,
  type OpeningVerifyResult,
  type RetentionClaims,
  type RetentionVerifyResult,
  type RecipientRetention,
} from "./dispute.ts";
export {
  ERASURE_BASES,
  erasureRecordHash,
  signErasureRecord,
  signErasureRecordUnchecked,
  verifyErasureRecord,
  type ErasureBasis,
  type ErasureClaimRow,
  type ErasureClaims,
  type ErasureRecord,
  type ErasureVerifyResult,
} from "./erasure.ts";
