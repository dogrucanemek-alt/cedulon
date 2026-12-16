import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { asSigner, type Signer } from "./signer.ts";
import {
  CBOR_MAX_STRING,
  asArray,
  asMap,
  cborMap,
  decodeCbor,
  decodeCborWithStringBound,
  encodeCbor,
  hexToBytes,
  isCborMap,
  mapGet,
  namedDecodeRefusal,
  type CborMap,
} from "./cbor.ts";

/** RFC 9052 EdDSA. Deprecated for this profile; use Ed25519 (-19). */
export const COSE_ALG_EDDSA = -8;
/** Ed25519, RFC 9864. */
export const COSE_ALG_ED25519 = -19;
/** COSE header label alg. */
export const COSE_HDR_ALG = 1;
/** COSE header label content type. */
export const COSE_HDR_CONTENT_TYPE = 3;
/** COSE header label kid. */
export const COSE_HDR_KID = 4;

export const CTY_RECEIPT = "application/cedulon-receipt+cbor";
/**
 * Blinded spend receipt. The structured suffix is `+sd-cwt`
 * (draft-ietf-spice-sd-cwt-09 §4 and §5.6). This profile's COSE is untagged,
 * so the existing pq-hybrid wrapper can read the issued bytes.
 */
export const CTY_BLINDED_RECEIPT = "application/cedulon-receipt+sd-cwt";
/** Key binding token. `typ` 294 is set as well (draft §8.1). */
export const CTY_KBT = "application/kb+cwt";
/** COSE header label kcwt (draft-ietf-spice-sd-cwt-09 §8.1). */
export const COSE_HDR_KCWT = 13;
/** COSE header label typ (RFC 9596). */
export const COSE_HDR_TYP = 16;
/** Unprotected header label sd_claims (draft §3.2). */
export const COSE_HDR_SD_CLAIMS = 17;
/** Protected header label sd_alg (draft §6). */
export const COSE_HDR_SD_ALG = 170;
/** SD-CWT type (draft §4). */
export const SD_CWT_TYP = 293;
/** Key binding token type (draft §8.1). */
export const KBT_TYP = 294;
/** SHA-256, the COSE hash algorithm identifier used as sd_alg (draft §6). */
export const SD_ALG_SHA256 = -16;
export const CTY_CHECKPOINT = "application/cedulon-checkpoint+cbor";
export const CTY_MANIFEST = "application/cedulon-manifest+cbor";
export const CTY_INCLUSION = "application/cedulon-inclusion+cbor";
export const CTY_DECISION = "application/cedulon-decision+cbor";
/** Decision Record, not the token. Token keeps CTY_DECISION. */
export const CTY_DECISION_RECORD = "application/cedulon-decision-record+cbor";
export const CTY_COUNTERSIGN = "application/cedulon-countersign+cbor";
/** Dispute opening. Not an IANA `+cbor` registration; the posted drafts are unchanged. */
export const CTY_DISPUTE_OPENING = "application/cedulon-dispute-opening";
/** Disclosure record carried in the pq-hybrid receipt slot. */
export const CTY_DISCLOSURE_RECORD = "application/cedulon-disclosure-record";
/** Erasure record carried in the pq-hybrid receipt slot. Not an IANA `+cbor` registration. */
export const CTY_ERASURE_RECORD = "application/cedulon-erasure-record";
/** Recipient retention statement. */
export const CTY_RECIPIENT_RETENTION = "application/cedulon-recipient-retention";
/**
 * Content type of the ML-DSA-87 half of a hybrid rail extract. The classic
 * half stays a raw Ed25519 signature over the RFC 8785 body and has none.
 */
export const CTY_RAIL_EXTRACT = "application/cedulon-rail-extract+json";
/** Content type of the ML-DSA-87 half of a hybrid effect extract. */
export const CTY_EFFECT_EXTRACT = "application/cedulon-effect-extract+json";

export type CoseSign1 = {
  protectedHeader: Uint8Array;
  unprotected: Record<string, never>;
  payload: Uint8Array;
  signature: Uint8Array;
};

export type ProtectedHeader = {
  alg: number;
  kid: Uint8Array;
  contentType: string;
};

export function kidFromPublicKeyPem(publicKeyPem: string): Uint8Array {
  // The same DER toSpkiDer accepts, including a bare base64 SPKI. createPublicKey
  // on the raw string only speaks PEM, so a pin written as base64 used to die
  // here after the signature check had already decided the key was readable.
  const der = toSpkiDer(publicKeyPem);
  if (der === null) {
    createPublicKey(publicKeyPem);
    throw new Error("cose-key-type");
  }
  return new Uint8Array(createHash("sha256").update(der).digest().subarray(0, 8));
}

/**
 * The same key can be written as PEM or as bare base64 SPKI, and PEM itself
 * tolerates different line widths. Comparing the DER bytes asks whether two
 * spellings name the same key; comparing the text asks whether they were typed
 * the same way. Returns null when the input is not a public key at all, which a
 * caller has to tell apart from a key that simply does not match.
 */
export function toSpkiDer(key: string): Buffer | null {
  const trimmed = key.trim();
  const attempt = trimmed.includes("-----BEGIN")
    ? { key: trimmed, format: "pem" as const }
    : {
        key: Buffer.from(trimmed.replace(/\s+/g, ""), "base64"),
        format: "der" as const,
        type: "spki" as const,
      };
  try {
    return createPublicKey(attempt as Parameters<typeof createPublicKey>[0]).export({
      type: "spki",
      format: "der",
    });
  } catch {
    return null;
  }
}

/** True only when both spellings resolve to the same public key. */
export function sameSpkiKey(a: string, b: string): boolean {
  const left = toSpkiDer(a);
  const right = toSpkiDer(b);
  return left !== null && right !== null && left.equals(right);
}

export function publicKeyPemFromPrivate(privateKeyPem: string): string {
  return createPublicKey(createPrivateKey(privateKeyPem))
    .export({ type: "spki", format: "pem" })
    .toString();
}

export function encodeProtectedHeader(header: ProtectedHeader): Uint8Array {
  return encodeCbor(
    cborMap([
      [COSE_HDR_ALG, header.alg],
      [COSE_HDR_CONTENT_TYPE, header.contentType],
      [COSE_HDR_KID, header.kid],
    ]),
  );
}

export function decodeProtectedHeader(bytes: Uint8Array): ProtectedHeader {
  const map = decodeCbor(bytes);
  // Not a map at all is the same refusal as a map missing a label.
  if (!isCborMap(map)) {
    throw new Error("cose-protected-header");
  }
  // Label 2 is crit (RFC 9052). The profile understands alg, content type,
  // and kid. A crit array that lists only those, and only labels that are
  // present, is accepted. RFC 9052 Section 3.1 requires at least one element
  // when crit is present. An empty, unknown, repeated, or absent critical
  // label is refused. 0.18.0 refused the label itself, including crit: [3].
  const crit = mapGet(map, 2);
  if (crit !== undefined) {
    if (!Array.isArray(crit) || crit.length === 0) {
      throw new Error("cose-protected-header");
    }
    const understood = new Set<number>([COSE_HDR_ALG, COSE_HDR_CONTENT_TYPE, COSE_HDR_KID]);
    const seen = new Set<number>();
    for (const label of crit) {
      if (typeof label !== "number" || !Number.isSafeInteger(label) || !understood.has(label) || seen.has(label)) {
        throw new Error("cose-protected-header");
      }
      seen.add(label);
      if (mapGet(map, label) === undefined) {
        throw new Error("cose-protected-header");
      }
    }
  }
  const alg = mapGet(map, COSE_HDR_ALG);
  const contentType = mapGet(map, COSE_HDR_CONTENT_TYPE);
  const kid = mapGet(map, COSE_HDR_KID);
  if (typeof alg !== "number" || typeof contentType !== "string" || !(kid instanceof Uint8Array)) {
    throw new Error("cose-protected-header");
  }
  return { alg, contentType, kid };
}

export function sigStructure(protectedHeader: Uint8Array, payload: Uint8Array): Uint8Array {
  return encodeCbor(["Signature1", protectedHeader, new Uint8Array(0), payload]);
}

export function signCoseSign1(
  payload: Uint8Array,
  key: string | Signer,
  contentType: string,
): Uint8Array {
  const signer =
    typeof key === "string" ? asSigner(key, publicKeyPemFromPrivate(key)) : key;
  // The header written below always says Ed25519. crypto.sign follows the
  // key's own type, so an Ed448 PEM or Signer would sign under a header
  // that claims -19.
  if (createPublicKey(signer.publicKeyPem).asymmetricKeyType !== "ed25519") {
    throw new Error("cose-key-type");
  }
  const protectedHeader = encodeProtectedHeader({
    alg: COSE_ALG_ED25519,
    kid: kidFromPublicKeyPem(signer.publicKeyPem),
    contentType,
  });
  const toBeSigned = sigStructure(protectedHeader, payload);
  const signature = signer.sign(toBeSigned);
  return encodeCoseSign1({
    protectedHeader,
    unprotected: {},
    payload,
    signature: new Uint8Array(signature),
  });
}

export function encodeCoseSign1(msg: CoseSign1): Uint8Array {
  return encodeCbor([
    msg.protectedHeader,
    cborMap([]),
    msg.payload,
    msg.signature,
  ]);
}

export function decodeCoseSign1(bytes: Uint8Array): CoseSign1 {
  return decodeCoseSign1WithSignatureBound(bytes, CBOR_MAX_STRING);
}

/**
 * `decodeCoseSign1` whose signature may be up to `maxSignature` octets. The
 * protected header and the payload keep the bound of every other string, so
 * only the signature is longer. With `CBOR_MAX_STRING` this is
 * `decodeCoseSign1`.
 */
export function decodeCoseSign1WithSignatureBound(bytes: Uint8Array, maxSignature: number): CoseSign1 {
  const arr = asArray(decodeCborWithStringBound(bytes, Math.max(maxSignature, CBOR_MAX_STRING)));
  if (arr.length !== 4) {
    throw new Error("cose-sign1-length");
  }
  if (!(arr[0] instanceof Uint8Array) || !(arr[2] instanceof Uint8Array) || !(arr[3] instanceof Uint8Array)) {
    throw new Error("cose-sign1-types");
  }
  // The profile's unprotected header MUST be empty. Anything else is refused
  // by name rather than discarded: the transport octets are what the
  // profile hashes, and a decoder that read past a stuffed map would verify
  // a signature over one identity while the hash named another.
  if (!isCborMap(arr[1]) || arr[1].$map.length !== 0) {
    throw new Error("cose-sign1-unprotected");
  }
  if (arr[0].length > CBOR_MAX_STRING || arr[2].length > CBOR_MAX_STRING) {
    throw new Error("cbor-too-large");
  }
  return {
    protectedHeader: arr[0],
    unprotected: {},
    payload: arr[2],
    signature: arr[3],
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let d = 0;
  for (let i = 0; i < a.length; i += 1) {
    d |= a[i] ^ b[i];
  }
  return d === 0;
}

export function verifyCoseSign1(
  bytes: Uint8Array,
  publicKeyPem: string,
  expectedContentType?: string,
): boolean {
  try {
    const msg = decodeCoseSign1(bytes);
    const header = decodeProtectedHeader(msg.protectedHeader);
    if (header.alg !== COSE_ALG_ED25519) {
      return false;
    }
    // PEM and bare base64 SPKI are one key. crypto.verify follows the key,
    // not the header: an Ed448 key would accept an Ed448 signature on a
    // message whose alg label says -19, and a base64 spelling that toSpkiDer
    // can read is still a key createPublicKey(string) would reject as PEM.
    const der = toSpkiDer(publicKeyPem);
    if (der === null) {
      return false;
    }
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "ed25519") {
      return false;
    }
    if (!bytesEqual(header.kid, kidFromPublicKeyPem(publicKeyPem))) {
      return false;
    }
    // "" is a content type the caller asked to compare. Skipping an empty
    // string would verify a receipt against a type that was not asked for.
    if (expectedContentType !== undefined && header.contentType !== expectedContentType) {
      return false;
    }
    const toBeSigned = sigStructure(msg.protectedHeader, msg.payload);
    return verify(null, Buffer.from(toBeSigned), key, Buffer.from(msg.signature));
  } catch {
    return false;
  }
}

/**
 * Why a set of COSE bytes could not be read, when the answer is a bound this
 * profile names rather than a signature verdict (MUST-T4-18, MUST-T4-19).
 * Returns null when the bytes decode - a false from verifyCoseSign1 then means
 * what it says, that the signature did not verify.
 *
 * This is a separate question on purpose. An earlier repair made
 * verifyCoseSign1 rethrow the named refusals so a caller could report them,
 * which put every caller one forgotten try/catch away from turning a refused
 * input into an uncaught exception - the crash MUST-T4-19 forbids, moved one
 * level up. Four callers were wrapped, five were missed, and a 65KB checkpoint
 * took a whole audit down. Verification now answers false for anything it
 * cannot read, which is fail-closed on its own, and a caller that wants to name
 * the reason asks for it here. Forgetting to ask costs a less specific message;
 * it cannot cost a crash.
 */
export function coseDecodeRefusal(bytes: Uint8Array): string | null {
  try {
    const msg = decodeCoseSign1(bytes);
    decodeProtectedHeader(msg.protectedHeader);
    // The payload is a CBOR map in every object this profile defines; a bound
    // hit while reading it is the same class of refusal as one hit above it.
    asMap(decodeCbor(msg.payload));
    return null;
  } catch (err) {
    return namedDecodeRefusal(err);
  }
}

/** The same question for the hex encoding these objects travel as. */
export function coseDecodeRefusalHex(coseHex: string | undefined | null): string | null {
  if (!coseHex) {
    return null;
  }
  try {
    return coseDecodeRefusal(hexToBytes(coseHex));
  } catch (err) {
    // Hex that is not this profile's spelling is refused by name too.
    return namedDecodeRefusal(err);
  }
}

export { bytesToHex as coseToHex, hexToBytes as coseFromHex } from "./cbor.ts";

/** RFC 8032 Ed25519 secret #1 — fixture only, never a production key. */
export const FIXTURE_ED25519_SEED_HEX =
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

export function fixtureEd25519Pems(): { publicKeyPem: string; privateKeyPem: string } {
  const seed = Buffer.from(FIXTURE_ED25519_SEED_HEX, "hex");
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey);
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export type CoseSign1Loose = {
  protectedHeader: Uint8Array;
  unprotected: CborMap;
  payload: Uint8Array;
  signature: Uint8Array;
};

/**
 * COSE_Sign1 whose unprotected header may be non-empty. The classic decoder
 * still refuses that header: a blinded presentation carries disclosures there,
 * and the issued bytes used as the receipt identity do not.
 */
export function decodeCoseSign1AllowingUnprotected(bytes: Uint8Array): CoseSign1Loose {
  const arr = asArray(decodeCbor(bytes));
  if (arr.length !== 4) {
    throw new Error("cose-sign1-length");
  }
  if (!(arr[0] instanceof Uint8Array) || !(arr[2] instanceof Uint8Array) || !(arr[3] instanceof Uint8Array)) {
    throw new Error("cose-sign1-types");
  }
  if (!isCborMap(arr[1])) {
    throw new Error("cose-sign1-unprotected");
  }
  return {
    protectedHeader: arr[0],
    unprotected: arr[1],
    payload: arr[2],
    signature: arr[3],
  };
}

/** Sign a payload under a protected header this caller built. Unprotected is not signed. */
export function signCoseSign1WithHeader(
  payload: Uint8Array,
  signer: Signer,
  protectedHeader: Uint8Array,
  unprotected: CborMap = cborMap([]),
): Uint8Array {
  if (createPublicKey(signer.publicKeyPem).asymmetricKeyType !== "ed25519") {
    throw new Error("cose-key-type");
  }
  const signature = signer.sign(sigStructure(protectedHeader, payload));
  return encodeCbor([protectedHeader, unprotected, payload, new Uint8Array(signature)]);
}
