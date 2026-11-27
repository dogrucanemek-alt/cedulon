import { createHash, generateKeyPairSync } from "node:crypto";
import {
  CTY_MANIFEST,
  asMap,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  mapGet,
  signCoseSign1,
  verifyCoseSign1,
} from "@cedulon/cose";
import { canonical, hashClaimRefusal, isUintClaim, isValidAmountText } from "@cedulon/core";

/** CWT private-use labels for Trade Manifest claims. */
export const MANIFEST_CLAIM = {
  description: -70201,
  amount: -70202,
  currency: -70203,
  acceptanceCriteriaHash: -70204,
  cancelCondition: -70205,
  expiresAtMs: -70206,
  ap2MandateHash: -70207,
  payee: -70208,
} as const;

export type TradeManifestBody = {
  description: string;
  amount: string;
  currency: string;
  acceptanceCriteriaHash: string;
  cancelCondition: string;
  expiresAtMs: number;
  ap2MandateHash?: string | null;
  /** When present, the receipt payee is compared as exact octets (MUST-T8-9). */
  payee?: string;
};

export type SignedManifest = {
  body: TradeManifestBody;
  signature: string;
  publicKeyPem: string;
  encoding: "cose";
  coseHex: string;
};

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function generateManifestKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function manifestToCbor(body: TradeManifestBody): Uint8Array {
  const entries: Array<[number, string | number | null]> = [
    [MANIFEST_CLAIM.description, body.description],
    [MANIFEST_CLAIM.amount, body.amount],
    [MANIFEST_CLAIM.currency, body.currency],
    [MANIFEST_CLAIM.acceptanceCriteriaHash, body.acceptanceCriteriaHash],
    [MANIFEST_CLAIM.cancelCondition, body.cancelCondition],
    [MANIFEST_CLAIM.expiresAtMs, body.expiresAtMs],
    [MANIFEST_CLAIM.ap2MandateHash, body.ap2MandateHash ?? null],
  ];
  if (typeof body.payee === "string") {
    entries.push([MANIFEST_CLAIM.payee, body.payee]);
  }
  return encodeCbor(cborMap(entries));
}

export function manifestFromCbor(bytes: Uint8Array): TradeManifestBody {
  const map = asMap(decodeCbor(bytes));
  const text = (key: number): string => {
    const v = mapGet(map, key);
    if (typeof v !== "string") throw new Error("manifest-tstr");
    return v;
  };
  const textOrNull = (key: number): string | null => {
    const v = mapGet(map, key);
    if (v === null) return null;
    if (typeof v !== "string") throw new Error("manifest-tstr-or-null");
    return v;
  };
  const exp = mapGet(map, MANIFEST_CLAIM.expiresAtMs);
  if (typeof exp !== "number") throw new Error("manifest-exp");
  if (!isUintClaim(exp)) throw new Error("malformed-expiresAtMs");
  const ap2 = textOrNull(MANIFEST_CLAIM.ap2MandateHash);
  const payeeVal = mapGet(map, MANIFEST_CLAIM.payee);
  if (payeeVal !== undefined && typeof payeeVal !== "string") {
    throw new Error("manifest-payee");
  }
  return {
    description: text(MANIFEST_CLAIM.description),
    amount: text(MANIFEST_CLAIM.amount),
    currency: text(MANIFEST_CLAIM.currency),
    acceptanceCriteriaHash: text(MANIFEST_CLAIM.acceptanceCriteriaHash),
    cancelCondition: text(MANIFEST_CLAIM.cancelCondition),
    expiresAtMs: exp,
    ...(ap2 === null ? {} : { ap2MandateHash: ap2 }),
    ...(typeof payeeVal === "string" ? { payee: payeeVal } : {}),
  };
}

/** Null when the signed body matches the claim table. Named otherwise. */
export function manifestGrammarRefusal(body: TradeManifestBody): string | null {
  if (
    typeof body.description !== "string" ||
    typeof body.currency !== "string" ||
    typeof body.cancelCondition !== "string"
  ) {
    return "manifest-tstr";
  }
  if (!isValidAmountText(body.amount)) return "amount grammar";
  const acceptance = hashClaimRefusal("acceptanceCriteriaHash", body.acceptanceCriteriaHash);
  if (acceptance) return acceptance;
  const ap2 = hashClaimRefusal("ap2MandateHash", body.ap2MandateHash ?? null, true);
  if (ap2) return ap2;
  if (!isUintClaim(body.expiresAtMs)) return "malformed-expiresAtMs";
  if (body.payee != null && typeof body.payee !== "string") return "manifest-payee";
  return null;
}

export function signManifest(
  body: TradeManifestBody,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedManifest {
  const grammar = manifestGrammarRefusal(body);
  if (grammar) throw new Error(grammar);
  // The same grammar the receipt claims are held to. A manifest is where the
  // terms are stated and MUST-T8-2 compares its amount as exact octets, so an
  // issuer that publishes "01" states terms no honest spend can ever match:
  // the receipt for that spend carries "1" and the gate calls it a mismatch.
  // signReceipt has refused this since -00; the manifest signer had not.
  if (!isValidAmountText(body.amount)) {
    throw new Error("amount grammar");
  }
  const acceptance = hashClaimRefusal("acceptanceCriteriaHash", body.acceptanceCriteriaHash);
  if (acceptance) throw new Error(acceptance);
  const ap2 = hashClaimRefusal("ap2MandateHash", body.ap2MandateHash ?? null, true);
  if (ap2) throw new Error(ap2);
  if (!isUintClaim(body.expiresAtMs)) throw new Error("malformed-expiresAtMs");
  const cose = signCoseSign1(manifestToCbor(body), privateKeyPem, CTY_MANIFEST);
  const msg = decodeCoseSign1(cose);
  // CBOR null for ap2MandateHash is omitted from the presented JSON. A literal
  // null left on the body would differ from that payload.
  const presented = { ...body };
  if (presented.ap2MandateHash == null) delete presented.ap2MandateHash;
  // payee is encoded only when present. A null left on the presented body
  // differs from that payload and is reported as manifest-body-mismatch.
  if (presented.payee == null) delete presented.payee;
  return {
    body: presented,
    signature: Buffer.from(msg.signature).toString("base64"),
    publicKeyPem,
    encoding: "cose",
    coseHex: Buffer.from(cose).toString("hex"),
  };
}

/**
 * The claim set inside the COSE payload. Null when those octets do not decode.
 * Terms and the acceptance hash are this map, not a JSON body that differs from it.
 */
export function manifestSignedBody(signed: SignedManifest): TradeManifestBody | null {
  if (!signed.coseHex) return null;
  try {
    const msg = decodeCoseSign1(hexToBytes(signed.coseHex));
    return manifestFromCbor(msg.payload);
  } catch {
    return null;
  }
}

/**
 * `expectedIssuerKeyPem` is the key the caller holds for whoever was entitled to
 * publish this manifest. The signature is checked against that key. The unsigned
 * `publicKeyPem` is not that key, and the unsigned JSON body is not the payload:
 * a rewrite of either does not change this answer. Omitted, the manifest is
 * checked against the key it carries, which any minted key satisfies.
 */
export function verifyManifest(signed: SignedManifest, expectedIssuerKeyPem?: string): boolean {
  if (!signed.coseHex) {
    return false;
  }
  const key = expectedIssuerKeyPem ?? signed.publicKeyPem;
  try {
    const bytes = hexToBytes(signed.coseHex);
    if (!verifyCoseSign1(bytes, key, CTY_MANIFEST)) {
      return false;
    }
    return manifestSignedBody(signed) !== null;
  } catch {
    return false;
  }
}

/** Terms an audit or a gate may charge. The JSON body is not that map when it differs. */
export function manifestTerms(signed: SignedManifest): TradeManifestBody {
  return manifestSignedBody(signed) ?? signed.body;
}

/** True when the presented JSON body is not the decoded payload. A signature verdict does not read this. */
export function manifestBodyDiffers(signed: SignedManifest): boolean {
  const decoded = manifestSignedBody(signed);
  if (decoded === null) return false;
  try {
    return canonical(decoded) !== canonical(signed.body);
  } catch {
    return true;
  }
}

export function manifestHash(signed: SignedManifest): string {
  return sha256Hex(Buffer.from(hexToBytes(signed.coseHex)));
}

export function isManifestExpired(signed: SignedManifest, nowMs: number): boolean {
  return nowMs > manifestTerms(signed).expiresAtMs;
}

export function flipCanonicalByte(text: string): string {
  const buf = Buffer.from(text, "utf8");
  buf[0] = buf[0] ^ 0xff;
  return buf.toString("utf8");
}
