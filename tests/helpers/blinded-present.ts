import { bytesToHex, decodeCbor, pemSigner } from "@cedulon/cose";
import { type SignedReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { TEST_HASH } from "../hash-fixtures.ts";
import { ed25519Pair } from "../pq-fixtures.ts";

export const T0 = 1_700_000_000_000;
export const AUD = "recipient-1";

export function claims(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return {
    payer: "payer-one",
    payee: "payee-one",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-blind-1",
    timestampMs: T0,
    nonce: "n0--------------",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

export function keys() {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  return {
    issuer,
    holder,
    issuerSigner: pemSigner(issuer.privateKeyPem, issuer.publicKeyPem),
    holderSigner: pemSigner(holder.privateKeyPem, holder.publicKeyPem),
  };
}

export function disclosureKey(inner: Uint8Array): number {
  const decoded = decodeCbor(inner);
  if (!Array.isArray(decoded) || typeof decoded[2] !== "number") {
    throw new Error("disclosure-shape");
  }
  return decoded[2];
}

export function asSigned(cose: Uint8Array, pem: string, body: SpendReceiptClaims): SignedReceipt {
  return {
    claims: body,
    signature: "",
    publicKeyPem: pem,
    encoding: "cose",
    coseHex: bytesToHex(cose),
  };
}
