/**
 * A hybrid holder presentation from the 0.24.0 issuer and wallet functions:
 * `signHybridHolderBlindedReceipt` and `presentHybridBlindedReceipt`. The
 * fixture has the shape of `blinded-holder.ts`, so `holderAudits` builds the
 * audit inputs around it. Keys are made when the function is called, never
 * when the module loads.
 */
import { pemPqSigner } from "@cedulon/cose";
import { presentHybridBlindedReceipt, signHybridHolderBlindedReceipt } from "@cedulon/receipts";
import { pairPolicy, type HolderFixture } from "./blinded-holder.ts";
import { AUD, claims, keys } from "./blinded-present.ts";
import { mlDsa87Pair } from "../pq-fixtures.ts";

export function apiHolder(): HolderFixture {
  const k = keys();
  const body = claims();
  const issuerPq = mlDsa87Pair();
  const holderPq = mlDsa87Pair();
  const issuerPqSigner = pemPqSigner(issuerPq.privateKeyPem, issuerPq.publicKeyPem);
  const holderPqSigner = pemPqSigner(holderPq.privateKeyPem, holderPq.publicKeyPem);
  const signed = signHybridHolderBlindedReceipt(
    body,
    k.issuerSigner,
    { ed25519Spki: k.holder.publicKeyPem, mlDsa87Spki: holderPq.publicKeyPem },
    issuerPqSigner,
  );
  const presented = presentHybridBlindedReceipt(signed.issued, signed.disclosures, k.holderSigner, holderPqSigner, {
    aud: AUD,
    iat: 1_700_000_000,
  });
  return {
    k,
    body,
    issuerPq,
    issuerPqSigner,
    holderPq,
    holderPqSigner,
    issued: signed.issued,
    disclosures: signed.disclosures,
    pqCoseHex: signed.pqCoseHex,
    kbt: Buffer.from(presented.coseHex, "hex"),
    holderPqCoseHex: presented.holderPqCoseHex,
    policy: pairPolicy("holder-issuer", k.issuer.publicKeyPem, issuerPq.publicKeyPem),
    holderPolicy: pairPolicy("holder-own", k.holder.publicKeyPem, holderPq.publicKeyPem),
  };
}
