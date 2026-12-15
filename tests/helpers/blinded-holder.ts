/**
 * A blinded credential with a hybrid holder, built from the 0.23.0 primitives
 * only: the credential of `blinded-present.ts` re-issued with claim -71101
 * beside an unchanged `cnf`, the issuer's PQ half from `signPqCoseSign1`, the
 * KBT from `presentBlindedReceipt`, and the holder PQ half from
 * `signPqCoseSign1` with the KBT's content type. The compatibility tests run on
 * a release without the hybrid holder API, so nothing here uses it.
 */
import {
  COSE_ALG_ML_DSA_87,
  CTY_BLINDED_RECEIPT,
  CTY_KBT,
  asMap,
  bytesToHex,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  pemPqSigner,
  signCoseSign1WithHeader,
  signPqCoseSign1,
  toSpkiDer,
  type CborMap,
  type CborVal,
  type HybridPolicy,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { type AuditInput, type HybridAuditInput } from "@cedulon/audit";
import { buildCheckpointClaims, checkpointHash, signCheckpoint, signHybridCheckpoint } from "@cedulon/checkpoint";
import { presentBlindedReceipt, signBlindedReceipt, type BlindedSpendClaims } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { AUD, T0, asSigned, claims, keys } from "./blinded-present.ts";
import { mlDsa87Pair } from "../pq-fixtures.ts";

/** Claim `pq-cnf`: the holder's ML-DSA-87 key, private use (RFC 8392 section 9.1.1). */
export const PQ_CNF = -71101;
export const CWT_CNF = 8;
/** Length of the DER prefix of an ML-DSA-87 SubjectPublicKeyInfo before the 2592-octet key. */
const ML_DSA_87_SPKI_PREFIX_LEN = 22;

export type Entries = Array<[CborVal, CborVal]>;

/** The raw public key of an SPKI PEM: the octets after the algorithm prefix. */
export function rawPublicKey(pem: string, prefixLen: number): Uint8Array {
  const der = toSpkiDer(pem);
  if (der === null) throw new Error("spki");
  return new Uint8Array(der.subarray(prefixLen));
}

/** An AKP COSE_Key for ML-DSA-87 (RFC 9964: kty 7, alg -50, pub label -1). */
export function akpCoseKey(mlDsa87Pem: string): CborMap {
  return cborMap([
    [1, 7],
    [3, COSE_ALG_ML_DSA_87],
    [-1, rawPublicKey(mlDsa87Pem, ML_DSA_87_SPKI_PREFIX_LEN)],
  ]);
}

/** The `pq-cnf` value: a map whose only member, 1, is the holder's AKP key. */
export function pqConfirmation(mlDsa87Pem: string): CborMap {
  return cborMap([[1, akpCoseKey(mlDsa87Pem)]]);
}

export function payloadEntries(issued: Uint8Array): Entries {
  return [...asMap(decodeCbor(decodeCoseSign1(issued).payload)).$map];
}

/** The issued octets signed again by the issuer, over the changed payload entries. */
export function reissue(issued: Uint8Array, issuerSigner: Signer, entries: Entries): Uint8Array {
  const msg = decodeCoseSign1(issued);
  return signCoseSign1WithHeader(encodeCbor(cborMap(entries)), issuerSigner, msg.protectedHeader);
}

export function withEntry(entries: Entries, key: CborVal, value: CborVal): Entries {
  return [...entries.filter(([k]) => k !== key), [key, value]];
}

export type HolderFixture = {
  k: ReturnType<typeof keys>;
  body: BlindedSpendClaims;
  issuerPq: { publicKeyPem: string; privateKeyPem: string };
  issuerPqSigner: PqSigner;
  holderPq: { publicKeyPem: string; privateKeyPem: string };
  holderPqSigner: PqSigner;
  issued: Uint8Array;
  disclosures: Uint8Array[];
  /** The issuer's PQ half over the issued octets. */
  pqCoseHex: string;
  kbt: Uint8Array;
  holderPqCoseHex: string;
  /** The issuer's pair, for the hybrid verifiers. */
  policy: HybridPolicy;
  /** The holder's own pair, for `verifyPqHalf` on the holder PQ half. */
  holderPolicy: HybridPolicy;
};

export function pairPolicy(issuerId: string, ed25519Spki: string, mlDsa87Spki: string): HybridPolicy {
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId,
    receiptPairs: [{ ed25519Spki, mlDsa87Spki }],
    checkpointPairs: [{ ed25519Spki, mlDsa87Spki }],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

/** Issued octets and PQ halves around the given payload edit, from the 0.23.0 primitives. */
export function handBuiltHolder(
  edit: (entries: Entries, holderPqPem: string) => Entries = (entries, pem) => withEntry(entries, PQ_CNF, pqConfirmation(pem)),
  iat = 1_700_000_000,
): HolderFixture {
  const k = keys();
  const body = claims();
  const issuerPq = mlDsa87Pair();
  const holderPq = mlDsa87Pair();
  const issuerPqSigner = pemPqSigner(issuerPq.privateKeyPem, issuerPq.publicKeyPem);
  const holderPqSigner = pemPqSigner(holderPq.privateKeyPem, holderPq.publicKeyPem);
  const classic = signBlindedReceipt(body, k.issuerSigner, k.holder.publicKeyPem);
  const issued = reissue(classic.issued, k.issuerSigner, edit(payloadEntries(classic.issued), holderPq.publicKeyPem));
  const pqCoseHex = bytesToHex(signPqCoseSign1(issued, issuerPqSigner, CTY_BLINDED_RECEIPT));
  const kbt = presentBlindedReceipt(issued, classic.disclosures, k.holderSigner, { aud: AUD, iat });
  const holderPqCoseHex = bytesToHex(signPqCoseSign1(kbt, holderPqSigner, CTY_KBT));
  return {
    k,
    body,
    issuerPq,
    issuerPqSigner,
    holderPq,
    holderPqSigner,
    issued,
    disclosures: classic.disclosures,
    pqCoseHex,
    kbt,
    holderPqCoseHex,
    policy: pairPolicy("holder-issuer", k.issuer.publicKeyPem, issuerPq.publicKeyPem),
    holderPolicy: pairPolicy("holder-own", k.holder.publicKeyPem, holderPq.publicKeyPem),
  };
}

/** The wrapper with `holderPqCoseHex` beside `coseHex`, or without it. */
export function holderEvidence(
  f: Pick<HolderFixture, "kbt" | "pqCoseHex">,
  holderPqCoseHex?: string,
): { hybrid: 1; receipt: Record<string, unknown>; pqCoseHex: string } {
  const receipt: Record<string, unknown> = { encoding: "cose", coseHex: bytesToHex(f.kbt) };
  if (holderPqCoseHex !== undefined) receipt.holderPqCoseHex = holderPqCoseHex;
  return { hybrid: 1, receipt, pqCoseHex: f.pqCoseHex };
}

/**
 * One classic and one hybrid audit around the fixture's credential, with the
 * checkpoints, extract, and trust built once, so that two runs differ only in
 * the presented receipt object.
 */
export function holderAudits(f: HolderFixture) {
  const rail = generateExtractKeys();
  const issuedReceipt = asSigned(f.issued, f.k.issuer.publicKeyPem, f.body);
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0,
      windowEndMs: T0 + 10_000,
      settlements: [
        { ref: f.body.x402PaymentRef!, amount: f.body.amount, currency: f.body.currency, timestampMs: T0, beneficiary: f.body.payee },
      ],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct-1",
    railId: "mock-rail",
    windowStartMs: T0,
    windowEndMs: T0 + 10_000,
  };
  const classicCheckpoint = signCheckpoint(
    buildCheckpointClaims(1, [issuedReceipt], T0, T0 + 10_000, null),
    f.k.issuer.privateKeyPem,
    f.k.issuer.publicKeyPem,
  );
  const anchor = signHybridCheckpoint(buildCheckpointClaims(0, [], T0 - 10_000, T0, null), f.k.issuerSigner, f.issuerPqSigner);
  const hybridCheckpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [issuedReceipt], T0, T0 + 10_000, checkpointHash(anchor.checkpoint)),
    f.k.issuerSigner,
    f.issuerPqSigner,
  );
  const policy = {
    mode: "hybrid" as const,
    issuerId: "holder-audit",
    receiptPairs: [{ ed25519Spki: f.k.issuer.publicKeyPem, mlDsa87Spki: f.issuerPq.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: f.k.issuer.publicKeyPem, mlDsa87Spki: f.issuerPq.publicKeyPem }],
  };
  /** The presentation as the audit reads it, with `holderPqCoseHex` beside `coseHex` when given. */
  const presented = (holderPqCoseHex?: string) => {
    const receipt = asSigned(f.kbt, f.k.issuer.publicKeyPem, f.body) as ReturnType<typeof asSigned> & {
      holderPqCoseHex?: string;
    };
    if (holderPqCoseHex !== undefined) receipt.holderPqCoseHex = holderPqCoseHex;
    return receipt;
  };
  return {
    policy,
    classic: (holderPqCoseHex?: string): AuditInput => ({
      receipts: [presented(holderPqCoseHex)],
      checkpoints: [classicCheckpoint],
      extract,
      trust,
      issuerTrust: { publicKeyPem: f.k.issuer.publicKeyPem },
      presentationAudience: AUD,
    }),
    hybrid: (holderPqCoseHex?: string): HybridAuditInput => ({
      receipts: [{ hybrid: 1 as const, receipt: presented(holderPqCoseHex), pqCoseHex: f.pqCoseHex }],
      checkpoints: [hybridCheckpoint],
      anchorCheckpoint: anchor,
      extract,
      trust,
      presentationAudience: AUD,
    }),
  };
}

export { AUD };
