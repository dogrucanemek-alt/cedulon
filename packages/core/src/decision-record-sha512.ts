/**
 * SHA-512 decision record and its chain. Internal to this part: exported
 * from this module, not from the package index. The claim rules live in
 * `@cedulon/cose`'s decision-record SHA-512 operation; this module calls
 * that operation and does not re-implement the rules.
 */
import { createHash } from "node:crypto";
import {
  CTY_DECISION_RECORD,
  createHybridPolicy,
  decodeCoseSign1,
  hexToBytes,
  verifyCoseSign1,
  type HybridEnvelopeClassicResult,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  assertDecisionRecordClaimsSha512,
  decisionRecordFromCborSha512,
  signHybridDecisionRecordSha512 as signHalvesSha512,
  verifyHybridDecisionRecordSha512 as verifyHalvesSha512,
  verifyHybridDecisionRecordSha512WithClassic as verifyHalvesWithClassicSha512,
} from "@cedulon/cose/decision-record-sha512";
import { canonical } from "./canonical.ts";
import {
  plainDecisionEvidence,
  type DecisionRecordChainBreak,
  type DecisionRecordClaims,
  type HybridDecisionRecord,
  type SignedDecisionRecord,
} from "./decision-record.ts";
import { HASH_HEX_SHA512_RE, hashClaimRefusalSha512 } from "./types.ts";

export { HASH_HEX_SHA512_RE, hashClaimRefusalSha512 };

function sha512Hex(data: Buffer): string {
  return createHash("sha512").update(data).digest("hex");
}

/**
 * SHA-512 of the classic COSE Sign1 bytes (`coseHex`), 128 lowercase hex.
 * For a hybrid wrapper the caller passes the classic half `receipt`.
 */
export function decisionRecordHashSha512(signed: SignedDecisionRecord): string {
  return sha512Hex(Buffer.from(hexToBytes(signed.coseHex)));
}

/**
 * Sign the classic SHA-512 decision record, then the ML-DSA-87 half with
 * pair version 2. The claim rules run inside the COSE operation. The result
 * is returned only after both halves verify.
 */
export function signHybridDecisionRecordSha512(
  claims: DecisionRecordClaims,
  signer: Signer,
  pqSigner: PqSigner,
): HybridDecisionRecord {
  const terms: DecisionRecordClaims = { ...claims };
  const edPem = signer.publicKeyPem;
  const pqPem = pqSigner.publicKeyPem;
  const classicSigner: Signer = { publicKeyPem: edPem, sign: (bytes) => signer.sign(bytes) };
  const pqHalfSigner: PqSigner = { alg: pqSigner.alg, publicKeyPem: pqPem, sign: (bytes) => pqSigner.sign(bytes) };
  const halves = signHalvesSha512(terms, classicSigner, pqHalfSigner);
  const hybrid: HybridDecisionRecord = {
    hybrid: 1,
    receipt: {
      claims: halves.claims,
      publicKeyPem: halves.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(halves.classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(halves.pqBytes).toString("hex"),
  };
  const pair = { ed25519Spki: edPem, mlDsa87Spki: pqPem };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "signing-self-check",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  });
  if (!created.ok) throw new Error(created.code);
  if (!verifyHybridDecisionRecordSha512(hybrid, created.policy).ok) throw new Error("pq-signer-failed");
  return hybrid;
}

/**
 * Both halves of a SHA-512 hybrid decision record under the receipt pairs
 * of `policy`. Policy and runtime checks run first, then the evidence is
 * copied once as plain data without calling any getter, and the COSE
 * operation verifies the copy.
 */
export function verifyHybridDecisionRecordSha512(evidence: unknown, policy: HybridPolicy): HybridVerifyResult {
  const verified = verifyHybridDecisionRecordSha512WithClassic(evidence, policy);
  return verified.ok ? { ok: true } : verified;
}

/**
 * The same inputs, checks, reads and refusals as
 * `verifyHybridDecisionRecordSha512`. On success it returns the pair that
 * verified and the classic octets that verification read.
 */
export function verifyHybridDecisionRecordSha512WithClassic(
  evidence: unknown,
  policy: HybridPolicy,
): HybridEnvelopeClassicResult {
  // The policy and the runtime are the shared path's first two checks. Asked
  // with no evidence, it gives those refusals before the evidence is read.
  const gate = verifyHalvesSha512(null, policy);
  if (!gate.ok && (gate.code === "hybrid-policy-invalid" || gate.code === "pq-unsupported-runtime")) return gate;
  const copy = plainDecisionEvidence(evidence);
  if (!copy.plain) return { ok: false, code: "pq-suite-mismatch", detail: "wrapper-members" };
  return verifyHalvesWithClassicSha512(copy.value, policy);
}

/**
 * Classic half of a SHA-512 decision record: the Ed25519 signature, the
 * decoder, the SHA-512 claim rules, and presented claims equal to the
 * signed ones.
 */
function verifyDecisionRecordSha512(signed: SignedDecisionRecord, expectedDeciderKeyPem?: string): boolean {
  try {
    const bytes = hexToBytes(signed.coseHex);
    if (!verifyCoseSign1(bytes, expectedDeciderKeyPem ?? signed.publicKeyPem, CTY_DECISION_RECORD)) {
      return false;
    }
    const msg = decodeCoseSign1(bytes);
    const decoded = decisionRecordFromCborSha512(msg.payload);
    assertDecisionRecordClaimsSha512(decoded);
    return canonical(decoded) === canonical(signed.claims);
  } catch {
    return false;
  }
}

/**
 * Walk classic halves with SHA-512 links. `expectedFirstPrev` is the
 * expected `prevRecordHash` of the first record. The walk never reads
 * `pqCoseHex`. It returns the first break and stops there.
 */
export function findDecisionRecordChainBreakSha512(
  records: SignedDecisionRecord[],
  pinPems?: readonly string[],
  expectedFirstPrev: string | null = null,
): DecisionRecordChainBreak | null {
  const verifies = (r: SignedDecisionRecord): boolean =>
    pinPems === undefined ? verifyDecisionRecordSha512(r) : pinPems.some((pem) => verifyDecisionRecordSha512(r, pem));
  for (let i = 0; i < records.length; i += 1) {
    if (!verifies(records[i])) {
      return { index: i, reason: "bad-signature" };
    }
    const expectedPrev = i === 0 ? expectedFirstPrev : decisionRecordHashSha512(records[i - 1]);
    if (records[i].claims.prevRecordHash !== expectedPrev) {
      return { index: i, reason: "broken-link" };
    }
  }
  return null;
}
