import { createHash, generateKeyPairSync } from "node:crypto";
import {
  CTY_DECISION_RECORD,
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
  signCoseSign1,
  signPqCoseSign1,
  verifyCoseSign1,
  verifyHybridEnvelope,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { canonical } from "./canonical.ts";
import { hashClaimRefusal, isUintClaim } from "./types.ts";

/**
 * CWT private-use labels for a Decision Record.
 * -70401..-70402 are already the countersignature claims
 * (`packages/receipts/src/index.ts:41-43`). This block starts at -70501
 * so the two maps never share a number. Labels are -70501…-70513.
 * The thirteen labels are always present; a nullable claim carries
 * CBOR null.
 */
export const DECISION_RECORD_CLAIM = {
  decider: -70501,
  subject: -70502,
  requestHash: -70503,
  policyHash: -70504,
  inputsHash: -70505,
  decision: -70506,
  reasonCode: -70507,
  ref: -70508,
  effectHash: -70509,
  timestampMs: -70510,
  nonce: -70511,
  prevRecordHash: -70512,
  effectClass: -70513,
} as const;

export type DecisionKind = "allow" | "deny" | "defer";

export type DecisionRecordClaims = {
  decider: string;
  subject: string;
  requestHash: string;
  policyHash: string;
  inputsHash: string | null;
  decision: DecisionKind;
  reasonCode: string;
  /** Counterparty effect row. Required on allow; deny/defer may omit. */
  ref: string | null;
  /** Hash of the effect this decision intends. Required on allow. */
  effectHash: string | null;
  timestampMs: number;
  nonce: string;
  prevRecordHash: string | null;
  /**
   * Class of the effect this decision allows, in the channel's vocabulary.
   * Required on allow; a refusal may name what it refused.
   */
  effectClass: string | null;
};

export type SignedDecisionRecord = {
  claims: DecisionRecordClaims;
  publicKeyPem: string;
  encoding: "cose";
  coseHex: string;
};

export function generateDecisionRecordKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function sha256Hex(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function decisionRecordToCbor(claims: DecisionRecordClaims): Uint8Array {
  return encodeCbor(
    cborMap([
      [DECISION_RECORD_CLAIM.decider, claims.decider],
      [DECISION_RECORD_CLAIM.subject, claims.subject],
      [DECISION_RECORD_CLAIM.requestHash, claims.requestHash],
      [DECISION_RECORD_CLAIM.policyHash, claims.policyHash],
      [DECISION_RECORD_CLAIM.inputsHash, claims.inputsHash],
      [DECISION_RECORD_CLAIM.decision, claims.decision],
      [DECISION_RECORD_CLAIM.reasonCode, claims.reasonCode],
      [DECISION_RECORD_CLAIM.ref, claims.ref],
      [DECISION_RECORD_CLAIM.effectHash, claims.effectHash],
      [DECISION_RECORD_CLAIM.timestampMs, claims.timestampMs],
      [DECISION_RECORD_CLAIM.nonce, claims.nonce],
      [DECISION_RECORD_CLAIM.prevRecordHash, claims.prevRecordHash],
      [DECISION_RECORD_CLAIM.effectClass, claims.effectClass],
    ]),
  );
}

export function decisionRecordFromCbor(bytes: Uint8Array): DecisionRecordClaims {
  const map = asMap(decodeCbor(bytes));
  const text = (key: number): string => {
    const v = mapGet(map, key);
    if (typeof v !== "string") throw new Error("decision-record-tstr");
    return v;
  };
  const textOrNull = (key: number): string | null => {
    const v = mapGet(map, key);
    if (v === null) return null;
    if (typeof v !== "string") throw new Error("decision-record-tstr-or-null");
    return v;
  };
  const ts = mapGet(map, DECISION_RECORD_CLAIM.timestampMs);
  const decision = mapGet(map, DECISION_RECORD_CLAIM.decision);
  if (typeof ts !== "number") throw new Error("decision-record-uint");
  if (decision !== "allow" && decision !== "deny" && decision !== "defer") {
    throw new Error("decision-record-decision");
  }
  return {
    decider: text(DECISION_RECORD_CLAIM.decider),
    subject: text(DECISION_RECORD_CLAIM.subject),
    requestHash: text(DECISION_RECORD_CLAIM.requestHash),
    policyHash: text(DECISION_RECORD_CLAIM.policyHash),
    inputsHash: textOrNull(DECISION_RECORD_CLAIM.inputsHash),
    decision,
    reasonCode: text(DECISION_RECORD_CLAIM.reasonCode),
    ref: textOrNull(DECISION_RECORD_CLAIM.ref),
    effectHash: textOrNull(DECISION_RECORD_CLAIM.effectHash),
    timestampMs: ts,
    nonce: text(DECISION_RECORD_CLAIM.nonce),
    prevRecordHash: textOrNull(DECISION_RECORD_CLAIM.prevRecordHash),
    effectClass: textOrNull(DECISION_RECORD_CLAIM.effectClass),
  };
}

function assertDecisionRecordClaims(claims: DecisionRecordClaims): void {
  if (claims.decision !== "allow" && claims.decision !== "deny" && claims.decision !== "defer") {
    throw new Error("decision must be allow, deny, or defer");
  }
  const request = hashClaimRefusal("requestHash", claims.requestHash);
  if (request) throw new Error(request);
  const policy = hashClaimRefusal("policyHash", claims.policyHash);
  if (policy) throw new Error(policy);
  const inputs = hashClaimRefusal("inputsHash", claims.inputsHash, true);
  if (inputs) throw new Error(inputs);
  const effect = hashClaimRefusal("effectHash", claims.effectHash, true);
  if (effect) throw new Error(effect);
  const prev = hashClaimRefusal("prevRecordHash", claims.prevRecordHash, true);
  if (prev) throw new Error(prev);
  if (!isUintClaim(claims.timestampMs)) {
    // The label table says uint. A CBOR decoder hands back any number.
    throw new Error("decision-record-timestamp");
  }
  if (claims.decision === "allow") {
    if (claims.ref === null || claims.ref === "") {
      throw new Error("allow-requires-ref");
    }
    if (claims.effectHash === null) {
      throw new Error("allow-requires-effect-hash");
    }
    if (claims.effectClass === null || claims.effectClass === "") {
      throw new Error("allow-requires-effect-class");
    }
  } else if (claims.effectHash !== null) {
    // A refusal binds to the absence of a row, never to a hash. A hash on
    // a deny would be a claim the audit cannot measure and a second
    // reading of "was it sent". The ref may stay: it names what was refused.
    throw new Error("refusal-carries-effect-hash");
  }
}

export function signDecisionRecord(
  claims: DecisionRecordClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedDecisionRecord;
export function signDecisionRecord(claims: DecisionRecordClaims, signer: Signer): SignedDecisionRecord;
export function signDecisionRecord(
  claims: DecisionRecordClaims,
  key: string | Signer,
  publicKeyPem?: string,
): SignedDecisionRecord {
  assertDecisionRecordClaims(claims);
  const signer = asSigner(key, publicKeyPem);
  const cose = signCoseSign1(decisionRecordToCbor(claims), signer, CTY_DECISION_RECORD);
  return {
    claims,
    publicKeyPem: signer.publicKeyPem,
    encoding: "cose",
    coseHex: Buffer.from(cose).toString("hex"),
  };
}

/**
 * `expectedDeciderKeyPem` is the decider key the verifier holds out of band.
 * Given, the signature is checked under that key and the carried key is not
 * consulted: it is an unsigned surface, and whether it matches the pin is
 * the audit's `carried-key-mismatch` question, not this function's (core
 * 6.3, 10.1). Omitted, the carried key is the only key there is.
 */
export function verifyDecisionRecord(
  signed: SignedDecisionRecord,
  expectedDeciderKeyPem?: string,
): boolean {
  try {
    const bytes = hexToBytes(signed.coseHex);
    if (!verifyCoseSign1(bytes, expectedDeciderKeyPem ?? signed.publicKeyPem, CTY_DECISION_RECORD)) {
      return false;
    }
    const msg = decodeCoseSign1(bytes);
    const decoded = decisionRecordFromCbor(msg.payload);
    // The decider is the party under audit. Its signer applying the claim
    // rules is not evidence that they were applied; a Sign1 over a CBOR
    // map that skips them is byte-for-byte as valid. Re-apply them here,
    // where the verifier is, on the decoded claims.
    assertDecisionRecordClaims(decoded);
    return canonical(decoded) === canonical(signed.claims);
  } catch {
    return false;
  }
}

/**
 * SHA-256 of the COSE Sign1 bytes (`coseHex`), the same bytes
 * `receiptHash` hashes when the receipt encoding is cose
 * (`packages/receipts/src/index.ts:471-473`). Not a hash of a
 * separately canonicalised CBOR claims map.
 */
export function decisionRecordHash(signed: SignedDecisionRecord): string {
  return sha256Hex(Buffer.from(hexToBytes(signed.coseHex)));
}

/**
 * A decision record with its ML-DSA-87 half, in the wrapper the other
 * standalone COSE records use. The member is named `receipt` because it names
 * the pair role.
 */
export type HybridDecisionRecord = {
  hybrid: 1;
  receipt: SignedDecisionRecord;
  pqCoseHex: string;
};

/**
 * Sign the classic decision record, then the ML-DSA-87 half over those exact
 * COSE octets, both with the decision record content type. The classic half
 * is what `signDecisionRecord` returns for the same claims and Ed25519 key, so
 * `decisionRecordHash` of `receipt` is the hash a later record and a
 * checkpoint bind. The claims are read once, and the claim rules of
 * `signDecisionRecord` apply. The result is returned only after both halves
 * verify under the signers' public keys; a failure throws a named error and
 * publishes nothing.
 */
export function signHybridDecisionRecord(
  claims: DecisionRecordClaims,
  signer: Signer,
  pqSigner: PqSigner,
): HybridDecisionRecord {
  // One read of each member: the rules, the payload and the presented claims
  // are all taken from this copy.
  const terms: DecisionRecordClaims = { ...claims };
  assertDecisionRecordClaims(terms);
  // Each public key is read once, so the keys that sign are the keys the
  // self-check below pins and the key the classic half carries.
  const edPem = signer.publicKeyPem;
  const pqPem = pqSigner.publicKeyPem;
  const classicSigner: Signer = { publicKeyPem: edPem, sign: (bytes) => signer.sign(bytes) };
  const pqHalfSigner: PqSigner = { alg: pqSigner.alg, publicKeyPem: pqPem, sign: (bytes) => pqSigner.sign(bytes) };
  const payload = decisionRecordToCbor(terms);
  assertHybridPayloadBound(payload);
  const cose = signCoseSign1(payload, classicSigner, CTY_DECISION_RECORD);
  const pq = signPqCoseSign1(cose, pqHalfSigner, CTY_DECISION_RECORD);
  const hybrid: HybridDecisionRecord = {
    hybrid: 1,
    receipt: {
      claims: terms,
      publicKeyPem: edPem,
      encoding: "cose",
      coseHex: Buffer.from(cose).toString("hex"),
    },
    pqCoseHex: Buffer.from(pq).toString("hex"),
  };
  const pair = { ed25519Spki: edPem, mlDsa87Spki: pqPem };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "signing-self-check",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  });
  if (!created.ok) throw new Error(created.code);
  if (!verifyHybridDecisionRecord(hybrid, created.policy).ok) throw new Error("pq-signer-failed");
  return hybrid;
}

/** The members of the classic decision record inside the wrapper: `SignedDecisionRecord`. */
const SIGNED_DECISION_RECORD_MEMBERS: ReadonlySet<string> = new Set(["claims", "publicKeyPem", "encoding", "coseHex"]);

/** The claim names of a decision record, as `decisionRecordFromCbor` returns them. */
const DECISION_RECORD_CLAIM_NAMES: readonly string[] = Object.keys(DECISION_RECORD_CLAIM);

/**
 * Both halves of a hybrid decision record under the decider's pair: the
 * `receipt` role pairs of `policy`, which the caller builds with
 * `createHybridPolicy`. The full Ed25519 + ML-DSA-87 pair must be pinned; a
 * key carried in the evidence is not read.
 *
 * The classic half is checked as `verifyDecisionRecord` checks it under a
 * pinned key: the COSE_Sign1 signature, a payload that decodes as decision
 * record claims and passes the claim rules, and presented `claims` equal to
 * the signed ones (detail `claims` otherwise).
 *
 * A bare `SignedDecisionRecord` with no wrapper is `pq-signature-missing` /
 * `legacy-object`. A wrapper whose `pqCoseHex` is absent or empty is
 * `pq-signature-missing` / `pq-absent`. The evidence is read once, as plain
 * data: a getter is never called. An accessor, a symbol key, a
 * non-enumerable member, or a member that neither the wrapper nor
 * `SignedDecisionRecord` has, is `pq-suite-mismatch` / `wrapper-members`.
 * This function returns a result and does not throw.
 */
export function verifyHybridDecisionRecord(evidence: unknown, policy: HybridPolicy): HybridVerifyResult {
  // The policy and the runtime are the shared path's first two checks. Asked
  // with no evidence, it gives those refusals before the evidence is read.
  const gate = verifyHybridEnvelope(null, policy, "receipt", CTY_DECISION_RECORD, decisionClaimsOk);
  if (!gate.ok && (gate.code === "hybrid-policy-invalid" || gate.code === "pq-unsupported-runtime")) return gate;
  const copy = plainDecisionEvidence(evidence);
  if (!copy.plain) return { ok: false, code: "pq-suite-mismatch", detail: "wrapper-members" };
  return verifyHybridEnvelope(copy.value, policy, "receipt", CTY_DECISION_RECORD, decisionClaimsOk);
}

/**
 * The signed payload is a decision record that passes the claim rules, and
 * the presented claims, a plain copy, hold exactly its claim names with the
 * same values.
 */
function decisionClaimsOk(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  const refused: HybridVerifyResult = { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  let decoded: DecisionRecordClaims;
  try {
    decoded = decisionRecordFromCbor(payload);
    assertDecisionRecordClaims(decoded);
  } catch {
    return refused;
  }
  const presented = Object.getOwnPropertyDescriptor(nested, "claims")?.value as unknown;
  if (!isPlainRecord(presented)) return refused;
  const names = Object.keys(presented);
  if (names.length !== DECISION_RECORD_CLAIM_NAMES.length) return refused;
  const signed = decoded as unknown as Record<string, unknown>;
  for (const name of DECISION_RECORD_CLAIM_NAMES) {
    if (!Object.hasOwn(presented, name)) return refused;
    if ((presented as Record<string, unknown>)[name] !== signed[name]) return refused;
  }
  return null;
}

function isPlainRecord(value: unknown): value is object {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * The evidence as a frozen null-prototype copy of its own data members, each
 * read once, with the classic record inside a wrapper and its `claims` copied
 * the same way. Not plain when a member is not plain data or the classic
 * record has a member `SignedDecisionRecord` does not. A value that is not an
 * object, a wrapper without `hybrid`, and a `receipt` that is not an object go
 * to the shared path as they are, which names them.
 */
export function plainDecisionEvidence(evidence: unknown): { plain: true; value: unknown } | { plain: false } {
  if (!isPlainRecord(evidence)) return { plain: true, value: evidence };
  const top = ownDataMembers(evidence);
  if (top === null) return { plain: false };
  if (!top.has("hybrid")) return { plain: true, value: frozenRecord(top) };
  const inner = top.get("receipt");
  if (!isPlainRecord(inner)) return { plain: true, value: frozenRecord(top) };
  const nested = ownDataMembers(inner);
  if (nested === null) return { plain: false };
  for (const key of nested.keys()) {
    if (!SIGNED_DECISION_RECORD_MEMBERS.has(key)) return { plain: false };
  }
  const presentedClaims = nested.get("claims");
  if (isPlainRecord(presentedClaims)) {
    const claimMembers = ownDataMembers(presentedClaims);
    if (claimMembers === null) return { plain: false };
    nested.set("claims", frozenRecord(claimMembers));
  }
  top.set("receipt", frozenRecord(nested));
  return { plain: true, value: frozenRecord(top) };
}

/**
 * Own enumerable data members with string keys, one `ownKeys` and one
 * descriptor read each. Null for a symbol key, an accessor, a non-enumerable
 * member, or a trap that throws. A member held on the prototype is not copied.
 */
function ownDataMembers(value: object): Map<string, unknown> | null {
  try {
    const members = new Map<string, unknown>();
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== "string") return null;
      const desc = Reflect.getOwnPropertyDescriptor(value, key);
      if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
      members.set(key, desc.value);
    }
    return members;
  } catch {
    return null;
  }
}

function frozenRecord(members: Map<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null);
  for (const [key, value] of members) {
    Object.defineProperty(out, key, { value, enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze(out);
}

export type DecisionRecordChainBreak = { index: number; reason: string };

/**
 * `pinPems`, when given, are the decider keys the verifier holds: a record
 * verifies under any of them. Absent, each record is checked against the
 * key it carries.
 */
export function findDecisionRecordChainBreak(
  records: SignedDecisionRecord[],
  pinPems?: readonly string[],
): DecisionRecordChainBreak | null {
  const verifies = (r: SignedDecisionRecord): boolean =>
    pinPems === undefined ? verifyDecisionRecord(r) : pinPems.some((pem) => verifyDecisionRecord(r, pem));
  for (let i = 0; i < records.length; i += 1) {
    if (!verifies(records[i])) {
      return { index: i, reason: "bad-signature" };
    }
    const expectedPrev = i === 0 ? null : decisionRecordHash(records[i - 1]);
    if (records[i].claims.prevRecordHash !== expectedPrev) {
      return { index: i, reason: "broken-link" };
    }
  }
  return null;
}
