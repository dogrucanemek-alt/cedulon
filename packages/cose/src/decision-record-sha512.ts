/**
 * Decision-record SHA-512 operation. Content type is fixed to the decision
 * record's. Pair version 2 is required. The SHA-512 claim rules run here:
 * before signing, and in verification after the pair check and before the
 * key match and the signature checks. A caller cannot skip or replace them.
 *
 * This is not a generic pair-version-2 signer: it signs and checks only a
 * decision record, under that content type, and it applies those claim
 * rules itself.
 */
import {
  asMap,
  cborMap,
  decodeCbor,
  encodeCbor,
  mapGet,
} from "./cbor.ts";
import { CTY_DECISION_RECORD, signCoseSign1 } from "./cose.ts";
import {
  assertHybridPayloadBound,
  signPqCoseSign1Version2,
  verifyHybridEnvelopeWithClassicVersion2,
  type HybridEnvelopeClassicResult,
  type HybridVerifyResult,
} from "./pq-cose.ts";
import type { HybridPolicy } from "./pq-policy.ts";
import type { PqSigner, Signer } from "./signer.ts";

const CTY = CTY_DECISION_RECORD;

/** CWT private-use labels of a decision record, the same numbers as the SHA-256 record. */
export const DECISION_RECORD_CLAIM_SHA512 = {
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

export type DecisionKindSha512 = "allow" | "deny" | "defer";

export type DecisionRecordClaimsSha512 = {
  decider: string;
  subject: string;
  requestHash: string;
  policyHash: string;
  inputsHash: string | null;
  decision: DecisionKindSha512;
  reasonCode: string;
  ref: string | null;
  effectHash: string | null;
  timestampMs: number;
  nonce: string;
  prevRecordHash: string | null;
  effectClass: string | null;
};

const HASH_HEX_SHA512_RE = /^[0-9a-f]{128}$/;

const HASH_FIELDS = ["requestHash", "policyHash", "inputsHash", "effectHash", "prevRecordHash"] as const;

type HashField = (typeof HASH_FIELDS)[number];

function malformedHashCode(field: HashField): string {
  const kebab = field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
  return `malformed-${kebab}`;
}

function hashClaimRefusalSha512(field: HashField, value: unknown, nullable = false): string | null {
  if (value === null && nullable) return null;
  return typeof value === "string" && HASH_HEX_SHA512_RE.test(value) ? null : malformedHashCode(field);
}

function isUintClaim(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

const CLAIM_NAMES: readonly string[] = Object.keys(DECISION_RECORD_CLAIM_SHA512);

export function decisionRecordToCborSha512(claims: DecisionRecordClaimsSha512): Uint8Array {
  return encodeCbor(
    cborMap([
      [DECISION_RECORD_CLAIM_SHA512.decider, claims.decider],
      [DECISION_RECORD_CLAIM_SHA512.subject, claims.subject],
      [DECISION_RECORD_CLAIM_SHA512.requestHash, claims.requestHash],
      [DECISION_RECORD_CLAIM_SHA512.policyHash, claims.policyHash],
      [DECISION_RECORD_CLAIM_SHA512.inputsHash, claims.inputsHash],
      [DECISION_RECORD_CLAIM_SHA512.decision, claims.decision],
      [DECISION_RECORD_CLAIM_SHA512.reasonCode, claims.reasonCode],
      [DECISION_RECORD_CLAIM_SHA512.ref, claims.ref],
      [DECISION_RECORD_CLAIM_SHA512.effectHash, claims.effectHash],
      [DECISION_RECORD_CLAIM_SHA512.timestampMs, claims.timestampMs],
      [DECISION_RECORD_CLAIM_SHA512.nonce, claims.nonce],
      [DECISION_RECORD_CLAIM_SHA512.prevRecordHash, claims.prevRecordHash],
      [DECISION_RECORD_CLAIM_SHA512.effectClass, claims.effectClass],
    ]),
  );
}

/** Decoder of a decision record payload. No hash grammar: the claim rules apply after it. */
export function decisionRecordFromCborSha512(bytes: Uint8Array): DecisionRecordClaimsSha512 {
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
  const ts = mapGet(map, DECISION_RECORD_CLAIM_SHA512.timestampMs);
  const decision = mapGet(map, DECISION_RECORD_CLAIM_SHA512.decision);
  if (typeof ts !== "number") throw new Error("decision-record-uint");
  if (decision !== "allow" && decision !== "deny" && decision !== "defer") {
    throw new Error("decision-record-decision");
  }
  return {
    decider: text(DECISION_RECORD_CLAIM_SHA512.decider),
    subject: text(DECISION_RECORD_CLAIM_SHA512.subject),
    requestHash: text(DECISION_RECORD_CLAIM_SHA512.requestHash),
    policyHash: text(DECISION_RECORD_CLAIM_SHA512.policyHash),
    inputsHash: textOrNull(DECISION_RECORD_CLAIM_SHA512.inputsHash),
    decision,
    reasonCode: text(DECISION_RECORD_CLAIM_SHA512.reasonCode),
    ref: textOrNull(DECISION_RECORD_CLAIM_SHA512.ref),
    effectHash: textOrNull(DECISION_RECORD_CLAIM_SHA512.effectHash),
    timestampMs: ts,
    nonce: text(DECISION_RECORD_CLAIM_SHA512.nonce),
    prevRecordHash: textOrNull(DECISION_RECORD_CLAIM_SHA512.prevRecordHash),
    effectClass: textOrNull(DECISION_RECORD_CLAIM_SHA512.effectClass),
  };
}

/**
 * SHA-512 claim rules of a decision record. Same null rules and decision
 * rules as the SHA-256 record; every hash claim that is not null is 128 hex.
 */
export function assertDecisionRecordClaimsSha512(claims: DecisionRecordClaimsSha512): void {
  if (claims.decision !== "allow" && claims.decision !== "deny" && claims.decision !== "defer") {
    throw new Error("decision must be allow, deny, or defer");
  }
  const request = hashClaimRefusalSha512("requestHash", claims.requestHash);
  if (request) throw new Error(request);
  const policy = hashClaimRefusalSha512("policyHash", claims.policyHash);
  if (policy) throw new Error(policy);
  const inputs = hashClaimRefusalSha512("inputsHash", claims.inputsHash, true);
  if (inputs) throw new Error(inputs);
  const effect = hashClaimRefusalSha512("effectHash", claims.effectHash, true);
  if (effect) throw new Error(effect);
  const prev = hashClaimRefusalSha512("prevRecordHash", claims.prevRecordHash, true);
  if (prev) throw new Error(prev);
  if (!isUintClaim(claims.timestampMs)) {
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
    throw new Error("refusal-carries-effect-hash");
  }
}

function isPlainRecord(value: unknown): value is object {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Decoder, then the SHA-512 claim rules with their own codes, then the
 * comparison of the presented claims. A decoder throw is `claims`.
 */
export function decisionClaimsOkSha512(payload: Uint8Array, nested: Record<string, unknown>): HybridVerifyResult | null {
  let decoded: DecisionRecordClaimsSha512;
  try {
    decoded = decisionRecordFromCborSha512(payload);
  } catch {
    return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  }
  try {
    assertDecisionRecordClaimsSha512(decoded);
  } catch (err) {
    const detail = err instanceof Error && err.message !== "" ? err.message : "claims";
    return { ok: false, code: "pq-suite-mismatch", detail };
  }
  const presented = Object.getOwnPropertyDescriptor(nested, "claims")?.value as unknown;
  if (!isPlainRecord(presented)) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  const names = Object.keys(presented);
  if (names.length !== CLAIM_NAMES.length) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
  const signed = decoded as unknown as Record<string, unknown>;
  for (const name of CLAIM_NAMES) {
    if (!Object.hasOwn(presented, name)) return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    if ((presented as Record<string, unknown>)[name] !== signed[name]) {
      return { ok: false, code: "pq-suite-mismatch", detail: "claims" };
    }
  }
  return null;
}

export type SignedDecisionRecordHalvesSha512 = {
  claims: DecisionRecordClaimsSha512;
  publicKeyPem: string;
  classicBytes: Uint8Array;
  pqBytes: Uint8Array;
};

/**
 * Sign a SHA-512 decision record: claim rules, payload bound, classic half,
 * then the pair version 2 PQ half, both under the decision record content
 * type. Throws a named error and publishes nothing on failure.
 */
export function signHybridDecisionRecordSha512(
  claims: DecisionRecordClaimsSha512,
  signer: Signer,
  pqSigner: PqSigner,
): SignedDecisionRecordHalvesSha512 {
  const terms: DecisionRecordClaimsSha512 = { ...claims };
  assertDecisionRecordClaimsSha512(terms);
  const edPem = signer.publicKeyPem;
  const pqPem = pqSigner.publicKeyPem;
  const classicSigner: Signer = { publicKeyPem: edPem, sign: (bytes) => signer.sign(bytes) };
  const pqHalfSigner: PqSigner = { alg: pqSigner.alg, publicKeyPem: pqPem, sign: (bytes) => pqSigner.sign(bytes) };
  const payload = decisionRecordToCborSha512(terms);
  assertHybridPayloadBound(payload);
  const classicBytes = signCoseSign1(payload, classicSigner, CTY);
  const pqBytes = signPqCoseSign1Version2(classicBytes, pqHalfSigner, CTY);
  return { claims: terms, publicKeyPem: edPem, classicBytes, pqBytes };
}

/**
 * Verify a SHA-512 decision record wrapper under the receipt pairs of
 * `policy`. Pair version 2. The claim rules of this module run after the
 * pair check. Returns a result and does not throw.
 */
export function verifyHybridDecisionRecordSha512(evidence: unknown, policy: HybridPolicy): HybridVerifyResult {
  const verified = verifyHybridDecisionRecordSha512WithClassic(evidence, policy);
  return verified.ok ? { ok: true } : verified;
}

/**
 * The same inputs, checks, reads and refusals as
 * `verifyHybridDecisionRecordSha512`, through the same inner path. On success
 * it returns the pair that verified and the classic octets that path read.
 */
export function verifyHybridDecisionRecordSha512WithClassic(
  evidence: unknown,
  policy: HybridPolicy,
): HybridEnvelopeClassicResult {
  return verifyHybridEnvelopeWithClassicVersion2(evidence, policy, "receipt", CTY, decisionClaimsOkSha512);
}
