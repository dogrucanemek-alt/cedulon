/**
 * Dispute report. The caller hands over an opening, a disclosure record,
 * and, when the recipient has stated it, a retention statement.
 * There is no query.
 */
import type { HybridPolicy, HybridVerifiedPair } from "@cedulon/cose";
import {
  claimsReadByChecks,
  verifyDisclosureRecord,
  verifyDisclosureRecordWithPair,
  verifyRecipientRetentionBound,
  type DisclosureClaims,
  type DisclosurePairResult,
  type DisclosureRecord,
  type DisclosureVerifyResult,
  type DisputeOpening,
  type DisputeOpeningClaims,
  type DisputeRoots,
  type RecipientRetention,
  type RetentionClaims,
  type RetentionVerifyResult,
} from "@cedulon/receipts";

export type DisputeItem = {
  code: "recipient-retention-unstated" | "recipient-claims-exceed-check";
  detail: string;
  id: string;
  severity: "fail" | "warn";
};

export type DisputeReport = {
  ok: boolean;
  guarantee: "unconditional" | "conditional";
  refused?: string;
  findings: DisputeItem[];
  warnings: DisputeItem[];
};

export type DisputeInput = {
  opening: DisputeOpening;
  disclosure: DisclosureRecord;
  retention?: RecipientRetention;
  pins: DisputeRoots;
  heldReceiptHashes: readonly string[];
  policy: HybridPolicy;
};

/** What verification established, for a report whose `ok` is true. */
export type DisputeVerified = {
  /** The disclosure record's signed claims. */
  disclosure: DisclosureClaims;
  /** The verified opening's signed claims. */
  opening: DisputeOpeningClaims;
  /** The record's classic COSE_Sign1 octets, the octets `disclosureRecordHash` is taken over. */
  coseBytes: Uint8Array;
  /** SHA-256 of `coseBytes` as lowercase hex text, as 0.22.x writes `disclosureRecordHash`. */
  disclosureRecordHash: string;
  /** The same hash as its 32 octets. */
  disclosureRecordHashBytes: Uint8Array;
  /** The verified recipient retention statement's claims; null when no statement was given. */
  retention: RetentionClaims | null;
  /** The Ed25519 and ML-DSA-87 keys that verified both halves of the record, as the policy holds them. */
  pair: HybridVerifiedPair;
};

export type DisputeStructuredResult = {
  /** The report `verifyDispute` returns for the same input. */
  report: DisputeReport;
  /** Set only when `report.ok` is true; null for every report whose `ok` is false, with or without `refused`. */
  verified: DisputeVerified | null;
};

/** Values the inner path verified, kept for the structured twin where it verified them. */
type Kept = { record: Extract<DisclosurePairResult, { ok: true }> | null; retention: RetentionClaims | null };

function keep<K extends keyof Kept>(kept: Kept, key: K, value: Kept[K]): void {
  Object.defineProperty(kept, key, { value, enumerable: true, writable: true, configurable: true });
}

export function refused(code: string): DisputeReport {
  return { ok: false, guarantee: "conditional", refused: code, findings: [], warnings: [] };
}

/** Disclosure-bound refusals still carry a signature-checked statement. */
const BOUND_REFUSALS = new Set(["retention-until-exceeded", "retention-claim-undisclosed"]);

export function verifyDispute(input: DisputeInput): DisputeReport {
  try {
    return verifyDisputeInner(input);
  } catch {
    return refused("dispute-shape");
  }
}

/**
 * `verifyDispute` with what verification established. The same input, the
 * same reads and the same report, through the same inner path. The verified
 * facts are returned only when the report's `ok` is true; a report whose `ok`
 * is false carries none, whether or not it has `refused`.
 */
export function verifyDisputeStructured(input: DisputeInput): DisputeStructuredResult {
  const kept: Kept = { record: null, retention: null };
  let report: DisputeReport;
  try {
    report = verifyDisputeInner(input, kept);
  } catch {
    report = refused("dispute-shape");
  }
  if (report.ok !== true || kept.record === null) return { report, verified: null };
  return { report, verified: verifiedFacts(kept.record, kept.retention) };
}

/** What a verified record and retention statement established, as the structured twins return it. */
export function verifiedFacts(
  record: Extract<DisclosurePairResult, { ok: true }>,
  retention: RetentionClaims | null,
): DisputeVerified {
  return {
    disclosure: record.claims,
    opening: record.opening,
    coseBytes: record.coseBytes,
    disclosureRecordHash: record.disclosureHash,
    disclosureRecordHashBytes: Uint8Array.from(Buffer.from(record.disclosureHash, "hex")),
    retention,
    pair: record.pair,
  };
}

function readDisclosure(input: DisputeInput): unknown {
  const desc = Object.getOwnPropertyDescriptor(input, "disclosure");
  if (desc !== undefined && desc.get !== undefined) return desc.get.call(input);
  if (desc !== undefined && "value" in desc) return desc.value;
  return input.disclosure;
}

/**
 * Whether the presented disclosure has a wrapper member other than `hybrid`,
 * `receipt` and `pqCoseHex`, as `verifyDisclosureRecord` reads it. The copy
 * handed on keeps only the three, so the check runs on the presented object,
 * after its shape is read.
 */
function hasExtraWrapperMember(record: object): boolean {
  // An index loop and plain comparisons: no iterator, no Set method, nothing
  // read from a prototype the caller may have changed.
  const keys = Reflect.ownKeys(record);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key !== "string" || key === "hybrid" || key === "receipt" || key === "pqCoseHex") continue;
    const desc = Reflect.getOwnPropertyDescriptor(record, key);
    if (desc !== undefined && desc.enumerable === true) return true;
  }
  return false;
}

/** Own data only. A getter is not called, and the object is not spread. */
function snapshotDisclosure(value: unknown): DisclosureRecord | null {
  if (value === null || typeof value !== "object") return null;
  const hybrid = Object.getOwnPropertyDescriptor(value, "hybrid");
  const pq = Object.getOwnPropertyDescriptor(value, "pqCoseHex");
  const receipt = Object.getOwnPropertyDescriptor(value, "receipt");
  if (hybrid === undefined || hybrid.get !== undefined || hybrid.value !== 1) return null;
  if (pq === undefined || pq.get !== undefined || typeof pq.value !== "string") return null;
  if (receipt === undefined || receipt.get !== undefined || receipt.value === null || typeof receipt.value !== "object") {
    return null;
  }
  const body = receipt.value as object;
  const claims = Object.getOwnPropertyDescriptor(body, "claims");
  const coseHex = Object.getOwnPropertyDescriptor(body, "coseHex");
  const publicKeyPem = Object.getOwnPropertyDescriptor(body, "publicKeyPem");
  const encoding = Object.getOwnPropertyDescriptor(body, "encoding");
  const signature = Object.getOwnPropertyDescriptor(body, "signature");
  if (claims === undefined || claims.get !== undefined || claims.value === null || typeof claims.value !== "object") {
    return null;
  }
  if (coseHex === undefined || coseHex.get !== undefined || typeof coseHex.value !== "string") return null;
  if (publicKeyPem === undefined || publicKeyPem.get !== undefined || typeof publicKeyPem.value !== "string") return null;
  if (encoding === undefined || encoding.get !== undefined || encoding.value !== "cose") return null;
  if (signature === undefined || signature.get !== undefined || typeof signature.value !== "string") return null;
  return {
    hybrid: 1,
    pqCoseHex: pq.value,
    receipt: {
      claims: claims.value as DisclosureRecord["receipt"]["claims"],
      coseHex: coseHex.value,
      publicKeyPem: publicKeyPem.value,
      encoding: "cose",
      signature: signature.value,
    },
  };
}

function readField(input: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(input, key);
  if (desc === undefined) return undefined;
  if (desc.get !== undefined) return desc.get.call(input);
  if ("value" in desc) return desc.value;
  return undefined;
}

function verifyDisputeInner(input: DisputeInput, kept?: Kept): DisputeReport {
  if (input === null || typeof input !== "object") return refused("dispute-shape");
  const presented = readDisclosure(input);
  const disclosure = snapshotDisclosure(presented);
  if (disclosure === null) return refused("dispute-shape");
  if (hasExtraWrapperMember(presented as object)) return refused("pq-suite-mismatch");
  const opening = readField(input, "opening") as DisputeInput["opening"];
  const policy = readField(input, "policy") as DisputeInput["policy"];
  const pins = readField(input, "pins") as DisputeInput["pins"];
  const heldReceiptHashes = readField(input, "heldReceiptHashes") as DisputeInput["heldReceiptHashes"];
  const retention = readField(input, "retention") as DisputeInput["retention"];
  let disclosed: DisclosureVerifyResult;
  if (kept === undefined) {
    disclosed = verifyDisclosureRecord(disclosure, opening, policy, pins, heldReceiptHashes);
  } else {
    const withPair = verifyDisclosureRecordWithPair(disclosure, opening, policy, pins, heldReceiptHashes);
    if (withPair.ok) keep(kept, "record", withPair);
    disclosed = withPair;
  }
  if (!disclosed.ok) return refused(disclosed.code);
  if (retention === undefined) return retentionUnstated(disclosed.claims);
  const stated = verifyRecipientRetentionBound(retention, {
    claims: disclosed.claims,
    coseBytes: disclosed.coseBytes,
    disclosureHash: disclosed.disclosureHash,
  });
  return retentionReport(disclosed, stated, kept === undefined ? undefined : (statement) => keep(kept, "retention", statement));
}

/** A verified disclosure without a retention statement: accepted, conditional. */
export function retentionUnstated(disclosure: DisclosureClaims): DisputeReport {
  return {
    ok: true,
    guarantee: "conditional",
    findings: [],
    warnings: [
      {
        code: "recipient-retention-unstated",
        detail: "the recipient did not hand over a retention statement",
        id: disclosure.disputeId,
        severity: "warn",
      },
    ],
  };
}

/**
 * The report for a verified disclosure and the retention verifier's result.
 * A refusal is `refused`; a disclosure-bound refusal whose signed statement
 * lists a claim no opened check reads is the finding
 * `recipient-claims-exceed-check`. `accepted` receives the statement whose
 * signature and binding verified.
 */
export function retentionReport(
  disclosed: { claims: DisclosureClaims; opening: DisputeOpeningClaims },
  stated: RetentionVerifyResult,
  accepted?: (statement: RetentionClaims) => void,
): DisputeReport {
  if (!stated.ok && (!BOUND_REFUSALS.has(stated.code) || stated.claims === undefined)) return refused(stated.code);
  const statement = stated.claims;
  if (statement === undefined) return refused("dispute-shape");
  const readable = claimsReadByChecks(disclosed.opening.checks);
  const findings: DisputeItem[] = [];
  for (const name of statement.claims) {
    if (!readable.has(name)) {
      findings.push({
        code: "recipient-claims-exceed-check",
        detail: `claim ${name} is not read by the opening's checks`,
        id: disclosed.claims.disputeId,
        severity: "fail",
      });
    }
  }
  if (findings.length > 0) {
    return { ok: false, guarantee: "unconditional", findings, warnings: [] };
  }
  if (!stated.ok) return refused(stated.code);
  if (accepted !== undefined) accepted(statement);
  const opened = new Set(disclosed.opening.checks);
  for (const check of statement.checks) {
    if (!opened.has(check)) return refused("retention-check-not-opened");
  }
  return { ok: true, guarantee: "unconditional", findings: [], warnings: [] };
}
