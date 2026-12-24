import { createHash } from "node:crypto";
import {
  coseDecodeRefusalHex,
  HybridPolicy,
  decodeCoseSign1,
  decodeProtectedHeader,
  hexToBytes,
  kidFromPublicKeyPem,
  sameSpkiKey,
  toSpkiDer,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import {
  applyInclusionProof,
  checkpointFromCbor,
  checkpointHash,
  decodeInclusionPayload,
  findCheckpointChainBreak,
  findEquivocation,
  rfc9162LeafHash,
  rfc9162VerifyInclusion,
  statementHashOfCheckpoint,
  strictHexBytes,
  totalsFromReceipts,
  validInclusionProof,
  OTS_FILE_DIGEST_PREFIX,
  OTS_MAX_PROOF_BYTES,
  anchoredExtractPrepared,
  readOtsFileDigest,
  reviewCheckpointRetention,
  verifierOutsideTimingAudience,
  verifyCheckpoint,
  verifyCheckpointTimeAnchor,
  verifyCheckpointUnderPin,
  verifyAnchoredExtractTimeAnchor,
  verifyInclusionEnvelope,
  type CountAudience,
  type InclusionProof,
  type CheckpointClaims,
  type InclusionReceipt,
  type SignedCheckpoint,
  type TimeAnchorResult,
  type VerifyCheckpointTimeAnchorInput,
} from "@cedulon/checkpoint";
import { manifestBodyDiffers, manifestHash, manifestSignedBody, verifyManifest, type SignedManifest } from "@cedulon/manifest";
import {
  blindedIssuedOctets,
  claimsFromCbor,
  countersignDeliveredHashHex,
  hashClaimRefusal,
  receiptEncodeRefusal,
  receiptHash,
  sha256Hex,
  verifyBlindedReceipt,
  verifyCounterSignature,
  verifyReceipt,
  verifyReceiptUnderPin,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import {
  ERASURE_TRUSTED_TIME_SKEW_MS,
  applyErasureReview,
  bindErasureRun,
  boundErasureRun,
  captureNoteFrame,
  currentWalkIndex,
  disclosureNotesOpen,
  erasureListAbsent,
  erasureClock,
  noteVerifiedCheckpoint,
  noteVerifiedReceipt,
  openDisclosureGaps,
  ownField,
  presentErasureRecords,
  rememberDisclosureGap,
  restoreNoteFrame,
  reviewPresentedErasure,
  setWalkIndex,
  signedReceiptValues,
  unmatchedErasureWarnings,
  type ErasureRun,
  type SignedReceiptValues,
  type WalkIndex,
} from "./erasure-review.ts";

export { ERASURE_TRUSTED_TIME_SKEW_MS };
import {
  DEFAULT_CLOCK_SKEW_MS,
  railExtractEncodeRefusal,
  verifyRailExtract,
  type RailExtractBody,
  type RailSettlement,
  type SignedRailExtract,
} from "@cedulon/x402-adapter";
import {
  decisionRecordHash,
  findDecisionRecordChainBreak,
  isValidAmountText,
  verifyDecisionRecord,
  type SignedDecisionRecord,
} from "@cedulon/core";
import {
  effectExtractEncodeRefusal,
  verifyEffectExtract,
  type EffectRow,
  type SignedEffectExtract,
} from "@cedulon/effect-extract";
import { SPEND_PROFILE, type ProfileWords, type ReconciliationProfile } from "./profile.ts";
import { DECISION_PROFILE } from "./profiles/decision.ts";
import {
  isIntentionalThrow,
  withIntentionalThrowScope,
} from "./intentional-throw.ts";
import {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_INCLUSIONS,
  AUDIT_MAX_RECEIPTS,
  AUDIT_MAX_SETTLEMENTS,
  AUDIT_MAX_WINDOWS,
  assertAuditBounds,
  assertCheckpointSlhBound,
  assertTimeAnchorBound,
  createdHybridPolicy,
  extractRows,
  populationOf,
  throwAuditTooLarge,
  timeAnchorCount,
  type Population,
} from "./bounds.ts";
import {
  countedFindingTotal,
  findingsCountedOnce,
  registerWindowFindingCopy,
  runWindows,
  windowsConditionReason,
  withPqGuarantee,
  type WindowInput,
  type WindowTimeAnchorNotes,
  type WindowsInput,
  type WindowsReport,
} from "./windows.ts";
import { coveredSlots } from "./coverage.ts";
import {
  HYBRID_RECORD_MEMBERS_SHA512,
  inclusionBodiesForWindow,
  orderRunFindings,
  prepareHybridLayer,
  prepareHybridWindowsLayer,
  readHybridRecordOptions,
  registerRecordsAudit,
  registerSha512Core,
  registerWindowsPrecheck,
  type HybridAuditInput,
  type HybridFinding,
  type HybridRecordPairs,
  type HybridRecordOptions,
  type HybridWindowsBounds,
  type HybridWindowsInput,
  type HybridWindowsLayer,
  type HybridWindowsPrecheck,
} from "./hybrid-audit.ts";
import { runHybridSha512FromRead } from "./hybrid-audit-sha512.ts";

export { DEFAULT_CLOCK_SKEW_MS };
export {
  SPEND_PROFILE,
  type BindResult,
  type ProfileFinding,
  type ProfileWords,
  type ReconciliationProfile,
} from "./profile.ts";
export { DECISION_PROFILE } from "./profiles/decision.ts";
export { checkHybridPresentedForm, checkPresentedForm, type PresentedFormProblem } from "./presented-form.ts";
export {
  HYBRID_AUDIT_HEX_BUDGET,
  auditHybrid,
  type HybridAuditInput,
  type HybridInclusionReceipt,
  type HybridCounterSignedReceipt,
  type HybridWitnessedInclusionReceipt,
  type HybridPresentedExtract,
  type HybridRecordOptions,
  type HybridRecordReceipt,
  type HybridRecordsAuditInput,
  type HybridSpendCheckpoint,
  type HybridSpendReceipt,
  type HybridWindowInput,
  type HybridWindowsInput,
} from "./hybrid-audit.ts";
export type { HybridSha512AuditInput, HybridSha512RecordOptions } from "./hybrid-audit-sha512.ts";
export {
  verifyDispute,
  verifyDisputeStructured,
  type DisputeReport,
  type DisputeStructuredResult,
  type DisputeVerified,
} from "./dispute.ts";
export {
  verifyDisputeHybrid,
  verifyDisputeHybridStructured,
  type HybridDisputeInput,
  type HybridDisputeStructuredResult,
  type HybridDisputeTrust,
  type HybridDisputeVerified,
} from "./dispute-hybrid.ts";

export const FINDING_CODES = [
  "settlement-without-receipt",
  "receipt-without-settlement",
  "receipt-chain-break",
  "checkpoint-total-mismatch",
  "checkpoint-head-mismatch",
  "duplicate-ref",
  "duplicate-nonce",
  "settlement-mismatch",
  "equivocation",
  "window-coverage",
  "settled-without-ref",
  "unauthenticated-extract",
  "unauthenticated-issuer",
  "unauthenticated-witness",
  "unauthenticated-countersigner",
  "unauthenticated-manifest",
  "countersign-missing",
  "witness-entry-unattributable",
  "issuer-key-mismatch",
  "countersign-key-mismatch",
  "extract-key-mismatch",
  "manifest-key-mismatch",
  "manifest-body-mismatch",
  "manifest-covers-no-receipt",
  "manifest-terms-mismatch",
  "extract-scope-mismatch",
  "extract-settlement-mismatch",
  "settlement-comparison-skipped",
  "trust-key-unreadable",
  "unstated-audit-window",
  "unstated-audit-scope",
  "malformed-amount",
  "malformed-policy-hash",
  "malformed-request-hash",
  "malformed-acceptance-criteria-hash",
  "malformed-manifest-hash",
  "malformed-receipt-hash",
  "malformed-prev-receipt-hash",
  "malformed-chain-head-hash",
  "malformed-prev-checkpoint-hash",
  "malformed-ap-two-mandate-hash",
  "countersign-bad",
  "checkpoint-not-anchored",
  "checkpoint-withheld",
  "checkpoint-totals-redacted",
  "carried-key-mismatch",
  "boundary-deferred",
  "beneficiary-mismatch",
  "counterparty-unbound",
  "delivery-mismatch",
  "witness-inclusion-invalid",
  "witness-inclusion-not-exercised",
  "decision-without-effect",
  "effect-without-decision",
  "effect-against-refusal",
  "effect-mismatch",
  "effect-class-mismatch",
  "presented-object-malformed",
  "pq-signature-missing",
  "pq-signature-bad",
  "pq-suite-mismatch",
  "pq-unsupported-runtime",
  "time-anchor-missing",
  "time-anchor-pending",
  "time-anchor-header-unpinned",
  "time-anchor-late",
  "time-anchor-block-time-skew",
  "time-anchor-before-window-end",
  "time-anchor-digest-mismatch",
  "time-anchor-bad-magic",
  "time-anchor-bad-version",
  "time-anchor-file-hash-op",
  "time-anchor-truncated",
  "time-anchor-trailing-bytes",
  "time-anchor-unknown-op",
  "time-anchor-unknown-attestation",
  "time-anchor-proof-too-large",
  "time-anchor-too-deep",
  "time-anchor-too-many-ops",
  "time-anchor-msg-too-long",
  "time-anchor-malformed",
  "time-anchor-merkle-mismatch",
  "time-anchor-block-hash-mismatch",
  "time-anchor-header-difficulty",
  "time-anchor-test-network",
  "time-anchor-header-malformed",
  "time-anchor-bad-window",
  "time-anchor-endms-mismatch",
  "retention-before-window-end",
  "retention-unstated",
  "retention-short",
  "count-audience-unstated",
  "count-audience-exceeded",
  "identifier-scope-unstated",
  "identifier-scope-global",
  "timing-audience-exceeded",
  "disclosure-absent",
  "recipient-retention-unstated",
  "recipient-claims-exceed-check",
  "claim-erased",
  "erasure-of-financial-claim",
  "erasure-record-unmatched",
  "erasure-record-invalid",
] as const;

export type FindingCode = (typeof FINDING_CODES)[number];

/** Diagnostic envelope version. Not a wire format until a later draft says so. */
export const FINDING_OBJECT_VERSION = 1;

/**
 * Trust root the verifier supplies out of band. Without it a rail extract only
 * proves internal consistency: any key can sign any body, including its own.
 * On the decision profile this pin is the effect-extract signer, not a rail.
 */
export type RailTrustPin = {
  /**
   * One key, or every key the verifier accepts. A single pin turns an honest
   * rail rotation into a wall of findings, and the way out an operator reaches
   * for is to stop pinning at all - so the set is stated rather than assumed
   * to be one.
   */
  publicKeyPem: string | readonly string[];
  accountId?: string;
  railId?: string;
  windowStartMs?: number;
  windowEndMs?: number;
};

/**
 * The issuer key the verifier holds out of band. The rail pin says who reported
 * the settlements; this says who was entitled to issue receipts and checkpoints
 * for them. Without it an attacker mints a key, signs a receipt for a settlement
 * they were never authorised to make, and the row stops looking uncovered.
 * On the decision profile this pin is the decider.
 */
export type IssuerTrustPin = {
  /**
   * One key, or every key the verifier accepts. A single pin turns an honest key
   * rotation into a wall of findings, and the way out an operator reaches for is
   * to stop pinning at all - so the set is stated rather than assumed to be one.
   */
  publicKeyPem: string | readonly string[];
};

/** Payee keys the verifier holds, keyed by the payee named in the receipt. */
export type PayeeTrustPins = Readonly<Record<string, string>>;

/**
 * Reads a pin as SPKI DER, keeping the keys it could read and counting the ones
 * it could not. One mistyped key in a rotation set must not throw away the
 * others, and a set nothing could be read from must withhold trust rather than
 * fall back to accepting everything.
 */
function pinnedKeys(pin: string | readonly string[]): { usable: Buffer[]; unreadable: number } {
  const pems = typeof pin === "string" ? [pin] : pin;
  const usable: Buffer[] = [];
  let unreadable = 0;
  for (const pem of pems) {
    const der = toSpkiDer(pem);
    if (der === null) {
      unreadable += 1;
    } else {
      usable.push(der);
    }
  }
  return { usable, unreadable };
}

function pinPemsOf(pin: string | readonly string[]): string[] {
  return typeof pin === "string" ? [pin] : [...pin];
}

/**
 * A carried key is unsigned. Text that is not a key differs; a value that is
 * not text differs the same way. This does not read a pin: a non-string pin
 * still throws in `toSpkiDer` and the safety net keeps that report.
 */
function carriedMatches(carried: unknown, pinPem: string): boolean {
  return typeof carried === "string" && sameSpkiKey(carried, pinPem);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

/**
 * A JSON body that is not an object is not the decoded claim set. Rebuild a
 * claim set from the signed octets and change one field so verification fails
 * the way a differing object fails, and field reads do not throw.
 */
function receiptUnsignedClaims(r: PresentedRecord): PresentedRecord {
  if (isPlainObject(r.claims)) return r;
  try {
    if (typeof r.coseHex !== "string") return { ...r, claims: Object.create(null) } as PresentedRecord;
    const decoded = claimsFromCbor(decodeCoseSign1(hexToBytes(r.coseHex)).payload);
    return { ...r, claims: { ...decoded, payer: `${decoded.payer}\u0000` } } as PresentedRecord;
  } catch {
    return { ...r, claims: Object.create(null) } as PresentedRecord;
  }
}

function checkpointUnsignedClaims(cp: SignedCheckpoint): SignedCheckpoint {
  if (isPlainObject(cp.claims)) return cp;
  try {
    if (typeof cp.coseHex !== "string") return { ...cp, claims: Object.create(null) as SignedCheckpoint["claims"] };
    const decoded = checkpointFromCbor(decodeCoseSign1(hexToBytes(cp.coseHex)).payload);
    return { ...cp, claims: { ...decoded, receiptCount: decoded.receiptCount + 1 } };
  } catch {
    return { ...cp, claims: Object.create(null) as SignedCheckpoint["claims"] };
  }
}

const BLINDED_REDACTABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"] as const;
const blindedGaps = new WeakMap<object, ReadonlySet<string>>();
const blindedAudience = new WeakMap<object, string>();

function claimHidden(record: object, name: string): boolean {
  return blindedGaps.get(record)?.has(name) === true;
}

function disclosureAbsent(check: string, id: string): Finding {
  return {
    code: "disclosure-absent",
    id,
    severity: "warn",
    detail: `${check} was not run: a claim it reads has no disclosure`,
  };
}

function pushAbsent(
  target: Finding[],
  check: string,
  id: string,
  receipt: object,
  claims: readonly string[],
): void {
  const finding = disclosureAbsent(check, id);
  target.push(finding);
  if (disclosureNotesOpen()) rememberDisclosureGap(finding, check, receipt, claims);
}

function hashOfConsumed(bytes: Uint8Array): string {
  const issued = blindedIssuedOctets(bytes);
  return sha256Hex(Buffer.from(issued ?? bytes));
}

let pendingBlind: { receipt: object; bytes: Uint8Array; signed: SignedReceiptValues | null }[] | null = null;

function holdVerifiedPresentation(receipt: object, bytes: Uint8Array, signed: SignedReceiptValues | null): void {
  if (currentWalkIndex() !== null) {
    noteVerifiedReceipt(receipt, hashOfConsumed(bytes), signed);
    return;
  }
  pendingBlind?.push({ receipt, bytes, signed });
}

function freshWalk(scope: Set<string>): WalkIndex {
  return {
    scope,
    byHash: new Map(),
    byReceipt: new WeakMap(),
    windows: new WeakMap(),
    disagreeing: new Map(),
    receiptDisagreeing: new Map(),
  };
}

function blindedPresentation(r: { encoding?: string; coseHex?: string }): boolean {
  if (r.encoding !== "cose" || typeof r.coseHex !== "string") return false;
  try {
    return blindedIssuedOctets(hexToBytes(r.coseHex)) !== null;
  } catch {
    return false;
  }
}

function adaptBlindedReceipt(
  presented: PresentedRecord,
  audience: string | undefined,
  trustedPins?: readonly string[],
): PresentedRecord {
  if (!blindedPresentation(presented) || typeof presented.coseHex !== "string") return receiptUnsignedClaims(presented);
  // One copy of the presented object: the bytes verified, the claims kept, the
  // pin check and the chain hash all come from it, never from another read of
  // the caller's object. A copy that no longer reads as a presentation is refused.
  const r = { ...presented } as PresentedRecord;
  const pins =
    trustedPins !== undefined && trustedPins.length > 0
      ? [...trustedPins]
      : typeof r.publicKeyPem === "string"
        ? [r.publicKeyPem]
        : [];
  // The mark goes on this audit's own copy, never on the caller's object: the
  // caller may reuse that object later with other fields.
  const refused = (): PresentedRecord => {
    const copy = { ...r } as PresentedRecord;
    blindedGaps.set(copy, new Set(BLINDED_REDACTABLE));
    return copy;
  };
  if (audience === undefined || !blindedPresentation(r) || typeof r.coseHex !== "string") return refused();
  let verified: ReturnType<typeof verifyBlindedReceipt>;
  let presentation: Uint8Array;
  try {
    presentation = hexToBytes(r.coseHex);
    verified = verifyBlindedReceipt(presentation, { aud: audience, pins });
  } catch {
    return refused();
  }
  // A refused presentation is not held: only what verified is matched to an erasure record.
  if (!verified.ok) return refused();
  const next = { ...r, claims: verified.claims } as PresentedRecord;
  blindedGaps.set(next, verified.gaps);
  blindedAudience.set(next, audience);
  holdVerifiedPresentation(next, presentation, signedReceiptValues(verified.claims));
  return next;
}

function receiptAttestedByPins(r: SignedReceipt, pins: readonly string[]): boolean {
  if (blindedAudience.has(r)) {
    const aud = blindedAudience.get(r);
    if (aud === undefined || typeof r.coseHex !== "string") return false;
    try {
      return verifyBlindedReceipt(hexToBytes(r.coseHex), { aud, pins }).ok;
    } catch {
      return false;
    }
  }
  if (blindedGaps.has(r)) return false;
  const observe = receiptObserver(r);
  return pins.some((pem) => toSpkiDer(pem) !== null && verifyReceiptUnderPin(r, pem, observe));
}

/**
 * With an erasure review on, each successful verification of this receipt passes
 * the bytes it verified, so every verification in the walk is compared.
 * Without a walk the callback is absent, and a failed verification does not call it.
 */
function receiptObserver(
  receipt: SignedReceipt,
): ((bytes: Uint8Array, claims: SpendReceiptClaims) => void) | undefined {
  if (currentWalkIndex() === null) return undefined;
  return (bytes, claims) => {
    noteVerifiedReceipt(receipt, hashOfConsumed(bytes), signedReceiptValues(claims));
  };
}

/**
 * With an erasure review on, each verification of `cp` under a pin passes the claims
 * decoded from the bytes it verified, so every verification in the walk is compared.
 * Called only once a pin verified the checkpoint.
 */
function checkpointObserver(cp: SignedCheckpoint): ((claims: CheckpointClaims) => void) | undefined {
  if (currentWalkIndex() === null) return undefined;
  return (claims) => {
    noteVerifiedCheckpoint(cp, claims);
  };
}

function checkpointAttestedByPins(
  cp: SignedCheckpoint,
  pins: readonly string[],
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): boolean {
  const observe = checkpointObserver(cp);
  return pins.some((pem) => toSpkiDer(pem) !== null && identity.verifyCheckpointUnderPin(cp, pem, observe));
}

function kidMatchesPin(coseHex: string, pinPem: string): boolean {
  try {
    const kid = decodeProtectedHeader(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader).kid;
    const pinKid = kidFromPublicKeyPem(pinPem);
    return kid.length === pinKid.length && kid.every((byte, i) => byte === pinKid[i]);
  } catch {
    return false;
  }
}

function receiptBelongsToPin(r: SignedReceipt, pins: readonly string[]): boolean {
  for (const pem of pins) {
    if (toSpkiDer(pem) === null) continue;
    if (carriedMatches(r.publicKeyPem, pem)) return true;
    if (r.coseHex && kidMatchesPin(r.coseHex, pem)) return true;
  }
  return false;
}

export type DeferredNeed = {
  /** The AuditInput member that would resolve the item. */
  evidence: "previousExtract" | "nextExtract" | "receipts";
  ref: string;
  windowEndMs?: number; // previousExtract: the extract must end here
  windowStartMs?: number; // nextExtract: the extract must start here
  rowFromMs?: number; // adjacent extract: its facing band, half-open
  rowToMs?: number;
};

export type Finding = {
  code: FindingCode;
  detail: string;
  id: string;
  severity?: "fail" | "warn";
  needs?: DeferredNeed;
};

/**
 * The account, rail and period the report was actually computed over, read from
 * the extract that supplied the population. Absent when no extract was
 * presented, because then there is no declared settlement path to name.
 */
export type AuditScope = {
  accountId: string;
  railId: string;
  windowStartMs: number;
  windowEndMs: number;
};

/**
 * How many rows landed in each class. The reconciliation computes every one
 * of these on its way to the findings; publishing them is what lets a reader
 * tell a window that excluded one row from a window that held none, which the
 * findings alone cannot say for a row that was rightly excluded without one
 * (docs/EXTERNAL_REVIEW.md, Round 5). Identities that hold on every report:
 *
 *   receipts.attested ≤ receipts.covering ≤ receipts.submitted
 *   receipts.inScope ≤ receipts.covering
 *   receipts.inScope = receipts.aborted + receipts.settled
 *   receipts.settled = matched + deferred + carried + unmatched + repeated + unreconciled
 *   settlements.rows = matched + deferred + unmatched + repeated + unreconciled
 *
 * and `receipts.matched` equals `settlements.matched`, a match being one
 * receipt against one row. Under a usable issuer pin, `attested` equals
 * `covering`; without one, or when a stated pin cannot be read, `attested` is 0.
 */
export type AuditCounts = {
  receipts: {
    /** Every receipt presented. */
    submitted: number;
    /**
     * Receipts that verify under a usable pinned issuer key. Zero when no
     * issuer key is stated, and zero when a stated pin cannot be read.
     */
    attested: number;
    /**
     * Receipts in the coverage set: under a usable pin, the attested set;
     * with no pin stated, every submitted receipt in the profile's encoding
     * (MUST-T4-1) that no named refusal refused (presented-unattested, not
     * attested); empty when a stated pin cannot be read.
     */
    covering: number;
    /**
     * Covering receipts the population admits: ref on the extract, or timestamp
     * inside its window; every covering receipt when no extract was presented,
     * and every covering receipt when the presented one was refused, because a
     * refused document's window is not evidence either.
     */
    inScope: number;
    /** In-scope receipts whose outcome is `aborted`: a spend that positively did not settle. A class, not a finding. */
    aborted: number;
    /** In-scope receipts whose outcome is `settled`: the ones the reconciliation walks. */
    settled: number;
    /** Paired by ref with one settlement row; the pair may still carry a mismatch finding. */
    matched: number;
    /** Unmatched inside the closing δ with no following window presented: `boundary-deferred`. */
    deferred: number;
    /**
     * Unmatched inside the closing δ and named by the following window: the row
     * belongs to that window's report, so this one has no finding for it.
     */
    carried: number;
    /** `receipt-without-settlement`, including a settled receipt that names no ref, which `settled-without-ref` also reports. */
    unmatched: number;
    /**
     * Its ref repeats and the other side also has a record, so it was taken
     * to the aggregate comparison rather than matched by name. A repeated ref
     * whose other side has no record is classed with a single ref: unmatched,
     * deferred, or carried. `malformed-amount` on an aggregated ref says the
     * comparison could not finish.
     */
    repeated: number;
    /** Not walked, because the presented extract was refused (`settlement-comparison-skipped`). */
    unreconciled: number;
  };
  settlements: {
    /** Every row the population carries. */
    rows: number;
    matched: number;
    /** Unmatched inside the opening δ: `boundary-deferred`. */
    deferred: number;
    /** `settlement-without-receipt`. */
    unmatched: number;
    repeated: number;
    unreconciled: number;
  };
};

export type CheckNotRun = {
  check: string;
  reason: string;
  /** Set when only this checkpoint's window skipped the check. Absent when every coverage checkpoint did. */
  window?: string;
};

export type AuditReport = {
  ok: boolean;
  findings: Finding[];
  warnings: Finding[];
  guarantee: "unconditional" | "conditional";
  summary: string;
  scope?: AuditScope;
  counts: AuditCounts;
  /**
   * Checks that were not run because per-receipt timestamps were not available.
   * Omitted when every such check ran. Never a list of passes.
   */
  checksNotRun?: ReadonlyArray<CheckNotRun>;
  /**
   * Present only on a SHA-512 run that presented `anchorRecords` and passed
   * every refusal before evidence. `"failed"` when the anchor, an anchor
   * record, the anchor link or a coverage check failed; otherwise `"passed"`.
   */
  anchorCoverage?: "passed" | "failed";
};

/** Which window edge a carry or a deferred settlement row sits on. */
type CarryEdge = "opening" | "closing";
type EdgeRef = { ref: string; edge: CarryEdge };

/**
 * The single-window audit plus the carry rule's own lists. `audit()` returns
 * only `report`; consecutive windows read the lists so an inner-edge
 * deferral resolves only when the adjacent window actually carried that ref.
 */
type AuditDetailed = {
  report: AuditReport;
  carried: EdgeRef[];
  /** Every edge whose band the row sits in: both, in a window shorter than twice the allowance. */
  deferredRows: DeferredRow[];
  /** Refs of rows this window paired by name with one of its own receipts. */
  matched: string[];
  /**
   * The receipts the nonce and ref clash walked. A run of windows groups
   * these to see a nonce that no single window holds twice.
   */
  clashReceipts: SignedReceipt[];
  /**
   * The highest-epoch checkpoint in the coverage set (issuer-root attested, or
   * the pinless working set when no issuer key was stated). What the next
   * window anchors on; undefined when a stated pin attested nothing.
   */
  lastAttestedCheckpoint?: SignedCheckpoint;
};
type DeferredRow = { ref: string; edges: CarryEdge[] };

function receiptRef(r: SignedReceipt): string | null {
  return r.claims.x402PaymentRef;
}

function isSettled(r: SignedReceipt): boolean {
  return r.claims.outcome === "settled";
}

function isDecisionRecord(r: PresentedRecord, pop: Population): r is SignedDecisionRecord {
  return pop === "decision";
}

/**
 * A spend receipt outside COSE does not verify under the profile (MUST-T4-1),
 * so it is no coverage, pin or no pin (MUST-T4-10). Decision records are COSE
 * by type.
 */
function inProfileEncoding(r: PresentedRecord, pop: Population): boolean {
  return isDecisionRecord(r, pop) || r.encoding === "cose";
}

function isEffectExtract(x: PresentedExtract, pop: Population): x is SignedEffectExtract {
  return pop === "decision";
}

function extractAccountId(x: PresentedExtract, pop: Population): string {
  return isEffectExtract(x, pop) ? x.body.deciderId : x.body.accountId;
}

function extractRailId(x: PresentedExtract, pop: Population): string {
  return isEffectExtract(x, pop) ? x.body.channelId : x.body.railId;
}

function verifyPresentedExtract(
  x: PresentedExtract,
  pop: Population,
  pin?: string,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): boolean {
  return isEffectExtract(x, pop)
    ? pin
      ? identity.verifyEffectExtract(x, pin)
      : identity.verifyEffectExtract(x)
    : pin
      ? verifyRailExtract(x, pin)
      : verifyRailExtract(x);
}

/**
 * A rail (or effect) pin may be a set. The extract answers if any readable
 * key in the set verifies it; the carried key must be that key, which
 * `verifyRailExtract` / `verifyEffectExtract` already require.
 */
function extractVerifiesAgainstPin(
  x: PresentedExtract,
  pop: Population,
  pin?: string | readonly string[],
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): boolean {
  if (pin === undefined) {
    return verifyPresentedExtract(x, pop, undefined, identity);
  }
  return pinPemsOf(pin)
    .filter((pem) => toSpkiDer(pem) !== null)
    .some((pem) => verifyPresentedExtract(x, pop, pem, identity));
}

function recordAttestedByPins(
  r: PresentedRecord,
  pins: readonly string[],
  pop: Population,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): boolean {
  if (isDecisionRecord(r, pop)) {
    return pins.some((pem) => toSpkiDer(pem) !== null && identity.verifyDecisionRecord(r, pem));
  }
  return receiptAttestedByPins(r, pins);
}

export function inCheckpointWindow(timestampMs: number, cp: SignedCheckpoint): boolean {
  return timestampMs >= cp.claims.startMs && timestampMs < cp.claims.endMs;
}

function recordPrevHash(
  record: PresentedRecord,
  pop: Population,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): string | null {
  void identity;
  return isDecisionRecord(record, pop) ? record.claims.prevRecordHash : record.claims.prevReceiptHash;
}

function recordDigest(
  record: PresentedRecord,
  pop: Population,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): string | null {
  try {
    return isDecisionRecord(record, pop) ? identity.decisionRecordHash(record) : identity.receiptHash(record);
  } catch {
    return null;
  }
}

/**
 * The hash the next window's receipts link from. Undefined when the previous
 * checkpoint is not in the authenticated set, so the segment cannot be named
 * without reading a receipt time.
 */
function chainSegmentStart(
  cp: SignedCheckpoint,
  checkpoints: readonly SignedCheckpoint[],
  expectedRootPrev: string | null,
  expectedFirstPrevCheckpoint: string | null,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): string | null | undefined {
  const prevHash = cp.claims.prevCheckpointHash;
  if (prevHash === null || prevHash === expectedFirstPrevCheckpoint) return expectedRootPrev;
  for (const other of checkpoints) {
    if (other === cp) continue;
    try {
      if (identity.checkpointHash(other) === prevHash) return other.claims.chainHeadHash;
    } catch {
      continue;
    }
  }
  return undefined;
}

/**
 * Receipts on this checkpoint's chain segment. Membership is the prev-hash
 * link, not receipt time. Null when that link cannot be authenticated.
 * `chainHeadHash === null` is an authenticated empty segment.
 */
const CHAIN_PREV_MISSING = "the previous checkpoint is not in the set";
const CHAIN_FORK = "more than one receipt names the same predecessor";
const CHAIN_UNNAMED = "the authenticated chain segment could not be named";

type ChainSegment = { records: PresentedRecord[] | null; reason: string | null };

function receiptsOnAuthenticatedChain(
  receipts: readonly PresentedRecord[],
  cp: SignedCheckpoint,
  checkpoints: readonly SignedCheckpoint[],
  expectedRootPrev: string | null,
  expectedFirstPrevCheckpoint: string | null,
  pop: Population,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): ChainSegment {
  if (cp.claims.chainHeadHash === null) return { records: [], reason: null };
  const start = identity.chainSegmentStart(cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint);
  if (start === undefined) return { records: null, reason: CHAIN_PREV_MISSING };
  const byPrev = new Map<string | null, number[]>();
  receipts.forEach((record, index) => {
    const prev = identity.recordPrevHash(record, pop);
    const list = byPrev.get(prev);
    if (list) list.push(index);
    else byPrev.set(prev, [index]);
  });
  const segment: PresentedRecord[] = [];
  const seen = new Set<number>();
  let prev: string | null = start;
  const head = cp.claims.chainHeadHash;
  while (segment.length <= receipts.length) {
    const raw = byPrev.get(prev) ?? [];
    const unseen = raw.filter((index) => !seen.has(index));
    if (raw.length > 0 && unseen.length === 0) return { records: null, reason: CHAIN_UNNAMED };
    if (unseen.length === 0) return { records: null, reason: CHAIN_UNNAMED };
    if (unseen.length !== 1) return { records: null, reason: CHAIN_FORK };
    const index = unseen[0]!;
    const record = receipts[index]!;
    const digest = identity.recordDigest(record, pop);
    if (digest === null) return { records: null, reason: CHAIN_UNNAMED };
    seen.add(index);
    segment.push(record);
    if (digest === head) return { records: segment, reason: null };
    prev = digest;
  }
  return { records: null, reason: CHAIN_UNNAMED };
}

/**
 * Internal hash, verify, chain and grammar operations of one audit identity.
 * The default object is SHA-256. Callers of the package cannot choose another
 * object in this revision: the three walk functions take it only as an
 * internal argument, and the package root does not export the type or the
 * default.
 */
type AuditIdentity = {
  hashClaimRefusal: typeof hashClaimRefusal;
  malformedHashDetail: (field: string, value: unknown) => string;
  recordPrevHash: (record: PresentedRecord, pop: Population) => string | null;
  recordDigest: (record: PresentedRecord, pop: Population) => string | null;
  recordAttestedByPins: (r: PresentedRecord, pins: readonly string[], pop: Population) => boolean;
  chainSegmentStart: (
    cp: SignedCheckpoint,
    checkpoints: readonly SignedCheckpoint[],
    expectedRootPrev: string | null,
    expectedFirstPrevCheckpoint: string | null,
  ) => string | null | undefined;
  receiptsOnAuthenticatedChain: (
    receipts: readonly PresentedRecord[],
    cp: SignedCheckpoint,
    checkpoints: readonly SignedCheckpoint[],
    expectedRootPrev: string | null,
    expectedFirstPrevCheckpoint: string | null,
    pop: Population,
  ) => ChainSegment;
  checkpointHash: (cp: SignedCheckpoint) => string;
  receiptHash: (receipt: SignedReceipt) => string;
  decisionRecordHash: (record: SignedDecisionRecord) => string;
  verifyCheckpoint: (cp: SignedCheckpoint) => boolean;
  verifyCheckpointUnderPin: (
    cp: SignedCheckpoint,
    pin: string,
    observe?: (claims: CheckpointClaims) => void,
  ) => boolean;
  checkpointAttestedByPins: (cp: SignedCheckpoint, pins: readonly string[]) => boolean;
  verifyDecisionRecord: (record: SignedDecisionRecord, pin?: string) => boolean;
  findCheckpointChainBreak: typeof findCheckpointChainBreak;
  findEquivocation: typeof findEquivocation;
  findReceiptChainBreak: typeof findReceiptChainBreak;
  findDecisionRecordChainBreak: typeof findDecisionRecordChainBreak;
  orderByIssuerChain: typeof orderByIssuerChain;
  pinnedKeys: (pin: string | readonly string[]) => { usable: Buffer[]; unreadable: number };
  pinPemsOf: (pin: string | readonly string[]) => string[];
  toSpkiDer: (pem: string) => Buffer | null;
  carriedMatches: (carried: unknown, pinPem: string) => boolean;
  receiptBelongsToPin: (r: SignedReceipt, pins: readonly string[]) => boolean;
  verifyReceiptUnderPin: typeof verifyReceiptUnderPin;
  checkpointChainHeadHash: (cp: SignedCheckpoint) => string | null;
  /**
   * True when every record and checkpoint the core gets was verified before it,
   * so there is no issuer pin to read: attestation is membership. False reads
   * `issuerTrust` at each place, as often and in the order it always was.
   */
  readonly attestsByMembership: boolean;
  verifyingRecordPems: (r: PresentedRecord, pins: readonly string[], pop: Population) => string[];
  verifyingCheckpointPems: (cp: SignedCheckpoint, pins: readonly string[]) => string[];
  initialExpectedRootPrev: () => string | null;
  expectedRootPrevFromAnchor: (anchor: SignedCheckpoint) => string | null;
  verifyEffectExtract: (extract: SignedEffectExtract, pin?: string) => boolean;
  effectExtractEncodeRefusal: (extract: SignedEffectExtract) => string | null;
  /**
   * Called when the core produces `window-coverage` with id `anchor` from the
   * anchor link check. An own `undefined` on the SHA-256 identity, so that run
   * reads no inherited member.
   */
  noteAnchorLinkFailure: (() => void) | undefined;
};

const SHA256_AUDIT_IDENTITY: AuditIdentity = {
  noteAnchorLinkFailure: undefined,
  hashClaimRefusal,
  malformedHashDetail: (field, value) =>
    `${field} ${JSON.stringify(value)} is not 64-character lowercase hex SHA-256`,
  recordPrevHash: (record, pop) => recordPrevHash(record, pop, SHA256_AUDIT_IDENTITY),
  recordDigest: (record, pop) => recordDigest(record, pop, SHA256_AUDIT_IDENTITY),
  recordAttestedByPins: (r, pins, pop) => recordAttestedByPins(r, pins, pop, SHA256_AUDIT_IDENTITY),
  chainSegmentStart: (cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint) =>
    chainSegmentStart(cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, SHA256_AUDIT_IDENTITY),
  receiptsOnAuthenticatedChain: (receipts, cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, pop) =>
    receiptsOnAuthenticatedChain(
      receipts,
      cp,
      checkpoints,
      expectedRootPrev,
      expectedFirstPrevCheckpoint,
      pop,
      SHA256_AUDIT_IDENTITY,
    ),
  checkpointHash,
  receiptHash,
  decisionRecordHash,
  verifyCheckpoint: (cp) => verifyCheckpoint(cp),
  verifyCheckpointUnderPin,
  checkpointAttestedByPins: (cp, pins) => checkpointAttestedByPins(cp, pins, SHA256_AUDIT_IDENTITY),
  verifyDecisionRecord,
  findCheckpointChainBreak,
  findEquivocation,
  findReceiptChainBreak,
  findDecisionRecordChainBreak,
  orderByIssuerChain,
  pinnedKeys,
  pinPemsOf,
  toSpkiDer,
  carriedMatches,
  receiptBelongsToPin,
  verifyReceiptUnderPin,
  checkpointChainHeadHash: (cp) => cp.claims.chainHeadHash,
  attestsByMembership: false,
  verifyingRecordPems: (r, pins, pop) =>
    pins.filter((pem) =>
      isDecisionRecord(r, pop) ? verifyDecisionRecord(r, pem) : verifyReceiptUnderPin(r, pem, receiptObserver(r)),
    ),
  verifyingCheckpointPems: (cp, pins) =>
    pins.filter((pem) => verifyCheckpointUnderPin(cp, pem, checkpointObserver(cp))),
  initialExpectedRootPrev: () => null,
  expectedRootPrevFromAnchor: (anchor) => anchor.claims.chainHeadHash,
  verifyEffectExtract,
  effectExtractEncodeRefusal,
};

export function receiptsInWindow<T extends { claims: { timestampMs: number } }>(
  receipts: T[],
  cp: SignedCheckpoint,
): T[] {
  return receipts.filter((r) => inCheckpointWindow(r.claims.timestampMs, cp));
}

/**
 * Verification answers whether an object is good for anything; when the answer
 * is no, this asks whether the reason was a bound this profile names
 * (MUST-T4-18, MUST-T4-19) rather than a signature verdict. An operator reading
 * "signature failed" for an input the decoder refused cannot tell a limit from
 * a forgery.
 *
 * The question is asked of the bytes rather than caught from the verifier on
 * purpose: a verifier that threw would put every one of its callers a forgotten
 * try/catch away from a crash, which is how a 65KB checkpoint took a whole
 * audit down between one revision and the next. Forgetting to ask here costs a
 * less specific message, never an exception.
 */
function verifiesOrRefusal(
  check: () => boolean,
  coseHex?: string | null,
): { ok: boolean; refusal: string | null } {
  const ok = check();
  return { ok, refusal: ok ? null : coseDecodeRefusalHex(coseHex) };
}

/**
 * The refusal that keeps a presented record out of every count, or null.
 * A refused object is attested nowhere, covers no settlement and adds to no
 * total, whether or not an issuer key is pinned; only the chain walk still
 * sees it, so it can name it.
 */
function recordRefusal(r: PresentedRecord, pop: Population): string | null {
  const decode = coseDecodeRefusalHex(r.coseHex);
  if (decode !== null) return decode;
  return isDecisionRecord(r, pop) ? null : receiptEncodeRefusal(r);
}

function manifestHashIfReadable(m: SignedManifest): string | null {
  try {
    return manifestHash(m);
  } catch {
    return null;
  }
}

/**
 * Issuer order is the prevReceiptHash chain, not the order the receipts
 * were presented. Presentation is a bag; the chain is rebuilt from the
 * links, then walked.
 */
export function orderByIssuerChain(
  receipts: SignedReceipt[],
  expectedRootPrev: string | null = null,
): {
  ordered: SignedReceipt[];
  leftover: SignedReceipt[];
} {
  if (receipts.length === 0) {
    return { ordered: [], leftover: [] };
  }
  // Tracked by position, not by object identity: one receipt object presented
  // twice is two occurrences to every other check in this file, and a Set of
  // objects folded them into one here, so the walk and the counts that read
  // it saw fewer receipts than were submitted.
  // Out of scope: a prevReceiptHash accessor that returns a different value on every read.
  const remaining = new Set<number>(receipts.map((_, i) => i));
  const byPrev = new Map<string | null, number[]>();
  const starts: number[] = [];
  receipts.forEach((receipt, i) => {
    const prev = receipt.claims.prevReceiptHash;
    if (prev === expectedRootPrev) {
      starts.push(i);
    }
    const list = byPrev.get(prev);
    if (list) {
      list.push(i);
    } else {
      byPrev.set(prev, [i]);
    }
  });
  const ordered: SignedReceipt[] = [];
  let current: number | null = starts.length === 1 ? starts[0]! : null;
  while (current !== null && remaining.has(current)) {
    remaining.delete(current);
    ordered.push(receipts[current]);
    let nextHash: string | null = null;
    try {
      nextHash = receiptHash(receipts[current]);
    } catch {
      break;
    }
    const nexts = (byPrev.get(nextHash) ?? []).filter((i) => remaining.has(i));
    if (nexts.length !== 1) {
      break;
    }
    current = nexts[0]!;
  }
  return { ordered, leftover: [...remaining].map((i) => receipts[i]) };
}

function receiptVerifiesForChain(receipt: SignedReceipt, pinPems?: readonly string[]): boolean {
  if (blindedAudience.has(receipt)) {
    const pins = pinPems && pinPems.length > 0 ? pinPems : [receipt.publicKeyPem];
    return receiptAttestedByPins(receipt, pins);
  }
  if (blindedGaps.has(receipt)) return false;
  if (pinPems && pinPems.length > 0) {
    const observe = receiptObserver(receipt);
    return pinPems.some((pem) => toSpkiDer(pem) !== null && verifyReceiptUnderPin(receipt, pem, observe));
  }
  return verifyReceipt(receipt);
}

export function findReceiptChainBreak(
  receipts: SignedReceipt[],
  pinPems?: readonly string[],
  expectedRootPrev: string | null = null,
): Finding | null {
  const { ordered, leftover } = orderByIssuerChain(receipts, expectedRootPrev);
  if (leftover.length > 0) {
    return {
      code: "receipt-chain-break",
      id: leftover[0].claims.nonce,
      detail: `receipt chain could not place nonce=${leftover[0].claims.nonce}; issuer order is the prevReceiptHash links, not presentation order`,
    };
  }
  for (let i = 0; i < ordered.length; i += 1) {
    if (ordered[i].encoding !== "cose") {
      return {
        code: "receipt-chain-break",
        id: ordered[i].claims.nonce,
        detail: `receipt ${i} refused: receipt-not-cose - outside the core profile (MUST-T4-1), not a signature verdict`,
      };
    }
    const v = verifiesOrRefusal(() => receiptVerifiesForChain(ordered[i], pinPems), ordered[i].coseHex);
    const jcs = v.ok ? null : receiptEncodeRefusal(ordered[i]);
    if (v.refusal !== null || jcs !== null) {
      return {
        code: "receipt-chain-break",
        id: ordered[i].claims.nonce,
        detail:
          v.refusal !== null
            ? `receipt ${i} refused: ${v.refusal} - a named refusal of the presented object, not a signature verdict`
            : `receipt ${i} refused: ${jcs} - not a signature verdict`,
      };
    }
    if (!v.ok) {
      return {
        code: "receipt-chain-break",
        id: ordered[i].claims.nonce,
        detail: `receipt ${i} signature failed`,
      };
    }
    let expected: string | null = expectedRootPrev;
    if (i > 0) {
      try {
        expected = receiptHash(ordered[i - 1]);
      } catch (err) {
        const name = err instanceof Error && err.message !== "" ? err.message : "unencodable";
        return {
          code: "receipt-chain-break",
          id: ordered[i - 1].claims.nonce,
          detail: `receipt ${i - 1} refused: ${name} - not a signature verdict`,
        };
      }
    }
    if (ordered[i].claims.prevReceiptHash !== expected) {
      return {
        code: "receipt-chain-break",
        id: ordered[i].claims.nonce,
        detail: `receipt ${i} prevReceiptHash does not match prior receipt`,
      };
    }
  }
  return null;
}

function pluralWord(word: string): string {
  return `${word}s`;
}

/** "a rail key", "an effect-extract key": the article follows the noun. */
function withArticle(word: string): string {
  return `${/^[aeiou]/i.test(word) ? "an" : "a"} ${word}`;
}

function groupItemsByRef<T extends { ref: string }>(items: readonly T[]): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const group = groups.get(item.ref);
    if (group) group.push(item);
    else groups.set(item.ref, [item]);
  }
  return groups;
}

function pushDuplicateRefsFromGroups(
  groups: Map<string, Array<{ ref: string; id: string; side: string }>>,
  findings: Finding[],
): Set<string> {
  const dupes = new Set<string>();
  for (const [ref, group] of groups) {
    if (group.length > 1) {
      dupes.add(ref);
      findings.push({
        code: "duplicate-ref",
        id: ref,
        detail: `${group.find((x) => x.ref === ref)?.side ?? "item"} ref ${ref} appears ${group.length} times`,
      });
    }
  }
  return dupes;
}

function pushDuplicateRefs(
  items: Array<{ ref: string; id: string; side: string }>,
  findings: Finding[],
): Set<string> {
  return pushDuplicateRefsFromGroups(groupItemsByRef(items), findings);
}

/**
 * Defects the submitted receipts have on their own terms: a settled receipt that
 * names no rail ref, and two receipts claiming the same one. Neither is a claim
 * about who signed them, so neither depends on a trust root - and an unreadable
 * pin used to take both down with it, quietly simplifying the picture.
 */
export function findReceiptSelfConsistency(receipts: SignedReceipt[]): Finding[] {
  return [...findReceiptDefects(receipts), ...findReceiptRefClashes(receipts), ...findReceiptNonceClashes(receipts)];
}

/**
 * Defects keyed by the offending receipt's own nonce. These accuse nobody else,
 * so they are reported for every receipt submitted - a receipt the verifier
 * rejected can still be malformed, and saying so costs the honest side nothing.
 */
export function findReceiptDefects(receipts: SignedReceipt[]): Finding[] {
  const findings: Finding[] = [];
  for (const r of receipts.filter(isSettled)) {
    if (claimHidden(r, "x402PaymentRef")) {
      pushAbsent(findings, "settled-without-ref", r.claims.nonce, r, ["x402PaymentRef"]);
      continue;
    }
    if (receiptRef(r) === null) {
      findings.push({
        code: "settled-without-ref",
        id: r.claims.nonce,
        detail: `settled receipt nonce=${r.claims.nonce} has null rail ref`,
      });
    }
  }
  return findings;
}

/**
 * A clash between two receipts, keyed by the rail ref they share. That ref may
 * be one the honest issuer legitimately used, so this question is asked only of
 * the receipts the verifier accepts.
 */
export function findReceiptRefClashes(receipts: SignedReceipt[]): Finding[] {
  const findings: Finding[] = [];
  const withRef = receipts
    .filter(isSettled)
    .filter((r) => {
      if (!claimHidden(r, "x402PaymentRef")) return true;
      pushAbsent(findings, "duplicate-ref", r.claims.nonce, r, ["x402PaymentRef"]);
      return false;
    })
    .map((r) => ({ ref: receiptRef(r), id: r.claims.nonce, side: "receipt" as const }))
    .filter((x): x is typeof x & { ref: string } => typeof x.ref === "string");
  pushDuplicateRefs(withRef, findings);
  return findings;
}

/**
 * A nonce on more than one settled receipt is the issuer breaking nonce
 * uniqueness (MUST-T3-1). When the receipts with that nonce also share one
 * ref, `duplicate-ref` already reports them: do not report `duplicate-nonce`
 * in addition for that group.
 */
export function findReceiptNonceClashes(receipts: SignedReceipt[]): Finding[] {
  const findings: Finding[] = [];
  const byNonce = new Map<string, SignedReceipt[]>();
  for (const receipt of receipts.filter(isSettled)) {
    const group = byNonce.get(receipt.claims.nonce);
    if (group) group.push(receipt);
    else byNonce.set(receipt.claims.nonce, [receipt]);
  }
  for (const [nonce, group] of byNonce) {
    if (group.length < 2) continue;
    const refs = group.map((receipt) => receiptRef(receipt));
    const shared = refs[0];
    if (shared !== undefined && shared !== null && refs.every((ref) => ref === shared)) continue;
    findings.push({
      code: "duplicate-nonce",
      id: nonce,
      detail: `nonce ${nonce} appears on settled receipts for refs ${refs.map((ref) => ref ?? "null").join(", ")}`,
    });
  }
  return findings;
}

export type SettlementBoundary = {
  windowStartMs: number;
  windowEndMs: number;
  clockSkewMs: number;
  /** Set when a following window was presented and verified. */
  nextRows?: readonly PresentedRow[];
  /** Set when a preceding window was presented and verified. */
  prevRows?: readonly PresentedRow[];
  /** The following extract's own window start; the facing band is measured from it. */
  nextWindowStartMs?: number;
  /** The preceding extract's own window end; the facing band is measured from it. */
  prevWindowEndMs?: number;
};

function clockSkewOf(extract: PresentedExtract, pop: Population): number {
  if (!isEffectExtract(extract, pop) && typeof extract.body.clockSkewMs === "number") {
    return extract.body.clockSkewMs;
  }
  return DEFAULT_CLOCK_SKEW_MS;
}

export function findSettlementMatches(
  receipts: SignedReceipt[],
  settlements: RailSettlement[],
  boundary?: SettlementBoundary,
): Finding[] {
  return classifySettlementMatches(receipts, settlements, boundary).findings;
}

/** The classes the reconciliation itself assigns; the population above them is the caller's to count. */
type MatchCounts = {
  receipts: Omit<AuditCounts["receipts"], "submitted" | "attested" | "covering" | "inScope">;
  settlements: AuditCounts["settlements"];
};

/**
 * The counts for a reconciliation that did not run: every settled receipt and
 * every row is `unreconciled`, and no other class is claimed.
 */
function unreconciledCounts(
  receipts: PresentedRecord[],
  settlements: PresentedRow[],
  profile: ReconciliationProfile<PresentedRecord, PresentedRow> = SPEND_PROFILE as ReconciliationProfile<
    PresentedRecord,
    PresentedRow
  >,
): MatchCounts {
  const settled = receipts.filter((r) => profile.expectsRow(r)).length;
  return {
    receipts: {
      aborted: receipts.length - settled,
      settled,
      matched: 0,
      deferred: 0,
      carried: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: settled,
    },
    settlements: {
      rows: settlements.length,
      matched: 0,
      deferred: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: settlements.length,
    },
  };
}

function recordMoney(record: PresentedRecord): { amount: string; currency: string } | null {
  const claims = record.claims;
  if (
    "amount" in claims &&
    "currency" in claims &&
    typeof claims.amount === "string" &&
    typeof claims.currency === "string"
  ) {
    return { amount: claims.amount, currency: claims.currency };
  }
  return null;
}

function rowMoney(row: PresentedRow): { amount: string; currency: string } | null {
  if (
    "amount" in row &&
    "currency" in row &&
    typeof row.amount === "string" &&
    typeof row.currency === "string"
  ) {
    return { amount: row.amount, currency: row.currency };
  }
  return null;
}

/**
 * The facing band at a shared edge: previous window ends at `sharedMs`,
 * following window starts there. Same numbers the adjacent-row walk uses.
 */
function facingBand(
  side: "prev" | "next",
  sharedMs: number,
  clockSkewMs: number,
): { rowFromMs: number; rowToMs: number } {
  return side === "prev"
    ? { rowFromMs: sharedMs - clockSkewMs, rowToMs: sharedMs }
    : { rowFromMs: sharedMs, rowToMs: sharedMs + clockSkewMs };
}

/**
 * an adjacent extract carries a receipt only through the row its own audit defers: the band facing this window, with the receipt's amount and currency
 */
function adjacentNamesReceipt(
  receipt: PresentedRecord,
  ref: string,
  rows: readonly PresentedRow[] | undefined,
  inFacingBand: (row: PresentedRow) => boolean,
): boolean {
  if (!rows) return false;
  return rows.some((row) => {
    if (row.ref !== ref || !inFacingBand(row)) return false;
    const left = recordMoney(receipt);
    const right = rowMoney(row);
    // Decision rows and records have no amount/currency; band + ref are enough.
    if (left === null || right === null) return true;
    return left.amount === right.amount && left.currency === right.currency;
  });
}

function spendClaimAmount(record: PresentedRecord): unknown {
  return "amount" in record.claims ? record.claims.amount : undefined;
}

function rowAmount(row: PresentedRow): unknown {
  return "amount" in row ? row.amount : undefined;
}

/** Step 9 still names an amount outside the grammar when the other side is empty. */
function noteUnreadableAmount(findings: Finding[], ref: string, amount: unknown): void {
  if (isValidAmountText(amount)) return;
  findings.push({
    code: "malformed-amount",
    id: ref,
    detail: `ref ${ref} carries the amount ${JSON.stringify(amount)}, which is not an integer`,
  });
}

function classifySettlementMatches(
  receipts: PresentedRecord[],
  settlements: PresentedRow[],
  boundary?: SettlementBoundary,
  profile: ReconciliationProfile<PresentedRecord, PresentedRow> = SPEND_PROFILE as ReconciliationProfile<
    PresentedRecord,
    PresentedRow
  >,
  withholdReceiptTimes = false,
  receiptTimeHidden: (record: PresentedRecord) => boolean = () => false,
): { findings: Finding[]; counts: MatchCounts; carried: EdgeRef[]; deferredRows: DeferredRow[]; matched: string[] } {
  const findings: Finding[] = [];
  const carried: EdgeRef[] = [];
  const deferredRows: DeferredRow[] = [];
  const matched: string[] = [];
  const settled = receipts.filter((r) => profile.expectsRow(r));
  const refusalRefs = new Set(
    receipts
      .filter((r) => !profile.expectsRow(r))
      .map((r) => profile.recordRef(r))
      .filter((ref): ref is string => typeof ref === "string"),
  );

  const receiptItems = settled
    .map((r) => ({ ref: profile.recordRef(r), id: r.claims.nonce, side: profile.words.record, receipt: r }))
    .filter((x): x is typeof x & { ref: string } => typeof x.ref === "string");
  const settlementItems = settlements.map((s) => ({
    ref: s.ref,
    id: s.ref,
    side: profile.words.row,
    settlement: s,
  }));

  // Reported by findReceiptRefClashes over the accepted set; here the set is
  // only needed to know which refs the aggregate walk covers.
  const receiptGroups = groupItemsByRef(receiptItems);
  const settlementGroups = groupItemsByRef(settlementItems);
  const dupeReceipt = pushDuplicateRefsFromGroups(receiptGroups, []);
  const dupeSettlement = pushDuplicateRefsFromGroups(settlementGroups, findings);
  const skip = new Set<string>([...dupeReceipt, ...dupeSettlement]);

  const hiddenReceipts = settled.filter(
    (r) => claimHidden(r, "x402PaymentRef") && typeof profile.recordRef(r) !== "string",
  );
  const hiddenCandidates: Array<{ ref: string; settlement: PresentedRow }> = [];
  const counts: MatchCounts = {
    receipts: {
      aborted: receipts.length - settled.length,
      settled: settled.length,
      matched: 0,
      deferred: 0,
      carried: 0,
      // A settled receipt naming no ref has nothing on the rail side it could
      // pair with; `settled-without-ref` and `receipt-without-settlement` name
      // it, and the class keeps the identity whole. A hidden ref is absent,
      // not null. It starts outside this count and is placed by the fit below.
      unmatched: settled.length - receiptItems.length - hiddenReceipts.length,
      repeated: 0,
      unreconciled: 0,
    },
    settlements: {
      rows: settlements.length,
      matched: 0,
      deferred: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: 0,
    },
  };

  // A ref that repeats on both sides is skipped by the ref-keyed match below,
  // and step 9 compares the totals. A repeated ref whose other side has no
  // record at all is step 8's completeness finding, whatever the amounts;
  // the boundary allowance applies to each of those records as it does to a
  // single ref. Step 9 does not replace that finding. An amount outside the
  // grammar is still `malformed-amount` on that ref. `===` cannot see NaN,
  // so that ref stays in the repeated class and the sum reads nothing.
  const countedRepeated = new Set<string>();
  const oneSidedReceipts: Array<{ ref: string; receipt: PresentedRecord }> = [];
  const oneSidedRows: Array<{ ref: string; settlement: PresentedRow }> = [];
  for (const ref of skip) {
    const recordGroup = (receiptGroups.get(ref) ?? []).filter((item) => item.ref === ref);
    const rowGroup = (settlementGroups.get(ref) ?? []).filter((item) => item.ref === ref);
    if (recordGroup.length > 0 && rowGroup.length > 0) {
      countedRepeated.add(ref);
      // A hidden currency could belong to any currency, so the whole group stays
      // open. A hidden amount whose currency is in the clear leaves only that
      // currency open: the others are still totalled and compared.
      const hiddenCurrency = recordGroup.some((item) => claimHidden(item.receipt, "currency"));
      const openCurrencies = new Set<unknown>(
        recordGroup
          .filter((item) => claimHidden(item.receipt, "amount"))
          .map((item) => (item.receipt.claims as { currency?: unknown }).currency),
      );
      if (hiddenCurrency || openCurrencies.size > 0) {
        const finding = disclosureAbsent("step 9 aggregate", ref);
        findings.push(finding);
        if (disclosureNotesOpen()) {
          for (const item of recordGroup) {
            const claims: string[] = [];
            if (claimHidden(item.receipt, "amount")) claims.push("amount");
            if (claimHidden(item.receipt, "currency")) claims.push("currency");
            rememberDisclosureGap(finding, "step 9 aggregate", item.receipt, claims);
          }
        }
      }
      const closed = (currency: unknown): boolean => !hiddenCurrency && !openCurrencies.has(currency);
      const comparedRecords = recordGroup.filter((item) => closed((item.receipt.claims as { currency?: unknown }).currency));
      const comparedRows = rowGroup.filter((item) => closed((item.settlement as { currency?: unknown }).currency));
      if (!hiddenCurrency && (comparedRecords.length > 0 || comparedRows.length > 0)) for (const f of profile.aggregate(
        ref,
        comparedRecords.map((item) => item.receipt),
        comparedRows.map((item) => item.settlement),
      )) {
        findings.push({
          code: f.code as FindingCode,
          id: f.id,
          detail: f.detail,
          ...(f.severity ? { severity: f.severity } : {}),
        });
      }
    } else if (recordGroup.length > 0) {
      if (profile.id === SPEND_PROFILE.id) {
        for (const item of recordGroup) {
          if (claimHidden(item.receipt, "amount")) continue;
          noteUnreadableAmount(findings, ref, spendClaimAmount(item.receipt));
        }
      }
      for (const item of recordGroup) oneSidedReceipts.push({ ref, receipt: item.receipt });
    } else if (rowGroup.length > 0) {
      if (profile.id === SPEND_PROFILE.id) {
        for (const item of rowGroup) noteUnreadableAmount(findings, ref, rowAmount(item.settlement));
      }
      for (const item of rowGroup) oneSidedRows.push({ ref, settlement: item.settlement });
    } else {
      countedRepeated.add(ref);
    }
  }
  counts.receipts.repeated = receiptItems.filter((item) => countedRepeated.has(item.ref)).length;
  counts.settlements.repeated = settlementItems.filter((item) => countedRepeated.has(item.ref)).length;

  const receiptsByRef = new Map<string, PresentedRecord>();
  for (const [ref, group] of receiptGroups) {
    if (!skip.has(ref)) {
      receiptsByRef.set(ref, group[0]!.receipt);
    }
  }
  const settlementsByRef = new Map<string, PresentedRow>();
  for (const [ref, group] of settlementGroups) {
    if (!skip.has(ref)) {
      settlementsByRef.set(ref, group[0]!.settlement);
    }
  }

  // The rail settles first and the issuer signs after, so an honest payment
  // can straddle either edge; each adjacent extract resolves the receipt
  // side of its own edge.
  const consecutive = boundary?.nextRows !== undefined;
  const consecutivePrev = boundary?.prevRows !== undefined;
  const lowerCut = boundary ? boundary.windowStartMs + boundary.clockSkewMs : null;
  const upperCut = boundary ? boundary.windowEndMs - boundary.clockSkewMs : null;
  // The window is half-open, so "within clockSkewMs" is a distance below clockSkewMs from the nearest instant inside it:
  // t < start + skew at the opening edge, t >= end - skew at the closing edge, and a zero allowance defers nothing.
  // A zero allowance defers nothing. `t >= end - 0` is every timestamp at
  // or past the excluded end, which is outside the window, not inside a band.
  const skew = boundary?.clockSkewMs ?? 0;
  const nearOpen = (ts: number) => skew > 0 && lowerCut !== null && ts < lowerCut;
  const nearClose = (ts: number) => skew > 0 && upperCut !== null && ts >= upperCut;

  const classifyUnmatchedRow = (ref: string, s: PresentedRow): void => {
    if (nearOpen(s.timestampMs) || nearClose(s.timestampMs)) {
      counts.settlements.deferred += 1;
      deferredRows.push({
        ref,
        edges: [
          ...(nearOpen(s.timestampMs) ? (["opening"] as const) : []),
          ...(nearClose(s.timestampMs) ? (["closing"] as const) : []),
        ],
      });
      findings.push({
        code: "boundary-deferred",
        id: ref,
        severity: "warn",
        detail: nearOpen(s.timestampMs)
          ? `${profile.words.row} ${s.ref} sits inside the opening δ (${boundary!.clockSkewMs} ms) and is unmatched; deferred rather than ${profile.codes.rowWithoutRecord}`
          : `${profile.words.row} ${s.ref} sits inside the closing δ (${boundary!.clockSkewMs} ms) and is unmatched; deferred rather than ${profile.codes.rowWithoutRecord}`,
        needs: { evidence: "receipts", ref },
      });
      return;
    }
    if (hiddenReceipts.length > 0) {
      hiddenCandidates.push({ ref, settlement: s });
      return;
    }
    counts.settlements.unmatched += 1;
    const againstRefusal = refusalRefs.has(ref);
    findings.push({
      code: (againstRefusal ? profile.codes.rowAgainstRefusal : profile.codes.rowWithoutRecord) as FindingCode,
      id: ref,
      detail: againstRefusal ? profile.rowAgainstRefusalDetail(s) : profile.rowWithoutRecordDetail(s),
    });
  };

  for (const item of oneSidedRows) classifyUnmatchedRow(item.ref, item.settlement);

  for (const [ref, s] of settlementsByRef) {
    const r = receiptsByRef.get(ref);
    if (!r) {
      classifyUnmatchedRow(ref, s);
      continue;
    }
    counts.settlements.matched += 1;
    counts.receipts.matched += 1;
    matched.push(ref);
    const amountHidden = claimHidden(r, "amount");
    const currencyHidden = claimHidden(r, "currency");
    if (amountHidden || currencyHidden) {
      // The comparison that cannot be made is reported apart from a difference
      // that can be read: a visible field that differs is still a mismatch.
      const read: string[] = [];
      if (amountHidden) read.push("amount");
      if (currencyHidden) read.push("currency");
      pushAbsent(findings, "step 8 match", ref, r, read);
      const row = s as { amount?: unknown; currency?: unknown };
      const shown = r.claims as { amount?: unknown; currency?: unknown };
      const differs: string[] = [];
      if (!amountHidden && row.amount !== shown.amount) {
        differs.push(`amount ${String(row.amount)} != receipt ${String(shown.amount)}`);
      }
      if (!currencyHidden && row.currency !== shown.currency) {
        differs.push(`currency ${String(row.currency)} != receipt ${String(shown.currency)}`);
      }
      if (differs.length > 0) {
        findings.push({
          code: profile.codes.bindFailure as FindingCode,
          id: ref,
          detail: `settlement ${ref} ${differs.join(", ")}; the other field has no disclosure`,
        });
      }
    } else {
      const bound = profile.bind(r, s);
      if (!bound.ok) {
        findings.push({
          code: (bound.code ?? profile.codes.bindFailure) as FindingCode,
          id: ref,
          detail: bound.detail,
        });
      }
    }
    if ("beneficiary" in s && typeof s.beneficiary === "string" && claimHidden(r, "payee")) {
      pushAbsent(findings, "beneficiary", ref, r, ["payee"]);
    } else if (
      "beneficiary" in s &&
      typeof s.beneficiary === "string" &&
      "payee" in r.claims &&
      r.claims.payee !== s.beneficiary
    ) {
      findings.push({
        code: "beneficiary-mismatch",
        id: ref,
        detail: `settlement ${ref} beneficiary ${JSON.stringify(s.beneficiary)} != receipt payee ${JSON.stringify(r.claims.payee)}`,
      });
    }
  }

  /**
   * A hidden ref may account for a row only when every comparable field fits.
   * Amount still in the clear: a unique mutual fit is a conditional match.
   * Amount hidden: the receipt accounted for the row and is not a match.
   * Anything still fitting more than one side is named and not chosen.
   * Order of the input rows does not change the result.
   */
  function fieldsFit(receipt: PresentedRecord, row: PresentedRow): boolean {
    if (profile.id !== SPEND_PROFILE.id) return false;
    const claims = receipt.claims;
    if (!claimHidden(receipt, "amount")) {
      const amount = "amount" in claims ? claims.amount : undefined;
      const rowAmountText = "amount" in row ? row.amount : undefined;
      if (amount !== rowAmountText) return false;
    }
    if (!claimHidden(receipt, "currency")) {
      const currency = "currency" in claims ? claims.currency : undefined;
      const rowCurrency = "currency" in row ? row.currency : undefined;
      if (currency !== rowCurrency) return false;
    }
    if (!claimHidden(receipt, "payee") && "beneficiary" in row && typeof row.beneficiary === "string") {
      const payee = "payee" in claims ? claims.payee : undefined;
      if (payee !== row.beneficiary) return false;
    }
    if (boundary !== undefined) {
      if (row.timestampMs < boundary.windowStartMs || row.timestampMs >= boundary.windowEndMs) return false;
      const ts = "timestampMs" in claims ? claims.timestampMs : undefined;
      if (typeof ts !== "number" || ts < boundary.windowStartMs || ts >= boundary.windowEndMs) return false;
    }
    return true;
  }

  function accountHiddenRefs(): void {
    const openReceipts = hiddenReceipts.map((receipt, index) => ({ receipt, index }));
    const assignedReceipts = new Set<number>();
    // Rows are tracked by identity, not by ref: two rows may share a ref.
    const assignedRows = new Set<(typeof hiddenCandidates)[number]>();
    const pairs: Array<{ receipt: PresentedRecord; row: { ref: string; settlement: PresentedRow } }> = [];
    let progressed = true;
    while (progressed) {
      progressed = false;
      for (const rec of openReceipts) {
        if (assignedReceipts.has(rec.index)) continue;
        const fits = hiddenCandidates.filter((row) => !assignedRows.has(row) && fieldsFit(rec.receipt, row.settlement));
        if (fits.length !== 1) continue;
        const row = fits[0]!;
        const fitters = openReceipts.filter(
          (other) => !assignedReceipts.has(other.index) && fieldsFit(other.receipt, row.settlement),
        );
        if (fitters.length !== 1) continue;
        assignedReceipts.add(rec.index);
        assignedRows.add(row);
        pairs.push({ receipt: rec.receipt, row });
        progressed = true;
      }
    }
    const paired = [...pairs].sort((a, b) => (a.row.ref < b.row.ref ? -1 : a.row.ref > b.row.ref ? 1 : 0));
    for (const pair of paired) {
      // Amount still disclosed: the row was paired on the payment facts. The
      // hidden ref is a conditional match. Amount hidden: any figure fits, so
      // this is not a match. The report names the receipt that accounted for
      // the row, and the count stays out of `matched`.
      if (claimHidden(pair.receipt, "amount")) {
        counts.settlements.unmatched += 1;
        counts.receipts.unmatched += 1;
        const nonce =
          "nonce" in pair.receipt.claims && typeof pair.receipt.claims.nonce === "string"
            ? pair.receipt.claims.nonce
            : "receipt";
        const used: string[] = [];
        if (!claimHidden(pair.receipt, "currency")) used.push("currency");
        // Payee takes part only when the row names a beneficiary to compare it with.
        const beneficiary = (pair.row.settlement as { beneficiary?: unknown }).beneficiary;
        if (!claimHidden(pair.receipt, "payee") && typeof beneficiary === "string") used.push("payee");
        if (boundary !== undefined) used.push("time");
        const how = used.length === 0 ? "no disclosed payment field" : used.join(" and ");
        const hiddenRef = {
          code: "disclosure-absent" as const,
          id: pair.row.ref,
          severity: "warn" as const,
          detail: `hidden-ref receipt nonce=${nonce} accounted for settlement ${pair.row.ref} only by ${how}; conditional, not a matched ref`,
        };
        findings.push(hiddenRef);
        if (disclosureNotesOpen()) {
          const causes = ["x402PaymentRef"];
          if (claimHidden(pair.receipt, "amount")) causes.push("amount");
          if (claimHidden(pair.receipt, "currency")) causes.push("currency");
          rememberDisclosureGap(hiddenRef, "step 8 match", pair.receipt, causes);
        }
        continue;
      }
      counts.settlements.matched += 1;
      counts.receipts.matched += 1;
      matched.push(pair.row.ref);
      pushAbsent(findings, "step 8 match", pair.row.ref, pair.receipt, ["x402PaymentRef"]);
      if (
        claimHidden(pair.receipt, "payee") &&
        "beneficiary" in pair.row.settlement &&
        typeof pair.row.settlement.beneficiary === "string"
      ) {
        pushAbsent(findings, "beneficiary", pair.row.ref, pair.receipt, ["payee"]);
      }
    }
    const ambiguous = hiddenCandidates
      .filter((row) => {
        if (assignedRows.has(row)) return false;
        return openReceipts.some((rec) => !assignedReceipts.has(rec.index) && fieldsFit(rec.receipt, row.settlement));
      })
      .sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
    const named = ambiguous.map((row) => row.ref).join(", ");
    for (const row of ambiguous) {
      counts.settlements.unmatched += 1;
      findings.push({
        code: "settlement-without-receipt",
        id: row.ref,
        detail: `settlement refs ${named} fit an undisclosed receipt ref and the report does not pick one`,
      });
    }
    const ambiguousRows = new Set(ambiguous);
    const hard = hiddenCandidates
      .filter((row) => !assignedRows.has(row) && !ambiguousRows.has(row))
      .sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
    for (const row of hard) {
      counts.settlements.unmatched += 1;
      const againstRefusal = refusalRefs.has(row.ref);
      findings.push({
        code: (againstRefusal ? profile.codes.rowAgainstRefusal : profile.codes.rowWithoutRecord) as FindingCode,
        id: row.ref,
        detail: againstRefusal
          ? profile.rowAgainstRefusalDetail(row.settlement)
          : profile.rowWithoutRecordDetail(row.settlement),
      });
    }
    const unassigned = openReceipts
      .filter((rec) => !assignedReceipts.has(rec.index))
      .sort((a, b) => {
        const left = "nonce" in a.receipt.claims ? String(a.receipt.claims.nonce) : "";
        const right = "nonce" in b.receipt.claims ? String(b.receipt.claims.nonce) : "";
        return left < right ? -1 : left > right ? 1 : 0;
      });
    for (const rec of unassigned) {
      counts.receipts.unmatched += 1;
      const id = "nonce" in rec.receipt.claims && typeof rec.receipt.claims.nonce === "string" ? rec.receipt.claims.nonce : "receipt";
      if (disclosureNotesOpen()) {
        const causes = ["x402PaymentRef"];
        if (claimHidden(rec.receipt, "amount")) causes.push("amount");
        if (claimHidden(rec.receipt, "currency")) causes.push("currency");
        pushAbsent(findings, "step 8 match", id, rec.receipt, causes);
      } else {
        findings.push(disclosureAbsent("step 8 match", id));
      }
    }
  }

  if (hiddenReceipts.length > 0) accountHiddenRefs();

  const classifyUnmatchedReceipt = (ref: string, r: PresentedRecord): void => {
    const hidden = withholdReceiptTimes || receiptTimeHidden(r);
    const open = hidden ? false : nearOpen(r.claims.timestampMs);
    const close = hidden ? false : nearClose(r.claims.timestampMs);
    const namedByPrev =
      consecutivePrev &&
      adjacentNamesReceipt(r, ref, boundary!.prevRows, (row) => {
        if (boundary!.prevWindowEndMs === undefined) return false;
        const band = facingBand("prev", boundary!.prevWindowEndMs, boundary!.clockSkewMs);
        return row.timestampMs >= band.rowFromMs;
      });
    const namedByNext =
      consecutive &&
      adjacentNamesReceipt(r, ref, boundary!.nextRows, (row) => {
        if (boundary!.nextWindowStartMs === undefined) return false;
        const band = facingBand("next", boundary!.nextWindowStartMs, boundary!.clockSkewMs);
        return row.timestampMs < band.rowToMs;
      });
    if ((open && namedByPrev) || (close && namedByNext)) {
      // The adjacent window carries this ref, so the row is that report's
      // to reconcile. No finding here; the count is how a reader learns the
      // row existed at all.
      counts.receipts.carried += 1;
      carried.push({ ref, edge: open && namedByPrev ? "opening" : "closing" });
      return;
    }
    if ((close && consecutive) || (open && consecutivePrev)) {
      counts.receipts.unmatched += 1;
      findings.push({
        code: profile.codes.recordWithoutRow as FindingCode,
        id: r.claims.nonce,
        detail: profile.recordWithoutRowDetail(r, ref),
      });
      return;
    }
    if (open || close) {
      counts.receipts.deferred += 1;
      const band = close
        ? facingBand("next", boundary!.windowEndMs, boundary!.clockSkewMs)
        : facingBand("prev", boundary!.windowStartMs, boundary!.clockSkewMs);
      findings.push({
        code: "boundary-deferred",
        id: r.claims.nonce,
        severity: "warn",
        detail: close
          ? `${profile.words.record} nonce=${r.claims.nonce} ref=${ref} sits inside the closing δ (${boundary!.clockSkewMs} ms) and is unmatched; deferred rather than ${profile.codes.recordWithoutRow}`
          : `${profile.words.record} nonce=${r.claims.nonce} ref=${ref} sits inside the opening δ (${boundary!.clockSkewMs} ms) and is unmatched; deferred rather than ${profile.codes.recordWithoutRow}`,
        needs: close
          ? {
              evidence: "nextExtract",
              ref,
              windowStartMs: boundary!.windowEndMs,
              rowFromMs: band.rowFromMs,
              rowToMs: band.rowToMs,
            }
          : {
              evidence: "previousExtract",
              ref,
              windowEndMs: boundary!.windowStartMs,
              rowFromMs: band.rowFromMs,
              rowToMs: band.rowToMs,
            },
      });
      return;
    }
    counts.receipts.unmatched += 1;
    findings.push({
      code: profile.codes.recordWithoutRow as FindingCode,
      id: r.claims.nonce,
      detail: profile.recordWithoutRowDetail(r, ref),
    });
  };

  for (const item of oneSidedReceipts) classifyUnmatchedReceipt(item.ref, item.receipt);

  for (const [ref, r] of receiptsByRef) {
    if (!settlementsByRef.has(ref)) classifyUnmatchedReceipt(ref, r);
  }

  // A null ref is on no extract (MUST-T10-3), and no adjacent row can name it,
  // so it is never deferred; it is already counted in `unmatched` above.
  // Spend only: without a pin a decision record reaches this walk unverified.
  if (profile.id === SPEND_PROFILE.id) {
    for (const r of settled) {
      if (profile.recordRef(r) !== null) continue;
      findings.push({
        code: profile.codes.recordWithoutRow as FindingCode,
        id: r.claims.nonce,
        detail: `${profile.words.record} nonce=${r.claims.nonce} has null rail ref, so it is not on the ${profile.words.extract}`,
      });
    }
  }

  return { findings, counts, carried, deferredRows, matched };
}

/** @deprecated use findSettlementMatches */
export function findSettlementsWithoutReceipt(
  receipts: SignedReceipt[],
  settlements: RailSettlement[],
): Finding[] {
  return findSettlementMatches(receipts, settlements).filter((f) => f.code === "settlement-without-receipt");
}

/** @deprecated use findSettlementMatches */
export function findReceiptsWithoutSettlement(
  receipts: SignedReceipt[],
  settlements: RailSettlement[],
): Finding[] {
  return findSettlementMatches(receipts, settlements).filter((f) => f.code === "receipt-without-settlement");
}

export function findWindowCoverage(
  receipts: PresentedRecord[],
  checkpoints: SignedCheckpoint[],
  pop: Population = "spend",
  words: ProfileWords = SPEND_PROFILE.words,
  expectedRootPrev: string | null = null,
  withholdReceiptTimes = false,
  hiddenReceipts: ReadonlySet<PresentedRecord> = new Set(),
): Finding[] {
  return findWindowCoverageForIdentity(
    receipts,
    checkpoints,
    pop,
    words,
    expectedRootPrev,
    withholdReceiptTimes,
    hiddenReceipts,
    SHA256_AUDIT_IDENTITY,
  );
}

function findWindowCoverageForIdentity(
  receipts: PresentedRecord[],
  checkpoints: SignedCheckpoint[],
  pop: Population,
  words: ProfileWords,
  expectedRootPrev: string | null,
  withholdReceiptTimes: boolean,
  hiddenReceipts: ReadonlySet<PresentedRecord>,
  identity: AuditIdentity,
): Finding[] {
  const findings: Finding[] = [];
  const ordered = [...checkpoints].sort((a, b) => a.claims.epoch - b.claims.epoch);
  for (let i = 1; i < ordered.length; i += 1) {
    const prev = ordered[i - 1];
    const cur = ordered[i];
    if (cur.claims.epoch !== prev.claims.epoch + 1) {
      findings.push({
        code: "window-coverage",
        id: `epoch-${cur.claims.epoch}`,
        detail: `checkpoint epochs must be consecutive; ${prev.claims.epoch} then ${cur.claims.epoch}`,
      });
    }
    if (cur.claims.startMs !== prev.claims.endMs) {
      findings.push({
        code: "window-coverage",
        id: `epoch-${cur.claims.epoch}-adjacent`,
        detail: `checkpoint windows must be adjacent; epoch ${prev.claims.epoch} ends ${prev.claims.endMs} but ${cur.claims.epoch} starts ${cur.claims.startMs}`,
      });
    }
  }

  if (withholdReceiptTimes) return findings;

  const chained =
    pop === "spend"
      ? identity.orderByIssuerChain(receipts as SignedReceipt[], expectedRootPrev)
      : { ordered: receipts, leftover: [] as PresentedRecord[] };
  for (const r of [...chained.ordered, ...chained.leftover]) {
    if (hiddenReceipts.has(r)) continue;
    const hits = checkpoints.filter((cp) => inCheckpointWindow(r.claims.timestampMs, cp));
    if (hits.length === 0) {
      findings.push({
        code: "window-coverage",
        id: r.claims.nonce,
        detail: `${words.record} nonce=${r.claims.nonce} ts=${r.claims.timestampMs} is in no checkpoint window`,
      });
    } else if (hits.length > 1) {
      findings.push({
        code: "window-coverage",
        id: r.claims.nonce,
        detail: `${words.record} nonce=${r.claims.nonce} is in ${hits.length} checkpoint windows`,
      });
    }
  }
  return findings;
}

/**
 * The signature is verified over the canonical form. Key order is a
 * transport detail: another implementation may present the same totals
 * with its members in a different order.
 */
function sameTotals(a: Record<string, string>, b: Record<string, string>): boolean {
  const keys = Object.keys(a);
  if (keys.length !== Object.keys(b).length) return false;
  return keys.every((key) => Object.prototype.hasOwnProperty.call(b, key) && a[key] === b[key]);
}

export function findCheckpointTotalMismatches(
  receipts: PresentedRecord[],
  checkpoints: SignedCheckpoint[],
  totalsFn: (records: PresentedRecord[]) => Record<string, string> = totalsFromReceipts as (
    records: PresentedRecord[]
  ) => Record<string, string>,
  pop: Population = "spend",
  words: ProfileWords = SPEND_PROFILE.words,
  expectedRootPrev: string | null = null,
  expectedFirstPrevCheckpoint: string | null = null,
  verify: (cp: SignedCheckpoint) => boolean = (cp) => verifyCheckpoint(cp),
  withholdReceiptTimes = false,
  withheldCheckpoints: ReadonlySet<SignedCheckpoint> = new Set(),
  segmentSkips?: CheckNotRun[],
): Finding[] {
  return findCheckpointTotalMismatchesForIdentity(
    receipts,
    checkpoints,
    totalsFn,
    pop,
    words,
    expectedRootPrev,
    expectedFirstPrevCheckpoint,
    verify,
    withholdReceiptTimes,
    withheldCheckpoints,
    segmentSkips,
    SHA256_AUDIT_IDENTITY,
  );
}

function findCheckpointTotalMismatchesForIdentity(
  receipts: PresentedRecord[],
  checkpoints: SignedCheckpoint[],
  totalsFn: (records: PresentedRecord[]) => Record<string, string>,
  pop: Population,
  words: ProfileWords,
  expectedRootPrev: string | null,
  expectedFirstPrevCheckpoint: string | null,
  verify: (cp: SignedCheckpoint) => boolean,
  withholdReceiptTimes: boolean,
  withheldCheckpoints: ReadonlySet<SignedCheckpoint>,
  segmentSkips: CheckNotRun[] | undefined,
  identity: AuditIdentity,
): Finding[] {
  const findings: Finding[] = [];
  // Out of scope: verify / totalsFn mutating receipts during the audit.
  let chainedOrdered: SignedReceipt[] | undefined;
  for (const cp of checkpoints) {
    const v = verifiesOrRefusal(() => verify(cp), cp.coseHex);
    if (!v.ok) {
      findings.push({
        code: "checkpoint-total-mismatch",
        id: `epoch-${cp.claims.epoch}`,
        detail:
          v.refusal !== null
            ? `checkpoint epoch ${cp.claims.epoch} refused: ${v.refusal} - a named refusal of the presented object, not a signature verdict`
            : `checkpoint epoch ${cp.claims.epoch} signature failed`,
      });
      continue;
    }
    if (withholdReceiptTimes || withheldCheckpoints.has(cp)) continue;
    const chainMode = withheldCheckpoints.size > 0;
    let inWindow: PresentedRecord[];
    let inWindowOnChain: PresentedRecord[];
    if (chainMode) {
      const segment = identity.receiptsOnAuthenticatedChain(
        receipts,
        cp,
        checkpoints,
        expectedRootPrev,
        expectedFirstPrevCheckpoint,
        pop,
      );
      if (segment.records === null) {
        let windowId = `epoch-${cp.claims.epoch}`;
        try {
          windowId = `epoch-${cp.claims.epoch}:${identity.checkpointHash(cp)}`;
        } catch {
          // A checkpoint whose bytes cannot be hashed still names the epoch.
        }
        const reason = segment.reason ?? CHAIN_UNNAMED;
        for (const check of ["count", "totals", "checkpoint head"]) {
          segmentSkips?.push({ check, reason, window: windowId });
        }
        continue;
      }
      inWindow = segment.records;
      inWindowOnChain = segment.records;
    } else {
      inWindow = receiptsInWindow(receipts, cp);
      inWindowOnChain =
        pop === "spend"
          ? receiptsInWindow(
              (chainedOrdered ??= identity.orderByIssuerChain(
                receipts as SignedReceipt[],
                expectedRootPrev,
              ).ordered),
              cp,
            )
          : inWindow;
    }
    // MUST-T10-13: an amount that cannot be read is a finding. It must not
    // abort the audit. Only the totals comparison is skipped for this
    // checkpoint; receiptCount and the chain head still run below.
    // A hidden amount is not zero and is not summed. The check stays open.
    let expected: Record<string, string> | undefined;
    const spendsMoney = (record: PresentedRecord): boolean =>
      !("outcome" in record.claims && record.claims.outcome === "aborted");
    const amountHidden = inWindow.some((record) => spendsMoney(record) && claimHidden(record, "amount"));
    const currencyHidden = inWindow.some((record) => claimHidden(record, "currency"));
    const moneyHidden = amountHidden || currencyHidden;
    if (moneyHidden) {
      const finding = disclosureAbsent("totals", `epoch-${cp.claims.epoch}`);
      findings.push(finding);
      if (disclosureNotesOpen()) {
        for (const record of inWindow) {
          const claims: string[] = [];
          if (spendsMoney(record) && claimHidden(record, "amount")) claims.push("amount");
          if (claimHidden(record, "currency")) claims.push("currency");
          rememberDisclosureGap(finding, "totals", record, claims);
        }
      }
      const signedTotals = cp.claims.totals;
      if (currencyHidden && signedTotals !== null) {
        findings.push({
          code: "checkpoint-total-mismatch",
          id: `epoch-${cp.claims.epoch}`,
          detail: `checkpoint epoch ${cp.claims.epoch} totals ${JSON.stringify(signedTotals)} are not null while a receipt has not disclosed its currency`,
        });
      }
    } else {
      try {
        expected = totalsFn(inWindow);
      } catch (err) {
        const message = err instanceof Error && err.message !== "" ? err.message : "unreadable";
        findings.push({
          code: "malformed-amount",
          id: `epoch-${cp.claims.epoch}`,
          detail: `a record in checkpoint epoch ${cp.claims.epoch}'s window has an amount that could not be read as an integer, so the totals were not compared: ${message}`,
        });
      }
    }
    if (expected !== undefined && cp.claims.totals !== null && !sameTotals(expected, cp.claims.totals)) {
      findings.push({
        code: "checkpoint-total-mismatch",
        id: `epoch-${cp.claims.epoch}`,
        detail: `checkpoint epoch ${cp.claims.epoch} totals ${JSON.stringify(cp.claims.totals)} != ${pluralWord(words.record)} ${JSON.stringify(expected)}`,
      });
    }
    if (inWindow.length !== cp.claims.receiptCount) {
      findings.push({
        code: "checkpoint-total-mismatch",
        id: `epoch-${cp.claims.epoch}-count`,
        detail: `checkpoint epoch ${cp.claims.epoch} receiptCount ${cp.claims.receiptCount} != ${inWindow.length}`,
      });
    }
    let expectedHead: string | null = null;
    if (inWindowOnChain.length > 0) {
      try {
        const head = inWindowOnChain[inWindowOnChain.length - 1];
        expectedHead = isDecisionRecord(head, pop) ? identity.decisionRecordHash(head) : identity.receiptHash(head);
      } catch (err) {
        const name = err instanceof Error && err.message !== "" ? err.message : "unencodable";
        findings.push({
          code: "checkpoint-head-mismatch",
          id: `epoch-${cp.claims.epoch}-head`,
          detail: `checkpoint epoch ${cp.claims.epoch} chain head refused: ${name} - not a signature verdict`,
        });
        continue;
      }
    }
    if (cp.claims.chainHeadHash !== expectedHead) {
      findings.push({
        code: "checkpoint-head-mismatch",
        id: `epoch-${cp.claims.epoch}-head`,
        detail: `checkpoint epoch ${cp.claims.epoch} chainHeadHash ${cp.claims.chainHeadHash} != ${expectedHead}`,
      });
    }
  }
  // Spec walk is epoch order; remap the break index to the presented array.
  // The walk is over the working set: a refused checkpoint, named above,
  // counts for nothing, so it is neither the genesis checkpoint nor a link.
  const byEpoch = checkpoints
    .map((cp, presentedIndex) => ({ cp, presentedIndex }))
    .filter((row) => coseDecodeRefusalHex(row.cp.coseHex) === null)
    .sort((a, b) => a.cp.claims.epoch - b.cp.claims.epoch);
  const chain = identity.findCheckpointChainBreak(
    byEpoch.map((row) => row.cp),
    undefined,
    expectedFirstPrevCheckpoint,
    verify,
  );
  if (chain) {
    const presentedIndex = byEpoch[chain.index]!.presentedIndex;
    findings.push({
      code: "checkpoint-total-mismatch",
      id: `checkpoint-chain-${presentedIndex}`,
      detail: `checkpoint chain ${chain.reason} at ${presentedIndex}`,
    });
  }
  return findings;
}

export function findEquivocationFinding(
  checkpoints: SignedCheckpoint[],
  verify: (cp: SignedCheckpoint) => boolean = (cp) => verifyCheckpoint(cp),
): Finding | null {
  return findEquivocationFindingForIdentity(checkpoints, verify, SHA256_AUDIT_IDENTITY);
}

function findEquivocationFindingForIdentity(
  checkpoints: SignedCheckpoint[],
  verify: (cp: SignedCheckpoint) => boolean,
  identity: AuditIdentity,
): Finding | null {
  const hit = identity.findEquivocation(checkpoints, undefined, verify);
  if (!hit) {
    return null;
  }
  return {
    code: "equivocation",
    id: `epoch-${hit.epoch}`,
    detail: `epoch ${hit.epoch} has ${hit.hashes.length} distinct checkpoint hashes`,
  };
}

/**
 * A log may publish under more than one key, the same way an issuer may.
 * Envelope only; the body binding is the next check.
 */
function inclusionFromPinnedLog(
  rec: InclusionReceipt,
  witnessKeyPem?: string | readonly string[],
): boolean {
  const presented = rec as unknown;
  if (presented === null || typeof presented !== "object") return false;
  // A named decoder refusal makes the receipt unverifiable, and an
  // unverifiable receipt is left out (MUST-T11-15) - it must not become an
  // uncaught exception that takes the whole audit down with it.
  if (witnessKeyPem === undefined) {
    return verifiesOrRefusal(() => verifyInclusionEnvelope(rec), rec.coseHex).ok;
  }
  const pems = typeof witnessKeyPem === "string" ? [witnessKeyPem] : witnessKeyPem;
  return pems.some((pem) => verifiesOrRefusal(() => verifyInclusionEnvelope(rec, pem), rec.coseHex).ok);
}

/**
 * `checkpointHash` / `statementHashOfCheckpoint` throw `cose-hex` on dirty
 * hex. Audit must report findings instead of aborting, so unreadable bodies
 * are left out here the same way an unverifiable signature is.
 */
function statementHashIfReadable(signed: SignedCheckpoint): string | null {
  if (!strictHexBytes(signed.coseHex)) {
    return null;
  }
  return statementHashOfCheckpoint(signed);
}

/**
 * The witness pin says which log spoke; the issuer root says whether the
 * statement that log holds is something this issuer published (MUST-T11-16).
 * Without a usable issuer pin a body must not enter the epoch pool: carried-key
 * equality is not the issuer root.
 */
function verifiedWitnessCheckpoints(
  receipts: InclusionReceipt[],
  witnessKeyPem?: string | readonly string[],
  attestsCheckpoint?: ((cp: SignedCheckpoint) => boolean) | null,
  verify: (cp: SignedCheckpoint) => boolean = (cp) => verifyCheckpoint(cp),
): SignedCheckpoint[] {
  const out: SignedCheckpoint[] = [];
  if (!attestsCheckpoint) {
    return out;
  }
  for (const rec of receipts) {
    if (!inclusionFromPinnedLog(rec, witnessKeyPem) || !rec.checkpoint) {
      continue;
    }
    if (!attestsCheckpoint(rec.checkpoint)) {
      continue;
    }
    const bodyHash = statementHashIfReadable(rec.checkpoint);
    if (bodyHash === null || bodyHash !== rec.statementHash) {
      continue;
    }
    const carried = rec.checkpoint;
    if (!verifiesOrRefusal(() => verify(carried), carried.coseHex).ok) {
      continue;
    }
    out.push(carried);
  }
  return out;
}

function findTransparencyWitness(
  checkpoints: SignedCheckpoint[],
  inclusionReceipts: InclusionReceipt[],
  witnessKeyPem?: string | readonly string[],
  attestsCheckpoint?: ((cp: SignedCheckpoint) => boolean) | null,
  /**
   * Checkpoints presented beside the working set, such as a valid anchor.
   * They count as presented for `checkpoint-withheld` and are not themselves
   * checked for `checkpoint-not-anchored`: the anchor's window is not this audit.
   */
  alsoPresented: readonly SignedCheckpoint[] = [],
): { findings: Finding[]; warnings: Finding[] } {
  const findings: Finding[] = [];
  const warnings: Finding[] = [];
  // Two different questions, so two different sets.
  //
  // Anchoring only needs the hash: an entry that binds this checkpoint proves it
  // was logged, whoever else can read the body.
  const anchoring = inclusionReceipts.filter((r) => inclusionFromPinnedLog(r, witnessKeyPem));
  const witnessHashes = new Set(anchoring.map((r) => r.statementHash));

  // Accusing an issuer of withholding an epoch needs to know whose epoch it is.
  // A log holds statements from everyone who uses it, and an entry with no body
  // names nobody - stripping the body off a genuine entry is free, and it used
  // to be enough to report an honest issuer for hiding something never theirs.
  // The unsigned body must also be the statement the receipt signed: a body from
  // another statement cannot say whose logged hash this is.
  //
  // MUST-T11-16: attribution is the issuer root alone. Without a usable issuer
  // pin, a verifying body whose carried key matches the presented chain is not
  // an accusation - report it as unattributable instead of withholding.
  const presentedHashes = new Set(
    [...checkpoints, ...alsoPresented]
      .map(statementHashIfReadable)
      .filter((hash): hash is string => hash !== null),
  );
  const accusing = anchoring.filter((r) => {
    if (!attestsCheckpoint || !r.checkpoint) {
      return false;
    }
    const bodyHash = statementHashIfReadable(r.checkpoint);
    if (bodyHash === null || bodyHash !== r.statementHash) {
      return false;
    }
    return attestsCheckpoint(r.checkpoint);
  });

  for (const cp of checkpoints) {
    const hash = statementHashIfReadable(cp);
    if (hash === null) {
      continue;
    }
    if (!witnessHashes.has(hash)) {
      warnings.push({
        code: "checkpoint-not-anchored",
        id: `epoch-${cp.claims.epoch}`,
        detail: `checkpoint epoch ${cp.claims.epoch} has no inclusion receipt in the configured witness`,
        severity: "warn",
      });
    }
  }

  // Every log entry this chain does not present and that did not enter the
  // accusing set is counted here: no body, hash mismatch, unverifiable body,
  // or a body whose issuer cannot be tied to the presented chain. Counted
  // rather than listed so volume cannot bury the findings (MUST-T11-17).
  const accusingSet = new Set(accusing);
  const unattributable = anchoring.filter((rec) => {
    if (presentedHashes.has(rec.statementHash)) {
      return false;
    }
    return !accusingSet.has(rec);
  });
  if (unattributable.length > 0) {
    warnings.push({
      code: "witness-entry-unattributable",
      id: "witness",
      detail: `the witness holds ${unattributable.length} statement(s) this chain does not present and which cannot be attributed to it; first is ${unattributable[0].statementHash}`,
      severity: "warn",
    });
  }

  for (const rec of accusing) {
    if (!presentedHashes.has(rec.statementHash)) {
      findings.push({
        code: "checkpoint-withheld",
        id: rec.statementHash,
        detail: `inclusion receipt index ${rec.index} binds statement ${rec.statementHash}, which is not in the presented checkpoint chain`,
      });
    }
  }

  return { findings, warnings };
}

/**
 * A countersignature travels beside the issuer signature without being covered
 * by it, so anyone holding an honest receipt can append one of their own. An
 * unverified countersignature cannot be attributed to a pinned payee, so it is
 * discarded as approval evidence and reported as a warning. Adding one must
 * not change the audit's fail/pass result.
 */
function findCountersignFindings(input: {
  receipts: SignedReceipt[];
  payeeTrust?: PayeeTrustPins;
  manifest?: SignedManifest;
}): { warnings: Finding[]; findings: Finding[] } {
  const warnings: Finding[] = [];
  const findings: Finding[] = [];
  for (const r of input.receipts) {
    if (!claimHidden(r, "payee")) continue;
    if (!r.counterCoseHex && input.payeeTrust === undefined) continue;
    pushAbsent(warnings, "countersign", r.claims.nonce, r, ["payee"]);
    if (input.payeeTrust !== undefined) pushAbsent(warnings, "payee pin", r.claims.nonce, r, ["payee"]);
  }
  const countersigned = input.receipts.filter((r) => r.counterCoseHex && !claimHidden(r, "payee"));
  // Approval belongs to the receipt it was given for. A second receipt that
  // only shares the nonce does not inherit it (MUST-T4-14 speaks per receipt).
  const approved = new Set<SignedReceipt>();
  for (const r of countersigned) {
    const pinned = input.payeeTrust?.[r.claims.payee];
    const pinReadable = pinned !== undefined && toSpkiDer(pinned) !== null;
    if (pinReadable) {
      // The pin is the payee. The carried PEM is unsigned, so rewriting it
      // must not turn a real approval into countersign-bad and then
      // countersign-missing. A signature that fails the pin and verifies
      // under the carried key is some other key.
      const underPin = verifiesOrRefusal(() => verifyCounterSignature(r, pinned), r.counterCoseHex);
      if (underPin.ok) {
        const carried = r.payeePublicKeyPem;
        if (!carriedMatches(carried, pinned)) {
          warnings.push({
            code: "carried-key-mismatch",
            id: r.claims.nonce,
            severity: "warn",
            detail: `countersignature on nonce=${r.claims.nonce} verifies under the pinned payee key but the key carried beside it differs; the unsigned surface was rewritten and the approval stands`,
          });
        }
        approved.add(r);
        continue;
      }
      const underCarried = verifiesOrRefusal(() => verifyCounterSignature(r), r.counterCoseHex);
      if (underCarried.ok) {
        warnings.push({
          code: "countersign-key-mismatch",
          id: r.claims.nonce,
          severity: "warn",
          detail: `the countersignature on nonce=${r.claims.nonce} is by a key other than the one pinned for payee ${r.claims.payee}, so it is not that payee approving the payment; unattributable, discarded`,
        });
        continue;
      }
      const refusal = underPin.refusal ?? underCarried.refusal;
      warnings.push({
        code: "countersign-bad",
        id: r.claims.nonce,
        severity: "warn",
        detail:
          refusal !== null
            ? `payee countersignature on nonce=${r.claims.nonce} refused: ${refusal} - a named refusal of the presented object, not a signature verdict; unattributable, discarded`
            : `payee countersignature on nonce=${r.claims.nonce} failed verify; unattributable, discarded`,
      });
      continue;
    }
    const v = verifiesOrRefusal(() => verifyCounterSignature(r), r.counterCoseHex);
    if (!v.ok) {
      warnings.push({
        code: "countersign-bad",
        id: r.claims.nonce,
        severity: "warn",
        detail:
          v.refusal !== null
            ? `payee countersignature on nonce=${r.claims.nonce} refused: ${v.refusal} - a named refusal of the presented object, not a signature verdict; unattributable, discarded`
            : `payee countersignature on nonce=${r.claims.nonce} failed verify; unattributable, discarded`,
      });
      continue;
    }
    if (pinned === undefined) {
      continue;
    }
    const carried = r.payeePublicKeyPem;
    if (!carriedMatches(carried, pinned)) {
      warnings.push({
        code: "countersign-key-mismatch",
        id: r.claims.nonce,
        severity: "warn",
        detail: `the countersignature on nonce=${r.claims.nonce} is by a key other than the one pinned for payee ${r.claims.payee}, so it is not that payee approving the payment; unattributable, discarded`,
      });
      continue;
    }
    approved.add(r);
  }
  // Naming a payee key is the verifier saying it expects that payee's word on
  // these payments. A garbage or foreign countersignature is not that word, so
  // the expectation stays open - otherwise appending junk would delete the
  // question the pin asked.
  for (const r of input.receipts) {
    if (claimHidden(r, "payee")) continue;
    if (isSettled(r) && input.payeeTrust?.[r.claims.payee] !== undefined && !approved.has(r)) {
      warnings.push({
        code: "countersign-missing",
        id: r.claims.nonce,
        detail: `a payee key is pinned for ${r.claims.payee} but receipt nonce=${r.claims.nonce} carries no countersignature from them`,
        severity: "warn",
      });
    }
  }
  const unpinned = countersigned.filter((r) => input.payeeTrust?.[r.claims.payee] === undefined);
  if (unpinned.length > 0) {
    warnings.push({
      code: "unauthenticated-countersigner",
      id: "countersigner",
      detail: `${unpinned.length} receipt(s) carry a countersignature checked only against the key travelling with them; without a verifier-supplied payee key that is not evidence the payee approved anything`,
      severity: "warn",
    });
  }
  // The acceptance hash is the one inside the signed payload. A JSON body that
  // differs from it is unsigned and must not found delivery-mismatch.
  const acceptance = input.manifest
    ? manifestSignedBody(input.manifest)?.acceptanceCriteriaHash
    : undefined;
  // A receipt that names no manifest, or another one, made no promise about
  // this one's acceptance criteria.
  const namedHash = input.manifest ? manifestHashIfReadable(input.manifest) : null;
  // A digest that is not 64 lowercase hex is malformed-acceptance-criteria-hash.
  // It is not a delivery comparison: there are no 32 octets to compare.
  if (typeof acceptance === "string" && hashClaimRefusal("acceptanceCriteriaHash", acceptance) === null) {
    for (const r of input.receipts) {
      if (!approved.has(r)) {
        continue;
      }
      // noManifest made no statement about this manifest, even when the
      // hash field is filled. That filling is not a consistent binding.
      if (r.claims.noManifest === true) {
        continue;
      }
      if (r.claims.manifestHash !== namedHash) {
        continue;
      }
      const delivered = countersignDeliveredHashHex(r);
      if (delivered !== null && delivered !== acceptance) {
        findings.push({
          code: "delivery-mismatch",
          id: r.claims.nonce,
          detail: `attributable countersignature on nonce=${r.claims.nonce} deliveredHash ${delivered} != manifest acceptanceCriteriaHash ${acceptance}`,
        });
      }
    }
  }
  return { warnings, findings };
}

function settlementKey(
  s: PresentedRow,
  profile: ReconciliationProfile<PresentedRecord, PresentedRow> = SPEND_PROFILE as ReconciliationProfile<
    PresentedRecord,
    PresentedRow
  >,
): string {
  return profile.rowKey(s);
}

function sameSettlements(
  a: PresentedRow[],
  b: PresentedRow[],
  profile: ReconciliationProfile<PresentedRecord, PresentedRow> = SPEND_PROFILE as ReconciliationProfile<
    PresentedRecord,
    PresentedRow
  >,
): boolean {
  if (a.length !== b.length) return false;
  const left = a.map((row) => settlementKey(row, profile)).sort();
  const right = b.map((row) => settlementKey(row, profile)).sort();
  return left.every((k, i) => k === right[i]);
}

export type PresentedRecord = SignedReceipt | SignedDecisionRecord;
export type PresentedExtract = SignedRailExtract | SignedEffectExtract;
export type PresentedRow = RailSettlement | EffectRow;

/**
 * One OpenTimestamps proof offered for one presented checkpoint.
 *
 * `endMs` is not the window end. The time rule uses the signed `endMs` of
 * the checkpoint whose bytes the proof digest matches. The field is still
 * accepted so an older caller can pass it: a number that is not that signed
 * claim is the finding `time-anchor-endms-mismatch`, and it does not move
 * the comparison.
 */
export type AuditTimeAnchorInput = Omit<
  VerifyCheckpointTimeAnchorInput,
  "endMs" | "otsProofBytes" | "checkpointCoseBytes"
> & {
  endMs?: number;
  /**
   * OpenTimestamps proof, lowercase hex. The same grammar as `coseHex`:
   * `hex-odd`, `hex-not-lowercase`, `hex-not-hex`. The audit does not take
   * the proof as bytes. `verifyCheckpointTimeAnchor` still does.
   */
  otsProofHex?: string;
};

export type AuditInput = {
  receipts: PresentedRecord[];
  checkpoints: SignedCheckpoint[];
  settlements?: PresentedRow[];
  extract?: PresentedExtract;
  trust?: RailTrustPin;
  issuerTrust?: IssuerTrustPin;
  /** The transparency log's key, held out of band. Same argument as the two above. */
  witnessTrust?: IssuerTrustPin;
  /** Payee keys the verifier holds, keyed by payee. Same argument again. */
  payeeTrust?: PayeeTrustPins;
  /**
   * A Trade Manifest the caller was presented with. Absent is a no-manifest
   * deployment, not a gap. Present without a pin, or with a pin that cannot be
   * read or does not match, is the thing that must not pass in silence.
   */
  manifest?: SignedManifest;
  /** Publisher key the verifier holds out of band. Same shape as issuerTrust. */
  manifestTrust?: IssuerTrustPin;
  /** Checkpoint inclusion receipts. Absent ⇒ today's behaviour. Present ⇒ T11 witness is configured. */
  inclusionReceipts?: InclusionReceipt[];
  /** Following rail window; closes `boundary-deferred` records that match it. */
  nextExtract?: PresentedExtract;
  /** Preceding rail window; closes or hardens opening-edge deferred receipts. */
  previousExtract?: PresentedExtract;
  /**
   * The issuer-signed checkpoint immediately before the working set's
   * lowest-epoch checkpoint. Binds the chain that began before this window;
   * its own window is not audited.
   */
  anchorCheckpoint?: SignedCheckpoint;
  /**
   * Layer-2 pair (RFC 9942 §5.2.1): candidate registered statement bytes +
   * inclusion proof. Both present ⇒ proof is applied. Omitted ⇒ named as
   * not exercised when inclusion receipts were supplied.
   */
  layer2?: {
    candidateStatementHex: string;
    inclusionProof?: InclusionProof;
  };
  /**
   * Which axes this audit reconciles. Absent ⇒ spend, today's behaviour.
   */
  profile?: ReconciliationProfile<PresentedRecord, PresentedRow>;
  /**
   * OpenTimestamps proofs for the presented checkpoints. One object covers
   * one checkpoint; a list covers one checkpoint each. The proof is
   * `otsProofHex`, lowercase hex with the same grammar as `coseHex`. Omitted,
   * the audit does not ask when the checkpoint bytes existed. The verifier
   * does not fetch a block header. `pinnedBitcoinHeaders` are the verifier's
   * own trust anchor, the same role as the rail key pin: a source the verifier
   * chose, such as its own node, not the party under audit.
   *
   * The window end is the signed `endMs` of the checkpoint the proof digest
   * matches. `endMs` on this object does not replace that claim.
   */
  timeAnchor?: AuditTimeAnchorInput | readonly AuditTimeAnchorInput[];
  /**
   * When true, every presented checkpoint needs its own proof. Each one
   * without a proof carries `time-anchor-missing`, and the warning names
   * that checkpoint's epoch. That is a warning, so the guarantee is conditional.
   */
  requireTimeAnchor?: boolean;
  /**
   * OpenTimestamps proofs for the presented extracts, including a neighbour
   * extract used for a boundary decision. One object covers one extract; a
   * list covers one extract each. The proof is `otsProofHex`, the same
   * lowercase hex grammar as `timeAnchor`. The digest is SHA-256 of the
   * anchored extract octets (body, signature and carried key together), not
   * of the body alone. The window end is that extract's signed `windowEndMs`.
   * `endMs` on this object does not replace that claim.
   */
  extractAnchors?: AuditTimeAnchorInput | readonly AuditTimeAnchorInput[];
  /**
   * When true, every presented extract needs its own proof. Each one without
   * a proof carries `time-anchor-missing`, and the warning names that
   * extract's account, rail and window. One anchor does not cover another
   * extract. That is a warning, so the guarantee is conditional.
   */
  requireExtractAnchor?: boolean;
  /**
   * Dispute period the verifier requires, in milliseconds. No default.
   * The retention rule uses the greater of this and the issuer's signed
   * `disputePeriodMs`. A value that is not a non-negative safe integer is
   * not a known period, and zero is not substituted for it.
   */
  disputePeriodMs?: number;
  /**
   * Role held while reading receiptCount and the totals. The order is
   * public, then parties, then auditor: a later role may read an earlier
   * audience, and only `public` is open to every role.
   */
  verifierRole?: CountAudience;
  /**
   * When true, a verified checkpoint with no `retentionUntilMs` carries
   * `retention-unstated`. That warning leaves the guarantee conditional.
   */
  requireRetention?: boolean;
  /**
   * When true, a verified checkpoint with no `countAudience` carries
   * `count-audience-unstated`.
   */
  requireCountAudience?: boolean;
  /**
   * When true, a verified checkpoint with no `identifierScope` carries
   * `identifier-scope-unstated`, and `identifierScope: global` carries
   * `identifier-scope-global`. Both leave the guarantee conditional.
   */
  requireIdentifierScope?: boolean;
  /**
   * Audience the verifier expects in a blinded receipt's key binding token.
   * Classic audits omit it. A blinded receipt with no audience fails closed.
   */
  presentationAudience?: string;
  /**
   * One erasure record, or a list of them. At most `AUDIT_MAX_CHECKPOINTS`.
   * A longer list is `audit-too-large` on the axis `erasureRecords`, and that
   * check reads the length before any index. The record names claims the
   * holder says it destroyed. It is not a pass. An empty list is the same
   * as leaving the field off. It is taken from the own enumerable properties of the
   * copy the 0.22.0 path already makes. A field that copy lacks is not presented.
   */
  erasureRecords?: unknown;
  /**
   * The ML-DSA pair used to verify `erasureRecords`. A hybrid `audit` uses
   * the second argument only: an `erasurePolicy` field on the input is
   * `presented-object-malformed` with detail `erasure-policy-not-input`.
   * A classic `audit` or `auditWindows` requires a `HybridPolicy` instance
   * when records are present; `null` and `{}` are the same refusal with
   * detail `erasure-policy-invalid`, and both are ignored when no records
   * are given. An empty list needs no policy. The carried key inside a
   * record is not the trust decision; `issuerTrust` is.
   */
  erasurePolicy?: HybridPolicy;
  /**
   * The auditor's own clock, Unix milliseconds. The verifier supplies it.
   * It must not be taken from the presented package. The signer does not
   * set it. An erasure's `erasedAtMs` may not be later than this instant
   * plus `ERASURE_TRUSTED_TIME_SKEW_MS` (five minutes). A verified block
   * time is not that bound. An anchor can bound when the record was made,
   * never when the data was destroyed or what was kept before. Retention
   * has ended only when this clock, or a verified block time, is at or
   * after the signed `retentionUntilMs`. The skew is not part of that
   * comparison. With neither source at or after the retention, erasing
   * `amount`, `currency`, or `x402PaymentRef` is
   * `erasure-of-financial-claim` and the detail says `no trusted time`.
   * A value that is not a non-negative safe integer, or that would
   * overflow the skew, is ignored.
   */
  trustedNowMs?: number;
};

export {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_INCLUSIONS,
  AUDIT_MAX_RECEIPTS,
  AUDIT_MAX_SETTLEMENTS,
  AUDIT_MAX_WINDOWS,
};

const SAFETY_NET_DETAIL =
  "the audit input or its configuration could not be read; no report could be computed";

function emptyAuditCounts(): AuditCounts {
  return {
    receipts: {
      submitted: 0,
      attested: 0,
      covering: 0,
      inScope: 0,
      aborted: 0,
      settled: 0,
      matched: 0,
      deferred: 0,
      carried: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: 0,
    },
    settlements: {
      rows: 0,
      matched: 0,
      deferred: 0,
      unmatched: 0,
      repeated: 0,
      unreconciled: 0,
    },
  };
}

function safetyNetReport(): AuditReport {
  const findings: Finding[] = [
    { code: "presented-object-malformed", id: "input", detail: SAFETY_NET_DETAIL },
  ];
  return {
    ok: false,
    findings,
    warnings: [],
    guarantee: reportGuarantee([], findings),
    summary: reportSummary(findings, SPEND_PROFILE.words, SPEND_PROFILE.codes.rowWithoutRecord),
    counts: emptyAuditCounts(),
  };
}

function safetyNetDetailed(): AuditDetailed {
  return {
    report: safetyNetReport(),
    carried: [],
    deferredRows: [],
    matched: [],
    clashReceipts: [],
  };
}

function safetyNetWindowsReport(): WindowsReport {
  const findings: Finding[] = [
    { code: "presented-object-malformed", id: "input", detail: SAFETY_NET_DETAIL },
  ];
  return {
    ok: false,
    guarantee: reportGuarantee([], findings),
    summary: reportSummary(findings, SPEND_PROFILE.words, SPEND_PROFILE.codes.rowWithoutRecord),
    windows: [],
    findings,
    warnings: [],
    resolved: 0,
  };
}


/**
 * True only when the caller presented an extract-anchor option.
 * Call this on the plain copy, not on the raw object: a descriptor trap
 * on an absent option must not be asked.
 */
function extractOptionsAsked(input: { extractAnchors?: unknown; requireExtractAnchor?: unknown }): boolean {
  return input.extractAnchors !== undefined || input.requireExtractAnchor === true;
}

/** Same cap and the same hex object as `timeAnchors`. The axis name is the input. */
function assertExtractAnchorBound(raw: AuditInput["extractAnchors"]): void {
  const count = timeAnchorCount(raw);
  if (count > AUDIT_MAX_CHECKPOINTS) throwAuditTooLarge("extractAnchors", count, AUDIT_MAX_CHECKPOINTS);
}

function pushHashRefusal(
  findings: Finding[],
  field: Parameters<typeof hashClaimRefusal>[0],
  value: unknown,
  id: string,
  nullable = false,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): void {
  const code = identity.hashClaimRefusal(field, value, nullable);
  if (code) {
    findings.push({
      code: code as FindingCode,
      id,
      detail: identity.malformedHashDetail(field, value),
    });
  }
}

function findMalformedHashClaims(
  input: AuditInput,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): Finding[] {
  const findings: Finding[] = [];
  const pop = populationOf(input.profile);
  for (const r of input.receipts) {
    pushHashRefusal(findings, "policyHash", r.claims.policyHash, r.claims.nonce, false, identity);
    if (!isDecisionRecord(r, pop)) {
      pushHashRefusal(findings, "manifestHash", r.claims.manifestHash, r.claims.nonce, true, identity);
      pushHashRefusal(findings, "prevReceiptHash", r.claims.prevReceiptHash, r.claims.nonce, true, identity);
    }
  }
  for (const cp of input.checkpoints) {
    const id = `epoch-${cp.claims.epoch}`;
    pushHashRefusal(findings, "chainHeadHash", cp.claims.chainHeadHash, id, true, identity);
    pushHashRefusal(findings, "prevCheckpointHash", cp.claims.prevCheckpointHash, id, true, identity);
  }
  if (input.anchorCheckpoint) {
    pushHashRefusal(findings, "chainHeadHash", input.anchorCheckpoint.claims.chainHeadHash, "anchor", true, identity);
    pushHashRefusal(findings, "prevCheckpointHash", input.anchorCheckpoint.claims.prevCheckpointHash, "anchor", true, identity);
  }
  return findings;
}

/** Both ends absent is unstated. Anything else must be two safe integers, start < end. */
function expectedWindowState(start: unknown, end: unknown): "absent" | "valid" | "invalid" {
  if (start === undefined && end === undefined) return "absent";
  if (typeof start !== "number" || typeof end !== "number") return "invalid";
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= end) return "invalid";
  return "valid";
}

function enumerableKeys(value: object): string[] {
  const keys: string[] = [];
  const seen = new Set<string>();
  for (
    let cur: object | null = value;
    cur !== null && cur !== Object.prototype;
    cur = Object.getPrototypeOf(cur) as object | null
  ) {
    for (const key of Object.keys(cur)) {
      if (seen.has(key)) continue;
      seen.add(key);
      keys.push(key);
    }
  }
  return keys;
}

function isExactClassicPolicy(policy: unknown): policy is { mode: "classic" } {
  if (policy === null || typeof policy !== "object" || Array.isArray(policy)) return false;
  const mode = Object.getOwnPropertyDescriptor(policy, "mode");
  if (mode === undefined || mode.enumerable !== true || mode.value !== "classic") return false;
  const keys = enumerableKeys(policy);
  return keys.length === 1 && keys[0] === "mode";
}

function refusedReport(finding: Finding): AuditReport {
  const findings = [finding];
  // The published guarantee sentence names the classic set. A hybrid runtime
  // refusal is not in that sentence; it still leaves the report conditional.
  const guarantee =
    finding.code.startsWith("pq-") || reportGuarantee([], findings) === "conditional"
      ? "conditional"
      : "unconditional";
  return {
    ok: false,
    findings,
    warnings: [],
    guarantee,
    summary: reportSummary(findings, SPEND_PROFILE.words, SPEND_PROFILE.codes.rowWithoutRecord),
    counts: emptyAuditCounts(),
  };
}

/**
 * The classic report with the post-quantum findings in front. With no PQ
 * finding the classic report is returned as it is: the hybrid audit of
 * evidence whose every PQ half verifies is the classic audit of that evidence.
 */
function withHybridFindings(
  report: AuditReport,
  pq: HybridFinding[],
  submittedReceipts: number,
  profile: { words: ProfileWords; codes: { rowWithoutRecord: string } },
): AuditReport {
  if (pq.length === 0) return report;
  const findings: Finding[] = [...pq, ...report.findings];
  return {
    ...report,
    ok: false,
    findings,
    guarantee: "conditional",
    summary: reportSummary(findings, profile.words, profile.codes.rowWithoutRecord),
    counts: { ...report.counts, receipts: { ...report.counts.receipts, submitted: submittedReceipts } },
  };
}

/**
 * A thin layer over the classic audit. The hybrid layer judges only the
 * post-quantum half of each object, hands the classic object of every accepted
 * one to the classic audit pinned to the policy's Ed25519 keys, leaves the
 * refused ones out, and puts its findings in front of the classic report.
 */
function finishHybridAudit(
  input: unknown,
  policy: HybridPolicy,
  pairs: HybridRecordPairs | undefined,
  withRecords: boolean,
): AuditReport {
  // `audit(input, policy)` and `auditHybrid` take this one path, the
  // SLH-DSA members under a policy with `checkpointSlh` included.
  const layer = prepareHybridLayer(
    input,
    policy,
    assertAuditBounds,
    pairs,
    undefined,
    undefined,
    assertCheckpointSlhBound,
  );
  if (!layer.ok) return refusedReport(layer.finding);
  // The summary of `auditHybrid` is in the words of the profile the classic
  // stage ran. `audit(input, policy)` keeps the spend words of 0.23.0, also
  // when the classic stage reads a profile through `Object.prototype`.
  const profile =
    withRecords && layer.classic.profile === DECISION_PROFILE ? DECISION_PROFILE : SPEND_PROFILE;
  return withHybridFindings(auditDetailed(layer.classic).report, layer.findings, layer.submittedReceipts, profile);
}

function runHybridAudit(input: unknown, policy: unknown): AuditReport {
  const created = createdHybridPolicy(policy);
  if (!created.ok) return refusedReport(created.finding);
  return finishHybridAudit(input, created.policy, undefined, false);
}

/**
 * Classic evidence stays on the one-argument call, or on `{ mode: "classic" }`.
 * A hybrid window passes `HybridPolicyConfig`. Any other policy fails closed.
 * `auditWindows`, MCP, x402 and the CLI keep the classic entry.
 */
export function audit(input: HybridAuditInput, policy: HybridPolicyConfig): AuditReport;
export function audit(input: AuditInput, policy?: { mode: "classic" }): AuditReport;
export function audit(input: AuditInput | HybridAuditInput, policy?: unknown): AuditReport {
  const presented = arguments.length >= 2;
  if (!presented) return auditDetailed(input as AuditInput).report;
  return withIntentionalThrowScope(() => {
    try {
      if (policy === undefined || policy === null || typeof policy !== "object") {
        return refusedReport({ code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" });
      }
      if (isExactClassicPolicy(policy)) return auditDetailed(input as AuditInput).report;
      return runHybridAudit(input, policy);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return safetyNetReport();
    }
  });
}

/**
 * The body of `auditHybrid(input, policy, records)`: one creation of the
 * policy and one read of `records`, then today's hybrid audit or the
 * SHA-512 run when `identity` or `anchorIssuer` holds a value other than
 * `undefined`. `policy` is a `HybridPolicyConfig` only; the classic mode is
 * not one. It is registered with the module that declares the typed
 * `auditHybrid`, which this entry exports.
 */
function auditRecords(input: unknown, policy: unknown, records: unknown): AuditReport {
  return withIntentionalThrowScope(() => {
    try {
      if (policy === undefined || policy === null || typeof policy !== "object") {
        return refusedReport({ code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" });
      }
      const created = createdHybridPolicy(policy);
      if (!created.ok) return refusedReport(created.finding);
      const read = readHybridRecordOptions(records, HYBRID_RECORD_MEMBERS_SHA512);
      if (!read.ok) return refusedReport(read.finding);
      if (read.identity !== undefined || read.anchorIssuer !== undefined) {
        return runHybridSha512FromRead(input, created.policy, read);
      }
      return finishHybridAudit(input, created.policy, read.pairs, true);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return safetyNetReport();
    }
  });
}
registerRecordsAudit(auditRecords);
registerSha512Core({
  defaultIdentity: SHA256_AUDIT_IDENTITY,
  // The walk without its own safety net: a throw reaches the caller's, so a
  // broken run is never taken for the core's report.
  runCore: (input, identity) => auditDetailedWalk(input, identity as AuditIdentity).report,
  sameTotals,
  refusedReport: (finding) => refusedReport(finding as Finding),
  safetyNetReport: () => safetyNetReport(),
  reportGuarantee: (warnings, hard) => reportGuarantee(warnings as Finding[], hard as Finding[]),
  withHybridFindings: (report, pq, submittedReceipts, profile) =>
    withHybridFindings(report, pq, submittedReceipts, profile as { words: ProfileWords; codes: { rowWithoutRecord: string } }),
  helpers: {
    recordPrevHash: (record, pop, identity) =>
      recordPrevHash(record as PresentedRecord, pop as Population, identity as AuditIdentity),
    recordDigest: (record, pop, identity) =>
      recordDigest(record as PresentedRecord, pop as Population, identity as AuditIdentity),
    recordAttestedByPins: (r, pins, pop, identity) =>
      recordAttestedByPins(r as PresentedRecord, pins, pop as Population, identity as AuditIdentity),
    chainSegmentStart: (cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, identity) =>
      chainSegmentStart(
        cp as SignedCheckpoint,
        checkpoints as SignedCheckpoint[],
        expectedRootPrev,
        expectedFirstPrevCheckpoint,
        identity as AuditIdentity,
      ),
    receiptsOnAuthenticatedChain: (receipts, cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, pop, identity) =>
      receiptsOnAuthenticatedChain(
        receipts as PresentedRecord[],
        cp as SignedCheckpoint,
        checkpoints as SignedCheckpoint[],
        expectedRootPrev,
        expectedFirstPrevCheckpoint,
        pop as Population,
        identity as AuditIdentity,
      ),
    checkpointAttestedByPins: (cp, pins, identity) =>
      checkpointAttestedByPins(cp as SignedCheckpoint, pins, identity as AuditIdentity),
  },
});

/** The count checks of a hybrid run over windows, each the check `assertAuditBounds` makes for one audit. */
const HYBRID_WINDOWS_BOUNDS: HybridWindowsBounds = {
  windows: (count) => {
    if (count > AUDIT_MAX_WINDOWS) throwAuditTooLarge("windows", count, AUDIT_MAX_WINDOWS);
  },
  evidence: (receipts, checkpoints) => assertAuditBounds({ receipts, checkpoints } as unknown as AuditInput),
  extractRows: (extract, decision) =>
    assertAuditBounds({
      receipts: [],
      checkpoints: [],
      extract,
      ...(decision ? { profile: DECISION_PROFILE } : {}),
    } as unknown as AuditInput),
  members: (copy, inclusionReceipts) => {
    assertAuditBounds({
      receipts: [],
      checkpoints: [],
      ...(inclusionReceipts !== undefined ? { inclusionReceipts } : {}),
      timeAnchor: ownField(copy, "timeAnchor"),
    } as unknown as AuditInput);
    if (extractOptionsAsked(copy)) assertExtractAnchorBound(copy.extractAnchors as AuditInput["extractAnchors"]);
  },
  checkpointSlh: assertCheckpointSlhBound,
};

/** A run refused before any window: the refusal of one audit, with no window report. */
function refusedWindowsReport(finding: Finding): WindowsReport {
  const one = refusedReport(finding);
  return {
    ok: false,
    guarantee: one.guarantee,
    summary: one.summary,
    windows: [],
    findings: one.findings,
    warnings: [],
    resolved: 0,
  };
}

/**
 * A run that a deferred feature ends after the hybrid verdicts: the run
 * findings, each window finding with its `window`, then the deferrals. No
 * window report exists, so each finding is in the report once. The rule of
 * `refusedReport`, over the list.
 */
function deferredWindowsReport(
  findings: Array<Finding & { window?: number }>,
  profile: { words: ProfileWords; codes: { rowWithoutRecord: string } },
): WindowsReport {
  const guarantee =
    findings.some((finding) => finding.code.startsWith("pq-")) || reportGuarantee([], findings) === "conditional"
      ? "conditional"
      : "unconditional";
  return {
    ok: false,
    guarantee,
    summary: reportSummary(findings, profile.words, profile.codes.rowWithoutRecord),
    windows: [],
    findings,
    warnings: [],
    resolved: 0,
  };
}

/**
 * Phases (a) and (b) of the hybrid audit over windows. `policy` and `records`
 * are read once, as `auditHybrid` reads
 * them. Registered with the module that declares the typed entry point; the
 * package entry does not export it.
 */
function precheckWindows(input: unknown, policy: unknown, records: unknown): HybridWindowsPrecheck {
  const ended = (report: WindowsReport): HybridWindowsPrecheck => ({ ended: true, report });
  return withIntentionalThrowScope(() => {
    try {
      if (policy === undefined || policy === null || typeof policy !== "object") {
        return ended(
          refusedWindowsReport({ code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" }),
        );
      }
      const created = createdHybridPolicy(policy);
      if (!created.ok) return ended(refusedWindowsReport(created.finding));
      const read = readHybridRecordOptions(records);
      if (!read.ok) return ended(refusedWindowsReport(read.finding));
      const layer = prepareHybridWindowsLayer(input, created.policy, read.pairs, HYBRID_WINDOWS_BOUNDS);
      if (!layer.ok) return ended(refusedWindowsReport(layer.finding));
      if (layer.deferrals.length === 0) return { ended: false, layer };
      const findings: Array<Finding & { window?: number }> = [...orderRunFindings(layer.findings, layer.findingRoles)];
      layer.windows.forEach((window, index) => {
        for (const finding of window.findings) {
          findings.push({ code: finding.code, id: finding.id, detail: finding.detail, window: index });
        }
      });
      findings.push(...layer.deferrals);
      return ended(deferredWindowsReport(findings, layer.decision ? DECISION_PROFILE : SPEND_PROFILE));
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return ended(safetyNetWindowsReport());
    }
  });
}
registerWindowsPrecheck(precheckWindows);

/** A frozen copy of one window finding, with `window` set, recorded for the single count. */
function copyWindowFinding(finding: Finding, window: number): Finding & { window: number } {
  const copy: Record<string, unknown> = {};
  for (const key of Object.keys(finding)) {
    Object.defineProperty(copy, key, {
      value: (finding as unknown as Record<string, unknown>)[key],
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  Object.defineProperty(copy, "window", {
    value: window,
    writable: true,
    enumerable: true,
    configurable: true,
  });
  const frozen = Object.freeze(copy) as Finding & { window: number };
  registerWindowFindingCopy(frozen, finding);
  return frozen;
}

function withInclusionList(draft: AuditInput, list: unknown): AuditInput {
  if (list === draft.inclusionReceipts) return draft;
  const next: AuditInput = { ...draft };
  if (list === undefined) {
    delete next.inclusionReceipts;
    return next;
  }
  Object.defineProperty(next, "inclusionReceipts", {
    value: list,
    writable: true,
    enumerable: true,
    configurable: true,
  });
  return next;
}

/** The classic COSE hex of window i's anchor, from the hex read when that checkpoint was accepted. */
function carriedAnchorHex(
  layer: Extract<HybridWindowsLayer, { ok: true }>,
  index: number,
  anchor: unknown,
): string | undefined {
  if (anchor === undefined) return undefined;
  if (index === 0) return layer.anchorHex;
  const previous = layer.windows[index - 1];
  if (previous === undefined) return undefined;
  const at = previous.checkpoints.indexOf(anchor);
  return at >= 0 ? previous.checkpointHexes[at] : undefined;
}

/**
 * Phases (c), (d) and (e). The accepted classic sets are what the tiling
 * check, the neighbours and the time anchors read. Window i > 0 anchors on
 * the previous window's last accepted checkpoint. An inclusion body's use is
 * decided for that window after the anchor is known.
 */
function walkHybridWindows(layer: Extract<HybridWindowsLayer, { ok: true }>): WindowsReport {
  const ordered = orderRunFindings(layer.findings, layer.findingRoles);
  const copies: Array<Finding & { window: number }> = [];
  layer.windows.forEach((window, index) => {
    for (const finding of window.findings) copies.push(copyWindowFinding(finding, index));
  });
  const runInput = {
    ...layer.classic,
    windows: layer.windows.map((window) => ({
      receipts: window.receipts,
      checkpoints: window.checkpoints,
      extract: window.extract,
    })),
    issuerTrust: { publicKeyPem: [...layer.issuerKeys] },
    ...(layer.anchor !== undefined ? { anchorCheckpoint: layer.anchor } : {}),
    ...(layer.inclusionReceipts !== undefined ? { inclusionReceipts: layer.inclusionReceipts } : {}),
  } as WindowsInput;
  const records = ownField(runInput, "erasureRecords");
  let erasureFindings: Finding[] = [];
  let erasureRun: ErasureRun | undefined;
  if (!erasureListAbsent(records)) {
    Object.defineProperty(runInput, "erasurePolicy", {
      value: layer.policy,
      writable: true,
      enumerable: true,
      configurable: true,
    });
    const anchorNotes = timeAnchorsForRun(runInput);
    const clock = erasureClock(ownField(runInput, "trustedNowMs"));
    const pins = runInput.issuerTrust
      ? pinPemsOf(runInput.issuerTrust.publicKeyPem).filter((pem) => toSpkiDer(pem) !== null)
      : [];
    const reviewed = reviewPresentedErasure(records, pins, layer.policy, clock.upperMs);
    erasureFindings = reviewed.findings;
    erasureRun = {
      usable: reviewed.usable,
      boundMs: clock.upperMs,
      clockMs: clock.clockMs,
      blockTimesMs: anchorNotes.blockTimesMs,
      scope: new Set(),
      deferUnmatched: true,
    };
  }
  let cursor = 0;
  const profile = layer.decision ? DECISION_PROFILE : SPEND_PROFILE;
  const report = runWindows(runInput, {
    initialFindings: [...ordered, ...copies],
    gapAware: true,
    prepareHybridWindow: (index, anchor, draft) =>
      withInclusionList(
        draft,
        inclusionBodiesForWindow(
          layer.inclusionReceipts,
          layer.inclusionOrigins,
          layer.windows[index]?.checkpointHexes ?? [],
          carriedAnchorHex(layer, index, anchor),
          layer.wrapperHexes,
        ),
      ),
    auditDetailed: (windowInput) => {
      if (erasureRun) bindErasureRun(windowInput, erasureRun);
      const index = cursor;
      cursor += 1;
      const walked = auditDetailedWalk(windowInput);
      const window = layer.windows[index];
      return {
        ...walked,
        report: withHybridFindings(
          walked.report,
          window?.findings ?? [],
          window?.submittedReceipts ?? walked.report.counts.receipts.submitted,
          profile,
        ),
      };
    },
    guarantee: (warnings, hard) => withPqGuarantee(reportGuarantee(warnings, hard), hard),
    summary: reportSummary,
    defaultProfile: profile,
    nonceClashes: findReceiptNonceClashes,
    refClashes: findReceiptRefClashes,
    issuerPinUsable: (issuerTrust) =>
      issuerTrust !== undefined && pinnedKeys(issuerTrust.publicKeyPem).usable.length > 0,
    timeAnchors: timeAnchorsForRun,
  });
  if (!erasureRun) return report;
  return appendErasureRun(
    report,
    erasureFindings,
    unmatchedErasureWarnings(erasureRun.usable, erasureRun.scope),
    (warnings, hard) => withPqGuarantee(reportGuarantee(warnings, hard), hard),
    profile,
  );
}

/**
 * Consecutive windows audited with the hybrid layer. `policy` and `records`
 * are those of `auditHybrid`, read once for the run. `auditWindows(input)` is
 * unchanged. The decision profile joins as it does through `auditHybrid`:
 * receipts are decision records, extracts follow `records.effect`, and the
 * window reports and the run summary use the decision words.
 */
export function auditWindowsHybrid(
  input: HybridWindowsInput,
  policy: HybridPolicyConfig,
  records: HybridRecordOptions,
): WindowsReport {
  const pre = precheckWindows(input, policy, records);
  if (pre.ended) return pre.report;
  return withIntentionalThrowScope(() => {
    try {
      return walkHybridWindows(pre.layer);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return safetyNetWindowsReport();
    }
  });
}

/**
 * A presented collection is either absent or a list. A value of another type
 * cannot be read as rows, and a falsy one (`0`, `""`, `false`) would otherwise
 * pass for "nothing presented". The throw is not marked, so the entry point
 * turns it into the fixed failing report.
 */
function assertPresentedList(value: unknown): void {
  if (value !== undefined && value !== null && !Array.isArray(value)) {
    throw new TypeError("a presented collection is not a list");
  }
}

function auditDetailedWalk(
  input: AuditInput,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): AuditDetailed {
  const notes = captureNoteFrame();
  const previousWalk = currentWalkIndex();
  const previousBlind = pendingBlind;
  restoreNoteFrame({ gaps: null, open: false });
  setWalkIndex(null);
  pendingBlind = [];
  try {
    assertAuditBounds(input);
    assertPresentedList(input.settlements);
    assertPresentedList(input.inclusionReceipts);
    return auditDetailedBody(input, identity);
  } finally {
    pendingBlind = previousBlind;
    setWalkIndex(previousWalk);
    restoreNoteFrame(notes);
  }
}

function auditDetailed(
  input: AuditInput,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): AuditDetailed {
  return withIntentionalThrowScope(() => {
    try {
      return auditDetailedWalk(input, identity);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return safetyNetDetailed();
    }
  });
}

function auditDetailedBody(raw: AuditInput, identity: AuditIdentity = SHA256_AUDIT_IDENTITY): AuditDetailed {
  const bound = boundErasureRun(raw);
  if (bound) {
    setWalkIndex(freshWalk(bound.scope));
    pendingBlind = null;
  }
  // Unsigned JSON bodies that are not objects take the "differs" path. The
  // caller's object is left as it was presented.
  const input: AuditInput = {
    ...raw,
    receipts: raw.receipts.map((receipt) =>
      adaptBlindedReceipt(
        receiptUnsignedClaims(receipt),
        raw.presentationAudience,
        raw.issuerTrust ? identity.pinPemsOf(raw.issuerTrust.publicKeyPem) : undefined,
      ),
    ),
    checkpoints: raw.checkpoints.map(checkpointUnsignedClaims),
    ...(raw.anchorCheckpoint ? { anchorCheckpoint: checkpointUnsignedClaims(raw.anchorCheckpoint) } : {}),
    ...(raw.inclusionReceipts
      ? {
          inclusionReceipts: raw.inclusionReceipts.map((rec) => {
            if (!rec || typeof rec !== "object" || !isPlainObject(rec.checkpoint)) return rec;
            return { ...rec, checkpoint: checkpointUnsignedClaims(rec.checkpoint) };
          }),
        }
      : {}),
  };
  const records = ownField(input, "erasureRecords");
  const policy = ownField(input, "erasurePolicy");
  const erasureRecords = presentErasureRecords(records);
  const review = bound !== undefined || (!erasureListAbsent(erasureRecords) && policy instanceof HybridPolicy);
  if (review && currentWalkIndex() === null) {
    setWalkIndex(freshWalk(new Set()));
    for (const item of pendingBlind ?? []) noteVerifiedReceipt(item.receipt, hashOfConsumed(item.bytes), item.signed);
  }
  pendingBlind = null;
  if (review) openDisclosureGaps();
  if (extractOptionsAsked(input)) assertExtractAnchorBound(input.extractAnchors);
  const profile = (input.profile ?? SPEND_PROFILE) as ReconciliationProfile<PresentedRecord, PresentedRow>;
  const pop = populationOf(profile);
  const w = profile.words;
  const findings: Finding[] = [...findMalformedHashClaims(input, identity)];
  const warnings: Finding[] = [];
  let carried: EdgeRef[] = [];
  let deferredRows: DeferredRow[] = [];
  let matched: string[] = [];

  // When an extract is supplied it is the subject of the audit: reconcile the
  // rows it actually carries, never a separate array the caller hands over.
  const reconciled = input.extract ? extractRows(input.extract, pop) : (input.settlements ?? []);

  // Set where a stated rail pin refuses the presented extract, or where its
  // body is refused by name with or without a pin; read where the extract's
  // rows would otherwise be compared. A pin that cannot be read is not a
  // refusal - the same distinction the manifest branch draws.
  let extractRejected = false;
  let extractRefusal: string | null = null;
  if (input.extract) {
    if (input.settlements && !sameSettlements(input.settlements, extractRows(input.extract, pop), profile)) {
      findings.push({
        code: "extract-settlement-mismatch",
        id: "extract",
        detail: `caller supplied ${input.settlements.length} ${w.row}(s) that differ from the ${extractRows(input.extract, pop).length} in the signed extract; the extract is authoritative`,
      });
    }

    const signatureVerifies = extractVerifiesAgainstPin(input.extract, pop, input.trust?.publicKeyPem, identity);

    // An extract that declares one window and carries rows from outside it has
    // not reported on the period it claims to cover. This holds whether or not
    // a key was pinned, so it is checked before the trust branch.
    for (const row of extractRows(input.extract, pop)) {
      if (
        row.timestampMs < input.extract.body.windowStartMs ||
        row.timestampMs >= input.extract.body.windowEndMs
      ) {
        findings.push({
          code: "extract-scope-mismatch",
          id: row.ref,
          detail: `${w.row} ${row.ref} at ${row.timestampMs} is outside the declared window ${input.extract.body.windowStartMs}..${input.extract.body.windowEndMs}`,
        });
      }
    }

    // When the signature does not verify, the encoder may be the one that
    // refused (a non-finite number is a document RFC 8785 has no encoding
    // for). The refusal keeps its name in the report, the same split the
    // COSE side makes: "signature failed" for a refused body would leave an
    // operator unable to tell a limit from a forgery.
    const encodeRefusal = signatureVerifies
      ? null
      : isEffectExtract(input.extract, pop)
        ? identity.effectExtractEncodeRefusal(input.extract)
        : railExtractEncodeRefusal(input.extract);
    if (encodeRefusal !== null) {
      extractRejected = true;
      extractRefusal = encodeRefusal;
    }

    if (!input.trust) {
      warnings.push({
        code: "unauthenticated-extract",
        id: "extract",
        detail: signatureVerifies
          ? `no verifier-supplied ${w.extractKey}; the signature proves internal consistency, not that the named ${w.rail} produced the extract, so the completeness guarantee is conditional`
          : encodeRefusal !== null
            ? `${w.extract} body was refused: ${encodeRefusal} - not a signature verdict; no ${w.extractKey} was pinned and the completeness guarantee is conditional`
            : `${w.extract} signature failed and no ${w.extractKey} was pinned; completeness guarantee is conditional`,
        severity: "warn",
      });
    } else {
      // A pin is the verifier stating what it expects. Once stated, every way of
      // failing to meet it is a finding, including a signature that does not
      // verify at all: checking the pin only on the path where the signature
      // already verified would fail open on the worse input.
      const t = input.trust;
      const body = input.extract.body;
      const { usable: extractDers, unreadable } = pinnedKeys(t.publicKeyPem);
      if (unreadable > 0 || extractDers.length === 0) {
        // The verifier's own configuration is broken. Saying "mismatch" here
        // would blame the extract for a key we could not read.
        findings.push({
          code: "trust-key-unreadable",
          id: "extract",
          detail:
            extractDers.length === 0
              ? `the pinned ${w.extractKey} could not be read as a public key; supply PEM or base64 SPKI`
              : `${unreadable} of the pinned ${w.extractKey} keys could not be read as a public key; the rest are still in use`,
        });
      }
      if (extractDers.length > 0 && !signatureVerifies) {
        extractRejected = true;
        findings.push({
          code: "extract-key-mismatch",
          id: "extract",
          detail:
            encodeRefusal !== null
              ? `${withArticle(w.extractKey)} was pinned but the extract body was refused: ${encodeRefusal} - not a signature verdict`
              : `${withArticle(w.extractKey)} was pinned but the extract signature does not verify against the key it carries`,
        });
      } else if (extractDers.length > 0) {
        const carriedPem = input.extract.publicKeyPem;
        const carriedDer = typeof carriedPem === "string" ? toSpkiDer(carriedPem) : null;
        if (carriedDer === null || !extractDers.some((der) => der.equals(carriedDer))) {
          extractRejected = true;
          findings.push({
            code: "extract-key-mismatch",
            id: "extract",
            detail: `${w.extract} is signed by a key other than the pinned ${w.extractKey}`,
          });
        }
      }
      const coveredAccount = extractAccountId(input.extract, pop);
      const coveredRail = extractRailId(input.extract, pop);
      if (t.accountId !== undefined && coveredAccount !== t.accountId) {
        findings.push({
          code: "extract-scope-mismatch",
          id: "extract",
          detail: `${w.extract} covers ${w.account} ${coveredAccount}, not the expected ${t.accountId}`,
        });
      }
      if (t.railId !== undefined && coveredRail !== t.railId) {
        findings.push({
          code: "extract-scope-mismatch",
          id: "extract",
          detail: `${w.extract} covers ${w.rail} ${coveredRail}, not the expected ${t.railId}`,
        });
      }
      const windowState = expectedWindowState(t.windowStartMs, t.windowEndMs);
      if (windowState === "invalid") {
        findings.push({
          code: "extract-scope-mismatch",
          id: "extract",
          detail: `the expected audit window is not two safe integers with start < end (${String(t.windowStartMs)}, ${String(t.windowEndMs)})`,
        });
      }
      if (windowState === "valid" && body.windowStartMs > (t.windowStartMs as number)) {
        findings.push({
          code: "extract-scope-mismatch",
          id: "extract",
          detail: `${w.extract} starts at ${body.windowStartMs}, after the expected window start ${t.windowStartMs}`,
        });
      }
      if (windowState === "valid" && body.windowEndMs < (t.windowEndMs as number)) {
        findings.push({
          code: "extract-scope-mismatch",
          id: "extract",
          detail: `${w.extract} ends at ${body.windowEndMs}, before the expected window end ${t.windowEndMs}`,
        });
      }
      if (windowState === "absent") {
        // Without a stated period the extract picks its own scope, and an
        // extract that reports on a millisecond balances as easily as one that
        // reports on a month. Pinning the key says who signed; only a stated
        // window says what the signature had to cover.
        warnings.push({
          code: "unstated-audit-window",
          id: "extract",
          detail:
            "no audit window was stated, so the extract defines the period it reports on; completeness guarantee is conditional",
          severity: "warn",
        });
      }
      if (t.accountId === undefined || t.railId === undefined) {
        // The window is one axis of the scope; the account and the rail are the
        // other two. An extract covers one account on one rail, so an account
        // that can settle on a second rail has a path this report never looked
        // at. A verifier that names neither leaves the extract to say whose
        // money it accounted for and which way out it watched.
        const unstated = [
          t.accountId === undefined ? w.account : undefined,
          t.railId === undefined ? w.rail : undefined,
        ].filter((axis) => axis !== undefined);
        warnings.push({
          code: "unstated-audit-scope",
          id: "extract",
          detail: `no audit ${unstated.join(" or ")} was stated, so the extract defines the ${w.scope} it reports on; completeness guarantee is conditional`,
          severity: "warn",
        });
      }
    }
  } else {
    warnings.push({
      code: "unauthenticated-extract",
      id: "extract",
      detail: input.trust
        ? `${withArticle(w.extractKey)} was pinned but no extract was supplied, so there is nothing to check it against; completeness guarantee is conditional`
        : `no ${w.extract} was supplied; the rows arrived unsigned, so the completeness guarantee is conditional`,
      severity: "warn",
    });
  }

  // A presented manifest is a fifth signed object. No-manifest is a deployment
  // choice and is silent here. Presented-but-unauthenticated is the bypass.
  // Set where a stated publisher pin refuses the presented manifest; read
  // where the body would otherwise be used as evidence.
  let manifestRejected = false;
  if (input.manifest) {
    if (!input.manifestTrust) {
      // No key to check the signature against, but a refusal comes before any
      // verdict: a manifest the decoder will not read states no terms.
      const refusal = coseDecodeRefusalHex(input.manifest.coseHex);
      if (refusal !== null) manifestRejected = true;
      warnings.push({
        code: "unauthenticated-manifest",
        id: "manifest",
        detail:
          refusal !== null
            ? `the presented Trade Manifest was refused: ${refusal} - not a key verdict, so it states no terms here; no verifier-supplied manifest key was pinned, and the completeness guarantee is conditional`
            : "no verifier-supplied manifest key; the manifest signature is not checked at all here, so nothing in this report says the named party published the terms, and the completeness guarantee is conditional",
        severity: "warn",
      });
    } else {
      const { usable: manifestDers, unreadable } = pinnedKeys(input.manifestTrust.publicKeyPem);
      if (unreadable > 0 || manifestDers.length === 0) {
        const refusal = manifestDers.length === 0 ? coseDecodeRefusalHex(input.manifest.coseHex) : null;
        findings.push({
          code: "trust-key-unreadable",
          id: "manifest",
          detail:
            manifestDers.length === 0
              ? refusal !== null
                ? `no pinned manifest key could be read as a public key; supply PEM or base64 SPKI; the presented Trade Manifest was refused: ${refusal} - a named refusal of the presented object, not a key verdict`
                : "no pinned manifest key could be read as a public key; supply PEM or base64 SPKI"
              : `${unreadable} of the pinned manifest keys could not be read as a public key; the rest are still in use`,
        });
      }
      if (manifestDers.length > 0) {
        const pems =
          typeof input.manifestTrust.publicKeyPem === "string"
            ? [input.manifestTrust.publicKeyPem]
            : input.manifestTrust.publicKeyPem;
        const answers = pems.some(
          (pem) => toSpkiDer(pem) !== null && verifiesOrRefusal(() => verifyManifest(input.manifest!, pem), input.manifest!.coseHex).ok,
        );
        if (!answers) {
          // The verifier stated a publisher and this manifest is not from it.
          // Everything downstream that reads the body reads evidence this
          // audit has just refused, and a refused document must not be able
          // to manufacture a finding against anyone (the same reasoning as
          // the countersignature rule).
          manifestRejected = true;
          const refusal = coseDecodeRefusalHex(input.manifest.coseHex);
          findings.push({
            code: "manifest-key-mismatch",
            id: "manifest",
            detail:
              refusal !== null
                ? `the presented Trade Manifest was refused: ${refusal} - a named refusal of the presented object, not a key verdict`
                : "the presented Trade Manifest is signed by a key other than the pinned manifest key, or does not verify against it",
          });
        } else {
          // The pin verified the COSE. Neither unsigned surface decides that.
          if (!pems.some((pem) => carriedMatches(input.manifest!.publicKeyPem, pem))) {
            warnings.push({
              code: "carried-key-mismatch",
              id: "manifest",
              severity: "warn",
              detail:
                "the Trade Manifest verifies under the pinned publisher key but the key carried beside it differs; the unsigned surface was rewritten and the manifest stays attributed",
            });
          }
          if (manifestBodyDiffers(input.manifest!)) {
            warnings.push({
              code: "manifest-body-mismatch",
              id: "manifest",
              severity: "warn",
              detail:
                "the Trade Manifest verifies under the pinned publisher key but the presented body differs from the decoded payload; the unsigned surface was rewritten, the manifest stays attributed, and the terms are the payload",
            });
          }
        }
      }
    }

    // The hash grammar is the signed payload. The JSON body is unsigned, so
    // reading it would let a rewrite found a failure or hide one. A payload
    // that does not decode, or a pin that has refused the manifest, founds
    // nothing: the same rule as a terms charge taken from a refused document.
    if (!manifestRejected) {
      const payload = manifestSignedBody(input.manifest);
      if (payload !== null) {
        pushHashRefusal(findings, "acceptanceCriteriaHash", payload.acceptanceCriteriaHash, "manifest");
        pushHashRefusal(findings, "ap2MandateHash", payload.ap2MandateHash ?? null, "manifest", true);
      }
    }

    // Attribution answers who published the terms. It does not answer which
    // spends were made under them, and those are two different questions. A
    // manifest whose hash appears on no presented receipt describes some
    // other window; presenting it beside a set of noManifest receipts would
    // otherwise leave a report that reads as terms-backed and is not.
    // Hex that is not hex has no hash, so no receipt can name it.
    const presentedHash = manifestHashIfReadable(input.manifest);
    const covered = presentedHash !== null && input.receipts.some(
      (r) => !isDecisionRecord(r, pop) && r.claims.manifestHash === presentedHash,
    );
    if (!covered) {
      warnings.push({
        code: "manifest-covers-no-receipt",
        id: "manifest",
        detail:
          "the presented Trade Manifest is referenced by no presented receipt; it states terms nothing here was spent under, so the completeness guarantee is conditional",
        severity: "warn",
      });
    }

    // Naming a manifest is not obeying one. The terms walk itself sits
    // after the issuer pin is resolved: a charge needs a set the
    // verifier can vouch for, and that set is not ready here. Cover
    // stays on the presented list; it is a name, not a charge.
  }

  // The rail pin answers who reported the settlements. It says nothing about who
  // was entitled to issue receipts for them, and a receipt verified against the
  // key it carries only proves it is internally consistent. So the receipts that
  // count as coverage are the ones answering to a second root, stated out of band.
  // Without a pin every submitted receipt in the profile's encoding is weighed,
  // except one refused by name; those are walked below only so the chain walk
  // can name them.
  const unpinnedWorkingSet = input.receipts.filter((r) => recordRefusal(r, pop) === null);
  let attested = unpinnedWorkingSet.filter((r) => inProfileEncoding(r, pop));
  // Null while no issuer key was stated: there is no attested/unattested split
  // to make, and every check falls back to the whole submitted list.
  let attestsCheckpoint: ((cp: SignedCheckpoint) => boolean) | null = null;
  let issuerPins: string[] = [];
  // True only when a pin was supplied and at least one key in it could be read.
  let issuerPinUsable = false;
  if (!identity.attestsByMembership && !input.issuerTrust) {
    // Only worth saying when the audit actually leans on an issued object. An
    // audit with no receipts and no checkpoints rests on the extract alone, and
    // warning about a root it never used would cheapen the warning.
    if (input.receipts.length > 0 || input.checkpoints.length > 0) {
      warnings.push({
        code: "unauthenticated-issuer",
        id: "issuer",
        detail:
          `no verifier-supplied ${w.issuer} key; ${w.record} and checkpoint signatures prove internal consistency, not that the named ${w.issuer} produced them. Without one there is no way to tell a ${w.record} from this ${w.issuer} apart from any other, so every ${w.record} submitted is weighed as one set and the completeness guarantee is conditional`,
        severity: "warn",
      });
    }
  } else {
    const { usable: issuerDers, unreadable } = identity.attestsByMembership
      ? { usable: ["verified before the core"], unreadable: 0 }
      : identity.pinnedKeys(input.issuerTrust!.publicKeyPem);
    if (unreadable > 0 || issuerDers.length === 0) {
      // The verifier's own configuration is broken. Calling this a mismatch would
      // blame the receipts for a key we could not read.
      findings.push({
        code: "trust-key-unreadable",
        id: "issuer",
        detail:
          issuerDers.length === 0
            ? "no pinned issuer key could be read as a public key, so nothing is attested; supply PEM or base64 SPKI"
            : `${unreadable} of the pinned issuer keys could not be read as a public key; the rest are still in use`,
      });
    }
    {
      issuerPins = identity.attestsByMembership
        ? []
        : identity.pinPemsOf(input.issuerTrust!.publicKeyPem).filter((pem) => identity.toSpkiDer(pem) !== null);
      attestsCheckpoint = (cp) => identity.checkpointAttestedByPins(cp, issuerPins);
      issuerPinUsable = issuerDers.length > 0;
      // Naming a mismatch when the pin itself could not be read would blame the
      // receipts for the verifier's own broken setting - and every receipt at
      // once. `trust-key-unreadable` above already says what went wrong; nothing
      // is attested, so the settlements come back uncovered on their own.
      const namesMismatches = issuerDers.length > 0;
      // Attestation is pin-under-signature (K2). The carried PEM is not the
      // identity source; a kid match without a pin-valid signature still drops.
      const rejected = namesMismatches
        ? input.receipts.filter((r) => !identity.recordAttestedByPins(r, issuerPins, pop))
        : [];
      const foreign = rejected.filter((r) =>
        isDecisionRecord(r, pop)
          ? !issuerPins.some((pem) => identity.carriedMatches(r.publicKeyPem, pem))
          : !identity.receiptBelongsToPin(r, issuerPins),
      );
      const NAMED_LIMIT = 10;
      if (foreign.length > NAMED_LIMIT) {
        findings.push({
          code: "issuer-key-mismatch",
          id: "receipts",
          detail: `${foreign.length} ${pluralWord(w.record)} are signed by a key other than the pinned ${w.issuer} key, so none of them is coverage for any ${w.row}; first is nonce=${foreign[0].claims.nonce}`,
        });
      } else {
        for (const r of foreign) {
          const refusal = recordRefusal(r, pop);
          findings.push({
            code: "issuer-key-mismatch",
            id: r.claims.nonce,
            detail:
              refusal !== null
                ? `${w.record} nonce=${r.claims.nonce} refused: ${refusal} - not a key verdict, so it is not coverage for ${profile.recordRef(r) ?? `any ${w.row}`}`
                : `${w.record} nonce=${r.claims.nonce} is signed by a key other than the pinned ${w.issuer} key, so it is not coverage for ${profile.recordRef(r) ?? `any ${w.row}`}`,
          });
        }
      }
      for (const cp of namesMismatches ? input.checkpoints : []) {
        if (!attestsCheckpoint(cp)) {
          const refusal = coseDecodeRefusalHex(cp.coseHex);
          const grammar = [
            identity.hashClaimRefusal("chainHeadHash", cp.claims.chainHeadHash, true),
            identity.hashClaimRefusal("prevCheckpointHash", cp.claims.prevCheckpointHash, true),
          ].filter((name): name is string => name !== null);
          findings.push({
            code: "issuer-key-mismatch",
            id: `epoch-${cp.claims.epoch}`,
            detail:
              refusal !== null
                ? `checkpoint epoch ${cp.claims.epoch} refused: ${refusal} - not a key verdict, so it covers no window`
                : grammar.length > 0
                  ? `checkpoint epoch ${cp.claims.epoch} does not verify under the pinned ${w.issuer} key: ${grammar.join(", ")}, so it covers no window`
                  : `checkpoint epoch ${cp.claims.epoch} is signed by a key other than the pinned ${w.issuer} key`,
          });
        }
      }
      attested = input.receipts.filter((r) => identity.recordAttestedByPins(r, issuerPins, pop));
      for (const r of attested) {
        const verifying = identity.verifyingRecordPems(r, issuerPins, pop);
        if (verifying.length > 0 && !verifying.some((pem) => identity.carriedMatches(r.publicKeyPem, pem))) {
          warnings.push({
            code: "carried-key-mismatch",
            id: r.claims.nonce,
            severity: "warn",
            detail: `${w.record} nonce=${r.claims.nonce} verifies under a pinned ${w.issuer} key but the carried publicKeyPem is not that key`,
          });
        }
      }
      for (const cp of input.checkpoints.filter((c) => attestsCheckpoint!(c))) {
        const verifying = identity.verifyingCheckpointPems(cp, issuerPins);
        if (verifying.length > 0 && !verifying.some((pem) => identity.carriedMatches(cp.publicKeyPem, pem))) {
          warnings.push({
            code: "carried-key-mismatch",
            id: `epoch-${cp.claims.epoch}`,
            severity: "warn",
            detail: `checkpoint epoch ${cp.claims.epoch} verifies under a pinned ${w.issuer} key but the carried publicKeyPem is not that key`,
          });
        }
      }
    }
  }
  // Two sets ({{CEDULON-CORE}} Terminology). Coverage is settlement/attested
  // counting: empty when a pin was stated but none of it could be read.
  // Diagnostic is refusal naming plus genesis/epoch/window continuity: the
  // pinless arm when no usable pin is present. A diagnostic member is not
  // attested; totals/count/head compare only within one set.
  const pinlessCheckpoints = input.checkpoints.filter(
    (cp) => coseDecodeRefusalHex(cp.coseHex) === null,
  );
  const coverageCheckpoints = issuerPinUsable
    ? input.checkpoints.filter((cp) => attestsCheckpoint!(cp))
    : input.issuerTrust
      ? []
      : pinlessCheckpoints;
  const workingCheckpoints = issuerPinUsable ? coverageCheckpoints : pinlessCheckpoints;
  const namedCheckpoints = issuerPinUsable ? coverageCheckpoints : input.checkpoints;
  const diagnosticReceipts =
    issuerPinUsable || !input.issuerTrust
      ? attested
      : unpinnedWorkingSet.filter((r) => inProfileEncoding(r, pop));
  // Without an anchor the chain must be presented from its genesis; with one,
  // window N stands on its own and window N-1 is the previous audit's business.
  let expectedRootPrev: string | null = identity.initialExpectedRootPrev();
  let expectedFirstPrevCheckpoint: string | null = null;
  if (input.anchorCheckpoint) {
    // A valid anchor answers to the issuer root (MUST-T11-20). With no pin
    // there is no root to answer to: the key the anchor carries verifies any
    // anchor its holder minted, so it is not a fallback, and neither is it
    // for a stated pin that cannot be read.
    if (!identity.attestsByMembership && input.issuerTrust === undefined) {
      warnings.push({
        code: "unauthenticated-issuer",
        id: "anchor",
        severity: "warn",
        detail: `an anchor checkpoint was presented and no ${w.issuer} key was pinned for it to answer to, so it anchors nothing; the chain is walked from its genesis`,
      });
    }
    if (issuerPinUsable && attestsCheckpoint) {
      const anchor = input.anchorCheckpoint;
      let signatureOk = false;
      const refusal = coseDecodeRefusalHex(anchor.coseHex);
      if (refusal !== null) {
        findings.push({
          code: "checkpoint-total-mismatch",
          id: "anchor",
          detail: `anchor refused: ${refusal} - a named refusal of the presented object, not a signature verdict`,
        });
      } else if (!attestsCheckpoint(anchor)) {
        const grammar = [
          identity.hashClaimRefusal("chainHeadHash", anchor.claims.chainHeadHash, true),
          identity.hashClaimRefusal("prevCheckpointHash", anchor.claims.prevCheckpointHash, true),
        ].filter((name): name is string => name !== null);
        findings.push({
          code: "issuer-key-mismatch",
          id: "anchor",
          detail:
            grammar.length > 0
              ? `anchor checkpoint does not verify under the pinned ${w.issuer} key: ${grammar.join(", ")}, so it anchors nothing`
              : `anchor checkpoint is signed by a key other than the pinned ${w.issuer} key`,
        });
      } else {
        signatureOk = true;
      }
      if (signatureOk) {
        const verifying = identity.verifyingCheckpointPems(anchor, issuerPins);
        if (verifying.length > 0 && !verifying.some((pem) => identity.carriedMatches(anchor.publicKeyPem, pem))) {
          warnings.push({
            code: "carried-key-mismatch",
            id: "anchor",
            severity: "warn",
            detail: `anchor checkpoint verifies under a pinned ${w.issuer} key but the carried publicKeyPem is not that key`,
          });
        }
        if (coverageCheckpoints.length === 0) {
          identity.noteAnchorLinkFailure?.();
          findings.push({
            code: "window-coverage",
            id: "anchor",
            detail: "an anchor needs an attested checkpoint to precede",
          });
        } else {
          const first = coverageCheckpoints.reduce((a, b) =>
            a.claims.epoch <= b.claims.epoch ? a : b,
          );
          let adjacent = true;
          if (anchor.claims.epoch + 1 !== first.claims.epoch) {
            adjacent = false;
            identity.noteAnchorLinkFailure?.();
            findings.push({
              code: "window-coverage",
              id: "anchor",
              detail: `anchor epoch ${anchor.claims.epoch} + 1 !== first checkpoint epoch ${first.claims.epoch}`,
            });
          }
          if (anchor.claims.endMs !== first.claims.startMs) {
            adjacent = false;
            identity.noteAnchorLinkFailure?.();
            findings.push({
              code: "window-coverage",
              id: "anchor",
              detail: `anchor endMs ${anchor.claims.endMs} !== first checkpoint startMs ${first.claims.startMs}`,
            });
          }
          const want = identity.checkpointHash(anchor);
          if (first.claims.prevCheckpointHash !== want) {
            adjacent = false;
            identity.noteAnchorLinkFailure?.();
            findings.push({
              code: "window-coverage",
              id: "anchor",
              detail: `first checkpoint prevCheckpointHash does not equal checkpointHash(anchor)`,
            });
          }
          if (adjacent) {
            expectedFirstPrevCheckpoint = want;
            expectedRootPrev = identity.expectedRootPrevFromAnchor(anchor);
          }
        }
      }
    }
  }

  // Presentation order carries no weight. Rebuild the attested bag from the
  // prevReceiptHash links so every later walk (chain head, window coverage,
  // settlement match order) sees the same issuer order.
  if (profile.id !== "decision") {
    const spend = attested.filter((r): r is SignedReceipt => !isDecisionRecord(r, pop));
    const chained = identity.orderByIssuerChain(spend, expectedRootPrev);
    attested = [...chained.ordered, ...chained.leftover];
  }

  const receiptTime = receiptTimeGate(input, issuerPinUsable ? coverageCheckpoints : [], issuerPinUsable);
  let timesWithheld = receiptTime.all;
  const hiddenReceipts = new Set<PresentedRecord>();
  if (!timesWithheld) {
    for (const cp of receiptTime.withheld) {
      const segment = identity.receiptsOnAuthenticatedChain(
        diagnosticReceipts,
        cp,
        workingCheckpoints,
        expectedRootPrev,
        expectedFirstPrevCheckpoint,
        pop,
      );
      if (segment.records === null) {
        // Fail closed: without its chain, which records a withheld window covers cannot be
        // told, so no receipt time is used anywhere in this audit.
        timesWithheld = true;
        hiddenReceipts.clear();
        break;
      }
      for (const record of segment.records) hiddenReceipts.add(record);
    }
  }

  // A terms mismatch is a charge: this receipt broke the terms it named.
  // The same split as receiptRef clashes. With a usable pin the walk is
  // attested, so a foreign receipt never invents a verdict. Without one
  // the departure is said out loud, but not as a finding against a set
  // the verifier cannot vouch for. Cover, above, stays on the presented
  // list: silencing a name is not the same as inventing a charge.
  // Moved below the pin on purpose. Lifting attested above the manifest
  // block would also move issuer-key-mismatch before cover and the
  // manifest-key checks; those checks do not need the pin, and their
  // order is the order they are asked.
  // A manifest a stated publisher pin has refused is not terms: reading a
  // charge out of its body writes a finding against an honest receipt from a
  // document this audit rejected two hundred lines above. The refusal is
  // already reported as `manifest-key-mismatch`; the body stops here.
  const presentedManifestHash = input.manifest ? manifestHashIfReadable(input.manifest) : null;
  if (input.manifest && !manifestRejected && presentedManifestHash !== null) {
    const presentedHash = presentedManifestHash;
    // Terms are the signed payload. The JSON body is an unsigned copy; when it
    // differs, reading it would let a rewrite invent or hide a charge.
    const terms = manifestSignedBody(input.manifest);
    if (terms === null) {
      // The decoder already refused this manifest, or its payload is not a
      // manifest. There are no signed terms to compare.
    } else {
    for (const r of issuerPinUsable ? attested : unpinnedWorkingSet) {
      if (isDecisionRecord(r, pop)) continue;
      const consistentAbsence = r.claims.noManifest === true && r.claims.manifestHash === null;
      if (consistentAbsence || r.claims.manifestHash !== presentedHash) continue;
      const omitAmount = claimHidden(r, "amount");
      const omitCurrency = claimHidden(r, "currency");
      const omitPayee = claimHidden(r, "payee");
      if (omitAmount || omitCurrency || omitPayee) {
        const note = disclosureAbsent("step 4 manifest terms", profile.recordRef(r) ?? r.claims.nonce);
        if (disclosureNotesOpen()) {
          const read: string[] = [];
          if (omitAmount) read.push("amount");
          if (omitCurrency) read.push("currency");
          if (omitPayee) read.push("payee");
          rememberDisclosureGap(note, "step 4 manifest terms", r, read);
        }
        if (issuerPinUsable) findings.push(note);
        else warnings.push(note);
      }
      const hideTime = timesWithheld || hiddenReceipts.has(r);
      const broken = profile.terms(r, terms, {
        ...(hideTime ? { omitReceiptTime: true } : {}),
        ...(omitAmount ? { omitAmount: true } : {}),
        ...(omitCurrency ? { omitCurrency: true } : {}),
        ...(omitPayee ? { omitPayee: true } : {}),
      });
      if (broken.length > 0) {
        const charge = {
          code: "manifest-terms-mismatch" as const,
          id: profile.recordRef(r) ?? r.claims.nonce,
          detail: `the receipt carries the hash of this Trade Manifest but departs from it: ${broken.join("; ")}. A gate applying MUST-T8-2 and MUST-T3-3 would have refused this payment`,
        };
        if (issuerPinUsable) findings.push(charge);
        else warnings.push({ ...charge, severity: "warn" });
      }
    }
    }
  }

  // Ref membership wins: a receipt whose ref appears on this extract is
  // reconciled against it even when its own timestampMs sits outside the
  // window. The timestamp sieve applies only to receipts the extract does
  // not name (K5).
  const extractRefs = new Set(reconciled.map((s) => s.ref));
  // A document the pinned rail key refused is not evidence of anything, its
  // declared window included: letting it sieve the receipts would let a
  // forged extract declaring a far-off window drop every honest receipt out
  // of the population it is about to be counted in.
  const inScope =
    input.extract && !extractRejected
      ? attested.filter((r) => {
          const ref = profile.recordRef(r);
          if (ref !== null && extractRefs.has(ref)) {
            return true;
          }
          if (timesWithheld || hiddenReceipts.has(r)) return ref === null;
          return (
            r.claims.timestampMs >= input.extract!.body.windowStartMs &&
            r.claims.timestampMs < input.extract!.body.windowEndMs
          );
        })
    : attested;

  // Self-consistency is a question about the receipts this verifier accepts. Run
  // it over everything submitted and an attacker mints a receipt claiming a rail
  // ref the honest issuer already used, and the duplicate lands on the honest
  // set. Where there is no accepted set - no issuer key, or one nothing could be
  // read from - the submitted set is the only thing there is to be consistent
  // about, and its clashes are worth saying out loud.
  // Two questions with two different subjects. What a receipt says about itself
  // is asked of everything submitted; what two receipts say about each other is
  // asked of the set this verifier accepts, or of everything when there is no
  // accepted set to speak of.
  findings.push(
    ...findReceiptDefects(input.receipts.filter((r): r is SignedReceipt => !isDecisionRecord(r, pop))),
  );
  // With an issuer key a clash is between receipts the verifier accepts, so it
  // is a failure. Without one nothing distinguishes a submitted receipt from any
  // other, so the same clash cannot be pinned on anyone - said out loud, but not
  // as a verdict against a set the verifier cannot vouch for.
  // Both clashes are asked of the accepted set, before the time sieve: `inScope`
  // is the sieved population and is not the set walked here.
  const clashSet = (issuerPinUsable ? attested : unpinnedWorkingSet).filter(
    (r): r is SignedReceipt => !isDecisionRecord(r, pop),
  );
  for (const clash of [...findReceiptRefClashes(clashSet), ...findReceiptNonceClashes(clashSet)]) {
    if (issuerPinUsable) {
      findings.push(clash);
    } else {
      warnings.push({ ...clash, severity: "warn" });
    }
  }
  // A signed extract may still be another account's, or a window that does
  // not start where this one ends. Step 5 only authorises resolving against
  // the following window's extract.
  let nextOk = Boolean(
    input.nextExtract && extractVerifiesAgainstPin(input.nextExtract, pop, input.trust?.publicKeyPem, identity),
  );
  if (nextOk && input.extract && input.nextExtract && !extractRejected) {
    const next = input.nextExtract;
    const expectedAccount = extractAccountId(input.extract, pop);
    const gotAccount = extractAccountId(next, pop);
    const expectedRail = extractRailId(input.extract, pop);
    const gotRail = extractRailId(next, pop);
    const scopeGaps: Finding[] = [];
    if (gotAccount !== expectedAccount) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "nextExtract",
        detail: `following ${w.extract} covers ${w.account} ${gotAccount}, not the expected ${expectedAccount}`,
      });
    }
    if (gotRail !== expectedRail) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "nextExtract",
        detail: `following ${w.extract} covers ${w.rail} ${gotRail}, not the expected ${expectedRail}`,
      });
    }
    if (next.body.windowStartMs !== input.extract.body.windowEndMs) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "nextExtract",
        detail: `following ${w.extract} starts at ${next.body.windowStartMs}, not at the expected window start ${input.extract.body.windowEndMs}`,
      });
    }
    if (scopeGaps.length > 0) {
      findings.push(...scopeGaps);
      nextOk = false;
    }
  }
  // A row outside the following extract's own window is not a settlement of
  // that window, so it cannot close a trailing deferral (MUST-T10-10). Rows are
  // read when that extract's signature verifies and, if the presented extract
  // was accepted, its scope matches; if the presented extract was refused the
  // scope is not compared, and such a row is still reported.
  const nextInWindowRows: PresentedRow[] = [];
  let nextRowCount = 0;
  if (nextOk && input.extract) {
    const next = input.nextExtract!;
    for (const row of extractRows(next, pop)) {
      nextRowCount += 1;
      if (row.timestampMs < next.body.windowStartMs || row.timestampMs >= next.body.windowEndMs) {
        findings.push({
          code: "extract-scope-mismatch",
          id: row.ref,
          detail: `${w.row} ${row.ref} at ${row.timestampMs} is outside the following ${w.extract}'s declared window ${next.body.windowStartMs}..${next.body.windowEndMs}`,
        });
      } else {
        nextInWindowRows.push(row);
      }
    }
  }
  let prevOk = Boolean(
    input.previousExtract && extractVerifiesAgainstPin(input.previousExtract, pop, input.trust?.publicKeyPem, identity),
  );
  if (prevOk && input.extract && input.previousExtract && !extractRejected) {
    const prev = input.previousExtract;
    const expectedAccount = extractAccountId(input.extract, pop);
    const gotAccount = extractAccountId(prev, pop);
    const expectedRail = extractRailId(input.extract, pop);
    const gotRail = extractRailId(prev, pop);
    const scopeGaps: Finding[] = [];
    if (gotAccount !== expectedAccount) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "previousExtract",
        detail: `preceding ${w.extract} covers ${w.account} ${gotAccount}, not the expected ${expectedAccount}`,
      });
    }
    if (gotRail !== expectedRail) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "previousExtract",
        detail: `preceding ${w.extract} covers ${w.rail} ${gotRail}, not the expected ${expectedRail}`,
      });
    }
    if (prev.body.windowEndMs !== input.extract.body.windowStartMs) {
      scopeGaps.push({
        code: "extract-scope-mismatch",
        id: "previousExtract",
        detail: `preceding ${w.extract} ends at ${prev.body.windowEndMs}, not at the expected window end ${input.extract.body.windowStartMs}`,
      });
    }
    if (scopeGaps.length > 0) {
      findings.push(...scopeGaps);
      prevOk = false;
    }
  }
  const prevInWindowRows: PresentedRow[] = [];
  let prevRowCount = 0;
  if (prevOk && input.extract) {
    const prev = input.previousExtract!;
    for (const row of extractRows(prev, pop)) {
      prevRowCount += 1;
      if (row.timestampMs < prev.body.windowStartMs || row.timestampMs >= prev.body.windowEndMs) {
        findings.push({
          code: "extract-scope-mismatch",
          id: row.ref,
          detail: `${w.row} ${row.ref} at ${row.timestampMs} is outside the preceding ${w.extract}'s declared window ${prev.body.windowStartMs}..${prev.body.windowEndMs}`,
        });
      } else {
        prevInWindowRows.push(row);
      }
    }
  }
  const settlementBoundary: SettlementBoundary | undefined = input.extract
    ? {
        windowStartMs: input.extract.body.windowStartMs,
        windowEndMs: input.extract.body.windowEndMs,
        clockSkewMs: clockSkewOf(input.extract, pop),
        // A verified extract with no rows still closes the edge. One whose
        // every row sits outside its window does not: an empty array is
        // truthy, and attaching it would harden the deferral the
        // out-of-window row must not close.
        ...(nextOk && (nextRowCount === 0 || nextInWindowRows.length > 0)
          ? {
              nextRows: nextInWindowRows,
              nextWindowStartMs: input.nextExtract!.body.windowStartMs,
            }
          : {}),
        ...(prevOk && (prevRowCount === 0 || prevInWindowRows.length > 0)
          ? {
              prevRows: prevInWindowRows,
              prevWindowEndMs: input.previousExtract!.body.windowEndMs,
            }
          : {}),
      }
    : undefined;
  // A document the audit has just refused must not also be the evidence it
  // convicts with (MUST-T8-9 says this of a manifest; the rows of a refused
  // extract are the same shape on the money axis). The refusal is the finding.
  // Saying nothing at all would be the other failure: a reader cannot tell a
  // comparison that found nothing from one that never ran.
  let matchCounts: MatchCounts;
  if (extractRejected) {
    warnings.push({
      code: "settlement-comparison-skipped",
      id: "extract",
      severity: "warn",
      detail:
        extractRefusal !== null
          ? `the presented extract body was refused: ${extractRefusal} - not a signature verdict, so its rows were not reconciled against the ${pluralWord(w.record)}; no ${w.row} finding in this report was read out of that document`
          : `the presented extract was refused by the pinned ${w.extractKey}, so its rows were not reconciled against the ${pluralWord(w.record)}; no ${w.row} finding in this report was read out of that document`,
    });
    matchCounts = unreconciledCounts(inScope, reconciled, profile);
  } else {
    const classified = classifySettlementMatches(
      inScope,
      reconciled,
      settlementBoundary,
      profile,
      timesWithheld,
      (record) => hiddenReceipts.has(record),
    );
    findings.push(...classified.findings);
    matchCounts = classified.counts;
    carried = classified.carried;
    deferredRows = classified.deferredRows;
    matched = classified.matched;
  }
  const counts: AuditCounts = {
    receipts: {
      submitted: input.receipts.length,
      // Attested is only under a usable issuer root; covering is the coverage set.
      attested: issuerPinUsable ? attested.length : 0,
      covering: attested.length,
      inScope: inScope.length,
      ...matchCounts.receipts,
    },
    settlements: matchCounts.settlements,
  };
  const signedManifest = input.manifest ? manifestSignedBody(input.manifest) : null;
  const manifestPayeeBound = Boolean(signedManifest && typeof signedManifest.payee === "string");
  const counterpartyUnbound = input.extract ? profile.counterpartyUnbound(reconciled, manifestPayeeBound) : null;
  if (counterpartyUnbound !== null) {
    warnings.push({
      code: "counterparty-unbound",
      id: "counterparty",
      severity: "warn",
      detail: counterpartyUnbound,
    });
  }
  // Every check below reasons about what the issuer published. Walking the whole
  // submitted list instead means one receipt from a key the verifier already
  // rejected writes "the checkpoint lied" and "the chain is broken" against an
  // honest issuer - noise that argues for switching the pin off.
  const countersign = findCountersignFindings({
    receipts: (issuerPinUsable ? attested : unpinnedWorkingSet.filter((r) => inProfileEncoding(r, pop))).filter(
      (r): r is SignedReceipt => !isDecisionRecord(r, pop),
    ),
    payeeTrust: input.payeeTrust,
    manifest: manifestRejected ? undefined : input.manifest,
  });
  warnings.push(...countersign.warnings);
  findings.push(...countersign.findings);
  // A record that carries the pinned key but does not verify under it walks
  // the chain so the walk can name it ("signature failed" / bad-signature).
  // Dropping it silently would leave only the checkpoint totals to notice,
  // and a decider that also wrote the checkpoint would not let them.
  const chainWalk = issuerPinUsable
    ? input.receipts.filter(
        (r) =>
          identity.recordAttestedByPins(r, issuerPins, pop) ||
          (isDecisionRecord(r, pop)
            ? issuerPins.some((pem) => identity.carriedMatches(r.publicKeyPem, pem))
            : identity.receiptBelongsToPin(r, issuerPins)),
      )
    : // With no issuer key stated, the walk also takes the receipts outside
      // the profile's encoding, which attestation left out, so it can name them.
      input.issuerTrust
      ? attested
      : input.receipts;
  if (profile.id === "decision") {
    const decisionWalk = chainWalk.filter((r): r is SignedDecisionRecord => isDecisionRecord(r, pop));
    const brk = identity.findDecisionRecordChainBreak(decisionWalk, issuerPinUsable ? issuerPins : undefined);
    if (brk) {
      findings.push({
        code: "receipt-chain-break",
        id: decisionWalk[brk.index]?.claims.nonce ?? `decision-${brk.index}`,
        detail: `decision record chain ${brk.reason} at ${brk.index}`,
      });
    }
  } else {
    const spendWalk = chainWalk.filter((r): r is SignedReceipt => !isDecisionRecord(r, pop));
    const chain = identity.findReceiptChainBreak(
      spendWalk,
      issuerPinUsable ? issuerPins : undefined,
      expectedRootPrev,
    );
    if (chain) findings.push(chain);
  }
  const pinVerify = issuerPinUsable
    ? (cp: SignedCheckpoint) => identity.checkpointAttestedByPins(cp, issuerPins)
    : (cp: SignedCheckpoint) => identity.verifyCheckpoint(cp);
  // Totals/count/head run against diagnostic receipts of the same set as the
  // checkpoints under inspection. Under an unreadable pin that is the pinless
  // arm, not the empty coverage set - otherwise an honest chain would raise
  // false count/head mismatches while settlement correctly stays uncovered.
  const segmentSkips: CheckNotRun[] = [];
  findings.push(
    ...findCheckpointTotalMismatchesForIdentity(
      diagnosticReceipts,
      namedCheckpoints,
      (recs) => profile.checkpointTotals(recs),
      pop,
      w,
      expectedRootPrev,
      expectedFirstPrevCheckpoint,
      pinVerify,
      timesWithheld,
      new Set(receiptTime.withheld),
      segmentSkips,
      identity,
    ),
  );
  findings.push(
    ...findWindowCoverageForIdentity(
      diagnosticReceipts,
      workingCheckpoints,
      pop,
      w,
      expectedRootPrev,
      timesWithheld,
      hiddenReceipts,
      identity,
    ),
  );

  // A witness only adds evidence once the verifier has named the log. Until then
  // its inclusion receipts are a log anyone could have invented, and letting them
  // reach the epoch pool lets an attacker report the honest issuer for publishing
  // two checkpoints of one epoch. The warning says why they were left out.
  // Configuration means at least one readable key: an empty or unreadable pin
  // list is the same as naming no log.
  const witnessPin = input.witnessTrust
    ? identity.pinnedKeys(input.witnessTrust.publicKeyPem)
    : null;
  const witnessConfigured = Boolean(
    input.inclusionReceipts && witnessPin && witnessPin.usable.length > 0,
  );
  const witnessPem = witnessConfigured
    ? identity.pinPemsOf((input.witnessTrust as IssuerTrustPin).publicKeyPem).filter(
        (pem) => identity.toSpkiDer(pem) !== null,
      )
    : undefined;
  // MUST-T11-16: a witness body enters the epoch pool only under a usable
  // issuer root. Carried-key equality without that root is not attribution.
  const witnessCheckpoints =
    witnessConfigured && issuerPinUsable && attestsCheckpoint
      ? verifiedWitnessCheckpoints(
          input.inclusionReceipts!,
          witnessPem,
          attestsCheckpoint,
          pinVerify,
        )
      : [];
  const equiv = findEquivocationFindingForIdentity(
    [...coverageCheckpoints, ...witnessCheckpoints],
    pinVerify,
    identity,
  );
  if (equiv) findings.push(equiv);

  if (input.inclusionReceipts) {
    if (witnessConfigured) {
      const anchorPresented =
        input.anchorCheckpoint !== undefined &&
        issuerPinUsable &&
        attestsCheckpoint !== null &&
        attestsCheckpoint(input.anchorCheckpoint)
          ? [input.anchorCheckpoint]
          : [];
      const witness = findTransparencyWitness(
        workingCheckpoints,
        input.inclusionReceipts,
        witnessPem,
        issuerPinUsable ? attestsCheckpoint : null,
        anchorPresented,
      );
      findings.push(...witness.findings);
      warnings.push(...witness.warnings);
    } else {
      warnings.push({
        code: "unauthenticated-witness",
        id: "witness",
        detail:
          input.witnessTrust !== undefined
            ? "a witness pin was supplied but no key in it could be read as a public key; an inclusion receipt verified against the key it carries would say a log exists rather than that the named log anchored anything, so none was verified here and the receipt was left out of the comparison"
            : "no verifier-supplied witness key; an inclusion receipt verified against the key it carries would say a log exists rather than that the named log anchored anything, so none was verified here and the receipt was left out of the comparison",
        severity: "warn",
      });
    }
  }

  if (input.layer2) {
    const proof = input.layer2.inclusionProof;
    if (proof == null) {
      findings.push({
        code: "witness-inclusion-invalid",
        id: "witness-layer2",
        detail: "layer-2 inclusion input was presented without an inclusion proof",
      });
    } else if (proof.alg !== undefined && proof.alg !== "rfc9162-sha256") {
      findings.push({
        code: "witness-inclusion-invalid",
        id: "witness-layer2",
        detail: "layer-2 inclusion proof names an unknown tree algorithm",
      });
    } else if (!validInclusionProof(proof)) {
      // Same rule as verifyInclusion: the walk is defined over 32-byte
      // siblings and an index that resolves to the root. An empty path at
      // index 1 returns the leaf unchanged and would otherwise match a
      // witness-signed envelope whose tree head is that leaf.
      findings.push({
        code: "witness-inclusion-invalid",
        id: "witness-layer2",
        detail: "layer-2 inclusion proof is not a valid audit path",
      });
    } else {
      try {
        // Consumed whole, the way the checkpoint package reads hex: a
        // trailing non-hex suffix used to decode to the same bytes and pass.
        const candidate = strictHexBytes(input.layer2.candidateStatementHex);
        if (!candidate) {
          throw new Error("hex");
        }
        const statementHash = createHash("sha256").update(candidate).digest("hex");
        const pinned = input.witnessTrust?.publicKeyPem;
        const leafHash = rfc9162LeafHash(candidate);
        // MUST-T11-15 / MUST-T11-18: layer-2 accepts only under a verifier-held
        // witness pin. Without one, a receipt that verifies against the key it
        // carries would let an invented log pass.
        if (pinned === undefined) {
          findings.push({
            code: "witness-inclusion-invalid",
            id: "witness-layer2",
            detail:
              "layer-2 inclusion requires a pinned witness key; none was supplied",
          });
        } else if (pinnedKeys(pinned).usable.length === 0) {
          findings.push({
            code: "witness-inclusion-invalid",
            id: "witness-layer2",
            detail:
              "layer-2 inclusion requires a pinned witness key; the supplied pin could not be read",
          });
        } else {
          let hit = false;
          for (const rec of input.inclusionReceipts ?? []) {
            if (rec == null || typeof rec !== "object") continue;
            if (
              rec.statementHash !== statementHash ||
              proof.leafIndex !== rec.index ||
              !inclusionFromPinnedLog(rec, pinned)
            ) {
              continue;
            }
            let signed: ReturnType<typeof decodeInclusionPayload>;
            try {
              signed = decodeInclusionPayload(rec.coseHex);
            } catch {
              continue;
            }
            if (signed.alg === "rfc9162-sha256") {
              if (
                proof.alg !== "rfc9162-sha256" ||
                proof.treeSize !== signed.treeSize ||
                (rec.leafHash !== undefined && rec.leafHash !== leafHash)
              ) {
                continue;
              }
              const rfcProof: InclusionProof = {
                leafIndex: proof.leafIndex,
                siblings: proof.siblings,
                treeSize: signed.treeSize,
                alg: "rfc9162-sha256",
              };
              if (!rfc9162VerifyInclusion(leafHash, rfcProof, rec.treeHead)) {
                continue;
              }
              hit = true;
              break;
            }
            // Legacy three-entry signed payload: proof must omit alg and treeSize.
            // The audit accepts a verified legacy receipt without a separate
            // finding; verifyInclusionDetailed reports legacyTree to callers.
            if (proof.alg !== undefined || proof.treeSize !== undefined) {
              continue;
            }
            const root = applyInclusionProof(statementHash, proof);
            if (rec.treeHead !== root) {
              continue;
            }
            hit = true;
            break;
          }
          if (!hit) {
            findings.push({
              code: "witness-inclusion-invalid",
              id: "witness-layer2",
              detail:
                "candidate statement bytes and inclusion proof do not reproduce a witness-signed tree head",
            });
          }
        }
      } catch {
        findings.push({
          code: "witness-inclusion-invalid",
          id: "witness-layer2",
          detail: "layer-2 inclusion input could not be applied",
        });
      }
    }
  } else if (input.inclusionReceipts) {
    // An empty list is a supplied list: a witness is configured and recorded
    // nothing, so tier 2 was not exercised either (MUST-T11-10, MUST-T11-19).
    warnings.push({
      code: "witness-inclusion-not-exercised",
      id: "witness-layer2",
      severity: "warn",
      detail:
        "inclusion receipts were presented and no tier-2 pair was, so log membership was not proven; this says nothing about whether any of those receipts verified, which is the separate question a witness pin answers",
    });
  }

  // A signed redaction is honest but unverifiable: say so, and drop the claim to
  // conditional. Only a checkpoint that verifies gets to make this claim — an
  // unverifiable one has already been reported above. Walk the working
  // (diagnostic) set so an unreadable pin still names a redaction without
  // treating it as coverage.
  for (const cp of workingCheckpoints) {
    if (cp.claims.totals === null && verifiesOrRefusal(() => pinVerify(cp), cp.coseHex).ok) {
      warnings.push({
        code: "checkpoint-totals-redacted",
        id: `epoch-${cp.claims.epoch}`,
        detail: `checkpoint epoch ${cp.claims.epoch} was signed with its totals withheld; totals comparison skipped`,
        severity: "warn",
      });
    }
  }

  // Same split the older audit used: a stated issuer root reviews only the
  // checkpoints that root attests; with no root, every presented checkpoint
  // is reviewed and an unverifiable one is skipped inside the helper.
  const attestsForRetention = attestsCheckpoint;
  const retentionCheckpoints = attestsForRetention
    ? input.checkpoints.filter((cp) => attestsForRetention(cp))
    : input.checkpoints;
  applyRetentionAudience(input, retentionCheckpoints, findings, warnings, identity);

  const checkpointTimes = applyCheckpointTimeAnchor(input, findings, warnings);
  const extractTimes = applyExtractTimeAnchor(input, findings, warnings);
  const clock = erasureClock(ownField(input, "trustedNowMs"));
  applyErasureReview({
    scopeKey: raw,
    erasureRecords,
    erasurePolicy: policy,
    pins: issuerPins,
    receipts: input.receipts,
    checkpoints: input.checkpoints,
    findings,
    warnings,
    claimHidden,
    trustedBoundMs: clock.upperMs,
    trustedClockMs: clock.clockMs,
    verifiedBlockTimesMs: [...checkpointTimes, ...extractTimes],
  });

  for (const f of findings.filter((item) => item.severity === "warn")) {
    warnings.push(f);
  }
  const hard = findings.filter((f) => f.severity !== "warn");
  const timeNotRun = timesWithheld
    ? checksNotRunFor(profile.id)
    : receiptTime.withheld.length > 0
      ? receiptTime.withheld.flatMap((cp) => checksNotRunForCheckpoint(profile.id, cp, identity))
      : [];
  const checksNotRun = [...timeNotRun, ...segmentSkips];
  const timeReason = timesWithheld || receiptTime.withheld.length > 0 ? RECEIPT_TIME_REASON : undefined;
  // Every reason the result stays open is named: a time reason does not hide a missing disclosure.
  const openReasons = [
    ...(timeReason !== undefined ? [timeReason] : []),
    ...(warnings.some((item) => item.code === "disclosure-absent") ? ["disclosure-absent"] : []),
    ...(warnings.some((item) => item.code === "claim-erased") ? ["claim-erased"] : []),
    ...(warnings.some((item) => item.code === "erasure-record-unmatched") ? ["erasure-record-unmatched"] : []),
  ];
  const openReason = openReasons.length > 0 ? openReasons.join("; ") : undefined;
  const guarantee = reportGuarantee(warnings, hard);
  return {
    report: {
      ok: hard.length === 0,
      findings: hard,
      warnings,
      guarantee,
      summary: reportSummary(hard, w, profile.codes.rowWithoutRecord, openReason),
      counts,
      ...(checksNotRun.length > 0 ? { checksNotRun } : {}),
      ...(input.extract
        ? {
            scope: {
              accountId: extractAccountId(input.extract, pop),
              railId: extractRailId(input.extract, pop),
              windowStartMs: input.extract.body.windowStartMs,
              windowEndMs: input.extract.body.windowEndMs,
            },
          }
        : {}),
    },
    carried,
    deferredRows,
    matched,
    clashReceipts: clashSet,
    lastAttestedCheckpoint: coverageCheckpoints.reduce<SignedCheckpoint | undefined>(
      (last, cp) => (last === undefined || cp.claims.epoch > last.claims.epoch ? cp : last),
      undefined,
    ),
  };
}

function pushTimeAnchor(result: TimeAnchorResult, id: string, findings: Finding[], warnings: Finding[]): void {
  for (const note of result.findings) {
    findings.push({ code: note.code as FindingCode, id, detail: note.detail });
  }
  for (const note of result.warnings) {
    warnings.push({
      code: note.code as FindingCode,
      id,
      detail: note.detail,
      severity: "warn",
    });
  }
}

function isAnchorList(
  raw: AuditTimeAnchorInput | readonly AuditTimeAnchorInput[],
): raw is readonly AuditTimeAnchorInput[] {
  return Array.isArray(raw);
}

function listTimeAnchors(raw: AuditInput["timeAnchor"]): AuditTimeAnchorInput[] {
  if (raw === undefined) return [];
  if (isAnchorList(raw)) return [...raw];
  return [raw];
}

function proofHexOf(anchor: AuditTimeAnchorInput): string | undefined {
  const proof = anchorProof(anchor);
  return proof.kind === "text" ? proof.hex : undefined;
}

/** Absent or an explicit undefined value is no proof. Empty, non-text, or a getter is malformed. */
function anchorProof(anchor: AuditTimeAnchorInput): { kind: "absent" } | { kind: "malformed" } | { kind: "text"; hex: string } {
  if (anchor === null || typeof anchor !== "object") return { kind: "malformed" };
  let desc: PropertyDescriptor | undefined;
  try {
    desc = Object.getOwnPropertyDescriptor(anchor, "otsProofHex");
  } catch {
    return { kind: "malformed" };
  }
  if (desc === undefined) return { kind: "absent" };
  if (desc.get !== undefined || desc.set !== undefined) return { kind: "malformed" };
  if (!("value" in desc) || desc.value === undefined) return { kind: "absent" };
  if (typeof desc.value !== "string" || desc.value.length === 0) return { kind: "malformed" };
  return { kind: "text", hex: desc.value };
}

/** Same order as `hexToBytes`: odd length, then uppercase, then a non-hex digit. */
function otsHexRefusal(hex: string): "hex-odd" | "hex-not-lowercase" | "hex-not-hex" | null {
  if (hex.length % 2 !== 0) return "hex-odd";
  if (hex !== hex.toLowerCase()) return "hex-not-lowercase";
  if (!/^[0-9a-f]*$/.test(hex)) return "hex-not-hex";
  return null;
}

let timeAnchorVerifications = 0;

/**
 * How many full time-anchor verifications this process has run. It is a
 * read-only count: nothing outside this module can replace the verifier or
 * change a result.
 */
export function timeAnchorVerificationCount(): number {
  return timeAnchorVerifications;
}

let timeAnchorCheckpointScans = 0;

/**
 * Work units of the time-anchor pass while an anchor list was present: one per
 * checkpoint slot walked, one per proof that binds (checkpoint or extract), and
 * one per slot in the closing coverage pass. It grows with slots plus anchors,
 * never with their product.
 */
export function timeAnchorCheckpointScanCount(): number {
  return timeAnchorCheckpointScans;
}

function missingAnchorWithoutEpoch(): Finding {
  return {
    code: "time-anchor-missing",
    id: "time-anchor",
    severity: "warn",
    detail: NO_TIME_ANCHOR_DETAIL,
  };
}

/** Epoch from the COSE bytes. A claims field the caller can rewrite is not the id. */
function signedEpochOf(cp: SignedCheckpoint): number | null {
  try {
    const cose = strictHexBytes(cp.coseHex);
    if (!cose) return null;
    return checkpointFromCbor(decodeCoseSign1(cose).payload).epoch;
  } catch {
    return null;
  }
}

function missingAnchorFor(cp: SignedCheckpoint): Finding {
  const epoch = signedEpochOf(cp);
  return epoch === null ? missingAnchorWithoutEpoch() : missingTimeAnchor(epoch);
}

function missingTimeAnchor(epoch: number): Finding {
  return {
    code: "time-anchor-missing",
    id: `epoch-${epoch}`,
    severity: "warn",
    detail: `no OpenTimestamps proof was supplied for checkpoint epoch ${epoch}, so there is no evidence of when the checkpoint existed that the issuer does not control, and the completeness guarantee is conditional`,
  };
}

const NO_TIME_ANCHOR_DETAIL =
  "no OpenTimestamps proof was supplied, so there is no evidence of when the checkpoint existed that the issuer does not control, and the completeness guarantee is conditional";

type TimeAnchorSlot = { window: number; cp: SignedCheckpoint };

type DigestedCheckpoint = TimeAnchorSlot & { signedEndMs: number; signedEpoch: number };

function classifyAnchors(
  raw: AuditInput["timeAnchor"],
): Array<{ anchor: AuditTimeAnchorInput; hex: string | null }> {
  const out: Array<{ anchor: AuditTimeAnchorInput; hex: string | null }> = [];
  for (const anchor of listTimeAnchors(raw)) {
    const proof = anchorProof(anchor);
    if (proof.kind === "absent") continue;
    out.push({ anchor, hex: proof.kind === "text" ? proof.hex : null });
  }
  return out;
}

/**
 * Absent proof and no `requireTimeAnchor`: no notes.
 *
 * The window end is the signed `endMs` of the checkpoint the proof digest
 * matches. A caller-supplied `endMs` is not that end. When it disagrees, the
 * finding is `time-anchor-endms-mismatch` and the time rule still uses the
 * signed claim. An anchor whose digest matches no presented checkpoint is
 * `time-anchor-digest-mismatch` with `window: null`; those bytes are not
 * checked as if they had been presented. `requireTimeAnchor` asks for one
 * proof per checkpoint, and the warning names that checkpoint's epoch.
 */
function collectTimeAnchorNotes(
  raw: AuditInput["timeAnchor"],
  requireTimeAnchor: boolean | undefined,
  slots: TimeAnchorSlot[],
): AnchorCollect {
  const findings: WindowTimeAnchorNotes["findings"] = [];
  const warnings: WindowTimeAnchorNotes["warnings"] = [];
  const blockTimesMs: number[] = [];
  const finish = (): AnchorCollect => ({ findings, warnings, blockTimesMs });
  const place = (window: number | null, found: Finding[], warned: Finding[]) => {
    for (const finding of found) findings.push({ window, finding });
    for (const finding of warned) warnings.push({ window, finding });
  };
  assertTimeAnchorBound(raw);
  // An absent proof is not presented. A presented proof that is empty or not
  // text is a malformed presentation, named here; it binds nothing, so the
  // rest runs as if it were absent.
  const classified = classifyAnchors(raw);
  for (const item of classified) {
    if (item.hex === null) {
      place(null, [{ code: "presented-object-malformed", id: "time-anchor", detail: "ots-proof-not-text" }], []);
    }
  }
  const anchors = classified.filter((item) => item.hex !== null);
  if (anchors.length === 0) {
    if (requireTimeAnchor !== true) return finish();
    if (slots.length === 0) {
      warnings.push({
        window: 0,
        finding: {
          code: "time-anchor-missing",
          id: "time-anchor",
          severity: "warn",
          detail: NO_TIME_ANCHOR_DETAIL,
        },
      });
      return finish();
    }
    for (const slot of slots) warnings.push({ window: slot.window, finding: missingAnchorFor(slot.cp) });
    return finish();
  }

  // Coverage is kept by digest: a proof that binds once covers every copy of the
  // same signed bytes, and the last pass asks the set, so the work stays linear.
  const boundCps: SignedCheckpoint[] = [];
  const digestByCp = new WeakMap<SignedCheckpoint, string>();
  const signedEpochBySlot = new WeakMap<SignedCheckpoint, number>();
  const byDigest = new Map<string, DigestedCheckpoint>();
  for (const slot of slots) {
    timeAnchorCheckpointScans += 1;
    const cose = strictHexBytes(slot.cp.coseHex);
    if (!cose) continue;
    let signedEndMs: number;
    let signedEpoch: number;
    try {
      const decoded = checkpointFromCbor(decodeCoseSign1(cose).payload);
      signedEndMs = decoded.endMs;
      signedEpoch = decoded.epoch;
    } catch {
      continue;
    }
    const key = createHash("sha256").update(cose).digest("hex");
    const digested: DigestedCheckpoint = { ...slot, signedEndMs, signedEpoch };
    signedEpochBySlot.set(slot.cp, signedEpoch);
    digestByCp.set(slot.cp, key);
    if (!byDigest.has(key)) byDigest.set(key, digested);
  }
  const noPresented = (): Finding => ({
    code: "time-anchor-digest-mismatch",
    id: "time-anchor",
    detail: "OpenTimestamps proof digest matches no presented checkpoint",
  });
  const digestMissed = (): Finding => ({
    code: "time-anchor-digest-mismatch",
    id: "time-anchor",
    detail: "OpenTimestamps file digest does not equal SHA-256 of the checkpoint COSE_Sign1 bytes",
  });
  // A proof whose header cannot be read names no checkpoint, so it covers none.
  const unbound = (result: TimeAnchorResult) => {
    const found: Finding[] = [];
    const warned: Finding[] = [];
    pushTimeAnchor(result, "time-anchor", found, warned);
    place(null, found, warned);
  };
  const bind = (slot: DigestedCheckpoint, anchor: AuditTimeAnchorInput, result: TimeAnchorResult) => {
    const found: Finding[] = [];
    const warned: Finding[] = [];
    const blockMs = verifiedBlockMs(result);
    if (blockMs !== undefined) blockTimesMs.push(blockMs);
    if (anchor.endMs !== undefined && anchor.endMs !== slot.signedEndMs) {
      found.push({
        code: "time-anchor-endms-mismatch",
        id: `epoch-${slot.signedEpoch}`,
        detail: `caller endMs ${anchor.endMs} is not the signed checkpoint end ${slot.signedEndMs} for epoch ${slot.signedEpoch}`,
      });
    }
    pushTimeAnchor(result, `epoch-${slot.signedEpoch}`, found, warned);
    place(slot.window, found, warned);
    if (result.status !== "anchored") return;
    timeAnchorCheckpointScans += 1;
    boundCps.push(slot.cp);
  };
  for (const item of anchors) {
    const anchor = item.anchor;
    const hex = item.hex;
    if (hex === null) continue;
    // The proof's own size bound, before any copy of those bytes.
    if (hex.length > OTS_MAX_PROOF_BYTES * 2) {
      if (slots.length === 0) {
        place(null, [noPresented()], []);
        continue;
      }
      const read = readOtsFileDigest(new Uint8Array(0), Math.ceil(hex.length / 2));
      if (!read.ok) unbound(read.result);
      continue;
    }
    const refusal = otsHexRefusal(hex);
    if (refusal) {
      place(null, [{ code: "presented-object-malformed", id: "time-anchor", detail: refusal }], []);
      continue;
    }
    if (slots.length === 0) {
      place(null, [noPresented()], []);
      continue;
    }
    const byteLength = hex.length / 2;
    const prefix = Math.min(byteLength, OTS_FILE_DIGEST_PREFIX);
    const header = Buffer.from(hex.slice(0, prefix * 2), "hex");
    const read = readOtsFileDigest(header, byteLength);
    if (!read.ok) {
      unbound(read.result);
      continue;
    }
    const slot = byDigest.get(Buffer.from(read.digest).toString("hex"));
    if (!slot) {
      place(null, [digestMissed()], []);
      continue;
    }
    const proof = hexToBytes(hex);
    timeAnchorVerifications += 1;
    const result = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: strictHexBytes(slot.cp.coseHex) ?? undefined,
      otsProofBytes: proof,
      pinnedBitcoinHeaders: anchor.pinnedBitcoinHeaders,
      endMs: slot.signedEndMs,
      maxLagMs: anchor.maxLagMs,
      blockTimeToleranceMs: anchor.blockTimeToleranceMs,
      allowTestNetworkDifficulty: anchor.allowTestNetworkDifficulty,
    });
    if (result.code === "time-anchor-digest-mismatch") {
      const found: Finding[] = [];
      const warned: Finding[] = [];
      pushTimeAnchor(result, "time-anchor", found, warned);
      place(null, found, warned);
      continue;
    }
    bind(slot, anchor, result);
  }

  if (requireTimeAnchor === true) {
    const covered = coveredSlots(
      slots.map((slot) => slot.cp),
      boundCps,
      (cp) => digestByCp.get(cp),
    );
    for (let i = 0; i < slots.length; i += 1) {
      const slot = slots[i]!;
      timeAnchorCheckpointScans += 1;
      if (!covered[i]) {
        const epoch = signedEpochBySlot.get(slot.cp);
        warnings.push({
          window: slot.window,
          finding: epoch === undefined ? missingAnchorWithoutEpoch() : missingTimeAnchor(epoch),
        });
      }
    }
  }
  return finish();
}

const RECEIPT_TIME_REASON = "per-receipt timestamps were not available to this verifier";

const SPEND_RECEIPT_TIME_CHECKS = [
  "window",
  "count",
  "totals",
  "checkpoint head",
  "step 4 manifest terms",
  "step 5 ref sieve",
  "step 5 boundary",
] as const;

const DECISION_RECEIPT_TIME_CHECKS = [
  "decision window, count, totals",
  "checkpoint head",
  "step 5 ref sieve",
  "step 5 boundary",
] as const;

function checksNotRunFor(profileId: string): CheckNotRun[] {
  const names = profileId === "decision" ? DECISION_RECEIPT_TIME_CHECKS : SPEND_RECEIPT_TIME_CHECKS;
  return names.map((check) => ({ check, reason: RECEIPT_TIME_REASON }));
}

function checksNotRunForCheckpoint(
  profileId: string,
  cp: SignedCheckpoint,
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): CheckNotRun[] {
  const names = profileId === "decision" ? DECISION_RECEIPT_TIME_CHECKS : SPEND_RECEIPT_TIME_CHECKS;
  let windowId = `epoch-${cp.claims.epoch}`;
  try {
    windowId = `epoch-${cp.claims.epoch}:${identity.checkpointHash(cp)}`;
  } catch {
    // A checkpoint whose bytes cannot be hashed still names the epoch.
  }
  return names.map((check) => ({ check, reason: RECEIPT_TIME_REASON, window: windowId }));
}

/**
 * Receipt-time checks are withheld only for checkpoints the audit already
 * trusts for coverage. A key the checkpoint carries is not that trust.
 * With no usable issuer pin, nothing is withheld.
 * `all` is today's whole-audit withhold: every coverage checkpoint excludes the role.
 */
function receiptTimeGate(
  input: AuditInput,
  coverage: readonly SignedCheckpoint[],
  issuerPinUsable: boolean,
): { all: boolean; withheld: readonly SignedCheckpoint[] } {
  const none = { all: false, withheld: [] as readonly SignedCheckpoint[] };
  if (input.verifierRole === undefined || !issuerPinUsable || coverage.length === 0) return none;
  const excluding = coverage.filter((cp) => verifierOutsideTimingAudience(cp.claims, input.verifierRole));
  if (excluding.length === 0) return none;
  return {
    all: excluding.length === coverage.length,
    withheld: excluding,
  };
}

function applyRetentionAudience(
  input: AuditInput,
  checkpoints: SignedCheckpoint[],
  findings: Finding[],
  warnings: Finding[],
  identity: AuditIdentity = SHA256_AUDIT_IDENTITY,
): void {
  const pins = input.issuerTrust
    ? identity.pinPemsOf(input.issuerTrust.publicKeyPem).filter((pem) => identity.toSpkiDer(pem) !== null)
    : [];
  const attested = identity.attestsByMembership || pins.length > 0;
  for (const cp of checkpoints) {
    const authentic = attested ? identity.checkpointAttestedByPins(cp, pins) : identity.verifyCheckpoint(cp);
    if (!authentic) continue;
    for (const note of reviewCheckpointRetention(cp.claims, {
      disputePeriodMs: input.disputePeriodMs,
      verifierRole: input.verifierRole,
      requireRetention: input.requireRetention,
      requireCountAudience: input.requireCountAudience,
      requireIdentifierScope: input.requireIdentifierScope,
    })) {
      if (note.code === "timing-audience-exceeded" && !attested) continue;
      const item: Finding = {
        code: note.code,
        id: `epoch-${cp.claims.epoch}`,
        detail: note.detail,
        ...(note.severity === "warn" ? { severity: "warn" as const } : {}),
      };
      if (note.severity === "warn") warnings.push(item);
      else findings.push(item);
    }
  }
}

function verifiedBlockMs(result: TimeAnchorResult): number | undefined {
  const verified = result.status === "anchored" || result.code === "time-anchor-before-window-end";
  if (!verified || typeof result.blockHeaderTime !== "number" || !Number.isSafeInteger(result.blockHeaderTime)) {
    return undefined;
  }
  const ms = result.blockHeaderTime * 1000;
  return Number.isSafeInteger(ms) && ms >= 0 ? ms : undefined;
}

type AnchorCollect = WindowTimeAnchorNotes & { blockTimesMs: number[] };

function applyCheckpointTimeAnchor(input: AuditInput, findings: Finding[], warnings: Finding[]): number[] {
  const notes = collectTimeAnchorNotes(
    input.timeAnchor,
    input.requireTimeAnchor,
    input.checkpoints.map((cp) => ({ window: 0, cp })),
  );
  for (const note of notes.findings) findings.push(note.finding);
  for (const note of notes.warnings) warnings.push(note.finding);
  return notes.blockTimesMs;
}

type ExtractAnchorSlot = {
  window: number;
  extract: PresentedExtract;
  id: string;
  account: string;
  rail: string;
  windowStartMs: number;
  windowEndMs: number;
  octets: Uint8Array | null;
};

function makeExtractSlot(extract: PresentedExtract, window: number, pop: Population): ExtractAnchorSlot {
  const prepared = anchoredExtractPrepared(extract);
  let account = "";
  let rail = "";
  let windowStartMs = Number.NaN;
  const windowEndMs = typeof prepared?.windowEndMs === "number" ? prepared.windowEndMs : Number.NaN;
  try {
    const namedAccount = extractAccountId(extract, pop);
    const namedRail = extractRailId(extract, pop);
    if (typeof namedAccount === "string") account = namedAccount;
    if (typeof namedRail === "string") rail = namedRail;
    const start = extract.body?.windowStartMs;
    if (typeof start === "number") windowStartMs = start;
  } catch {
    // A body that is not the scoped object has no account, rail or window to read.
  }
  return {
    window,
    extract,
    account,
    rail,
    windowStartMs,
    windowEndMs,
    octets: prepared?.octets ?? null,
    id: `extract:${account}:${rail}:${windowStartMs}..${windowEndMs}`,
  };
}

function presentedExtractSlots(input: AuditInput): ExtractAnchorSlot[] {
  const pop = populationOf(input.profile);
  const slots: ExtractAnchorSlot[] = [];
  const push = (extract: PresentedExtract | undefined) => {
    if (!extract || typeof extract !== "object") return;
    slots.push(makeExtractSlot(extract, 0, pop));
  };
  push(input.extract);
  push(input.previousExtract);
  push(input.nextExtract);
  return slots;
}

function missingExtractAnchor(slot: ExtractAnchorSlot): Finding {
  return {
    code: "time-anchor-missing",
    id: slot.id,
    severity: "warn",
    detail: `no valid OpenTimestamps proof was established for extract account ${slot.account} rail ${slot.rail} window ${slot.windowStartMs}..${slot.windowEndMs}, so there is no evidence of when the extract existed that the rail does not control, and the completeness guarantee is conditional`,
  };
}

/**
 * Absent proof and no `requireExtractAnchor`: no notes.
 *
 * The window end is the signed `windowEndMs` of the extract the proof digest
 * matches. A caller-supplied `endMs` is not that end. An anchor whose digest
 * matches no presented extract is `time-anchor-digest-mismatch`. One proof
 * covers only the extracts whose anchored octets hash to it.
 */
function collectExtractAnchorNotes(
  raw: AuditInput["extractAnchors"],
  requireExtractAnchor: boolean | undefined,
  slots: ExtractAnchorSlot[],
): AnchorCollect {
  const findings: WindowTimeAnchorNotes["findings"] = [];
  const warnings: WindowTimeAnchorNotes["warnings"] = [];
  const blockTimesMs: number[] = [];
  const finish = (): AnchorCollect => ({ findings, warnings, blockTimesMs });
  const place = (window: number | null, found: Finding[], warned: Finding[]) => {
    for (const finding of found) findings.push({ window, finding });
    for (const finding of warned) warnings.push({ window, finding });
  };
  assertExtractAnchorBound(raw);
  const anchors = classifyAnchors(raw);
  if (anchors.length === 0) {
    if (requireExtractAnchor !== true || slots.length === 0) return finish();
    for (const slot of slots) warnings.push({ window: slot.window, finding: missingExtractAnchor(slot) });
    return finish();
  }

  const boundExtracts: PresentedExtract[] = [];
  const digestOf = new Map<PresentedExtract, string>();
  const byDigest = new Map<string, ExtractAnchorSlot>();
  for (const slot of slots) {
    const octets = slot.octets;
    if (!octets) continue;
    const key = createHash("sha256").update(octets).digest("hex");
    digestOf.set(slot.extract, key);
    if (!byDigest.has(key)) byDigest.set(key, slot);
  }
  const noPresented = (): Finding => ({
    code: "time-anchor-digest-mismatch",
    id: "time-anchor",
    detail: "OpenTimestamps proof digest matches no presented extract",
  });
  const digestMissed = (): Finding => ({
    code: "time-anchor-digest-mismatch",
    id: "time-anchor",
    detail: "OpenTimestamps file digest does not equal SHA-256 of the anchored extract octets",
  });
  const unbound = (result: TimeAnchorResult) => {
    const found: Finding[] = [];
    const warned: Finding[] = [];
    pushTimeAnchor(result, "time-anchor", found, warned);
    place(null, found, warned);
  };
  const bind = (slot: ExtractAnchorSlot, anchor: AuditTimeAnchorInput, result: TimeAnchorResult) => {
    const found: Finding[] = [];
    const warned: Finding[] = [];
    const blockMs = verifiedBlockMs(result);
    if (blockMs !== undefined) blockTimesMs.push(blockMs);
    if (anchor.endMs !== undefined && anchor.endMs !== slot.windowEndMs) {
      found.push({
        code: "time-anchor-endms-mismatch",
        id: slot.id,
        detail: `caller endMs ${anchor.endMs} is not the signed extract window end ${slot.windowEndMs} for account ${slot.account} rail ${slot.rail} window ${slot.windowStartMs}..${slot.windowEndMs}`,
      });
    }
    pushTimeAnchor(result, slot.id, found, warned);
    place(slot.window, found, warned);
    // A proof that does not verify does not cover. Late, skew and test-network
    // stay anchored and do cover. A warning whose status is failure does not.
    if (result.status !== "anchored") return;
    timeAnchorCheckpointScans += 1;
    boundExtracts.push(slot.extract);
  };
  for (const item of anchors) {
    const anchor = item.anchor;
    const hex = item.hex;
    if (hex === null) {
      place(null, [{ code: "presented-object-malformed", id: "time-anchor", detail: "ots-proof-not-text" }], []);
      continue;
    }
    if (hex.length > OTS_MAX_PROOF_BYTES * 2) {
      if (slots.length === 0) {
        place(null, [noPresented()], []);
        continue;
      }
      const read = readOtsFileDigest(new Uint8Array(0), Math.ceil(hex.length / 2));
      if (!read.ok) unbound(read.result);
      continue;
    }
    const refusal = otsHexRefusal(hex);
    if (refusal) {
      place(null, [{ code: "presented-object-malformed", id: "time-anchor", detail: refusal }], []);
      continue;
    }
    if (slots.length === 0) {
      place(null, [noPresented()], []);
      continue;
    }
    const byteLength = hex.length / 2;
    const prefix = Math.min(byteLength, OTS_FILE_DIGEST_PREFIX);
    const header = Buffer.from(hex.slice(0, prefix * 2), "hex");
    const read = readOtsFileDigest(header, byteLength);
    if (!read.ok) {
      unbound(read.result);
      continue;
    }
    const slot = byDigest.get(Buffer.from(read.digest).toString("hex"));
    if (!slot) {
      place(null, [digestMissed()], []);
      continue;
    }
    const proof = hexToBytes(hex);
    timeAnchorVerifications += 1;
    const result = verifyAnchoredExtractTimeAnchor(
      slot.octets === null
        ? null
        : {
            octets: slot.octets,
            windowEndMs: Number.isFinite(slot.windowEndMs) ? slot.windowEndMs : undefined,
          },
      proof,
      {
      pinnedBitcoinHeaders: anchor.pinnedBitcoinHeaders,
      maxLagMs: anchor.maxLagMs,
      blockTimeToleranceMs: anchor.blockTimeToleranceMs,
      allowTestNetworkDifficulty: anchor.allowTestNetworkDifficulty,
    });
    if (result.code === "time-anchor-digest-mismatch") {
      const found: Finding[] = [];
      const warned: Finding[] = [];
      pushTimeAnchor(result, "time-anchor", found, warned);
      place(null, found, warned);
      continue;
    }
    bind(slot, anchor, result);
  }

  if (requireExtractAnchor === true) {
    const covered = coveredSlots(
      slots.map((slot) => slot.extract),
      boundExtracts,
      (extract) => digestOf.get(extract),
    );
    for (let i = 0; i < slots.length; i += 1) {
      const slot = slots[i]!;
      timeAnchorCheckpointScans += 1;
      if (!covered[i]) warnings.push({ window: slot.window, finding: missingExtractAnchor(slot) });
    }
  }
  return finish();
}

function applyExtractTimeAnchor(input: AuditInput, findings: Finding[], warnings: Finding[]): number[] {
  if (!extractOptionsAsked(input)) return [];
  const notes = collectExtractAnchorNotes(input.extractAnchors, input.requireExtractAnchor, presentedExtractSlots(input));
  for (const note of notes.findings) findings.push(note.finding);
  for (const note of notes.warnings) warnings.push(note.finding);
  return notes.blockTimesMs;
}

const anchorNotesCache = new WeakMap<object, AnchorCollect>();

function timeAnchorsForRun(input: WindowsInput): AnchorCollect {
  const cached = anchorNotesCache.get(input);
  if (cached) return cached;
  const pop = populationOf(input.profile);
  const checkpoints = collectTimeAnchorNotes(
    input.timeAnchor,
    input.requireTimeAnchor,
    input.windows.flatMap((window, index) => window.checkpoints.map((cp) => ({ window: index, cp }))),
  );
  const extracts = extractOptionsAsked(input)
    ? collectExtractAnchorNotes(
        input.extractAnchors,
        input.requireExtractAnchor,
        input.windows.flatMap((window, index) =>
          window.extract && typeof window.extract === "object" ? [makeExtractSlot(window.extract, index, pop)] : [],
        ),
      )
    : { findings: [], warnings: [], blockTimesMs: [] as number[] };
  const notes: AnchorCollect = {
    findings: [...checkpoints.findings, ...extracts.findings],
    warnings: [...checkpoints.warnings, ...extracts.warnings],
    blockTimesMs: [...checkpoints.blockTimesMs, ...extracts.blockTimesMs],
  };
  anchorNotesCache.set(input, notes);
  return notes;
}

/** Same rule `audit()` uses: a scope-only warning does not drop the guarantee. */
function reportGuarantee(warnings: Finding[], hard: Finding[]): AuditReport["guarantee"] {
  const scopeOnly = new Set<FindingCode>(["counterparty-unbound"]);
  const guaranteeWarnings = warnings.filter((item) => !scopeOnly.has(item.code));
  const doubtedEvidence = hard.some(
    (f) =>
      f.code.startsWith("time-anchor-") ||
      f.code === "extract-key-mismatch" ||
      f.code === "trust-key-unreadable" ||
      f.code === "extract-scope-mismatch" ||
      f.code === "extract-settlement-mismatch" ||
      f.code === "issuer-key-mismatch" ||
      f.code === "manifest-key-mismatch" ||
      f.code === "presented-object-malformed",
  );
  return guaranteeWarnings.length === 0 && !doubtedEvidence ? "unconditional" : "conditional";
}

function reportSummary(
  hard: Finding[],
  words: ProfileWords,
  rowWithoutRecord: string,
  timeReason?: string,
): string {
  const missing = hard.filter((f) => f.code === rowWithoutRecord);
  if (hard.length === 0 && timeReason !== undefined) return `audit: conditional ${timeReason}`;
  return hard.length === 0
    ? "audit: balanced"
    : missing.length > 0
      ? `audit: ${missing.length} ${words.row} without ${words.record} → FAIL`
      : `audit: ${hard.length} finding(s) → FAIL`;
}

export type FindingObject = {
  findingObjectVersion: typeof FINDING_OBJECT_VERSION;
  ok: boolean;
  guarantee: AuditReport["guarantee"];
  summary: string;
  receipts: number;
  findings: Finding[];
  warnings: Finding[];
  scope?: AuditScope;
  counts: AuditCounts;
  checksNotRun?: ReadonlyArray<CheckNotRun>;
};

/**
 * The receipt total is the count the audit measured. The second parameter is
 * kept so existing calls still compile; it is not read, because a number the
 * caller hands over and a number the report counted are one fact from two
 * sources, and the two disagreed the day a caller passed the wrong one.
 *
 * @param _receiptCount ignored since 0.11.0; `report.counts.receipts.submitted` is the total.
 */
export function toFindingObject(report: AuditReport, _receiptCount?: number): FindingObject {
  return {
    findingObjectVersion: FINDING_OBJECT_VERSION,
    ok: report.ok,
    guarantee: report.guarantee,
    summary: report.summary,
    receipts: report.counts.receipts.submitted,
    findings: report.findings,
    warnings: report.warnings,
    // A caller reading this object makes the same judgement as an operator
    // reading the text, so it carries the same scope. Absent when no extract
    // declared one.
    ...(report.scope ? { scope: report.scope } : {}),
    // And the same population: the classes every row landed in, so a row
    // rightly excluded without a finding is still on the record.
    counts: report.counts,
    ...(report.checksNotRun !== undefined ? { checksNotRun: report.checksNotRun } : {}),
  };
}

/** The two lines `formatAudit` prints for the counts; one per side. */
function formatCounts(counts: AuditCounts, slots: SlotSink): string[] {
  const r = counts.receipts;
  const s = counts.settlements;
  const n = (value: unknown) => slots.nonNeg(value);
  return [
    `counts\treceipts\tsubmitted=${n(r.submitted)} attested=${n(r.attested)} covering=${n(r.covering)} in-scope=${n(r.inScope)} aborted=${n(r.aborted)} settled=${n(r.settled)} matched=${n(r.matched)} deferred=${n(r.deferred)} carried=${n(r.carried)} unmatched=${n(r.unmatched)} repeated=${n(r.repeated)} unreconciled=${n(r.unreconciled)}`,
    `counts\tsettlements\trows=${n(s.rows)} matched=${n(s.matched)} deferred=${n(s.deferred)} unmatched=${n(s.unmatched)} repeated=${n(s.repeated)} unreconciled=${n(s.unreconciled)}`,
  ];
}

/**
 * Visible escapes for text the operator report interpolates from the report
 * object. Keeps each value on one physical line and stops terminal controls
 * from rewriting the screen. Combining marks are left alone so non-Latin
 * scripts keep their legitimate combining sequences. `toFindingObject` does
 * not call this: JSON carries the raw values.
 *
 * The public contract is strings only. Non-string input still throws: the
 * typed callers (`live-extract-ids`, direct tests) pass strings, and
 * `formatAudit` converts through its own writers before calling this.
 */
export function escapeReportText(value: string): string {
  let out = "";
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (ch === "\\") {
      out += "\\\\";
    } else if (
      cp <= 0x1f ||
      cp === 0x7f ||
      (cp >= 0x80 && cp <= 0x9f) ||
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x061c ||
      (cp >= 0x115f && cp <= 0x1160) ||
      (cp >= 0x17b4 && cp <= 0x17b5) ||
      (cp >= 0x180b && cp <= 0x180f) ||
      (cp >= 0xd800 && cp <= 0xdfff) ||
      (cp >= 0x200b && cp <= 0x200f) ||
      cp === 0x2028 ||
      cp === 0x2029 ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2060 && cp <= 0x206f) ||
      cp === 0x3164 ||
      (cp >= 0xfe00 && cp <= 0xfe0f) ||
      cp === 0xfeff ||
      cp === 0xffa0 ||
      (cp >= 0xfff0 && cp <= 0xfffb) ||
      (cp >= 0x1bca0 && cp <= 0x1bca3) ||
      (cp >= 0x1d173 && cp <= 0x1d17a) ||
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      (cp >= 0xe0100 && cp <= 0xe01ef)
    ) {
      out += cp > 0xffff ? `\\u{${cp.toString(16)}}` : "\\u" + cp.toString(16).padStart(4, "0");
    } else {
      out += ch;
    }
  }
  return out;
}

/**
 * Scope `name=value` fields: after `escapeReportText`, also escape the
 * characters that would forge another field or a `[start,end)` window token
 * inside a value. TAB is already escaped by `escapeReportText`.
 */
function escapeScopeValue(value: string): string {
  return escapeReportText(value)
    .replaceAll("=", "\\u003d")
    .replaceAll("[", "\\u005b")
    .replaceAll(")", "\\u0029")
    .replaceAll(",", "\\u002c");
}

/**
 * Unforgeable marker for a slot whose value is not the expected type.
 * `escapeReportText` never emits brace-form `\u{0}` (brace form is only for
 * code points above U+FFFF; U+0000 becomes `\u0000`), so a real string,
 * including the empty string and the literal characters `undefined`, cannot
 * equal this after escaping. A valid number slot prints decimal digits only,
 * so it cannot equal the marker either. One marker covers both missing and
 * wrong-typed values: the operator needs to know the slot is not content, not
 * which failure mode produced the gap.
 */
const INVALID_SLOT_VALUE = "\\u{0}";

/**
 * Collects whether any slot printed the invalid marker. `formatAudit` refuses
 * to call a report balanced when this is set.
 */
type SlotSink = {
  invalid: boolean;
  text: (value: unknown) => string;
  scope: (value: unknown) => string;
  int: (value: unknown) => string;
  nonNeg: (value: unknown) => string;
};

function makeSlotSink(): SlotSink {
  const sink: SlotSink = {
    invalid: false,
    text(value: unknown): string {
      if (typeof value === "string") return escapeReportText(value);
      sink.invalid = true;
      return INVALID_SLOT_VALUE;
    },
    scope(value: unknown): string {
      if (typeof value === "string") return escapeScopeValue(value);
      sink.invalid = true;
      return INVALID_SLOT_VALUE;
    },
    int(value: unknown): string {
      if (typeof value === "number" && Number.isSafeInteger(value)) {
        return String(value);
      }
      sink.invalid = true;
      return INVALID_SLOT_VALUE;
    },
    nonNeg(value: unknown): string {
      if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
        return String(value);
      }
      sink.invalid = true;
      return INVALID_SLOT_VALUE;
    },
  };
  return sink;
}

function conditionalTimeReason(snap: {
  ok: unknown;
  findings: readonly unknown[] | null;
  checksNotRun?: readonly PlainCheckNotRun[];
}): string | undefined {
  if (snap.ok !== true || snap.findings === null || snap.findings.length !== 0) return undefined;
  const list = snap.checksNotRun;
  if (list === undefined || list.length === 0) return undefined;
  const named = list.find((item) => typeof item.reason === "string");
  return typeof named?.reason === "string" ? named.reason : "checks not run";
}

function conditionalResultReason(snap: {
  ok: unknown;
  findings: readonly unknown[] | null;
  checksNotRun?: readonly PlainCheckNotRun[];
  warnings: PlainWarning[] | null;
}): string | undefined {
  const time = conditionalTimeReason(snap);
  if (snap.ok !== true || snap.findings === null || snap.findings.length !== 0) return time;
  const names: string[] = [];
  if (snap.warnings?.some((item) => item.code === "disclosure-absent") === true) names.push("disclosure-absent");
  if (snap.warnings?.some((item) => item.code === "claim-erased") === true) names.push("claim-erased");
  if (snap.warnings?.some((item) => item.code === "erasure-record-unmatched") === true) {
    names.push("erasure-record-unmatched");
  }
  const named = names.join("; ");
  if (time !== undefined) return named.length > 0 ? `${time}; ${named}` : time;
  return named.length > 0 ? named : undefined;
}

function formatResultLine(
  ok: unknown,
  findings: readonly unknown[] | null,
  slotInvalid: boolean,
  timeReason?: string,
  conditional = false,
): string {
  const okBool = ok === true || ok === false;
  if (!okBool || findings === null || slotInvalid) {
    // Fixed words only: never print String(ok) or a forged length.
    return "result\tinconsistent ok=invalid findings=invalid";
  }
  // Length is always the plain snapshot array's real numeric length.
  const n = String(findings.length);
  if (ok === true && findings.length > 0) {
    // ok=true with findings is a hand-built contradiction; never call it balanced.
    return `result\tinconsistent ok=true findings=${n}`;
  }
  if (ok === true && timeReason !== undefined) {
    return `result\tconditional findings=0\t${escapeReportText(timeReason)}`;
  }
  // A client may read only this line: a conditional guarantee is never printed as balanced.
  if (ok === true && conditional) return "result\tconditional findings=0";
  if (ok === true) return "result\tbalanced findings=0";
  return `result\tfail findings=${n}`;
}

type PlainNeed = {
  evidence: unknown;
  ref: unknown;
  windowEndMs: unknown;
  windowStartMs: unknown;
  rowFromMs: unknown;
  rowToMs: unknown;
};

type PlainFinding = {
  code: unknown;
  id: unknown;
  detail: unknown;
};

type PlainWarning = {
  code: unknown;
  detail: unknown;
  needs: PlainNeed | undefined;
};

type PlainScope = {
  accountId: unknown;
  railId: unknown;
  windowStartMs: unknown;
  windowEndMs: unknown;
};

type PlainCounts = {
  receipts: {
    submitted: unknown;
    attested: unknown;
    covering: unknown;
    inScope: unknown;
    aborted: unknown;
    settled: unknown;
    matched: unknown;
    deferred: unknown;
    carried: unknown;
    unmatched: unknown;
    repeated: unknown;
    unreconciled: unknown;
  };
  settlements: {
    rows: unknown;
    matched: unknown;
    deferred: unknown;
    unmatched: unknown;
    repeated: unknown;
    unreconciled: unknown;
  };
};

type PlainCheckNotRun = {
  check: unknown;
  reason: unknown;
  window?: unknown;
};

type AuditReportSnapshot = {
  ok: unknown;
  findings: PlainFinding[] | null;
  warnings: PlainWarning[] | null;
  guarantee: unknown;
  summary: unknown;
  scope: PlainScope | undefined;
  counts: PlainCounts | null;
  checksNotRun: PlainCheckNotRun[] | undefined;
  inconsistent: boolean;
  /** Whole report unreadable (wrong runtime type or revoked Proxy); print only the result line. */
  fatal: boolean;
};

function readOwn(obj: object, key: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: (obj as Record<string, unknown>)[key] };
  } catch {
    return { ok: false };
  }
}

const INVALID_PLAIN_NEED: PlainNeed = {
  evidence: undefined,
  ref: undefined,
  windowEndMs: undefined,
  windowStartMs: undefined,
  rowFromMs: undefined,
  rowToMs: undefined,
};

function snapshotNeed(raw: unknown): { need: PlainNeed | undefined; inconsistent: boolean } {
  // Absence is only undefined. Any other value is present; falsy non-objects are invalid.
  if (raw === undefined) return { need: undefined, inconsistent: false };
  if (raw === null || typeof raw !== "object") {
    return { need: { ...INVALID_PLAIN_NEED }, inconsistent: true };
  }
  const evidence = readOwn(raw, "evidence");
  const ref = readOwn(raw, "ref");
  const windowEndMs = readOwn(raw, "windowEndMs");
  const windowStartMs = readOwn(raw, "windowStartMs");
  const rowFromMs = readOwn(raw, "rowFromMs");
  const rowToMs = readOwn(raw, "rowToMs");
  if (
    !evidence.ok ||
    !ref.ok ||
    !windowEndMs.ok ||
    !windowStartMs.ok ||
    !rowFromMs.ok ||
    !rowToMs.ok
  ) {
    return { need: { ...INVALID_PLAIN_NEED }, inconsistent: true };
  }
  return {
    need: {
      evidence: evidence.value,
      ref: ref.value,
      windowEndMs: windowEndMs.value,
      windowStartMs: windowStartMs.value,
      rowFromMs: rowFromMs.value,
      rowToMs: rowToMs.value,
    },
    inconsistent: false,
  };
}

function snapshotFinding(el: unknown): { item: PlainFinding; inconsistent: boolean } {
  if (el === null || typeof el !== "object") {
    return { item: { code: undefined, id: undefined, detail: undefined }, inconsistent: false };
  }
  const code = readOwn(el, "code");
  const id = readOwn(el, "id");
  const detail = readOwn(el, "detail");
  if (!code.ok || !id.ok || !detail.ok) {
    return {
      item: { code: undefined, id: undefined, detail: undefined },
      inconsistent: true,
    };
  }
  return { item: { code: code.value, id: id.value, detail: detail.value }, inconsistent: false };
}

function snapshotWarning(el: unknown): { item: PlainWarning; inconsistent: boolean } {
  if (el === null || typeof el !== "object") {
    return {
      item: { code: undefined, detail: undefined, needs: undefined },
      inconsistent: false,
    };
  }
  const code = readOwn(el, "code");
  const detail = readOwn(el, "detail");
  const needsRaw = readOwn(el, "needs");
  if (!code.ok || !detail.ok || !needsRaw.ok) {
    return {
      item: { code: undefined, detail: undefined, needs: undefined },
      inconsistent: true,
    };
  }
  const needSnap = snapshotNeed(needsRaw.value);
  return {
    item: { code: code.value, detail: detail.value, needs: needSnap.need },
    inconsistent: needSnap.inconsistent,
  };
}

/**
 * Copy an array-like report field once into a new plain array. There is no
 * AUDIT_MAX_* bound for findings or warnings on the report; this path does not
 * invent one.
 */
function snapshotArray<T>(
  raw: unknown,
  mapEl: (el: unknown) => { item: T; inconsistent: boolean },
): { list: T[] | null; inconsistent: boolean } {
  // Type queries (Array.isArray) can throw on a revoked Proxy; keep them inside the guard.
  try {
    if (!Array.isArray(raw)) return { list: null, inconsistent: true };
    let inconsistent = false;
    const list = Array.from(raw, (el) => {
      const mapped = mapEl(el);
      if (mapped.inconsistent) inconsistent = true;
      return mapped.item;
    });
    return { list, inconsistent };
  } catch {
    return { list: null, inconsistent: true };
  }
}

const INVALID_PLAIN_SCOPE: PlainScope = {
  accountId: undefined,
  railId: undefined,
  windowStartMs: undefined,
  windowEndMs: undefined,
};

function snapshotScope(raw: unknown): {
  scope: PlainScope | undefined;
  inconsistent: boolean;
} {
  // Absence is only undefined. Any other value is present; falsy non-objects are invalid.
  if (raw === undefined) return { scope: undefined, inconsistent: false };
  if (raw === null || typeof raw !== "object") {
    return { scope: { ...INVALID_PLAIN_SCOPE }, inconsistent: true };
  }
  const accountId = readOwn(raw, "accountId");
  const railId = readOwn(raw, "railId");
  const windowStartMs = readOwn(raw, "windowStartMs");
  const windowEndMs = readOwn(raw, "windowEndMs");
  const inconsistent =
    !accountId.ok || !railId.ok || !windowStartMs.ok || !windowEndMs.ok;
  return {
    scope: {
      accountId: accountId.ok ? accountId.value : undefined,
      railId: railId.ok ? railId.value : undefined,
      windowStartMs: windowStartMs.ok ? windowStartMs.value : undefined,
      windowEndMs: windowEndMs.ok ? windowEndMs.value : undefined,
    },
    inconsistent,
  };
}

function snapshotCounts(raw: unknown): { counts: PlainCounts | null; inconsistent: boolean } {
  if (raw === null || typeof raw !== "object") {
    return { counts: null, inconsistent: true };
  }
  const receiptsRaw = readOwn(raw, "receipts");
  const settlementsRaw = readOwn(raw, "settlements");
  if (!receiptsRaw.ok || !settlementsRaw.ok) {
    return { counts: null, inconsistent: true };
  }
  if (
    receiptsRaw.value === null ||
    typeof receiptsRaw.value !== "object" ||
    settlementsRaw.value === null ||
    typeof settlementsRaw.value !== "object"
  ) {
    return { counts: null, inconsistent: true };
  }
  const r = receiptsRaw.value;
  const s = settlementsRaw.value;
  const receiptKeys = [
    "submitted",
    "attested",
    "covering",
    "inScope",
    "aborted",
    "settled",
    "matched",
    "deferred",
    "carried",
    "unmatched",
    "repeated",
    "unreconciled",
  ] as const;
  const settlementKeys = [
    "rows",
    "matched",
    "deferred",
    "unmatched",
    "repeated",
    "unreconciled",
  ] as const;
  const receipts: PlainCounts["receipts"] = {
    submitted: undefined,
    attested: undefined,
    covering: undefined,
    inScope: undefined,
    aborted: undefined,
    settled: undefined,
    matched: undefined,
    deferred: undefined,
    carried: undefined,
    unmatched: undefined,
    repeated: undefined,
    unreconciled: undefined,
  };
  const settlements: PlainCounts["settlements"] = {
    rows: undefined,
    matched: undefined,
    deferred: undefined,
    unmatched: undefined,
    repeated: undefined,
    unreconciled: undefined,
  };
  for (const key of receiptKeys) {
    const got = readOwn(r, key);
    if (!got.ok) return { counts: null, inconsistent: true };
    receipts[key] = got.value;
  }
  for (const key of settlementKeys) {
    const got = readOwn(s, key);
    if (!got.ok) return { counts: null, inconsistent: true };
    settlements[key] = got.value;
  }
  return { counts: { receipts, settlements }, inconsistent: false };
}

const EMPTY_INVALID_SNAPSHOT: AuditReportSnapshot = {
  ok: undefined,
  findings: null,
  warnings: null,
  guarantee: undefined,
  summary: undefined,
  scope: undefined,
  counts: null,
  checksNotRun: undefined,
  inconsistent: true,
  fatal: true,
};

function snapshotChecksNotRun(raw: unknown): { list: PlainCheckNotRun[] | undefined; inconsistent: boolean } {
  if (raw === undefined) return { list: undefined, inconsistent: false };
  if (!Array.isArray(raw)) return { list: undefined, inconsistent: true };
  let inconsistent = false;
  const list: PlainCheckNotRun[] = [];
  for (const item of raw) {
    if (item === null || typeof item !== "object") {
      inconsistent = true;
      list.push({ check: undefined, reason: undefined });
      continue;
    }
    const check = readOwn(item, "check");
    const reason = readOwn(item, "reason");
    const windowId = readOwn(item, "window");
    if (!check.ok || !reason.ok || !windowId.ok) inconsistent = true;
    list.push({
      check: check.ok ? check.value : undefined,
      reason: reason.ok ? reason.value : undefined,
      ...(windowId.ok && windowId.value !== undefined ? { window: windowId.value } : {}),
    });
  }
  return { list, inconsistent };
}

/**
 * The formatter treats the report as data of unknown runtime types; it reads
 * each field once and prints from a plain snapshot.
 */
function snapshotAuditReport(report: AuditReport): AuditReportSnapshot {
  try {
    if (report === null || typeof report !== "object") {
      return { ...EMPTY_INVALID_SNAPSHOT };
    }
    let inconsistent = false;
    const okRead = readOwn(report, "ok");
    const findingsRead = readOwn(report, "findings");
    const warningsRead = readOwn(report, "warnings");
    const guaranteeRead = readOwn(report, "guarantee");
    const summaryRead = readOwn(report, "summary");
    const scopeRead = readOwn(report, "scope");
    const countsRead = readOwn(report, "counts");
    const checksNotRunRead = readOwn(report, "checksNotRun");
    if (
      !okRead.ok &&
      !findingsRead.ok &&
      !warningsRead.ok &&
      !guaranteeRead.ok &&
      !summaryRead.ok &&
      !scopeRead.ok &&
      !countsRead.ok
    ) {
      // Every top-level get failed (revoked Proxy): nothing to print but the verdict.
      return { ...EMPTY_INVALID_SNAPSHOT };
    }
    if (
      !okRead.ok ||
      !findingsRead.ok ||
      !warningsRead.ok ||
      !guaranteeRead.ok ||
      !summaryRead.ok ||
      !scopeRead.ok ||
      !countsRead.ok
    ) {
      inconsistent = true;
    }
    const findingsSnap = findingsRead.ok
      ? snapshotArray(findingsRead.value, snapshotFinding)
      : { list: null as PlainFinding[] | null, inconsistent: true };
    const warningsSnap = warningsRead.ok
      ? snapshotArray(warningsRead.value, snapshotWarning)
      : { list: null as PlainWarning[] | null, inconsistent: true };
    const scopeSnap = scopeRead.ok
      ? snapshotScope(scopeRead.value)
      : { scope: undefined, inconsistent: true };
    const countsSnap = countsRead.ok
      ? snapshotCounts(countsRead.value)
      : { counts: null as PlainCounts | null, inconsistent: true };
    const checksSnap = checksNotRunRead.ok
      ? snapshotChecksNotRun(checksNotRunRead.value)
      : { list: undefined, inconsistent: true };
    if (findingsSnap.inconsistent) inconsistent = true;
    if (warningsSnap.inconsistent) inconsistent = true;
    if (scopeSnap.inconsistent) inconsistent = true;
    if (countsSnap.inconsistent) inconsistent = true;
    if (checksSnap.inconsistent) inconsistent = true;
    return {
      ok: okRead.ok ? okRead.value : undefined,
      findings: findingsSnap.list,
      warnings: warningsSnap.list,
      guarantee: guaranteeRead.ok ? guaranteeRead.value : undefined,
      summary: summaryRead.ok ? summaryRead.value : undefined,
      scope: scopeSnap.scope,
      counts: countsSnap.counts,
      checksNotRun: checksSnap.list,
      inconsistent,
      fatal: false,
    };
  } catch {
    return { ...EMPTY_INVALID_SNAPSHOT };
  }
}

/** @param _receiptCount ignored since 0.11.0; the printed total is `report.counts.receipts.submitted`. */
export function formatAudit(report: AuditReport, _receiptCount?: number): string {
  // Every line starts with a code-authored tag and a TAB. External text never
  // opens a line; the verdict is a separate fixed-word `result` line so a
  // summary cannot look like a balanced pass. Writers trust no report field's
  // runtime type: wrong-typed values print the marker, never String(value).
  // The formatter treats the report as data of unknown runtime types; it reads
  // each field once and prints from a plain snapshot.
  // Absence of an optional report field is only `undefined`; any other value is
  // present and, if wrong-typed, prints a marked line and makes the result
  // inconsistent. formatAudit never throws on any runtime input.
  try {
    if (report === null || typeof report !== "object") {
      return "result\tinconsistent ok=invalid findings=invalid";
    }
    const snap = snapshotAuditReport(report);
    if (snap.fatal) {
      return "result\tinconsistent ok=invalid findings=invalid";
    }
    const slots = makeSlotSink();
    if (snap.inconsistent) slots.invalid = true;
    if (snap.findings === null || snap.warnings === null || snap.counts === null) {
      slots.invalid = true;
    }

    const findings = snap.findings !== undefined && snap.findings !== null ? snap.findings : [];
    const warnings = snap.warnings !== undefined && snap.warnings !== null ? snap.warnings : [];

    const body: string[] = [];
    for (const f of findings) {
      body.push(`finding\t${slots.text(f.code)}\t${slots.text(f.id)}\t${slots.text(f.detail)}`);
    }
    // Warnings decide whether the balance means anything, so an operator has to
    // see them on the passing path too, not only in the returned object.
    body.push(`guarantee\t${slots.text(snap.guarantee)}`);
    // And a guarantee is over something. The extract that supplied the population
    // covers one account on one rail, so the line that carries the strongest
    // claim also carries the path it was measured on. Named fields and escaped
    // values keep account, rail and window from forging each other.
    if (snap.scope !== undefined) {
      const s = snap.scope;
      body.push(
        `scope\taccountId=${slots.scope(s.accountId)}\trailId=${slots.scope(s.railId)}\twindowStartMs=${slots.int(s.windowStartMs)}\twindowEndMs=${slots.int(s.windowEndMs)}`,
      );
    }
    // The classes every row landed in. A balanced line over a window that
    // carried one row into the next window and a balanced line over a window
    // that held none read the same without these.
    if (snap.counts !== undefined && snap.counts !== null) {
      body.push(...formatCounts(snap.counts as AuditCounts, slots));
    } else {
      // Keep two count lines so line tags stay stable when counts could not be read.
      body.push(
        `counts\treceipts\tsubmitted=${slots.nonNeg(undefined)} attested=${slots.nonNeg(undefined)} covering=${slots.nonNeg(undefined)} in-scope=${slots.nonNeg(undefined)} aborted=${slots.nonNeg(undefined)} settled=${slots.nonNeg(undefined)} matched=${slots.nonNeg(undefined)} deferred=${slots.nonNeg(undefined)} carried=${slots.nonNeg(undefined)} unmatched=${slots.nonNeg(undefined)} repeated=${slots.nonNeg(undefined)} unreconciled=${slots.nonNeg(undefined)}`,
        `counts\tsettlements\trows=${slots.nonNeg(undefined)} matched=${slots.nonNeg(undefined)} deferred=${slots.nonNeg(undefined)} unmatched=${slots.nonNeg(undefined)} repeated=${slots.nonNeg(undefined)} unreconciled=${slots.nonNeg(undefined)}`,
      );
    }
    for (const w of warnings) {
      body.push(`warning\t${slots.text(w.code)}\t${slots.text(w.detail)}`);
    }
    if (snap.checksNotRun !== undefined) {
      for (const item of snap.checksNotRun) {
        const windowText = typeof item.window === "string" ? `\twindow=${slots.text(item.window)}` : "";
        body.push(`check-not-run\t${slots.text(item.check)}\t${slots.text(item.reason)}${windowText}`);
      }
    }
    for (const w of warnings) {
      const need = w.needs;
      if (need === undefined) continue;
      if (need.evidence === "previousExtract") {
        body.push(
          `need\tpreviousExtract\t${slots.text(need.ref)}\twindowEndMs=${slots.int(need.windowEndMs)} row in [${slots.int(need.rowFromMs)},${slots.int(need.rowToMs)})`,
        );
      } else if (need.evidence === "nextExtract") {
        body.push(
          `need\tnextExtract\t${slots.text(need.ref)}\twindowStartMs=${slots.int(need.windowStartMs)} row in [${slots.int(need.rowFromMs)},${slots.int(need.rowToMs)})`,
        );
      } else if (need.evidence === "receipts") {
        body.push(`need\treceipts\t${slots.text(need.ref)}`);
      } else {
        // evidence must be exactly one of the three allowed values; otherwise mark the tag.
        slots.invalid = true;
        body.push(`need\t${INVALID_SLOT_VALUE}\t${slots.text(need.ref)}`);
      }
    }

    const timeReason = conditionalResultReason(snap);
    return [
      `summary\t${slots.text(snap.summary)}`,
      formatResultLine(snap.ok, snap.findings, slots.invalid, timeReason, snap.guarantee === "conditional"),
      ...body,
    ].join("\n");
  } catch {
    return "result\tinconsistent ok=invalid findings=invalid";
  }
}

/** Warning codes a printed window run must name. They stay out of the JSON summary. */
function printedWindowReason(report: WindowsReport): string | undefined {
  const reasons: string[] = [];
  const named = windowsConditionReason(report.windows, [
    ...report.warnings,
    ...report.findings.filter((finding) => finding.severity === "warn"),
  ]);
  if (named !== undefined) reasons.push(named);
  const seen = new Set<string>();
  const add = (code: string) => {
    if (!code.startsWith("time-anchor-") || seen.has(code)) return;
    seen.add(code);
    reasons.push(code);
  };
  for (const warning of report.warnings) add(warning.code);
  for (const finding of report.findings) {
    if (finding.severity === "warn") add(finding.code);
  }
  for (const window of report.windows) {
    for (const warning of window.warnings) add(warning.code);
    for (const finding of window.findings) {
      if (finding.severity === "warn") add(finding.code);
    }
  }
  return reasons.length === 0 ? undefined : reasons.join("; ");
}

/** Top line of a consecutive-window run. A conditional run does not print `audit: balanced`. */
export function formatWindows(report: WindowsReport): string {
  const reason = printedWindowReason(report);
  const hard = countedFindingTotal(report.findings, report.windows);
  const summary =
    report.summary === "audit: balanced" && report.guarantee === "conditional"
      ? reason !== undefined
        ? `audit: conditional ${reason}`
        : "audit: conditional"
      : report.summary;
  const lines = [`summary\t${summary}`];
  if (report.ok && hard === 0 && reason !== undefined) {
    lines.push(`result\tconditional findings=0\t${reason}`);
  } else if (report.ok && hard === 0 && report.guarantee === "conditional") {
    lines.push("result\tconditional findings=0");
  } else if (report.ok && hard === 0) {
    lines.push("result\tbalanced findings=0");
  } else {
    lines.push(`result\tfail findings=${hard}`);
  }
  return lines.join("\n");
}

export type PresentedEntry = {
  kind: "record" | "row";
  source: "receipts" | "settlements" | "extract" | "previousExtract" | "nextExtract";
  id: string;
  ref: string | null;
  timestampMs: number;
  codes: string[];
};

const PRESENTED_SOURCE_ORDER = [
  "receipts",
  "settlements",
  "extract",
  "previousExtract",
  "nextExtract",
] as const;

/**
 * Time filter over what was presented, plus the codes the report already
 * attached to that id. Does not verify signatures and does not rematch.
 */
export function presentedInRange(
  input: AuditInput,
  report: AuditReport,
  fromMs: number,
  toMs: number,
): PresentedEntry[] {
  const profile = (input.profile ?? SPEND_PROFILE) as ReconciliationProfile<PresentedRecord, PresentedRow>;
  const pop = populationOf(profile);
  const codesOf = (id: string): string[] => [
    ...report.findings.filter((f) => f.id === id).map((f) => f.code),
    ...report.warnings.filter((w) => w.id === id).map((w) => w.code),
  ];
  const entries: PresentedEntry[] = [];
  for (const record of input.receipts) {
    entries.push({
      kind: "record",
      source: "receipts",
      id: record.claims.nonce,
      ref: profile.recordRef(record),
      timestampMs: record.claims.timestampMs,
      codes: codesOf(record.claims.nonce),
    });
  }
  for (const row of input.settlements ?? []) {
    entries.push({
      kind: "row",
      source: "settlements",
      id: row.ref,
      ref: row.ref,
      timestampMs: row.timestampMs,
      codes: codesOf(row.ref),
    });
  }
  const pushExtract = (extract: PresentedExtract | undefined, source: "extract" | "previousExtract" | "nextExtract") => {
    if (!extract) return;
    for (const row of extractRows(extract, pop)) {
      entries.push({
        kind: "row",
        source,
        id: row.ref,
        ref: row.ref,
        timestampMs: row.timestampMs,
        codes: codesOf(row.ref),
      });
    }
  };
  pushExtract(input.extract, "extract");
  pushExtract(input.previousExtract, "previousExtract");
  pushExtract(input.nextExtract, "nextExtract");
  const rank = (source: PresentedEntry["source"]) => PRESENTED_SOURCE_ORDER.indexOf(source);
  return entries
    .filter((e) => e.timestampMs >= fromMs && e.timestampMs < toMs)
    .sort((a, b) => a.timestampMs - b.timestampMs || rank(a.source) - rank(b.source));
}

export type { WindowInput, WindowsInput, WindowsReport };

/**
 * The erasure review's run findings, after the classic walk. The guarantee
 * defaults to `reportGuarantee`. The hybrid run passes the post-quantum rule.
 */
function appendErasureRun(
  report: WindowsReport,
  findings: Finding[],
  warnings: Finding[],
  guarantee: (warnings: Finding[], hard: Finding[]) => AuditReport["guarantee"] = reportGuarantee,
  profile: { words: ProfileWords; codes: { rowWithoutRecord: string } } = SPEND_PROFILE,
): WindowsReport {
  if (findings.length === 0 && warnings.length === 0) return report;
  const nextFindings = [...report.findings, ...findings];
  const nextWarnings = [...report.warnings, ...warnings];
  const hard = findingsCountedOnce(nextFindings, report.windows);
  const allWarnings = [...nextWarnings, ...report.windows.flatMap((window) => window.warnings)];
  return {
    ...report,
    ok: report.windows.every((window) => window.ok) && nextFindings.length === 0,
    findings: nextFindings,
    warnings: nextWarnings,
    guarantee: guarantee(allWarnings, hard),
    summary: reportSummary(
      hard,
      profile.words,
      profile.codes.rowWithoutRecord,
      windowsConditionReason(report.windows, [
        ...nextWarnings,
        ...nextFindings.filter((finding) => finding.severity === "warn"),
      ]),
    ),
  };
}

function noteClassicErasurePolicy(report: WindowsReport, input: WindowsInput): WindowsReport {
  const records = ownField(input, "erasureRecords");
  const policy = ownField(input, "erasurePolicy");
  if (erasureListAbsent(records) || policy instanceof HybridPolicy) return report;
  const named = (findings: readonly { code?: string; id?: string }[] | undefined): boolean =>
    (findings ?? []).some((item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy");
  if (report.windows.some((window) => named(window.findings)) || named(report.findings)) return report;
  const finding: Finding = {
    code: "presented-object-malformed",
    id: "erasurePolicy",
    detail: "erasure-policy-invalid",
  };
  const findings = [...report.findings, finding];
  return {
    ...report,
    ok: false,
    findings,
    guarantee: "conditional",
    summary: reportSummary(findings, SPEND_PROFILE.words, SPEND_PROFILE.codes.rowWithoutRecord),
  };
}

/** Length once, then one `Reflect.get` per index. An index getter is called here and not again. */
function pinReflectList(value: unknown, axis: string, max: number): unknown {
  if (!Array.isArray(value)) return value;
  const count = value.length;
  if (count > max) throwAuditTooLarge(axis, count, max);
  const copy: unknown[] = [];
  for (let i = 0; i < count; i += 1) copy.push(Reflect.get(value, i));
  return copy;
}

function pinOneWindow(window: unknown): unknown {
  if (window === null || typeof window !== "object") return window;
  return {
    receipts: pinReflectList(Reflect.get(window, "receipts"), "receipts", AUDIT_MAX_RECEIPTS),
    checkpoints: pinReflectList(Reflect.get(window, "checkpoints"), "checkpoints", AUDIT_MAX_CHECKPOINTS),
    extract: Reflect.get(window, "extract"),
  };
}

function pinPresentedWindows(windows: unknown): unknown {
  if (!Array.isArray(windows)) return windows;
  const count = windows.length;
  const next: unknown[] = [];
  for (let i = 0; i < count; i += 1) next.push(pinOneWindow(Reflect.get(windows, i)));
  return next;
}

/**
 * Consecutive windows audited as one run (core-05 T10): each window sees its
 * neighbours' extracts, window i > 0 is anchored on window i-1's last
 * checkpoint, and an inner-edge settlement row resolves only when the
 * adjacent window carried a receipt for its ref.
 */
// The caller's object goes through the 0.22.0 path unchanged. New fields are taken from the copy that path already makes; a field the copy lacks is not presented. Erasure work reads nothing more of the caller unless records are presented, and then pins each window once.
export function auditWindows(input: WindowsInput): WindowsReport {
  return withIntentionalThrowScope(() => {
    try {
      const copied: WindowsInput = { ...input };
      assertTimeAnchorBound(copied.timeAnchor);
      if (extractOptionsAsked(copied)) assertExtractAnchorBound(copied.extractAnchors);
      const recordsField = ownField(copied, "erasureRecords");
      const policyField = ownField(copied, "erasurePolicy");
      const erasureRecords = presentErasureRecords(recordsField);
      let runInput: WindowsInput = erasureRecords !== undefined ? { ...copied, erasureRecords } : copied;
      const review = !erasureListAbsent(erasureRecords) && policyField instanceof HybridPolicy;
      if (review) {
        runInput = {
          ...runInput,
          windows: pinPresentedWindows(runInput.windows) as WindowsInput["windows"],
        };
      }
      let globalFindings: Finding[] = [];
      let globalWarnings: Finding[] = [];
      let run: ErasureRun | undefined;
      if (review) {
        const anchorNotes = timeAnchorsForRun(runInput);
        const clock = erasureClock(ownField(runInput, "trustedNowMs"));
        const pins = runInput.issuerTrust
          ? pinPemsOf(runInput.issuerTrust.publicKeyPem).filter((pem) => toSpkiDer(pem) !== null)
          : [];
        const reviewed = reviewPresentedErasure(erasureRecords, pins, policyField as HybridPolicy, clock.upperMs);
        globalFindings = reviewed.findings;
        run = {
          usable: reviewed.usable,
          boundMs: clock.upperMs,
          clockMs: clock.clockMs,
          blockTimesMs: anchorNotes.blockTimesMs,
          scope: new Set(),
          deferUnmatched: true,
        };
      }
      const report = runWindows(runInput, {
        auditDetailed: (windowInput) => {
          if (run) bindErasureRun(windowInput, run);
          return auditDetailedWalk(windowInput);
        },
        guarantee: reportGuarantee,
        summary: reportSummary,
        defaultProfile: SPEND_PROFILE,
        nonceClashes: findReceiptNonceClashes,
        refClashes: findReceiptRefClashes,
        issuerPinUsable: (issuerTrust) =>
          issuerTrust !== undefined && pinnedKeys(issuerTrust.publicKeyPem).usable.length > 0,
        timeAnchors: timeAnchorsForRun,
      });
      // Each window walk checks the run-level collection it is handed; a run
      // with no window never reaches a walk, so the run checks it as well.
      assertPresentedList(runInput.inclusionReceipts);
      if (run) globalWarnings = unmatchedErasureWarnings(run.usable, run.scope);
      return appendErasureRun(noteClassicErasurePolicy(report, runInput), globalFindings, globalWarnings);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return safetyNetWindowsReport();
    }
  });
}
