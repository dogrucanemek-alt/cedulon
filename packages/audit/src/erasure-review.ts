/**
 * Erasure records are reviewed after the checks have run. A verified record
 * names a claim the holder says it destroyed. It does not make a missing
 * disclosure into a pass, and it does not skip the chain, the count, or the
 * checkpoint.
 *
 * `claim-erased` replaces a `disclosure-absent` an existing check already
 * produced for that receipt and claim. It does not invent a check. A
 * premature financial erasure is a finding whether or not the claim is visible.
 */
import { HybridPolicy } from "@cedulon/cose";
import { verifyErasureRecord, type ErasureClaims } from "@cedulon/receipts";
import { stampIntentionalThrow } from "./intentional-throw.ts";
import type { Finding } from "./index.ts";

/** Same cap as `AUDIT_MAX_CHECKPOINTS`. A value import of that constant would cycle. */
const ERASURE_RECORD_MAX = 256;

/** The auditor's clock may be this far ahead of `trustedNowMs`. Five minutes. */
export const ERASURE_TRUSTED_TIME_SKEW_MS = 5 * 60 * 1000;

const FINANCIAL = ["amount", "currency", "x402PaymentRef"] as const;

type Hit = {
  basis: string;
  erasedAtMs: number;
  names: ReadonlySet<string>;
};

export type ErasureReviewArgs = {
  scopeKey: object;
  erasureRecords: unknown;
  erasurePolicy: unknown;
  pins: readonly string[];
  receipts: readonly object[];
  /** The window's checkpoints as the old path holds them. Only one a pin verified has a signed window. */
  checkpoints: readonly object[];
  findings: Finding[];
  warnings: Finding[];
  claimHidden: (record: object, name: string) => boolean;
  /**
   * Upper bound for `erasedAtMs`: the auditor's clock plus the skew.
   * A verified block time is not an upper bound. Absent means no clock.
   */
  trustedBoundMs?: number;
  /** The auditor's clock with no skew. Absent means this run was given no clock. */
  trustedClockMs?: number;
  /**
   * Verified block times. Each one proves the present is at least that late.
   * None of them is an upper bound on `erasedAtMs`.
   */
  verifiedBlockTimesMs?: readonly number[];
};

type PreparedErasure = { claims: ErasureClaims };

export type ErasureRun = {
  usable: PreparedErasure[];
  /** Upper bound for `erasedAtMs`. Only the auditor's clock plus the skew. */
  boundMs: number | undefined;
  /** Auditor clock with no skew. */
  clockMs: number | undefined;
  /** Verified block times. A lower bound on the present, never an upper bound. */
  blockTimesMs: readonly number[];
  /** Hashes of the bytes this run's walks verified. */
  scope: Set<string>;
  /** A window run warns once after every walk, not inside each window. */
  deferUnmatched: boolean;
};

/** Own data on the copy the old path already made. A prototype name is absent. */
export function ownField(copy: object, key: string): unknown {
  return Object.hasOwn(copy, key) ? (copy as Record<string, unknown>)[key] : undefined;
}

/** Signed values of one verified receipt, copied from the claims its verification decoded. */
export type SignedReceiptValues = {
  readonly timestampMs: number;
  readonly outcome: string;
};

/** Signed window and retention of one checkpoint a pin verified. */
type SignedWindow = {
  /** Names the checkpoint in a refusal. Not compared. */
  readonly epoch: number | undefined;
  readonly startMs: number;
  readonly endMs: number;
  /** A non-negative safe integer, or undefined when none is signed. */
  readonly retentionUntilMs: number | undefined;
};

/** The first signed window of one checkpoint object, and the first later one that differs from it. */
type Disagreement = {
  readonly first: SignedWindow | null;
  readonly other: SignedWindow | null;
};

/** The first verified hash of one receipt object, and the first later hash that differs from it. */
type ReceiptDisagreement = {
  readonly first: string;
  readonly other: string;
};

export type WalkIndex = {
  scope: Set<string>;
  /** Signed values by the hash of the bytes verification consumed. */
  byHash: Map<string, SignedReceiptValues>;
  byReceipt: WeakMap<object, string>;
  /** Signed window of each checkpoint object a pin verified in this walk. Null: the claims sign no window. */
  windows: WeakMap<object, SignedWindow | null>;
  /** Checkpoint objects whose verifications in this walk gave different signed values, in the order found. */
  disagreeing: Map<object, Disagreement>;
  /** Receipt objects whose verifications in this walk gave different hashes, in the order found. */
  receiptDisagreeing: Map<object, ReceiptDisagreement>;
};

type ErasureTime = {
  upperMs: number | undefined;
  clockMs: number | undefined;
  blockTimesMs: readonly number[];
};

type Gap = {
  finding: Finding;
  check: string;
  receipt: object;
  claims: readonly string[];
};

const runs = new WeakMap<object, ErasureRun>();
let activeGaps: Gap[] | null = null;
let notesOpen = false;
let activeWalk: WalkIndex | null = null;

type NoteFrame = { gaps: Gap[] | null; open: boolean };

export function captureNoteFrame(): NoteFrame {
  return { gaps: activeGaps, open: notesOpen };
}

export function restoreNoteFrame(frame: NoteFrame): void {
  activeGaps = frame.gaps;
  notesOpen = frame.open;
}

export function disclosureNotesOpen(): boolean {
  return notesOpen;
}

export function currentWalkIndex(): WalkIndex | null {
  return activeWalk;
}

export function setWalkIndex(index: WalkIndex | null): void {
  activeWalk = index;
}

/**
 * The hash of bytes this walk already verified, kept with the signed values decoded
 * from those bytes. A later read of the receipt is not used.
 */
export function noteVerifiedReceipt(receipt: object, hash: string, signed: SignedReceiptValues | null): void {
  const walk = activeWalk;
  if (walk === null || signed === null) return;
  const previous = walk.byReceipt.get(receipt);
  // The same object with two verified hashes is refused. The first hash stays;
  // a later one must not replace it. A repeat of a hash already stored is not
  // a second receipt, but this object is recorded the first time it verifies,
  // before that early return. Otherwise a second object whose first hash is
  // already stored never enters byReceipt, and a later different hash from it
  // is not a contradiction.
  if (previous !== undefined && previous !== hash) {
    if (!walk.receiptDisagreeing.has(receipt)) {
      walk.receiptDisagreeing.set(receipt, Object.freeze({ first: previous, other: hash }));
    }
    walk.scope.add(hash);
    if (!walk.byHash.has(hash)) walk.byHash.set(hash, signed);
    return;
  }
  walk.scope.add(hash);
  if (previous === undefined) walk.byReceipt.set(receipt, hash);
  if (walk.byHash.has(hash)) return;
  walk.byHash.set(hash, signed);
}

/**
 * The values an erasure decision reads, copied from claims a verification decoded.
 * Only own properties of the decoded claims count: a name held only by a prototype
 * is not signed. Null when either value is not signed, so the receipt is not matched.
 */
export function signedReceiptValues(claims: object): SignedReceiptValues | null {
  const timestampMs = ownField(claims, "timestampMs");
  const outcome = ownField(claims, "outcome");
  if (typeof timestampMs !== "number" || typeof outcome !== "string") return null;
  return Object.freeze({ timestampMs, outcome });
}

/** A retention that is not a non-negative safe integer is not a signed retention. */
function signedRetentionValue(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/** The window and retention of decoded checkpoint claims, from own properties only. Null: no window is signed. */
function signedWindowOf(claims: object): SignedWindow | null {
  const startMs = ownField(claims, "startMs");
  const endMs = ownField(claims, "endMs");
  if (typeof startMs !== "number" || typeof endMs !== "number") return null;
  const epoch = ownField(claims, "epoch");
  return Object.freeze({
    epoch: typeof epoch === "number" ? epoch : undefined,
    startMs,
    endMs,
    retentionUntilMs: signedRetentionValue(ownField(claims, "retentionUntilMs")),
  });
}

function sameSignedWindow(a: SignedWindow | null, b: SignedWindow | null): boolean {
  if (a === null || b === null) return a === b;
  return a.startMs === b.startMs && a.endMs === b.endMs && a.retentionUntilMs === b.retentionUntilMs;
}

/**
 * The signed window and retention of a checkpoint the issuer pin verified, from the
 * claims that verification decoded. Every verification of the object in the walk is
 * compared with the first: one that differs makes the walk refuse the object.
 */
export function noteVerifiedCheckpoint(checkpoint: object, claims: object): void {
  const walk = activeWalk;
  if (walk === null) return;
  const window = signedWindowOf(claims);
  if (!walk.windows.has(checkpoint)) {
    walk.windows.set(checkpoint, window);
    return;
  }
  if (walk.disagreeing.has(checkpoint)) return;
  const first = walk.windows.get(checkpoint) ?? null;
  if (sameSignedWindow(first, window)) return;
  walk.disagreeing.set(checkpoint, Object.freeze({ first, other: window }));
}

function describeWindow(window: SignedWindow | null): string {
  if (window === null) return "no signed window";
  return `startMs ${window.startMs} endMs ${window.endMs} retentionUntilMs ${window.retentionUntilMs ?? "none"}`;
}

function disagreementFinding(item: Disagreement): Finding {
  const epoch = item.first?.epoch ?? item.other?.epoch;
  return {
    code: "presented-object-malformed",
    id: epoch === undefined ? "checkpoint" : `epoch-${epoch}`,
    detail: `checkpoint ${epoch === undefined ? "" : `epoch ${epoch} `}gave different signed values in one audit: ${describeWindow(item.first)}, then ${describeWindow(item.other)}`,
  };
}

function receiptDisagreementFinding(item: ReceiptDisagreement): Finding {
  return {
    code: "presented-object-malformed",
    id: item.first,
    detail: `receipt ${item.first} gave different signed values in one audit: hash ${item.first}, then hash ${item.other}`,
  };
}

export function boundErasureRun(target: object): ErasureRun | undefined {
  return runs.get(target);
}

/** One verification for the whole run. The walk receives the same object the run was bound to. */
export function bindErasureRun(target: object, run: ErasureRun): void {
  runs.set(target, run);
}

/** No field, or a list with nothing in it. `null` is still a presented value. */
export function erasureListAbsent(value: unknown): boolean {
  return value === undefined || (Array.isArray(value) && value.length === 0);
}

/**
 * The copy's `erasureRecords` value. Length once, then own data elements.
 * An index getter is not called. A non-array is returned as it was taken.
 */
export function presentErasureRecords(value: unknown): unknown {
  if (!Array.isArray(value)) return value;
  const count = value.length;
  if (count > ERASURE_RECORD_MAX) {
    const err = new Error(
      `audit-too-large: erasureRecords ${count} > ${ERASURE_RECORD_MAX}; split the window`,
    ) as Error & { code: string };
    err.code = "audit-too-large";
    stampIntentionalThrow(err);
    throw err;
  }
  const copy: unknown[] = [];
  for (let i = 0; i < count; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(value, String(i));
    copy.push(desc !== undefined && desc.get === undefined && "value" in desc ? desc.value : undefined);
  }
  return copy;
}

/**
 * The auditor's clock, read from a value already snapshotted at the entry.
 * The upper bound is that clock plus the skew. A block time is not part of
 * it: an anchor proves the present is at least that late, and it never caps
 * `erasedAtMs`. A clock that is not a non-negative safe integer, or that
 * would overflow the skew, is ignored.
 */
export function erasureClock(nowMs: unknown): { clockMs: number | undefined; upperMs: number | undefined } {
  if (
    typeof nowMs === "number" &&
    Number.isSafeInteger(nowMs) &&
    nowMs >= 0 &&
    nowMs <= Number.MAX_SAFE_INTEGER - ERASURE_TRUSTED_TIME_SKEW_MS
  ) {
    return { clockMs: nowMs, upperMs: nowMs + ERASURE_TRUSTED_TIME_SKEW_MS };
  }
  return { clockMs: undefined, upperMs: undefined };
}

function invalidRecord(detail: string, id = "erasureRecords"): Finding {
  return { code: "erasure-record-invalid", id, detail };
}

/** Verify each presented record once. A failure is named. A future record is not usable. */
export function reviewPresentedErasure(
  records: unknown,
  pins: readonly string[],
  policy: HybridPolicy,
  boundMs: number | undefined,
): { usable: PreparedErasure[]; findings: Finding[] } {
  const findings: Finding[] = [];
  const usable: PreparedErasure[] = [];
  for (const record of recordsOf(records)) {
    let verified: ReturnType<typeof verifyErasureRecord>;
    try {
      verified = verifyErasureRecord(record, pins, policy);
    } catch {
      findings.push(invalidRecord("erasure-shape"));
      continue;
    }
    if (!verified.ok) {
      findings.push(invalidRecord(verified.code));
      continue;
    }
    if (boundMs !== undefined && verified.claims.erasedAtMs > boundMs) {
      findings.push(
        invalidRecord(`erasedAtMs ${verified.claims.erasedAtMs} is later than trusted time ${boundMs}`),
      );
      continue;
    }
    usable.push({ claims: verified.claims });
  }
  return { usable, findings };
}

/** Verified records whose receipts this run did not verify. One warning per receipt. */
export function unmatchedErasureWarnings(
  usable: readonly PreparedErasure[],
  scope: ReadonlySet<string> = new Set(),
): Finding[] {
  const pending = new Map<string, string[]>();
  for (const item of usable) {
    for (const row of item.claims.claims) {
      if (scope.has(row.receiptHash)) continue;
      const bases = pending.get(row.receiptHash) ?? [];
      bases.push(item.claims.basis);
      pending.set(row.receiptHash, bases);
    }
  }
  const warnings: Finding[] = [];
  for (const hash of [...pending.keys()].sort()) {
    const sorted = [...(pending.get(hash) ?? [])].sort();
    const basis = sorted.length > 0 ? sorted[0] : undefined;
    if (basis === undefined) continue;
    warnings.push({
      code: "erasure-record-unmatched",
      id: hash,
      severity: "warn",
      detail: `receipt ${hash} was not given; erasure record ignored basis ${basis}`,
    });
  }
  return warnings;
}

export function openDisclosureGaps(): void {
  activeGaps = [];
  notesOpen = true;
}

/** The check, the receipt, and the claims that made this disclosure-absent. */
export function rememberDisclosureGap(
  finding: Finding,
  check: string,
  receipt: object,
  claims: readonly string[],
): void {
  if (activeGaps === null || claims.length === 0) return;
  activeGaps.push({ finding, check, receipt, claims: [...claims] });
}

/**
 * A verified erasure of a hidden claim replaces `disclosure-absent`.
 * Returning false restores the old reading: hiding still looks like absence.
 */
export function markerReplacesAbsence(status: "allowed"): boolean {
  return status === "allowed";
}

/**
 * A premature financial erasure is a finding for a disclosed claim as well
 * as a hidden one. Returning `hidden` restores the skip of a visible claim.
 */
function reviewVisibleFinancial(_hidden: boolean): boolean {
  return true;
}

/** Match a record to the check that produced the absence, not to its detail text. */
function structuralClassification(): boolean {
  return true;
}

function chooseErasureHit(rows: readonly Hit[]): Hit | undefined {
  if (rows.length === 0) return undefined;
  const sorted = [...rows].sort((a, b) => {
    if (a.basis < b.basis) return -1;
    if (a.basis > b.basis) return 1;
    return a.erasedAtMs - b.erasedAtMs;
  });
  return sorted.length > 0 ? sorted[0] : undefined;
}

function recordsOf(value: unknown): unknown[] {
  if (!Array.isArray(value)) return [value];
  const count = value.length;
  const out: unknown[] = [];
  for (let i = 0; i < count; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(value, String(i));
    out.push(desc !== undefined && desc.get === undefined && "value" in desc ? desc.value : undefined);
  }
  return out;
}

/** Numbers ascending, "none signed" last. */
function byRetention(a: number | undefined, b: number | undefined): number {
  if (a === undefined) return b === undefined ? 0 : 1;
  if (b === undefined) return -1;
  return a - b;
}

/**
 * A receipt carries no retention. Its retention is the signed retention of the verified
 * checkpoints whose signed windows hold its signed time. Each distinct value is listed
 * once, in a fixed order, so the window order does not change the answer.
 */
function signedRetentions(timestampMs: number, windows: readonly SignedWindow[]): (number | undefined)[] {
  const found = new Set<number | undefined>();
  for (const window of windows) {
    if (timestampMs < window.startMs || timestampMs >= window.endMs) continue;
    found.add(window.retentionUntilMs);
  }
  return [...found].sort(byRetention);
}

function ambiguousWindows(hash: string, timestampMs: number, retentions: readonly (number | undefined)[]): Finding {
  const listed = retentions.map((until) => (until === undefined ? "none" : String(until))).join(", ");
  return {
    code: "window-coverage",
    id: hash,
    detail: `receipt ${hash} signed timestampMs ${timestampMs} is in verified checkpoint windows with different signed retentionUntilMs (${listed}); no erasure of it is allowed`,
  };
}

/** What verification established for one review. No presented object is read through it. */
type Verified = {
  hashOf: (receipt: object) => string | null;
  signedAt: (hash: string) => SignedReceiptValues | undefined;
  /** Undefined when no retention is signed or when the signed windows give different ones. */
  retentionOf: (hash: string) => number | undefined;
  /** More than one signed retention holds the receipt. */
  ambiguous: (hash: string) => boolean;
};

/**
 * `report` receives one window-coverage finding per receipt the first time a decision
 * looks up a retention that the signed windows do not answer with one value.
 */
function verifiedView(walk: WalkIndex | null, checkpoints: readonly object[], report: (finding: Finding) => void): Verified {
  const byHash = walk?.byHash ?? new Map<string, SignedReceiptValues>();
  const byReceipt = walk?.byReceipt ?? new WeakMap<object, string>();
  const windows: SignedWindow[] = [];
  if (walk !== null) {
    for (const checkpoint of checkpoints) {
      const window = walk.windows.get(checkpoint);
      if (window !== undefined && window !== null) windows.push(window);
    }
  }
  const retention = new Map<string, number | undefined>();
  const unsure = new Set<string>();
  const retentionOf = (hash: string): number | undefined => {
    if (retention.has(hash)) return retention.get(hash);
    const signed = byHash.get(hash);
    const found = signed === undefined ? [] : signedRetentions(signed.timestampMs, windows);
    // Length before the index: an empty match has no element, and Array.prototype[0] is not a retention.
    let until: number | undefined = found.length === 1 ? found[0] : undefined;
    if (signed !== undefined && found.length > 1) {
      until = undefined;
      unsure.add(hash);
      report(ambiguousWindows(hash, signed.timestampMs, found));
    }
    retention.set(hash, until);
    return until;
  };
  return {
    hashOf: (receipt) => byReceipt.get(receipt) ?? null,
    signedAt: (hash) => byHash.get(hash),
    retentionOf,
    ambiguous: (hash) => {
      retentionOf(hash);
      return unsure.has(hash);
    },
  };
}

function covering(hits: readonly Hit[], name: string): Hit[] {
  return hits.filter((hit) => hit.names.has(name));
}

function claimErased(hash: string, name: string, basis: string, check: string): Finding {
  return {
    code: "claim-erased",
    id: hash,
    severity: "warn",
    detail: `receipt ${hash} claim ${name} basis ${basis}; ${check} was not run`,
  };
}

function blockReaches(blocks: readonly number[], until: number): boolean {
  for (const ms of blocks) {
    if (typeof ms === "number" && Number.isSafeInteger(ms) && ms >= 0 && ms >= until) return true;
  }
  return false;
}

/** A clock or a verified block at or after retention. The skew is not included. */
function retentionEnded(time: ErasureTime, until: number): boolean {
  if (time.clockMs !== undefined && time.clockMs >= until) return true;
  return blockReaches(time.blockTimesMs, until);
}

/**
 * No auditor clock, and no verified block at or after the signed retention.
 * A missing retention cannot be proved by a block, so that is also no trusted time.
 */
function noTrustedTime(time: ErasureTime, until: number | undefined): boolean {
  if (time.clockMs !== undefined) return false;
  if (until !== undefined && blockReaches(time.blockTimesMs, until)) return false;
  return true;
}

function financialAllowed(hit: Hit, until: number | undefined, time: ErasureTime): boolean {
  if (until === undefined) return false;
  if (hit.erasedAtMs < until) return false;
  return retentionEnded(time, until);
}

function financialDetail(erasedAtMs: number, until: number | undefined, time: ErasureTime, ambiguous: boolean): string {
  if (noTrustedTime(time, until)) return "no trusted time";
  if (until === undefined) return ambiguous ? "signed retentionUntilMs is ambiguous" : "no retentionUntilMs is signed";
  if (erasedAtMs < until) return `before retentionUntilMs ${until}`;
  return `trusted time is before retentionUntilMs ${until}`;
}

function financialFinding(
  hash: string,
  name: string,
  erasedAtMs: number,
  until: number | undefined,
  time: ErasureTime,
  ambiguous: boolean,
): Finding {
  return {
    code: "erasure-of-financial-claim",
    id: hash,
    detail: `receipt ${hash} claim ${name} erasedAtMs ${erasedAtMs} ${financialDetail(erasedAtMs, until, time, ambiguous)}`,
  };
}

function allowedRows(rows: readonly Hit[], until: number | undefined, financial: boolean, time: ErasureTime): Hit[] {
  if (!financial) return [...rows];
  return rows.filter((hit) => financialAllowed(hit, until, time));
}

/** A verified record that contradicts the signed values of a receipt this window verified. */
function localProblem(claims: ErasureClaims, verified: Verified): Finding | undefined {
  for (const row of claims.claims) {
    const signed = verified.signedAt(row.receiptHash);
    if (signed === undefined) continue;
    const ts = signed.timestampMs;
    if (claims.erasedAtMs < ts) {
      return invalidRecord(
        `erasedAtMs ${claims.erasedAtMs} is earlier than receipt ${row.receiptHash} timestampMs ${ts}`,
        row.receiptHash,
      );
    }
    if (claims.basis === "retention-ended") {
      const until = verified.retentionOf(row.receiptHash);
      if (until === undefined || claims.erasedAtMs < until) {
        const why =
          until === undefined
            ? verified.ambiguous(row.receiptHash)
              ? `basis retention-ended erasedAtMs ${claims.erasedAtMs} has an ambiguous signed retentionUntilMs`
              : `basis retention-ended erasedAtMs ${claims.erasedAtMs} has no signed retentionUntilMs`
            : `basis retention-ended erasedAtMs ${claims.erasedAtMs} is before retentionUntilMs ${until}`;
        return invalidRecord(why, row.receiptHash);
      }
    }
  }
  return undefined;
}

function strip(list: Finding[], drop: Set<Finding>): void {
  if (drop.size === 0) return;
  const next = list.filter((item) => !drop.has(item));
  list.splice(0, list.length, ...next);
}

export function applyErasureReview(args: ErasureReviewArgs): void {
  if (erasureListAbsent(args.erasureRecords)) return;
  if (!(args.erasurePolicy instanceof HybridPolicy)) {
    args.findings.push({
      code: "presented-object-malformed",
      id: "erasurePolicy",
      detail: "erasure-policy-invalid",
    });
    return;
  }
  const hitsByReceipt = new Map<string, Hit[]>();
  const walk = currentWalkIndex();
  const verified = verifiedView(walk, args.checkpoints, (finding) => args.findings.push(finding));
  const emitted = new Set<string>();
  const prepared = runs.get(args.scopeKey);
  const time: ErasureTime = prepared
    ? { upperMs: prepared.boundMs, clockMs: prepared.clockMs, blockTimesMs: prepared.blockTimesMs }
    : {
        upperMs: args.trustedBoundMs,
        clockMs: args.trustedClockMs,
        blockTimesMs: args.verifiedBlockTimesMs ?? [],
      };
  const bound = time.upperMs;
  let usable: PreparedErasure[];
  if (prepared) {
    usable = prepared.usable;
  } else {
    const reviewed = reviewPresentedErasure(args.erasureRecords, args.pins, args.erasurePolicy, bound);
    for (const finding of reviewed.findings) args.findings.push(finding);
    usable = reviewed.usable;
  }
  // One object that verified with different signed values cannot decide anything.
  if (walk !== null && (walk.disagreeing.size > 0 || walk.receiptDisagreeing.size > 0)) {
    for (const item of walk.disagreeing.values()) args.findings.push(disagreementFinding(item));
    for (const item of walk.receiptDisagreeing.values()) args.findings.push(receiptDisagreementFinding(item));
    return;
  }
  const pending = new Map<string, string[]>();
  for (const item of usable) {
    const problem = localProblem(item.claims, verified);
    if (problem) {
      args.findings.push(problem);
      continue;
    }
    for (const row of item.claims.claims) {
      if (verified.signedAt(row.receiptHash) === undefined) {
        if (prepared?.deferUnmatched === true) continue;
        const bases = pending.get(row.receiptHash) ?? [];
        bases.push(item.claims.basis);
        pending.set(row.receiptHash, bases);
        continue;
      }
      const hits = hitsByReceipt.get(row.receiptHash) ?? [];
      hits.push({
        basis: item.claims.basis,
        erasedAtMs: item.claims.erasedAtMs,
        names: new Set(row.claims),
      });
      hitsByReceipt.set(row.receiptHash, hits);
    }
  }
  for (const hash of [...pending.keys()].sort()) {
    const sorted = [...(pending.get(hash) ?? [])].sort();
    const basis = sorted.length > 0 ? sorted[0] : undefined;
    if (basis === undefined) continue;
    args.findings.push({
      code: "erasure-record-unmatched",
      id: hash,
      severity: "warn",
      detail: `receipt ${hash} was not given; erasure record ignored basis ${basis}`,
    });
  }
  pushFinancial(args, hitsByReceipt, verified, time);
  if (structuralClassification()) {
    explainGaps(args, hitsByReceipt, verified, emitted, time);
    noteAbortedHiddenAmounts(args, hitsByReceipt, verified, emitted, time);
  }
}

function pushFinancial(
  args: ErasureReviewArgs,
  hitsByHash: Map<string, Hit[]>,
  verified: Verified,
  time: ErasureTime,
): void {
  const noted = new Set<string>();
  for (const receipt of args.receipts) {
    const hash = verified.hashOf(receipt);
    if (hash === null) continue;
    const hits = hitsByHash.get(hash) ?? [];
    for (const name of FINANCIAL) {
      if (!reviewVisibleFinancial(args.claimHidden(receipt, name))) continue;
      const rows = covering(hits, name);
      if (rows.length === 0) continue;
      const until = verified.retentionOf(hash);
      const refused = rows.filter((hit) => !financialAllowed(hit, until, time));
      if (refused.length === 0) continue;
      const key = `${hash}\0${name}`;
      if (noted.has(key)) continue;
      noted.add(key);
      const offending = chooseErasureHit(refused);
      if (offending === undefined) continue;
      args.findings.push(financialFinding(hash, name, offending.erasedAtMs, until, time, verified.ambiguous(hash)));
    }
  }
}

function explainGaps(
  args: ErasureReviewArgs,
  hitsByHash: Map<string, Hit[]>,
  verified: Verified,
  emitted: Set<string>,
  time: ErasureTime,
): void {
  const gaps = activeGaps ?? [];
  const grouped = new Map<Finding, Gap[]>();
  for (const gap of gaps) {
    const list = grouped.get(gap.finding) ?? [];
    list.push(gap);
    grouped.set(gap.finding, list);
  }
  const drop = new Set<Finding>();
  for (const [finding, group] of grouped) {
    let explained = true;
    for (const gap of group) {
      const hash = verified.hashOf(gap.receipt);
      if (hash === null) {
        explained = false;
        continue;
      }
      const hits = hitsByHash.get(hash) ?? [];
      for (const name of gap.claims) {
        const rows = covering(hits, name);
        if (rows.length === 0) {
          explained = false;
          continue;
        }
        const financial = (FINANCIAL as readonly string[]).includes(name);
        const until = financial ? verified.retentionOf(hash) : undefined;
        if (financial && rows.some((hit) => !financialAllowed(hit, until, time))) continue;
        if (!markerReplacesAbsence("allowed")) {
          explained = false;
          continue;
        }
        const hit = chooseErasureHit(allowedRows(rows, until, financial, time));
        if (hit === undefined) {
          explained = false;
          continue;
        }
        const key = `${hash}\0${name}\0${gap.check}`;
        if (!emitted.has(key)) {
          emitted.add(key);
          args.findings.push(claimErased(hash, name, hit.basis, gap.check));
        }
      }
    }
    if (explained) drop.add(finding);
  }
  strip(args.findings, drop);
  strip(args.warnings, drop);
}

/**
 * Totals does not sum an aborted amount, so it emits no disclosure-absent.
 * A verified erasure of that hidden amount is still claim-erased: the audit
 * must not read as balanced and unconditional.
 */
function noteAbortedHiddenAmounts(
  args: ErasureReviewArgs,
  hitsByHash: Map<string, Hit[]>,
  verified: Verified,
  emitted: Set<string>,
  time: ErasureTime,
): void {
  for (const receipt of args.receipts) {
    const hash = verified.hashOf(receipt);
    if (hash === null) continue;
    if (verified.signedAt(hash)?.outcome !== "aborted") continue;
    const hits = hitsByHash.get(hash) ?? [];
    for (const name of ["amount", "currency"] as const) {
      if (!args.claimHidden(receipt, name)) continue;
      const rows = covering(hits, name);
      if (rows.length === 0) continue;
      const until = verified.retentionOf(hash);
      if (rows.some((hit) => !financialAllowed(hit, until, time))) continue;
      if (!markerReplacesAbsence("allowed")) continue;
      const hit = chooseErasureHit(allowedRows(rows, until, true, time));
      if (hit === undefined) continue;
      const key = `${hash}\0${name}\0totals`;
      if (emitted.has(key)) continue;
      emitted.add(key);
      args.findings.push(claimErased(hash, name, hit.basis, "totals"));
    }
  }
}
