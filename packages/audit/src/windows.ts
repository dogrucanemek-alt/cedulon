import type { SignedCheckpoint } from "@cedulon/checkpoint";
import type { SignedReceipt } from "@cedulon/receipts";

import { ownField } from "./erasure-review.ts";
import type {
  AuditInput,
  AuditReport,
  Finding,
  PresentedExtract,
  PresentedRecord,
  RailTrustPin,
} from "./index.ts";
import type { ProfileWords } from "./profile.ts";

type Edge = "opening" | "closing";
type EdgeRef = { ref: string; edge: Edge };

/** What one window's audit hands the run besides its report. */
type WindowDetail = {
  report: AuditReport;
  /** Receipts this window carried, and the edge whose adjacent extract named them. */
  carried: EdgeRef[];
  /** Rows deferred here, with every edge band they sit in. */
  deferredRows: Array<{ ref: string; edges: Edge[] }>;
  /** Rows this window paired by name with one of its own receipts. */
  matched: string[];
  /**
   * Receipts this window's nonce and ref clash walked: the accepted set under
   * a usable issuer pin, otherwise the unpinned working set.
   */
  clashReceipts: SignedReceipt[];
  lastAttestedCheckpoint?: SignedCheckpoint;
};

/**
 * What a run needs from the single-window audit. index.ts supplies it, so the
 * audit internals stay off the package surface and this file imports types
 * only.
 */
/** A time-anchor note for one window. `window: null` matched no checkpoint. */
export type WindowTimeAnchorNote = { window: number | null; finding: Finding };

export type WindowTimeAnchorNotes = {
  findings: WindowTimeAnchorNote[];
  warnings: WindowTimeAnchorNote[];
};

export type WindowsDeps = {
  auditDetailed: (input: AuditInput) => WindowDetail;
  guarantee: (warnings: Finding[], hard: Finding[]) => AuditReport["guarantee"];
  summary: (hard: Finding[], words: ProfileWords, rowWithoutRecord: string, timeReason?: string) => string;
  defaultProfile: { words: ProfileWords; codes: { rowWithoutRecord: string } };
  /** Same grouping as one window's audit, including the shared-ref skip. */
  nonceClashes: (receipts: SignedReceipt[]) => Finding[];
  /** Receipt-level duplicate-ref, the same helper one window uses. */
  refClashes: (receipts: SignedReceipt[]) => Finding[];
  /**
   * True when the issuer root holds a key the verifier can decode.
   * Same test the window walk uses.
   */
  issuerPinUsable: (issuerTrust: AuditInput["issuerTrust"]) => boolean;
  /**
   * The same anchor rules as a single-window audit, over every checkpoint
   * in the run, and over each window's extract when an extract anchor was
   * asked for. Empty when the caller passed none of those inputs.
   */
  timeAnchors: (input: WindowsInput) => WindowTimeAnchorNotes;
  /**
   * Findings placed before the run-level findings. The hybrid run passes the
   * run findings and each window finding's copy. The classic path passes none.
   */
  initialFindings?: Array<Finding & { window?: number }>;
  /**
   * After window i's anchor is chosen, the classic input that window walks.
   * The hybrid run uses it to keep an inclusion body only in the windows whose
   * checkpoint set contains it. The classic path leaves it unset and walks the
   * input it built.
   */
  prepareHybridWindow?: (index: number, anchor: SignedCheckpoint | undefined, draft: AuditInput) => AuditInput;
  /** The hybrid run: an edge that faces a window without an accepted extract is outer. The classic run leaves it unset. */
  gapAware?: boolean;
};

export type WindowInput = {
  receipts: PresentedRecord[];
  checkpoints: SignedCheckpoint[];
  extract: PresentedExtract;
};

export type WindowsInput = Omit<
  AuditInput,
  | "receipts"
  | "checkpoints"
  | "extract"
  | "previousExtract"
  | "nextExtract"
  | "settlements"
> & {
  windows: WindowInput[];
};

export type WindowsReport = {
  ok: boolean;
  guarantee: AuditReport["guarantee"];
  summary: string;
  windows: AuditReport[];
  findings: Array<Finding & { window?: number }>;
  /** Run-level warnings. A window's own warnings stay on that window's report. */
  warnings: Finding[];
  resolved: number;
};

/** The lowest window whose extract was refused or never presented. Classic runs do not ask this. */
function missingAcceptedExtract(windows: readonly { extract?: unknown }[]): string | null {
  const index = windows.findIndex((window) => window.extract === null || typeof window.extract !== "object");
  return index === -1 ? null : `window ${index} has no accepted extract`;
}

function tilingDetail(windows: WindowInput[], trust?: RailTrustPin): string | null {
  if (windows.length === 0) {
    return "no windows were presented";
  }
  const statedStart = trust?.windowStartMs;
  const statedEnd = trust?.windowEndMs;
  const stated = statedStart !== undefined && statedEnd !== undefined;
  const first = windows[0].extract.body;
  if (stated && first.windowStartMs !== statedStart) {
    return `first window starts at ${first.windowStartMs}, not the stated run start ${statedStart}`;
  }
  for (let i = 1; i < windows.length; i += 1) {
    const prevEnd = windows[i - 1].extract.body.windowEndMs;
    const nextStart = windows[i].extract.body.windowStartMs;
    if (nextStart !== prevEnd) {
      return `window ${i} starts at ${nextStart}, not at the previous window's end ${prevEnd}`;
    }
  }
  const last = windows[windows.length - 1].extract.body;
  if (stated && last.windowEndMs !== statedEnd) {
    return `last window ends at ${last.windowEndMs}, not the stated run end ${statedEnd}`;
  }
  return null;
}

function trustForWindow(
  trust: RailTrustPin | undefined,
  extract: PresentedExtract,
  tilingOk: boolean,
): RailTrustPin | undefined {
  if (!trust) return undefined;
  const stated = trust.windowStartMs !== undefined && trust.windowEndMs !== undefined;
  if (tilingOk && stated) {
    return {
      ...trust,
      windowStartMs: extract.body.windowStartMs,
      windowEndMs: extract.body.windowEndMs,
    };
  }
  if (!tilingOk) {
    // A broken tile must not inherit the stated run bounds, and must not
    // invent bounds from the broken sequence.
    return {
      publicKeyPem: trust.publicKeyPem,
      ...(trust.accountId !== undefined ? { accountId: trust.accountId } : {}),
      ...(trust.railId !== undefined ? { railId: trust.railId } : {}),
    };
  }
  return trust;
}

/**
 * A nonce clash the per-window audits cannot see: the same grouping as
 * `nonceClashes`, kept only when the settled receipts sit in more than one
 * window. A group inside one window is that window's finding.
 */
function crossWindowNonceClashes(
  details: WindowDetail[],
  nonceClashes: (receipts: SignedReceipt[]) => Finding[],
): Finding[] {
  const settled: Array<{ receipt: SignedReceipt; window: number }> = [];
  details.forEach((detail, window) => {
    for (const receipt of detail.clashReceipts) {
      if (receipt.claims.outcome === "settled") settled.push({ receipt, window });
    }
  });
  return nonceClashes(settled.map((item) => item.receipt)).filter((finding) => {
    const windows = new Set<number>();
    for (const item of settled) {
      if (item.receipt.claims.nonce === finding.id) windows.add(item.window);
    }
    return windows.size > 1;
  });
}

/**
 * A receipt-level ref clash the per-window audits cannot see: the same
 * grouping as `refClashes`, kept only when the settled receipts sit in more
 * than one window. A group inside one window is that window's finding.
 * One receipt object presented twice is two occurrences, the same rule the
 * window walk uses: this list is not folded by object identity.
 */
function crossWindowRefClashes(
  details: WindowDetail[],
  refClashes: (receipts: SignedReceipt[]) => Finding[],
): Finding[] {
  const settled: Array<{ receipt: SignedReceipt; window: number }> = [];
  details.forEach((detail, window) => {
    for (const receipt of detail.clashReceipts) {
      if (receipt.claims.outcome === "settled") settled.push({ receipt, window });
    }
  });
  return refClashes(settled.map((item) => item.receipt)).filter((finding) => {
    const windows = new Set<number>();
    for (const item of settled) {
      const ref = item.receipt.claims.x402PaymentRef;
      if (ref !== null && ref === finding.id) windows.add(item.window);
    }
    return windows.size > 1;
  });
}

/** A copy the hybrid run registered, and the window finding it copies. Nothing else writes this map. */
const windowFindingCopies = new WeakMap<object, object>();

/** Records that `copy` is the run's copy of `original`. The count reads this map and writes nothing. */
export function registerWindowFindingCopy(copy: object, original: object): void {
  windowFindingCopies.set(copy, original);
}

/**
 * The run's findings and every window report's findings, less each run finding
 * the map holds whose original is still in that window's report by object
 * identity. A classic report holds no copy, so this is the sum of the two lists.
 */
export function findingsCountedOnce<T extends { code: string; window?: number }>(
  runFindings: readonly T[],
  windows: readonly { findings: readonly object[] }[],
): T[] {
  const kept = runFindings.filter((finding) => {
    const original = windowFindingCopies.get(finding);
    if (original === undefined) return true;
    const index = finding.window;
    if (typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= windows.length) return true;
    return !windows[index]!.findings.includes(original);
  });
  return [...kept, ...windows.flatMap((window) => window.findings as readonly T[])];
}

/** The length `findingsCountedOnce` gives. `formatWindows` prints this count. */
export function countedFindingTotal(
  runFindings: readonly { code: string; window?: number }[],
  windows: readonly { findings: readonly object[] }[],
): number {
  return findingsCountedOnce(runFindings, windows).length;
}

/**
 * A `pq-*` finding leaves the guarantee conditional. `reportGuarantee` does not
 * do that on its own. Only the hybrid run passes it as its `guarantee`; the
 * classic run keeps `reportGuarantee`, so a custom profile's code is judged as
 * at 0.23.0.
 */
export function withPqGuarantee<T extends "conditional" | "unconditional">(
  guarantee: T,
  findings: readonly { code: string }[],
): T {
  return findings.some((finding) => finding.code.startsWith("pq-")) ? ("conditional" as T) : guarantee;
}

export function runWindows(input: WindowsInput, deps: WindowsDeps): WindowsReport {
  const { auditDetailed } = deps;
  const findings: Array<Finding & { window?: number }> = [...(deps.initialFindings ?? [])];
  // Only the hybrid walk sets `prepareHybridWindow`. A classic window with no
  // extract still reaches `tilingDetail`, which reads `.body` and throws into
  // the safety net. A hybrid gap is named here, and no other comparison runs.
  const gap = deps.prepareHybridWindow !== undefined ? missingAcceptedExtract(input.windows) : null;
  const tile = gap ?? tilingDetail(input.windows, input.trust);
  const tilingOk = tile === null;
  if (tile !== null) {
    findings.push({
      code: "extract-scope-mismatch",
      id: "windows",
      detail: tile,
    });
  }

  // Sequential, because window i is anchored on what window i-1's audit attested.
  const details: WindowDetail[] = [];
  const erasureRecords = ownField(input, "erasureRecords");
  const erasurePolicy = ownField(input, "erasurePolicy");
  input.windows.forEach((window, i) => {
    const extract = window.extract;
    // A neighbour that was not presented is left out. A neighbour past the end
    // of the run stays present and undefined, which is what one window does.
    const neighbour = (index: number): { include: true; extract: PresentedExtract | undefined } | { include: false } => {
      if (index < 0 || index >= input.windows.length) return { include: true, extract: undefined };
      const adjacent = input.windows[index]?.extract;
      if (adjacent !== null && typeof adjacent === "object") return { include: true, extract: adjacent };
      return { include: false };
    };
    const previous = neighbour(i - 1);
    const next = neighbour(i + 1);
    const windowInput: AuditInput = {
      issuerTrust: input.issuerTrust,
      witnessTrust: input.witnessTrust,
      payeeTrust: input.payeeTrust,
      manifest: input.manifest,
      manifestTrust: input.manifestTrust,
      inclusionReceipts: input.inclusionReceipts,
      layer2: input.layer2,
      profile: input.profile,
      receipts: window.receipts,
      checkpoints: window.checkpoints,
      extract,
      ...(previous.include ? { previousExtract: previous.extract } : {}),
      ...(next.include ? { nextExtract: next.extract } : {}),
      trust: trustForWindow(input.trust, extract, tilingOk),
      disputePeriodMs: input.disputePeriodMs,
      verifierRole: input.verifierRole,
      ...(input.presentationAudience !== undefined ? { presentationAudience: input.presentationAudience } : {}),
      requireRetention: input.requireRetention,
      requireCountAudience: input.requireCountAudience,
      requireIdentifierScope: input.requireIdentifierScope,
    };
    // Window i > 0 anchors on the last coverage-set checkpoint of window i-1,
    // never on a refused or merely diagnostic one.
    const anchor = i === 0 ? input.anchorCheckpoint : details[i - 1]!.lastAttestedCheckpoint;
    if (anchor) {
      windowInput.anchorCheckpoint = anchor;
    }
    // Own data, never an assignment: an inherited setter or read-only name must not run or block.
    if (erasureRecords !== undefined) {
      Object.defineProperty(windowInput, "erasureRecords", {
        value: erasureRecords,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    if (erasurePolicy !== undefined) {
      Object.defineProperty(windowInput, "erasurePolicy", {
        value: erasurePolicy,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    const finalInput = deps.prepareHybridWindow ? deps.prepareHybridWindow(i, anchor, windowInput) : windowInput;
    details.push(auditDetailed(finalInput));
  });

  // One settlement row covers one receipt. Within a window the audit already
  // holds to that; across an inner edge a row can be paired by its own window
  // and carried for a receipt of the window beside it, which only the run sees.
  const uses = new Map<string, string[]>();
  const use = (window: number, ref: string, by: string) => {
    const key = `${window}\u0000${ref}`;
    uses.set(key, [...(uses.get(key) ?? []), by]);
  };
  details.forEach((d, i) => {
    for (const ref of d.matched) use(i, ref, `a receipt in window ${i}`);
    for (const c of d.carried) use(c.edge === "closing" ? i + 1 : i - 1, c.ref, `a receipt in window ${i}`);
  });
  for (const [key, by] of uses) {
    if (by.length < 2) continue;
    const [window, ref] = key.split("\u0000") as [string, string];
    findings.push({
      code: "duplicate-ref",
      id: ref,
      window: Number(window),
      detail: `settlement ${ref} in window ${window} is counted for ${by.join(" and for ")}`,
    });
  }

  const runWarnings: Finding[] = [];
  const crossNonce = crossWindowNonceClashes(details, deps.nonceClashes);
  // The settlement-row check above already reports a ref counted for two
  // receipts across an edge. Do not report that ref a second time.
  const reportedRef = new Set(
    findings.filter((finding) => finding.code === "duplicate-ref").map((finding) => finding.id),
  );
  const crossRef = crossWindowRefClashes(details, deps.refClashes).filter(
    (finding) => !reportedRef.has(finding.id),
  );
  if (crossNonce.length > 0 || crossRef.length > 0) {
    let pinUsable = false;
    try {
      pinUsable = deps.issuerPinUsable(input.issuerTrust);
    } catch {
      // A pin this helper cannot read is not usable. Do not let that throw
      // replace the run with the safety net.
      pinUsable = false;
    }
    const cross = [...crossNonce, ...crossRef];
    if (pinUsable) {
      findings.push(...cross);
    } else {
      for (const clash of cross) runWarnings.push({ ...clash, severity: "warn" });
    }
  }

  const removed = new Set<string>();
  let resolved = 0;
  details.forEach((d, i) => {
    const acceptedAt = (index: number) => {
      const adjacent = input.windows[index]?.extract;
      return adjacent !== null && typeof adjacent === "object";
    };
    // In the hybrid run an edge that faces a gap is outer: the adjacent window
    // must exist and its extract must have been accepted. The classic run keeps
    // its rule, so its reports stay those of 0.23.0.
    const isInner = (edge: Edge) =>
      deps.gapAware
        ? edge === "opening" ? i > 0 && acceptedAt(i - 1) : i < input.windows.length - 1 && acceptedAt(i + 1)
        : edge === "opening" ? i > 0 : i < details.length - 1;
    for (const row of d.deferredRows) {
      const inner = row.edges.filter(isInner);
      if (inner.length === 0) continue;
      const carried = inner.some((edge) => {
        const adjacent = edge === "opening" ? details[i - 1]! : details[i + 1]!;
        const facing: Edge = edge === "opening" ? "closing" : "opening";
        return adjacent.carried.some((c) => c.ref === row.ref && c.edge === facing);
      });
      if (carried) {
        resolved += 1;
        removed.add(`${i}\u0000${row.ref}`);
      } else if (inner.length === row.edges.length) {
        // Every band the row sits in faces a presented window, and none of
        // them carried a receipt for it: both bags are here, so it is uncovered.
        removed.add(`${i}\u0000${row.ref}`);
        findings.push({
          code: "settlement-without-receipt",
          id: row.ref,
          window: i,
          detail: `settlement ${row.ref} was deferred at the ${inner.join(" and ")} edge and the adjacent window did not carry a receipt for its ref through that window's facing band`,
        });
      }
      // Otherwise one band faces outside the run, where its receipt may still be: the warning stays.
    }
  });

  // Same time-anchor rules as one window, over every checkpoint in the run
  // and, when asked, over each window's extract. Absent input leaves each
  // report object untouched.
  const anchorNotes = deps.timeAnchors(input);
  if (anchorNotes.findings.length > 0 || anchorNotes.warnings.length > 0) {
    const profile = input.profile ?? deps.defaultProfile;
    const extraFindings = details.map(() => [] as Finding[]);
    const extraWarnings = details.map(() => [] as Finding[]);
    for (const note of anchorNotes.findings) {
      if (note.window === null || note.window < 0 || note.window >= details.length) findings.push(note.finding);
      else extraFindings[note.window]!.push(note.finding);
    }
    for (const note of anchorNotes.warnings) {
      const index = note.window === null ? 0 : note.window;
      if (details.length === 0) {
        runWarnings.push(note.finding);
        continue;
      }
      if (index >= 0 && index < details.length) extraWarnings[index]!.push(note.finding);
      else findings.push(note.finding);
    }
    details.forEach((d, i) => {
      const addFindings = extraFindings[i]!;
      const addWarnings = extraWarnings[i]!;
      if (addFindings.length === 0 && addWarnings.length === 0) return;
      const windowFindings = [...d.report.findings, ...addFindings];
      const windowWarnings = [...d.report.warnings, ...addWarnings];
      d.report = {
        ...d.report,
        ok: windowFindings.length === 0,
        findings: windowFindings,
        warnings: windowWarnings,
        guarantee: deps.guarantee(windowWarnings, windowFindings),
        // A time note that is only a warning does not change the window's line:
        // `time-anchor-*` stays off it, and every reason the window already named
        // (checks not run, a missing disclosure) stays. A new finding makes it fail.
        summary:
          windowFindings.length === 0
            ? d.report.summary
            : deps.summary(windowFindings, profile.words, profile.codes.rowWithoutRecord),
      };
    });
  }

  const windows = details.map((d) => d.report);
  // Only a settlement row's deferral is resolved or hardened here; a receipt's
  // deferral at an outer edge keeps its warning even if its nonce reads like a ref.
  const warnings = [
    ...runWarnings,
    ...details.flatMap((d, i) =>
      d.report.warnings.filter(
        (w) =>
          !(w.code === "boundary-deferred" && w.needs?.evidence === "receipts" && removed.has(`${i}\u0000${w.id}`)),
      ),
    ),
  ];
  const hard = findingsCountedOnce(findings, windows);
  const profile = input.profile ?? deps.defaultProfile;
  return {
    ok: windows.every((r) => r.ok) && findings.length === 0,
    guarantee: deps.guarantee(warnings, hard),
    summary: deps.summary(hard, profile.words, profile.codes.rowWithoutRecord, windowsConditionReason(windows)),
    windows,
    findings,
    warnings: runWarnings,
    resolved,
  };
}

/**
 * Every checks-not-run reason in the run, plus `disclosure-absent` when a
 * window warned it. `time-anchor-*` stays off this string so the locked
 * windows JSON stays byte-for-byte. `formatWindows` does not print
 * `audit: balanced` when the run's guarantee is conditional.
 */
export function windowsConditionReason(
  windows: AuditReport[],
  runNotes?: readonly { code?: string }[],
): string | undefined {
  const reasons: string[] = [];
  const seen = new Set<string>();
  const add = (reason: string | undefined) => {
    if (reason === undefined || reason.length === 0 || seen.has(reason)) return;
    seen.add(reason);
    reasons.push(reason);
  };
  for (const report of windows) {
    for (const item of report.checksNotRun ?? []) add(item.reason);
    if ((report.warnings ?? []).some((warning) => warning.code === "disclosure-absent")) add("disclosure-absent");
    if ((report.warnings ?? []).some((warning) => warning.code === "claim-erased")) add("claim-erased");
    if ((report.warnings ?? []).some((warning) => warning.code === "erasure-record-unmatched")) {
      add("erasure-record-unmatched");
    }
  }
  for (const note of runNotes ?? []) {
    if (note.code === "disclosure-absent") add("disclosure-absent");
    if (note.code === "claim-erased") add("claim-erased");
    if (note.code === "erasure-record-unmatched") add("erasure-record-unmatched");
  }
  return reasons.length === 0 ? undefined : reasons.join("; ");
}
