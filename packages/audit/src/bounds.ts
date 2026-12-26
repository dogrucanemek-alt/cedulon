/**
 * Count caps, the population they follow, and the hybrid policy check.
 * Shared by the package root and the SHA-512 audit stage. This module
 * imports nothing from `index.ts` at run time.
 */
import {
  createHybridPolicy,
  type HybridPolicy,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import type { EffectRow } from "@cedulon/effect-extract";
import type { RailSettlement } from "@cedulon/x402-adapter";
import { stampIntentionalThrow } from "./intentional-throw.ts";

/** Largest honest audit in this suite is 41 receipts (case 86). 100× that. */
export const AUDIT_MAX_RECEIPTS = 4_096;
/** Same bound for rail rows. A window that large is a different product. */
export const AUDIT_MAX_SETTLEMENTS = 4_096;
/** Epochs in one report. */
export const AUDIT_MAX_CHECKPOINTS = 256;
/** Inclusion receipts; case 79 uses 51. */
export const AUDIT_MAX_INCLUSIONS = 4_096;
/** The window count of one hybrid run. `auditWindows(input)` has no such bound. */
export const AUDIT_MAX_WINDOWS = 256;

/**
 * Which population a presented record or extract belongs to is the profile's
 * call, never the body's. A rail may add members to an extract (`effects`
 * included), and a body shape must not re-route a spend audit; under the
 * decision profile every presented document is read as a decision document,
 * so a rail extract there is the wrong document and is refused as such.
 */
export type Population = "spend" | "decision";

type ProfileId = { id: string } | undefined;

type PresentedRow = RailSettlement | EffectRow;

type ExtractBody = {
  body: {
    effects?: PresentedRow[];
    settlements?: PresentedRow[];
  };
};

type BoundsInput = {
  receipts: { length: number };
  checkpoints: { length: number };
  profile?: { id: string };
  extract?: ExtractBody;
  settlements?: { length: number };
  nextExtract?: unknown;
  previousExtract?: unknown;
  inclusionReceipts?: { length: number };
  timeAnchor?: unknown;
};

type PolicyFinding = {
  code: "trust-key-unreadable" | "pq-unsupported-runtime" | "presented-object-malformed";
  id: string;
  detail: string;
};

export function populationOf(profile: ProfileId): Population {
  return profile !== undefined && profile.id === "decision" ? "decision" : "spend";
}

export function extractRows(x: ExtractBody, pop: Population): PresentedRow[] {
  // A rail body presented to the decision profile carries no `effects`, and
  // an effect body presented to the spend profile carries no `settlements`;
  // an empty row set lets the refusal below name it instead of a crash.
  // `extract: {}` has no body: reading `effects` or `settlements` throws the
  // same TypeError the classic audit turns into its safety-net report.
  const body = x.body;
  return pop === "decision" ? (body.effects ?? []) : (body.settlements ?? []);
}

export function throwAuditTooLarge(axis: string, count: number, max: number): never {
  const err = new Error(`audit-too-large: ${axis} ${count} > ${max}; split the window`) as Error & {
    code: string;
  };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

export function neighbourExtractRowCount(extract: unknown, pop: Population): number | null {
  if (extract === null || typeof extract !== "object") return null;
  const body = (extract as { body?: unknown }).body;
  if (body === null || typeof body !== "object") return null;
  const rows = pop === "decision"
    ? (body as { effects?: unknown }).effects
    : (body as { settlements?: unknown }).settlements;
  if (!Array.isArray(rows)) return null;
  return rows.length;
}

export function timeAnchorCount(raw: unknown): number {
  if (raw === undefined) return 0;
  return Array.isArray(raw) ? raw.length : 1;
}

/** Same cap as checkpoints. One anchor over it is `audit-too-large`, not a report. */
export function assertTimeAnchorBound(raw: unknown): void {
  const count = timeAnchorCount(raw);
  if (count > AUDIT_MAX_CHECKPOINTS) throwAuditTooLarge("timeAnchors", count, AUDIT_MAX_CHECKPOINTS);
}

export function assertAuditBounds(input: BoundsInput): void {
  if (input.receipts.length > AUDIT_MAX_RECEIPTS) {
    throwAuditTooLarge("receipts", input.receipts.length, AUDIT_MAX_RECEIPTS);
  }
  if (input.checkpoints.length > AUDIT_MAX_CHECKPOINTS) {
    throwAuditTooLarge("checkpoints", input.checkpoints.length, AUDIT_MAX_CHECKPOINTS);
  }
  const pop = populationOf(input.profile);
  const boundSettlements = (count: number): void => {
    if (count > AUDIT_MAX_SETTLEMENTS) {
      throwAuditTooLarge("settlements", count, AUDIT_MAX_SETTLEMENTS);
    }
  };
  if (input.extract) {
    boundSettlements(extractRows(input.extract, pop).length);
  }
  if (Array.isArray(input.settlements)) {
    boundSettlements(input.settlements.length);
  } else if (!input.extract) {
    boundSettlements((input.settlements ?? []).length);
  }
  if (input.nextExtract) {
    const n = neighbourExtractRowCount(input.nextExtract, pop);
    if (n !== null) boundSettlements(n);
  }
  if (input.previousExtract) {
    const n = neighbourExtractRowCount(input.previousExtract, pop);
    if (n !== null) boundSettlements(n);
  }
  if ((input.inclusionReceipts?.length ?? 0) > AUDIT_MAX_INCLUSIONS) {
    throwAuditTooLarge("inclusions", input.inclusionReceipts?.length ?? 0, AUDIT_MAX_INCLUSIONS);
  }
  assertTimeAnchorBound(input.timeAnchor);
}

/**
 * Under a policy with `checkpointSlh`, one list of SLH-DSA objects holds at
 * most `AUDIT_MAX_CHECKPOINTS` of them, as the checkpoints they sign.
 */
export function assertCheckpointSlhBound(count: number): void {
  if (count > AUDIT_MAX_CHECKPOINTS) throwAuditTooLarge("checkpointSlh", count, AUDIT_MAX_CHECKPOINTS);
}

/** `createHybridPolicy` once, each refusal as the finding of a refused report. */
export function createdHybridPolicy(
  policy: unknown,
): { ok: true; policy: HybridPolicy } | { ok: false; finding: PolicyFinding } {
  const created = createHybridPolicy(policy as HybridPolicyConfig);
  if (created.ok) return { ok: true, policy: created.policy };
  if (created.code === "hybrid-pin-invalid") {
    return { ok: false, finding: { code: "trust-key-unreadable", id: "issuer", detail: "hybrid-pin-invalid" } };
  }
  if (created.code === "pq-unsupported-runtime") {
    return { ok: false, finding: { code: "pq-unsupported-runtime", id: "runtime", detail: "pq-unsupported-runtime" } };
  }
  return { ok: false, finding: { code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" } };
}
