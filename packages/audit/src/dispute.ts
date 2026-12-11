/**
 * Dispute report. The caller hands over an opening, a disclosure record,
 * and, when the recipient has stated it, a retention statement.
 * There is no query.
 */
import type { HybridPolicy } from "@cedulon/cose";
import {
  claimsReadByChecks,
  verifyDisclosureRecord,
  verifyRecipientRetention,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeRoots,
  type RecipientRetention,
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

function refused(code: string): DisputeReport {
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

function verifyDisputeInner(input: DisputeInput): DisputeReport {
  const disclosed = verifyDisclosureRecord(
    input.disclosure,
    input.opening,
    input.policy,
    input.pins,
    input.heldReceiptHashes,
  );
  if (!disclosed.ok) return refused(disclosed.code);
  if (input.retention === undefined) {
    return {
      ok: true,
      guarantee: "conditional",
      findings: [],
      warnings: [
        {
          code: "recipient-retention-unstated",
          detail: "the recipient did not hand over a retention statement",
          id: disclosed.claims.disputeId,
          severity: "warn",
        },
      ],
    };
  }
  const stated = verifyRecipientRetention(input.retention, input.disclosure);
  if (!stated.ok && !BOUND_REFUSALS.has(stated.code)) return refused(stated.code);
  const statement = stated.ok ? stated.claims : input.retention.claims;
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
  const opened = new Set(disclosed.opening.checks);
  for (const check of statement.checks) {
    if (!opened.has(check)) return refused("retention-check-not-opened");
  }
  return { ok: true, guarantee: "unconditional", findings: [], warnings: [] };
}
