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

export function verifyDispute(input: DisputeInput): DisputeReport {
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
  if (!stated.ok) return refused(stated.code);
  const readable = claimsReadByChecks(stated.claims.checks);
  const findings: DisputeItem[] = [];
  for (const name of stated.claims.claims) {
    if (!readable.has(name)) {
      findings.push({
        code: "recipient-claims-exceed-check",
        detail: `claim ${name} is not read by the named checks`,
        id: disclosed.claims.disputeId,
        severity: "fail",
      });
    }
  }
  if (findings.length > 0) {
    return { ok: false, guarantee: "unconditional", findings, warnings: [] };
  }
  return { ok: true, guarantee: "unconditional", findings: [], warnings: [] };
}
