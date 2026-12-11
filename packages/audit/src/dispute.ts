/**
 * Dispute report. The caller hands over an opening, a disclosure record,
 * and, when the recipient has stated it, a retention statement.
 * There is no query.
 */
import type { HybridPolicy } from "@cedulon/cose";
import {
  claimsReadByChecks,
  verifyDisclosureRecord,
  verifyRecipientRetentionBound,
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

function readDisclosure(input: DisputeInput): unknown {
  const desc = Object.getOwnPropertyDescriptor(input, "disclosure");
  if (desc !== undefined && desc.get !== undefined) return desc.get.call(input);
  if (desc !== undefined && "value" in desc) return desc.value;
  return input.disclosure;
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

function verifyDisputeInner(input: DisputeInput): DisputeReport {
  if (input === null || typeof input !== "object") return refused("dispute-shape");
  const disclosure = snapshotDisclosure(readDisclosure(input));
  if (disclosure === null) return refused("dispute-shape");
  const opening = readField(input, "opening") as DisputeInput["opening"];
  const policy = readField(input, "policy") as DisputeInput["policy"];
  const pins = readField(input, "pins") as DisputeInput["pins"];
  const heldReceiptHashes = readField(input, "heldReceiptHashes") as DisputeInput["heldReceiptHashes"];
  const retention = readField(input, "retention") as DisputeInput["retention"];
  const disclosed = verifyDisclosureRecord(disclosure, opening, policy, pins, heldReceiptHashes);
  if (!disclosed.ok) return refused(disclosed.code);
  if (retention === undefined) {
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
  const stated = verifyRecipientRetentionBound(retention, {
    claims: disclosed.claims,
    coseBytes: disclosed.coseBytes,
    disclosureHash: disclosed.disclosureHash,
  });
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
  const opened = new Set(disclosed.opening.checks);
  for (const check of statement.checks) {
    if (!opened.has(check)) return refused("retention-check-not-opened");
  }
  return { ok: true, guarantee: "unconditional", findings: [], warnings: [] };
}
