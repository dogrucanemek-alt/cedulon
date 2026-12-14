/**
 * Claim scope for one receipt: the business claims a recipient would see,
 * clear and disclosed, against the disclosure record's authorized row for that
 * receipt, counted as a list. The sealer checks it before it seals and the
 * opener again after it opens; either side refuses a difference.
 *
 * A claim that is authorized and already clear needs no disclosure; a redacted
 * authorized claim needs one. A claim shown in the clear that the row does not
 * authorize is `disclosure-clear-claim-unauthorized`. A claim missing, extra or
 * repeated against the row is `disclosure-claim-set`, and so is a repeated
 * disclosure, which the receipts reader refuses first as
 * `duplicate-disclosure`.
 */
import type { HybridPolicy } from "@cedulon/cose";
import {
  verifyHybridBlindedReceiptStructured,
  type HybridBlindedStructuredFailure,
  type HybridBlindedStructuredResult,
} from "@cedulon/receipts";
import { isHashText, readList, readOptions, readValue } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";

/**
 * The structural claims of a blinded receipt: never redactable, clear on every
 * receipt and visible to every recipient, so outside the comparison on both
 * sides. `spec/notes/blinded-receipt.md` lines 83-85 (0.22.0).
 */
export const STRUCTURAL_CLAIMS: readonly string[] = Object.freeze([
  "policyHash",
  "manifestHash",
  "noManifest",
  "timestampMs",
  "nonce",
  "prevReceiptHash",
  "outcome",
]);

/** The disclosure record's row for one receipt: the claims it authorizes for that receipt hash. */
export type ClaimScopeRow = {
  readonly receiptHash: string;
  readonly claims: readonly string[];
};

type VerifiedPresentation = Extract<HybridBlindedStructuredResult, { ok: true }>;

export type ClaimScopeResult =
  | { ok: true; verified: VerifiedPresentation }
  | DisclosureRefusal
  | HybridBlindedStructuredFailure;

/** The bound of a disclosure record's claim list (`@cedulon/receipts`, `dispute.ts` `MAX_NAMES`). */
const ROW_CLAIMS_MAX = 32;

const ROW_FIELDS = ["receiptHash", "claims"] as const;

/**
 * Verifies the presentation once (`verifyHybridBlindedReceiptStructured`) and
 * checks its claims against `row`. On success it returns what verification
 * established, for the caller to use without verifying again. A refusal of
 * the presentation is returned as the receipts reader gave it, except the
 * cause `duplicate-disclosure`, which is `disclosure-claim-set`.
 */
export function checkClaimScope(
  evidence: unknown,
  policy: HybridPolicy,
  aud: string,
  row: ClaimScopeRow,
): ClaimScopeResult {
  const authorized = rowSnapshot(row);
  if (!authorized.ok) return refuse("disclosure-claim-set", `authorized row: ${authorized.detail}`);
  const verified = verifyHybridBlindedReceiptStructured(evidence, policy, aud);
  if (!verified.ok) {
    if (verified.cause === "duplicate-disclosure") return refuse("disclosure-claim-set", "duplicate-disclosure");
    return verified;
  }
  if (verified.receiptHash !== authorized.receiptHash) {
    return refuse("disclosure-receipt-set", "the authorized row is for another receipt");
  }
  const scope = compareScope(verified, authorized.claims);
  return scope ?? { ok: true, verified };
}

/** The row as plain data, read once: own data fields, the claim list bounded before element 0. */
function rowSnapshot(
  row: unknown,
): { ok: true; receiptHash: string; claims: string[] } | { ok: false; detail: string } {
  const read = readOptions(row, ROW_FIELDS, "row");
  if (!read.ok) return read;
  const hash = readValue(read.fields.receiptHash, "receiptHash");
  if (!hash.ok) return hash;
  if (!isHashText(hash.value)) return { ok: false, detail: "receiptHash is not a SHA-256 hash in text form" };
  const claims = readValue(read.fields.claims, "claims");
  if (!claims.ok) return claims;
  const list = readList(claims.value, "claims", ROW_CLAIMS_MAX);
  if (!list.ok) return list;
  const names: string[] = [];
  for (let i = 0; i < list.items.length; i += 1) {
    const name = list.items[i];
    if (typeof name !== "string") return { ok: false, detail: `claims[${i}] is not a string` };
    Object.defineProperty(names, i, { value: name, enumerable: true, writable: false, configurable: false });
  }
  return { ok: true, receiptHash: hash.value, claims: names };
}

function isStructural(name: string): boolean {
  for (let i = 0; i < STRUCTURAL_CLAIMS.length; i += 1) {
    if (STRUCTURAL_CLAIMS[i] === name) return true;
  }
  return false;
}

function countOf(names: readonly string[], name: string): number {
  let count = 0;
  for (let i = 0; i < names.length; i += 1) {
    if (names[i] === name) count += 1;
  }
  return count;
}

/**
 * clear and disclosed business claims = authorized business claims, as lists.
 * An unauthorized clear claim is decided first, in the order the verified list
 * gives; then every name, visible first and authorized after, must occur as
 * often on one side as on the other.
 */
function compareScope(verified: VerifiedPresentation, authorizedRow: readonly string[]): DisclosureRefusal | null {
  const visible: string[] = [];
  const clear: boolean[] = [];
  for (let i = 0; i < verified.claims.length; i += 1) {
    const claim = verified.claims[i]!;
    if (isStructural(claim.name)) continue;
    Object.defineProperty(visible, visible.length, { value: claim.name, enumerable: true, writable: false, configurable: false });
    Object.defineProperty(clear, clear.length, { value: !claim.disclosed, enumerable: true, writable: false, configurable: false });
  }
  const authorized: string[] = [];
  for (let i = 0; i < authorizedRow.length; i += 1) {
    const name = authorizedRow[i]!;
    if (isStructural(name)) continue;
    Object.defineProperty(authorized, authorized.length, { value: name, enumerable: true, writable: false, configurable: false });
  }
  for (let i = 0; i < visible.length; i += 1) {
    if (clear[i] === true && countOf(authorized, visible[i]!) === 0) {
      return refuse("disclosure-clear-claim-unauthorized", `${visible[i]} is in the clear and not authorized`);
    }
  }
  const sides = [visible, authorized];
  for (let s = 0; s < sides.length; s += 1) {
    const side = sides[s]!;
    for (let i = 0; i < side.length; i += 1) {
      const name = side[i]!;
      const seen = countOf(visible, name);
      const allowed = countOf(authorized, name);
      if (seen === allowed) continue;
      if (allowed === 0) return refuse("disclosure-claim-set", `${name} is disclosed and not authorized`);
      if (seen === 0) return refuse("disclosure-claim-set", `${name} is authorized and not visible`);
      return refuse("disclosure-claim-set", `${name} is listed ${allowed} times and visible ${seen} times`);
    }
  }
  return null;
}
