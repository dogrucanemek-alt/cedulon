/**
 * Verify a dispute with a hybrid opening and open the sealed disclosures
 * presented for its record. `verifyDisputeSealedHybrid(input, trust, sealed,
 * options)` runs `verifyDisputeHybridStructured(input, trust)`
 * (`@cedulon/audit`) the way `verifyDisputeSealed` runs
 * `verifyDisputeStructured`:
 *
 *  1. `input` and `trust` are read by `verifyDisputeHybridStructured` alone,
 *     by its rules: `trust` once, before any evidence, a getter never called;
 *     trust carried in the input is `dispute-trust-not-input`. The report on
 *     the result is the one `verifyDisputeHybrid` returns for the same input
 *     and trust;
 *  2. a report whose `ok` is false is returned as it is, with or without
 *     `refused`, and nothing is opened: the sealed list and the options are
 *     not read;
 *  3. otherwise the sealed stage of `verifyDisputeSealed` runs on what that
 *     verification established, each member of its structured result read
 *     once: the verified opening's `disputeId`, the record's claims and
 *     `openingHash`, its hash, the pair that verified it, and the sender's
 *     policy as `trust.policy` was read, which verifies each object's
 *     envelope (`recordPolicy`). The options and their refusals are those of
 *     `verifyDisputeSealed`; the recipient's KEM key statement stays under
 *     the caller's `kemPins` and is bound to the record's `recipient`
 *     (`disclosure-thumbprint`), the opening's `disputeId`, and the record's
 *     `openingHash` (`kem-key-dispute`). Each object opens only under the
 *     verified record's hash as `external_aad` and its `recipient` as `kid`.
 *
 * Every caller object is read before the first `await`. A missing recipient
 * retention statement stays the warning `recipient-retention-unstated` in a
 * conditional report, and opening goes on.
 */
import { verifyDisputeHybridStructured, type HybridDisputeInput, type HybridDisputeTrust } from "@cedulon/audit";

import { disputeFacts, openVerifiedDispute, type VerifyDisputeSealedOptions, type VerifyDisputeSealedResult } from "./dispute-sealed.ts";

/**
 * Verify the hybrid dispute (`verifyDisputeHybridStructured`) under the
 * caller's `trust` and, when its report's `ok` is true, open the sealed
 * objects presented for its disclosure record. The result has the form of
 * `verifyDisputeSealed`'s: the report and the opened receipts, each with its
 * business claims and the presentation `openSealedDisclosure` returns, or
 * the report and the first refusal of the options, the KEM key statement or
 * the sealed objects (`null` when the report failed). A refused dispute
 * returns no receipts.
 */
export async function verifyDisputeSealedHybrid(
  input: HybridDisputeInput,
  trust: HybridDisputeTrust,
  sealed: readonly unknown[],
  options: VerifyDisputeSealedOptions,
): Promise<VerifyDisputeSealedResult> {
  const { report, verified } = verifyDisputeHybridStructured(input, trust);
  if (report.ok !== true || verified === null) return Object.freeze({ ok: false, report, refusal: null });
  const policy = verified.policy;
  return openVerifiedDispute(report, disputeFacts(verified), policy, sealed, options, "verifyDisputeSealedHybrid options");
}
