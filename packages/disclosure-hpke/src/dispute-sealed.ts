/**
 * Verify a dispute and open the sealed disclosures presented for its record
 * (decision note, section 8, entry point). `verifyDispute` stays as it is;
 * this asynchronous entry runs the same dispute verification through
 * `verifyDisputeStructured` (`@cedulon/audit`) and opens the sealed objects
 * only when that report's `ok` is true:
 *
 *  1. the dispute input is read through a read-once view: each of its six
 *     fields is read on the caller's object at most once, with the operation
 *     `verifyDispute` uses for it and at the moment its own path asks for it,
 *     so the report is the one `verifyDispute` gives for the same input. The
 *     `policy` the record verified under is the value that one read returned;
 *  2. a report whose `ok` is false is returned as it is, with or without
 *     `refused`, and nothing is opened: the sealed list and the options are
 *     not read;
 *  3. the sealed list and the options are copied, the private key into a
 *     private buffer; a missing or malformed field is refused by name
 *     (`receiptPolicy` and `kemStatement`: `disclosure-encoding`; `kemPins`:
 *     `kem-key-unpinned`; `recipientPrivateKey`: `disclosure-open-failed`);
 *  4. the recipient's KEM key statement is verified under `kemPins`
 *     (`verifyKemStatement`, which has no sealing preconditions), then bound to
 *     what the dispute verification established: its thumbprint is the
 *     record's `recipient` (`disclosure-thumbprint`), its `disputeId` the
 *     opening's and its `openingHash` the record's (`kem-key-dispute`);
 *  5. a sealed list that is not a plain list of at most 256 entries is
 *     refused (`disclosure-encoding`) last, as `openSealedDisclosure` checks
 *     `sealed` after its other fields; then `openSealedDisclosure` with the
 *     record's facts and pair from the structured result, the dispute input's
 *     own `policy` as `recordPolicy`, the options' `receiptPolicy`, and the
 *     verified statement's hash.
 *
 * Every caller object is read before the first `await`. A missing recipient
 * retention statement stays the 0.22.x warning `recipient-retention-unstated`
 * in a conditional report, and opening goes on. One `disputeId` with one
 * `openingHash` is the sender history's rule (`dispute-id-ambiguous`); one
 * call sees one opening and does not check it.
 */
import { verifyDisputeStructured, type DisputeReport, type DisputeVerified } from "@cedulon/audit";
import type { HybridPin, HybridPolicy } from "@cedulon/cose";
import type { HybridBlindedClaim, HybridBlindedPresentation } from "@cedulon/receipts";

import { STRUCTURAL_CLAIMS } from "./claim-scope.ts";
import { toHex, type HybridRecord } from "./hybrid.ts";
import { copyView, readList, readOptions, readValue, readView, sameOctets } from "./input.ts";
import { verifyKemStatement } from "./kem-statement.ts";
import { openSealedDisclosure, type OpenedReceipt } from "./open.ts";
import { refuse } from "./refusal.ts";
import { RECORD_RECEIPTS_MAX, octetsOf, type DisclosureRecordFacts, type SealedDisclosureRefusal } from "./seal.ts";
import { KEM_PRIVATE_KEY_LENGTH } from "./suite.ts";

export type VerifyDisputeSealedOptions = {
  /** The hybrid policy that pins the receipts' issuer: it verifies each presentation. */
  receiptPolicy: HybridPolicy;
  /** The recipient's own signed KEM key statement, as the party signed it. */
  kemStatement: HybridRecord;
  /** The pairs `verifyKemStatement` verifies the statement under (1 to 32); not the dispute's roots. */
  kemPins: readonly HybridPin[];
  /** The recipient's 32-octet MLKEM1024-P384 private key. */
  recipientPrivateKey: Uint8Array;
};

/**
 * One receipt of a successful sealed dispute. `claims` are the business
 * claims only. `presentation` is the object `openSealedDisclosure` returns
 * for that receipt.
 */
export type DisputeSealedReceipt = {
  readonly receiptHash: string;
  /** The business claims, clear and disclosed. The structural claims (`STRUCTURAL_CLAIMS`), which no record row lists, are left out. */
  readonly claims: readonly HybridBlindedClaim[];
  /**
   * The presentation `openSealedDisclosure` returns for this receipt, in the
   * shape `auditHybrid` reads with `holder: true`. `holderPqCoseHex` is
   * present when the plaintext carried the holder's ML-DSA-87 half.
   */
  readonly presentation: HybridBlindedPresentation;
};

export type VerifyDisputeSealedResult =
  /**
   * The dispute verified and every sealed object opened. `receipts` has one
   * entry per receipt the record lists, in the order of its `receiptHashes`,
   * with the receipt's business claims and the presentation
   * `openSealedDisclosure` returns for it. The structural claims
   * (`STRUCTURAL_CLAIMS`), which no record row lists, are left out of `claims`.
   */
  | { readonly ok: true; readonly report: DisputeReport; readonly receipts: readonly DisputeSealedReceipt[] }
  /**
   * `refusal` is null when the dispute report's `ok` is false (nothing was
   * opened); otherwise the report verified and `refusal` is the first refusal
   * of the options, the statement or the sealed objects.
   */
  | { readonly ok: false; readonly report: DisputeReport; readonly refusal: SealedDisclosureRefusal | null };

type DisputeInput = Parameters<typeof verifyDisputeStructured>[0];

/** The fields `verifyDispute` reads, in the order it reads them. */
const DISPUTE_FIELDS = ["disclosure", "opening", "policy", "pins", "heldReceiptHashes", "retention"] as const;
type DisputeField = (typeof DISPUTE_FIELDS)[number];

const OPTION_FIELDS = ["receiptPolicy", "kemStatement", "kemPins", "recipientPrivateKey"] as const;

/** `disclosure` as `verifyDispute` reads it: its own getter, its own value, or else a plain property read. */
function readDisclosure(input: object): unknown {
  const desc = Object.getOwnPropertyDescriptor(input, "disclosure");
  if (desc !== undefined && desc.get !== undefined) return desc.get.call(input);
  if (desc !== undefined && "value" in desc) return desc.value;
  return (input as { disclosure?: unknown }).disclosure;
}

/** Every other field as `verifyDispute` reads it: its own descriptor only; a name only on the prototype is absent. */
function readField(input: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(input, key);
  if (desc === undefined) return undefined;
  if (desc.get !== undefined) return desc.get.call(input);
  if ("value" in desc) return desc.value;
  return undefined;
}

type Slot = { read: boolean; value: unknown };

/**
 * A view of the dispute input whose fields read the caller's object once
 * each, when the dispute verification first asks for them, and answer the
 * same value after. A read that throws is not kept: the verification ends
 * there with `dispute-shape`, as `verifyDispute` does. The slots keep what
 * each read returned.
 */
function readOnceView(input: object): { view: DisputeInput; slots: Readonly<Record<DisputeField, Slot>> } {
  const view = Object.create(null) as object;
  const slots = Object.create(null) as Record<DisputeField, Slot>;
  // An index loop: no iterator of the caller's realm runs while the input is read.
  for (let i = 0; i < DISPUTE_FIELDS.length; i += 1) {
    const name = DISPUTE_FIELDS[i]!;
    const slot: Slot = { read: false, value: undefined };
    Object.defineProperty(slots, name, { value: slot, enumerable: true });
    Object.defineProperty(view, name, {
      enumerable: true,
      get(): unknown {
        if (!slot.read) {
          const value = name === "disclosure" ? readDisclosure(input) : readField(input, name);
          slot.value = value;
          slot.read = true;
        }
        return slot.value;
      },
    });
  }
  return { view: Object.freeze(view) as DisputeInput, slots: Object.freeze(slots) };
}

function frozenList<T>(items: readonly T[]): readonly T[] {
  const out: T[] = [];
  for (let i = 0; i < items.length; i += 1) {
    Object.defineProperty(out, i, { value: items[i], enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze(out);
}

/** What the dispute verification established, as the sealed stage takes it. */
export type DisputeFacts = {
  /** The record's facts as `openSealedDisclosure` takes them. */
  readonly record: DisclosureRecordFacts;
  /** The verified opening's `disputeId`. */
  readonly disputeId: string;
  /** The verified record's `openingHash`, as its 32 octets. */
  readonly openingHash: Uint8Array;
};

/**
 * The facts of a verified dispute, from the structured result only: each
 * member of `verified` and of its disclosure claims is read once.
 */
export function disputeFacts(verified: DisputeVerified): DisputeFacts {
  const { disclosure, opening, disclosureRecordHash, pair } = verified;
  const { recipient, receiptHashes, claims, openingHash } = disclosure;
  const rows: { receiptHash: string; claims: readonly string[] }[] = [];
  for (let i = 0; i < claims.length; i += 1) {
    const { receiptHash, claims: names } = claims[i]!;
    Object.defineProperty(rows, i, {
      value: Object.freeze({ receiptHash, claims: frozenList(names) }),
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
  const record: DisclosureRecordFacts = Object.freeze({
    recipient,
    disclosureRecordHash,
    receiptHashes: frozenList(receiptHashes),
    claims: Object.freeze(rows),
    pair: Object.freeze({ edKey: pair.edKey, pqKey: pair.pqKey }),
  });
  return Object.freeze({ record, disputeId: opening.disputeId, openingHash: octetsOf(openingHash) });
}

function isStructural(name: string): boolean {
  for (let i = 0; i < STRUCTURAL_CLAIMS.length; i += 1) {
    if (STRUCTURAL_CLAIMS[i] === name) return true;
  }
  return false;
}

/** The presentation open returned, frozen so a caller cannot change it or its receipt. */
function frozenPresentation(presentation: HybridBlindedPresentation): HybridBlindedPresentation {
  const inner = presentation.receipt;
  Object.freeze(inner);
  return Object.freeze(presentation);
}

/**
 * One opened receipt. `claims` are the business claims, in the order the
 * verified presentation gives them. `presentation` is the object
 * `openSealedDisclosure` returned for this receipt.
 */
function businessOf(receipt: OpenedReceipt): DisputeSealedReceipt {
  const claims: HybridBlindedClaim[] = [];
  for (let i = 0; i < receipt.claims.length; i += 1) {
    const claim = receipt.claims[i]!;
    if (isStructural(claim.name)) continue;
    Object.defineProperty(claims, claims.length, { value: claim, enumerable: true, writable: false, configurable: false });
  }
  const out = { receiptHash: receipt.receiptHash, claims: Object.freeze(claims) };
  Object.defineProperty(out, "presentation", {
    value: frozenPresentation(receipt.presentation),
    enumerable: true,
    writable: false,
    configurable: false,
  });
  return Object.freeze(out) as DisputeSealedReceipt;
}

/**
 * Verify the dispute (`verifyDisputeStructured`) and, when its report's `ok`
 * is true, open the sealed objects presented for its disclosure record. The
 * report is the one `verifyDispute` returns for the same input. On success
 * each receipt carries its business claims and the presentation
 * `openSealedDisclosure` returns for it.
 */
export async function verifyDisputeSealed(
  input: DisputeInput,
  sealed: readonly unknown[],
  options: VerifyDisputeSealedOptions,
): Promise<VerifyDisputeSealedResult> {
  // A value that is not an object has no fields to read; the verification refuses it as verifyDispute does.
  const once = input !== null && typeof input === "object" ? readOnceView(input) : null;
  const structured = verifyDisputeStructured(once === null ? input : once.view);
  const report = structured.report;
  const verified = structured.verified;
  if (report.ok !== true || verified === null || once === null) return Object.freeze({ ok: false, report, refusal: null });
  return openVerifiedDispute(report, disputeFacts(verified), once.slots.policy.value as HybridPolicy, sealed, options, "verifyDisputeSealed options");
}

/**
 * The sealed stage of a dispute whose report's `ok` is true: the sealed list
 * and the options read once, the recipient's KEM key statement verified under
 * `kemPins` and bound to `facts`, then the objects opened under `facts` with
 * `recordPolicy` verifying each envelope. Every caller object is read before
 * the first `await`. `optionsName` names the options in a refusal's detail.
 */
export async function openVerifiedDispute(
  report: DisputeReport,
  facts: DisputeFacts,
  recordPolicy: HybridPolicy,
  sealed: readonly unknown[],
  options: VerifyDisputeSealedOptions,
  optionsName: string,
): Promise<VerifyDisputeSealedResult> {
  const failed = (refusal: SealedDisclosureRefusal): VerifyDisputeSealedResult => Object.freeze({ ok: false, report, refusal });

  // The sealed list and the options, read once as plain data before anything is opened.
  const list = readList(sealed, "sealed", RECORD_RECEIPTS_MAX);
  const read = readOptions(options, OPTION_FIELDS, optionsName);
  if (!read.ok) return failed(refuse("disclosure-encoding", read.detail));
  const f = read.fields;
  const receiptPolicy = readValue(f.receiptPolicy, "receiptPolicy");
  if (!receiptPolicy.ok) return failed(refuse("disclosure-encoding", receiptPolicy.detail));
  const statementValue = readValue(f.kemStatement, "kemStatement");
  if (!statementValue.ok) return failed(refuse("disclosure-encoding", statementValue.detail));
  const pins = readValue(f.kemPins, "kemPins");
  if (!pins.ok) return failed(refuse("kem-key-unpinned", pins.detail));
  const keyRead = readView(f.recipientPrivateKey, "recipientPrivateKey");
  if (!keyRead.ok) return failed(refuse("disclosure-open-failed", keyRead.detail));
  if (keyRead.length !== KEM_PRIVATE_KEY_LENGTH) {
    return failed(refuse("disclosure-open-failed", `recipientPrivateKey is ${keyRead.length} octets, not ${KEM_PRIVATE_KEY_LENGTH}`));
  }
  const privateKey = copyView(keyRead.view);
  if (privateKey === null) return failed(refuse("disclosure-open-failed", "recipientPrivateKey cannot be read (detached buffer)"));

  // The statement under the recipient's pins, then bound to what the dispute verification established.
  const checked = verifyKemStatement(statementValue.value, pins.value as readonly HybridPin[]);
  if (!checked.ok) return failed(checked);
  const statement = checked.statement;
  if (statement.thumbprint !== facts.record.recipient) {
    return failed(refuse("disclosure-thumbprint", "the KEM key statement's thumbprint is not the record's recipient"));
  }
  if (statement.disputeId !== facts.disputeId) {
    return failed(refuse("kem-key-dispute", "the KEM key statement names another disputeId"));
  }
  if (!sameOctets(statement.openingHash, facts.openingHash)) {
    return failed(refuse("kem-key-dispute", "the KEM key statement names another opening of the dispute"));
  }
  if (!list.ok) return failed(refuse("disclosure-encoding", list.detail));

  const opened = await openSealedDisclosure({
    record: facts.record,
    recordPolicy,
    receiptPolicy: receiptPolicy.value as HybridPolicy,
    kemStatementHash: toHex(statement.kemStatementHash),
    recipientPrivateKey: privateKey,
    sealed: frozenList(list.items),
  });
  if (!opened.ok) return failed(opened);
  const receipts: DisputeSealedReceipt[] = [];
  for (let i = 0; i < opened.receipts.length; i += 1) {
    Object.defineProperty(receipts, i, { value: businessOf(opened.receipts[i]!), enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze({ ok: true, report, receipts: Object.freeze(receipts) });
}
