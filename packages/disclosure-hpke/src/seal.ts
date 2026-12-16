/**
 * Seal a disclosure to its recipient: one sealed object per receipt the
 * disclosure record lists (decision note, section 10). For each receipt, in
 * the order of the record's `receiptHashes`:
 *
 *  1. present the issued receipt with the disclosures the caller gives for the
 *     authorized redacted claims and a Key Binding Token for `aud` = the
 *     record's `recipient` (`presentBlindedReceipt`, or
 *     `presentHybridBlindedReceipt` when `holderPq` is given). A receipt whose
 *     issued payload names claim -71101 and no `holderPq` is refused first;
 *  2. verify that presentation and check its claim scope against the
 *     record's row for the receipt hash the caller lists for it, in one call
 *     (`checkClaimScope`);
 *  3. from that one verified result: the receipt hash is one of the record's
 *     `receiptHashes` and the row's (`disclosure-receipt-set`);
 *  4. the recipient's KEM key statement, verified here under this record and
 *     this opening (`checkKemStatement`, once, at the first receipt that gets
 *     this far), and the seal transaction (`commitSeal`) with that statement
 *     and the caller's accepted status;
 *  5. the padded plaintext `[presentation, pqHalf]`, or, when the holder half
 *     is present, the compact `[presentation, detached issuer half, holder
 *     half]`, sealed as a COSE_Encrypt0 to the statement's KEM key,
 *     `kid` = `recipient`, `external_aad` = `disclosureRecordHash`;
 *  6. a hybrid COSE_Sign1 over the COSE_Encrypt0 by the record's key pair.
 *
 * Sealing a record is all or nothing: when one receipt is refused, no object
 * is returned. A history entry that an earlier receipt of the same call
 * committed stays; a later seal with the same values is accepted again
 * (decision note, section 4).
 *
 * The disclosure record and the opening are not parsed or verified here: the
 * caller passes what its own verification of them established.
 */
import { KeyObject } from "node:crypto";
import { toSpkiDer, type HybridPin, type HybridPolicy, type HybridVerifiedPair, type PqSigner, type Signer } from "@cedulon/cose";
import {
  presentBlindedReceipt,
  presentHybridBlindedReceipt,
  verifyHybridHolderPresentation,
  type HybridBlindedStructuredFailure,
} from "@cedulon/receipts";

import { checkClaimScope, type ClaimScopeResult, type ClaimScopeRow } from "./claim-scope.ts";
import { sealEncrypt0 } from "./encrypt0.ts";
import { signHybrid, toHex, type HybridRecord } from "./hybrid.ts";
import { copyView, isHashText, readList, readOptions, readTime, readValue, readView, sameOctets, viewOf, type FieldRead } from "./input.ts";
import { checkKemStatement, type KemStatementCheckOptions, type VerifiedKemStatement } from "./kem-statement.ts";
import type { AcceptedKemKeyStatus } from "./kem-status.ts";
import { encodeSealedPlaintext, issuedNamesHolderPq } from "./plaintext.ts";
import { refuse, type DisclosureRefusalCode } from "./refusal.ts";
import { commitSeal, type SenderHistoryState, type SenderHistoryStore, type SenderHistoryWrite } from "./sender-history.ts";
import { storeOf } from "./store.ts";
import { CTY_SEALED_DISCLOSURE } from "./suite.ts";

/** What the caller's verification of the disclosure record established. */
export type DisclosureRecordFacts = {
  /** The record's `recipient`: the recipient's thumbprint, 64 lowercase hex digits. */
  recipient: string;
  /** The record's `disclosureRecordHash`, lowercase hex: the `external_aad` of every sealed object. */
  disclosureRecordHash: string;
  /** The receipts the record lists: 1 to 256, none repeated. */
  receiptHashes: readonly string[];
  /** The record's claim rows: exactly one per listed receipt. */
  claims: readonly ClaimScopeRow[];
  /** The key pair that verified the record, both halves. */
  pair: HybridVerifiedPair;
};

/** The record's facts a seal needs: those above and the record's `retentionUntilMs`. */
export type SealRecordFacts = DisclosureRecordFacts & { retentionUntilMs: number };

/** One receipt to seal. */
export type SealReceipt = {
  /** The receipt hash the record lists for this receipt; it selects the record's row. */
  receiptHash: string;
  /** The issued blinded receipt (SD-CWT) octets. */
  issued: Uint8Array;
  /** The receipt's ML-DSA-87 half in lowercase hex (0.22.0's `pqCoseHex`). */
  pqCoseHex: string;
  /** The issuer's disclosures for the authorized claims this receipt redacts (at most 32). */
  disclosures: readonly Uint8Array[];
};

export type SealDisclosureInput = {
  record: SealRecordFacts;
  /** The opening's `disputeId`. */
  disputeId: string;
  /** The opening's `openingHash`, lowercase hex. */
  openingHash: string;
  /** The recipient retention statement's `retentionUntilMs`; absent when the sender holds none. */
  recipientRetentionUntilMs?: number;
  /** One entry per receipt the record lists. */
  receipts: readonly SealReceipt[];
  /** The hybrid policy that pins the receipts' issuer: it verifies each presentation. */
  receiptPolicy: HybridPolicy;
  /** The holder's signer for the Key Binding Token. */
  holder: Signer;
  /**
   * The holder's ML-DSA-87 signer. With it, the sealed plaintext carries that
   * half. Without it, the plaintext stays the two-element map, except a
   * receipt whose issued payload names claim -71101, which is refused.
   */
  holderPq?: PqSigner;
  /** The recipient's signed KEM key statement, as the party signed it. */
  kemStatement: HybridRecord;
  /** The pairs the sender pins independently for the recipient (1 to 32). */
  kemPins: readonly HybridPin[];
  /** A `checkKemKeyStatus` result for that statement: its key and its signing pair. */
  status: AcceptedKemKeyStatus;
  /** The record's key pair: the Ed25519 signer and the ML-DSA-87 signer that sign each sealed object. */
  signer: Signer;
  pqSigner: PqSigner;
  /** The sender's clock in milliseconds, read at each check that needs the current time. */
  clock: () => number;
};

/**
 * A refusal of sealing or opening: a code of this package, or, when the
 * presentation is refused by the receipts reader or the hybrid envelope, the
 * `cause` that `checkClaimScope` passes through (for example
 * `disclosure-digest-mismatch`, `kbt-aud`, `missing-kbt`, `pq-signature-missing`).
 */
export type SealedDisclosureRefusal = { ok: false; code: DisclosureRefusalCode | (string & {}); detail: string };

export type SealDisclosureResult = { ok: true; sealed: readonly HybridRecord[] } | SealedDisclosureRefusal;

/** The facts as this package keeps them: copies, hashes as octets where the profile carries octets. */
export type RecordFacts = {
  readonly recipient: string;
  readonly recipientOctets: Uint8Array;
  readonly recordHash: Uint8Array;
  readonly receiptHashes: readonly string[];
  readonly rows: ReadonlyMap<string, ClaimScopeRow>;
  readonly edDer: Uint8Array;
  readonly pqDer: Uint8Array;
  readonly retentionUntilMs: number | undefined;
};

type Fault = { ok: false; detail: string };

/** A disclosure record lists at most this many receipts (`@cedulon/receipts`, `dispute.ts` `MAX_ROWS`). */
export const RECORD_RECEIPTS_MAX = 256;
/** A claim row names at most this many claims (`dispute.ts` `MAX_NAMES`); a receipt has fewer disclosures than that. */
const ROW_CLAIMS_MAX = 32;

const RECORD_FIELDS = ["recipient", "disclosureRecordHash", "receiptHashes", "claims", "pair"] as const;
const SEAL_RECORD_FIELDS = [...RECORD_FIELDS, "retentionUntilMs"] as const;
const PAIR_FIELDS = ["edKey", "pqKey"] as const;
const ROW_FIELDS = ["receiptHash", "claims"] as const;
const RECEIPT_FIELDS = ["receiptHash", "issued", "pqCoseHex", "disclosures"] as const;
const INPUT_FIELDS = [
  "record",
  "disputeId",
  "openingHash",
  "recipientRetentionUntilMs",
  "receipts",
  "receiptPolicy",
  "holder",
  "holderPq",
  "kemStatement",
  "kemPins",
  "status",
  "signer",
  "pqSigner",
  "clock",
] as const;

export function octetsOf(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function hashField(read: FieldRead, name: string): { ok: true; value: string } | Fault {
  const value = readValue(read, name);
  if (!value.ok) return value;
  if (!isHashText(value.value)) return { ok: false, detail: `${name} is not a SHA-256 hash in lowercase hex` };
  return { ok: true, value: value.value };
}

function publicDer(value: unknown, name: string): { ok: true; der: Uint8Array } | Fault {
  if (!(value instanceof KeyObject) || value.type !== "public") return { ok: false, detail: `${name} is not a public KeyObject` };
  try {
    return { ok: true, der: new Uint8Array(value.export({ type: "spki", format: "der" })) };
  } catch {
    return { ok: false, detail: `${name} cannot be exported as SPKI` };
  }
}

/** One claim row, read once as plain data, returned as a frozen copy. */
function rowCopy(value: unknown, name: string): { ok: true; row: ClaimScopeRow } | Fault {
  const read = readOptions(value, ROW_FIELDS, name);
  if (!read.ok) return read;
  const hash = hashField(read.fields.receiptHash, `${name}.receiptHash`);
  if (!hash.ok) return hash;
  const claims = readValue(read.fields.claims, `${name}.claims`);
  if (!claims.ok) return claims;
  const list = readList(claims.value, `${name}.claims`, ROW_CLAIMS_MAX);
  if (!list.ok) return list;
  const names: string[] = [];
  for (let i = 0; i < list.items.length; i += 1) {
    const item = list.items[i];
    if (typeof item !== "string") return { ok: false, detail: `${name}.claims[${i}] is not a string` };
    Object.defineProperty(names, i, { value: item, enumerable: true, writable: false, configurable: false });
  }
  return { ok: true, row: Object.freeze({ receiptHash: hash.value, claims: Object.freeze(names) }) };
}

/**
 * The record's facts, read once as plain data and bounded before any element
 * is read: `recipient` and `disclosureRecordHash` as hash text, 1 to 256
 * listed receipts, one row per listed receipt, the pair as two public keys.
 */
export function readRecordFacts(value: unknown, withRetention: boolean): { ok: true; facts: RecordFacts } | Fault {
  const read = readOptions<string>(value, withRetention ? SEAL_RECORD_FIELDS : RECORD_FIELDS, "record");
  if (!read.ok) return read;
  const f = read.fields;
  const recipient = hashField(f.recipient!, "record.recipient");
  if (!recipient.ok) return recipient;
  const recordHash = hashField(f.disclosureRecordHash!, "record.disclosureRecordHash");
  if (!recordHash.ok) return recordHash;

  const hashesValue = readValue(f.receiptHashes!, "record.receiptHashes");
  if (!hashesValue.ok) return hashesValue;
  const hashes = readList(hashesValue.value, "record.receiptHashes", RECORD_RECEIPTS_MAX);
  if (!hashes.ok) return hashes;
  if (hashes.items.length === 0) return { ok: false, detail: "record.receiptHashes is empty" };
  const listed: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < hashes.items.length; i += 1) {
    const hash = hashes.items[i];
    if (!isHashText(hash)) return { ok: false, detail: `record.receiptHashes[${i}] is not a SHA-256 hash in lowercase hex` };
    if (seen.has(hash)) return { ok: false, detail: `record.receiptHashes[${i}] repeats a listed receipt` };
    seen.add(hash);
    Object.defineProperty(listed, i, { value: hash, enumerable: true, writable: false, configurable: false });
  }

  const rowsValue = readValue(f.claims!, "record.claims");
  if (!rowsValue.ok) return rowsValue;
  const rowList = readList(rowsValue.value, "record.claims", RECORD_RECEIPTS_MAX);
  if (!rowList.ok) return rowList;
  const rows = new Map<string, ClaimScopeRow>();
  for (let i = 0; i < rowList.items.length; i += 1) {
    const row = rowCopy(rowList.items[i], `record.claims[${i}]`);
    if (!row.ok) return row;
    if (!seen.has(row.row.receiptHash)) return { ok: false, detail: `record.claims[${i}] is for a receipt the record does not list` };
    if (rows.has(row.row.receiptHash)) return { ok: false, detail: `record.claims[${i}] repeats the row of a receipt` };
    rows.set(row.row.receiptHash, row.row);
  }
  if (rows.size !== listed.length) return { ok: false, detail: "record.claims does not have one row per listed receipt" };

  const pairValue = readValue(f.pair!, "record.pair");
  if (!pairValue.ok) return pairValue;
  const pair = readOptions(pairValue.value, PAIR_FIELDS, "record.pair");
  if (!pair.ok) return pair;
  const edValue = readValue(pair.fields.edKey, "record.pair.edKey");
  if (!edValue.ok) return edValue;
  const ed = publicDer(edValue.value, "record.pair.edKey");
  if (!ed.ok) return ed;
  const pqValue = readValue(pair.fields.pqKey, "record.pair.pqKey");
  if (!pqValue.ok) return pqValue;
  const pq = publicDer(pqValue.value, "record.pair.pqKey");
  if (!pq.ok) return pq;

  let retentionUntilMs: number | undefined;
  if (withRetention) {
    const retention = readTime(f.retentionUntilMs!, "record.retentionUntilMs");
    if (!retention.ok) return retention;
    retentionUntilMs = retention.value;
  }
  const facts: RecordFacts = Object.freeze({
    recipient: recipient.value,
    recipientOctets: new TextEncoder().encode(recipient.value),
    recordHash: octetsOf(recordHash.value),
    receiptHashes: Object.freeze(listed),
    rows,
    edDer: ed.der,
    pqDer: pq.der,
    retentionUntilMs,
  });
  return { ok: true, facts };
}

/** Both halves of a pair against the record's: the full Ed25519 + ML-DSA-87 pair, never a thumbprint. */
export function isRecordPair(facts: RecordFacts, edDer: Uint8Array, pqDer: Uint8Array): boolean {
  return sameOctets(edDer, facts.edDer) && sameOctets(pqDer, facts.pqDer);
}

/**
 * A refusal of `checkClaimScope`: its own refusal as it is, or for a
 * presentation the receipts reader or the envelope refused, the `cause`.
 */
export function scopeRefusal(result: Exclude<ClaimScopeResult, { ok: true }>, where: string): SealedDisclosureRefusal {
  // An own `cause` only: a `cause` on Object.prototype is not the reader's.
  if (Object.hasOwn(result, "cause")) {
    const failure = result as HybridBlindedStructuredFailure;
    return { ok: false, code: failure.cause, detail: `${where}: ${failure.code} (${failure.detail})` };
  }
  return { ok: false, code: result.code, detail: `${where}: ${result.detail}` };
}

type SignerCopy = { ok: true; signer: Signer; der: Uint8Array | null } | Fault;

/** A signer's members, each read once; the copy calls the caller's `sign` on the caller's object. */
function signerCopy(value: unknown, name: string, withDer: boolean): SignerCopy {
  if (value === null || typeof value !== "object") return { ok: false, detail: `${name} is not a signer` };
  let publicKeyPem: unknown;
  let sign: unknown;
  try {
    publicKeyPem = Reflect.get(value, "publicKeyPem");
    sign = Reflect.get(value, "sign");
  } catch {
    return { ok: false, detail: `${name} cannot be read` };
  }
  if (typeof publicKeyPem !== "string" || typeof sign !== "function") return { ok: false, detail: `${name} is not a signer` };
  let der: Uint8Array | null = null;
  if (withDer) {
    const spki = toSpkiDer(publicKeyPem);
    if (spki === null) return { ok: false, detail: `${name}.publicKeyPem is not an SPKI key` };
    der = new Uint8Array(spki);
  }
  const copy: Signer = Object.freeze({
    publicKeyPem,
    sign: (bytes: Uint8Array) => Reflect.apply(sign, value, [bytes]) as Uint8Array,
  });
  return { ok: true, signer: copy, der };
}

function pqSignerCopy(value: unknown): { ok: true; signer: PqSigner; der: Uint8Array } | Fault {
  const base = signerCopy(value, "pqSigner", true);
  if (!base.ok) return base;
  let alg: unknown;
  try {
    alg = Reflect.get(value as object, "alg");
  } catch {
    return { ok: false, detail: "pqSigner cannot be read" };
  }
  if (alg !== -50) return { ok: false, detail: "pqSigner.alg is not -50 (ML-DSA-87)" };
  const signer: PqSigner = Object.freeze({ alg: -50 as const, publicKeyPem: base.signer.publicKeyPem, sign: base.signer.sign });
  return { ok: true, signer, der: base.der! };
}

/** The holder's ML-DSA-87 signer, read once as plain data. `sign` runs on the caller's object. */
function holderPqCopy(value: unknown): { ok: true; signer: PqSigner } | Fault {
  const read = readOptions(value, ["alg", "publicKeyPem", "sign"] as const, "holderPq");
  if (!read.ok) return { ok: false, detail: read.detail };
  const alg = readValue(read.fields.alg, "holderPq.alg");
  if (!alg.ok) return alg;
  if (alg.value !== -50) return { ok: false, detail: "holderPq.alg is not -50 (ML-DSA-87)" };
  const pem = readValue(read.fields.publicKeyPem, "holderPq.publicKeyPem");
  if (!pem.ok) return pem;
  if (typeof pem.value !== "string") return { ok: false, detail: "holderPq is not a signer" };
  const signField = readValue(read.fields.sign, "holderPq.sign");
  if (!signField.ok) return signField;
  if (typeof signField.value !== "function") return { ok: false, detail: "holderPq is not a signer" };
  const sign = signField.value as (this: unknown, bytes: Uint8Array) => Uint8Array;
  const signer: PqSigner = Object.freeze({
    alg: -50 as const,
    publicKeyPem: pem.value,
    sign: (bytes: Uint8Array) => Reflect.apply(sign, value, [bytes]) as Uint8Array,
  });
  return { ok: true, signer };
}

type ReceiptCopy = {
  readonly receiptHash: string;
  readonly issued: Uint8Array;
  readonly pqCoseHex: string | undefined;
  readonly disclosures: readonly Uint8Array[];
};

function receiptCopy(value: unknown, name: string): { ok: true; receipt: ReceiptCopy } | Fault {
  const read = readOptions(value, RECEIPT_FIELDS, name);
  if (!read.ok) return read;
  const f = read.fields;
  const hash = hashField(f.receiptHash, `${name}.receiptHash`);
  if (!hash.ok) return hash;
  const issuedRead = readView(f.issued, `${name}.issued`);
  if (!issuedRead.ok) return issuedRead;
  const issued = copyView(issuedRead.view);
  if (issued === null) return { ok: false, detail: `${name}.issued cannot be read (detached buffer)` };
  let pqCoseHex: string | undefined;
  if (f.pqCoseHex.kind !== "absent") {
    const pq = readValue(f.pqCoseHex, `${name}.pqCoseHex`);
    if (!pq.ok) return pq;
    if (pq.value !== undefined && pq.value !== "") {
      if (typeof pq.value !== "string") return { ok: false, detail: `${name}.pqCoseHex is not a string` };
      pqCoseHex = pq.value;
    }
  }
  const disclosuresValue = readValue(f.disclosures, `${name}.disclosures`);
  if (!disclosuresValue.ok) return disclosuresValue;
  const list = readList(disclosuresValue.value, `${name}.disclosures`, ROW_CLAIMS_MAX);
  if (!list.ok) return list;
  const disclosures: Uint8Array[] = [];
  for (let i = 0; i < list.items.length; i += 1) {
    const view = viewOf(list.items[i], `${name}.disclosures[${i}]`);
    if (!view.ok) return view;
    const copy = copyView(view.view);
    if (copy === null) return { ok: false, detail: `${name}.disclosures[${i}] cannot be read (detached buffer)` };
    disclosures.push(copy);
  }
  return { ok: true, receipt: Object.freeze({ receiptHash: hash.value, issued, pqCoseHex, disclosures: Object.freeze(disclosures) }) };
}

function encodingRefusal(detail: string): SealedDisclosureRefusal {
  return refuse("disclosure-encoding", detail);
}

type SealContext = {
  readonly facts: RecordFacts;
  readonly disputeId: string;
  readonly openingHash: Uint8Array;
  readonly recipientRetention: FieldRead;
  readonly receiptPolicy: unknown;
  readonly holder: Signer;
  readonly holderPq: PqSigner | undefined;
  readonly kemStatement: unknown;
  readonly kemPins: unknown;
  readonly status: unknown;
  readonly history: SenderHistoryStore;
  readonly signer: Signer;
  readonly pqSigner: PqSigner;
  readonly clock: () => number;
};

/**
 * Seal every receipt the record lists, or none. Every input is read and
 * copied before the first `await`, except the caller's accepted status, which
 * `commitSeal` recognizes by identity and so is passed on as it is. The KEM
 * key statement and its pins are read once, by `checkKemStatement`, at step 4
 * of the first receipt, which runs before the first `await`.
 */
export async function sealDisclosure(history: SenderHistoryStore, input: SealDisclosureInput): Promise<SealDisclosureResult> {
  const read = readOptions(input, INPUT_FIELDS, "sealDisclosure input");
  if (!read.ok) return encodingRefusal(read.detail);
  const f = read.fields;
  const recordValue = readValue(f.record, "record");
  if (!recordValue.ok) return encodingRefusal(recordValue.detail);
  const facts = readRecordFacts(recordValue.value, true);
  if (!facts.ok) return encodingRefusal(facts.detail);

  // The sender's pair against the record's, both halves, before any receipt.
  const signerValue = readValue(f.signer, "signer");
  if (!signerValue.ok) return encodingRefusal(signerValue.detail);
  const signer = signerCopy(signerValue.value, "signer", true);
  if (!signer.ok) return encodingRefusal(signer.detail);
  const pqSignerValue = readValue(f.pqSigner, "pqSigner");
  if (!pqSignerValue.ok) return encodingRefusal(pqSignerValue.detail);
  const pqSigner = pqSignerCopy(pqSignerValue.value);
  if (!pqSigner.ok) return encodingRefusal(pqSigner.detail);
  if (!isRecordPair(facts.facts, signer.der!, pqSigner.der)) {
    return refuse("disclosure-envelope-unsigned", "the sender's pair is not the pair that verified the record (both halves compared)");
  }

  const holderValue = readValue(f.holder, "holder");
  if (!holderValue.ok) return encodingRefusal(holderValue.detail);
  const holder = signerCopy(holderValue.value, "holder", false);
  if (!holder.ok) return encodingRefusal(holder.detail);
  let holderPq: PqSigner | undefined;
  if (f.holderPq.kind === "accessor" || f.holderPq.kind === "hidden") {
    const fault = readValue(f.holderPq, "holderPq");
    if (!fault.ok) return encodingRefusal(fault.detail);
  } else if (f.holderPq.kind === "value" && f.holderPq.value !== undefined) {
    const copied = holderPqCopy(f.holderPq.value);
    if (!copied.ok) return encodingRefusal(copied.detail);
    holderPq = copied.signer;
  }
  const disputeId = readValue(f.disputeId, "disputeId");
  if (!disputeId.ok) return encodingRefusal(disputeId.detail);
  if (typeof disputeId.value !== "string") return encodingRefusal("disputeId is not a string");
  const openingHash = hashField(f.openingHash, "openingHash");
  if (!openingHash.ok) return encodingRefusal(openingHash.detail);
  let recipientRetention: FieldRead = { kind: "absent" };
  if (f.recipientRetentionUntilMs.kind !== "absent") {
    const retention = readValue(f.recipientRetentionUntilMs, "recipientRetentionUntilMs");
    if (!retention.ok) return encodingRefusal(retention.detail);
    if (retention.value !== undefined) recipientRetention = { kind: "value", value: retention.value };
  }
  const receiptPolicy = readValue(f.receiptPolicy, "receiptPolicy");
  if (!receiptPolicy.ok) return encodingRefusal(receiptPolicy.detail);
  const kemStatement = readValue(f.kemStatement, "kemStatement");
  if (!kemStatement.ok) return encodingRefusal(kemStatement.detail);
  const kemPins = readValue(f.kemPins, "kemPins");
  if (!kemPins.ok) return encodingRefusal(kemPins.detail);
  if (f.status.kind === "absent") return refuse("kem-key-status-missing", "no accepted KEM key status is given");
  const status = readValue(f.status, "status");
  if (!status.ok) return refuse("kem-key-status-missing", status.detail);
  const store = storeOf<SenderHistoryState, SenderHistoryWrite>(history);
  if (store === null) return encodingRefusal("history is not a store with a transaction function");
  const clock = readValue(f.clock, "clock");
  if (!clock.ok) return encodingRefusal(clock.detail);
  if (typeof clock.value !== "function") return encodingRefusal("clock is not a function");

  // The caller's receipts: bounded, copied, and exactly one per listed receipt.
  const receiptsValue = readValue(f.receipts, "receipts");
  if (!receiptsValue.ok) return encodingRefusal(receiptsValue.detail);
  const list = readList(receiptsValue.value, "receipts", RECORD_RECEIPTS_MAX);
  if (!list.ok) return encodingRefusal(list.detail);
  const byHash = new Map<string, ReceiptCopy>();
  for (let i = 0; i < list.items.length; i += 1) {
    const copy = receiptCopy(list.items[i], `receipts[${i}]`);
    if (!copy.ok) return encodingRefusal(copy.detail);
    const hash = copy.receipt.receiptHash;
    if (!facts.facts.rows.has(hash)) return refuse("disclosure-receipt-set", `receipts[${i}] is for a receipt the record does not list`);
    if (byHash.has(hash)) return refuse("disclosure-receipt-set", `receipts[${i}] repeats a receipt`);
    byHash.set(hash, copy.receipt);
  }
  for (const hash of facts.facts.receiptHashes) {
    if (!byHash.has(hash)) return refuse("disclosure-receipt-set", `no receipt is given for listed receipt ${hash}`);
  }

  const clockFn = clock.value as () => unknown;
  const context: SealContext = Object.freeze({
    facts: facts.facts,
    disputeId: disputeId.value,
    openingHash: octetsOf(openingHash.value),
    recipientRetention,
    receiptPolicy: receiptPolicy.value,
    holder: holder.signer,
    holderPq,
    kemStatement: kemStatement.value,
    kemPins: kemPins.value,
    status: status.value,
    history: store,
    signer: signer.signer,
    pqSigner: pqSigner.signer,
    clock: () => clockFn() as number,
  });

  const sealed: HybridRecord[] = [];
  const verified: { statement: VerifiedKemStatement | null } = { statement: null };
  for (const hash of context.facts.receiptHashes) {
    const one = await sealOne(context, byHash.get(hash)!, verified);
    if (!one.ok) return one;
    sealed.push(one.object);
  }
  return { ok: true, sealed: Object.freeze(sealed) };
}

/** The caller's clock, read now; a clock that throws is refused by name. */
function readNow(context: SealContext): { ok: true; now: unknown } | SealedDisclosureRefusal {
  try {
    return { ok: true, now: context.clock() };
  } catch (err) {
    return encodingRefusal(`the clock failed: ${err instanceof Error ? err.message.slice(0, 80) : "not an Error"}`);
  }
}

/** Steps 1 to 6 for one receipt. */
async function sealOne(
  context: SealContext,
  receipt: ReceiptCopy,
  verified: { statement: VerifiedKemStatement | null },
): Promise<{ ok: true; object: HybridRecord } | SealedDisclosureRefusal> {
  const facts = context.facts;
  const where = `receipt ${receipt.receiptHash}`;
  const row = facts.rows.get(receipt.receiptHash)!;

  // 1. Present for the recipient. A receipt that names claim -71101 is not
  // presented as a classic Key Binding Token: without the holder ML-DSA-87
  // signer that half would be missing from the plaintext.
  let presentation: Uint8Array;
  let holderHalf: Uint8Array | undefined;
  if (context.holderPq === undefined) {
    if (issuedNamesHolderPq(receipt.issued)) {
      return refuse("pq-signature-missing", `${where}: claim -71101 names a holder ML-DSA-87 key and holderPq is absent`);
    }
    try {
      presentation = presentBlindedReceipt(receipt.issued, receipt.disclosures, context.holder, { aud: facts.recipient });
    } catch (err) {
      return encodingRefusal(`${where}: the issued receipt cannot be presented (${err instanceof Error ? err.message.slice(0, 80) : "not an Error"})`);
    }
  } else {
    try {
      const presented = presentHybridBlindedReceipt(receipt.issued, receipt.disclosures, context.holder, context.holderPq, {
        aud: facts.recipient,
      });
      presentation = octetsOf(presented.coseHex);
      holderHalf = octetsOf(presented.holderPqCoseHex);
    } catch (err) {
      const message = err instanceof Error ? err.message : "not an Error";
      if (message === "pq-unsupported-runtime") return refuse("pq-unsupported-runtime", `${where}: ${message}`);
      return encodingRefusal(`${where}: the issued receipt cannot be presented (${message.slice(0, 80)})`);
    }
  }

  // 2. Verify the presentation and check its claim scope, once.
  const evidence =
    receipt.pqCoseHex === undefined
      ? { hybrid: 1, receipt: { coseHex: toHex(presentation) } }
      : { hybrid: 1, receipt: { coseHex: toHex(presentation) }, pqCoseHex: receipt.pqCoseHex };
  const scope = checkClaimScope(evidence, context.receiptPolicy as HybridPolicy, facts.recipient, row);
  if (!scope.ok) return scopeRefusal(scope, where);

  // 3. The verified receipt hash: listed by the record, and the row's.
  const receiptHash = scope.verified.receiptHash;
  if (!facts.rows.has(receiptHash) || receiptHash !== row.receiptHash) {
    return refuse("disclosure-receipt-set", `${where}: the verified receipt is not the listed receipt the row is for`);
  }

  // With the holder ML-DSA-87 half, the check the opener runs, before the
  // seal transaction: a receipt that names no claim -71101, or a holder key
  // that is not the one claim -71101 names, is refused here with the code the
  // opener would give, not sealed into an object that cannot be opened.
  if (holderHalf !== undefined) {
    const holderEvidence = {
      hybrid: 1,
      receipt: { encoding: "cose", coseHex: toHex(presentation), holderPqCoseHex: toHex(holderHalf) },
      pqCoseHex: receipt.pqCoseHex,
    };
    const holderCheck = verifyHybridHolderPresentation(holderEvidence, context.receiptPolicy as HybridPolicy, facts.recipient);
    if (!holderCheck.ok) return { ok: false, code: holderCheck.code, detail: `${where}: ${holderCheck.detail}` };
  }

  // 4. The recipient's KEM key statement under this record and this opening, then the seal transaction.
  if (verified.statement === null) {
    const now = readNow(context);
    if (!now.ok) return now;
    const base = {
      pins: context.kemPins,
      recipient: facts.recipient,
      disputeId: context.disputeId,
      openingHash: context.openingHash,
      recordRetentionUntilMs: facts.retentionUntilMs,
      now: now.now,
    };
    // No recipient retention statement: the field stays absent, and the check names it.
    const options =
      context.recipientRetention.kind === "value" ? { ...base, recipientRetentionUntilMs: context.recipientRetention.value } : base;
    const checked = checkKemStatement(context.kemStatement, options as KemStatementCheckOptions);
    if (!checked.ok) return checked;
    verified.statement = checked.statement;
  }
  const statement = verified.statement;
  // The clock itself, not a reading of it: commitSeal calls it inside its transaction, once.
  const committed = await commitSeal(context.history, { statement, status: context.status as AcceptedKemKeyStatus, now: context.clock });
  if (!committed.ok) return committed;

  // 5. The padded plaintext, sealed to the statement's KEM key.
  const pqHalf = receipt.pqCoseHex === undefined ? new Uint8Array(0) : octetsOf(receipt.pqCoseHex);
  const presented: { presentation: Uint8Array; pqHalf: Uint8Array; holderPqHalf?: Uint8Array } = { presentation, pqHalf };
  if (holderHalf !== undefined) {
    Object.defineProperty(presented, "holderPqHalf", { value: holderHalf, enumerable: true, writable: true, configurable: true });
  }
  const plaintext = encodeSealedPlaintext(presented);
  if (!plaintext.ok) return plaintext;
  const encrypted = await sealEncrypt0({
    plaintext: plaintext.plaintext,
    recipientPublicKey: statement.kemPublicKey,
    kid: facts.recipient,
    kemStatementHash: statement.kemStatementHash,
    receiptHash: octetsOf(receiptHash),
    externalAad: facts.recordHash,
  });
  if (!encrypted.ok) return encrypted;

  // 6. Signed by the record's key pair, both halves.
  const signed = signHybrid(encrypted.encrypt0, context.signer, context.pqSigner, CTY_SEALED_DISCLOSURE);
  if (!signed.ok) {
    return refuse(signed.runtime ? "pq-unsupported-runtime" : "disclosure-envelope-unsigned", `${where}: ${signed.detail}`);
  }
  return { ok: true, object: signed.record };
}
