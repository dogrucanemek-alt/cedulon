/**
 * Open the sealed objects presented for one disclosure record (decision note,
 * section 10). Every object goes through the first stage before any object's
 * values are compared:
 *
 *  1. the outer hybrid COSE_Sign1 (`verifyHybridEnvelopeWithPair`); the pair
 *     that verified it must be the record's pair, both halves
 *     (`disclosure-envelope-unsigned`; the ML-DSA half removed is
 *     `pq-signature-missing`). The claims callback only keeps a copy of the
 *     payload: no COSE_Encrypt0 check runs before the signature has verified;
 *  2. the COSE_Encrypt0 parsed from that verified payload (`parseEncrypt0`):
 *     outer encoding, an absent or malformed `kid`, `kemStatementHash`,
 *     `receiptHash` or `ek`, any other header fault, then `alg`.
 *
 * Then, per object in the order presented, the values: `kid` against the
 * record's `recipient`, `kemStatementHash` against the recipient's statement
 * hash, then the protected `receiptHash`, which must be listed by the record
 * and named by no other presented object (`disclosure-receipt-set`). That
 * protected `receiptHash` is then passed to `openEncrypt0` as the expected
 * value, so part 1's order of checks and refusals holds as it is. Then HPKE
 * opens, the plaintext is decoded (`decodeSealedPlaintext`), the presentation
 * is verified and its claim scope checked for `aud` = `recipient` against the
 * row of the protected `receiptHash` (`checkClaimScope`), and the verified
 * receipt hash must be the protected one (`disclosure-receipt-set`). When the
 * plaintext carries a holder half, or the issued payload names claim -71101,
 * that half is verified (`verifyHybridHolderPresentation`). The opened
 * receipt includes the presentation.
 *
 * Last, across the objects: every listed receipt has its object. With at
 * least one object, one per listed receipt and none for a receipt the record
 * does not list, the record is accepted. Which object is matched to which
 * receipt depends only on the protected `receiptHash`, so the order the
 * objects are presented in does not change whether the record is accepted or
 * what is returned. When more than one object is refused, the refusal
 * returned is that of the first refused object in the order presented, at the
 * earliest stage.
 */
import type { KeyObject } from "node:crypto";
import { verifyHybridEnvelopeWithPair, type HybridPolicy } from "@cedulon/cose";
import { verifyHybridHolderPresentation, type HybridBlindedClaim, type HybridBlindedPresentation } from "@cedulon/receipts";

import { checkClaimScope } from "./claim-scope.ts";
import { openEncrypt0, parseEncrypt0, type ParsedEncrypt0 } from "./encrypt0.ts";
import { toHex } from "./hybrid.ts";
import { copyView, isHashText, readList, readOptions, readValue, readView, sameOctets } from "./input.ts";
import { decodeSealedPlaintext, presentationNamesHolderPq } from "./plaintext.ts";
import { refuse } from "./refusal.ts";
import {
  RECORD_RECEIPTS_MAX,
  isRecordPair,
  octetsOf,
  readRecordFacts,
  scopeRefusal,
  type DisclosureRecordFacts,
  type RecordFacts,
  type SealedDisclosureRefusal,
} from "./seal.ts";
import { CTY_SEALED_DISCLOSURE } from "./suite.ts";

export type OpenSealedDisclosureInput = {
  /** What the caller's verification of the disclosure record established. */
  record: DisclosureRecordFacts;
  /** The hybrid policy the record verified under; it verifies each object's envelope. */
  recordPolicy: HybridPolicy;
  /** The hybrid policy that pins the receipts' issuer: it verifies each presentation. */
  receiptPolicy: HybridPolicy;
  /** The hash of the recipient's own KEM key statement (SHA-256 of its classic COSE_Sign1 octets), lowercase hex. */
  kemStatementHash: string;
  /** The recipient's 32-octet MLKEM1024-P384 private key. */
  recipientPrivateKey: Uint8Array;
  /** The sealed objects presented for the record, 1 to 256, in any order. */
  sealed: readonly unknown[];
};

export type OpenedReceipt = {
  readonly receiptHash: string;
  /** The verified claims of the receipt's presentation, clear and disclosed. */
  readonly claims: readonly HybridBlindedClaim[];
  /**
   * The presentation that was opened, in the shape `auditHybrid` reads with
   * `holder: true`. `holderPqCoseHex` is present when the plaintext carried
   * the holder's ML-DSA-87 half.
   */
  readonly presentation: HybridBlindedPresentation;
};

/** On success, one entry per listed receipt, in the order of the record's `receiptHashes`. */
export type OpenSealedDisclosureResult = { ok: true; receipts: readonly OpenedReceipt[] } | SealedDisclosureRefusal;

const INPUT_FIELDS = ["record", "recordPolicy", "receiptPolicy", "kemStatementHash", "recipientPrivateKey", "sealed"] as const;

/** One object after the first stage: its verified payload and what the parser read from it. */
type Verified = { readonly ok: true; readonly index: number; readonly payload: Uint8Array; readonly parsed: ParsedEncrypt0; readonly receiptHash: string };

type OpenContext = {
  readonly facts: RecordFacts;
  readonly receiptPolicy: HybridPolicy;
  readonly statementHash: Uint8Array;
  readonly privateKey: Uint8Array;
  /** How many presented objects name each protected `receiptHash`. */
  readonly named: ReadonlyMap<string, number>;
};

function at(index: number, refusal: { code: string; detail: string }): SealedDisclosureRefusal {
  return { ok: false, code: refusal.code, detail: `sealed[${index}]: ${refusal.detail}` };
}

function derOf(key: KeyObject): Uint8Array | null {
  try {
    return new Uint8Array(key.export({ type: "spki", format: "der" }));
  } catch {
    return null;
  }
}

/** The first stage of one object: the envelope by the record's pair, then the COSE_Encrypt0 parsed from the verified payload. */
function verifyObject(object: unknown, index: number, facts: RecordFacts, policy: HybridPolicy): Verified | SealedDisclosureRefusal {
  const kept: { payload: Uint8Array | null } = { payload: null };
  const envelope = verifyHybridEnvelopeWithPair(object, policy, "receipt", CTY_SEALED_DISCLOSURE, (payload) => {
    // A copy only. The payload is read after both signatures have verified.
    kept.payload = new Uint8Array(payload);
    return null;
  });
  if (!envelope.ok) {
    const code = envelope.code === "pq-signature-missing" || envelope.code === "pq-unsupported-runtime" ? envelope.code : "disclosure-envelope-unsigned";
    return at(index, { code, detail: `the envelope does not verify (${envelope.code}: ${envelope.detail})` });
  }
  const ed = derOf(envelope.pair.edKey);
  const pq = derOf(envelope.pair.pqKey);
  if (ed === null || pq === null || !isRecordPair(facts, ed, pq)) {
    return at(index, refuse("disclosure-envelope-unsigned", "the envelope is signed by a pair other than the record's (both halves compared)"));
  }
  const payload = kept.payload;
  if (payload === null) return at(index, refuse("disclosure-envelope-unsigned", "the envelope has no verified payload"));
  const parsed = parseEncrypt0(payload);
  if (!parsed.ok) return at(index, parsed);
  return { ok: true, index, payload, parsed, receiptHash: toHex(parsed.receiptHash) };
}

/**
 * Open the sealed objects of one disclosure record. The input is read and
 * copied first, and every presented object is verified and parsed, all before
 * the first `await`; a presented object is not read again.
 */
export async function openSealedDisclosure(input: OpenSealedDisclosureInput): Promise<OpenSealedDisclosureResult> {
  const read = readOptions(input, INPUT_FIELDS, "openSealedDisclosure input");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const f = read.fields;
  const recordValue = readValue(f.record, "record");
  if (!recordValue.ok) return refuse("disclosure-encoding", recordValue.detail);
  const facts = readRecordFacts(recordValue.value, false);
  if (!facts.ok) return refuse("disclosure-encoding", facts.detail);
  const recordPolicy = readValue(f.recordPolicy, "recordPolicy");
  if (!recordPolicy.ok) return refuse("disclosure-encoding", recordPolicy.detail);
  const receiptPolicy = readValue(f.receiptPolicy, "receiptPolicy");
  if (!receiptPolicy.ok) return refuse("disclosure-encoding", receiptPolicy.detail);
  const statementHash = readValue(f.kemStatementHash, "kemStatementHash");
  if (!statementHash.ok) return refuse("disclosure-statement-hash", statementHash.detail);
  if (!isHashText(statementHash.value)) return refuse("disclosure-statement-hash", "kemStatementHash is not a SHA-256 hash in lowercase hex");
  const keyRead = readView(f.recipientPrivateKey, "recipientPrivateKey");
  if (!keyRead.ok) return refuse("disclosure-open-failed", keyRead.detail);
  const privateKey = copyView(keyRead.view);
  if (privateKey === null) return refuse("disclosure-open-failed", "recipientPrivateKey cannot be read (detached buffer)");
  const sealedValue = readValue(f.sealed, "sealed");
  if (!sealedValue.ok) return refuse("disclosure-encoding", sealedValue.detail);
  const list = readList(sealedValue.value, "sealed", RECORD_RECEIPTS_MAX);
  if (!list.ok) return refuse("disclosure-encoding", list.detail);
  if (list.items.length === 0) return refuse("disclosure-receipt-set", "no sealed object is presented; a record needs one per listed receipt");

  // The first stage for every object, before any value is compared.
  const objects: Verified[] = [];
  for (let i = 0; i < list.items.length; i += 1) {
    const one = verifyObject(list.items[i], i, facts.facts, recordPolicy.value as HybridPolicy);
    if (!one.ok) return one;
    objects.push(one);
  }
  const named = new Map<string, number>();
  for (const object of objects) named.set(object.receiptHash, (named.get(object.receiptHash) ?? 0) + 1);
  const context: OpenContext = Object.freeze({
    facts: facts.facts,
    receiptPolicy: receiptPolicy.value as HybridPolicy,
    statementHash: octetsOf(statementHash.value),
    privateKey,
    named,
  });

  const opened = new Map<string, OpenedReceipt>();
  for (const object of objects) {
    const one = await openObject(context, object);
    if (!one.ok) return one;
    opened.set(object.receiptHash, one.receipt);
  }
  const receipts: OpenedReceipt[] = [];
  for (const hash of context.facts.receiptHashes) {
    const one = opened.get(hash);
    if (one === undefined) return refuse("disclosure-receipt-set", `no sealed object is presented for listed receipt ${hash}`);
    receipts.push(one);
  }
  return { ok: true, receipts: Object.freeze(receipts) };
}

/** The values of one object, then opening, the plaintext and the presentation inside. */
async function openObject(context: OpenContext, object: Verified): Promise<{ ok: true; receipt: OpenedReceipt } | SealedDisclosureRefusal> {
  const facts = context.facts;
  const parsed = object.parsed;
  const index = object.index;
  // The values, in the order openEncrypt0 compares them: kid, kemStatementHash, receiptHash.
  if (!sameOctets(parsed.kid, facts.recipientOctets)) return at(index, refuse("disclosure-kid", "kid is not the record's recipient"));
  if (!sameOctets(parsed.kemStatementHash, context.statementHash)) {
    return at(index, refuse("disclosure-statement-hash", "kemStatementHash is not the hash of the recipient's KEM key statement"));
  }
  const row = facts.rows.get(object.receiptHash);
  if (row === undefined) return at(index, refuse("disclosure-receipt-set", `receiptHash ${object.receiptHash} is not a receipt the record lists`));
  const count = context.named.get(object.receiptHash)!;
  if (count !== 1) {
    return at(index, refuse("disclosure-receipt-set", `receiptHash ${object.receiptHash} is named by ${count} presented objects; one object per receipt`));
  }

  const opened = await openEncrypt0(object.payload, {
    recipientPrivateKey: context.privateKey,
    kid: facts.recipient,
    kemStatementHash: context.statementHash,
    receiptHash: parsed.receiptHash,
    externalAad: facts.recordHash,
  });
  if (!opened.ok) return at(index, opened);
  const decoded = decodeSealedPlaintext(opened.plaintext);
  if (!decoded.ok) return at(index, decoded);

  const evidence = { hybrid: 1, receipt: { coseHex: toHex(decoded.presentation) }, pqCoseHex: toHex(decoded.pqHalf) };
  const scope = checkClaimScope(evidence, context.receiptPolicy, facts.recipient, row);
  if (!scope.ok) return scopeRefusal(scope, `sealed[${index}]`);
  if (scope.verified.receiptHash !== object.receiptHash) {
    return at(index, refuse("disclosure-receipt-set", "the presentation inside is for another receipt than the protected receiptHash names"));
  }
  const holderHalf = ownHalf(decoded);
  if (holderHalf !== undefined || presentationNamesHolderPq(decoded.presentation)) {
    const holder = verifyOpenedHolder(decoded.presentation, decoded.pqHalf, holderHalf, context.receiptPolicy, facts.recipient);
    if (!holder.ok) return at(index, holder);
  }
  return { ok: true, receipt: openedReceipt(object.receiptHash, scope.verified.claims, decoded.presentation, decoded.pqHalf, holderHalf) };
}

/** The decoder's own holder half. A getter on the prototype is not one. */
function ownHalf(decoded: object): Uint8Array | undefined {
  if (!Object.hasOwn(decoded, "holderPqHalf")) return undefined;
  const desc = Object.getOwnPropertyDescriptor(decoded, "holderPqHalf");
  if (desc === undefined || !Object.hasOwn(desc, "value") || !(desc.value instanceof Uint8Array)) return undefined;
  return desc.value;
}

function own(target: object, name: string, value: unknown): void {
  Object.defineProperty(target, name, { value, enumerable: true, writable: false, configurable: false });
}

/** The holder half under the key claim -71101 names. The codes are that verifier's. */
function verifyOpenedHolder(
  presentation: Uint8Array,
  pqHalf: Uint8Array,
  holderHalf: Uint8Array | undefined,
  policy: HybridPolicy,
  aud: string,
): { ok: true } | { ok: false; code: string; detail: string } {
  const receipt = Object.create(null) as Record<string, unknown>;
  own(receipt, "encoding", "cose");
  own(receipt, "coseHex", toHex(presentation));
  if (holderHalf !== undefined) own(receipt, "holderPqCoseHex", toHex(holderHalf));
  const evidence = Object.create(null);
  own(evidence, "hybrid", 1);
  own(evidence, "receipt", receipt);
  own(evidence, "pqCoseHex", toHex(pqHalf));
  const verified = verifyHybridHolderPresentation(evidence, policy, aud);
  if (verified.ok) return { ok: true };
  return { ok: false, code: verified.code, detail: verified.detail };
}

function openedReceipt(
  receiptHash: string,
  claims: readonly HybridBlindedClaim[],
  presentation: Uint8Array,
  pqHalf: Uint8Array,
  holderHalf: Uint8Array | undefined,
): OpenedReceipt {
  const inner = {};
  own(inner, "encoding", "cose");
  own(inner, "coseHex", toHex(presentation));
  if (holderHalf !== undefined) own(inner, "holderPqCoseHex", toHex(holderHalf));
  Object.freeze(inner);
  const presented = {};
  own(presented, "hybrid", 1);
  own(presented, "receipt", inner);
  own(presented, "pqCoseHex", toHex(pqHalf));
  Object.freeze(presented);
  const receipt = {} as OpenedReceipt;
  own(receipt, "receiptHash", receiptHash);
  own(receipt, "claims", claims);
  own(receipt, "presentation", presented);
  return Object.freeze(receipt);
}
