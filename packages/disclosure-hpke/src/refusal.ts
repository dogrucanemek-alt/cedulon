/**
 * A refusal is a value, never an exception: `{ ok: false, code, detail }`,
 * the shape `@cedulon/receipts` and `@cedulon/cose` return. The code is the
 * name a caller branches on; the detail says what was found and is for
 * people, not for parsing.
 */
export type DisclosureRefusalCode =
  /** Not the deterministic CBOR this profile writes, or not its shape. */
  | "disclosure-encoding"
  /** `kid` absent, malformed, or not the expected recipient. */
  | "disclosure-kid"
  /** `kemStatementHash` absent, malformed, or not the expected statement hash. */
  | "disclosure-statement-hash"
  /** `receiptHash` absent, malformed, or not the expected receipt. */
  | "disclosure-receipt-set"
  /** `ek` absent, not a bstr, or not 1665 octets. */
  | "disclosure-ek"
  /** Any other header fault: a label outside the allowed set, in the wrong bucket, or of the wrong type (a label repeated in one map is `disclosure-encoding`). */
  | "disclosure-header"
  /** `alg` other than -65601. */
  | "disclosure-alg"
  /** HPKE open failed: wrong external AAD, another recipient's private key, a changed ciphertext. */
  | "disclosure-open-failed"
  /** A padded plaintext over 14336 octets, or a sealed object with an octet length beyond the `@cedulon/cose` reader bounds. */
  | "disclosure-too-large"
  /** A pad that is not the smallest one, not all zero, a total that is not a multiple of 1024, a missing or extra key. */
  | "disclosure-padding"
  /** The ML-DSA-87 half of the presentation, or of a statement, status or answer, is missing or empty. */
  | "pq-signature-missing"
  /** A recipient public key that is not a 1665-octet MLKEM1024-P384 key, or a statement whose `kemSuite` is not 0x0051. */
  | "kem-key-length"
  /** This runtime's Web Crypto does not have the suite's algorithms. */
  | "pq-unsupported-runtime"
  /** The KEM key statement does not verify under any pair the caller pinned independently for the party. */
  | "kem-key-unpinned"
  /** The thumbprint of the verifying key, `statement.thumbprint` and the record's `recipient` are not all equal. */
  | "disclosure-thumbprint"
  /** The statement's `notAfterMs` has passed: now > `notAfterMs`. */
  | "kem-key-expired"
  /** The statement names another `disputeId` or another opening. */
  | "kem-key-dispute"
  /** The statement's `destroyByMs` is not after now. */
  | "kem-key-destroy-passed"
  /** The statement's `destroyByMs` is later than a retention it must not outlive. */
  | "kem-key-destroy-late"
  /** The sender holds no recipient retention statement for the record. */
  | "disclosure-retention-unstated"
  /** No KEM key status for this key and pair: none presented, or one for another KEM key. */
  | "kem-key-status-missing"
  /** A status older than the window: `checkedAtMs` < now - maximum age. */
  | "kem-key-status-stale"
  /** A status from the future: `checkedAtMs` > now + skew. */
  | "kem-key-status-future"
  /** The KEM key is revoked, by a status presented now or by a revocation the history has seen. */
  | "kem-key-revoked"
  /** A status that does not verify under the pair that verified the statement. */
  | "kem-key-status-unsigned"
  /** A proof-of-possession answer whose MAC or bound hashes do not verify, or no proof of possession for this key and pair. */
  | "kem-key-pop-failed"
  /** A proof-of-possession answer that does not verify under the statement's pair. */
  | "kem-key-pop-unsigned"
  /** A challenge this sender never issued, already used, or expired. */
  | "kem-key-pop-replayed"
  /** A KEM key already bound to another (`disputeId`, `openingHash`). */
  | "kem-key-reused"
  /** A second, different statement or signing identity for an already seen KEM key. */
  | "kem-key-statement-conflict"
  /** A `disputeId` already sealed under another `openingHash`. */
  | "dispute-id-ambiguous"
  /** A signer failed while signing a statement, a status or an answer. A runtime without ML-DSA-87 stays `pq-unsupported-runtime`. */
  | "kem-key-sign-failed"
  /** A claim shown in the clear on a receipt that the record's row for that receipt does not authorize. */
  | "disclosure-clear-claim-unauthorized"
  /** A claim missing, extra or repeated against the record's authorized row for that receipt (counted as a list), a repeated disclosure included. */
  | "disclosure-claim-set"
  /** The outer hybrid COSE_Sign1 of a sealed object is missing, or signed by a key pair other than the one that verified the record (both halves compared). */
  | "disclosure-envelope-unsigned";

export type DisclosureRefusal = { ok: false; code: DisclosureRefusalCode; detail: string };

export function refuse(code: DisclosureRefusalCode, detail: string): DisclosureRefusal {
  return { ok: false, code, detail };
}
