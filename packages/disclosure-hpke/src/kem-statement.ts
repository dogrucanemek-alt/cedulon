/**
 * KEM key statement (decision note, sections 4, 8 and 9): a hybrid COSE_Sign1,
 * content type `application/cedulon-kem-key`, whose payload is the
 * deterministic CBOR map
 *
 *   { -71021: thumbprint (tstr), -71022: kemSuite (uint), -71023: kemPublicKey (bstr 1665),
 *     -71024: disputeId (tstr), -71025: openingHash (bstr 32), -71026: notAfterMs (uint),
 *     -71027: destroyByMs (uint) }
 *
 * `kemStatementHash` is SHA-256 over the classic COSE_Sign1 octets, computed
 * only after both halves verify; `kemKeyHash` is SHA-256 over the 1665-octet
 * key. A verified statement is handed out as a frozen handle; the functions
 * that take one (status, proof of possession, seal) read the values kept when
 * verification consumed them, never the handle's fields.
 */
import { CBOR_MAX_STRING, cborMap, encodeCbor, mapGet, type HybridPin, type PqSigner, type Signer } from "@cedulon/cose";

import {
  isBytes,
  isUint,
  openHalf,
  preparePairs,
  readPayload,
  readRecord,
  sha256,
  signHybrid,
  verifyUnder,
  type HybridRecord,
  type PreparedPair,
  type SigningIdentity,
} from "./hybrid.ts";
import { readFixedBytes, readOptions, readText, readTime, readValue, sameOctets } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import {
  CTY_KEM_KEY,
  HASH_LENGTH,
  HPKE_KEM_MLKEM1024_P384,
  KEM_PUBLIC_KEY_LENGTH,
  LABEL_STATEMENT_DESTROY_BY_MS,
  LABEL_STATEMENT_DISPUTE_ID,
  LABEL_STATEMENT_KEM_PUBLIC_KEY,
  LABEL_STATEMENT_KEM_SUITE,
  LABEL_STATEMENT_NOT_AFTER_MS,
  LABEL_STATEMENT_OPENING_HASH,
  LABEL_STATEMENT_THUMBPRINT,
} from "./suite.ts";

export type KemStatementClaims = {
  /** The party's thumbprint, in the text form of the disclosure record's `recipient`. */
  thumbprint: string;
  /** 0x0051, MLKEM1024-P384. */
  kemSuite: number;
  /** The 1665-octet MLKEM1024-P384 public key. */
  kemPublicKey: Uint8Array;
  disputeId: string;
  /** The 32 octets the opening's lowercase hex `openingHash` encodes. */
  openingHash: Uint8Array;
  notAfterMs: number;
  /** The signed deadline by which the party destroys the private key and every copy of it. */
  destroyByMs: number;
};

export type KemStatementCheckOptions = {
  /** The pairs the caller pins independently for the party (1 to 32). */
  pins: readonly HybridPin[];
  /** The disclosure record's `recipient`. */
  recipient: string;
  /** The opening's `disputeId`. */
  disputeId: string;
  /** The opening's hash, 32 octets. */
  openingHash: Uint8Array;
  /** The disclosure record's `retentionUntilMs`. */
  recordRetentionUntilMs: number;
  /** The recipient retention statement's `retentionUntilMs`; absent when the sender holds none. */
  recipientRetentionUntilMs?: number;
  /** The caller's clock, milliseconds. */
  now: number;
};

/** A verified statement. The byte fields are copies. */
export type VerifiedKemStatement = {
  readonly thumbprint: string;
  readonly kemSuite: number;
  readonly kemPublicKey: Uint8Array;
  readonly disputeId: string;
  readonly openingHash: Uint8Array;
  readonly notAfterMs: number;
  readonly destroyByMs: number;
  readonly kemStatementHash: Uint8Array;
  readonly kemKeyHash: Uint8Array;
  /** The pinned pair whose single-pair policy verified the statement. */
  readonly signer: { readonly pin: HybridPin; readonly thumbprint: string; readonly identity: SigningIdentity };
};

export type SignKemStatementResult = { ok: true; statement: HybridRecord } | DisclosureRefusal;
export type CheckKemStatementResult = { ok: true; statement: VerifiedKemStatement } | DisclosureRefusal;

/** What verification established, kept where it consumed it. */
export type StatementCore = {
  readonly claims: Readonly<KemStatementClaims>;
  readonly kemStatementHash: Uint8Array;
  readonly kemKeyHash: Uint8Array;
  readonly pair: PreparedPair;
};

const CLAIM_FIELDS = ["thumbprint", "kemSuite", "kemPublicKey", "disputeId", "openingHash", "notAfterMs", "destroyByMs"] as const;
const CHECK_FIELDS = ["pins", "recipient", "disputeId", "openingHash", "recordRetentionUntilMs", "recipientRetentionUntilMs", "now"] as const;
const LABELS = [
  LABEL_STATEMENT_THUMBPRINT,
  LABEL_STATEMENT_KEM_SUITE,
  LABEL_STATEMENT_KEM_PUBLIC_KEY,
  LABEL_STATEMENT_DISPUTE_ID,
  LABEL_STATEMENT_OPENING_HASH,
  LABEL_STATEMENT_NOT_AFTER_MS,
  LABEL_STATEMENT_DESTROY_BY_MS,
] as const;

const CHECKED = new WeakMap<object, StatementCore>();

/** The core of a handle `checkKemStatement` returned; undefined for any other value. */
export function checkedStatement(handle: unknown): StatementCore | undefined {
  return handle !== null && typeof handle === "object" ? CHECKED.get(handle) : undefined;
}

function suiteText(value: unknown): string {
  return typeof value === "number" ? `0x${value.toString(16).padStart(4, "0")}` : typeof value;
}

/**
 * Sign a statement. The claims are read once as plain data and refused by
 * name when they are not a statement the verifier accepts; the signers are
 * the party's own.
 */
export function signKemStatement(claims: KemStatementClaims, signer: Signer, pqSigner: PqSigner): SignKemStatementResult {
  const read = readOptions(claims, CLAIM_FIELDS, "KEM key statement claims");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const f = read.fields;
  const thumbprint = readText(f.thumbprint, "thumbprint", CBOR_MAX_STRING);
  if (!thumbprint.ok) return refuse("disclosure-encoding", thumbprint.detail);
  const suite = readValue(f.kemSuite, "kemSuite");
  if (!suite.ok) return refuse("disclosure-encoding", suite.detail);
  if (suite.value !== HPKE_KEM_MLKEM1024_P384) return refuse("kem-key-length", `kemSuite is ${suiteText(suite.value)}; the only suite is 0x0051`);
  const key = readFixedBytes(f.kemPublicKey, "kemPublicKey", KEM_PUBLIC_KEY_LENGTH);
  if (!key.ok) return refuse("kem-key-length", key.detail);
  const disputeId = readText(f.disputeId, "disputeId", CBOR_MAX_STRING);
  if (!disputeId.ok) return refuse("disclosure-encoding", disputeId.detail);
  const openingHash = readFixedBytes(f.openingHash, "openingHash", HASH_LENGTH);
  if (!openingHash.ok) return refuse("disclosure-encoding", openingHash.detail);
  const notAfter = readTime(f.notAfterMs, "notAfterMs");
  if (!notAfter.ok) return refuse("disclosure-encoding", notAfter.detail);
  const destroyBy = readTime(f.destroyByMs, "destroyByMs");
  if (!destroyBy.ok) return refuse("disclosure-encoding", destroyBy.detail);
  const payload = new Uint8Array(
    encodeCbor(
      cborMap([
        [LABEL_STATEMENT_THUMBPRINT, thumbprint.value],
        [LABEL_STATEMENT_KEM_SUITE, HPKE_KEM_MLKEM1024_P384],
        [LABEL_STATEMENT_KEM_PUBLIC_KEY, key.value],
        [LABEL_STATEMENT_DISPUTE_ID, disputeId.value],
        [LABEL_STATEMENT_OPENING_HASH, openingHash.value],
        [LABEL_STATEMENT_NOT_AFTER_MS, notAfter.value],
        [LABEL_STATEMENT_DESTROY_BY_MS, destroyBy.value],
      ]),
    ),
  );
  if (payload.length > CBOR_MAX_STRING) {
    return refuse("disclosure-encoding", `the statement payload is ${payload.length} octets; the reader reads at most ${CBOR_MAX_STRING}`);
  }
  const signed = signHybrid(payload, signer, pqSigner, CTY_KEM_KEY);
  if (!signed.ok) return refuse(signed.runtime ? "pq-unsupported-runtime" : "kem-key-sign-failed", signed.detail);
  return { ok: true, statement: signed.record };
}

/**
 * The statement alone, under the given pairs: its transport, both halves under
 * one pinned pair, its payload, its suite, and the verifying key's thumbprint
 * against `statement.thumbprint`. The sender's check and the recipient's own
 * check both start here.
 */
export function verifyStatementCore(statement: unknown, pairs: readonly PreparedPair[]): { ok: true; core: StatementCore } | DisclosureRefusal {
  const record = readRecord(statement, "the KEM key statement");
  if (!record.ok) return refuse("disclosure-encoding", record.detail);
  if (record.pqCoseHex === undefined) return refuse("pq-signature-missing", "the KEM key statement has no ML-DSA-87 half (pqCoseHex absent or empty)");
  const classic = openHalf(record.coseHex, CTY_KEM_KEY, "the statement's classic half");
  if (!classic.ok) return refuse("disclosure-encoding", classic.detail);
  const pq = openHalf(record.pqCoseHex, CTY_KEM_KEY, "the statement's ML-DSA-87 half");
  if (!pq.ok) return refuse("disclosure-encoding", pq.detail);
  const verified = verifyUnder(record.coseHex, record.pqCoseHex, pairs, CTY_KEM_KEY);
  if (!verified.ok) {
    if (verified.runtime) return refuse("pq-unsupported-runtime", verified.detail);
    return refuse("kem-key-unpinned", `the statement verifies under none of the ${pairs.length} pinned pair(s): ${verified.detail}`);
  }
  // Every value below is read from the payload both halves signed.
  const payload = readPayload(classic.half.payload, LABELS, "KEM key statement");
  if (!payload.ok) return refuse("disclosure-encoding", payload.detail);
  const map = payload.map;
  const thumbprint = mapGet(map, LABEL_STATEMENT_THUMBPRINT);
  const kemSuite = mapGet(map, LABEL_STATEMENT_KEM_SUITE);
  const kemPublicKey = mapGet(map, LABEL_STATEMENT_KEM_PUBLIC_KEY);
  const disputeId = mapGet(map, LABEL_STATEMENT_DISPUTE_ID);
  const openingHash = mapGet(map, LABEL_STATEMENT_OPENING_HASH);
  const notAfterMs = mapGet(map, LABEL_STATEMENT_NOT_AFTER_MS);
  const destroyByMs = mapGet(map, LABEL_STATEMENT_DESTROY_BY_MS);
  if (typeof thumbprint !== "string") return refuse("disclosure-encoding", "thumbprint (-71021) is not a tstr");
  if (!isUint(kemSuite)) return refuse("disclosure-encoding", "kemSuite (-71022) is not a uint");
  if (!isBytes(kemPublicKey, KEM_PUBLIC_KEY_LENGTH)) {
    const what = kemPublicKey instanceof Uint8Array ? `${kemPublicKey.length} octets` : "not a bstr";
    return refuse("kem-key-length", `kemPublicKey (-71023) is ${what}, not ${KEM_PUBLIC_KEY_LENGTH} octets`);
  }
  if (typeof disputeId !== "string") return refuse("disclosure-encoding", "disputeId (-71024) is not a tstr");
  if (!isBytes(openingHash, HASH_LENGTH)) return refuse("disclosure-encoding", `openingHash (-71025) is not a ${HASH_LENGTH}-octet bstr`);
  if (!isUint(notAfterMs)) return refuse("disclosure-encoding", "notAfterMs (-71026) is not a uint");
  if (!isUint(destroyByMs)) return refuse("disclosure-encoding", "destroyByMs (-71027) is not a uint");
  if (kemSuite !== HPKE_KEM_MLKEM1024_P384) return refuse("kem-key-length", `kemSuite is ${suiteText(kemSuite)}; the only suite is 0x0051 (MLKEM1024-P384)`);
  if (verified.pair.thumbprint !== thumbprint) {
    return refuse("disclosure-thumbprint", "the statement's thumbprint is not the thumbprint of the key that verified it");
  }
  const claims = Object.freeze({ thumbprint, kemSuite, kemPublicKey, disputeId, openingHash, notAfterMs, destroyByMs });
  return {
    ok: true,
    core: Object.freeze({ claims, kemStatementHash: sha256(classic.half.bytes), kemKeyHash: sha256(kemPublicKey), pair: verified.pair }),
  };
}

function handleOf(core: StatementCore, checked: boolean): VerifiedKemStatement {
  const c = core.claims;
  const handle: VerifiedKemStatement = Object.freeze({
    thumbprint: c.thumbprint,
    kemSuite: c.kemSuite,
    kemPublicKey: c.kemPublicKey.slice(),
    disputeId: c.disputeId,
    openingHash: c.openingHash.slice(),
    notAfterMs: c.notAfterMs,
    destroyByMs: c.destroyByMs,
    kemStatementHash: core.kemStatementHash.slice(),
    kemKeyHash: core.kemKeyHash.slice(),
    signer: Object.freeze({ pin: core.pair.pin, thumbprint: core.pair.thumbprint, identity: core.pair.identity }),
  });
  if (checked) CHECKED.set(handle, core);
  return handle;
}

/**
 * Verify a statement under the given pinned pairs, without the sender's
 * preconditions: transport, both halves under one pinned pair, payload, suite,
 * and the verifying key's thumbprint against `statement.thumbprint`. The
 * result describes the statement; only a `checkKemStatement` result can be
 * sealed to.
 */
export function verifyKemStatement(statement: unknown, pins: readonly HybridPin[]): CheckKemStatementResult {
  const pairs = preparePairs(pins, "pins");
  if (!pairs.ok) return refuse(pairs.runtime ? "pq-unsupported-runtime" : "kem-key-unpinned", pairs.detail);
  const verified = verifyStatementCore(statement, pairs.pairs);
  if (!verified.ok) return verified;
  return { ok: true, statement: handleOf(verified.core, false) };
}

/**
 * The sender's preconditions on a statement (decision note, section 4), in
 * this order: the options; the statement's transport and encoding; both
 * halves under one of the caller's pinned pairs (`kem-key-unpinned`); the
 * payload's shape and the key (`kem-key-length`); the suite; the thumbprint
 * chain (`disclosure-thumbprint`); `notAfterMs` (`kem-key-expired`); the
 * dispute (`kem-key-dispute`); then the destruction deadline: not passed
 * (`kem-key-destroy-passed`), a recipient retention statement held
 * (`disclosure-retention-unstated`), not later than either retention
 * (`kem-key-destroy-late`). The key is expired when now > `notAfterMs`; a
 * seal needs now < `destroyByMs` <= min(both `retentionUntilMs`).
 */
export function checkKemStatement(statement: unknown, options: KemStatementCheckOptions): CheckKemStatementResult {
  const read = readOptions(options, CHECK_FIELDS, "checkKemStatement options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const f = read.fields;
  const pinsValue = readValue(f.pins, "pins");
  if (!pinsValue.ok) return refuse("kem-key-unpinned", pinsValue.detail);
  const pairs = preparePairs(pinsValue.value, "pins");
  if (!pairs.ok) return refuse(pairs.runtime ? "pq-unsupported-runtime" : "kem-key-unpinned", pairs.detail);
  const recipient = readText(f.recipient, "recipient", CBOR_MAX_STRING);
  if (!recipient.ok) return refuse("disclosure-thumbprint", recipient.detail);
  const disputeId = readText(f.disputeId, "disputeId", CBOR_MAX_STRING);
  if (!disputeId.ok) return refuse("kem-key-dispute", disputeId.detail);
  const openingHash = readFixedBytes(f.openingHash, "openingHash", HASH_LENGTH);
  if (!openingHash.ok) return refuse("kem-key-dispute", openingHash.detail);
  const recordRetention = readTime(f.recordRetentionUntilMs, "recordRetentionUntilMs");
  if (!recordRetention.ok) return refuse("disclosure-encoding", recordRetention.detail);
  let recipientRetention: number | undefined;
  if (f.recipientRetentionUntilMs.kind !== "absent") {
    const value = readValue(f.recipientRetentionUntilMs, "recipientRetentionUntilMs");
    if (!value.ok) return refuse("disclosure-encoding", value.detail);
    if (value.value !== undefined) {
      const time = readTime(f.recipientRetentionUntilMs, "recipientRetentionUntilMs");
      if (!time.ok) return refuse("disclosure-encoding", time.detail);
      recipientRetention = time.value;
    }
  }
  const now = readTime(f.now, "now");
  if (!now.ok) return refuse("disclosure-encoding", now.detail);

  const verified = verifyStatementCore(statement, pairs.pairs);
  if (!verified.ok) return verified;
  const c = verified.core.claims;
  if (c.thumbprint !== recipient.value) return refuse("disclosure-thumbprint", "the statement's thumbprint is not the record's recipient");
  if (now.value > c.notAfterMs) return refuse("kem-key-expired", `notAfterMs ${c.notAfterMs} has passed (now ${now.value})`);
  if (c.disputeId !== disputeId.value) return refuse("kem-key-dispute", "the statement names another disputeId");
  if (!sameOctets(c.openingHash, openingHash.value)) return refuse("kem-key-dispute", "the statement names another opening of the dispute");
  if (now.value >= c.destroyByMs) return refuse("kem-key-destroy-passed", `destroyByMs ${c.destroyByMs} is not after now (${now.value})`);
  if (recipientRetention === undefined) {
    return refuse("disclosure-retention-unstated", "the sender holds no recipient retention statement for the record; sealing is refused");
  }
  if (c.destroyByMs > recordRetention.value) {
    return refuse("kem-key-destroy-late", `destroyByMs ${c.destroyByMs} is later than the record's retentionUntilMs ${recordRetention.value}`);
  }
  if (c.destroyByMs > recipientRetention) {
    return refuse(
      "kem-key-destroy-late",
      `destroyByMs ${c.destroyByMs} is later than the recipient retention statement's retentionUntilMs ${recipientRetention}`,
    );
  }
  return { ok: true, statement: handleOf(verified.core, true) };
}
