/**
 * Proof of possession of a KEM key (decision note, sections 4 and 8): a
 * Cedulon-specific key confirmation after the pattern of NIST SP 800-227
 * Section 4.4 (it does not claim conformance to Section 4.4.1).
 *
 * The sender encapsulates afresh to the statement's key and sends `enc` with
 * 32 random octets, recorded unused with `expiresAt` = now + 300000 ms. The
 * recipient decapsulates, derives the confirmation key with HKDF-SHA384 (salt
 * empty, info "cedulon kem key confirmation", 48 octets) and answers with a
 * hybrid COSE_Sign1, content type `application/cedulon-kem-key-pop`, payload
 *
 *   { -71041: challenge (bstr 32), -71042: statementHash (bstr 32),
 *     -71043: openingHash (bstr 32), -71044: mac (bstr 48) }
 *
 * where `mac` is HMAC-SHA-384 under the confirmation key over the
 * deterministic CBOR array
 *
 *   ["cedulon kem key confirmation v1", senderThumbprint, recipientThumbprint, enc, challenge, statementHash, openingHash]
 *
 * Each side uses its confirmation key once and erases it: the recipient to
 * compute the answer's MAC, the sender, when it issues the challenge, to
 * compute the MAC a correct answer carries, which it keeps with the challenge
 * and compares in constant time.
 */
import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto";
import { types } from "node:util";
import { CBOR_MAX_STRING, cborMap, encodeCbor, mapGet, type HybridPin, type PqSigner, type Signer } from "@cedulon/cose";
import { KEM_MLKEM1024_P384, NotSupportedError, type KEM } from "hpke";

import {
  isBytes,
  openHalf,
  preparePair,
  readPayload,
  readRecord,
  sameIdentity,
  signHybrid,
  toHex,
  verifyUnder,
  type HybridRecord,
} from "./hybrid.ts";
import { readFixedBytes, readOptions, readText, readTime, readValue, sameOctets } from "./input.ts";
import { checkedStatement, verifyStatementCore, type VerifiedKemStatement } from "./kem-statement.ts";
import { answerStep, type RecipientHistoryState, type RecipientHistoryStore, type RecipientHistoryWrite } from "./recipient-history.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import type { SenderChallengeRecord, SenderHistoryState, SenderHistoryStore, SenderHistoryWrite } from "./sender-history.ts";
import { noWrites, storeOf, type HistoryStep } from "./store.ts";
import {
  CTY_KEM_KEY_POP,
  EK_LENGTH,
  HASH_LENGTH,
  KEM_PRIVATE_KEY_LENGTH,
  LABEL_POP_CHALLENGE,
  LABEL_POP_MAC,
  LABEL_POP_OPENING_HASH,
  LABEL_POP_STATEMENT_HASH,
  POP_CHALLENGE_LENGTH,
  POP_CHALLENGE_LIFETIME_MS,
  POP_CONFIRMATION_INFO,
  POP_MAC_CONTEXT,
  POP_MAC_LENGTH,
} from "./suite.ts";

/** What the sender sends the recipient. */
export type PopChallenge = { readonly enc: Uint8Array; readonly challenge: Uint8Array; readonly senderThumbprint: string };

export type IssuePopChallengeOptions = {
  /** A `checkKemStatement` result: the key to prove. */
  statement: VerifiedKemStatement;
  /** The sender's own thumbprint, the text form of the record's `recipient`. */
  senderThumbprint: string;
  /** The caller's clock, milliseconds. */
  now: number;
};

export type IssuePopChallengeResult = { ok: true; challenge: PopChallenge; expiresAt: number } | DisclosureRefusal;

export type AnswerPopChallengeOptions = {
  /** The recipient's own KEM key statement, as it was signed. */
  statement: unknown;
  /** The recipient's own pinned pair; the statement must verify under it and name its thumbprint. */
  pin: HybridPin;
  /** The recipient's 32-octet MLKEM1024-P384 private key. */
  kemPrivateKey: Uint8Array;
  signer: Signer;
  pqSigner: PqSigner;
};

export type AnswerPopChallengeResult = { ok: true; answer: HybridRecord } | DisclosureRefusal;

export type AcceptPopAnswerOptions = {
  /** The `checkKemStatement` result the sender is about to seal to. */
  statement: VerifiedKemStatement;
  /** The caller's clock, milliseconds. */
  now: number;
};

export type AcceptPopAnswerResult = { ok: true } | DisclosureRefusal;

const LABELS = [LABEL_POP_CHALLENGE, LABEL_POP_STATEMENT_HASH, LABEL_POP_OPENING_HASH, LABEL_POP_MAC] as const;
const EMPTY_SALT = new Uint8Array(0);
const INFO = new TextEncoder().encode(POP_CONFIRMATION_INFO);

let kem: Readonly<KEM> | undefined;

function errorName(err: unknown): string {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

function unsupported(err: unknown): DisclosureRefusal {
  return refuse("pq-unsupported-runtime", `this runtime (Node ${process.versions.node}) does not run MLKEM1024-P384: ${errorName(err)}`);
}

function kemOrRefusal(): { ok: true; kem: Readonly<KEM> } | DisclosureRefusal {
  try {
    kem ??= KEM_MLKEM1024_P384();
    return { ok: true, kem };
  } catch (err) {
    return unsupported(err);
  }
}

/** The MAC input of section 8, deterministic CBOR. */
export function popMacInput(
  senderThumbprint: string,
  recipientThumbprint: string,
  enc: Uint8Array,
  challenge: Uint8Array,
  statementHash: Uint8Array,
  openingHash: Uint8Array,
): Uint8Array {
  return new Uint8Array(encodeCbor([POP_MAC_CONTEXT, senderThumbprint, recipientThumbprint, enc, challenge, statementHash, openingHash]));
}

/** HMAC-SHA-384 under HKDF-SHA384(sharedSecret, salt empty, info, 48). The key and the secret are erased after this one use. */
function confirmationMac(sharedSecret: Uint8Array, input: Uint8Array): Uint8Array {
  const key = new Uint8Array(hkdfSync("sha384", sharedSecret, EMPTY_SALT, INFO, POP_MAC_LENGTH));
  try {
    return new Uint8Array(createHmac("sha384", key).update(input).digest());
  } finally {
    key.fill(0);
    sharedSecret.fill(0);
  }
}

/**
 * Issue a challenge for a checked statement: a fresh encapsulation to its key
 * and 32 random octets, recorded unused with `expiresAt` = now + 300000.
 */
export async function issuePopChallenge(history: SenderHistoryStore, options: IssuePopChallengeOptions): Promise<IssuePopChallengeResult> {
  const read = readOptions(options, ["statement", "senderThumbprint", "now"] as const, "issuePopChallenge options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const statementValue = readValue(read.fields.statement, "statement");
  if (!statementValue.ok) return refuse("disclosure-encoding", statementValue.detail);
  const core = checkedStatement(statementValue.value);
  if (core === undefined) return refuse("disclosure-encoding", "statement is not a result of checkKemStatement");
  const sender = readText(read.fields.senderThumbprint, "senderThumbprint", CBOR_MAX_STRING);
  if (!sender.ok) return refuse("disclosure-thumbprint", sender.detail);
  const now = readTime(read.fields.now, "now");
  if (!now.ok) return refuse("disclosure-encoding", now.detail);
  const store = storeOf<SenderHistoryState, SenderHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  const built = kemOrRefusal();
  if (!built.ok) return built;

  let encapsulated: { shared_secret: Uint8Array; enc: Uint8Array };
  try {
    const publicKey = await built.kem.DeserializePublicKey(core.claims.kemPublicKey);
    encapsulated = await built.kem.Encap(publicKey);
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("kem-key-length", `the statement's kemPublicKey is not an MLKEM1024-P384 public key: ${errorName(err)}`);
  }
  const enc = new Uint8Array(encapsulated.enc);
  const challenge = new Uint8Array(randomBytes(POP_CHALLENGE_LENGTH));
  const input = popMacInput(sender.value, core.claims.thumbprint, enc, challenge, core.kemStatementHash, core.claims.openingHash);
  const expectedMac = confirmationMac(encapsulated.shared_secret, input);
  const expiresAt = now.value + POP_CHALLENGE_LIFETIME_MS;
  const record: SenderChallengeRecord = Object.freeze({
    kemKeyHash: toHex(core.kemKeyHash),
    statementHash: toHex(core.kemStatementHash),
    openingHash: toHex(core.claims.openingHash),
    recipientThumbprint: core.claims.thumbprint,
    identity: core.pair.identity,
    senderThumbprint: sender.value,
    enc: toHex(enc),
    expectedMac,
    expiresAt,
    used: false,
  });
  const challengeHex = toHex(challenge);
  await store.transaction(() => ({
    writes: [
      { kind: "drop-expired" as const, now: now.value },
      { kind: "challenge" as const, challenge: challengeHex, record },
    ],
    result: null,
  }));
  expectedMac.fill(0);
  return { ok: true, challenge: Object.freeze({ enc, challenge, senderThumbprint: sender.value }), expiresAt };
}

/**
 * The signers taken before the first await: own `publicKeyPem` and `sign`
 * (and the PQ `alg`), so a later write to the caller's object is not what
 * signs. The functions are the ones read here.
 */
function pinSigners(signerValue: unknown, pqValue: unknown): { ok: true; signer: Signer; pqSigner: PqSigner } | DisclosureRefusal {
  const classic = pinClassic(signerValue);
  if (!classic.ok) return classic;
  const pq = pinPq(pqValue);
  if (!pq.ok) return pq;
  return { ok: true, signer: classic.signer, pqSigner: pq.pqSigner };
}

function ownData(value: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  if (desc === undefined || !Object.hasOwn(desc, "value")) return undefined;
  return desc.value;
}

function pinClassic(value: unknown): { ok: true; signer: Signer } | DisclosureRefusal {
  if (value === null || typeof value !== "object") return refuse("disclosure-encoding", "signer is not an object");
  if (types.isProxy(value)) return refuse("disclosure-encoding", "signer is a Proxy; plain data only");
  const publicKeyPem = ownData(value, "publicKeyPem");
  const sign = ownData(value, "sign");
  if (typeof publicKeyPem !== "string" || typeof sign !== "function") {
    return refuse("disclosure-encoding", "signer has no own publicKeyPem and sign");
  }
  const fn = sign as (payload: Uint8Array) => Uint8Array;
  const signer = Object.create(null) as Signer;
  Object.defineProperty(signer, "publicKeyPem", { value: publicKeyPem });
  Object.defineProperty(signer, "sign", { value: (payload: Uint8Array) => fn(payload) });
  return { ok: true, signer };
}

function pinPq(value: unknown): { ok: true; pqSigner: PqSigner } | DisclosureRefusal {
  if (value === null || typeof value !== "object") return refuse("disclosure-encoding", "pqSigner is not an object");
  if (types.isProxy(value)) return refuse("disclosure-encoding", "pqSigner is a Proxy; plain data only");
  const alg = ownData(value, "alg");
  const publicKeyPem = ownData(value, "publicKeyPem");
  const sign = ownData(value, "sign");
  if (alg !== -50 || typeof publicKeyPem !== "string" || typeof sign !== "function") {
    return refuse("disclosure-encoding", "pqSigner has no own alg, publicKeyPem and sign");
  }
  const fn = sign as (payload: Uint8Array) => Uint8Array;
  const pqSigner = Object.create(null) as PqSigner;
  Object.defineProperty(pqSigner, "alg", { value: -50 });
  Object.defineProperty(pqSigner, "publicKeyPem", { value: publicKeyPem });
  Object.defineProperty(pqSigner, "sign", { value: (payload: Uint8Array) => fn(payload) });
  return { ok: true, pqSigner };
}

/**
 * The recipient's answer, in this order: the options and the challenge, read
 * once as plain data; its own statement, verified under its own pair and
 * naming its own thumbprint; the signers, taken before the first await; its
 * history (`kem-key-revoked`, `kem-key-reused`, `kem-key-pop-failed` for a
 * key the store does not already hold); then it decapsulates, computes the
 * MAC and signs. The answer is returned only when it verifies under the
 * recipient's pair. A signer that throws is `kem-key-sign-failed`.
 */
export async function answerPopChallenge(
  history: RecipientHistoryStore,
  challenge: PopChallenge,
  options: AnswerPopChallengeOptions,
): Promise<AnswerPopChallengeResult> {
  const read = readOptions(options, ["statement", "pin", "kemPrivateKey", "signer", "pqSigner"] as const, "answerPopChallenge options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const f = read.fields;
  const statementValue = readValue(f.statement, "statement");
  if (!statementValue.ok) return refuse("disclosure-encoding", statementValue.detail);
  const pinValue = readValue(f.pin, "pin");
  if (!pinValue.ok) return refuse("kem-key-unpinned", pinValue.detail);
  const pair = preparePair(pinValue.value, "pin");
  if (!pair.ok) return refuse(pair.runtime ? "pq-unsupported-runtime" : "kem-key-unpinned", pair.detail);
  const privateKey = readFixedBytes(f.kemPrivateKey, "kemPrivateKey", KEM_PRIVATE_KEY_LENGTH);
  if (!privateKey.ok) return refuse("disclosure-encoding", privateKey.detail);
  const signer = readValue(f.signer, "signer");
  if (!signer.ok) return refuse("disclosure-encoding", signer.detail);
  const pqSigner = readValue(f.pqSigner, "pqSigner");
  if (!pqSigner.ok) return refuse("disclosure-encoding", pqSigner.detail);
  const pinned = pinSigners(signer.value, pqSigner.value);
  if (!pinned.ok) {
    privateKey.value.fill(0);
    return pinned;
  }
  const store = storeOf<RecipientHistoryState, RecipientHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  const asked = readOptions(challenge, ["enc", "challenge", "senderThumbprint"] as const, "the challenge");
  if (!asked.ok) return refuse("disclosure-encoding", asked.detail);
  const enc = readFixedBytes(asked.fields.enc, "enc", EK_LENGTH);
  if (!enc.ok) return refuse("disclosure-encoding", enc.detail);
  const nonce = readFixedBytes(asked.fields.challenge, "challenge", POP_CHALLENGE_LENGTH);
  if (!nonce.ok) return refuse("disclosure-encoding", nonce.detail);
  const sender = readText(asked.fields.senderThumbprint, "senderThumbprint", CBOR_MAX_STRING);
  if (!sender.ok) return refuse("disclosure-thumbprint", sender.detail);

  const own = verifyStatementCore(statementValue.value, [pair.pair]);
  if (!own.ok) return own;
  const core = own.core;
  const allowed = await store.transaction((state) =>
    answerStep(state, toHex(core.kemKeyHash), Object.freeze({ disputeId: core.claims.disputeId, openingHash: toHex(core.claims.openingHash) })),
  );
  if (!allowed.ok) {
    privateKey.value.fill(0);
    return allowed;
  }

  const built = kemOrRefusal();
  if (!built.ok) return built;
  let shared: Uint8Array;
  try {
    const secretKey = await built.kem.DeserializePrivateKey(privateKey.value, false);
    shared = new Uint8Array(await built.kem.Decap(enc.value, secretKey, undefined));
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("kem-key-pop-failed", `the recipient cannot decapsulate this challenge: ${errorName(err)}`);
  } finally {
    privateKey.value.fill(0);
  }
  const input = popMacInput(sender.value, core.claims.thumbprint, enc.value, nonce.value, core.kemStatementHash, core.claims.openingHash);
  const mac = confirmationMac(shared, input);
  const payload = new Uint8Array(
    encodeCbor(
      cborMap([
        [LABEL_POP_CHALLENGE, nonce.value],
        [LABEL_POP_STATEMENT_HASH, core.kemStatementHash],
        [LABEL_POP_OPENING_HASH, core.claims.openingHash],
        [LABEL_POP_MAC, mac],
      ]),
    ),
  );
  const signed = signHybrid(payload, pinned.signer, pinned.pqSigner, CTY_KEM_KEY_POP);
  if (!signed.ok) return refuse(signed.runtime ? "pq-unsupported-runtime" : "kem-key-sign-failed", signed.detail);
  const underPair = verifyUnder(signed.record.receipt.coseHex, signed.record.pqCoseHex, [pair.pair], CTY_KEM_KEY_POP);
  if (!underPair.ok) {
    if (underPair.runtime) return refuse("pq-unsupported-runtime", underPair.detail);
    return refuse("kem-key-pop-unsigned", `the answer does not verify under the recipient's pair: ${underPair.detail}`);
  }
  return { ok: true, answer: signed.record };
}

/** The challenge checked unused and unexpired and consumed, with the passed proof recorded, in one step. */
export function consumeStep(
  state: SenderHistoryState,
  challenge: string,
  now: number,
  kemKeyHash: string,
  identity: SenderChallengeRecord["identity"],
): HistoryStep<SenderHistoryWrite, AcceptPopAnswerResult> {
  const current = state.challenge(challenge);
  if (current === undefined) return noWrites(refuse("kem-key-pop-replayed", "this sender holds no record of this challenge"));
  current.expectedMac.fill(0);
  if (current.used) return noWrites(refuse("kem-key-pop-replayed", "this challenge has already been answered"));
  if (!(now < current.expiresAt)) return noWrites(refuse("kem-key-pop-replayed", `this challenge expired at ${current.expiresAt} (now ${now})`));
  return {
    writes: [
      { kind: "challenge-used", challenge },
      { kind: "pop", kemKeyHash, identity },
    ],
    result: { ok: true },
  };
}

/**
 * Accept an answer, in this order: the options; the answer's transport, its
 * classic half and payload (`disclosure-encoding`); a challenge this sender
 * never issued has no record here and is `kem-key-pop-replayed` before the
 * signature and the MAC; the ML-DSA-87 half (`pq-signature-missing`); both
 * halves under the statement's pair and no other (`kem-key-pop-unsigned`);
 * the thumbprints: the verifying key's, the statement's and the one the MAC
 * input carried (`disclosure-thumbprint`); the challenge was issued to that
 * same pair, both keys (`kem-key-pop-unsigned`); the answer's
 * `statementHash` and `openingHash` and the MAC (`kem-key-pop-failed`); then
 * the challenge is checked unused and unexpired and consumed in one
 * transaction (`kem-key-pop-replayed`), which records that the proof passed
 * for this key under this pair. A failed signature or MAC consumes nothing.
 * Refusing an answer for an expired challenge runs a separate transaction
 * that zero-fills and drops every expired expected MAC.
 */
export async function acceptPopAnswer(history: SenderHistoryStore, answer: unknown, options: AcceptPopAnswerOptions): Promise<AcceptPopAnswerResult> {
  const read = readOptions(options, ["statement", "now"] as const, "acceptPopAnswer options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const statementValue = readValue(read.fields.statement, "statement");
  if (!statementValue.ok) return refuse("disclosure-encoding", statementValue.detail);
  const core = checkedStatement(statementValue.value);
  if (core === undefined) return refuse("disclosure-encoding", "statement is not a result of checkKemStatement");
  const now = readTime(read.fields.now, "now");
  if (!now.ok) return refuse("disclosure-encoding", now.detail);
  const store = storeOf<SenderHistoryState, SenderHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  const record = readRecord(answer, "the proof-of-possession answer");
  if (!record.ok) return refuse("disclosure-encoding", record.detail);
  const classic = openHalf(record.coseHex, CTY_KEM_KEY_POP, "the answer's classic half");
  if (!classic.ok) return refuse("disclosure-encoding", classic.detail);
  const payload = readPayload(classic.half.payload, LABELS, "proof-of-possession answer");
  if (!payload.ok) return refuse("disclosure-encoding", payload.detail);
  const challenge = mapGet(payload.map, LABEL_POP_CHALLENGE);
  const statementHash = mapGet(payload.map, LABEL_POP_STATEMENT_HASH);
  const openingHash = mapGet(payload.map, LABEL_POP_OPENING_HASH);
  const mac = mapGet(payload.map, LABEL_POP_MAC);
  if (!isBytes(challenge, POP_CHALLENGE_LENGTH)) return refuse("disclosure-encoding", `challenge (-71041) is not a ${POP_CHALLENGE_LENGTH}-octet bstr`);
  if (!isBytes(statementHash, HASH_LENGTH)) return refuse("disclosure-encoding", `statementHash (-71042) is not a ${HASH_LENGTH}-octet bstr`);
  if (!isBytes(openingHash, HASH_LENGTH)) return refuse("disclosure-encoding", `openingHash (-71043) is not a ${HASH_LENGTH}-octet bstr`);
  if (!isBytes(mac, POP_MAC_LENGTH)) return refuse("disclosure-encoding", `mac (-71044) is not a ${POP_MAC_LENGTH}-octet bstr`);
  const challengeHex = toHex(challenge);

  const issued = await store.transaction((state) => noWrites<SenderHistoryWrite, SenderChallengeRecord | undefined>(state.challenge(challengeHex)));
  if (issued === undefined) return refuse("kem-key-pop-replayed", "this sender never issued this challenge: there is no record, no enc and no expiry");
  const expired = !(now.value < issued.expiresAt);
  const settle = async (result: AcceptPopAnswerResult): Promise<AcceptPopAnswerResult> => {
    if (!result.ok && expired) {
      await store.transaction(() => ({ writes: [{ kind: "drop-expired" as const, now: now.value }], result: null }));
    }
    return result;
  };
  try {
    if (record.pqCoseHex === undefined) return await settle(refuse("pq-signature-missing", "the answer has no ML-DSA-87 half (pqCoseHex absent or empty)"));
    const pq = openHalf(record.pqCoseHex, CTY_KEM_KEY_POP, "the answer's ML-DSA-87 half");
    if (!pq.ok) return await settle(refuse("disclosure-encoding", pq.detail));
    const verified = verifyUnder(record.coseHex, record.pqCoseHex, [core.pair], CTY_KEM_KEY_POP);
    if (!verified.ok) {
      if (verified.runtime) return await settle(refuse("pq-unsupported-runtime", verified.detail));
      return await settle(refuse("kem-key-pop-unsigned", `the answer does not verify under the statement's pair: ${verified.detail}`));
    }
    if (verified.pair.thumbprint !== core.claims.thumbprint || issued.recipientThumbprint !== core.claims.thumbprint) {
      return await settle(refuse("disclosure-thumbprint", "the thumbprint of the answer's key, the statement's and the challenge's are not all equal"));
    }
    if (!sameIdentity(issued.identity, verified.pair.identity)) {
      return await settle(refuse("kem-key-pop-unsigned", "the challenge was issued for a statement verified under another pair (both keys compared)"));
    }
    if (!sameOctets(statementHash, core.kemStatementHash) || issued.statementHash !== toHex(statementHash)) {
      return await settle(refuse("kem-key-pop-failed", "the answer's statementHash is not the statement's"));
    }
    if (!sameOctets(openingHash, core.claims.openingHash) || issued.openingHash !== toHex(openingHash)) {
      return await settle(refuse("kem-key-pop-failed", "the answer's openingHash is not the statement's"));
    }
    // A used challenge no longer holds its MAC; the consuming step names it.
    if (!issued.used && (issued.expectedMac.length !== POP_MAC_LENGTH || !timingSafeEqual(mac, issued.expectedMac))) {
      return await settle(refuse("kem-key-pop-failed", "the MAC does not verify"));
    }
    return await settle(await store.transaction((state) => consumeStep(state, challengeHex, now.value, toHex(core.kemKeyHash), core.pair.identity)));
  } finally {
    issued.expectedMac.fill(0);
  }
}
