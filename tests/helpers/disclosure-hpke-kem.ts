/**
 * Shared inputs for the KEM key statement, status, proof-of-possession and
 * history tests: parties with hybrid pairs, statements, statuses, and records
 * signed over payload octets a test writes itself.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  cborMap,
  encodeCbor,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  signPqCoseSign1,
  type CborVal,
  type HybridPin,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { keyThumbprint } from "@cedulon/receipts";
import {
  acceptPopAnswer,
  answerPopChallenge,
  checkKemKeyStatus,
  checkKemStatement,
  generateRecipientKemKey,
  issuePopChallenge,
  signKemKeyStatus,
  signKemStatement,
  type AcceptedKemKeyStatus,
  type HybridRecord,
  type KemStatementCheckOptions,
  type KemStatementClaims,
  type MemoryRecipientHistory,
  type MemorySenderHistory,
  type VerifiedKemStatement,
} from "@cedulon/disclosure-hpke";
import { ed25519Pair, mlDsa87Pair } from "../pq-fixtures.ts";

export const NOW = 1_800_000_000_000;
export const DAY = 86_400_000;
export const DISPUTE = "dispute-2026-001";
export const OTHER_DISPUTE = "dispute-2026-002";
export const OPENING = Uint8Array.from({ length: 32 }, (_, i) => 0x60 + i);
export const OTHER_OPENING = Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i);
/** The sender's own thumbprint in the MAC input. */
export const SENDER = "5e".repeat(32);

export function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

export function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function bytesOf(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

export type Party = { signer: Signer; pqSigner: PqSigner; pin: HybridPin; thumbprint: string };

const parties = new Map<string, Party>();
const edKeys = new Map<string, { publicKeyPem: string; privateKeyPem: string }>();

/** A party's hybrid pair, made once per name. `sharesEd25519With` names a party whose Ed25519 key it reuses. */
export function party(name: string, sharesEd25519With?: string): Party {
  const known = parties.get(name);
  if (known !== undefined) return known;
  if (sharesEd25519With !== undefined) party(sharesEd25519With);
  const ed = sharesEd25519With !== undefined ? edKeys.get(sharesEd25519With)! : ed25519Pair();
  edKeys.set(name, ed);
  const pq = mlDsa87Pair();
  const made: Party = {
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    pin: { ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem },
    thumbprint: keyThumbprint(ed.publicKeyPem),
  };
  parties.set(name, made);
  return made;
}

export function claimsFor(p: Party, kemPublicKey: Uint8Array, over: Partial<KemStatementClaims> = {}): KemStatementClaims {
  return {
    thumbprint: p.thumbprint,
    kemSuite: 0x0051,
    kemPublicKey,
    disputeId: DISPUTE,
    openingHash: OPENING,
    notAfterMs: NOW + DAY,
    destroyByMs: NOW + 7 * DAY,
    ...over,
  };
}

export function signStatement(p: Party, claims: KemStatementClaims): HybridRecord {
  const signed = signKemStatement(claims, p.signer, p.pqSigner);
  assert.ok(signed.ok, signed.ok ? "" : `${signed.code}: ${signed.detail}`);
  return signed.statement;
}

export function checkOptions(p: Party, over: Partial<KemStatementCheckOptions> = {}): KemStatementCheckOptions {
  return {
    pins: [p.pin],
    recipient: p.thumbprint,
    disputeId: DISPUTE,
    openingHash: OPENING,
    recordRetentionUntilMs: NOW + 30 * DAY,
    recipientRetentionUntilMs: NOW + 30 * DAY,
    now: NOW,
    ...over,
  };
}

export function checked(statement: unknown, options: KemStatementCheckOptions): VerifiedKemStatement {
  const result = checkKemStatement(statement, options);
  assert.ok(result.ok, result.ok ? "" : `${result.code}: ${result.detail}`);
  return result.statement;
}

export function statusRecord(p: Party, kemKeyHash: Uint8Array, status: "valid" | "revoked", checkedAtMs = NOW): HybridRecord {
  const signed = signKemKeyStatus({ kemKeyHash, status, checkedAtMs }, p.signer, p.pqSigner);
  assert.ok(signed.ok, signed.ok ? "" : `${signed.code}: ${signed.detail}`);
  return signed.status;
}

export async function acceptedStatus(
  sender: MemorySenderHistory,
  p: Party,
  statement: VerifiedKemStatement,
  now = NOW,
): Promise<AcceptedKemKeyStatus> {
  const result = await checkKemKeyStatus(sender, statusRecord(p, statement.kemKeyHash, "valid", now), { statement, now });
  assert.ok(result.ok, result.ok ? "" : `${result.code}: ${result.detail}`);
  return result.status;
}

/** A hybrid record over payload octets the test writes, deterministic or not. */
export function signRaw(p: Party, payload: Uint8Array, contentType: string): HybridRecord {
  const cose = signCoseSign1(payload, p.signer, contentType);
  const pq = signPqCoseSign1(cose, p.pqSigner, contentType);
  return { hybrid: 1, receipt: { coseHex: hexOf(cose) }, pqCoseHex: hexOf(pq) };
}

/** A second ML-DSA-87 half over the same classic octets, from another signer. */
export function withPqHalf(record: HybridRecord, pqSigner: PqSigner, contentType: string): HybridRecord {
  const pq = signPqCoseSign1(bytesOf(record.receipt.coseHex), pqSigner, contentType);
  return { hybrid: 1, receipt: { coseHex: record.receipt.coseHex }, pqCoseHex: hexOf(pq) };
}

/** The statement payload entries in label order, for a test that changes one. */
export function statementEntries(c: KemStatementClaims): Array<[number, CborVal]> {
  return [
    [-71021, c.thumbprint],
    [-71022, c.kemSuite],
    [-71023, c.kemPublicKey],
    [-71024, c.disputeId],
    [-71025, c.openingHash],
    [-71026, c.notAfterMs],
    [-71027, c.destroyByMs],
  ];
}

export function mapBytes(entries: Array<[CborVal, CborVal]>): Uint8Array {
  return new Uint8Array(encodeCbor(cborMap(entries)));
}

/** A map written entry by entry in the given order, each value already encoded: a way to write it non-deterministically. */
export function rawMap(entries: Array<[number, Uint8Array]>): Uint8Array {
  const parts: Uint8Array[] = [Uint8Array.of(0xa0 | entries.length)];
  for (const [key, value] of entries) parts.push(new Uint8Array(encodeCbor(key)), value);
  return new Uint8Array(Buffer.concat(parts));
}

export type KeyHolder = { party: Party; publicKey: Uint8Array; privateKey: Uint8Array; statement: HybridRecord };

/** A recipient that generated a fresh KEM key for (disputeId, opening) in its history and signed a statement for it. */
export async function holder(
  recipientHistory: MemoryRecipientHistory,
  p: Party,
  over: Partial<KemStatementClaims> = {},
): Promise<KeyHolder> {
  const key = await generateRecipientKemKey(recipientHistory, {
    disputeId: over.disputeId ?? DISPUTE,
    openingHash: over.openingHash ?? OPENING,
  });
  assert.ok(key.ok, key.ok ? "" : `${key.code}: ${key.detail}`);
  return { party: p, publicKey: key.publicKey, privateKey: key.privateKey, statement: signStatement(p, claimsFor(p, key.publicKey, over)) };
}

/** Issue a challenge, let the holder answer it, and accept the answer. */
export async function provePossession(
  sender: MemorySenderHistory,
  recipientHistory: MemoryRecipientHistory,
  key: KeyHolder,
  statement: VerifiedKemStatement,
  now = NOW,
): Promise<void> {
  const issued = await issuePopChallenge(sender, { statement, senderThumbprint: SENDER, now });
  assert.ok(issued.ok, issued.ok ? "" : `${issued.code}: ${issued.detail}`);
  const answered = await answerPopChallenge(recipientHistory, issued.challenge, {
    statement: key.statement,
    pin: key.party.pin,
    kemPrivateKey: key.privateKey,
    signer: key.party.signer,
    pqSigner: key.party.pqSigner,
  });
  assert.ok(answered.ok, answered.ok ? "" : `${answered.code}: ${answered.detail}`);
  const accepted = await acceptPopAnswer(sender, answered.answer, { statement, now });
  assert.ok(accepted.ok, accepted.ok ? "" : `${accepted.code}: ${accepted.detail}`);
}
