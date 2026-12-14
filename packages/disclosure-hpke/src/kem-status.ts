/**
 * KEM key status (decision note, sections 4, 8 and 9): a hybrid COSE_Sign1 by
 * the pair that verified the statement, content type
 * `application/cedulon-kem-key-status`, payload
 *
 *   { -71031: kemKeyHash (bstr 32), -71032: status (uint, 0 = valid, 1 = revoked), -71033: checkedAtMs (uint) }
 *
 * The status names the SHA-256 of the KEM public key, not a statement, so a
 * revocation covers every statement that names the key, under any identity.
 * A status is accepted only when now - maxAge <= `checkedAtMs` <= now + skew
 * (defaults 300000 and 60000 ms; a caller may pass shorter ones). The accepted
 * bounds are kept with the verification, and `commitSeal` applies them again
 * inside its transaction. A revocation the sender has seen always wins:
 * the sender's history keeps it, and a later
 * `valid` status, signed before or after it, does not undo it.
 */
import { cborMap, encodeCbor, mapGet, type PqSigner, type Signer } from "@cedulon/cose";

import {
  isBytes,
  isUint,
  openHalf,
  readPayload,
  readRecord,
  signHybrid,
  toHex,
  verifyUnder,
  type HybridRecord,
  type SigningIdentity,
} from "./hybrid.ts";
import { readFixedBytes, readOptions, readTime, readValue, sameOctets, type FieldRead } from "./input.ts";
import { checkedStatement, type VerifiedKemStatement } from "./kem-statement.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import type { SenderHistoryState, SenderHistoryStore, SenderHistoryWrite } from "./sender-history.ts";
import { noWrites, storeOf } from "./store.ts";
import {
  CTY_KEM_KEY_STATUS,
  HASH_LENGTH,
  KEM_STATUS_MAX_AGE_MS,
  KEM_STATUS_REVOKED,
  KEM_STATUS_SKEW_MS,
  KEM_STATUS_VALID,
  LABEL_STATUS_CHECKED_AT_MS,
  LABEL_STATUS_KEM_KEY_HASH,
  LABEL_STATUS_STATUS,
} from "./suite.ts";

export type KemKeyStatusClaims = {
  /** SHA-256 of the 1665-octet KEM public key. */
  kemKeyHash: Uint8Array;
  status: "valid" | "revoked";
  checkedAtMs: number;
};

export type KemKeyStatusCheckOptions = {
  /** A `checkKemStatement` result: the status must verify under the pair that verified it. */
  statement: VerifiedKemStatement;
  /** The caller's clock, milliseconds. */
  now: number;
  /** At most 300000 (the default). */
  maxAgeMs?: number;
  /** At most 60000 (the default). */
  skewMs?: number;
};

/** A `valid` status accepted for one statement's key and pair. */
export type AcceptedKemKeyStatus = { readonly kemKeyHash: Uint8Array; readonly status: "valid"; readonly checkedAtMs: number };

export type SignKemKeyStatusResult = { ok: true; status: HybridRecord } | DisclosureRefusal;
export type CheckKemKeyStatusResult = { ok: true; status: AcceptedKemKeyStatus } | DisclosureRefusal;

type StatusCore = {
  readonly kemKeyHash: Uint8Array;
  readonly identity: SigningIdentity;
  readonly checkedAtMs: number;
  /** The caller's window that this check accepted. `commitSeal` uses these, not the defaults. */
  readonly maxAgeMs: number;
  readonly skewMs: number;
};

const CLAIM_FIELDS = ["kemKeyHash", "status", "checkedAtMs"] as const;
const CHECK_FIELDS = ["statement", "now", "maxAgeMs", "skewMs"] as const;
const LABELS = [LABEL_STATUS_KEM_KEY_HASH, LABEL_STATUS_STATUS, LABEL_STATUS_CHECKED_AT_MS] as const;
const ACCEPTED = new WeakMap<object, StatusCore>();

/** The core of a handle `checkKemKeyStatus` returned; undefined for any other value. */
export function acceptedStatus(handle: unknown): StatusCore | undefined {
  return handle !== null && typeof handle === "object" ? ACCEPTED.get(handle) : undefined;
}

export function signKemKeyStatus(claims: KemKeyStatusClaims, signer: Signer, pqSigner: PqSigner): SignKemKeyStatusResult {
  const read = readOptions(claims, CLAIM_FIELDS, "KEM key status claims");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const kemKeyHash = readFixedBytes(read.fields.kemKeyHash, "kemKeyHash", HASH_LENGTH);
  if (!kemKeyHash.ok) return refuse("disclosure-encoding", kemKeyHash.detail);
  const status = readValue(read.fields.status, "status");
  if (!status.ok) return refuse("disclosure-encoding", status.detail);
  if (status.value !== "valid" && status.value !== "revoked") return refuse("disclosure-encoding", 'status is not "valid" or "revoked"');
  const checkedAt = readTime(read.fields.checkedAtMs, "checkedAtMs");
  if (!checkedAt.ok) return refuse("disclosure-encoding", checkedAt.detail);
  const payload = new Uint8Array(
    encodeCbor(
      cborMap([
        [LABEL_STATUS_KEM_KEY_HASH, kemKeyHash.value],
        [LABEL_STATUS_STATUS, status.value === "valid" ? KEM_STATUS_VALID : KEM_STATUS_REVOKED],
        [LABEL_STATUS_CHECKED_AT_MS, checkedAt.value],
      ]),
    ),
  );
  const signed = signHybrid(payload, signer, pqSigner, CTY_KEM_KEY_STATUS);
  if (!signed.ok) return refuse(signed.runtime ? "pq-unsupported-runtime" : "kem-key-sign-failed", signed.detail);
  return { ok: true, status: signed.record };
}

function windowOption(read: FieldRead, name: string, longest: number): { ok: true; value: number } | { ok: false; detail: string } {
  if (read.kind === "absent") return { ok: true, value: longest };
  const time = readTime(read, name);
  if (!time.ok) return time;
  if (time.value > longest) return { ok: false, detail: `${name} is ${time.value}; a caller may shorten the window, not widen it past ${longest}` };
  return time;
}

/**
 * Check the status the sender holds for a statement, in this order: the
 * options; a status presented (`kem-key-status-missing`); its transport and
 * encoding; both halves under the statement's pair and no other
 * (`kem-key-status-unsigned`); its payload; its `kemKeyHash` is the
 * statement's key (`kem-key-status-missing`); then a `revoked` status is
 * written to the history and refused, whatever its time (a revocation is
 * permanent, and refusing is the safe side), and a `valid` one is refused
 * when the history holds a revocation of the key (`kem-key-revoked`); last
 * the window (`kem-key-status-stale`, `kem-key-status-future`). Within the
 * window, a `valid` status signed before a revocation the sender has not seen
 * is accepted: that is the risk the note states.
 */
export async function checkKemKeyStatus(
  history: SenderHistoryStore,
  status: unknown,
  options: KemKeyStatusCheckOptions,
): Promise<CheckKemKeyStatusResult> {
  const read = readOptions(options, CHECK_FIELDS, "checkKemKeyStatus options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const statementValue = readValue(read.fields.statement, "statement");
  if (!statementValue.ok) return refuse("disclosure-encoding", statementValue.detail);
  const core = checkedStatement(statementValue.value);
  if (core === undefined) return refuse("disclosure-encoding", "statement is not a result of checkKemStatement");
  const now = readTime(read.fields.now, "now");
  if (!now.ok) return refuse("disclosure-encoding", now.detail);
  const maxAge = windowOption(read.fields.maxAgeMs, "maxAgeMs", KEM_STATUS_MAX_AGE_MS);
  if (!maxAge.ok) return refuse("disclosure-encoding", maxAge.detail);
  const skew = windowOption(read.fields.skewMs, "skewMs", KEM_STATUS_SKEW_MS);
  if (!skew.ok) return refuse("disclosure-encoding", skew.detail);
  const store = storeOf<SenderHistoryState, SenderHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");

  if (status === undefined || status === null) return refuse("kem-key-status-missing", "no KEM key status is presented");
  const record = readRecord(status, "the KEM key status");
  if (!record.ok) return refuse("disclosure-encoding", record.detail);
  if (record.pqCoseHex === undefined) return refuse("pq-signature-missing", "the KEM key status has no ML-DSA-87 half (pqCoseHex absent or empty)");
  const classic = openHalf(record.coseHex, CTY_KEM_KEY_STATUS, "the status's classic half");
  if (!classic.ok) return refuse("disclosure-encoding", classic.detail);
  const pq = openHalf(record.pqCoseHex, CTY_KEM_KEY_STATUS, "the status's ML-DSA-87 half");
  if (!pq.ok) return refuse("disclosure-encoding", pq.detail);
  const verified = verifyUnder(record.coseHex, record.pqCoseHex, [core.pair], CTY_KEM_KEY_STATUS);
  if (!verified.ok) {
    if (verified.runtime) return refuse("pq-unsupported-runtime", verified.detail);
    return refuse("kem-key-status-unsigned", `the status does not verify under the pair that verified the statement: ${verified.detail}`);
  }
  const payload = readPayload(classic.half.payload, LABELS, "KEM key status");
  if (!payload.ok) return refuse("disclosure-encoding", payload.detail);
  const kemKeyHash = mapGet(payload.map, LABEL_STATUS_KEM_KEY_HASH);
  const value = mapGet(payload.map, LABEL_STATUS_STATUS);
  const checkedAtMs = mapGet(payload.map, LABEL_STATUS_CHECKED_AT_MS);
  if (!isBytes(kemKeyHash, HASH_LENGTH)) return refuse("disclosure-encoding", `kemKeyHash (-71031) is not a ${HASH_LENGTH}-octet bstr`);
  if (value !== KEM_STATUS_VALID && value !== KEM_STATUS_REVOKED) return refuse("disclosure-encoding", "status (-71032) is not the uint 0 or 1");
  if (!isUint(checkedAtMs)) return refuse("disclosure-encoding", "checkedAtMs (-71033) is not a uint");
  if (!sameOctets(kemKeyHash, core.kemKeyHash)) {
    return refuse("kem-key-status-missing", "the status names another KEM key; no status for this key is presented");
  }

  const key = toHex(core.kemKeyHash);
  if (value === KEM_STATUS_REVOKED) {
    await store.transaction((state) => ({ writes: state.revoked(key) ? [] : [{ kind: "revocation" as const, kemKeyHash: key }], result: null }));
    return refuse("kem-key-revoked", "the party revoked this KEM key; the history keeps the revocation for every identity");
  }
  const seen = await store.transaction((state) => noWrites<SenderHistoryWrite, boolean>(state.revoked(key)));
  if (seen) return refuse("kem-key-revoked", "the history holds a revocation of this KEM key; a valid status does not undo it");
  if (checkedAtMs < now.value - maxAge.value) {
    return refuse("kem-key-status-stale", `checkedAtMs ${checkedAtMs} is older than now ${now.value} - ${maxAge.value}`);
  }
  if (checkedAtMs > now.value + skew.value) {
    return refuse("kem-key-status-future", `checkedAtMs ${checkedAtMs} is later than now ${now.value} + ${skew.value}`);
  }
  const handle: AcceptedKemKeyStatus = Object.freeze({ kemKeyHash: core.kemKeyHash.slice(), status: "valid" as const, checkedAtMs });
  const kept = Object.create(null) as StatusCore;
  Object.defineProperty(kept, "kemKeyHash", { value: core.kemKeyHash });
  Object.defineProperty(kept, "identity", { value: core.pair.identity });
  Object.defineProperty(kept, "checkedAtMs", { value: checkedAtMs });
  Object.defineProperty(kept, "maxAgeMs", { value: maxAge.value });
  Object.defineProperty(kept, "skewMs", { value: skew.value });
  ACCEPTED.set(handle, Object.freeze(kept));
  return { ok: true, status: handle };
}
