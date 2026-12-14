/**
 * The sender's history (decision note, section 4): one history for all
 * parties, keyed by `kemKeyHash`, holding the two invariants of the note's
 * table, the revocations it has seen (permanent) and the proof-of-possession
 * record (the challenges it issued and the proofs that passed).
 *
 *   one KEM key -> one (disputeId, openingHash, statement hash, signing identity), and no revocation
 *   one disputeId -> one openingHash
 *
 * `commitSeal` checks and writes both in one transaction before anything is
 * sealed; the same values again are allowed. The signing identity is both
 * keys of the pair that verified the statement, and both are compared.
 *
 * A real store must keep the pairings, the revocations and the
 * proof-of-possession record durably, and run each transaction atomically
 * (see `store.ts`). The package ships no production store;
 * `MemorySenderHistory` is for tests and single-process use.
 */
import { sameIdentity, toHex, type SigningIdentity } from "./hybrid.ts";
import { readClock, readOptions, readTime, readValue, sameOctets, type FieldRead } from "./input.ts";
import { checkedStatement, type VerifiedKemStatement } from "./kem-statement.ts";
import { acceptedStatus, type AcceptedKemKeyStatus } from "./kem-status.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import { noWrites, storeOf, type HistoryStep, type HistoryStore } from "./store.ts";

/** Hashes are lowercase hex. */
export type SenderKeyEntry = {
  readonly disputeId: string;
  readonly openingHash: string;
  readonly statementHash: string;
  readonly identity: SigningIdentity;
};

/** A challenge the sender issued. `expectedMac` is the MAC a correct answer carries; it is zero-filled and dropped when the challenge is used or when it has expired. */
export type SenderChallengeRecord = {
  readonly kemKeyHash: string;
  readonly statementHash: string;
  readonly openingHash: string;
  /** The recipient thumbprint the MAC input carries: the statement's. */
  readonly recipientThumbprint: string;
  /** The pair that verified the statement the challenge is for. */
  readonly identity: SigningIdentity;
  readonly senderThumbprint: string;
  readonly enc: string;
  readonly expectedMac: Uint8Array;
  readonly expiresAt: number;
  readonly used: boolean;
};

export interface SenderHistoryState {
  key(kemKeyHash: string): SenderKeyEntry | undefined;
  opening(disputeId: string): string | undefined;
  revoked(kemKeyHash: string): boolean;
  challenge(challenge: string): SenderChallengeRecord | undefined;
  popPassed(kemKeyHash: string, identity: SigningIdentity): boolean;
}

export type SenderHistoryWrite =
  | { readonly kind: "key"; readonly kemKeyHash: string; readonly entry: SenderKeyEntry }
  | { readonly kind: "opening"; readonly disputeId: string; readonly openingHash: string }
  | { readonly kind: "revocation"; readonly kemKeyHash: string }
  | { readonly kind: "challenge"; readonly challenge: string; readonly record: SenderChallengeRecord }
  | { readonly kind: "challenge-used"; readonly challenge: string }
  | { readonly kind: "drop-expired"; readonly now: number }
  | { readonly kind: "pop"; readonly kemKeyHash: string; readonly identity: SigningIdentity };

export type SenderHistoryStore = HistoryStore<SenderHistoryState, SenderHistoryWrite>;

function popKey(kemKeyHash: string, identity: SigningIdentity): string {
  return `${kemKeyHash}:${identity.ed25519}:${identity.mlDsa87}`;
}

/**
 * The in-memory sender history. A step runs and its writes are applied with
 * no `await` between them, so no other transaction of this store runs in
 * between; the writes are map and set updates that do not fail, so either all
 * apply or, when the step throws, none. It forgets everything on exit.
 */
export class MemorySenderHistory implements SenderHistoryStore {
  readonly #keys = new Map<string, SenderKeyEntry>();
  readonly #openings = new Map<string, string>();
  readonly #revocations = new Set<string>();
  readonly #challenges = new Map<string, SenderChallengeRecord>();
  readonly #pops = new Set<string>();
  readonly #state: SenderHistoryState = Object.freeze({
    key: (kemKeyHash: string) => this.#keys.get(kemKeyHash),
    opening: (disputeId: string) => this.#openings.get(disputeId),
    revoked: (kemKeyHash: string) => this.#revocations.has(kemKeyHash),
    challenge: (challenge: string) => {
      const record = this.#challenges.get(challenge);
      return record === undefined ? undefined : Object.freeze({ ...record, expectedMac: record.expectedMac.slice() });
    },
    popPassed: (kemKeyHash: string, identity: SigningIdentity) => this.#pops.has(popKey(kemKeyHash, identity)),
  });

  async transaction<T>(step: (state: SenderHistoryState) => HistoryStep<SenderHistoryWrite, T>): Promise<T> {
    const outcome = step(this.#state);
    for (const write of outcome.writes) this.#apply(write);
    return outcome.result;
  }

  #apply(write: SenderHistoryWrite): void {
    switch (write.kind) {
      case "key":
        this.#keys.set(write.kemKeyHash, Object.freeze({ ...write.entry }));
        return;
      case "opening":
        this.#openings.set(write.disputeId, write.openingHash);
        return;
      case "revocation":
        this.#revocations.add(write.kemKeyHash);
        return;
      case "challenge":
        this.#challenges.set(write.challenge, Object.freeze({ ...write.record, expectedMac: write.record.expectedMac.slice() }));
        return;
      case "challenge-used": {
        const record = this.#challenges.get(write.challenge);
        if (record === undefined) return;
        record.expectedMac.fill(0);
        this.#challenges.set(write.challenge, Object.freeze({ ...record, expectedMac: new Uint8Array(0), used: true }));
        return;
      }
      case "drop-expired": {
        const expired: string[] = [];
        for (const [id, record] of this.#challenges) {
          if (!(write.now < record.expiresAt)) expired.push(id);
        }
        for (const id of expired) {
          const record = this.#challenges.get(id);
          if (record === undefined) continue;
          record.expectedMac.fill(0);
          this.#challenges.delete(id);
        }
        return;
      }
      case "pop":
        this.#pops.add(popKey(write.kemKeyHash, write.identity));
        return;
    }
  }
}

export type CommitSealOptions = {
  /** A `checkKemStatement` result. */
  statement: VerifiedKemStatement;
  /** A `checkKemKeyStatus` result for that statement. */
  status: AcceptedKemKeyStatus;
  /**
   * The caller's clock: milliseconds, or a function that returns them. The
   * entry read only rejects a clock that is not plain data; the time the seal
   * uses is read once inside the transaction. A function is called there, once,
   * so a transaction that waits for its turn checks freshness at commit time.
   */
  now: number | (() => number);
};

/** What verification established, plus the clock read inside the commit transaction. */
type CommitFreshness = {
  readonly now: number;
  readonly checkedAtMs: number;
  readonly maxAgeMs: number;
  readonly skewMs: number;
  readonly notAfterMs: number;
  readonly destroyByMs: number;
};

export type CommitSealResult = { ok: true } | DisclosureRefusal;

/**
 * The seal transaction, in this order: a revocation of the key
 * (`kem-key-revoked`, under every identity), before the window; the status
 * window kept at verification (`kem-key-status-stale`, `kem-key-status-future`);
 * `notAfterMs` (`kem-key-expired`, now > notAfterMs) and `destroyByMs`
 * (`kem-key-destroy-passed`, now >= destroyByMs), both from the verified
 * statement; the key's entry, when there is one: another dispute
 * (`kem-key-reused`), another statement or another signing identity
 * (`kem-key-statement-conflict`); the dispute's opening
 * (`dispute-id-ambiguous`); a proof of possession that passed for this key
 * under this pair (`kem-key-pop-failed`, the note names no refusal for its
 * absence). Then the entry and the opening are written when new.
 */
export function sealStep(
  state: SenderHistoryState,
  kemKeyHash: string,
  entry: SenderKeyEntry,
  fresh: CommitFreshness,
): HistoryStep<SenderHistoryWrite, CommitSealResult> {
  if (state.revoked(kemKeyHash)) {
    return noWrites(refuse("kem-key-revoked", "the history holds a revocation of this KEM key; it holds under every identity"));
  }
  if (fresh.checkedAtMs < fresh.now - fresh.maxAgeMs) {
    return noWrites(refuse("kem-key-status-stale", `checkedAtMs ${fresh.checkedAtMs} is older than now ${fresh.now} - ${fresh.maxAgeMs}`));
  }
  if (fresh.checkedAtMs > fresh.now + fresh.skewMs) {
    return noWrites(refuse("kem-key-status-future", `checkedAtMs ${fresh.checkedAtMs} is later than now ${fresh.now} + ${fresh.skewMs}`));
  }
  if (fresh.now > fresh.notAfterMs) {
    return noWrites(refuse("kem-key-expired", `notAfterMs ${fresh.notAfterMs} has passed (now ${fresh.now})`));
  }
  if (fresh.now >= fresh.destroyByMs) {
    return noWrites(refuse("kem-key-destroy-passed", `destroyByMs ${fresh.destroyByMs} is not after now (${fresh.now})`));
  }
  const held = state.key(kemKeyHash);
  if (held !== undefined) {
    if (held.disputeId !== entry.disputeId || held.openingHash !== entry.openingHash) {
      return noWrites(refuse("kem-key-reused", "this KEM key is already bound to another (disputeId, openingHash)"));
    }
    if (held.statementHash !== entry.statementHash) {
      return noWrites(refuse("kem-key-statement-conflict", "this KEM key already has another statement; one key has one statement"));
    }
    if (!sameIdentity(held.identity, entry.identity)) {
      return noWrites(refuse("kem-key-statement-conflict", "this KEM key's statement was verified under another signing identity (both keys compared)"));
    }
  }
  const opening = state.opening(entry.disputeId);
  if (opening !== undefined && opening !== entry.openingHash) {
    return noWrites(refuse("dispute-id-ambiguous", "this disputeId is already sealed under another openingHash"));
  }
  if (!state.popPassed(kemKeyHash, entry.identity)) {
    return noWrites(refuse("kem-key-pop-failed", "no proof of possession has passed for this KEM key under this signing identity"));
  }
  const writes: SenderHistoryWrite[] = [];
  if (held === undefined) writes.push({ kind: "key", kemKeyHash, entry });
  if (opening === undefined) writes.push({ kind: "opening", disputeId: entry.disputeId, openingHash: entry.openingHash });
  return { writes, result: { ok: true } };
}

/**
 * Check and write both invariants in one transaction; a seal may start only
 * after this returns `{ ok: true }`. The caller's clock is read once inside
 * that transaction and checked against the window, `notAfterMs` and
 * `destroyByMs` verification kept. The entry read of `now` only rejects a
 * clock that is not plain data; it is not the time compared here.
 */
export async function commitSeal(history: SenderHistoryStore, options: CommitSealOptions): Promise<CommitSealResult> {
  const read = readOptions(options, ["statement", "status", "now"] as const, "commitSeal options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const statementValue = readValue(read.fields.statement, "statement");
  if (!statementValue.ok) return refuse("disclosure-encoding", statementValue.detail);
  const core = checkedStatement(statementValue.value);
  if (core === undefined) return refuse("disclosure-encoding", "statement is not a result of checkKemStatement");
  if (read.fields.status.kind === "absent") return refuse("kem-key-status-missing", "no accepted KEM key status is given");
  const statusValue = readValue(read.fields.status, "status");
  if (!statusValue.ok) return refuse("kem-key-status-missing", statusValue.detail);
  const status = acceptedStatus(statusValue.value);
  if (status === undefined) return refuse("kem-key-status-missing", "status is not a result of checkKemKeyStatus");
  if (!sameOctets(status.kemKeyHash, core.kemKeyHash) || !sameIdentity(status.identity, core.pair.identity)) {
    return refuse("kem-key-status-missing", "the accepted status is for another KEM key or another pair");
  }
  const clockShape = readTimeShape(read.fields.now);
  if (!clockShape.ok) return refuse("disclosure-encoding", clockShape.detail);
  const store = storeOf<SenderHistoryState, SenderHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  const kemKeyHash = toHex(core.kemKeyHash);
  const entry: SenderKeyEntry = Object.freeze({
    disputeId: core.claims.disputeId,
    openingHash: toHex(core.claims.openingHash),
    statementHash: toHex(core.kemStatementHash),
    identity: core.pair.identity,
  });
  const notAfterMs = core.claims.notAfterMs;
  const destroyByMs = core.claims.destroyByMs;
  const checkedAtMs = status.checkedAtMs;
  const maxAgeMs = status.maxAgeMs;
  const skewMs = status.skewMs;
  return store.transaction((state) => {
    const now = clockInside(options);
    if (!now.ok) return noWrites(refuse("disclosure-encoding", now.detail));
    const fresh = Object.create(null) as CommitFreshness;
    Object.defineProperty(fresh, "now", { value: now.value });
    Object.defineProperty(fresh, "checkedAtMs", { value: checkedAtMs });
    Object.defineProperty(fresh, "maxAgeMs", { value: maxAgeMs });
    Object.defineProperty(fresh, "skewMs", { value: skewMs });
    Object.defineProperty(fresh, "notAfterMs", { value: notAfterMs });
    Object.defineProperty(fresh, "destroyByMs", { value: destroyByMs });
    return sealStep(state, kemKeyHash, entry, fresh);
  });
}

/** Rejects a clock that is not plain data. The number it reads is not the seal's time. */
/**
 * The commit time, read inside the transaction from `now`'s own descriptor at
 * this moment: a number as it is, or a function's return value, called once.
 * A getter is not called.
 */
function clockInside(options: object): { ok: true; value: number } | { ok: false; detail: string } {
  let desc: PropertyDescriptor | undefined;
  try {
    desc = Object.getOwnPropertyDescriptor(options, "now");
  } catch {
    return { ok: false, detail: "now cannot be read as plain data" };
  }
  if (desc !== undefined && Object.hasOwn(desc, "value") && typeof desc.value === "function") {
    if (desc.enumerable !== true) return { ok: false, detail: "now is not enumerable; plain data only" };
    let value: unknown;
    try {
      value = (desc.value as () => unknown)();
    } catch {
      return { ok: false, detail: "the clock failed" };
    }
    return readTime({ kind: "value", value } as FieldRead, "now");
  }
  return readClock(options, "now");
}

function readTimeShape(read: FieldRead): { ok: true } | { ok: false; detail: string } {
  if (read.kind === "value" && typeof read.value === "function") return { ok: true };
  const time = readTime(read, "now");
  if (!time.ok) return time;
  return { ok: true };
}
