/**
 * The recipient's history (decision note, section 8 "Recipient side" and
 * section 9): keyed by `kemKeyHash`, one KEM key -> one (`disputeId`,
 * `openingHash`), and the recipient's own revocations, permanent. Its
 * software generates a fresh KEM key per pair and records it, and answers a
 * proof-of-possession challenge only for a key the store already holds. It
 * refuses a key it does not hold, a key it holds under another pair, and a
 * key it has revoked. Uniqueness across senders rests on this rule.
 *
 * Same store interface as the sender's (`store.ts`). A real store must keep
 * the pairings and the revocations durably: a reopened store must still hold
 * them. The in-memory store exports to and imports from plain data so a test
 * can reopen it; the package ships no production store.
 */
import { CBOR_MAX_STRING } from "@cedulon/cose";
import { KEM_MLKEM1024_P384 } from "hpke";

import { sha256, toHex } from "./hybrid.ts";
import { isHashText, readFixedBytes, readList, readOptions, readText, readValue } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import { noWrites, storeOf, type HistoryStep, type HistoryStore } from "./store.ts";
import { HASH_LENGTH } from "./suite.ts";

/** `openingHash` is lowercase hex. */
export type RecipientKeyEntry = { readonly disputeId: string; readonly openingHash: string };

export interface RecipientHistoryState {
  key(kemKeyHash: string): RecipientKeyEntry | undefined;
  revoked(kemKeyHash: string): boolean;
}

export type RecipientHistoryWrite =
  | { readonly kind: "key"; readonly kemKeyHash: string; readonly entry: RecipientKeyEntry }
  | { readonly kind: "revocation"; readonly kemKeyHash: string };

export type RecipientHistoryStore = HistoryStore<RecipientHistoryState, RecipientHistoryWrite>;

/** The plain-data form of an in-memory recipient history. Hashes are lowercase hex. */
export type RecipientHistoryData = {
  version: 1;
  keys: Array<{ kemKeyHash: string; disputeId: string; openingHash: string }>;
  revocations: string[];
};

export type ImportRecipientHistoryResult = { ok: true; history: MemoryRecipientHistory } | DisclosureRefusal;

const DATA_FIELDS = ["version", "keys", "revocations"] as const;
const ENTRY_FIELDS = ["kemKeyHash", "disputeId", "openingHash"] as const;

/** In-memory recipient history; see `MemorySenderHistory` for its atomicity. */
export class MemoryRecipientHistory implements RecipientHistoryStore {
  readonly #keys = new Map<string, RecipientKeyEntry>();
  readonly #revocations = new Set<string>();
  readonly #state: RecipientHistoryState = Object.freeze({
    key: (kemKeyHash: string) => this.#keys.get(kemKeyHash),
    revoked: (kemKeyHash: string) => this.#revocations.has(kemKeyHash),
  });

  async transaction<T>(step: (state: RecipientHistoryState) => HistoryStep<RecipientHistoryWrite, T>): Promise<T> {
    const outcome = step(this.#state);
    for (const write of outcome.writes) {
      if (write.kind === "key") this.#keys.set(write.kemKeyHash, Object.freeze({ ...write.entry }));
      else this.#revocations.add(write.kemKeyHash);
    }
    return outcome.result;
  }

  /** Everything the store holds, as plain data, sorted by hash. */
  exportData(): RecipientHistoryData {
    const keys = [...this.#keys.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([kemKeyHash, entry]) => ({ kemKeyHash, disputeId: entry.disputeId, openingHash: entry.openingHash }));
    return { version: 1, keys, revocations: [...this.#revocations].sort() };
  }

  /** A store holding exactly what `data` holds, read once as plain data; anything else is refused whole. */
  static importData(data: unknown): ImportRecipientHistoryResult {
    const read = readOptions(data, DATA_FIELDS, "the recipient history data");
    if (!read.ok) return refuse("disclosure-encoding", read.detail);
    const version = readValue(read.fields.version, "version");
    if (!version.ok) return refuse("disclosure-encoding", version.detail);
    if (version.value !== 1) return refuse("disclosure-encoding", "version is not 1");
    const keysValue = readValue(read.fields.keys, "keys");
    if (!keysValue.ok) return refuse("disclosure-encoding", keysValue.detail);
    const keys = readList(keysValue.value, "keys");
    if (!keys.ok) return refuse("disclosure-encoding", keys.detail);
    const revocationsValue = readValue(read.fields.revocations, "revocations");
    if (!revocationsValue.ok) return refuse("disclosure-encoding", revocationsValue.detail);
    const revocations = readList(revocationsValue.value, "revocations");
    if (!revocations.ok) return refuse("disclosure-encoding", revocations.detail);
    const history = new MemoryRecipientHistory();
    for (let i = 0; i < keys.items.length; i += 1) {
      const entry = readOptions(keys.items[i], ENTRY_FIELDS, `keys[${i}]`);
      if (!entry.ok) return refuse("disclosure-encoding", entry.detail);
      const hash = readValue(entry.fields.kemKeyHash, `keys[${i}].kemKeyHash`);
      const disputeId = readText(entry.fields.disputeId, `keys[${i}].disputeId`, CBOR_MAX_STRING);
      const opening = readValue(entry.fields.openingHash, `keys[${i}].openingHash`);
      if (!hash.ok || !isHashText(hash.value)) return refuse("disclosure-encoding", `keys[${i}].kemKeyHash is not 64 lowercase hex`);
      if (!disputeId.ok) return refuse("disclosure-encoding", disputeId.detail);
      if (!opening.ok || !isHashText(opening.value)) return refuse("disclosure-encoding", `keys[${i}].openingHash is not 64 lowercase hex`);
      if (history.#keys.has(hash.value)) return refuse("disclosure-encoding", `keys[${i}] repeats a kemKeyHash`);
      history.#keys.set(hash.value, Object.freeze({ disputeId: disputeId.value, openingHash: opening.value }));
    }
    for (let i = 0; i < revocations.items.length; i += 1) {
      const hash = revocations.items[i];
      if (!isHashText(hash)) return refuse("disclosure-encoding", `revocations[${i}] is not 64 lowercase hex`);
      if (history.#revocations.has(hash)) return refuse("disclosure-encoding", `revocations[${i}] repeats a kemKeyHash`);
      history.#revocations.add(hash);
    }
    return { ok: true, history };
  }
}

/**
 * The recipient's rule before it answers a challenge for a key, checked in
 * one step and writing nothing: a revoked key is `kem-key-revoked`; a key the
 * store does not already hold (a key from `generateRecipientKemKey`, or the
 * same pairing imported as plain data) is `kem-key-pop-failed`; a key held
 * under another (`disputeId`, `openingHash`) is `kem-key-reused`. A failed
 * decapsulation therefore leaves no new record: the answer never writes one.
 */
export function answerStep(
  state: RecipientHistoryState,
  kemKeyHash: string,
  entry: RecipientKeyEntry,
): HistoryStep<RecipientHistoryWrite, { ok: true } | DisclosureRefusal> {
  if (state.revoked(kemKeyHash)) return noWrites(refuse("kem-key-revoked", "the recipient revoked this KEM key; it answers no challenge for it"));
  const held = state.key(kemKeyHash);
  if (held === undefined) {
    return noWrites(refuse("kem-key-pop-failed", "the recipient answers only for a KEM key its history already holds"));
  }
  if (held.disputeId !== entry.disputeId || held.openingHash !== entry.openingHash) {
    return noWrites(refuse("kem-key-reused", "the recipient holds this KEM key under another (disputeId, openingHash); it does not answer"));
  }
  return noWrites({ ok: true });
}

export type GenerateRecipientKemKeyResult =
  | { ok: true; publicKey: Uint8Array; privateKey: Uint8Array; kemKeyHash: Uint8Array }
  | DisclosureRefusal;

function unsupported(err: unknown): DisclosureRefusal {
  const name = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  return refuse("pq-unsupported-runtime", `this runtime (Node ${process.versions.node}) does not run MLKEM1024-P384: ${name}`);
}

/**
 * A fresh MLKEM1024-P384 key pair for one (`disputeId`, `openingHash`). The
 * pairing is written in one transaction, and the key is handed out only after
 * it commits: a key the history does not hold is never returned.
 */
export async function generateRecipientKemKey(
  history: RecipientHistoryStore,
  options: { disputeId: string; openingHash: Uint8Array },
): Promise<GenerateRecipientKemKeyResult> {
  const read = readOptions(options, ["disputeId", "openingHash"] as const, "generateRecipientKemKey options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const disputeId = readText(read.fields.disputeId, "disputeId", CBOR_MAX_STRING);
  if (!disputeId.ok) return refuse("kem-key-dispute", disputeId.detail);
  const openingHash = readFixedBytes(read.fields.openingHash, "openingHash", HASH_LENGTH);
  if (!openingHash.ok) return refuse("kem-key-dispute", openingHash.detail);
  const store = storeOf<RecipientHistoryState, RecipientHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  let publicKey: Uint8Array;
  let privateKey: Uint8Array;
  try {
    const kem = KEM_MLKEM1024_P384();
    const pair = await kem.GenerateKeyPair(true);
    publicKey = new Uint8Array(await kem.SerializePublicKey(pair.publicKey));
    privateKey = new Uint8Array(await kem.SerializePrivateKey(pair.privateKey));
  } catch (err) {
    return unsupported(err);
  }
  const kemKeyHash = sha256(publicKey);
  const key = toHex(kemKeyHash);
  const entry: RecipientKeyEntry = Object.freeze({ disputeId: disputeId.value, openingHash: toHex(openingHash.value) });
  const written = await store.transaction((state) =>
    state.key(key) !== undefined || state.revoked(key)
      ? noWrites<RecipientHistoryWrite, { ok: true } | DisclosureRefusal>(refuse("kem-key-reused", "the history already holds this KEM key"))
      : { writes: [{ kind: "key" as const, kemKeyHash: key, entry }], result: { ok: true as const } },
  );
  if (!written.ok) {
    privateKey.fill(0);
    return written;
  }
  return { ok: true, publicKey, privateKey, kemKeyHash };
}

/** Record the recipient's own revocation of a key, permanently. */
export async function revokeRecipientKemKey(history: RecipientHistoryStore, kemKeyHash: Uint8Array): Promise<{ ok: true } | DisclosureRefusal> {
  const hash = readFixedBytes({ kind: "value", value: kemKeyHash }, "kemKeyHash", HASH_LENGTH);
  if (!hash.ok) return refuse("disclosure-encoding", hash.detail);
  const store = storeOf<RecipientHistoryState, RecipientHistoryWrite>(history);
  if (store === null) return refuse("disclosure-encoding", "history is not a store with a transaction function");
  const key = toHex(hash.value);
  return store.transaction((state) => ({
    writes: state.revoked(key) ? [] : [{ kind: "revocation" as const, kemKeyHash: key }],
    result: { ok: true as const },
  }));
}
