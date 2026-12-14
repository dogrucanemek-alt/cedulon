/**
 * The one store interface of the two histories (sender and recipient).
 *
 * `transaction(step)` runs `step` against the current state and then applies
 * the writes `step` returns, as one atomic transaction: no other transaction
 * of the same store runs between the step's reads and its writes, and either
 * every write is applied or none is. A step that refuses returns no writes, so
 * a refusal changes nothing. Every check that decides a write therefore runs
 * inside the step that writes.
 *
 * The package ships no production store. A real store must run each
 * transaction atomically (serializable, or one compare-and-set over all the
 * entries a step reads) and must keep what it holds durably across restarts:
 * for the sender the key pairings, the revocations and the proof-of-possession
 * record (challenges and passed proofs); for the recipient the pairings and
 * the revocations. The in-memory stores are for tests and single-process use.
 */
export type HistoryStep<W, T> = { readonly writes: readonly W[]; readonly result: T };

export interface HistoryStore<S, W> {
  transaction<T>(step: (state: S) => HistoryStep<W, T>): Promise<T>;
}

/** The caller's store: an object with a `transaction` function, read once. Null for anything else. */
export function storeOf<S, W>(value: unknown): HistoryStore<S, W> | null {
  if (value === null || typeof value !== "object") return null;
  let transaction: unknown;
  try {
    transaction = (value as { transaction?: unknown }).transaction;
  } catch {
    return null;
  }
  if (typeof transaction !== "function") return null;
  const run = transaction as (this: unknown, step: (state: S) => HistoryStep<W, unknown>) => Promise<unknown>;
  return { transaction: <T>(step: (state: S) => HistoryStep<W, T>) => run.call(value, step) as Promise<T> };
}

export function noWrites<W, T>(result: T): HistoryStep<W, T> {
  return { writes: [], result };
}
