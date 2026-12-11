/**
 * Time-proof coverage: which presented checkpoints or extracts the bound proofs
 * cover. The work is measured from the outside: every element read of the two
 * arrays handed to coveredSlots is counted by a Proxy, so a nested loop over
 * them shows up in the count whatever the implementation counts itself.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { coveredSlots } from "../packages/audit/src/coverage.ts";

function counted<T>(items: T[]): { list: T[]; reads: () => number } {
  let reads = 0;
  const list = new Proxy(items, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && /^\d+$/.test(prop)) reads += 1;
      return Reflect.get(target, prop, receiver);
    },
  });
  return { list, reads: () => reads };
}

describe("time-proof coverage", () => {
  it("covers a bound slot, a slot with the same key, and nothing else", () => {
    const a = { key: "k1" };
    const copyOfA = { key: "k1" };
    const b = { key: "k2" };
    const unkeyed = { key: undefined };
    assert.deepEqual(coveredSlots([a, copyOfA, b, unkeyed], [a], (s) => s.key), [true, true, false, false]);
    assert.deepEqual(coveredSlots([a, b], [], (s) => s.key), [false, false]);
    assert.deepEqual(coveredSlots([unkeyed], [unkeyed], (s) => s.key), [true]);
  });

  it("reads each slot and each bound proof once: the work is their sum, not their product", () => {
    const n = 200;
    const slots = counted(Array.from({ length: n }, (_, i) => ({ key: `k${i % 7}` })));
    const bound = counted(Array.from({ length: n }, (_, i) => ({ key: `k${i % 7}` })));
    const covered = coveredSlots(slots.list, bound.list, (s) => s.key);
    assert.equal(covered.length, n);
    assert.equal(covered.every(Boolean), true);
    assert.ok(slots.reads() + bound.reads() <= 2 * n, `reads ${slots.reads()} + ${bound.reads()} for ${n} slots and ${n} proofs`);
  });
});
