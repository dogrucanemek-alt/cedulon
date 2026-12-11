/**
 * Which presented slots a set of bound time proofs covers. A slot is covered
 * when it was bound itself or shares a key (the digest of its signed bytes)
 * with one that was. One pass over the bound slots and one over all slots:
 * the work grows with their sum, never with their product.
 */
export function coveredSlots<T>(
  slots: readonly T[],
  bound: readonly T[],
  keyOf: (slot: T) => string | undefined,
): boolean[] {
  const boundSlots = new Set<T>();
  const boundKeys = new Set<string>();
  for (let i = 0; i < bound.length; i += 1) {
    const slot = bound[i] as T;
    boundSlots.add(slot);
    const key = keyOf(slot);
    if (key !== undefined) boundKeys.add(key);
  }
  const out: boolean[] = [];
  for (let i = 0; i < slots.length; i += 1) {
    const slot = slots[i] as T;
    if (boundSlots.has(slot)) {
      out.push(true);
      continue;
    }
    const key = keyOf(slot);
    out.push(key !== undefined && boundKeys.has(key));
  }
  return out;
}
