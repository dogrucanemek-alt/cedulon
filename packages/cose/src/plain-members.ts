/**
 * The members of an object, each read once from its own descriptor. Gives
 * null for a value that is not a non-array object, a symbol key, a
 * non-enumerable own key, an accessor (never called), a key outside `names`,
 * or a name of `names` that is not own but answers through the prototype
 * chain. With `plain`, the prototype must also be `Object.prototype` or null.
 * A Proxy trap that throws gives null. The values are kept in a map, so no
 * prototype answers a later read.
 */
export function ownMembers(value: unknown, names: readonly string[], plain: boolean): Map<string, unknown> | null {
  if (value === null || typeof value !== "object") {
    return null;
  }
  try {
    if (Array.isArray(value)) {
      return null;
    }
    if (plain) {
      const proto = Reflect.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        return null;
      }
    }
    const members = new Map<string, unknown>();
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== "string" || !names.includes(key)) {
        return null;
      }
      const desc = Reflect.getOwnPropertyDescriptor(value, key);
      if (desc === undefined || !Object.hasOwn(desc, "value") || desc.enumerable !== true) {
        return null;
      }
      members.set(key, desc.value);
    }
    for (const name of names) {
      if (!members.has(name) && name in value) {
        return null;
      }
    }
    return members;
  } catch {
    return null;
  }
}
