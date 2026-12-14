/**
 * Caller input is read once, as plain data, without running caller code.
 *
 * An options object is an ordinary object (prototype `Object.prototype` or
 * `null`, not a Proxy) whose own keys are strings from the function's field
 * list. Each field is read from its own property descriptor, so a getter is
 * never called; an accessor, a non-enumerable field and a field found only
 * on the prototype are reported by name. Byte fields are Uint8Array views:
 * their length is read through the intrinsic `%TypedArray%.prototype.length`
 * getter, and they are copied through their internal slots, so no getter,
 * iterator or species of the caller's object runs.
 */
import { types } from "node:util";

/** What one field name held, taken from one descriptor read. */
export type FieldRead =
  | { kind: "value"; value: unknown }
  | { kind: "absent" }
  | { kind: "accessor" }
  | { kind: "hidden" }
  | { kind: "inherited" };

export type OptionsRead<K extends string> = { ok: true; fields: Record<K, FieldRead> } | { ok: false; detail: string };

/** One field's fault, before the caller gives it that field's refusal code. */
export type FieldFault = { ok: false; detail: string };

const typedArrayLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), "length")!
  .get as (this: Uint8Array) => number;

function show(key: string): string {
  const text = JSON.stringify(key);
  return text.length > 40 ? `${text.slice(0, 37)}..."` : text;
}

export function readOptions<K extends string>(value: unknown, fields: readonly K[], what: string): OptionsRead<K> {
  if (value === null || typeof value !== "object") return { ok: false, detail: `${what} is not an object` };
  if (types.isProxy(value)) return { ok: false, detail: `${what} is a Proxy; plain data only` };
  try {
    return readPlainFields(value, fields, what);
  } catch {
    // An exotic object, such as a module namespace whose binding is not yet
    // initialized, can throw from a descriptor read; it is not plain data.
    return { ok: false, detail: `${what} cannot be read as plain data` };
  }
}

function readPlainFields<K extends string>(value: object, fields: readonly K[], what: string): OptionsRead<K> {
  const proto = Object.getPrototypeOf(value) as unknown;
  if (proto !== Object.prototype && proto !== null) return { ok: false, detail: `${what} is not a plain object` };
  const allowed = new Set<string>(fields);
  const out = Object.create(null) as Record<K, FieldRead>;
  for (const name of fields) out[name] = { kind: "absent" };
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key === "symbol") return { ok: false, detail: `${what} has a symbol key; plain data only` };
    if (!allowed.has(key)) return { ok: false, detail: `${what} has no field ${show(key)}` };
    const desc = Object.getOwnPropertyDescriptor(value, key)!;
    // `in` would be true when Object.prototype.value is set, and desc.value
    // would then be that inherited value. Only the descriptor's own data counts.
    if (!Object.hasOwn(desc, "value")) out[key as K] = { kind: "accessor" };
    else if (desc.enumerable !== true) out[key as K] = { kind: "hidden" };
    else out[key as K] = { kind: "value", value: desc.value };
  }
  // `in` on an ordinary object walks the prototype chain without calling a
  // getter there. A name present only on the prototype is not this caller's
  // field and is not read.
  for (const name of fields) {
    if (out[name].kind === "absent" && proto !== null && name in value) out[name] = { kind: "inherited" };
  }
  return { ok: true, fields: out };
}

function notPlain(read: FieldRead, name: string): FieldFault | null {
  switch (read.kind) {
    case "absent":
      return { ok: false, detail: `${name} is absent` };
    case "accessor":
      return { ok: false, detail: `${name} is an accessor; its getter is not called` };
    case "hidden":
      return { ok: false, detail: `${name} is not enumerable; plain data only` };
    case "inherited":
      return { ok: false, detail: `${name} is inherited, not an own field` };
    default:
      return null;
  }
}

/** A field's value once it is known to be plain: own, enumerable, a data property. */
export function readValue(read: FieldRead, name: string): { ok: true; value: unknown } | FieldFault {
  const fault = notPlain(read, name);
  if (fault !== null) return fault;
  return { ok: true, value: (read as { value: unknown }).value };
}

/** A time in milliseconds: a non-negative safe integer. */
export function readTime(read: FieldRead, name: string): { ok: true; value: number } | FieldFault {
  const value = readValue(read, name);
  if (!value.ok) return value;
  const n = value.value;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) {
    return { ok: false, detail: `${name} is not a non-negative safe integer of milliseconds` };
  }
  return { ok: true, value: n };
}

/**
 * One clock field, from its own descriptor at this moment. `commitSeal` calls
 * this inside the commit transaction; a getter is not called.
 */
export function readClock(value: object, name: string): { ok: true; value: number } | FieldFault {
  let desc: PropertyDescriptor | undefined;
  try {
    desc = Object.getOwnPropertyDescriptor(value, name);
  } catch {
    return { ok: false, detail: `${name} cannot be read as plain data` };
  }
  if (desc === undefined) return { ok: false, detail: `${name} is absent` };
  if (!Object.hasOwn(desc, "value")) return { ok: false, detail: `${name} is an accessor; its getter is not called` };
  if (desc.enumerable !== true) return { ok: false, detail: `${name} is not enumerable; plain data only` };
  return readTime({ kind: "value", value: desc.value }, name);
}

/**
 * A caller's list as plain data: an Array that is not a Proxy (a revoked
 * Proxy included: `isProxy` runs before `Array.isArray`, which throws on one),
 * its length bounded before element 0 is read. Each element must be an own
 * enumerable data property. A hole, a getter and a non-enumerable index are
 * refused, and a getter is never called.
 */
export function readList(value: unknown, name: string, max?: number): { ok: true; items: unknown[] } | FieldFault {
  if (types.isProxy(value)) return { ok: false, detail: `${name} is a Proxy; plain data only` };
  if (!Array.isArray(value)) return { ok: false, detail: `${name} is not an array` };
  const length = (Object.getOwnPropertyDescriptor(value, "length") as PropertyDescriptor).value as number;
  if (max !== undefined && length > max) return { ok: false, detail: `${name} has ${length} entries; at most ${max}` };
  const items: unknown[] = [];
  for (let i = 0; i < length; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(value, String(i));
    if (desc === undefined) return { ok: false, detail: `${name}[${i}] is a hole` };
    if (!Object.hasOwn(desc, "value")) return { ok: false, detail: `${name}[${i}] is an accessor; its getter is not called` };
    if (desc.enumerable !== true) return { ok: false, detail: `${name}[${i}] is not enumerable; plain data only` };
    items.push(desc.value);
  }
  return { ok: true, items };
}

const HASH_TEXT = /^[0-9a-f]{64}$/;

/** A SHA-256 hash in text form: 64 lowercase hex digits. */
export function isHashText(value: unknown): value is string {
  return typeof value === "string" && HASH_TEXT.test(value);
}

/** A Uint8Array view (Buffer included) and its length, nothing copied yet. */
export type ViewRead = { ok: true; view: Uint8Array; length: number } | FieldFault;

export function viewOf(value: unknown, name: string): ViewRead {
  if (!types.isUint8Array(value)) return { ok: false, detail: `${name} is not a Uint8Array` };
  return { ok: true, view: value, length: typedArrayLength.call(value) };
}

export function readView(read: FieldRead, name: string): ViewRead {
  const fault = notPlain(read, name);
  if (fault !== null) return fault;
  return viewOf((read as { value: unknown }).value, name);
}

/** A private copy, or null for a view whose buffer is detached or out of bounds. */
export function copyView(view: Uint8Array): Uint8Array | null {
  try {
    return new Uint8Array(view);
  } catch {
    return null;
  }
}

/** A byte field of exactly `length` octets, copied. */
export function readFixedBytes(read: FieldRead, name: string, length: number): { ok: true; value: Uint8Array } | FieldFault {
  const view = readView(read, name);
  if (!view.ok) return view;
  if (view.length !== length) return { ok: false, detail: `${name} is ${view.length} octets, not ${length}` };
  const copy = copyView(view.view);
  if (copy === null) return { ok: false, detail: `${name} cannot be read (detached buffer)` };
  return { ok: true, value: copy };
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * A non-empty string that has UTF-8 octets (no lone surrogate), returned with
 * those octets. Each UTF-16 code unit takes at least one UTF-8 octet, so a
 * string of more than `maxOctets` code units is refused before it is scanned
 * or encoded.
 */
export function readText(read: FieldRead, name: string, maxOctets: number): { ok: true; value: string; octets: Uint8Array } | FieldFault {
  const fault = notPlain(read, name);
  if (fault !== null) return fault;
  const value = (read as { value: unknown }).value;
  if (typeof value !== "string") return { ok: false, detail: `${name} is not a string` };
  if (value.length === 0) return { ok: false, detail: `${name} is empty` };
  if (value.length > maxOctets) return { ok: false, detail: `${name} is longer than ${maxOctets} octets of UTF-8` };
  if (LONE_SURROGATE.test(value)) return { ok: false, detail: `${name} has a lone surrogate, so it has no UTF-8 octets` };
  return { ok: true, value, octets: new TextEncoder().encode(value) };
}

export function sameOctets(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
