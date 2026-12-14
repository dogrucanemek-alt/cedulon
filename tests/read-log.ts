/**
 * Compatibility corpus helpers: inputs that log every read a verifier makes,
 * so a new function can be compared with its old twin (same result, same
 * first refusal, same reads in the same order and count).
 */

export type ReadLog = string[];

export type ReadCase = {
  name: string;
  /** Builds a fresh input whose traps and getters write to `log`. */
  build(log: ReadLog): unknown;
  /** Runs the call with a prototype changed, and restores it in `finally`. */
  around?: (run: () => void) => void;
};

export type Outcome = { ok: boolean; code?: string; detail?: string };

export type Observed = { result: Outcome; log: ReadLog };

type Plain = Record<string, unknown>;

function keyText(key: string | symbol): string {
  return typeof key === "symbol" ? key.toString() : key;
}

/** A Proxy over a plain object that logs every get and getOwnPropertyDescriptor, and the other read traps. */
export function loggedObject<T extends object>(target: T, path: string, log: ReadLog): T {
  return new Proxy(target, {
    get(t, key, receiver) {
      log.push(`${path} get ${keyText(key)}`);
      return Reflect.get(t, key, receiver);
    },
    getOwnPropertyDescriptor(t, key) {
      log.push(`${path} getOwnPropertyDescriptor ${keyText(key)}`);
      return Reflect.getOwnPropertyDescriptor(t, key);
    },
    has(t, key) {
      log.push(`${path} has ${keyText(key)}`);
      return Reflect.has(t, key);
    },
    ownKeys(t) {
      log.push(`${path} ownKeys`);
      return Reflect.ownKeys(t);
    },
    getPrototypeOf(t) {
      log.push(`${path} getPrototypeOf`);
      return Reflect.getPrototypeOf(t);
    },
  });
}

/** The same fields in the same order; `getterKey` becomes an accessor that logs each call. */
function rebuilt(source: Plain, path: string, log: ReadLog, getterKey?: string, proto?: object): Plain {
  const out = (proto === undefined ? {} : Object.create(proto)) as Plain;
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (key === getterKey) {
      Object.defineProperty(out, key, {
        get() {
          log.push(`${path} getter ${key}`);
          return value;
        },
        enumerable: true,
        configurable: true,
      });
    } else {
      Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
    }
  }
  return out;
}

function without(source: Plain, key: string): Plain {
  const out: Plain = {};
  for (const name of Object.keys(source)) {
    if (name !== key) out[name] = source[name];
  }
  return out;
}

function onPrototype(source: Plain, key: string): Plain {
  return rebuilt(without(source, key), "", [], undefined, { [key]: source[key] });
}

/** Sets `Object.prototype[key]` for the call and removes it in `finally`. */
export function withObjectPrototype(key: string, value: unknown): (run: () => void) => void {
  return (run) => {
    Object.defineProperty(Object.prototype, key, { value, enumerable: false, writable: true, configurable: true });
    try {
      run();
    } finally {
      delete (Object.prototype as Plain)[key];
    }
  };
}

/** Sets `Array.prototype[0]` and `Array.prototype[1]` for the call and removes them in `finally`. */
export function withArrayPrototype(value: unknown): (run: () => void) => void {
  return (run) => {
    Object.defineProperty(Array.prototype, "0", { value, enumerable: false, writable: true, configurable: true });
    Object.defineProperty(Array.prototype, "1", { value, enumerable: false, writable: true, configurable: true });
    try {
      run();
    } finally {
      delete (Array.prototype as unknown as Plain)["0"];
      delete (Array.prototype as unknown as Plain)["1"];
    }
  };
}

/**
 * The corpus for one wrapper `{ ..., receipt: {...} }`: plain, a logging Proxy,
 * a getter on each field of the wrapper and of the receipt, each field supplied
 * only by the prototype, each field supplied only by a changed
 * `Object.prototype`, a changed `Array.prototype`, and a revoked Proxy as the
 * wrapper and as the receipt.
 */
export function wrapperCases(name: string, wrapper: Plain): ReadCase[] {
  const receipt = wrapper.receipt as Plain;
  const cases: ReadCase[] = [];
  const proxied = (log: ReadLog, outer: Plain, inner: Plain): unknown =>
    loggedObject({ ...outer, receipt: loggedObject(inner, "receipt", log) }, "wrapper", log);
  cases.push({ name: `${name} plain`, build: () => ({ ...wrapper, receipt: { ...receipt } }) });
  cases.push({ name: `${name} proxy`, build: (log) => proxied(log, wrapper, { ...receipt }) });
  for (const key of Object.keys(wrapper)) {
    cases.push({
      name: `${name} getter wrapper.${key}`,
      build: (log) => {
        const inner = loggedObject({ ...receipt }, "receipt", log);
        return loggedObject(rebuilt({ ...wrapper, receipt: inner }, "wrapper", log, key), "wrapper", log);
      },
    });
    cases.push({
      name: `${name} prototype wrapper.${key}`,
      build: (log) => loggedObject(onPrototype({ ...wrapper, receipt: loggedObject({ ...receipt }, "receipt", log) }, key), "wrapper", log),
    });
    cases.push({
      name: `${name} Object.prototype wrapper.${key}`,
      build: (log) => loggedObject(without({ ...wrapper, receipt: loggedObject({ ...receipt }, "receipt", log) }, key), "wrapper", log),
      around: withObjectPrototype(key, key === "receipt" ? { ...receipt } : wrapper[key]),
    });
  }
  for (const key of Object.keys(receipt)) {
    cases.push({
      name: `${name} getter receipt.${key}`,
      build: (log) => proxied(log, wrapper, rebuilt(receipt, "receipt", log, key)),
    });
    cases.push({
      name: `${name} prototype receipt.${key}`,
      build: (log) => proxied(log, wrapper, onPrototype(receipt, key)),
    });
    cases.push({
      name: `${name} Object.prototype receipt.${key}`,
      build: (log) => proxied(log, wrapper, without(receipt, key)),
      around: withObjectPrototype(key, receipt[key]),
    });
  }
  cases.push({
    name: `${name} Array.prototype changed`,
    build: (log) => proxied(log, wrapper, { ...receipt }),
    around: withArrayPrototype("polluted"),
  });
  cases.push({
    name: `${name} revoked wrapper`,
    build: () => {
      const { proxy, revoke } = Proxy.revocable({ ...wrapper }, {});
      revoke();
      return proxy;
    },
  });
  cases.push({
    name: `${name} revoked receipt`,
    build: (log) => {
      const { proxy, revoke } = Proxy.revocable({ ...receipt }, {});
      revoke();
      return loggedObject({ ...wrapper, receipt: proxy }, "wrapper", log);
    },
  });
  return cases;
}

/** Runs one case through one function and keeps the result and the reads. */
export function observe(c: ReadCase, fn: (input: unknown) => Outcome): Observed {
  const log: ReadLog = [];
  const input = c.build(log);
  let result: Outcome = { ok: false, code: "not-run" };
  const run = (): void => {
    let r: Outcome;
    try {
      r = fn(input);
    } catch (error) {
      r = { ok: false, code: "threw", detail: String(error) };
    }
    result = r.ok ? { ok: true } : { ok: false, code: r.code, detail: r.detail };
  };
  if (c.around === undefined) run();
  else c.around(run);
  return { result, log };
}
