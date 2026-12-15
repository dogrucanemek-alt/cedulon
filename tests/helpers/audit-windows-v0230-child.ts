/**
 * Loaded with `--import` into one run of one test file for
 * `audit-windows-v0230.ts`. The test file runs unchanged; this module decides
 * which release its builders and its `auditWindows` calls reach, and records
 * the outcome of every call.
 *
 * - Modules: an import of `@cedulon/audit` (and, for the tag, of
 *   `@cedulon/cose`) from this tree's test or example code resolves to a
 *   generated module. It re-exports that release's package, with
 *   `auditWindows` wrapped by the recorder. A name the release does not
 *   export (an API added after it) is taken from this tree, so that test code
 *   around a classic call still runs; `auditWindows` and `formatWindows` are
 *   always the release's own. The packages' own imports are left alone: each
 *   release's audit reaches its own `@cedulon/cose`, so a `HybridPolicy` the
 *   test builds is an instance of that release's class.
 * - Case: a call is named by its call site (file, line, column of the called
 *   name), the full name of the running test, and its ordinal among the calls
 *   of that site in that test.
 * - Outcome: a returned report, encoded with its key order and value types,
 *   and `formatWindows` of it; or a thrown exception's name, code and message.
 *   The test receives the report or the exception unchanged.
 * - Same key material, signed data and times: the run of this tree records
 *   every generated key pair, `randomBytes` value, `Date.now` value and
 *   signature (ML-DSA signing is randomized), each by the running test, the
 *   call's arguments (for a signature: the private key and the signed bytes)
 *   and its ordinal among such calls; the run of the tag replays them. A value
 *   with no recorded counterpart is made fresh and named in the record, and so
 *   is a call this module cannot record (a callback, a key it does not read);
 *   the comparator fails the run on either. The values of the ML-DSA-87 sign
 *   probe of `@cedulon/cose` are only counted (see `inSignProbe`).
 * - `simulateNoPq`: the test files see a runtime without ML-DSA-87.
 *
 * Configuration: the JSON file named by `CEDULON_COMPARE_CONFIG`. The record
 * is written to its `out` file when the process exits.
 */
import crypto, { createHash, createPrivateKey, createPublicKey, KeyObject } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import nodeModule, { syncBuiltinESMExports } from "node:module";
import { afterEach, beforeEach } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

export type Redirect = {
  /** The release's package entry. */
  url: string;
  names: string[];
  /** This tree's package entry, for the names the release does not export. */
  fallbackUrl?: string;
  fallbackNames?: string[];
};

export type ChildConfig = {
  label: string;
  /** This tree's root directory. */
  root: string;
  /** The other release's tree, when this run is on it. */
  tree?: string;
  redirects: Record<string, Redirect>;
  out: string;
  /** The record of this tree's run, replayed by the tag's run. */
  replay?: string;
  /** Force the test files' runtime probe (`PQ_RUNTIME` of `tests/pq-fixtures.ts`) off, as on a runtime without ML-DSA-87. */
  simulateNoPq?: boolean;
};

/** A value encoded so that key order, `undefined`, `-0` and bytes survive JSON. */
export type Encoded =
  | null
  | boolean
  | number
  | string
  | Encoded[]
  | { $o: Array<[string, Encoded]>; $proto?: string }
  | { $t: string; v?: string };

export type Outcome =
  | { kind: "returned"; report: Encoded; format: { text: string } | { thrown: string } }
  | { kind: "thrown"; name: string; code: string | null; message: string };

export type CallRecord = { site: string; context: string; ordinal: number; outcome: Outcome };

export type ChildRecord = {
  label: string;
  calls: CallRecord[];
  values: Record<string, unknown[]>;
  replay: {
    replayed: number;
    /** Values with no recorded counterpart, made fresh in the tag's run. */
    fresh: string[];
    /** Values the ML-DSA-87 sign probe of `@cedulon/cose` made; neither recorded nor replayed. */
    probe: number;
    /** Values made by a call form this module cannot record (a callback, a key it cannot read). */
    unreplayable: string[];
  };
  /** Peak resident set size of this process, in KiB. */
  maxRssKiB: number;
  done: boolean;
};

const config = JSON.parse(readFileSync(process.env.CEDULON_COMPARE_CONFIG!, "utf8")) as ChildConfig;

if (config.simulateNoPq === true) {
  // `PQ_RUNTIME` is `nodeAtLeast(24, 6)`, read from the Node version when a test file loads `tests/pq-fixtures.ts`;
  // 24.5 is below it, and a version already below stays. The packages are not changed: their own probes still find ML-DSA-87.
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major! > 24 || (major === 24 && minor! >= 6)) {
    const versions = Object.getOwnPropertyDescriptor(process, "versions")!;
    Object.defineProperty(process, "versions", { ...versions, value: Object.freeze({ ...process.versions, node: "24.5.0" }) });
  }
}
const rootUrl = pathToFileURL(config.root).href.replace(/\/?$/, "/");
const selfUrl = import.meta.url;

const record: ChildRecord = {
  label: config.label,
  calls: [],
  values: {},
  replay: { replayed: 0, fresh: [], probe: 0, unreplayable: [] },
  maxRssKiB: 0,
  done: false,
};
const replay: ChildRecord | undefined =
  config.replay === undefined ? undefined : (JSON.parse(readFileSync(config.replay, "utf8")) as ChildRecord);

// The running test, set before each test; code outside a test keeps the name
// of the place it runs after.
let context = "(module)";
/** The test's name with its suites, as in `suite > test`. */
const fullName = (t: { name: string }): string => (t as { fullName?: string }).fullName ?? t.name;
beforeEach((t) => {
  context = fullName(t);
});
afterEach((t) => {
  context = `(after) ${fullName(t)}`;
});

// --- modules -----------------------------------------------------------------

const VIRTUAL = "cedulon-compare:";

const treeUrl = config.tree === undefined ? undefined : pathToFileURL(config.tree).href.replace(/\/?$/, "/");
/** A module of the other release's tree. */
const inTree = (url: string): boolean => treeUrl !== undefined && url.startsWith(treeUrl);

/** Test, example and script code of this tree; not its packages, installed modules or the other release's tree. */
function isCallerCode(parentURL: string | undefined): boolean {
  if (parentURL === undefined || !parentURL.startsWith(rootUrl) || inTree(parentURL)) return false;
  const rest = parentURL.slice(rootUrl.length);
  return !rest.startsWith("packages/") && !rest.includes("node_modules/");
}

function moduleSource(specifier: string, redirect: Redirect): string {
  const lines = [`import * as release from ${JSON.stringify(redirect.url)};`];
  if (redirect.fallbackUrl !== undefined && (redirect.fallbackNames ?? []).length > 0) {
    lines.push(`import * as here from ${JSON.stringify(redirect.fallbackUrl)};`);
  }
  lines.push(`import { wrapAuditWindows } from ${JSON.stringify(selfUrl)};`);
  let n = 0;
  const exportAs = (expression: string, name: string): void => {
    lines.push(`const v${n} = ${expression};`, `export { v${n} as ${JSON.stringify(name)} };`);
    n += 1;
  };
  for (const name of redirect.names) {
    if (specifier === "@cedulon/audit" && name === "auditWindows") {
      exportAs("wrapAuditWindows(release.auditWindows, release.formatWindows)", name);
    } else {
      exportAs(`release[${JSON.stringify(name)}]`, name);
    }
  }
  for (const name of redirect.fallbackNames ?? []) exportAs(`here[${JSON.stringify(name)}]`, name);
  return lines.join("\n");
}

const registerHooks = nodeModule.registerHooks;

// A load hook of the test file instruments this tree's packages by their
// paths; the other release's packages are loaded past it.
if (treeUrl !== undefined) {
  nodeModule.registerHooks = function (hooks: Parameters<typeof registerHooks>[0]) {
    const { load, resolve } = hooks;
    return registerHooks({
      ...hooks,
      ...(load === undefined ? {} : { load: (url, context, nextLoad) => (inTree(url) ? nextLoad(url, context) : load(url, context, nextLoad)) }),
      ...(resolve === undefined
        ? {}
        : {
            resolve: (specifier, context, nextResolve) =>
              inTree(context.parentURL ?? "") ? nextResolve(specifier, context) : resolve(specifier, context, nextResolve),
          }),
    });
  };
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (Object.hasOwn(config.redirects, specifier) && isCallerCode(context.parentURL)) {
      return { url: `${VIRTUAL}${specifier}`, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith(VIRTUAL)) {
      const specifier = url.slice(VIRTUAL.length);
      return { format: "module", source: moduleSource(specifier, config.redirects[specifier]!), shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

// --- keys, random bytes, times, signatures ------------------------------------

const ordinals = new Map<string, number>();

const coseDirectories = [rootUrl, treeUrl].flatMap((base) => (base === undefined ? [] : [`${base}packages/cose/`]));

/**
 * Whether the running call comes from the ML-DSA-87 sign probe of
 * `@cedulon/cose` of either release (`runSignProbe` in its `signer`): the
 * probe makes a key pair, signs a fixed message and verifies the signature,
 * and neither value leaves it. Each release probes once, at its first hybrid
 * signer, so the two runs probe in different tests; the probe's values are
 * therefore made fresh in both runs and take no replay slot. Decided by the
 * call's stack frames (function name and module path), not by its arguments.
 */
function inSignProbe(): boolean {
  const { prepareStackTrace, stackTraceLimit } = Error;
  try {
    Error.stackTraceLimit = 16;
    Error.prepareStackTrace = (_error, frames) => frames;
    const holder: { stack?: unknown } = {};
    Error.captureStackTrace(holder, inSignProbe);
    const frames = holder.stack as NodeJS.CallSite[];
    return frames.some(
      (frame) => frame.getFunctionName() === "runSignProbe" && coseDirectories.some((dir) => (frame.getFileName() ?? "").startsWith(dir)),
    );
  } finally {
    Error.prepareStackTrace = prepareStackTrace;
    Error.stackTraceLimit = stackTraceLimit;
  }
}

/** A value this module does not record; the comparator fails the run on it. */
function unreplayable(what: string): void {
  record.replay.unreplayable.push(`${what} in "${context}"`);
}

/** The value of the `ordinal`-th call of `fn` with `args` in the running test: recorded here, replayed in the tag's run. */
function replayed<T>(fn: string, args: string, make: () => T, encode: (value: T) => unknown, decode: (value: unknown) => T): T {
  const slot = `${fn}\u0000${context}\u0000${args}`;
  const ordinal = ordinals.get(slot) ?? 0;
  ordinals.set(slot, ordinal + 1);
  const earlier = replay?.values[slot]?.[ordinal];
  let value: T;
  if (earlier !== undefined) {
    value = decode(earlier);
    record.replay.replayed += 1;
  } else {
    value = make();
    if (replay !== undefined) record.replay.fresh.push(`${fn} #${ordinal} in "${context}"`);
  }
  (record.values[slot] ??= []).push(encode(value));
  return value;
}

type KeyPart = { key: "private" | "public"; der: string } | { text: string } | { bytes: string };

function encodeKeyPart(part: unknown): KeyPart {
  if (part instanceof KeyObject) {
    return part.type === "private"
      ? { key: "private", der: part.export({ format: "der", type: "pkcs8" }).toString("base64") }
      : { key: "public", der: part.export({ format: "der", type: "spki" }).toString("base64") };
  }
  if (typeof part === "string") return { text: part };
  return { bytes: Buffer.from(part as Uint8Array).toString("base64") };
}

function decodeKeyPart(part: KeyPart): unknown {
  if ("key" in part) {
    const der = Buffer.from(part.der, "base64");
    return part.key === "private"
      ? createPrivateKey({ key: der, format: "der", type: "pkcs8" })
      : createPublicKey({ key: der, format: "der", type: "spki" });
  }
  if ("text" in part) return part.text;
  return Buffer.from(part.bytes, "base64");
}

const real = {
  generateKeyPairSync: crypto.generateKeyPairSync,
  randomBytes: crypto.randomBytes,
  sign: crypto.sign,
  now: Date.now,
};

type Pair = { publicKey: unknown; privateKey: unknown };

const patched = crypto as unknown as Record<string, unknown>;
patched.generateKeyPairSync = function generateKeyPairSync(...args: unknown[]): Pair {
  if (inSignProbe()) {
    record.replay.probe += 1;
    return Reflect.apply(real.generateKeyPairSync, crypto, args) as Pair;
  }
  return replayed<Pair>(
    "generateKeyPairSync",
    JSON.stringify(args),
    () => Reflect.apply(real.generateKeyPairSync, crypto, args) as Pair,
    (pair) => ({ publicKey: encodeKeyPart(pair.publicKey), privateKey: encodeKeyPart(pair.privateKey) }),
    (value) => {
      const pair = value as { publicKey: KeyPart; privateKey: KeyPart };
      return { publicKey: decodeKeyPart(pair.publicKey), privateKey: decodeKeyPart(pair.privateKey) };
    },
  );
};
patched.randomBytes = function randomBytes(...args: unknown[]): unknown {
  if (args.length !== 1) {
    unreplayable(`randomBytes with ${args.length} arguments`);
    return Reflect.apply(real.randomBytes, crypto, args);
  }
  return replayed<Buffer>(
    "randomBytes",
    JSON.stringify(args),
    () => Reflect.apply(real.randomBytes, crypto, args) as Buffer,
    (bytes) => bytes.toString("base64"),
    (value) => Buffer.from(value as string, "base64"),
  );
};

function bytesOf(data: unknown): Buffer | undefined {
  if (typeof data === "string") return Buffer.from(data, "utf8");
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  return undefined;
}

/** The private key's own bytes, whatever form the caller gave it in; undefined when it is not one this cache reads. */
function keyIdentity(key: unknown): Buffer | undefined {
  try {
    if (key instanceof KeyObject) {
      return key.type === "private" ? key.export({ format: "der", type: "pkcs8" }) : undefined;
    }
    if (typeof key === "string" || ArrayBuffer.isView(key)) {
      return createPrivateKey(key as string).export({ format: "der", type: "pkcs8" });
    }
    // `{ key, ...options }`; a CryptoKey (it has `algorithm`) is not read here.
    if (typeof key === "object" && key !== null && !("algorithm" in key)) {
      const { key: inner, ...options } = key as { key: unknown };
      const innerId = keyIdentity(inner);
      return innerId === undefined ? undefined : Buffer.concat([innerId, Buffer.from(JSON.stringify(options))]);
    }
  } catch {
    return undefined;
  }
  return undefined;
}

patched.sign = function sign(...args: unknown[]): unknown {
  const [algorithm, data, key, callback] = args;
  const bytes = bytesOf(data);
  const identity = callback === undefined && bytes !== undefined ? keyIdentity(key) : undefined;
  if (inSignProbe()) {
    record.replay.probe += 1;
    return Reflect.apply(real.sign, crypto, args);
  }
  if (identity === undefined) {
    unreplayable(callback === undefined ? "sign with a key or data this module does not read" : "sign with a callback");
    return Reflect.apply(real.sign, crypto, args);
  }
  const digest = createHash("sha256")
    .update(String(algorithm ?? ""))
    .update("\u0000")
    .update(identity)
    .update("\u0000")
    .update(bytes!)
    .digest("hex");
  return replayed<Buffer>(
    "sign",
    digest,
    () => Reflect.apply(real.sign, crypto, args) as Buffer,
    (signature) => signature.toString("base64"),
    (value) => Buffer.from(value as string, "base64"),
  );
};
syncBuiltinESMExports();

Date.now = function now(): number {
  return replayed<number>("now", "", () => real.now.call(Date), (value) => value, (value) => value as number);
};

// --- the recorder ---------------------------------------------------------------

function encode(value: unknown, ancestors: object[] = []): Encoded {
  if (value === null) return null;
  switch (typeof value) {
    case "boolean":
    case "string":
      return value;
    case "number":
      return Object.is(value, -0) || !Number.isFinite(value) ? { $t: "number", v: Object.is(value, -0) ? "-0" : String(value) } : value;
    case "undefined":
      return { $t: "undefined" };
    case "bigint":
      return { $t: "bigint", v: String(value) };
    case "symbol":
      return { $t: "symbol", v: String(value) };
    case "function":
      return { $t: "function", v: value.name };
  }
  const object = value as object;
  if (ancestors.includes(object)) return { $t: "cycle" };
  if (ArrayBuffer.isView(object)) {
    const view = object as ArrayBufferView;
    return { $t: object.constructor.name, v: Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString("hex") };
  }
  const inner = [...ancestors, object];
  if (Array.isArray(object)) return object.map((item) => encode(item, inner));
  const entries: Array<[string, Encoded]> = [];
  for (const key of Reflect.ownKeys(object)) {
    const descriptor = Object.getOwnPropertyDescriptor(object, key)!;
    const name = typeof key === "symbol" ? `@@${String(key)}` : key;
    if (!descriptor.enumerable) entries.push([`(non-enumerable) ${name}`, encode(descriptor.value, inner)]);
    else if ("get" in descriptor || "set" in descriptor) entries.push([`(accessor) ${name}`, { $t: "accessor" }]);
    else entries.push([name, encode(descriptor.value, inner)]);
  }
  const proto = Object.getPrototypeOf(object) as object | null;
  const out: { $o: Array<[string, Encoded]>; $proto?: string } = { $o: entries };
  if (proto !== Object.prototype) out.$proto = proto === null ? "null" : String(proto.constructor?.name);
  return out;
}

function siteOf(holder: { stack?: string }): string {
  const lines = (holder.stack ?? "").split("\n").slice(1);
  for (const line of lines) {
    const match = /\(?(file:\/\/[^\s()]+):(\d+):(\d+)\)?$/.exec(line.trim());
    if (match === null) continue;
    const path = fileURLToPath(match[1]!);
    const relative = path.startsWith(config.root) ? path.slice(config.root.length + 1).replaceAll("\\", "/") : path;
    return `${relative}:${match[2]}:${match[3]}`;
  }
  return "(no file frame)";
}

const callOrdinals = new Map<string, number>();

function thrownOutcome(error: unknown): Outcome {
  const e = error as { name?: unknown; code?: unknown; message?: unknown } | null;
  const hasCode = typeof e === "object" && e !== null && "code" in e;
  return {
    kind: "thrown",
    name: String(e?.name),
    code: hasCode ? String(e!.code) : null,
    message: String(e?.message),
  };
}

export function wrapAuditWindows(
  auditWindows: (...args: unknown[]) => unknown,
  formatWindows: (report: unknown) => string,
): (...args: unknown[]) => unknown {
  const wrapped = function (this: unknown, ...args: unknown[]): unknown {
    const holder: { stack?: string } = {};
    Error.captureStackTrace(holder, wrapped);
    const site = siteOf(holder);
    const slot = `${site}\u0000${context}`;
    const ordinal = callOrdinals.get(slot) ?? 0;
    callOrdinals.set(slot, ordinal + 1);
    let report: unknown;
    try {
      report = Reflect.apply(auditWindows, this, args);
    } catch (error) {
      record.calls.push({ site, context, ordinal, outcome: thrownOutcome(error) });
      throw error;
    }
    let format: { text: string } | { thrown: string };
    try {
      format = { text: formatWindows(report) };
    } catch (error) {
      // A throw here is a difference on its own (`compareOutcomes`), whatever the other release does.
      format = { thrown: String((error as Error | undefined)?.message) };
    }
    record.calls.push({ site, context, ordinal, outcome: { kind: "returned", report: encode(report), format } });
    return report;
  };
  Object.defineProperty(wrapped, "name", { value: auditWindows.name });
  Object.defineProperty(wrapped, "length", { value: auditWindows.length });
  return wrapped;
}

process.on("exit", () => {
  record.done = true;
  record.maxRssKiB = process.resourceUsage().maxRSS;
  writeFileSync(config.out, JSON.stringify(record));
});
