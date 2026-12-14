/**
 * Compatibility rows for the audit input. Each row is one input a caller can
 * pass. The report and the getter count are compared with 0.22.0.
 */
import { AUDIT_MAX_CHECKPOINTS, AUDIT_MAX_RECEIPTS } from "@cedulon/audit";

export type SnapshotApi = "audit" | "auditWindows";
export type SnapshotForm = "own-enumerable" | "own-non-enumerable" | "prototype";

export type SnapshotEdge = {
  id: string;
  api: SnapshotApi;
  make(): { input: object; reads(): number };
};

const FORMS: readonly SnapshotForm[] = ["own-enumerable", "own-non-enumerable", "prototype"];

const AUDIT_FIELDS = [
  "receipts",
  "checkpoints",
  "settlements",
  "extract",
  "trust",
  "issuerTrust",
  "witnessTrust",
  "payeeTrust",
  "manifest",
  "manifestTrust",
  "inclusionReceipts",
  "nextExtract",
  "previousExtract",
  "anchorCheckpoint",
  "profile",
  "timeAnchor",
  "requireTimeAnchor",
  "extractAnchors",
  "requireExtractAnchor",
  "disputePeriodMs",
  "verifierRole",
  "requireRetention",
  "requireCountAudience",
  "requireIdentifierScope",
  "presentationAudience",
] as const;

const EXTRA_FIELDS = ["windows", "erasureRecords", "trustedNowMs", "erasurePolicy", "foo"] as const;
const OUTER_FIELDS = [...AUDIT_FIELDS, ...EXTRA_FIELDS] as const;
const WINDOW_FIELDS = ["receipts", "checkpoints", "extract"] as const;
const LIST_FIELDS = new Set<string>([
  "receipts",
  "checkpoints",
  "settlements",
  "inclusionReceipts",
  "windows",
  "erasureRecords",
  "extractAnchors",
]);

function windowOf(base: Record<string, unknown>): Record<string, unknown> {
  return { receipts: base.receipts, checkpoints: base.checkpoints, extract: base.extract };
}

function outerOf(base: Record<string, unknown>): Record<string, unknown> {
  return {
    issuerTrust: base.issuerTrust,
    trust: base.trust,
    presentationAudience: base.presentationAudience,
    windows: [windowOf(base)],
  };
}

function shellOf(base: Record<string, unknown>): Record<string, unknown> {
  return {
    issuerTrust: base.issuerTrust,
    trust: base.trust,
    presentationAudience: base.presentationAudience,
  };
}

function track(counts: Map<PropertyKey, number>, key: PropertyKey): void {
  counts.set(key, (counts.get(key) ?? 0) + 1);
}

function maxCount(counts: Map<PropertyKey, number>): number {
  let max = 0;
  for (const count of counts.values()) if (count > max) max = count;
  return max;
}

function indexCount(counts: Map<PropertyKey, number>): number {
  let max = 0;
  for (const [key, count] of counts) {
    if (key === "length") continue;
    if (count > max) max = count;
  }
  return max;
}

function withThrowingGetter(
  source: Record<string, unknown>,
  key: string | symbol,
  form: SnapshotForm,
): { input: object; reads(): number } {
  const reads = { n: 0 };
  const proto: object = {};
  const input = Object.create(proto) as object;
  for (const [name, value] of Object.entries(source)) {
    if (name === key) continue;
    Object.defineProperty(input, name, { value, enumerable: true, writable: true, configurable: true });
  }
  Object.defineProperty(form === "prototype" ? proto : input, key, {
    enumerable: form === "own-enumerable",
    configurable: true,
    get() {
      reads.n += 1;
      throw new Error("boom getter");
    },
  });
  return { input, reads: () => reads.n };
}

function proxyGetThrows(source: Record<string, unknown>, key: string): { input: object; reads(): number } {
  const counts = new Map<PropertyKey, number>();
  const target: Record<string, unknown> = { ...source };
  if (!Object.prototype.propertyIsEnumerable.call(target, key)) {
    Object.defineProperty(target, key, { value: undefined, enumerable: true, writable: true, configurable: true });
  }
  const input = new Proxy(target, {
    get(inner, prop, receiver) {
      track(counts, prop);
      if (prop === key) throw new Error("boom trap");
      return Reflect.get(inner, prop, receiver);
    },
  });
  return { input, reads: () => maxCount(counts) };
}

function proxyGetLies(source: Record<string, unknown>, key: string): { input: object; reads(): number } {
  const counts = new Map<PropertyKey, number>();
  const target: Record<string, unknown> = { ...source };
  const real = Object.prototype.hasOwnProperty.call(source, key) ? source[key] : undefined;
  if (LIST_FIELDS.has(key)) target[key] = [];
  else delete target[key];
  const input = new Proxy(target, {
    get(inner, prop, receiver) {
      track(counts, prop);
      if (prop === key) return real;
      return Reflect.get(inner, prop, receiver);
    },
  });
  return { input, reads: () => maxCount(counts) };
}

function virtualProxy(source: Record<string, unknown>): { input: object; reads(): number } {
  const counts = new Map<PropertyKey, number>();
  const input = new Proxy({} as Record<PropertyKey, unknown>, {
    get(_target, prop) {
      track(counts, prop);
      return source[prop as string];
    },
    has(_target, prop) {
      return prop in source;
    },
  });
  return { input, reads: () => maxCount(counts) };
}

function ownKeysThrow(source: Record<string, unknown>): { input: object; reads(): number } {
  const input = new Proxy(
    { ...source },
    {
      ownKeys() {
        throw new Error("boom keys");
      },
    },
  );
  return { input, reads: () => 0 };
}

function descriptorThrow(source: Record<string, unknown>, key: string): { input: object; reads(): number } {
  const input = new Proxy(
    { ...source },
    {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === key) throw new Error("boom desc");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    },
  );
  return { input, reads: () => 0 };
}

function asList(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${label} is not a list`);
  return value;
}

function withIndexGetter(list: unknown[], index: number): { list: unknown[]; reads(): number } {
  const copy = list.slice();
  const value = copy[index];
  const reads = { n: 0 };
  Object.defineProperty(copy, String(index), {
    enumerable: true,
    configurable: true,
    get() {
      reads.n += 1;
      return value;
    },
  });
  return { list: copy, reads: () => reads.n };
}

function arrayProxyLies(list: unknown[]): { list: unknown; reads(): number } {
  const target = list.slice();
  const real = target[0];
  target[0] = {};
  const counts = new Map<PropertyKey, number>();
  const listProxy = new Proxy(target, {
    get(inner, prop, receiver) {
      track(counts, prop);
      if (prop === "0") return real;
      return Reflect.get(inner, prop, receiver);
    },
  });
  return { list: listProxy, reads: () => indexCount(counts) };
}

function withMethodThrow(list: unknown[], method: "map" | "forEach"): { list: unknown[]; reads(): number } {
  const copy = list.slice();
  const reads = { n: 0 };
  Object.defineProperty(copy, method, {
    configurable: true,
    get() {
      reads.n += 1;
      throw new Error(`boom ${method}`);
    },
  });
  return { list: copy, reads: () => reads.n };
}

function indexHasThrows(list: unknown[]): { list: unknown; reads(): number } {
  const reads = { n: 0 };
  const listProxy = new Proxy(list.slice(), {
    has(target, prop) {
      if (typeof prop === "string" && /^(?:0|[1-9]\d*)$/.test(prop)) {
        reads.n += 1;
        throw new Error("boom has");
      }
      return Reflect.has(target, prop);
    },
  });
  return { list: listProxy, reads: () => reads.n };
}

function encodingThrowsOnRead(receipt: object, nth: number): { receipt: object; reads(): number } {
  const value = (receipt as { encoding?: unknown }).encoding;
  const reads = { n: 0 };
  const copy = { ...receipt };
  Object.defineProperty(copy, "encoding", {
    enumerable: true,
    configurable: true,
    get() {
      reads.n += 1;
      if (reads.n >= nth) throw new Error(`boom encoding ${nth}`);
      return value;
    },
  });
  return { receipt: copy, reads: () => reads.n };
}

function descriptorOnUnlisted(source: Record<string, unknown>, mode: "throw" | "report"): { input: object; reads(): number } {
  const target = { ...source };
  const input = new Proxy(target, {
    getOwnPropertyDescriptor(inner, prop) {
      const desc = Reflect.getOwnPropertyDescriptor(inner, prop);
      if (desc !== undefined) return desc;
      if (mode === "throw") throw new Error("unlisted name");
      return { value: "unlisted", writable: true, enumerable: true, configurable: true };
    },
  });
  return { input, reads: () => 0 };
}

function trapThrows(source: Record<string, unknown>, trap: "has" | "getPrototypeOf"): { input: object; reads(): number } {
  const target = { ...source };
  const handler: ProxyHandler<Record<string, unknown>> =
    trap === "has"
      ? { has() { throw new Error("boom has"); } }
      : { getPrototypeOf() { throw new Error("boom proto"); } };
  return { input: new Proxy(target, handler), reads: () => 0 };
}

function push(cases: SnapshotEdge[], edge: SnapshotEdge): void {
  cases.push(edge);
}

export function snapshotEdgeCases(base: Record<string, unknown>): SnapshotEdge[] {
  const cases: SnapshotEdge[] = [];
  const scopes: Array<{ api: SnapshotApi; scope: string; source: () => Record<string, unknown> }> = [
    { api: "audit", scope: "audit", source: () => ({ ...base }) },
    { api: "auditWindows", scope: "windows outer", source: () => outerOf(base) },
  ];

  for (const { api, scope, source } of scopes) {
    for (const field of OUTER_FIELDS) {
      for (const form of FORMS) {
        push(cases, {
          id: `${scope} ${field} ${form} throwing getter`,
          api,
          make() {
            return withThrowingGetter(source(), field, form);
          },
        });
      }
    }
    for (const form of FORMS) {
      push(cases, {
        id: `${scope} symbol ${form} throwing getter`,
        api,
        make() {
          return withThrowingGetter(source(), Symbol("snapshot"), form);
        },
      });
    }
    for (const field of OUTER_FIELDS) {
      push(cases, {
        id: `${scope} proxy get throws on ${field}`,
        api,
        make() {
          return proxyGetThrows(source(), field);
        },
      });
      const shape = LIST_FIELDS.has(field) ? "empty list" : "absent";
      push(cases, {
        id: `${scope} proxy target ${field} is ${shape} and get returns the real value`,
        api,
        make() {
          return proxyGetLies(source(), field);
        },
      });
    }
    push(cases, {
      id: `${scope} proxy has no own keys`,
      api,
      make() {
        return virtualProxy(source());
      },
    });
    push(cases, {
      id: `${scope} proxy ownKeys throws`,
      api,
      make() {
        return ownKeysThrow(source());
      },
    });
    push(cases, {
      id: `${scope} proxy getOwnPropertyDescriptor throws on trust`,
      api,
      make() {
        return descriptorThrow(source(), "trust");
      },
    });
    push(cases, {
      id: `${scope} frozen input`,
      api,
      make() {
        return { input: Object.freeze({ ...source() }), reads: () => 0 };
      },
    });
    push(cases, {
      id: `${scope} null-prototype input`,
      api,
      make() {
        return { input: Object.assign(Object.create(null), source()), reads: () => 0 };
      },
    });
  }

  for (const field of WINDOW_FIELDS) {
    for (const form of FORMS) {
      push(cases, {
        id: `windows window ${field} ${form} throwing getter`,
        api: "auditWindows",
        make() {
          const made = withThrowingGetter(windowOf(base), field, form);
          return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
        },
      });
    }
    push(cases, {
      id: `windows window proxy get throws on ${field}`,
      api: "auditWindows",
      make() {
        const made = proxyGetThrows(windowOf(base), field);
        return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
      },
    });
    const shape = LIST_FIELDS.has(field) ? "empty list" : "absent";
    push(cases, {
      id: `windows window proxy target ${field} is ${shape} and get returns the real value`,
      api: "auditWindows",
      make() {
        const made = proxyGetLies(windowOf(base), field);
        return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
      },
    });
  }

  push(cases, {
    id: "windows window proxy has no own keys",
    api: "auditWindows",
    make() {
      const made = virtualProxy(windowOf(base));
      return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
    },
  });
  push(cases, {
    id: "windows window proxy ownKeys throws",
    api: "auditWindows",
    make() {
      const made = ownKeysThrow(windowOf(base));
      return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
    },
  });
  push(cases, {
    id: "windows window proxy getOwnPropertyDescriptor throws on extract",
    api: "auditWindows",
    make() {
      const made = descriptorThrow(windowOf(base), "extract");
      return { input: { ...shellOf(base), windows: [made.input] }, reads: made.reads };
    },
  });

  const arrays: Array<{ id: string; list: () => unknown[]; place: (list: unknown) => object }> = [
    {
      id: "windows window receipts",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), receipts: list }] }),
    },
    {
      id: "windows window checkpoints",
      list: () => asList(base.checkpoints, "checkpoints"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), checkpoints: list }] }),
    },
    {
      id: "audit receipts",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...base, receipts: list }),
    },
  ];
  for (const row of arrays) {
    push(cases, {
      id: `${row.id} index getter`,
      api: row.id.startsWith("audit") ? "audit" : "auditWindows",
      make() {
        const made = withIndexGetter(row.list(), 0);
        return { input: row.place(made.list), reads: made.reads };
      },
    });
    push(cases, {
      id: `${row.id} array proxy returns index 0`,
      api: row.id.startsWith("audit") ? "audit" : "auditWindows",
      make() {
        const made = arrayProxyLies(row.list());
        return { input: row.place(made.list), reads: made.reads };
      },
    });
  }

  const emptyAudit = (): Record<string, unknown> => ({
    receipts: [],
    checkpoints: [],
    trust: base.trust,
    issuerTrust: base.issuerTrust,
    presentationAudience: base.presentationAudience,
    extract: base.extract,
  });
  const emptyWindows = (): Record<string, unknown> => ({
    trust: base.trust,
    issuerTrust: base.issuerTrust,
    presentationAudience: base.presentationAudience,
    windows: [{ receipts: [], checkpoints: [], extract: base.extract }],
  });
  for (const field of ["issuerTrust", "presentationAudience", "anchorCheckpoint"] as const) {
    for (const form of ["own-non-enumerable", "prototype"] as const) {
      push(cases, {
        id: `audit empty lists ${field} ${form} throwing getter`,
        api: "audit",
        make() {
          return withThrowingGetter(emptyAudit(), field, form);
        },
      });
      push(cases, {
        id: `windows outer empty lists ${field} ${form} throwing getter`,
        api: "auditWindows",
        make() {
          return withThrowingGetter(emptyWindows(), field, form);
        },
      });
    }
  }

  const methodLists: Array<{ id: string; api: SnapshotApi; list: () => unknown[]; place: (list: unknown) => object; method: "map" | "forEach" }> = [
    {
      id: "audit receipts map getter throws",
      api: "audit",
      method: "map",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...base, receipts: list }),
    },
    {
      id: "windows window receipts map getter throws",
      api: "auditWindows",
      method: "map",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), receipts: list }] }),
    },
    {
      id: "windows window checkpoints map getter throws",
      api: "auditWindows",
      method: "map",
      list: () => asList(base.checkpoints, "checkpoints"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), checkpoints: list }] }),
    },
    {
      id: "windows outer windows forEach getter throws",
      api: "auditWindows",
      method: "forEach",
      list: () => [windowOf(base)],
      place: (list) => ({ ...shellOf(base), windows: list }),
    },
  ];
  for (const row of methodLists) {
    push(cases, {
      id: row.id,
      api: row.api,
      make() {
        const made = withMethodThrow(row.list(), row.method);
        return { input: row.place(made.list), reads: made.reads };
      },
    });
  }

  const hasLists: Array<{ id: string; api: SnapshotApi; list: () => unknown[]; place: (list: unknown) => object }> = [
    {
      id: "audit receipts index has trap throws",
      api: "audit",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...base, receipts: list }),
    },
    {
      id: "windows window receipts index has trap throws",
      api: "auditWindows",
      list: () => asList(base.receipts, "receipts"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), receipts: list }] }),
    },
    {
      id: "windows window checkpoints index has trap throws",
      api: "auditWindows",
      list: () => asList(base.checkpoints, "checkpoints"),
      place: (list) => ({ ...shellOf(base), windows: [{ ...windowOf(base), checkpoints: list }] }),
    },
    {
      id: "windows outer windows index has trap throws",
      api: "auditWindows",
      list: () => [windowOf(base)],
      place: (list) => ({ ...shellOf(base), windows: list }),
    },
  ];
  for (const row of hasLists) {
    push(cases, {
      id: row.id,
      api: row.api,
      make() {
        const made = indexHasThrows(row.list());
        return { input: row.place(made.list), reads: made.reads };
      },
    });
  }

  const receipt = asList(base.receipts, "receipts")[0];
  if (receipt === null || typeof receipt !== "object") throw new Error("base receipt is not an object");
  for (const nth of [1, 2, 3, 4]) {
    push(cases, {
      id: `audit receipt encoding throws on read ${nth}`,
      api: "audit",
      make() {
        const made = encodingThrowsOnRead(receipt, nth);
        return { input: { ...base, receipts: [made.receipt] }, reads: made.reads };
      },
    });
    push(cases, {
      id: `windows receipt encoding throws on read ${nth}`,
      api: "auditWindows",
      make() {
        const made = encodingThrowsOnRead(receipt, nth);
        return {
          input: { ...shellOf(base), windows: [{ ...windowOf(base), receipts: [made.receipt] }] },
          reads: made.reads,
        };
      },
    });
  }

  push(cases, {
    id: "audit oversized receipts and settlements getter throws",
    api: "audit",
    make() {
      const reads = { n: 0 };
      const input: Record<string, unknown> = {
        ...base,
        receipts: Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => ({})),
      };
      Object.defineProperty(input, "settlements", {
        enumerable: true,
        configurable: true,
        get() {
          reads.n += 1;
          throw new Error("boom settlements");
        },
      });
      return { input, reads: () => reads.n };
    },
  });
  push(cases, {
    id: "windows outer oversized timeAnchor and extract getter throws",
    api: "auditWindows",
    make() {
      const reads = { n: 0 };
      const window: Record<string, unknown> = { receipts: [], checkpoints: [] };
      Object.defineProperty(window, "extract", {
        enumerable: true,
        configurable: true,
        get() {
          reads.n += 1;
          throw new Error("boom extract");
        },
      });
      return {
        input: {
          ...shellOf(base),
          windows: [window],
          timeAnchor: Array.from({ length: AUDIT_MAX_CHECKPOINTS + 1 }, () => ({ otsProofHex: "aa" })),
        },
        reads: () => reads.n,
      };
    },
  });
  push(cases, {
    id: "windows window 0 oversized receipts and window 1 extract getter throws",
    api: "auditWindows",
    make() {
      const reads = { n: 0 };
      const second: Record<string, unknown> = { receipts: [], checkpoints: [] };
      Object.defineProperty(second, "extract", {
        enumerable: true,
        configurable: true,
        get() {
          reads.n += 1;
          throw new Error("boom extract");
        },
      });
      return {
        input: {
          ...shellOf(base),
          windows: [
            {
              receipts: Array.from({ length: AUDIT_MAX_RECEIPTS + 1 }, () => ({})),
              checkpoints: [],
              extract: base.extract,
            },
            second,
          ],
        },
        reads: () => reads.n,
      };
    },
  });

  for (const api of ["audit", "auditWindows"] as const) {
    const source = () => (api === "audit" ? { ...base } : outerOf(base));
    const scope = api === "audit" ? "audit" : "windows outer";
    push(cases, {
      id: `${scope} proxy getOwnPropertyDescriptor throws on an unlisted name`,
      api,
      make() {
        return descriptorOnUnlisted(source(), "throw");
      },
    });
    push(cases, {
      id: `${scope} proxy getOwnPropertyDescriptor reports an unlisted name`,
      api,
      make() {
        return descriptorOnUnlisted(source(), "report");
      },
    });
  }
  push(cases, {
    id: "windows outer proxy has trap throws",
    api: "auditWindows",
    make() {
      return trapThrows(outerOf(base), "has");
    },
  });
  push(cases, {
    id: "windows outer proxy getPrototypeOf trap throws",
    api: "auditWindows",
    make() {
      return trapThrows(outerOf(base), "getPrototypeOf");
    },
  });

  const seen = new Set<string>();
  for (const edge of cases) {
    if (seen.has(edge.id)) throw new Error(`duplicate snapshot edge ${edge.id}`);
    seen.add(edge.id);
  }
  return cases;
}

const MATRIX_AUDIT_KEYS = [
  "receipts",
  "checkpoints",
  "settlements",
  "extract",
  "trust",
  "issuerTrust",
  "witnessTrust",
  "payeeTrust",
  "manifest",
  "manifestTrust",
  "inclusionReceipts",
  "nextExtract",
  "previousExtract",
  "anchorCheckpoint",
  "profile",
  "timeAnchor",
  "requireTimeAnchor",
  "extractAnchors",
  "requireExtractAnchor",
  "disputePeriodMs",
  "verifierRole",
  "requireRetention",
  "requireCountAudience",
  "requireIdentifierScope",
  "presentationAudience",
] as const;

const MATRIX_FLAGS = new Set([
  "requireTimeAnchor",
  "requireExtractAnchor",
  "requireRetention",
  "requireCountAudience",
  "requireIdentifierScope",
]);

function matrixAbsent(key: string): unknown {
  return MATRIX_FLAGS.has(key) ? false : undefined;
}

function matrixField(source: Record<string, unknown>, key: string): unknown {
  return Object.prototype.hasOwnProperty.call(source, key) ? source[key] : matrixAbsent(key);
}

function installOthers(target: object, source: Record<string, unknown>, key: string): void {
  for (const [name, value] of Object.entries(source)) {
    if (name === key) continue;
    Object.defineProperty(target, name, { value, enumerable: true, writable: true, configurable: true });
  }
}

function matrixBox(
  source: Record<string, unknown>,
  key: string,
  form: SnapshotForm,
  kind: "private" | "closure",
): { input: object; reads(): number } {
  const hidden = matrixField(source, key);
  const reads = { n: 0 };
  if (kind === "closure") {
    const proto = {};
    const obj = Object.create(proto) as object;
    installOthers(obj, source, key);
    Object.defineProperty(form === "prototype" ? proto : obj, key, {
      enumerable: form === "own-enumerable",
      configurable: true,
      get() {
        reads.n += 1;
        return hidden;
      },
    });
    return { input: obj, reads: () => reads.n };
  }
  class Box {
    #v: unknown;
    static read(holder: Box): unknown {
      return holder.#v;
    }
    constructor() {
      this.#v = hidden;
      installOthers(this, source, key);
      if (form !== "prototype") {
        Object.defineProperty(this, key, {
          enumerable: form === "own-enumerable",
          configurable: true,
          get() {
            reads.n += 1;
            return Box.read(this);
          },
        });
      }
    }
  }
  if (form === "prototype") {
    Object.defineProperty(Box.prototype, key, {
      configurable: true,
      get() {
        reads.n += 1;
        return Box.read(this as Box);
      },
    });
  }
  return { input: new Box(), reads: () => reads.n };
}

/** The 324-row field matrix: every audited name, three shapes, plain getter and private getter. */
export function snapshotMatrixCases(base: Record<string, unknown>): SnapshotEdge[] {
  const cases: SnapshotEdge[] = [];
  const outer = {
    issuerTrust: base.issuerTrust,
    trust: base.trust,
    presentationAudience: base.presentationAudience,
  };
  const win = { receipts: base.receipts, checkpoints: base.checkpoints, extract: base.extract };
  for (const key of MATRIX_AUDIT_KEYS) {
    for (const form of FORMS) {
      for (const kind of ["private", "closure"] as const) {
        push(cases, {
          id: `audit ${key} ${form} ${kind}`,
          api: "audit",
          make() {
            return matrixBox(base, key, form, kind);
          },
        });
        push(cases, {
          id: `windows outer ${key} ${form} ${kind}`,
          api: "auditWindows",
          make() {
            const made = matrixBox(outer, key, form, kind);
            Object.defineProperty(made.input, "windows", {
              value: [win],
              enumerable: true,
              writable: true,
              configurable: true,
            });
            return made;
          },
        });
      }
    }
  }
  for (const key of WINDOW_FIELDS) {
    for (const form of FORMS) {
      for (const kind of ["private", "closure"] as const) {
        push(cases, {
          id: `windows window ${key} ${form} ${kind}`,
          api: "auditWindows",
          make() {
            const made = matrixBox(win, key, form, kind);
            return { input: { ...outer, windows: [made.input] }, reads: made.reads };
          },
        });
      }
    }
  }
  for (const form of FORMS) {
    for (const kind of ["private", "closure"] as const) {
      push(cases, {
        id: `windows outer windows ${form} ${kind}`,
        api: "auditWindows",
        make() {
          return matrixBox({ ...outer, windows: [win] }, "windows", form, kind);
        },
      });
    }
  }
  return cases;
}
