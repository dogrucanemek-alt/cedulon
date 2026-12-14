/**
 * The compatibility corpus for the structured twins of verifyDisclosureRecord
 * and verifyDispute. Each case is a dispute input built from the 0.22.x
 * dispute fixtures, presented in one shape: plain, behind a logging Proxy, with
 * one field as a getter, a throwing getter, a prototype-held field or a revoked
 * Proxy, or with Object.prototype and Array.prototype changed for the call.
 * The read log records every trap the presented objects see, every getter
 * call, and every use of the changed prototypes.
 */
import { createHash } from "node:crypto";

import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  generateReceiptKeys,
  keyThumbprint,
  signDisclosureRecord,
  signDisclosureRecordUnchecked,
  signDisputeOpening,
  signRecipientRetention,
  type DisclosureClaims,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeRoots,
  type RecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";

import { testHash } from "../hash-fixtures.ts";
import { mlDsa87Pair } from "../pq-fixtures.ts";

export const HASH_A = testHash("cedulon/dispute-receipt-a");
export const HASH_B = testHash("cedulon/dispute-receipt-b");

type KeyPair = { publicKeyPem: string; privateKeyPem: string };

export type Material = {
  issuer: KeyPair;
  payee: KeyPair;
  arbiter: KeyPair;
  stranger: KeyPair;
  pq: KeyPair;
  policy: HybridPolicy;
  roots: DisputeRoots;
};

export function makeMaterial(): Material {
  const issuer = generateReceiptKeys();
  const pq = mlDsa87Pair();
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "dispute-structured",
    receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
  });
  if (!created.ok) throw new Error(created.code);
  const payee = generateReceiptKeys();
  const arbiter = generateReceiptKeys();
  return {
    issuer,
    payee,
    arbiter,
    stranger: generateReceiptKeys(),
    pq,
    policy: created.policy,
    roots: {
      issuerRootPem: [issuer.publicKeyPem],
      payeeRootPem: [payee.publicKeyPem],
      arbiterPem: [arbiter.publicKeyPem],
    },
  };
}

type OpeningPatch = {
  disputeId?: string;
  receiptHashes?: string[];
  parties?: string[];
  claims?: { receiptHash: string; claims: string[] }[];
  checks?: string[];
};

export function signedOpening(m: Material, patch: OpeningPatch = {}, who: KeyPair = m.issuer): DisputeOpening {
  return signDisputeOpening(
    {
      disputeId: patch.disputeId ?? "dispute-1",
      receiptHashes: patch.receiptHashes ?? [HASH_A],
      opener: keyThumbprint(who.publicKeyPem),
      parties: patch.parties ?? [keyThumbprint(m.payee.publicKeyPem)],
      claims: patch.claims ?? [{ receiptHash: HASH_A, claims: ["amount"] }],
      checks: patch.checks ?? ["step-8-match"],
    },
    who.privateKeyPem,
    who.publicKeyPem,
  );
}

export function disclosureBody(
  m: Material,
  opening: DisputeOpening,
  patch: Partial<DisclosureClaims> = {},
): DisclosureClaims {
  return {
    disputeId: patch.disputeId ?? "dispute-1",
    recipient: patch.recipient ?? keyThumbprint(m.payee.publicKeyPem),
    receiptHashes: patch.receiptHashes ?? [HASH_A],
    claims: patch.claims ?? [{ receiptHash: HASH_A, claims: ["amount"] }],
    createdMs: patch.createdMs ?? 1_700_000_000_000,
    retentionUntilMs: patch.retentionUntilMs ?? 1_700_000_100_000,
    openingHash: patch.openingHash ?? disputeOpeningHash(opening),
  };
}

export function signDisclosure(
  m: Material,
  claims: DisclosureClaims,
  unchecked = false,
  pq: KeyPair = m.pq,
): DisclosureRecord {
  const classic = pemSigner(m.issuer.privateKeyPem, m.issuer.publicKeyPem);
  const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  return unchecked
    ? signDisclosureRecordUnchecked(claims, classic, pqSigner)
    : signDisclosureRecord(claims, classic, pqSigner);
}

export function signedRetention(
  m: Material,
  disclosure: DisclosureRecord,
  patch: Partial<RetentionClaims> = {},
  who: KeyPair = m.payee,
): RecipientRetention {
  return signRecipientRetention(
    {
      thumbprint: patch.thumbprint ?? keyThumbprint(who.publicKeyPem),
      disputeId: patch.disputeId ?? "dispute-1",
      claims: patch.claims ?? ["amount"],
      retentionUntilMs: patch.retentionUntilMs ?? 1_700_000_100_000,
      checks: patch.checks ?? ["step-8-match"],
      disclosureHash: patch.disclosureHash ?? disclosureRecordHash(disclosure),
    },
    who.privateKeyPem,
    who.publicKeyPem,
  );
}

export type Shape = "plain" | "getter" | "throwing-getter" | "prototype" | "revoked";

export type CorpusCase = {
  id: string;
  family: "fixture" | "two-faults" | Exclude<Shape, "plain"> | "changed-prototypes";
  /** The dispute input as plain data; the policy is the verifier's object and is never copied. */
  tree: unknown;
  /** The field the shape applies to, as dot-separated keys of the input; "" is the input itself. */
  at: string;
  shape: Shape;
  /** Object.prototype and Array.prototype are changed for the call and restored after it. */
  changedPrototypes: boolean;
};

/** The arguments of verifyDisclosureRecord, taken from the dispute input's fields. */
const RECORD_ARGS = ["disclosure", "opening", "policy", "pins", "heldReceiptHashes"] as const;

function revokedProxy(): object {
  const revocable = Proxy.revocable({}, {});
  revocable.revoke();
  return revocable.proxy;
}

function keyText(key: PropertyKey): string {
  return typeof key === "symbol" ? key.toString() : String(key);
}

function pathText(keys: readonly string[]): string {
  return keys.length === 0 ? "input" : keys.join(".");
}

function loggingProxy(target: object, path: string, log: string[]): object {
  return new Proxy(target, {
    get(t, key, receiver) {
      log.push(`get ${path} ${keyText(key)}`);
      return Reflect.get(t, key, receiver);
    },
    getOwnPropertyDescriptor(t, key) {
      log.push(`getOwnPropertyDescriptor ${path} ${keyText(key)}`);
      return Reflect.getOwnPropertyDescriptor(t, key);
    },
    ownKeys(t) {
      log.push(`ownKeys ${path}`);
      return Reflect.ownKeys(t);
    },
    has(t, key) {
      log.push(`has ${path} ${keyText(key)}`);
      return Reflect.has(t, key);
    },
    getPrototypeOf(t) {
      log.push(`getPrototypeOf ${path}`);
      return Reflect.getPrototypeOf(t);
    },
  });
}

type Presenting = { at: string; shape: Shape; proxy: boolean; log: string[]; keep: ReadonlySet<unknown> };

function define(target: object, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

/** A fresh copy of `value` with the case's shape applied, each object behind a logging Proxy when asked. */
function present(value: unknown, keys: readonly string[], p: Presenting): unknown {
  if (value === null || typeof value !== "object" || p.keep.has(value)) return value;
  const source = value as Record<string, unknown>;
  const isArray = Array.isArray(value);
  const target: object = isArray ? [] : {};
  let proto: object | null = null;
  for (const key of Object.keys(source)) {
    const childKeys = [...keys, key];
    const here = childKeys.join(".") === p.at;
    const child = here && p.shape === "revoked" ? revokedProxy() : present(source[key], childKeys, p);
    if (here && (p.shape === "getter" || p.shape === "throwing-getter")) {
      const throws = p.shape === "throwing-getter";
      const name = pathText(childKeys);
      Object.defineProperty(target, key, {
        enumerable: true,
        configurable: true,
        get() {
          p.log.push(`call ${name}`);
          if (throws) throw new Error(`getter ${name}`);
          return child;
        },
      });
    } else if (here && p.shape === "prototype") {
      proto ??= Object.create(Object.getPrototypeOf(target)) as object;
      define(proto, key, child);
    } else {
      define(target, key, child);
    }
  }
  if (isArray) Object.defineProperty(target, "length", { value: (source as unknown as unknown[]).length });
  if (proto !== null) Object.setPrototypeOf(target, proto);
  return p.proxy ? loggingProxy(target, pathText(keys), p.log) : target;
}

/** Names a structured result or its inner path could take from Object.prototype by mistake. */
const CHANGED_OBJECT_NAMES = [
  "claims",
  "coseBytes",
  "disclosure",
  "disclosureHash",
  "disclosureRecordHash",
  "disclosureRecordHashBytes",
  "edKey",
  "opening",
  "pair",
  "pqKey",
  "record",
  "refused",
  "retention",
  "verified",
] as const;

export const PROTOTYPE_DECOY = Object.freeze({ decoy: "from-a-prototype" });

/**
 * Changes Object.prototype (a logging getter and setter for each name above)
 * and Array.prototype (an element at index 0 and a logging iterator), and
 * returns the function that restores both.
 */
function changePrototypes(log: string[]): () => void {
  const saved = CHANGED_OBJECT_NAMES.map((name) => [name, Object.getOwnPropertyDescriptor(Object.prototype, name)] as const);
  const savedIndex = Object.getOwnPropertyDescriptor(Array.prototype, "0");
  const savedIterator = Object.getOwnPropertyDescriptor(Array.prototype, Symbol.iterator)!;
  const iterate = savedIterator.value as (this: unknown[]) => Iterator<unknown>;
  try {
    for (const name of CHANGED_OBJECT_NAMES) {
      Object.defineProperty(Object.prototype, name, {
        configurable: true,
        get() {
          log.push(`Object.prototype get ${name}`);
          return PROTOTYPE_DECOY;
        },
        set() {
          log.push(`Object.prototype set ${name}`);
        },
      });
    }
    Object.defineProperty(Array.prototype, "0", { value: PROTOTYPE_DECOY, writable: true, configurable: true });
    Object.defineProperty(Array.prototype, Symbol.iterator, {
      ...savedIterator,
      value: function (this: unknown[]) {
        log.push("Array.prototype iterate");
        return iterate.call(this);
      },
    });
  } catch (err) {
    restore();
    throw err;
  }
  function restore(): void {
    Object.defineProperty(Array.prototype, Symbol.iterator, savedIterator);
    if (savedIndex === undefined) delete (Array.prototype as unknown as Record<string, unknown>)["0"];
    else Object.defineProperty(Array.prototype, "0", savedIndex);
    for (const [name, desc] of saved) {
      if (desc === undefined) delete (Object.prototype as Record<string, unknown>)[name];
      else Object.defineProperty(Object.prototype, name, desc);
    }
  }
  return restore;
}

export type Outcome<T> = { result: T; log: string[] };

function underChangedPrototypes<T>(c: CorpusCase, log: string[], call: () => T): T {
  if (!c.changedPrototypes) return call();
  const restore = changePrototypes(log);
  try {
    return call();
  } finally {
    restore();
  }
}

/** Presents the case to a function that takes the dispute input. */
export function runDispute<T>(c: CorpusCase, policy: HybridPolicy, proxy: boolean, fn: (input: never) => T): Outcome<T> {
  const log: string[] = [];
  const p: Presenting = { at: c.at, shape: c.shape, proxy, log, keep: new Set<unknown>([policy]) };
  const input = c.at === "" && c.shape === "revoked" ? revokedProxy() : present(c.tree, [], p);
  const result = underChangedPrototypes(c, log, () => fn(input as never));
  return { result, log };
}

/**
 * Whether the case applies to verifyDisclosureRecord: its arguments are the
 * input's fields, so a shape on the input itself or on a field the function
 * does not take (the retention statement) has no counterpart there.
 */
export function appliesToRecord(c: CorpusCase): boolean {
  if (c.tree === null || typeof c.tree !== "object") return false;
  if (c.at === "") return c.shape !== "revoked";
  const first = c.at.split(".")[0] as (typeof RECORD_ARGS)[number];
  if (!RECORD_ARGS.includes(first)) return false;
  return c.at.includes(".") || c.shape === "revoked";
}

/** Presents the case to a function with verifyDisclosureRecord's arguments. */
export function runRecord<T>(
  c: CorpusCase,
  policy: HybridPolicy,
  proxy: boolean,
  fn: (record: never, opening: never, policy: never, pins: never, held: never) => T,
): Outcome<T> {
  const log: string[] = [];
  const p: Presenting = { at: c.at, shape: c.shape, proxy, log, keep: new Set<unknown>([policy]) };
  const tree = c.tree as Record<string, unknown>;
  const args = RECORD_ARGS.map((name) => {
    if (c.at === name && c.shape === "revoked") return revokedProxy();
    return present(tree[name], [name], p);
  });
  const result = underChangedPrototypes(c, log, () => fn(...(args as [never, never, never, never, never])));
  return { result, log };
}

export function logHash(log: readonly string[]): string {
  return createHash("sha256").update(log.join("\n")).digest("hex");
}

/** Every field path of a plain tree, parents before children; the policy is one field. */
function fieldPaths(value: unknown, keys: readonly string[], keep: ReadonlySet<unknown>): string[] {
  if (value === null || typeof value !== "object" || keep.has(value)) return [];
  const out: string[] = [];
  for (const [key, child] of Object.entries(value)) {
    const childKeys = [...keys, key];
    out.push(childKeys.join("."));
    out.push(...fieldPaths(child, childKeys, keep));
  }
  return out;
}

function input(
  m: Material,
  parts: { opening: unknown; disclosure: unknown; retention?: unknown; pins?: unknown; held?: unknown },
): Record<string, unknown> {
  const out: Record<string, unknown> = {
    opening: parts.opening,
    disclosure: parts.disclosure,
    pins: parts.pins ?? m.roots,
    heldReceiptHashes: parts.held ?? [HASH_A],
    policy: m.policy,
  };
  if (parts.retention !== undefined) out.retention = parts.retention;
  return out;
}

function fixture(id: string, tree: unknown, family: CorpusCase["family"] = "fixture"): CorpusCase {
  return { id, family, tree, at: "", shape: "plain", changedPrototypes: false };
}

/**
 * The corpus: each 0.22.x dispute fixture (accepted, every refusal the
 * fixtures reach, the findings report), inputs with two faults, and the
 * accepted input with retention in every shape on every field it reads.
 */
export function buildCorpus(m: Material): CorpusCase[] {
  const thumb = (who: KeyPair) => keyThumbprint(who.publicKeyPem);
  const opening = signedOpening(m);
  const disclosure = signDisclosure(m, disclosureBody(m, opening));
  const retention = signedRetention(m, disclosure);
  const accepted = input(m, { opening, disclosure, retention });
  const later = signDisclosure(m, disclosureBody(m, opening, { createdMs: 1_700_000_000_001 }));
  const strangerOpening = signedOpening(m, {}, m.stranger);
  const wide = signedOpening(m, { checks: ["step-8-match", "receipt-payload"] });
  const requestedPayer = signedOpening(m, { claims: [{ receiptHash: HASH_A, claims: ["amount", "payer"] }] });
  const structural = signedOpening(m, {
    claims: [{ receiptHash: HASH_A, claims: ["amount", "nonce"] }],
    checks: ["receipt-payload"],
  });
  const totals = signedOpening(m, {
    claims: [{ receiptHash: HASH_A, claims: ["amount", "currency"] }],
    checks: ["totals"],
  });
  const totalsDisclosure = signDisclosure(m, disclosureBody(m, totals));
  const notRequested = signDisclosure(m, disclosureBody(m, wide, { claims: [{ receiptHash: HASH_A, claims: ["payer"] }] }));
  const retentionOtherId = signedRetention(m, disclosure, { disputeId: "dispute-2" });
  const pqMissing = { ...disclosure, pqCoseHex: "" };

  const cases: CorpusCase[] = [
    fixture("accepted-no-retention", input(m, { opening, disclosure })),
    fixture("accepted-retention", accepted),
    fixture(
      "accepted-arbiter",
      input(m, { opening, disclosure: signDisclosure(m, disclosureBody(m, opening, { recipient: thumb(m.arbiter) })) }),
    ),
    fixture("refused-input-not-an-object", "not-an-input"),
    fixture("refused-disclosure-hybrid-flag", input(m, { opening, disclosure: { ...disclosure, hybrid: 2 } })),
    fixture("refused-pq-half-removed", input(m, { opening, disclosure: pqMissing })),
    fixture("refused-pq-half-of-another-record", input(m, { opening, disclosure: { ...disclosure, pqCoseHex: later.pqCoseHex } })),
    fixture(
      "refused-presented-claims-differ",
      input(m, {
        opening,
        disclosure: {
          ...disclosure,
          receipt: { ...disclosure.receipt, claims: { ...disclosure.receipt.claims, createdMs: 1_700_000_000_002 } },
        },
      }),
    ),
    fixture(
      "refused-missing-dispute-id",
      input(m, { opening, disclosure: signDisclosure(m, disclosureBody(m, opening, { disputeId: "" }), true) }),
    ),
    fixture(
      "refused-opening-hash",
      input(m, {
        opening,
        disclosure: signDisclosure(m, disclosureBody(m, opening, { openingHash: testHash("cedulon/other-opening") })),
      }),
    ),
    fixture(
      "refused-opening-unpinned",
      input(m, { opening: strangerOpening, disclosure: signDisclosure(m, disclosureBody(m, strangerOpening)) }),
    ),
    fixture(
      "refused-dispute-id-mismatch",
      input(m, { opening, disclosure: signDisclosure(m, disclosureBody(m, opening, { disputeId: "dispute-2" })) }),
    ),
    fixture(
      "refused-recipient-not-party",
      input(m, { opening, disclosure: signDisclosure(m, disclosureBody(m, opening, { recipient: thumb(m.stranger) })) }),
    ),
    fixture(
      "refused-receipt-unheld",
      input(m, {
        opening,
        disclosure: signDisclosure(
          m,
          disclosureBody(m, opening, { receiptHashes: [HASH_B], claims: [{ receiptHash: HASH_B, claims: ["amount"] }] }),
        ),
      }),
    ),
    fixture("refused-claim-not-requested", input(m, { opening: wide, disclosure: notRequested })),
    fixture(
      "refused-claim-outside-check",
      input(m, {
        opening: requestedPayer,
        disclosure: signDisclosure(
          m,
          disclosureBody(m, requestedPayer, { claims: [{ receiptHash: HASH_A, claims: ["payer"] }] }),
        ),
      }),
    ),
    fixture(
      "refused-structural-claim",
      input(m, {
        opening: structural,
        disclosure: signDisclosure(
          m,
          disclosureBody(m, structural, { claims: [{ receiptHash: HASH_A, claims: ["nonce"] }] }),
          true,
        ),
      }),
    ),
    fixture("refused-pins-shape", input(m, { opening, disclosure, pins: { ...m.roots, arbiterPem: 5 } })),
    fixture("refused-held-shape", input(m, { opening, disclosure, held: "not-a-list" })),
    fixture("refused-held-element", input(m, { opening, disclosure, held: [HASH_A, 7] })),
    fixture("refused-retention-shape", input(m, { opening, disclosure, retention: 5 })),
    fixture("refused-retention-dispute-mismatch", input(m, { opening, disclosure, retention: retentionOtherId })),
    fixture(
      "refused-retention-thumbprint-mismatch",
      input(m, { opening, disclosure, retention: signedRetention(m, disclosure, {}, m.stranger) }),
    ),
    fixture(
      "refused-retention-record-hash",
      input(m, {
        opening,
        disclosure,
        retention: signedRetention(m, disclosure, { disclosureHash: testHash("cedulon/not-the-disclosure") }),
      }),
    ),
    fixture(
      "refused-retention-signature",
      input(m, { opening, disclosure, retention: { ...retention, publicKeyPem: m.stranger.publicKeyPem } }),
    ),
    fixture(
      "refused-retention-presented-claims-differ",
      input(m, { opening, disclosure, retention: { ...retention, claims: { ...retention.claims, claims: ["amount", "x"] } } }),
    ),
    fixture(
      "refused-retention-until-exceeded",
      input(m, { opening, disclosure, retention: signedRetention(m, disclosure, { retentionUntilMs: 1_700_000_100_001 }) }),
    ),
    fixture(
      "refused-retention-claim-undisclosed",
      input(m, {
        opening: totals,
        disclosure: totalsDisclosure,
        retention: signedRetention(m, totalsDisclosure, { claims: ["amount", "currency"], checks: ["totals"] }),
      }),
    ),
    fixture(
      "findings-claims-exceed-check",
      input(m, { opening, disclosure, retention: signedRetention(m, disclosure, { claims: ["amount", "payer"] }) }),
    ),
    fixture(
      "refused-retention-check-not-opened",
      input(m, { opening, disclosure, retention: signedRetention(m, disclosure, { checks: ["step-8-match", "window"] }) }),
    ),
    fixture(
      "two-faults-unpinned-opening-and-outside-recipient",
      input(m, {
        opening: strangerOpening,
        disclosure: signDisclosure(m, disclosureBody(m, strangerOpening, { recipient: thumb(m.stranger) })),
      }),
      "two-faults",
    ),
    fixture(
      "two-faults-pq-half-removed-and-retention-id",
      input(m, { opening, disclosure: pqMissing, retention: retentionOtherId }),
      "two-faults",
    ),
    fixture(
      "two-faults-retention-id-and-signature",
      input(m, { opening, disclosure, retention: { ...retentionOtherId, publicKeyPem: m.stranger.publicKeyPem } }),
      "two-faults",
    ),
    fixture(
      "two-faults-claim-not-requested-and-retention-hash",
      input(m, {
        opening: wide,
        disclosure: notRequested,
        retention: signedRetention(m, notRequested, { disclosureHash: testHash("cedulon/not-the-disclosure") }),
      }),
      "two-faults",
    ),
    fixture(
      "two-faults-pins-shape-and-pq-half-removed",
      input(m, { opening, disclosure: pqMissing, pins: { ...m.roots, issuerRootPem: 5 } }),
      "two-faults",
    ),
    fixture(
      "two-faults-held-without-receipt-and-exceed",
      input(m, {
        opening,
        disclosure,
        held: [HASH_B],
        retention: signedRetention(m, disclosure, { claims: ["amount", "payer"] }),
      }),
      "two-faults",
    ),
  ];

  const keep = new Set<unknown>([m.policy]);
  for (const shape of ["getter", "throwing-getter", "prototype"] as const) {
    for (const at of fieldPaths(accepted, [], keep)) {
      cases.push({ id: `${shape} ${at}`, family: shape, tree: accepted, at, shape, changedPrototypes: false });
    }
  }
  const revokedAt = [
    "",
    "opening",
    "opening.claims",
    "disclosure",
    "disclosure.receipt",
    "disclosure.receipt.claims",
    "retention",
    "retention.claims",
    "pins",
    "pins.issuerRootPem",
    "heldReceiptHashes",
    "policy",
  ];
  for (const at of revokedAt) {
    cases.push({ id: `revoked ${at === "" ? "input" : at}`, family: "revoked", tree: accepted, at, shape: "revoked", changedPrototypes: false });
  }
  for (const base of ["accepted-no-retention", "accepted-retention", "findings-claims-exceed-check", "refused-pq-half-removed"]) {
    const tree = cases.find((c) => c.id === base)!.tree;
    cases.push({ id: `changed-prototypes ${base}`, family: "changed-prototypes", tree, at: "", shape: "plain", changedPrototypes: true });
  }
  return cases;
}

/** The part of verifyDisclosureRecord's result that does not depend on the keys of one run. */
export function recordSummary(result: unknown): { ok: boolean; code?: string; keys?: string[] } {
  const r = result as { ok: boolean; code?: string };
  return r.ok ? { ok: true, keys: Object.keys(r).sort() } : { ok: false, code: r.code! };
}
