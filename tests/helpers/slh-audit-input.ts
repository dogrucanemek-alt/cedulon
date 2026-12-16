/**
 * The inputs of the SLH-DSA audit member tests: one hybrid window that
 * passes, the policy configurations with and without `checkpointSlh`, the
 * members as property descriptors (so that a getter can be presented), and
 * the three entries that take them. Every key is made when `fx()` is first
 * called, never when the module loads.
 */
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { openedWindow, roles } from "./pq-audit-corpus.ts";

export type Rec = Record<string, unknown>;
export type Report = { ok: boolean; findings: Rec[] };
export type Outcome = { report: Report } | { thrown: string };

/** The entries of one build of `@cedulon/audit`. */
export type AuditApi = {
  audit: unknown;
  auditHybrid: unknown;
  auditWindowsHybrid: unknown;
};

function slhPublicKeyPem(): string {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject };
  return generate("slh-dsa-sha2-256s").publicKey.export({ type: "spki", format: "pem" }).toString();
}

function makeFixture() {
  const opened = openedWindow(roles());
  const rail = generateExtractKeys();
  const extract = signRailExtract(
    {
      accountId: "acct",
      railId: "rail",
      windowStartMs: opened.start,
      windowEndMs: opened.end,
      settlements: [{ ...opened.settlement, beneficiary: opened.claims.payee }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct",
    railId: "rail",
    windowStartMs: opened.start,
    windowEndMs: opened.end,
  };
  const plain = opened.keys.policy as unknown as Rec;
  return {
    evidence: { receipt: opened.receipt, checkpoint: opened.checkpoint, anchor: opened.anchor, extract, trust },
    /** The policy configuration without `checkpointSlh`. */
    plain,
    /** The same configuration with an optional SLH-DSA signature under one pinned key. */
    withSlh: { ...plain, checkpointSlh: { pins: [{ slhDsaSpki: slhPublicKeyPem() }] } } as Rec,
  };
}

let fixture: ReturnType<typeof makeFixture> | undefined;

/** The fixture, made once on first use. */
export function fx(): ReturnType<typeof makeFixture> {
  fixture ??= makeFixture();
  return fixture;
}

/** The SLH-DSA members of one input, each as a property descriptor. */
export type Members = { checkpointSlh?: PropertyDescriptor; anchorCheckpointSlh?: PropertyDescriptor };

/** An own, enumerable data member. */
export function data(value: unknown): PropertyDescriptor {
  return { value, writable: true, enumerable: true, configurable: true };
}

/** A getter member that counts its calls in `reads`. */
export function getter(value: unknown, reads: { count: number }): PropertyDescriptor {
  return {
    get() {
      reads.count += 1;
      return value;
    },
    enumerable: true,
    configurable: true,
  };
}

function withMembers(target: Rec, members: Members, keys: ReadonlyArray<keyof Members>): Rec {
  for (const key of keys) {
    const desc = members[key];
    if (desc !== undefined) Object.defineProperty(target, key, desc);
  }
  return target;
}

export function slhObject(hex = "00"): Rec {
  return { slh: 1, slhCoseHex: hex };
}

export function objects(count: number): Rec[] {
  return Array.from({ length: count }, () => slhObject());
}

/** A list of `count` objects whose index 0 is a getter that counts its calls in `reads`. */
export function listWithGetterAtZero(count: number, reads: { count: number }): unknown[] {
  const list: unknown[] = objects(count);
  Object.defineProperty(list, "0", getter(slhObject(), reads));
  return list;
}

export type Entry = {
  name: string;
  /** The id of the list member in a refusal, and of `checkpoints` in the same place. */
  listId: string;
  checkpointsId: string;
  /** A fresh input with the members on the objects that hold them. `checkpoints` replaces the checkpoint list. */
  input(members: Members, checkpoints?: unknown): Rec;
  run(api: AuditApi, input: unknown, policy: unknown): Report;
};

function evidence(): ReturnType<typeof fx>["evidence"] {
  return structuredClone(fx().evidence);
}

function singleInput(members: Members, checkpoints?: unknown): Rec {
  const e = evidence();
  const input: Rec = {
    receipts: [e.receipt],
    checkpoints: checkpoints === undefined ? [e.checkpoint] : checkpoints,
    anchorCheckpoint: e.anchor,
    extract: e.extract,
    trust: e.trust,
  };
  return withMembers(input, members, ["checkpointSlh", "anchorCheckpointSlh"]);
}

function windowsInput(members: Members, checkpoints?: unknown): Rec {
  const e = evidence();
  const window = withMembers(
    { receipts: [e.receipt], checkpoints: checkpoints === undefined ? [e.checkpoint] : checkpoints, extract: e.extract },
    members,
    ["checkpointSlh"],
  );
  return withMembers({ windows: [window], anchorCheckpoint: e.anchor, trust: e.trust }, members, ["anchorCheckpointSlh"]);
}

type Two = (input: unknown, policy: unknown) => Report;
type Three = (input: unknown, policy: unknown, records: unknown) => Report;

/** `audit(input, policy)` and `auditHybrid` take one input; `auditWindowsHybrid` takes the list in its window. */
export const ENTRIES: readonly Entry[] = [
  {
    name: "audit(input, policy)",
    listId: "checkpointSlh",
    checkpointsId: "checkpoints",
    input: singleInput,
    run: (api, input, policy) => (api.audit as Two)(input, policy),
  },
  {
    name: "auditHybrid",
    listId: "checkpointSlh",
    checkpointsId: "checkpoints",
    input: singleInput,
    run: (api, input, policy) => (api.auditHybrid as Three)(input, policy, {}),
  },
  {
    name: "auditWindowsHybrid",
    listId: "windows[0].checkpointSlh",
    checkpointsId: "windows[0].checkpoints",
    input: windowsInput,
    run: (api, input, policy) => (api.auditWindowsHybrid as Three)(input, policy, {}),
  },
];

/** The report, or the message of the exception. */
export function outcome(run: () => Report): Outcome {
  try {
    return { report: run() };
  } catch (err) {
    return { thrown: err instanceof Error ? err.message : String(err) };
  }
}
