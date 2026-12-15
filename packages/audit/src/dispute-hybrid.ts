/**
 * Dispute report with a hybrid opening and a hybrid retention statement. The
 * presented records come in `input`; the caller's pairs come in `trust`, the
 * second argument, and never from the input.
 */
import { HybridPolicy, isPinnedPolicy } from "@cedulon/cose";
import {
  verifyDisclosureRecordWithHybridOpening,
  verifyHybridRecipientRetention,
  type DisclosurePairResult,
  type DisclosureRecord,
  type HybridDisputeOpening,
  type HybridDisputeRoots,
  type HybridRecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";
import {
  refused,
  retentionReport,
  retentionUnstated,
  verifiedFacts,
  type DisputeReport,
  type DisputeVerified,
} from "./dispute.ts";

/**
 * The presented records and the caller's held receipt hashes, as in
 * `DisputeInput`, without its trust: a member named `pins`, `roots`,
 * `policy`, or `recipientPolicy`, own or inherited, is
 * `dispute-trust-not-input`.
 */
export type HybridDisputeInput = {
  opening: HybridDisputeOpening;
  disclosure: DisclosureRecord;
  retention?: HybridRecipientRetention;
  heldReceiptHashes: readonly string[];
};

/**
 * The verifier's pairs, each a policy `createHybridPolicy` built: the roots of
 * the opening, the sender's pair that verifies the disclosure record, and the
 * recipient's pair, required when a retention statement is presented.
 */
export type HybridDisputeTrust = {
  roots: HybridDisputeRoots;
  policy: HybridPolicy;
  recipientPolicy?: HybridPolicy;
};

/** What verification established, for a report whose `ok` is true. */
export type HybridDisputeVerified = DisputeVerified & {
  /** The sender's pair that verified the record: the `trust.policy` value, as it was read once. */
  policy: HybridPolicy;
};

export type HybridDisputeStructuredResult = {
  /** The report `verifyDisputeHybrid` returns for the same input and trust. */
  report: DisputeReport;
  /** Set only when `report.ok` is true; null for every report whose `ok` is false, with or without `refused`. */
  verified: HybridDisputeVerified | null;
};

const TRUST_MEMBERS: readonly string[] = ["roots", "policy", "recipientPolicy"];
const ROOT_MEMBERS: readonly string[] = ["issuer", "payee", "arbiter"];
const INPUT_MEMBERS: readonly string[] = ["opening", "disclosure", "retention", "heldReceiptHashes"];
/** Trust names the input may not carry, own or on its prototype chain. */
const TRUST_NAMES: readonly string[] = ["pins", "roots", "policy", "recipientPolicy"];
/** Prototype levels walked for trust names; a longer chain is not plain input. */
const CHAIN_MAX = 256;

/** The trust as read once: `roots` is a frozen copy, so no later step reads the caller's object again. */
type TrustRead = { roots: HybridDisputeRoots; policy: HybridPolicy; recipientPolicy: HybridPolicy | undefined };

type Presented = { opening: unknown; disclosure: unknown; retention: unknown; heldReceiptHashes: unknown };

/** Values the inner path verified or read once, kept for the structured twin. */
type HybridKept = {
  record: Extract<DisclosurePairResult, { ok: true }> | null;
  retention: RetentionClaims | null;
  policy: HybridPolicy | null;
};

/** A policy `createHybridPolicy` built: pinned, and an instance of the class. Nothing on the value is read. */
function builtPolicy(value: unknown): value is HybridPolicy {
  if (value === null || typeof value !== "object") return false;
  return isPinnedPolicy(value as HybridPolicy) && value instanceof HybridPolicy;
}

function plainPrototype(proto: object | null): boolean {
  return proto === Object.prototype || proto === null;
}

/**
 * The members of `trust` or of `roots`: a plain object whose own keys are
 * among `names`, each an enumerable own data member. A getter is never
 * called. A member whose value is `undefined` is absent. Null when a rule
 * fails.
 */
function containerMembers(value: unknown, names: readonly string[]): Map<string, unknown> | null {
  if (value === null || typeof value !== "object") return null;
  if (!plainPrototype(Reflect.getPrototypeOf(value))) return null;
  const keys = Reflect.ownKeys(value);
  for (const key of keys) {
    if (typeof key !== "string" || !names.includes(key)) return null;
  }
  const members = new Map<string, unknown>();
  for (const key of keys as string[]) {
    const desc = Reflect.getOwnPropertyDescriptor(value, key);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
    if (desc.value !== undefined) members.set(key, desc.value);
  }
  return members;
}

/**
 * `trust` read once, before any evidence: `trust` and `roots` are plain
 * containers of their own members, `roots.issuer` and `policy` are present,
 * and every policy given is one `createHybridPolicy` built. Null for
 * `hybrid-policy-invalid`, also when a Proxy trap throws.
 */
function readTrust(trust: unknown): TrustRead | null {
  try {
    const members = containerMembers(trust, TRUST_MEMBERS);
    if (members === null) return null;
    const roots = containerMembers(members.get("roots"), ROOT_MEMBERS);
    if (roots === null || !roots.has("issuer")) return null;
    const copy = Object.create(null) as HybridDisputeRoots;
    for (const name of ROOT_MEMBERS) {
      if (!roots.has(name)) continue;
      const value = roots.get(name);
      if (!builtPolicy(value)) return null;
      Object.defineProperty(copy, name, { value, enumerable: true, writable: false, configurable: false });
    }
    const policy = members.get("policy");
    if (!builtPolicy(policy)) return null;
    const recipientPolicy = members.get("recipientPolicy");
    if (recipientPolicy !== undefined && !builtPolicy(recipientPolicy)) return null;
    return { roots: Object.freeze(copy), policy, recipientPolicy };
  } catch {
    return null;
  }
}

/**
 * Whether the input or an object on its prototype chain below
 * `Object.prototype` has an own member with a trust name, whatever its value.
 * No member is read. Null when the chain is longer than `CHAIN_MAX`.
 */
function trustOnInput(input: object, proto: object | null): boolean | null {
  let cur: object | null = input;
  let next = proto;
  for (let level = 0; cur !== null && cur !== Object.prototype; level += 1) {
    if (level === CHAIN_MAX) return null;
    for (const name of TRUST_NAMES) {
      if (Object.hasOwn(cur, name)) return true;
    }
    cur = next;
    next = cur === null || cur === Object.prototype ? null : Reflect.getPrototypeOf(cur);
  }
  return false;
}

/**
 * The input's members, each read once by its descriptor: a plain object
 * whose own members are enumerable data, with string keys only. A getter is
 * never called. `opening`, `disclosure`, and `heldReceiptHashes` are
 * required; `retention` whose value is `undefined` is absent; another member
 * is not read further. Null for `dispute-shape`.
 */
function readInput(input: object, proto: object | null): Presented | null {
  if (!plainPrototype(proto)) return null;
  const members = new Map<string, unknown>();
  for (const key of Reflect.ownKeys(input)) {
    if (typeof key !== "string") return null;
    const desc = Reflect.getOwnPropertyDescriptor(input, key);
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
    if (INPUT_MEMBERS.includes(key) && desc.value !== undefined) members.set(key, desc.value);
  }
  if (!members.has("opening") || !members.has("disclosure") || !members.has("heldReceiptHashes")) return null;
  return {
    opening: members.get("opening"),
    disclosure: members.get("disclosure"),
    retention: members.get("retention"),
    heldReceiptHashes: members.get("heldReceiptHashes"),
  };
}

/**
 * The disclosure a retention statement is checked against: the classic
 * octets the record verification established, not a second read of the
 * presented record.
 */
function verifiedDisclosure(coseBytes: Uint8Array): DisclosureRecord {
  const receipt = Object.create(null) as object;
  Object.defineProperty(receipt, "coseHex", { value: Buffer.from(coseBytes).toString("hex"), enumerable: true });
  const disclosure = Object.create(null) as object;
  Object.defineProperty(disclosure, "receipt", { value: Object.freeze(receipt), enumerable: true });
  return Object.freeze(disclosure) as DisclosureRecord;
}

function keep<K extends keyof HybridKept>(kept: HybridKept, key: K, value: HybridKept[K]): void {
  Object.defineProperty(kept, key, { value, enumerable: true, writable: true, configurable: true });
}

function verifyDisputeHybridInner(input: unknown, trust: unknown, kept?: HybridKept): DisputeReport {
  const trusted = readTrust(trust);
  if (trusted === null) return refused("hybrid-policy-invalid");
  if (input === null || typeof input !== "object") return refused("dispute-shape");
  const proto = Reflect.getPrototypeOf(input);
  const carried = trustOnInput(input, proto);
  if (carried === null) return refused("dispute-shape");
  if (carried) return refused("dispute-trust-not-input");
  const presented = readInput(input, proto);
  if (presented === null) return refused("dispute-shape");
  const disclosed = verifyDisclosureRecordWithHybridOpening(
    presented.disclosure as DisclosureRecord,
    presented.opening as HybridDisputeOpening,
    trusted.policy,
    trusted.roots,
    presented.heldReceiptHashes as readonly string[],
  );
  if (!disclosed.ok) return refused(disclosed.code);
  if (kept !== undefined) {
    keep(kept, "record", disclosed);
    keep(kept, "policy", trusted.policy);
  }
  if (presented.retention === undefined) return retentionUnstated(disclosed.claims);
  // The recipient's pair comes from the trust only; without it no signature on the statement is the recipient's.
  if (trusted.recipientPolicy === undefined) return refused("retention-signature");
  const stated = verifyHybridRecipientRetention(
    presented.retention as HybridRecipientRetention,
    verifiedDisclosure(disclosed.coseBytes),
    trusted.recipientPolicy,
  );
  // A statement no pair of the recipient's policy pins is not signed by the recipient.
  if (!stated.ok && stated.code === "issuer-key-mismatch") return refused("retention-signature");
  return retentionReport(disclosed, stated, kept === undefined ? undefined : (statement) => keep(kept, "retention", statement));
}

/**
 * The dispute report for a hybrid opening, a disclosure record, and, when the
 * recipient stated it, a hybrid retention statement, under the caller's
 * `trust`. `trust` is read once, before any evidence; a getter on it or on
 * `roots` is never called, and a container or policy that breaks the
 * contract is `hybrid-policy-invalid`. Trust carried in the input is
 * `dispute-trust-not-input`. The 0.23.0 report conversion applies; a
 * retention statement without `trust.recipientPolicy`, or by a pair that
 * policy does not pin, is `retention-signature`. Does not throw.
 */
export function verifyDisputeHybrid(input: HybridDisputeInput, trust: HybridDisputeTrust): DisputeReport {
  try {
    return verifyDisputeHybridInner(input, trust);
  } catch {
    return refused("dispute-shape");
  }
}

/**
 * `verifyDisputeHybrid` with what verification established. The same input,
 * the same reads, and the same report, through the same inner path. The
 * verified facts are returned only when the report's `ok` is true, with the
 * sender's policy as `trust` held it; a report whose `ok` is false carries
 * none.
 */
export function verifyDisputeHybridStructured(
  input: HybridDisputeInput,
  trust: HybridDisputeTrust,
): HybridDisputeStructuredResult {
  const kept: HybridKept = { record: null, retention: null, policy: null };
  let report: DisputeReport;
  try {
    report = verifyDisputeHybridInner(input, trust, kept);
  } catch {
    report = refused("dispute-shape");
  }
  if (report.ok !== true || kept.record === null || kept.policy === null) return { report, verified: null };
  return { report, verified: { ...verifiedFacts(kept.record, kept.retention), policy: kept.policy } };
}
