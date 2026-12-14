import { types } from "node:util";
import {
  CBOR_MAX_BYTES,
  CTY_BLINDED_RECEIPT,
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  isBlindedHybridClassic,
  verifyPqHalf,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqHalfResult,
} from "@cedulon/cose";
import {
  strictHexBytes,
  type HybridCheckpoint,
  type InclusionReceipt,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { sha256Hex, type HybridReceipt, type SignedReceipt } from "@cedulon/receipts";
import type { AuditInput } from "./index.ts";
import { ownField, presentErasureRecords } from "./erasure-review.ts";
import { stampIntentionalThrow } from "./intentional-throw.ts";

/** Hex characters, classic and PQ together, before any evidence decode. */
export const HYBRID_AUDIT_HEX_BUDGET = 64 * 1024 * 1024;

/** One issuer envelope, in hex characters. Same cap as `@cedulon/cose`. */
const ENVELOPE_HEX_MAX = 2 * CBOR_MAX_BYTES;

export type HybridSpendReceipt = HybridReceipt | SignedReceipt;
export type HybridSpendCheckpoint = HybridCheckpoint | SignedCheckpoint;

/** Inclusion receipt whose attached body may be a hybrid checkpoint. The witness envelope stays classic. */
export type HybridInclusionReceipt = Omit<InclusionReceipt, "checkpoint"> & {
  checkpoint?: HybridSpendCheckpoint;
};

/**
 * Spend-only audit input. `profile` and `issuerTrust` are absent on purpose:
 * the issuer root for the window is the `HybridPolicyConfig` passed beside it.
 * Classic objects are accepted so a stripped or legacy half can be refused by name.
 */
export type HybridAuditInput = Omit<
  AuditInput,
  "receipts" | "checkpoints" | "anchorCheckpoint" | "inclusionReceipts" | "profile" | "issuerTrust"
> & {
  receipts: HybridSpendReceipt[];
  checkpoints: HybridSpendCheckpoint[];
  anchorCheckpoint?: HybridSpendCheckpoint;
  inclusionReceipts?: HybridInclusionReceipt[];
};

/** A finding the hybrid layer adds in front of the classic report. */
export type HybridFinding = {
  code: "pq-signature-missing" | "pq-signature-bad" | "pq-suite-mismatch" | "pq-unsupported-runtime" | "issuer-key-mismatch";
  id: string;
  detail: string;
};

type Malformed = { code: "presented-object-malformed"; id: string; detail: string };

export type HybridLayer =
  | { ok: false; finding: Malformed }
  | {
      ok: true;
      /** The classic audit input: the caller's members, accepted classic objects, the policy's Ed25519 keys. */
      classic: AuditInput;
      findings: HybridFinding[];
      submittedReceipts: number;
    };

type Role = "receipt" | "checkpoint";

const EVIDENCE_KEYS = new Set(["receipts", "checkpoints", "anchorCheckpoint", "inclusionReceipts"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** An own data property, read once. An accessor is not called and an inherited member is absent. */
function ownData(value: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  return desc !== undefined && "value" in desc ? desc.value : undefined;
}

function presentOnChain(value: object, key: string): boolean {
  for (
    let cur: object | null = value;
    cur !== null && cur !== Object.prototype;
    cur = Object.getPrototypeOf(cur) as object | null
  ) {
    if (Object.hasOwn(cur, key)) return true;
  }
  return false;
}

function malformed(id: string, detail: string): { ok: false; finding: Malformed } {
  return { ok: false, finding: { code: "presented-object-malformed", id, detail } };
}

/** Bounds on the data walk: nesting depth and objects visited. */
const DATA_DEPTH_MAX = 256;
const DATA_OBJECTS_MAX = 4_000_000;

function throwDataTooLarge(axis: string, count: number, max: number): never {
  const err = new Error(`audit-too-large: hybrid-${axis} ${count} > ${max}; split the window`) as Error & {
    code: string;
  };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

/**
 * The hybrid audit takes data: plain objects (prototype `Object.prototype` or
 * `null`), arrays, and primitives, each member an own data property. No proxy,
 * accessor, function, symbol key or other prototype is accepted, so no caller
 * code runs while the audit reads, and every value read is the value judged.
 * JSON input within the walk bounds always passes.
 */
function isPlainData(root: unknown): boolean {
  const seen = new Set<object>();
  const stack: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop()!;
    if (typeof value === "function") return false;
    if (value === null || typeof value !== "object") continue;
    if (types.isProxy(value)) return false;
    if (seen.has(value)) continue;
    seen.add(value);
    if (seen.size > DATA_OBJECTS_MAX) throwDataTooLarge("objects", seen.size, DATA_OBJECTS_MAX);
    if (depth > DATA_DEPTH_MAX) throwDataTooLarge("depth", depth, DATA_DEPTH_MAX);
    const proto = Object.getPrototypeOf(value) as unknown;
    if (Array.isArray(value)) {
      if (proto !== Array.prototype) return false;
      if (value.length > DATA_OBJECTS_MAX) throwDataTooLarge("array-length", value.length, DATA_OBJECTS_MAX);
    } else if (proto !== Object.prototype && proto !== null) {
      return false;
    }
    const array = Array.isArray(value);
    for (const key of Reflect.ownKeys(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key)!;
      if (!("value" in desc)) return false;
      // JSON has no symbol keys.
      if (typeof key !== "string") return false;
      // A JSON array has indices and `length`, nothing named: a named member
      // could later be read by name without its PQ half being judged.
      if (array && key !== "length" && !isArrayIndex(key)) return false;
      stack.push({ value: desc.value, depth: depth + 1 });
    }
  }
  return true;
}

function isArrayIndex(key: string): boolean {
  return /^(?:0|[1-9][0-9]*)$/.test(key) && Number(key) < 4294967295;
}

function throwHybridTooLarge(count: number): never {
  const err = new Error(
    `audit-too-large: hybrid-hex ${count} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
  ) as Error & { code: string };
  err.code = "audit-too-large";
  stampIntentionalThrow(err);
  throw err;
}

/**
 * An evidence list, read once and the way the classic audit reads it, an
 * inherited member included. `"absent"` for undefined or null.
 */
function memberList(input: Record<string, unknown>, key: string): unknown[] | "absent" | "not-array" {
  const value = input[key];
  if (value === undefined || value === null) return "absent";
  return Array.isArray(value) ? value : "not-array";
}

/**
 * Every index of a list as own data, holes included as undefined. Not
 * `Array.prototype.map`: it skips holes and reads an inherited index with a get.
 */
function ownItems(list: unknown[]): unknown[] {
  const out: unknown[] = [];
  for (let index = 0; index < list.length; index += 1) {
    out.push(ownData(list, String(index)));
  }
  return out;
}

/** Erasure records are charged on the same hex budget as the other evidence. An empty list is nothing. */
function erasureChargeItems(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.length === 0 ? [] : ownItems(value);
  return [value];
}

/** The same object with one member replaced or removed, keeping its prototype and other members. */
function withMember(rec: Record<string, unknown>, key: string, value: unknown, keep: boolean): Record<string, unknown> {
  const out = Object.create(Object.getPrototypeOf(rec)) as Record<string, unknown>;
  const descs = Object.getOwnPropertyDescriptors(rec);
  delete (descs as Record<string, PropertyDescriptor>)[key];
  Object.defineProperties(out, descs);
  if (keep) {
    Object.defineProperty(out, key, { value, writable: true, enumerable: true, configurable: true });
  }
  return out;
}

/** The record without its body, an inherited `checkpoint` shadowed by own undefined data. */
function stripBody(rec: Record<string, unknown>): Record<string, unknown> {
  return withMember(rec, "checkpoint", undefined, true);
}

function findingOf(verdict: Exclude<PqHalfResult, { ok: true }>, id: string): HybridFinding {
  switch (verdict.code) {
    case "pq-signature-missing":
    case "pq-signature-bad":
    case "pq-suite-mismatch":
    case "pq-unsupported-runtime":
    case "issuer-key-mismatch":
      return { code: verdict.code, id, detail: verdict.detail };
    default:
      return { code: "pq-suite-mismatch", id, detail: verdict.detail };
  }
}

/**
 * The classic COSE octets of one checkpoint envelope, decoded from the hex
 * already read: at most one issuer envelope, then `strictHexBytes`, which
 * refuses upper case, an odd length and a suffix it cannot read. Null otherwise.
 */
function octetsOfHex(hex: unknown): Buffer | null {
  if (typeof hex !== "string" || hex.length === 0 || hex.length > ENVELOPE_HEX_MAX) return null;
  return strictHexBytes(hex);
}

/** The same octets: the lengths first, then every octet. */
function sameOctets(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) {
    if (a[index] !== b[index]) return false;
  }
  return true;
}

function isWrapperShape(body: Record<string, unknown>): boolean {
  return Object.hasOwn(body, "hybrid") || Object.hasOwn(body, "pqCoseHex") || isRecord(ownData(body, "checkpoint"));
}

/**
 * Sum the issuer hex envelopes, classic and PQ, and stop before any decode
 * once the budget is crossed. Witness COSE is not an issuer envelope.
 */
function chargeHexBudget(objects: unknown[]): void {
  let total = 0;
  const add = (value: unknown): void => {
    if (typeof value !== "string") return;
    total += value.length;
    if (total > HYBRID_AUDIT_HEX_BUDGET) throwHybridTooLarge(total);
  };
  for (const evidence of objects) {
    if (!isRecord(evidence)) continue;
    add(ownData(evidence, "coseHex"));
    add(ownData(evidence, "pqCoseHex"));
    for (const key of ["receipt", "checkpoint"]) {
      const nested = ownData(evidence, key);
      if (isRecord(nested)) add(ownData(nested, "coseHex"));
    }
  }
}

/**
 * The thin hybrid layer. It reads the caller's input once, applies the classic
 * count caps and the hybrid hex budget before anything is decoded, judges only
 * the post-quantum half of each object, and returns the classic audit input:
 * the caller's other members as read, the classic object of every accepted
 * wrapper by reference, the refused ones left out, and the policy's Ed25519
 * keys as the issuer pin. The classic audit then decides everything classic.
 */
export function prepareHybridLayer(
  input: unknown,
  policy: HybridPolicy,
  assertBounds: (input: AuditInput) => void,
): HybridLayer {
  // Data first: after this check nothing the audit reads can run caller code.
  if (!isPlainData(input)) return malformed("input", "not-data");
  if (!isRecord(input)) throw new TypeError("hybrid audit input is not an object");
  if (presentOnChain(input, "issuerTrust")) return malformed("issuerTrust", "hybrid-issuer-trust");
  if (presentOnChain(input, "profile")) return malformed("profile", "hybrid-profile");
  const receipts = memberList(input, "receipts");
  if (!Array.isArray(receipts)) return malformed("receipts", "not-array");
  const checkpoints = memberList(input, "checkpoints");
  if (!Array.isArray(checkpoints)) return malformed("checkpoints", "not-array");
  // A witness list that is not a list carries no evidence: the classic audit
  // receives it as presented and answers as it does without a policy.
  const inclusions = memberList(input, "inclusionReceipts");
  // The classic audit uses an anchor only when the member is truthy.
  const anchorValue = input.anchorCheckpoint;
  const anchor = anchorValue ? anchorValue : undefined;

  // The one read of the caller's other members, as a spread would read them.
  // The classic audit receives these values, not the caller's object. The
  // evidence members are read above as own data and are not read again here.
  const classic: Record<string, unknown> = {};
  for (const key of Object.keys(input)) {
    if (EVIDENCE_KEYS.has(key)) continue;
    Object.defineProperty(classic, key, {
      value: input[key],
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  // The pair is the second argument. A policy field on the copy is not a way
  // to name a different one. A field the copy lacks was not presented.
  if (Object.hasOwn(classic, "erasurePolicy")) return malformed("erasurePolicy", "erasure-policy-not-input");

  // Counts before anything is decoded, hashed or verified.
  assertBounds({
    ...classic,
    receipts,
    checkpoints,
    ...(Array.isArray(inclusions) ? { inclusionReceipts: inclusions } : {}),
  } as unknown as AuditInput);

  const receiptItems = ownItems(receipts);
  const checkpointItems = ownItems(checkpoints);
  const inclusionItems = Array.isArray(inclusions) ? ownItems(inclusions) : [];
  // Each attached body is read once, the way the classic witness check reads
  // it, an inherited or computed member included. What is judged here is what
  // the classic audit receives: the record is rebuilt with that value as data
  // whenever the caller's member is not already own data.
  const inclusionBodies = inclusionItems.map((rec) => (isRecord(rec) ? rec.checkpoint : undefined));

  const empty =
    receiptItems.length === 0 &&
    checkpointItems.length === 0 &&
    anchor === undefined &&
    inclusionBodies.every((body) => !isRecord(body));
  if (empty) return malformed("input", "hybrid-evidence-empty");

  // Length once, then own data. The charge and the classic review both see this list.
  const presentedRecords = presentErasureRecords(ownField(classic, "erasureRecords"));
  if (presentedRecords !== undefined) {
    Object.defineProperty(classic, "erasureRecords", {
      value: presentedRecords,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  // A HybridPolicy is a class. It stays off the caller's object, which the
  // plain-data walk already accepted, and is attached here for the classic
  // review of erasure records. defineProperty does not run an inherited setter.
  const recordsPresent =
    presentedRecords !== undefined && !(Array.isArray(presentedRecords) && presentedRecords.length === 0);
  if (recordsPresent) {
    Object.defineProperty(classic, "erasurePolicy", {
      value: policy,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  chargeHexBudget([
    ...receiptItems,
    ...checkpointItems,
    anchor,
    ...inclusionBodies,
    ...erasureChargeItems(presentedRecords),
  ]);

  const cache = new Map<string, HybridVerifyResult>();
  const findings: HybridFinding[] = [];
  const take = (evidence: unknown, role: Role, id: string): Record<string, unknown> | undefined => {
    const expectedContentType =
      role === "checkpoint" ? CTY_CHECKPOINT : isBlindedHybridClassic(evidence) ? CTY_BLINDED_RECEIPT : CTY_RECEIPT;
    const verdict = verifyPqHalf(evidence, policy, role, expectedContentType, cache);
    if (!verdict.ok) {
      findings.push(findingOf(verdict, id));
      return undefined;
    }
    // isPlainData already refused accessors and proxies. The classic audit
    // receives this object by reference, including an own "__proto__" member.
    return verdict.inner;
  };

  const classicReceipts: unknown[] = [];
  let submittedReceipts = 0;
  receiptItems.forEach((evidence, index) => {
    if (isRecord(evidence)) submittedReceipts += 1;
    const inner = take(evidence, "receipt", `receipts[${index}]`);
    if (inner) classicReceipts.push(inner);
  });

  const classicCheckpoints: unknown[] = [];
  // Each checkpoint whose PQ half verified, by the SHA-256 of its classic COSE
  // octets. What is kept is the hex value read here, already charged to the
  // hex budget, so nothing is copied or held beyond it; its octets are decoded
  // again only to be compared. The digest only finds the candidates in one
  // lookup instead of a scan; equal octets decide.
  const verifiedCheckpointHex = new Map<string, string[]>();
  const rememberCheckpoint = (inner: Record<string, unknown>): void => {
    const hex = ownData(inner, "coseHex");
    if (typeof hex !== "string") return;
    const octets = octetsOfHex(hex);
    if (octets === null) return;
    const digest = sha256Hex(octets);
    const known = verifiedCheckpointHex.get(digest);
    if (known === undefined) verifiedCheckpointHex.set(digest, [hex]);
    else known.push(hex);
  };
  const isVerifiedCheckpoint = (octets: Buffer | null): boolean => {
    if (octets === null) return false;
    const known = verifiedCheckpointHex.get(sha256Hex(octets));
    if (known === undefined) return false;
    return known.some((hex) => {
      const verified = octetsOfHex(hex);
      return verified !== null && sameOctets(verified, octets);
    });
  };
  checkpointItems.forEach((evidence, index) => {
    const inner = take(evidence, "checkpoint", `checkpoints[${index}]`);
    if (!inner) return;
    classicCheckpoints.push(inner);
    rememberCheckpoint(inner);
  });

  if (anchor !== undefined) {
    const inner = take(anchor, "checkpoint", "anchor");
    if (inner) {
      classic.anchorCheckpoint = inner;
      rememberCheckpoint(inner);
    }
  }

  if (Array.isArray(inclusions)) {
    const entries: Array<Record<string, unknown> | undefined> = new Array(inclusionItems.length);
    const classicBodies: number[] = [];
    inclusionItems.forEach((rec, index) => {
      // A record or body that is not an object carries no checkpoint. The
      // classic audit reads it as it would without a policy.
      const body = inclusionBodies[index];
      if (!isRecord(rec) || !isRecord(body)) {
        entries[index] = rec as Record<string, unknown> | undefined;
        return;
      }
      const id = `inclusionReceipts[${index}].checkpoint`;
      if (!isWrapperShape(body)) {
        classicBodies.push(index);
        return;
      }
      const inner = take(body, "checkpoint", id);
      if (inner) rememberCheckpoint(inner);
      entries[index] = inner ? withMember(rec, "checkpoint", inner, true) : stripBody(rec);
    });
    // A classic body whose COSE octets equal those of a checkpoint whose PQ
    // half verified is that checkpoint, and stays as presented. Any other
    // classic body has no PQ half and is not used.
    for (const index of classicBodies) {
      const rec = inclusionItems[index] as Record<string, unknown>;
      const body = inclusionBodies[index] as Record<string, unknown>;
      const id = `inclusionReceipts[${index}].checkpoint`;
      const hex = ownData(body, "coseHex");
      if (isVerifiedCheckpoint(octetsOfHex(hex))) {
        entries[index] = rec;
        continue;
      }
      findings.push(
        typeof hex === "string" && hex.length > ENVELOPE_HEX_MAX
          ? { code: "pq-suite-mismatch", id, detail: "classic-hex-too-long" }
          : { code: "pq-signature-missing", id, detail: "legacy-object" },
      );
      entries[index] = stripBody(rec);
    }
    classic.inclusionReceipts = entries;
  }

  if (inclusions === "not-array") classic.inclusionReceipts = input.inclusionReceipts;
  classic.receipts = classicReceipts;
  classic.checkpoints = classicCheckpoints;
  classic.issuerTrust = { publicKeyPem: policy.classicIssuerKeys() };

  return {
    ok: true,
    classic: classic as unknown as AuditInput,
    findings,
    submittedReceipts,
  };
}
