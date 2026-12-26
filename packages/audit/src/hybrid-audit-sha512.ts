/**
 * SHA-512 hybrid audit: input types, options, checks 2 to 8, and the
 * verified objects. The internal entry is
 * `@cedulon/audit/hybrid-audit-sha512` under the `cedulon-internal`
 * condition only. The package root loads this module and runs it from
 * `auditHybrid` when `records.identity` or `records.anchorIssuer` holds a
 * value other than `undefined`.
 *
 * The run builds one classic half per verified object and audits them
 * under a SHA-512 identity. Hybrid effect extracts (`records.effect`)
 * stay refused until a later part. Windows, witness, `layer2`, inclusion
 * receipts and erasure records are not supported on this entry.
 */
import { createPublicKey } from "node:crypto";
import { types } from "node:util";
import {
  decodeCoseSign1,
  hexToBytes,
  policyHasCheckpointSlh,
  toSpkiDer,
  type HybridPolicy,
  type HybridVerifiedPair,
} from "@cedulon/cose";
import { checkpointFromCborSha512, decisionRecordFromCborSha512 } from "@cedulon/cose/sha512";
import type { SignedCheckpoint } from "@cedulon/checkpoint";
import {
  checkpointHashSha512,
  findCheckpointChainBreakSha512,
  verifyHybridCheckpointSha512WithClassic,
} from "@cedulon/checkpoint/sha512";
import type { SignedEffectExtract } from "@cedulon/effect-extract";
import { effectExtractEncodeRefusalSha512, verifyEffectExtractSha512 } from "@cedulon/effect-extract/sha512";
import {
  decisionRecordFromCbor,
  decisionRecordHash,
  verifyDecisionRecord,
  type DecisionRecordClaims,
  type HybridDecisionRecord,
  type SignedDecisionRecord,
} from "@cedulon/core";
import {
  HASH_HEX_SHA512_RE,
  decisionRecordHashSha512,
  hashClaimRefusalSha512,
  verifyHybridDecisionRecordSha512WithClassic,
} from "@cedulon/core/sha512";
import { ownField } from "./erasure-review.ts";
import {
  AUDIT_MAX_RECEIPTS,
  assertAuditBounds,
  assertCheckpointSlhBound,
  createdHybridPolicy,
  throwAuditTooLarge,
} from "./bounds.ts";
import {
  HYBRID_RECORD_MEMBERS_SHA512,
  chargeHexBudget,
  createHybridRun,
  finishHybridLayerToday,
  hybridFindingOf,
  judgeAnchorSlh,
  judgeManifest,
  judgeSlhObjects,
  prepareHybridLayerPreEvidence,
  readHybridRecordOptions,
  SLH_IDS,
  sha512CoreFns,
  startVerdicts,
  type AcceptedCheckpoint,
  type HybridFinding,
  type HybridLayer,
  type HybridRecordOptions,
  type HybridRecordPairs,
  type HybridRecordsAuditInput,
} from "./hybrid-audit.ts";
import { isIntentionalThrow, withIntentionalThrowScope } from "./intentional-throw.ts";
import { DECISION_PROFILE } from "./profiles/decision.ts";
// Loading this module loads the package root, which registers the core this
// module calls. The root also loads this module.
import "./index.ts";
import type { AuditInput, AuditReport, Finding as AuditFinding } from "./index.ts";

type Malformed = { code: "presented-object-malformed"; id: string; detail: string };

type Finding =
  | HybridFinding
  | Malformed
  | { code: "issuer-key-mismatch"; id: string; detail: string }
  | { code: "trust-key-unreadable"; id: string; detail: string }
  | { code: "pq-unsupported-runtime"; id: string; detail: string }
  | Pick<AuditFinding, "code" | "id" | "detail">;

/**
 * A decision record in the hybrid wrapper. Under `identity` its PQ half carries pair version 2.
 * Windows, hybrid effect extracts, witness, `layer2`, inclusion receipts and
 * erasure records are not supported on this input.
 */
export type HybridSha512AuditInput = Omit<HybridRecordsAuditInput, "receipts"> & {
  receipts: HybridDecisionRecord[];
  profile: typeof DECISION_PROFILE;
  /** 128 hex, or null. Absent means null. */
  prevRecordHash?: string | null;
  /** The classic (SHA-256 profile) decision records `anchorCheckpoint` counts, in ledger order. */
  anchorRecords?: SignedDecisionRecord[];
};

/**
 * The caller's pairs for a SHA-512 run: the seven members of
 * `HybridRecordOptions`, plus `identity` and optional `anchorIssuer`.
 * Windows, hybrid effect extracts, witness, `layer2`, inclusion receipts and
 * erasure records are not supported on these options.
 *
 * `rail`, `payee` and `holder` are accepted, and over valid SHA-512 decision
 * records they change no report: the decision profile has no rail extract, and
 * a record with a payee countersignature or a blinded presentation is refused
 * as a receipt. Under `strict`, a presented countersignature refuses the run
 * as `records.payee` / `strict-unpaired` without `payee`; with it, the record
 * is refused as a receipt.
 */
export type HybridSha512RecordOptions = HybridRecordOptions & {
  identity: "sha512";
  anchorIssuer?: { publicKeyPem: string | readonly string[] };
};

/**
 * The SHA-512 report. `anchorCoverage` is present only when `identity` is
 * given, `anchorRecords` is presented and the run passed every refusal
 * before evidence. Public `AuditReport` carries the same optional member.
 * Windows, hybrid effect extracts, witness, `layer2`, inclusion receipts
 * and erasure records are not supported on this report.
 */
export type HybridSha512AuditReport = AuditReport & {
  anchorCoverage?: "passed" | "failed";
};

type HeldOctets = { classicOctets: () => Uint8Array };

export type HybridSha512VerifiedRecord = HeldOctets & {
  readonly index: number;
  readonly claims: Readonly<DecisionRecordClaims>;
  readonly pair: HybridVerifiedPair;
  /** The `publicKeyPem` the record was presented with, read once with the object. */
  readonly publicKeyPem: unknown;
};

export type HybridSha512VerifiedCheckpoint = HeldOctets & {
  readonly index: number;
  readonly claims: Readonly<Record<string, unknown>>;
  readonly pair: HybridVerifiedPair;
  /** The `publicKeyPem` the checkpoint was presented with, read once with the object. */
  readonly publicKeyPem: unknown;
};

export type HybridSha512VerifiedAnchorRecord = HeldOctets & {
  readonly index: number;
  readonly claims: Readonly<DecisionRecordClaims>;
  readonly key: string;
};

export type HybridSha512Prepared = {
  readonly records: readonly HybridSha512VerifiedRecord[];
  readonly checkpoints: readonly HybridSha512VerifiedCheckpoint[];
  readonly anchor: HybridSha512VerifiedCheckpoint | undefined;
  readonly anchorRecords: readonly HybridSha512VerifiedAnchorRecord[];
  readonly findings: readonly Finding[];
  readonly prevRecordHash: string | null;
  readonly anchorRecordsPresented: boolean;
  readonly warning: { code: "unauthenticated-issuer"; id: "anchorRecords"; detail: string } | undefined;
  /** Set where step 2 refuses the anchor, the SLH-DSA step included. */
  readonly anchorRefused: boolean;
  /** Set where step 3 refuses an anchor record. */
  readonly anchorRecordRefused: boolean;
  /** Presented records, refused ones included: an object in the list counts. */
  readonly submittedReceipts: number;
  /**
   * `extract`, `previousExtract`, `nextExtract` and the caller's other
   * members: the shallow copy `copyMembers` makes, unverified and not frozen.
   * `prevRecordHash` and `anchorRecords` are not in this copy. The core
   * verifies `extract`, `previousExtract` and `nextExtract` under the
   * SHA-512 identity.
   */
  readonly passedThrough: Record<string, unknown>;
};

export type HybridSha512PrepareResult =
  | { ok: false; finding: { code: string; id: string; detail: string } }
  | { ok: true; prepared: HybridSha512Prepared }
  | { ok: true; today: HybridLayer };

function malformed(id: string, detail: string): { ok: false; finding: Malformed } {
  return { ok: false, finding: { code: "presented-object-malformed", id, detail } };
}

function ownData(value: object, key: string): unknown {
  const desc = Object.getOwnPropertyDescriptor(value, key);
  return desc !== undefined && "value" in desc ? desc.value : undefined;
}

function boundAnchorRecords(input: unknown): void {
  if (input === null || typeof input !== "object" || types.isProxy(input)) return;
  const desc = Object.getOwnPropertyDescriptor(input, "anchorRecords");
  if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return;
  const list = desc.value;
  if (list === null || typeof list !== "object" || types.isProxy(list) || !Array.isArray(list)) return;
  const lengthDesc = Object.getOwnPropertyDescriptor(list, "length");
  const length = lengthDesc !== undefined && "value" in lengthDesc ? lengthDesc.value : list.length;
  if (typeof length === "number" && length > AUDIT_MAX_RECEIPTS) {
    throwAuditTooLarge("anchorRecords", length, AUDIT_MAX_RECEIPTS);
  }
}

function readableEd25519(pem: unknown): pem is string {
  if (typeof pem !== "string") return false;
  const der = toSpkiDer(pem);
  if (der === null) return false;
  try {
    return createPublicKey({ key: der, format: "der", type: "spki" }).asymmetricKeyType === "ed25519";
  } catch {
    return false;
  }
}

function isArrayIndex(key: string): boolean {
  return /^(?:0|[1-9][0-9]*)$/.test(key) && Number(key) < 4294967295;
}

function readPemList(pem: unknown): string[] | undefined {
  if (pem === null || typeof pem !== "object" || types.isProxy(pem) || !Array.isArray(pem)) return undefined;
  const lengthDesc = Object.getOwnPropertyDescriptor(pem, "length");
  if (lengthDesc === undefined || !("value" in lengthDesc) || typeof lengthDesc.value !== "number") return undefined;
  const length = lengthDesc.value;
  if (length === 0) return undefined;
  const keys = Reflect.ownKeys(pem);
  if (keys.length !== length + 1) return undefined;
  for (const key of keys) {
    if (key === "length") continue;
    if (typeof key !== "string" || !isArrayIndex(key) || Number(key) >= length) return undefined;
  }
  const pems: string[] = [];
  for (let i = 0; i < length; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(pem, String(i));
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return undefined;
    if (!readableEd25519(desc.value)) return undefined;
    pems.push(desc.value);
  }
  return pems;
}

function readAnchorIssuer(value: unknown): { ok: true; pems: string[] } | { ok: false } {
  if (value === null || typeof value !== "object" || types.isProxy(value) || Array.isArray(value)) return { ok: false };
  const proto = Object.getPrototypeOf(value) as unknown;
  if (proto !== Object.prototype && proto !== null) return { ok: false };
  const keys = Reflect.ownKeys(value);
  if (keys.length !== 1 || keys[0] !== "publicKeyPem") return { ok: false };
  const desc = Object.getOwnPropertyDescriptor(value, "publicKeyPem");
  if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return { ok: false };
  const pem = desc.value;
  if (typeof pem === "string") return readableEd25519(pem) ? { ok: true, pems: [pem] } : { ok: false };
  const pems = readPemList(pem);
  return pems === undefined ? { ok: false } : { ok: true, pems };
}

function presented(copy: Record<string, unknown>, key: string): boolean {
  return ownField(copy, key) !== undefined;
}

function holdOctets(bytes: Uint8Array): () => Uint8Array {
  const held = Uint8Array.from(bytes);
  return () => new Uint8Array(held);
}

function freezeValue(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return Object.freeze(value.map(freezeValue));
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as object)) {
    Object.defineProperty(out, key, {
      value: freezeValue((value as Record<string, unknown>)[key]),
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
  return Object.freeze(out);
}

function claimsFromSha512Record(octets: Uint8Array): DecisionRecordClaims {
  return freezeValue(decisionRecordFromCborSha512(decodeCoseSign1(octets).payload)) as DecisionRecordClaims;
}

function claimsFromSha512Checkpoint(octets: Uint8Array): Record<string, unknown> {
  return freezeValue(checkpointFromCborSha512(decodeCoseSign1(octets).payload)) as Record<string, unknown>;
}

function claimsFromClassicRecord(octets: Uint8Array): DecisionRecordClaims {
  return freezeValue(decisionRecordFromCbor(decodeCoseSign1(octets).payload)) as DecisionRecordClaims;
}

function octetsOfHex(hex: unknown): { ok: true; octets: Uint8Array } | { ok: false; detail: string } {
  if (typeof hex !== "string") return { ok: false, detail: "anchor-records-invalid" };
  try {
    return { ok: true, octets: hexToBytes(hex) };
  } catch (err) {
    return { ok: false, detail: err instanceof Error ? err.message : "anchor-records-invalid" };
  }
}

function isPresentedRecord(value: unknown): value is object {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** The carried key of a hybrid wrapper, read once from the inner classic half. */
function presentedPublicKeyPem(evidence: unknown, innerName: "receipt" | "checkpoint"): unknown {
  if (!isPresentedRecord(evidence)) return undefined;
  const inner = ownData(evidence, innerName);
  if (isPresentedRecord(inner)) return ownData(inner, "publicKeyPem");
  return ownData(evidence, "publicKeyPem");
}

function nonceId(record: unknown, index: number): string {
  if (record === null || typeof record !== "object") return `anchorRecords[${index}]`;
  const claims = ownData(record, "claims");
  if (claims === null || typeof claims !== "object") return `anchorRecords[${index}]`;
  const nonce = ownData(claims, "nonce");
  return typeof nonce === "string" ? nonce : `anchorRecords[${index}]`;
}

function classicRecordCopy(item: object, coseHex: unknown): SignedDecisionRecord {
  const copy = {} as SignedDecisionRecord;
  Object.defineProperty(copy, "claims", { value: ownData(item, "claims"), enumerable: true, writable: true, configurable: true });
  Object.defineProperty(copy, "publicKeyPem", {
    value: ownData(item, "publicKeyPem"),
    enumerable: true,
    writable: true,
    configurable: true,
  });
  Object.defineProperty(copy, "encoding", { value: ownData(item, "encoding"), enumerable: true, writable: true, configurable: true });
  Object.defineProperty(copy, "coseHex", { value: coseHex, enumerable: true, writable: true, configurable: true });
  return copy;
}

function freezeList<T extends object>(list: T[]): readonly T[] {
  for (const item of list) Object.freeze(item);
  return Object.freeze(list);
}

/**
 * Continues after one policy creation and one read of `records`. The caller
 * does not create the policy or read `records` again.
 */
export function prepareHybridSha512FromRead(
  input: unknown,
  policy: HybridPolicy,
  read: { pairs: HybridRecordPairs; identity: unknown; anchorIssuer: unknown },
): HybridSha512PrepareResult {
  const identity = read.identity;
  const sha512 = identity === "sha512";
  const run = createHybridRun();
  const pre = prepareHybridLayerPreEvidence(
    input,
    policy,
    assertAuditBounds,
    read.pairs,
    run,
    policyHasCheckpointSlh(policy) ? assertCheckpointSlhBound : undefined,
    sha512 ? () => boundAnchorRecords(input) : undefined,
  );
  if (!pre.ok) return pre;

  if (!sha512) {
    if (identity !== undefined) return malformed("records.identity", "hybrid-policy-invalid");
    if (read.anchorIssuer !== undefined) return malformed("records.anchorIssuer", "hybrid-policy-invalid");
    const today = finishHybridLayerToday(pre);
    return today.ok ? { ok: true, today } : today;
  }

  // Check 2 passed: identity is the string "sha512".
  let issuerPems: string[] | undefined;
  if (read.anchorIssuer !== undefined) {
    const issuer = readAnchorIssuer(read.anchorIssuer);
    if (!issuer.ok) return malformed("records.anchorIssuer", "hybrid-policy-invalid");
    issuerPems = issuer.pems;
  } else {
    // Check 3: absent is allowed under identity.
  }

  if (!pre.decision) return malformed("records.identity", "hybrid-policy-invalid");

  // `inclusionReceipts` is evidence: `copyMembers` skips it, so the list the
  // layer already read is the presented value. Absent is `undefined` or `null`.
  if (pre.inclusions !== "absent") return malformed("inclusionReceipts", "hybrid-policy-invalid");
  if (presented(pre.classic, "witnessTrust")) return malformed("witnessTrust", "hybrid-policy-invalid");
  if (presented(pre.classic, "layer2")) return malformed("layer2", "hybrid-policy-invalid");
  if (read.pairs.witness !== undefined) return malformed("records.witness", "hybrid-policy-invalid");
  // Hybrid SHA-512 extracts are a later part. Until then `records.effect`
  // under `identity` is refused here, after `records.witness` and before check 6.
  if (read.pairs.effect !== undefined) return malformed("records.effect", "hybrid-policy-invalid");

  const erasure = ownField(pre.classic, "erasureRecords");
  if (erasure !== undefined && !(Array.isArray(erasure) && erasure.length === 0)) {
    return malformed("erasureRecords", "hybrid-policy-invalid");
  }

  const prevPresented = Object.hasOwn(pre.classic, "prevRecordHash") ? pre.classic.prevRecordHash : undefined;
  const prevRecordHash = prevPresented === undefined ? null : prevPresented;
  const anchorRecordsValue = Object.hasOwn(pre.classic, "anchorRecords") ? pre.classic.anchorRecords : undefined;
  const anchorRecordsPresented = anchorRecordsValue !== undefined;

  if (prevRecordHash !== null && (typeof prevRecordHash !== "string" || !HASH_HEX_SHA512_RE.test(prevRecordHash))) {
    return malformed("prevRecordHash", "malformed-prev-record-hash");
  }
  if (anchorRecordsPresented && !Array.isArray(anchorRecordsValue)) {
    return malformed("anchorRecords", "anchor-records-invalid");
  }
  if (anchorRecordsPresented && pre.anchor === undefined) {
    return malformed("anchorRecords", "anchor-records-invalid");
  }

  const extraHex: unknown[] = [];
  if (typeof prevRecordHash === "string") extraHex.push(prevRecordHash);
  const anchorItems = Array.isArray(anchorRecordsValue) ? anchorRecordsValue : [];
  const anchorHex: unknown[] = [];
  for (let i = 0; i < anchorItems.length; i += 1) {
    const item = ownData(anchorItems, String(i));
    const hex = item !== null && typeof item === "object" ? ownData(item, "coseHex") : undefined;
    anchorHex.push(hex);
    extraHex.push(hex);
  }
  chargeHexBudget([], extraHex, run.hex);

  const findings: Finding[] = [];
  const verifiedRecords: HybridSha512VerifiedRecord[] = [];
  let submittedReceipts = 0;
  pre.receiptItems.forEach((evidence, index) => {
    if (isPresentedRecord(evidence)) submittedReceipts += 1;
    const publicKeyPem = presentedPublicKeyPem(evidence, "receipt");
    const verdict = verifyHybridDecisionRecordSha512WithClassic(evidence, policy);
    if (!verdict.ok) {
      findings.push(hybridFindingOf(verdict, `receipts[${index}]`));
      return;
    }
    verifiedRecords.push({
      index,
      claims: claimsFromSha512Record(verdict.classicOctets),
      pair: verdict.pair,
      publicKeyPem,
      classicOctets: holdOctets(verdict.classicOctets),
    });
  });

  const verifiedCheckpoints: HybridSha512VerifiedCheckpoint[] = [];
  const accepted: AcceptedCheckpoint[] = [];
  pre.checkpointItems.forEach((evidence, index) => {
    const publicKeyPem = presentedPublicKeyPem(evidence, "checkpoint");
    const verdict = verifyHybridCheckpointSha512WithClassic(evidence, policy);
    if (!verdict.ok) {
      findings.push(hybridFindingOf(verdict, `checkpoints[${index}]`));
      return;
    }
    verifiedCheckpoints.push({
      index,
      claims: claimsFromSha512Checkpoint(verdict.classicOctets),
      pair: verdict.pair,
      publicKeyPem,
      classicOctets: holdOctets(verdict.classicOctets),
    });
    accepted.push({ index, classicCoseBytes: verdict.classicOctets });
  });

  // The findings keep today's order: the checkpoints, the objects of
  // `checkpointSlh`, the anchor, and right after it the anchor's object.
  const verdicts = pre.slh ? startVerdicts(policy, read.pairs, run, true, undefined) : undefined;
  if (verdicts !== undefined) {
    const slhFindings: HybridFinding[] = [];
    const judged = judgeSlhObjects(verdicts, pre.slhItems, accepted, SLH_IDS, slhFindings);
    findings.push(...slhFindings);
    const kept = verifiedCheckpoints.filter((_, at) => judged.keep[at] === true);
    verifiedCheckpoints.length = 0;
    verifiedCheckpoints.push(...kept);
  }

  let verifiedAnchor: HybridSha512VerifiedCheckpoint | undefined;
  let anchorOctets: Uint8Array | undefined;
  let anchorRefused = false;
  if (pre.anchor !== undefined) {
    const publicKeyPem = presentedPublicKeyPem(pre.anchor, "checkpoint");
    const verdict = verifyHybridCheckpointSha512WithClassic(pre.anchor, policy);
    if (!verdict.ok) {
      findings.push(hybridFindingOf(verdict, "anchor"));
      anchorRefused = true;
    } else {
      verifiedAnchor = {
        index: 0,
        claims: claimsFromSha512Checkpoint(verdict.classicOctets),
        pair: verdict.pair,
        publicKeyPem,
        classicOctets: holdOctets(verdict.classicOctets),
      };
      anchorOctets = verdict.classicOctets;
    }
  }

  if (verdicts !== undefined) {
    const slhFindings: HybridFinding[] = [];
    if (!judgeAnchorSlh(verdicts, pre.anchorSlh, anchorOctets, slhFindings, new Set())) {
      if (verifiedAnchor !== undefined) anchorRefused = true;
      verifiedAnchor = undefined;
    }
    findings.push(...slhFindings);
  }

  const verifiedAnchorRecords: HybridSha512VerifiedAnchorRecord[] = [];
  let warning: HybridSha512Prepared["warning"];
  let anchorRecordRefused = false;
  // The one place an anchor record is refused: the finding and the mark go together.
  const refuseAnchorRecord = (finding: Finding): void => {
    findings.push(finding);
    anchorRecordRefused = true;
  };
  if (anchorRecordsPresented) {
    for (let i = 0; i < anchorItems.length; i += 1) {
      const raw = ownData(anchorItems, String(i));
      if (raw === null || typeof raw !== "object") {
        refuseAnchorRecord({
          code: "presented-object-malformed",
          id: `anchorRecords[${i}]`,
          detail: "anchor-records-invalid",
        });
        continue;
      }
      const coseHex = anchorHex[i];
      const copy = classicRecordCopy(raw, coseHex);
      if (issuerPems !== undefined) {
        let matched: string | undefined;
        for (const pem of issuerPems) {
          if (verifyDecisionRecord(copy, pem)) {
            matched = pem;
            break;
          }
        }
        if (matched === undefined) {
          const id = nonceId(raw, i);
          refuseAnchorRecord({
            code: "issuer-key-mismatch",
            id,
            detail: `decision record nonce=${id} is signed by a key other than the pinned issuer key`,
          });
          continue;
        }
        const readOctets = octetsOfHex(coseHex);
        if (!readOctets.ok) {
          refuseAnchorRecord({
            code: "presented-object-malformed",
            id: `anchorRecords[${i}]`,
            detail: readOctets.detail,
          });
          continue;
        }
        try {
          verifiedAnchorRecords.push({
            index: i,
            claims: claimsFromClassicRecord(readOctets.octets),
            key: matched,
            classicOctets: holdOctets(readOctets.octets),
          });
        } catch {
          refuseAnchorRecord({
            code: "presented-object-malformed",
            id: `anchorRecords[${i}]`,
            detail: "anchor-records-invalid",
          });
        }
      } else {
        if (!verifyDecisionRecord(copy)) {
          refuseAnchorRecord({
            code: "presented-object-malformed",
            id: `anchorRecords[${i}]`,
            detail: "anchor-records-invalid",
          });
          continue;
        }
        const readOctets = octetsOfHex(coseHex);
        if (!readOctets.ok) {
          refuseAnchorRecord({
            code: "presented-object-malformed",
            id: `anchorRecords[${i}]`,
            detail: readOctets.detail,
          });
          continue;
        }
        try {
          const carried = ownData(raw, "publicKeyPem");
          verifiedAnchorRecords.push({
            index: i,
            claims: claimsFromClassicRecord(readOctets.octets),
            key: typeof carried === "string" ? carried : "",
            classicOctets: holdOctets(readOctets.octets),
          });
        } catch {
          refuseAnchorRecord({
            code: "presented-object-malformed",
            id: `anchorRecords[${i}]`,
            detail: "anchor-records-invalid",
          });
        }
      }
    }
    if (issuerPems === undefined && anchorItems.length > 0) {
      warning = {
        code: "unauthenticated-issuer",
        id: "anchorRecords",
        detail:
          "no verifier-supplied issuer key for anchorRecords; signatures prove internal consistency, not that the named issuer produced them",
      };
    }
  }

  const passedThrough: Record<string, unknown> = {};
  for (const key of Object.keys(pre.classic)) {
    if (key === "prevRecordHash" || key === "anchorRecords") continue;
    Object.defineProperty(passedThrough, key, {
      value: pre.classic[key],
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  // Under `records.manifest`, the manifest is verified as presented, as in
  // today's audit. Its refusal is the last finding before the coverage step.
  const manifestFindings: HybridFinding[] = [];
  judgeManifest({ records: read.pairs, run }, passedThrough, manifestFindings);
  findings.push(...manifestFindings);

  if (verifiedAnchor !== undefined) Object.freeze(verifiedAnchor);
  if (warning !== undefined) Object.freeze(warning);
  for (const finding of findings) Object.freeze(finding);

  return {
    ok: true,
    prepared: Object.freeze({
      records: freezeList(verifiedRecords),
      checkpoints: freezeList(verifiedCheckpoints),
      anchor: verifiedAnchor,
      anchorRecords: freezeList(verifiedAnchorRecords),
      findings: Object.freeze(findings),
      prevRecordHash: prevRecordHash as string | null,
      anchorRecordsPresented,
      warning,
      anchorRefused,
      anchorRecordRefused,
      submittedReceipts,
      passedThrough,
    }),
  };
}

type Sha512HalfRecord = SignedDecisionRecord;
type Sha512HalfCheckpoint = SignedCheckpoint;

type Sha512CoreInput = {
  input: AuditInput;
  identity: object;
  records: Sha512HalfRecord[];
  checkpoints: Sha512HalfCheckpoint[];
  anchor: Sha512HalfCheckpoint | undefined;
  anchorLink: { failed: boolean };
};

function edPemOf(pair: HybridVerifiedPair): string {
  return pair.edKey.export({ type: "spki", format: "pem" }).toString();
}

function hexOf(octets: Uint8Array): string {
  return Buffer.from(octets).toString("hex");
}

function classicRecordHalf(verified: HybridSha512VerifiedRecord): Sha512HalfRecord {
  return {
    claims: { ...(verified.claims as DecisionRecordClaims) },
    publicKeyPem: verified.publicKeyPem as string,
    encoding: "cose",
    coseHex: hexOf(verified.classicOctets()),
  };
}

function classicCheckpointHalf(verified: HybridSha512VerifiedCheckpoint): Sha512HalfCheckpoint {
  return {
    claims: { ...(verified.claims as SignedCheckpoint["claims"]) },
    publicKeyPem: verified.publicKeyPem as string,
    encoding: "cose",
    coseHex: hexOf(verified.classicOctets()),
  };
}

/**
 * One identity for a prepared run. Membership is of the classic halves this
 * stage built; a later copy is not a member. The walk starts from
 * `prepared.prevRecordHash` and verifies nothing.
 */
export function sha512AuditIdentity(prepared: HybridSha512Prepared, halves: Sha512CoreInput): object {
  const core = sha512CoreFns();
  const helpers = core.helpers;
  const recordSet = new WeakSet<object>(halves.records);
  const checkpointSet = new WeakSet<object>(halves.anchor === undefined ? halves.checkpoints : [...halves.checkpoints, halves.anchor]);
  const recordKey = new WeakMap<object, string>();
  const checkpointKey = new WeakMap<object, string>();
  halves.records.forEach((half, i) => recordKey.set(half, edPemOf(prepared.records[i]!.pair)));
  halves.checkpoints.forEach((half, i) => checkpointKey.set(half, edPemOf(prepared.checkpoints[i]!.pair)));
  if (halves.anchor !== undefined && prepared.anchor !== undefined) {
    checkpointKey.set(halves.anchor, edPemOf(prepared.anchor.pair));
  }
  const start = prepared.prevRecordHash;
  const identity: Record<string, unknown> = { ...(core.defaultIdentity as Record<string, unknown>) };
  const memberRecord = (record: object): boolean => recordSet.has(record);
  const memberCheckpoint = (cp: object): boolean => checkpointSet.has(cp);

  identity.hashClaimRefusal = hashClaimRefusalSha512;
  identity.malformedHashDetail = (field: string, value: unknown) =>
    `${field} ${JSON.stringify(value)} is not 128-character lowercase hex SHA-512`;
  identity.recordPrevHash = (record: unknown, pop: unknown) => helpers.recordPrevHash(record, pop, identity);
  identity.recordDigest = (record: unknown, pop: unknown) => helpers.recordDigest(record, pop, identity);
  identity.recordAttestedByPins = (r: object) => memberRecord(r);
  identity.chainSegmentStart = (
    cp: unknown,
    checkpoints: readonly unknown[],
    expectedRootPrev: string | null,
    expectedFirstPrevCheckpoint: string | null,
  ) => helpers.chainSegmentStart(cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, identity);
  identity.receiptsOnAuthenticatedChain = (
    receipts: readonly unknown[],
    cp: unknown,
    checkpoints: readonly unknown[],
    expectedRootPrev: string | null,
    expectedFirstPrevCheckpoint: string | null,
    pop: unknown,
  ) => helpers.receiptsOnAuthenticatedChain(receipts, cp, checkpoints, expectedRootPrev, expectedFirstPrevCheckpoint, pop, identity);
  identity.checkpointHash = (cp: SignedCheckpoint) => checkpointHashSha512(cp);
  identity.decisionRecordHash = (record: SignedDecisionRecord) => decisionRecordHashSha512(record);
  identity.verifyCheckpoint = (cp: object) => memberCheckpoint(cp);
  identity.verifyCheckpointUnderPin = (cp: object) => memberCheckpoint(cp);
  identity.checkpointAttestedByPins = (cp: object) => memberCheckpoint(cp);
  identity.verifyDecisionRecord = (record: object) => memberRecord(record);
  identity.findCheckpointChainBreak = (
    chain: SignedCheckpoint[],
    _pin: string | undefined,
    expectedFirstPrev: string | null = null,
    verify: (cp: SignedCheckpoint) => boolean = (cp) => memberCheckpoint(cp),
  ) => findCheckpointChainBreakSha512(chain, verify, expectedFirstPrev);
  identity.findEquivocation = (
    checkpoints: SignedCheckpoint[],
    _pin: string | undefined,
    verify: (cp: SignedCheckpoint) => boolean = (cp) => memberCheckpoint(cp),
  ) => {
    const byEpoch = new Map<number, Set<string>>();
    for (const cp of checkpoints) {
      if (!verify(cp)) continue;
      const hash = checkpointHashSha512(cp);
      const set = byEpoch.get(cp.claims.epoch) ?? new Set<string>();
      set.add(hash);
      byEpoch.set(cp.claims.epoch, set);
    }
    for (const [epoch, hashes] of byEpoch) {
      if (hashes.size > 1) return { epoch, hashes: [...hashes].sort() };
    }
    return null;
  };
  identity.findDecisionRecordChainBreak = (records: SignedDecisionRecord[]) => {
    for (let i = 0; i < records.length; i += 1) {
      const record = records[i]!;
      if (!memberRecord(record)) return { index: i, reason: "bad-signature" };
      const expectedPrev = i === 0 ? start : decisionRecordHashSha512(records[i - 1]!);
      if (record.claims.prevRecordHash !== expectedPrev) return { index: i, reason: "broken-link" };
    }
    return null;
  };
  identity.attestsByMembership = true;
  identity.verifyingRecordPems = (r: object) => {
    const pem = recordKey.get(r);
    return pem === undefined ? [] : [pem];
  };
  identity.verifyingCheckpointPems = (cp: object) => {
    const pem = checkpointKey.get(cp);
    return pem === undefined ? [] : [pem];
  };
  identity.initialExpectedRootPrev = () => start;
  identity.expectedRootPrevFromAnchor = () => start;
  identity.verifyEffectExtract = (extract: SignedEffectExtract, pin?: string) => verifyEffectExtractSha512(extract, pin);
  identity.effectExtractEncodeRefusal = (extract: SignedEffectExtract) => effectExtractEncodeRefusalSha512(extract);
  identity.checkpointChainHeadHash = (cp: SignedCheckpoint) => cp.claims.chainHeadHash;
  identity.noteAnchorLinkFailure = () => {
    halves.anchorLink.failed = true;
  };
  return identity;
}

/** Classic halves of the verified objects, one each, held by reference in the identity sets. */
export function sha512CoreInput(prepared: HybridSha512Prepared): Sha512CoreInput {
  const records = prepared.records.map(classicRecordHalf);
  const checkpoints = prepared.checkpoints.map(classicCheckpointHalf);
  const anchor = prepared.anchor === undefined ? undefined : classicCheckpointHalf(prepared.anchor);
  const passed = prepared.passedThrough;
  const input = {
    ...passed,
    receipts: records,
    checkpoints,
    profile: DECISION_PROFILE,
    ...(anchor !== undefined ? { anchorCheckpoint: anchor } : {}),
  } as unknown as AuditInput;
  const halves: Sha512CoreInput = { input, identity: {}, records, checkpoints, anchor, anchorLink: { failed: false } };
  halves.identity = sha512AuditIdentity(prepared, halves);
  return halves;
}

function classicAnchorHalf(record: HybridSha512VerifiedAnchorRecord): SignedDecisionRecord {
  return {
    claims: record.claims as DecisionRecordClaims,
    publicKeyPem: record.key,
    encoding: "cose",
    coseHex: hexOf(record.classicOctets()),
  };
}

/**
 * Step 6: the anchor's coverage of classic records. Runs only on the
 * verified anchor and the verified list. Each failure is one finding, in
 * table order. A record that failed step 3 is in no check.
 *
 * Without `anchorRecords` one check is left: a head the anchor signs is the
 * record before this range, so `prevRecordHash` equals it. An anchor over no
 * record signs no head. A range with no record and no `prevRecordHash` names
 * no start to hold to it.
 */
function anchorCoverageChecks(prepared: HybridSha512Prepared): { findings: Finding[]; failed: boolean } {
  const findings: Finding[] = [];
  let failed = false;
  const mark = (finding: Finding): void => {
    findings.push(finding);
    failed = true;
  };
  if (prepared.anchor === undefined) return { findings, failed };
  const claims = prepared.anchor.claims;
  if (!prepared.anchorRecordsPresented) {
    const startNamed = prepared.prevRecordHash !== null || prepared.records.length > 0;
    if (startNamed && claims.chainHeadHash !== null && claims.chainHeadHash !== prepared.prevRecordHash) {
      mark({
        code: "receipt-chain-break",
        id: "prevRecordHash",
        detail: "prevRecordHash does not equal the chainHeadHash of the anchor",
      });
    }
    return { findings, failed };
  }

  const startMs = claims.startMs;
  const endMs = claims.endMs;
  const verified = prepared.anchorRecords;
  const halves = verified.map(classicAnchorHalf);

  for (const record of verified) {
    const ts = record.claims.timestampMs;
    const inside = typeof startMs === "number" && typeof endMs === "number" && ts >= startMs && ts < endMs;
    if (!inside) {
      mark({
        code: "window-coverage",
        id: record.claims.nonce,
        detail: `decision record nonce=${record.claims.nonce} ts=${ts} is in no checkpoint window`,
      });
    }
  }

  if (verified.length !== claims.receiptCount) {
    mark({
      code: "checkpoint-total-mismatch",
      id: "anchor-count",
      detail: `anchor receiptCount ${String(claims.receiptCount)} != ${verified.length}`,
    });
  }

  if (claims.totals !== null) {
    const expected = DECISION_PROFILE.checkpointTotals!(halves);
    // The decoder keeps every signed key an own member, `__proto__` included. No copy is made here.
    if (!sha512CoreFns().sameTotals(expected, claims.totals as Record<string, string>)) {
      mark({
        code: "checkpoint-total-mismatch",
        id: "anchor",
        detail: `anchor totals ${JSON.stringify(claims.totals)} != decision records ${JSON.stringify(expected)}`,
      });
    }
  }

  const last = halves.length === 0 ? undefined : halves[halves.length - 1];
  const expectedHead = last === undefined ? null : decisionRecordHashSha512(last);
  if (claims.chainHeadHash !== expectedHead) {
    mark({
      code: "checkpoint-head-mismatch",
      id: "anchor-head",
      detail: `anchor chainHeadHash ${String(claims.chainHeadHash)} != ${String(expectedHead)}`,
    });
  }

  for (let i = 1; i < halves.length; i += 1) {
    const before = halves[i - 1]!;
    const current = halves[i]!;
    if (current.claims.prevRecordHash !== decisionRecordHash(before)) {
      mark({
        code: "receipt-chain-break",
        id: current.claims.nonce,
        detail: `decision record chain broken-link at ${i}`,
      });
    }
  }

  if (last !== undefined && prepared.prevRecordHash !== decisionRecordHashSha512(last)) {
    mark({
      code: "receipt-chain-break",
      id: "prevRecordHash",
      detail: "prevRecordHash does not equal decisionRecordHashSha512 of the last anchor record",
    });
  }

  return { findings, failed };
}

function assembleSha512Report(
  prepared: HybridSha512Prepared,
  core: AuditReport,
  step6: readonly Finding[],
  coverage: "passed" | "failed" | undefined,
): HybridSha512AuditReport {
  const fns = sha512CoreFns();
  const hybrid = [...prepared.findings, ...step6];
  const findings = [...hybrid, ...core.findings];
  const warnings = prepared.warning === undefined ? [...core.warnings] : [prepared.warning, ...core.warnings];
  const counts = {
    ...core.counts,
    receipts: { ...core.counts.receipts, submitted: prepared.submittedReceipts },
  };
  const report: HybridSha512AuditReport =
    hybrid.length > 0
      ? {
          ...fns.withHybridFindings(core, hybrid as HybridFinding[], prepared.submittedReceipts, DECISION_PROFILE),
          warnings,
          counts: {
            ...core.counts,
            receipts: { ...core.counts.receipts, submitted: prepared.submittedReceipts },
          },
        }
      : {
          ...core,
          findings,
          warnings,
          counts,
          ok: findings.length === 0,
          guarantee: fns.reportGuarantee(warnings, findings),
        };
  if (coverage !== undefined) report.anchorCoverage = coverage;
  return report;
}

/**
 * One internal stage: policy, records, today's refusals before evidence,
 * then checks 2 to 8, then each object verified once. Returns one refusal,
 * the prepared value, or today's layer when `identity` is absent.
 */
export function prepareHybridSha512Input(input: unknown, policy: unknown, records: unknown): HybridSha512PrepareResult {
  if (policy === undefined || policy === null || typeof policy !== "object") {
    return malformed("policy", "hybrid-policy-invalid");
  }
  const created = createdHybridPolicy(policy);
  if (!created.ok) return created;
  const read = readHybridRecordOptions(records, HYBRID_RECORD_MEMBERS_SHA512);
  if (!read.ok) return read;
  return prepareHybridSha512FromRead(input, created.policy, read);
}

/**
 * The SHA-512 run after one policy creation and one read of `records`.
 * The caller already holds the throw scope. `audit-too-large` is thrown;
 * any other throw is left to that scope.
 */
export function runHybridSha512FromRead(
  input: unknown,
  policy: HybridPolicy,
  read: { pairs: HybridRecordPairs; identity: unknown; anchorIssuer: unknown },
): HybridSha512AuditReport {
  const fns = sha512CoreFns();
  const prepared = prepareHybridSha512FromRead(input, policy, read);
  if (!prepared.ok) return fns.refusedReport(prepared.finding);
  if ("today" in prepared) {
    return fns.refusedReport({ code: "presented-object-malformed", id: "records.identity", detail: "hybrid-policy-invalid" });
  }
  const halves = sha512CoreInput(prepared.prepared);
  const core = fns.runCore(halves.input, halves.identity);
  const step6 = anchorCoverageChecks(prepared.prepared);
  const coverage = prepared.prepared.anchorRecordsPresented
    ? prepared.prepared.anchorRefused ||
      prepared.prepared.anchorRecordRefused ||
      halves.anchorLink.failed ||
      step6.failed
      ? "failed"
      : "passed"
    : undefined;
  return assembleSha512Report(prepared.prepared, core, step6.findings, coverage);
}

/**
 * The SHA-512 hybrid audit: prepare, then the core under the identity of
 * that prepared value. Public `auditHybrid` runs the same body when
 * `identity` or `anchorIssuer` holds a value other than `undefined`.
 * Windows, hybrid effect extracts, witness, `layer2`, inclusion receipts and
 * erasure records are not supported.
 */
export function auditHybridSha512(input: unknown, policy: unknown, records: unknown): HybridSha512AuditReport {
  const fns = sha512CoreFns();
  return withIntentionalThrowScope(() => {
    try {
      if (policy === undefined || policy === null || typeof policy !== "object") {
        return fns.refusedReport({ code: "presented-object-malformed", id: "policy", detail: "hybrid-policy-invalid" });
      }
      const created = createdHybridPolicy(policy);
      if (!created.ok) return fns.refusedReport(created.finding);
      const read = readHybridRecordOptions(records, HYBRID_RECORD_MEMBERS_SHA512);
      if (!read.ok) return fns.refusedReport(read.finding);
      return runHybridSha512FromRead(input, created.policy, read);
    } catch (err) {
      if (isIntentionalThrow(err)) throw err;
      return fns.safetyNetReport();
    }
  });
}
