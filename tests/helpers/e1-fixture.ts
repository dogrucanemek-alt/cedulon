/**
 * E1 ledger of the shared acceptance file: public package roots and the four
 * `./sha512` entries only. Keys come from Node built-ins. SHA-512 identity
 * functions take the classic half of a record or a checkpoint.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { audit, auditHybrid, DECISION_PROFILE } from "@cedulon/audit";
import {
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  checkpointHashSha512,
  signHybridCheckpointSha512,
  type CheckpointTransitionSha512,
  type HybridCheckpointSha512,
} from "@cedulon/checkpoint/sha512";
import { pemPqSigner, pemSigner, type HybridPolicyConfig, type PqSigner, type Signer } from "@cedulon/cose";
import {
  decisionRecordHash,
  signDecisionRecord,
  type DecisionRecordClaims,
  type HybridDecisionRecord,
  type SignedDecisionRecord,
} from "@cedulon/core";
import { decisionRecordHashSha512, signHybridDecisionRecordSha512 } from "@cedulon/core/sha512";
import { signEffectExtract, type EffectRow, type SignedEffectExtract } from "@cedulon/effect-extract";
import { signEffectExtractSha512 } from "@cedulon/effect-extract/sha512";

const ED25519_PKCS8_SEED = Buffer.from("302e020100300506032b657004220420", "hex");
const ML_DSA_87_PKCS8_SEED = Buffer.from("3034020100300b060960864801650304031304228020", "hex");

export const B = 1_790_000_000_000;
export const T0 = 0;
export const T1 = B + 1000;
export const T1_GAP = B + 1150;
export const T2 = B + 2000;
export const T3 = B + 3000;
export const TT = B + 4000;
export const T4 = B + 5000;
export const T5 = B + 6000;
export const T6 = B + 7000;
export const RHO = T6;
export const T7 = B + 9000;

export type CaseName =
  | "E1-1"
  | "E1-2"
  | "E1-3"
  | "E1-4"
  | "E1-5"
  | "E1-6"
  | "E1-7"
  | "E1-F1"
  | "E1-F2"
  | "E1-F3"
  | "E1-F4"
  | "E1-F5"
  | "E1-F6"
  | "E1-F7";

export const CASE_NAMES: readonly CaseName[] = [
  "E1-1",
  "E1-2",
  "E1-3",
  "E1-4",
  "E1-5",
  "E1-6",
  "E1-7",
  "E1-F1",
  "E1-F2",
  "E1-F3",
  "E1-F4",
  "E1-F5",
  "E1-F6",
  "E1-F7",
];

type ClassicKey = { publicKeyPem: string; privateKeyPem: string };
type Pair = {
  ed: Signer;
  pq: PqSigner;
  edPem: string;
  pqPem: string;
  edPriv: string;
  pqPriv: string;
};

type RecSpec = {
  name: string;
  nonce: string;
  ref: string;
  time: number;
  klass: string;
  resultOf?: string;
};

export type Range0 = {
  records: SignedDecisionRecord[];
  checkpoints: SignedCheckpoint[];
  rows: EffectRow[];
  extracts: Map<string, SignedEffectExtract>;
  issuerTrust: { publicKeyPem: string[] } | undefined;
};

export type LaterRange = {
  id: string;
  records: HybridDecisionRecord[];
  checkpoints: HybridCheckpointSha512[];
  rows: EffectRow[];
  extracts: Map<string, SignedEffectExtract>;
  prevRecordHash: string | null;
  anchorCheckpoint: HybridCheckpointSha512;
  anchorRecords?: SignedDecisionRecord[];
  receiptPairs: Pair[];
  checkpointPairs: Pair[];
  anchorIssuer?: { publicKeyPem: string[] };
};

export type E1Case = {
  name: CaseName;
  keys: Keys;
  range0: Range0 | undefined;
  ranges: LaterRange[];
  kT: HybridCheckpointSha512;
};

type Keys = {
  kR: ClassicKey;
  kW: ClassicKey;
  kX: ClassicKey;
  P1: Pair;
  P2: Pair;
  P3: Pair;
  Q: Pair;
  W1: Pair;
  W2: Pair;
  W3: Pair;
};

function sha256Hex(label: string): string {
  return createHash("sha256").update(label).digest("hex");
}

function sha512Hex(label: string): string {
  return createHash("sha512").update(label).digest("hex");
}

function seedOf(name: string): Buffer {
  return createHash("sha256").update(`cedulon/e1/${name}`).digest();
}

function keyFromSeed(prefix: Buffer, name: string): ClassicKey {
  const der = Buffer.concat([prefix, seedOf(name)]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const lines = der.toString("base64").match(/.{1,64}/g)!.join("\n");
  return {
    publicKeyPem: createPublicKey(key).export({ type: "spki", format: "pem" }).toString(),
    // Written from the seed: Node 24.15 exports ML-DSA-87 keys in the long
    // form, which the signer does not take.
    privateKeyPem: `-----BEGIN PRIVATE KEY-----\n${lines}\n-----END PRIVATE KEY-----\n`,
  };
}

function classicKey(name: string): ClassicKey {
  return keyFromSeed(ED25519_PKCS8_SEED, name);
}

function pairOf(name: string): Pair {
  const ed = keyFromSeed(ED25519_PKCS8_SEED, name);
  const pq = keyFromSeed(ML_DSA_87_PKCS8_SEED, name);
  return {
    ed: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    edPem: ed.publicKeyPem,
    pqPem: pq.publicKeyPem,
    edPriv: ed.privateKeyPem,
    pqPriv: pq.privateKeyPem,
  };
}

function pinOf(pair: Pair): { ed25519Spki: string; mlDsa87Spki: string } {
  return { ed25519Spki: pair.edPem, mlDsa87Spki: pair.pqPem };
}

let keysCached: Keys | undefined;

export function e1Keys(): Keys {
  if (keysCached === undefined) {
    keysCached = {
      kR: classicKey("kR"),
      kW: classicKey("kW"),
      kX: classicKey("kX"),
      P1: pairOf("P1"),
      P2: pairOf("P2"),
      P3: pairOf("P3"),
      Q: pairOf("Q"),
      W1: pairOf("W1"),
      W2: pairOf("W2"),
      W3: pairOf("W3"),
    };
  }
  return keysCached;
}

function classicClaims(spec: RecSpec, prev: string | null): DecisionRecordClaims {
  const result = spec.resultOf !== undefined;
  return {
    decider: "verax",
    subject: "agent-1",
    requestHash: result ? sha256Hex(`cedulon/e1/result/${spec.resultOf}`) : sha256Hex(`cedulon/e1/request/${spec.name}`),
    policyHash: sha256Hex("cedulon/e1/policy"),
    inputsHash: result ? sha256Hex(`cedulon/e1/inputs/resultOf=${spec.resultOf}`) : null,
    decision: "allow",
    reasonCode: "ok",
    ref: spec.ref,
    effectHash: result ? sha256Hex(`cedulon/e1/result/${spec.resultOf}`) : sha256Hex(`cedulon/e1/effect/${spec.name}`),
    timestampMs: spec.time,
    nonce: spec.nonce,
    prevRecordHash: prev,
    effectClass: spec.klass,
  };
}

function sha512Claims(spec: RecSpec, prev: string | null): DecisionRecordClaims {
  const result = spec.resultOf !== undefined;
  return {
    decider: "verax",
    subject: "agent-1",
    requestHash: result ? sha512Hex(`cedulon/e1/result/${spec.resultOf}`) : sha512Hex(`cedulon/e1/request/${spec.name}`),
    policyHash: sha512Hex("cedulon/e1/policy"),
    inputsHash: result ? sha512Hex(`cedulon/e1/inputs/resultOf=${spec.resultOf}`) : null,
    decision: "allow",
    reasonCode: "ok",
    ref: spec.ref,
    effectHash: result ? sha512Hex(`cedulon/e1/result/${spec.resultOf}`) : sha512Hex(`cedulon/e1/effect/${spec.name}`),
    timestampMs: spec.time,
    nonce: spec.nonce,
    prevRecordHash: prev,
    effectClass: spec.klass,
  };
}

function named(name: string, time: number, klass: string, extra: Partial<RecSpec> = {}): RecSpec {
  return { name, nonce: extra.nonce ?? name, ref: extra.ref ?? name, time, klass, resultOf: extra.resultOf };
}

function rowOfClassic(record: SignedDecisionRecord): EffectRow {
  return {
    ref: record.claims.ref ?? record.claims.nonce,
    effectHash: record.claims.effectHash ?? "",
    effectClass: record.claims.effectClass ?? "",
    timestampMs: record.claims.timestampMs,
  };
}

function rowOfHybrid(record: HybridDecisionRecord): EffectRow {
  return rowOfClassic(record.receipt);
}

function classicExtract(row: EffectRow, key: ClassicKey): SignedEffectExtract {
  return signEffectExtract(
    {
      deciderId: "verax",
      channelId: "verax-effects",
      windowStartMs: row.timestampMs,
      windowEndMs: row.timestampMs + 1,
      effects: [row],
    },
    key.privateKeyPem,
    key.publicKeyPem,
  );
}

function sha512Extract(row: EffectRow, key: ClassicKey): SignedEffectExtract {
  return signEffectExtractSha512(
    {
      deciderId: "verax",
      channelId: "verax-effects",
      windowStartMs: row.timestampMs,
      windowEndMs: row.timestampMs + 1,
      effects: [row],
    },
    key.privateKeyPem,
    key.publicKeyPem,
  );
}

function extractsOfClassic(records: SignedDecisionRecord[], skip: ReadonlySet<string>, key: ClassicKey): {
  rows: EffectRow[];
  extracts: Map<string, SignedEffectExtract>;
} {
  const rows: EffectRow[] = [];
  const extracts = new Map<string, SignedEffectExtract>();
  for (const record of records) {
    if (skip.has(record.claims.nonce)) continue;
    const row = rowOfClassic(record);
    rows.push(row);
    extracts.set(row.ref, classicExtract(row, key));
  }
  return { rows, extracts };
}

function extractsOfHybrid(records: HybridDecisionRecord[], skip: ReadonlySet<string>, key: ClassicKey): {
  rows: EffectRow[];
  extracts: Map<string, SignedEffectExtract>;
} {
  const rows: EffectRow[] = [];
  const extracts = new Map<string, SignedEffectExtract>();
  for (const record of records) {
    if (skip.has(record.receipt.claims.nonce)) continue;
    const row = rowOfHybrid(record);
    rows.push(row);
    if (!extracts.has(row.ref)) extracts.set(row.ref, sha512Extract(row, key));
  }
  return { rows, extracts };
}

function signClassicChain(specs: RecSpec[], key: ClassicKey, start: string | null): SignedDecisionRecord[] {
  const records: SignedDecisionRecord[] = [];
  let prev = start;
  for (const spec of specs) {
    const record = signDecisionRecord(classicClaims(spec, prev), key.privateKeyPem, key.publicKeyPem);
    records.push(record);
    prev = decisionRecordHash(record);
  }
  return records;
}

function signHybridChain(
  specs: Array<RecSpec & { pair: Pair; prev?: string | null }>,
  start: string | null,
): HybridDecisionRecord[] {
  const records: HybridDecisionRecord[] = [];
  let prev = start;
  for (const spec of specs) {
    const link = spec.prev !== undefined ? spec.prev : prev;
    const record = signHybridDecisionRecordSha512(sha512Claims(spec, link), spec.pair.ed, spec.pair.pq);
    records.push(record);
    prev = decisionRecordHashSha512(record.receipt);
  }
  return records;
}

function classicCheckpoint(
  epoch: number,
  records: SignedDecisionRecord[],
  startMs: number,
  endMs: number,
  prev: SignedCheckpoint | null,
  key: ClassicKey,
): SignedCheckpoint {
  const built = buildCheckpointClaims(
    epoch,
    records,
    startMs,
    endMs,
    prev === null ? null : checkpointHash(prev),
    totalsFromDecisionRecords,
    (record) => decisionRecordHash(record),
  );
  return signCheckpoint(built, key.privateKeyPem, key.publicKeyPem);
}

function hybridCheckpoint(
  epoch: number,
  halves: SignedDecisionRecord[],
  startMs: number,
  endMs: number,
  prevHash: string | null,
  pair: Pair,
  extra: { transition?: CheckpointTransitionSha512; totals?: Record<string, string> | null; receiptCount?: number; chainHeadHash?: string | null } = {},
): HybridCheckpointSha512 {
  const built = buildCheckpointClaims(
    epoch,
    halves,
    startMs,
    endMs,
    prevHash,
    totalsFromDecisionRecords,
    (record) => decisionRecordHashSha512(record),
  );
  const claims = {
    ...built,
    ...(extra.totals !== undefined ? { totals: extra.totals } : {}),
    ...(extra.receiptCount !== undefined ? { receiptCount: extra.receiptCount } : {}),
    ...(extra.chainHeadHash !== undefined ? { chainHeadHash: extra.chainHeadHash } : {}),
    ...(extra.transition !== undefined ? { transition: extra.transition } : {}),
  };
  return signHybridCheckpointSha512(claims, pair.ed, pair.pq);
}

function markOf(last: SignedDecisionRecord | undefined, classicCount: number): CheckpointTransitionSha512 {
  return {
    v: 1,
    kind: "verax.hybrid-sha512",
    lastClassicSha512: last === undefined ? null : decisionRecordHashSha512(last),
    classicCount,
  };
}

function range0Specs(): RecSpec[] {
  return [
    named("g1", B + 100, "verax.tool"),
    named("c0", B + 200, "verax.tool"),
    named("s0", B + 300, "verax.tool", { resultOf: "c0" }),
    named("g2", B + 1100, "verax.tool"),
    named("g3", B + 1200, "verax.tool"),
    named("d1", B + 2100, "verax.tool"),
    named("d2", B + 2200, "verax.tool"),
  ];
}

let range0RecordsCached: SignedDecisionRecord[] | undefined;

function range0Records(keys: Keys): SignedDecisionRecord[] {
  if (range0RecordsCached === undefined) {
    range0RecordsCached = signClassicChain(range0Specs(), keys.kR, null);
  }
  return range0RecordsCached;
}

function byNonce(records: SignedDecisionRecord[], nonce: string): SignedDecisionRecord {
  const found = records.find((record) => record.claims.nonce === nonce);
  if (found === undefined) throw new Error(`missing classic record ${nonce}`);
  return found;
}

type Shape = "last" | "rotate" | "recover";

function shapeOf(name: CaseName): Shape {
  if (name === "E1-6" || name === "E1-7") return "recover";
  if (name === "E1-5" || name === "E1-F1" || name === "E1-F5") return "rotate";
  return "last";
}

function hasRange0(name: CaseName): boolean {
  return name !== "E1-4";
}

function hasIssuerTrust(name: CaseName): boolean {
  return name !== "E1-3" && name !== "E1-4";
}

function witnessAfterRecovery(name: CaseName): "W2" | "W3" {
  return name === "E1-7" ? "W3" : "W2";
}

function buildRange0(name: CaseName, keys: Keys): Range0 | undefined {
  if (!hasRange0(name)) return undefined;
  const records = range0Records(keys);
  const g1 = byNonce(records, "g1");
  const c0 = byNonce(records, "c0");
  const s0 = byNonce(records, "s0");
  const g2 = byNonce(records, "g2");
  const g3 = byNonce(records, "g3");
  const d1 = byNonce(records, "d1");
  const d2 = byNonce(records, "d2");
  const checkpoints: SignedCheckpoint[] = [];
  if (name !== "E1-3") {
    const k0 = classicCheckpoint(0, [g1, c0, s0], T0, T1, null, keys.kW);
    checkpoints.push(k0);
    if (name === "E1-F4") {
      checkpoints.push(classicCheckpoint(1, [g3], T1_GAP, T2, k0, keys.kW));
    } else {
      const k1 = classicCheckpoint(1, [g2, g3], T1, T2, k0, keys.kW);
      checkpoints.push(k1);
      if (name === "E1-1") {
        checkpoints.push(classicCheckpoint(2, [d1, d2], T2, T3, k1, keys.kW));
      }
    }
  }
  const packed = extractsOfClassic(records, new Set(["s0"]), keys.kX);
  return {
    records,
    checkpoints,
    rows: packed.rows,
    extracts: packed.extracts,
    issuerTrust: hasIssuerTrust(name) ? { publicKeyPem: [keys.kR.publicKeyPem, keys.kW.publicKeyPem] } : undefined,
  };
}

function kTEpoch(name: CaseName): number {
  if (name === "E1-1") return 3;
  if (name === "E1-3" || name === "E1-4") return 0;
  return 2;
}

function range1Epoch(name: CaseName): number {
  return kTEpoch(name) + 1;
}

function buildKT(name: CaseName, keys: Keys, range0: Range0 | undefined): HybridCheckpointSha512 {
  const records = range0?.records ?? [];
  const d2 = records.length === 0 ? undefined : byNonce(records, "d2");
  if (name === "E1-1") {
    const k2 = range0!.checkpoints[2]!;
    return hybridCheckpoint(3, [], T3, TT, checkpointHashSha512(k2), keys.W1, {
      transition: markOf(d2, 7),
    });
  }
  if (name === "E1-3") {
    return hybridCheckpoint(0, records, T0, TT, null, keys.W1, {
      transition: markOf(d2, 7),
    });
  }
  if (name === "E1-4") {
    return hybridCheckpoint(0, [], T0, TT, null, keys.W1, {
      transition: markOf(undefined, 0),
    });
  }
  const k1 = range0!.checkpoints[1]!;
  const counted =
    name === "E1-F2" ? [byNonce(records, "d2")] : [byNonce(records, "d1"), byNonce(records, "d2")];
  const extra: {
    transition: CheckpointTransitionSha512;
    totals?: Record<string, string>;
  } = { transition: markOf(d2, 7) };
  if (name === "E1-F3") {
    extra.totals = { allow: "0", deny: "0", defer: "0" };
  }
  return hybridCheckpoint(2, counted, T2, TT, checkpointHashSha512(k1), keys.W1, extra);
}

function anchorRecordsOf(name: CaseName, range0: Range0 | undefined): SignedDecisionRecord[] {
  if (name === "E1-1" || name === "E1-4") return [];
  if (name === "E1-3") return range0!.records;
  if (name === "E1-F2") return [byNonce(range0!.records, "d2")];
  return [byNonce(range0!.records, "d1"), byNonce(range0!.records, "d2")];
}

function prevOfRange1(name: CaseName, range0: Range0 | undefined): string | null {
  if (name === "E1-4") return null;
  return decisionRecordHashSha512(byNonce(range0!.records, "d2"));
}

function policyConfig(receipts: Pair[], checkpoints: Pair[]): HybridPolicyConfig {
  return {
    mode: "hybrid",
    issuerId: "cedulon-e1",
    receiptPairs: receipts.map(pinOf),
    checkpointPairs: checkpoints.map(pinOf),
  };
}

function buildRanges(name: CaseName, keys: Keys, range0: Range0 | undefined, kT: HybridCheckpointSha512): LaterRange[] {
  const shape = shapeOf(name);
  const start = prevOfRange1(name, range0);
  const p1 = keys.P1;
  const range1Specs: Array<RecSpec & { pair: Pair }> = [
    { ...named("T", TT, "verax.control"), pair: p1 },
    { ...named("h1", B + 4100, "verax.tool"), pair: p1 },
  ];
  if (name === "E1-F6") range1Specs.push({ ...named("a", B + 4150, "verax.tool", { ref: "a-ref" }), pair: p1 });
  if (name === "E1-F7") {
    range1Specs.push({ ...named("h1'", B + 4150, "verax.tool", { nonce: "h1b", ref: "h1" }), pair: p1 });
  }
  if (shape === "last") {
    range1Specs.push({ ...named("c1", B + 4200, "verax.tool"), pair: p1 });
    range1Specs.push({ ...named("s1", B + 4300, "verax.tool", { resultOf: "c1" }), pair: p1 });
  } else {
    range1Specs.push({ ...named("rotP", B + 4200, "verax.control"), pair: p1 });
  }
  const skip1 = new Set(shape === "last" ? ["s1"] : []);
  if (name === "E1-F6") skip1.add("a");
  if (name === "E1-F7") skip1.add("h1b");
  const range1Records = signHybridChain(range1Specs, start);
  const range1Cp = hybridCheckpoint(
    range1Epoch(name),
    range1Records.map((record) => record.receipt),
    TT,
    T4,
    checkpointHashSha512(kT.checkpoint),
    keys.W1,
  );
  const packed1 = extractsOfHybrid(range1Records, skip1, keys.kX);
  const ranges: LaterRange[] = [
    {
      id: "1",
      records: range1Records,
      checkpoints: [range1Cp],
      rows: packed1.rows,
      extracts: packed1.extracts,
      prevRecordHash: start,
      anchorCheckpoint: kT,
      anchorRecords: anchorRecordsOf(name, range0),
      receiptPairs: [keys.P1],
      checkpointPairs: [keys.W1, keys.P1],
      ...(hasIssuerTrust(name) ? { anchorIssuer: { publicKeyPem: [keys.kR.publicKeyPem] } } : {}),
    },
  ];
  if (shape === "last") return ranges;

  const rotP = range1Records[range1Records.length - 1]!;
  const range2Records = signHybridChain(
    [
      { ...named("h2", B + 5100, "verax.tool"), pair: keys.P2 },
      { ...named("rotW", B + 5200, "verax.control"), pair: keys.P2 },
    ],
    decisionRecordHashSha512(rotP.receipt),
  );
  const range2Cp = hybridCheckpoint(
    range1Epoch(name) + 1,
    range2Records.map((record) => record.receipt),
    T4,
    T5,
    checkpointHashSha512(range1Cp.checkpoint),
    keys.W1,
  );
  const packed2 = extractsOfHybrid(range2Records, new Set(), keys.kX);
  ranges.push({
    id: "2",
    records: range2Records,
    checkpoints: [range2Cp],
    rows: packed2.rows,
    extracts: packed2.extracts,
    prevRecordHash: decisionRecordHashSha512(rotP.receipt),
    anchorCheckpoint: range1Cp,
    receiptPairs: [keys.P2],
    checkpointPairs: [keys.W1, keys.P2],
  });

  const rotW = range2Records[1]!;
  const range3Start = decisionRecordHashSha512(rotW.receipt);
  const wrongStart = sha512Hex("cedulon/e1/wrong-range-start");
  const range3Epoch = range1Epoch(name) + 2;
  const w3 = witnessAfterRecovery(name) === "W3";
  const range3Pairs: Pair[] = w3 ? [keys.W1, keys.W2, keys.W3, keys.P2] : [keys.W1, keys.W2, keys.P2];

  if (shape === "rotate") {
    const specs: Array<RecSpec & { pair: Pair; prev?: string | null }> = [
      { ...named("h3", B + 6100, "verax.tool"), pair: keys.P2, ...(name === "E1-F1" ? { prev: wrongStart } : {}) },
    ];
    if (name === "E1-F5") specs.push({ ...named("a", B + 6150, "verax.tool", { ref: "a-ref" }), pair: keys.P2 });
    specs.push({ ...named("c3", B + 6200, "verax.tool"), pair: keys.P2 });
    specs.push({ ...named("s3", B + 6300, "verax.tool", { resultOf: "c3" }), pair: keys.P2 });
    const range3Records = signHybridChain(specs, range3Start);
    const range3Cp = hybridCheckpoint(
      range3Epoch,
      range3Records.map((record) => record.receipt),
      T5,
      T6,
      checkpointHashSha512(range2Cp.checkpoint),
      keys.W2,
    );
    const skip3 = new Set(["s3"]);
    if (name === "E1-F5") skip3.add("a");
    const packed3 = extractsOfHybrid(range3Records, skip3, keys.kX);
    ranges.push({
      id: "3",
      records: range3Records,
      checkpoints: [range3Cp],
      rows: packed3.rows,
      extracts: packed3.extracts,
      prevRecordHash: range3Start,
      anchorCheckpoint: range2Cp,
      receiptPairs: [keys.P2],
      checkpointPairs: range3Pairs,
    });
    return ranges;
  }

  const h3 = signHybridChain([{ ...named("h3", B + 6100, "verax.tool"), pair: keys.P2 }], range3Start)[0]!;
  const h3b = signHybridChain(
    [{ ...named("h3b", B + 6200, "verax.tool"), pair: keys.P2 }],
    decisionRecordHashSha512(h3.receipt),
  )[0]!;
  // K_3a closes the range's first epoch; the recovery's epoch e starts with K_3b.
  const e = range3Epoch + 1;
  const k3a = hybridCheckpoint(range3Epoch, [h3.receipt], T5, B + 6150, checkpointHashSha512(range2Cp.checkpoint), keys.W2);
  const k3bPair = w3 ? keys.W3 : keys.W2;
  const k3b = hybridCheckpoint(e, [h3b.receipt], B + 6150, RHO, checkpointHashSha512(k3a.checkpoint), k3bPair);
  const packed3 = extractsOfHybrid([h3, h3b], new Set(), keys.kX);
  ranges.push({
    id: "3",
    records: [h3, h3b],
    checkpoints: [k3a, k3b],
    rows: packed3.rows,
    extracts: packed3.extracts,
    prevRecordHash: range3Start,
    anchorCheckpoint: range2Cp,
    receiptPairs: [keys.P2],
    checkpointPairs: range3Pairs,
  });

  const rec = signHybridChain(
    [{ ...named("rec", RHO, "verax.control"), pair: keys.Q }],
    decisionRecordHashSha512(h3b.receipt),
  )[0]!;
  const qWitness = w3 ? keys.W3 : keys.W2;
  const qCp = hybridCheckpoint(e + 1, [rec.receipt], RHO, RHO + 1, checkpointHashSha512(k3b.checkpoint), qWitness);
  const packedQ = extractsOfHybrid([rec], new Set(), keys.kX);
  ranges.push({
    id: "Q",
    records: [rec],
    checkpoints: [qCp],
    rows: packedQ.rows,
    extracts: packedQ.extracts,
    prevRecordHash: decisionRecordHashSha512(h3b.receipt),
    anchorCheckpoint: k3b,
    receiptPairs: [keys.Q],
    checkpointPairs: [qWitness, keys.Q],
  });

  const p3Records = signHybridChain(
    [
      { ...named("h5", B + 8100, "verax.tool"), pair: keys.P3 },
      { ...named("c5", B + 8200, "verax.tool"), pair: keys.P3 },
      { ...named("s5", B + 8300, "verax.tool", { resultOf: "c5" }), pair: keys.P3 },
    ],
    decisionRecordHashSha512(rec.receipt),
  );
  const p3Cp = hybridCheckpoint(
    e + 2,
    p3Records.map((record) => record.receipt),
    RHO + 1,
    T7,
    checkpointHashSha512(qCp.checkpoint),
    qWitness,
  );
  const packedP3 = extractsOfHybrid(p3Records, new Set(["s5"]), keys.kX);
  ranges.push({
    id: "P3",
    records: p3Records,
    checkpoints: [p3Cp],
    rows: packedP3.rows,
    extracts: packedP3.extracts,
    prevRecordHash: decisionRecordHashSha512(rec.receipt),
    anchorCheckpoint: qCp,
    receiptPairs: [keys.P3],
    checkpointPairs: [qWitness, keys.P3],
  });
  return ranges;
}

const cache = new Map<CaseName, E1Case>();

export function e1Case(name: CaseName): E1Case {
  const held = cache.get(name);
  if (held !== undefined) return held;
  const keys = e1Keys();
  const range0 = buildRange0(name, keys);
  const kT = buildKT(name, keys, range0);
  const built: E1Case = { name, keys, range0, ranges: buildRanges(name, keys, range0, kT), kT };
  cache.set(name, built);
  return built;
}

export function range0AuditInput(ledger: E1Case, extractRef?: string): Record<string, unknown> {
  const range0 = ledger.range0;
  if (range0 === undefined) throw new Error(`${ledger.name} has no range 0`);
  const input: Record<string, unknown> = {
    receipts: range0.records,
    checkpoints: range0.checkpoints,
    settlements: extractRef === undefined ? range0.rows : range0.rows.filter((row) => row.ref === extractRef),
    profile: DECISION_PROFILE,
  };
  if (range0.issuerTrust !== undefined) input.issuerTrust = range0.issuerTrust;
  if (extractRef !== undefined) {
    const extract = range0.extracts.get(extractRef);
    if (extract === undefined) throw new Error(`${ledger.name} range 0 has no extract for ${extractRef}`);
    input.extract = extract;
  }
  return input;
}

export function laterAuditInput(range: LaterRange, extractRef?: string): Record<string, unknown> {
  const input: Record<string, unknown> = {
    receipts: range.records,
    checkpoints: range.checkpoints,
    settlements: extractRef === undefined ? range.rows : range.rows.filter((row) => row.ref === extractRef),
    prevRecordHash: range.prevRecordHash,
    anchorCheckpoint: range.anchorCheckpoint,
    profile: DECISION_PROFILE,
  };
  if (range.anchorRecords !== undefined) input.anchorRecords = range.anchorRecords;
  if (extractRef !== undefined) {
    const extract = range.extracts.get(extractRef);
    if (extract === undefined) throw new Error(`range ${range.id} has no extract for ${extractRef}`);
    input.extract = extract;
  }
  return input;
}

export function laterRecords(range: LaterRange): Record<string, unknown> {
  const records: Record<string, unknown> = { identity: "sha512" };
  if (range.anchorIssuer !== undefined) records.anchorIssuer = range.anchorIssuer;
  return records;
}

export function laterPolicy(range: LaterRange): HybridPolicyConfig {
  return policyConfig(range.receiptPairs, range.checkpointPairs);
}

export function auditRange0(ledger: E1Case, extractRef?: string) {
  return audit(range0AuditInput(ledger, extractRef) as never);
}

export function auditLater(range: LaterRange, extractRef?: string) {
  return auditHybrid(laterAuditInput(range, extractRef) as never, laterPolicy(range), laterRecords(range) as never);
}

export function refsWithRow(rows: EffectRow[]): string[] {
  const seen: string[] = [];
  for (const row of rows) {
    if (!seen.includes(row.ref)) seen.push(row.ref);
  }
  return seen;
}

export function classicHalf(record: SignedDecisionRecord | HybridDecisionRecord): SignedDecisionRecord {
  return "receipt" in record ? record.receipt : record;
}

export function checkpointHalf(checkpoint: SignedCheckpoint | HybridCheckpointSha512): SignedCheckpoint {
  return "checkpoint" in checkpoint ? checkpoint.checkpoint : checkpoint;
}

export { DECISION_PROFILE, decisionRecordHash, decisionRecordHashSha512, checkpointHash, checkpointHashSha512 };
