/**
 * SHA-512 size fixture for pair version 2. Record types are not built here:
 * payloads are encoded directly (CBOR for the decision record and the
 * checkpoint, RFC 8785 octets of `body` for the hybrid extract) and signed
 * with the internal version 2 signer.
 */
import { createHash } from "node:crypto";
import {
  CBOR_MAX_STRING,
  CTY_CHECKPOINT,
  CTY_DECISION_RECORD,
  CTY_EFFECT_EXTRACT,
  assertHybridPayloadBound,
  cborMap,
  encodeCbor,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { canonical } from "@cedulon/core";
import { anchoredExtractOctets } from "@cedulon/checkpoint";
import { signPqCoseSign1Version2 } from "../../packages/cose/src/pq-cose.ts";
import { signPqExtractSign1Version2 } from "../../packages/cose/src/pq-extract.ts";

export const DECISION_RECORD_CLAIM = {
  decider: -70501,
  subject: -70502,
  requestHash: -70503,
  policyHash: -70504,
  inputsHash: -70505,
  decision: -70506,
  reasonCode: -70507,
  ref: -70508,
  effectHash: -70509,
  timestampMs: -70510,
  nonce: -70511,
  prevRecordHash: -70512,
  effectClass: -70513,
} as const;

export const CHECKPOINT_CLAIM = {
  epoch: -70101,
  startMs: -70102,
  endMs: -70103,
  receiptCount: -70104,
  chainHeadHash: -70105,
  totals: -70106,
  prevCheckpointHash: -70107,
  transition: -70113,
} as const;

export type DecisionSha512Claims = {
  decider: string;
  subject: string;
  requestHash: string;
  policyHash: string;
  inputsHash: string | null;
  decision: "allow" | "deny" | "defer";
  reasonCode: string;
  ref: string | null;
  effectHash: string | null;
  timestampMs: number;
  nonce: string;
  prevRecordHash: string | null;
  effectClass: string | null;
};

export type CheckpointSha512Claims = {
  epoch: number;
  startMs: number;
  endMs: number;
  receiptCount: number;
  chainHeadHash: string | null;
  totals: Record<string, string> | null;
  prevCheckpointHash: string | null;
  transition: {
    v: 1;
    kind: string;
    lastClassicSha512: string | null;
    classicCount: number;
  };
};

export type EffectRowSha512 = {
  ref: string;
  effectHash: string;
  effectClass: string;
  timestampMs: number;
};

export type EffectBodySha512 = {
  deciderId: string;
  channelId: string;
  windowStartMs: number;
  windowEndMs: number;
  effects: EffectRowSha512[];
};

export function sha512Hex(label: string): string {
  return createHash("sha512").update(label).digest("hex");
}

export function decisionRecordSha512ToCbor(claims: DecisionSha512Claims): Uint8Array {
  return encodeCbor(
    cborMap([
      [DECISION_RECORD_CLAIM.decider, claims.decider],
      [DECISION_RECORD_CLAIM.subject, claims.subject],
      [DECISION_RECORD_CLAIM.requestHash, claims.requestHash],
      [DECISION_RECORD_CLAIM.policyHash, claims.policyHash],
      [DECISION_RECORD_CLAIM.inputsHash, claims.inputsHash],
      [DECISION_RECORD_CLAIM.decision, claims.decision],
      [DECISION_RECORD_CLAIM.reasonCode, claims.reasonCode],
      [DECISION_RECORD_CLAIM.ref, claims.ref],
      [DECISION_RECORD_CLAIM.effectHash, claims.effectHash],
      [DECISION_RECORD_CLAIM.timestampMs, claims.timestampMs],
      [DECISION_RECORD_CLAIM.nonce, claims.nonce],
      [DECISION_RECORD_CLAIM.prevRecordHash, claims.prevRecordHash],
      [DECISION_RECORD_CLAIM.effectClass, claims.effectClass],
    ]),
  );
}

export function checkpointSha512ToCbor(claims: CheckpointSha512Claims): Uint8Array {
  const totals =
    claims.totals === null
      ? null
      : cborMap(Object.keys(claims.totals).sort().map((k) => [k, claims.totals![k]!] as [string, string]));
  return encodeCbor(
    cborMap([
      [CHECKPOINT_CLAIM.epoch, claims.epoch],
      [CHECKPOINT_CLAIM.startMs, claims.startMs],
      [CHECKPOINT_CLAIM.endMs, claims.endMs],
      [CHECKPOINT_CLAIM.receiptCount, claims.receiptCount],
      [CHECKPOINT_CLAIM.chainHeadHash, claims.chainHeadHash],
      [CHECKPOINT_CLAIM.totals, totals],
      [CHECKPOINT_CLAIM.prevCheckpointHash, claims.prevCheckpointHash],
      [
        CHECKPOINT_CLAIM.transition,
        cborMap([
          ["classicCount", claims.transition.classicCount],
          ["kind", claims.transition.kind],
          ["lastClassicSha512", claims.transition.lastClassicSha512],
          ["v", claims.transition.v],
        ]),
      ],
    ]),
  );
}

export function representativeT(): DecisionSha512Claims {
  return {
    decider: "verax",
    subject: "verax.transition",
    requestHash: sha512Hex("t-request"),
    policyHash: sha512Hex("t-policy"),
    inputsHash: null,
    decision: "allow",
    reasonCode: "transition",
    ref: "t-ref",
    effectHash: sha512Hex("t-effect"),
    timestampMs: 1_700_000_000_000,
    nonce: "t-nonce",
    prevRecordHash: sha512Hex("C_last"),
    effectClass: "payment",
  };
}

export function representativeKt(): CheckpointSha512Claims {
  return {
    epoch: 1,
    startMs: 1_700_000_000_000,
    endMs: 1_700_000_360_000,
    receiptCount: 0,
    chainHeadHash: null,
    totals: {},
    prevCheckpointHash: sha512Hex("k-last"),
    transition: {
      v: 1,
      kind: "verax.hybrid-sha512",
      lastClassicSha512: sha512Hex("C_last"),
      classicCount: 2,
    },
  };
}

export function oneRowExtractBody(): EffectBodySha512 {
  return {
    deciderId: "verax",
    channelId: "transition",
    windowStartMs: 1_700_000_000_000,
    windowEndMs: 1_700_003_600_000,
    effects: [
      {
        ref: "t-ref",
        effectHash: sha512Hex("t-effect"),
        effectClass: "payment",
        timestampMs: 1_700_000_000_000,
      },
    ],
  };
}

export function extractBodyOctets(body: EffectBodySha512): Uint8Array {
  return Buffer.from(canonical(body), "utf8");
}

function growUntil(
  encode: (text: string) => Uint8Array,
  target: number,
): { text: string; payload: Uint8Array } {
  let n = 0;
  let payload = encode("");
  while (payload.length < target) {
    n += 1;
    payload = encode("x".repeat(n));
    if (n > target + 8) {
      throw new Error("grow-failed");
    }
  }
  if (payload.length !== target) {
    throw new Error(`grow-missed:${payload.length}`);
  }
  return { text: "x".repeat(n), payload };
}

export function largestDecisionRecordPayload(): { claims: DecisionSha512Claims; payload: Uint8Array } {
  const base = representativeT();
  const grown = growUntil((reasonCode) => decisionRecordSha512ToCbor({ ...base, reasonCode }), CBOR_MAX_STRING);
  return { claims: { ...base, reasonCode: grown.text }, payload: grown.payload };
}

export function oneOverDecisionRecordPayload(): { claims: DecisionSha512Claims; payload: Uint8Array } {
  const largest = largestDecisionRecordPayload();
  const payload = decisionRecordSha512ToCbor({ ...largest.claims, reasonCode: `${largest.claims.reasonCode}x` });
  if (payload.length !== CBOR_MAX_STRING + 1) {
    throw new Error(`decision-one-over:${payload.length}`);
  }
  return { claims: { ...largest.claims, reasonCode: `${largest.claims.reasonCode}x` }, payload };
}

// The mark's `kind` stays at its 128-octet maximum (R4b). The free text that grows is the amount of
// one `totals` entry, a decimal string of digits in minor units.
function checkpointWithTotal(start: CheckpointSha512Claims, amount: string): CheckpointSha512Claims {
  return { ...start, totals: { EUR: amount } };
}

export function largestCheckpointPayload(): { claims: CheckpointSha512Claims; payload: Uint8Array } {
  const base = representativeKt();
  const start = { ...base, transition: { ...base.transition, kind: "k".repeat(128) } };
  const grown = growUntil(
    (text) => checkpointSha512ToCbor(checkpointWithTotal(start, `1${text.replace(/x/g, "0")}`)),
    CBOR_MAX_STRING,
  );
  const amount = `1${grown.text.replace(/x/g, "0")}`;
  return { claims: checkpointWithTotal(start, amount), payload: grown.payload };
}

export function oneOverCheckpointPayload(): { claims: CheckpointSha512Claims; payload: Uint8Array } {
  const largest = largestCheckpointPayload();
  const amount = `${largest.claims.totals?.EUR ?? ""}0`;
  const claims = checkpointWithTotal(largest.claims, amount);
  const payload = checkpointSha512ToCbor(claims);
  if (payload.length !== CBOR_MAX_STRING + 1) {
    throw new Error(`checkpoint-one-over:${payload.length}`);
  }
  return { claims, payload };
}

function rowAt(index: number): EffectRowSha512 {
  return {
    ref: `r${String(index).padStart(6, "0")}`,
    effectHash: sha512Hex(`effect-${index}`),
    effectClass: "payment",
    timestampMs: 1_700_000_000_000 + index,
  };
}

export function largestHybridExtractBody(): { body: EffectBodySha512; payload: Uint8Array; rows: number } {
  const body: EffectBodySha512 = {
    deciderId: "verax",
    channelId: "transition",
    windowStartMs: 1_700_000_000_000,
    windowEndMs: 1_700_100_000_000,
    effects: [],
  };
  let rows = 0;
  let payload = extractBodyOctets(body);
  for (;;) {
    const next: EffectBodySha512 = { ...body, effects: [...body.effects, rowAt(rows)] };
    const nextPayload = extractBodyOctets(next);
    if (nextPayload.length > CBOR_MAX_STRING) break;
    body.effects = next.effects;
    payload = nextPayload;
    rows += 1;
  }
  return { body, payload, rows };
}

export function oneOverHybridExtractBody(): { body: EffectBodySha512; payload: Uint8Array } {
  const largest = largestHybridExtractBody();
  let deciderId = largest.body.deciderId;
  let payload = largest.payload;
  while (payload.length < CBOR_MAX_STRING + 1) {
    deciderId += "x";
    payload = extractBodyOctets({ ...largest.body, deciderId });
  }
  if (payload.length !== CBOR_MAX_STRING + 1) {
    throw new Error(`extract-one-over:${payload.length}`);
  }
  return { body: { ...largest.body, deciderId }, payload };
}

export function bodyWithRows(rows: number): EffectBodySha512 {
  const effects: EffectRowSha512[] = [];
  for (let i = 0; i < rows; i += 1) effects.push(rowAt(i));
  return {
    deciderId: "verax",
    channelId: "transition",
    windowStartMs: 1_700_000_000_000,
    windowEndMs: 1_700_000_000_000 + rows + 1,
    effects,
  };
}

export type CountedSigners = {
  classic: Signer;
  pq: PqSigner;
  classicCalls: () => number;
  pqCalls: () => number;
};

export function countedSigners(
  ed: { privateKeyPem: string; publicKeyPem: string },
  pq: { privateKeyPem: string; publicKeyPem: string },
): CountedSigners {
  const innerClassic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
  const innerPq = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  let classicCalls = 0;
  let pqCalls = 0;
  return {
    classic: {
      publicKeyPem: innerClassic.publicKeyPem,
      sign(bytes) {
        classicCalls += 1;
        return innerClassic.sign(bytes);
      },
    },
    pq: {
      alg: -50,
      publicKeyPem: innerPq.publicKeyPem,
      sign(bytes) {
        pqCalls += 1;
        return innerPq.sign(bytes);
      },
    },
    classicCalls: () => classicCalls,
    pqCalls: () => pqCalls,
  };
}

export function signCborVersion2(
  payload: Uint8Array,
  classic: Signer,
  pq: PqSigner,
  contentType: string,
): { classicBytes: Uint8Array; pqBytes: Uint8Array } {
  assertHybridPayloadBound(payload);
  const classicBytes = signCoseSign1(payload, classic, contentType);
  const pqBytes = signPqCoseSign1Version2(classicBytes, pq, contentType);
  return { classicBytes, pqBytes };
}

export function signExtractVersion2(
  body: EffectBodySha512,
  classic: Signer,
  pq: PqSigner,
): { payload: Uint8Array; signature: string; publicKeyPem: string; pqCoseHex: string; pqBytes: Uint8Array } {
  const payload = extractBodyOctets(body);
  if (payload.length > CBOR_MAX_STRING) {
    throw new Error("cbor-too-large");
  }
  const signature = Buffer.from(classic.sign(payload)).toString("base64");
  const anchored = anchoredExtractOctets({ body, signature, publicKeyPem: classic.publicKeyPem });
  if (anchored === null) throw new Error("anchored-octets");
  const pqBytes = signPqExtractSign1Version2(payload, anchored, pq, CTY_EFFECT_EXTRACT);
  return {
    payload,
    signature,
    publicKeyPem: classic.publicKeyPem,
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
    pqBytes,
  };
}

export function wrapReceipt(classicBytes: Uint8Array, pqBytes: Uint8Array, publicKeyPem: string, claims: unknown) {
  return {
    hybrid: 1 as const,
    receipt: {
      claims,
      publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
  };
}

export function wrapCheckpoint(classicBytes: Uint8Array, pqBytes: Uint8Array, publicKeyPem: string, claims: unknown) {
  return {
    hybrid: 1 as const,
    checkpoint: {
      claims,
      publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
  };
}

export { CTY_CHECKPOINT, CTY_DECISION_RECORD, CTY_EFFECT_EXTRACT };
