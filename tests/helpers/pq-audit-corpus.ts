/**
 * The hybrid audit corpus of `tests/pq-audit.test.ts`: the issuer roles, the
 * opened window, and the generators of the metamorphic and repeated-record
 * inputs. The 0.23.0 comparison script builds the same inputs from here.
 * Every key is made when a function is called, never when the module loads.
 */
import { pemPqSigner, pemSigner, type HybridPolicyConfig, type PqSigner, type Signer } from "@cedulon/cose";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signHybridCheckpoint,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import { signHybridReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { ed25519Pair, mlDsa87Pair, receiptClaims } from "../pq-fixtures.ts";

export type Pair = { publicKeyPem: string; privateKeyPem: string };
export type Roles = {
  receiptEd: Pair;
  receiptPq: Pair;
  checkpointEd: Pair;
  checkpointPq: Pair;
  policy: HybridPolicyConfig;
};

export function pin(ed: string, pq: string) {
  return { ed25519Spki: ed, mlDsa87Spki: pq };
}


export function roles(): Roles {
  const receiptEd = ed25519Pair();
  const receiptPq = mlDsa87Pair();
  const checkpointEd = ed25519Pair();
  const checkpointPq = mlDsa87Pair();
  return {
    receiptEd,
    receiptPq,
    checkpointEd,
    checkpointPq,
    policy: {
      mode: "hybrid",
      issuerId: "issuer-b",
      receiptPairs: [pin(receiptEd.publicKeyPem, receiptPq.publicKeyPem)],
      checkpointPairs: [pin(checkpointEd.publicKeyPem, checkpointPq.publicKeyPem)],
    },
  };
}

export function signers(ed: Pair, pq: Pair): { classic: Signer; pq: PqSigner } {
  return {
    classic: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pq: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  };
}


export function openedWindow(keys: Roles, claimsOver: Partial<SpendReceiptClaims> = {}) {
  const ts = 1_700_000_000_000;
  const start = ts;
  const end = ts + 60_000;
  const claims = receiptClaims({
    timestampMs: ts,
    prevReceiptHash: null,
    amount: "1",
    currency: "USD",
    outcome: "settled",
    ...claimsOver,
  });
  const receiptKeys = signers(keys.receiptEd, keys.receiptPq);
  const checkpointKeys = signers(keys.checkpointEd, keys.checkpointPq);
  const receipt = signHybridReceipt(claims, receiptKeys.classic, receiptKeys.pq);
  const ref = claims.x402PaymentRef;
  if (ref === null) {
    throw new Error("ref");
  }
  const anchor = signHybridCheckpoint(
    buildCheckpointClaims(0, [], start - 60_000, start, null),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [receipt.receipt], start, end, checkpointHash(anchor.checkpoint)),
    checkpointKeys.classic,
    checkpointKeys.pq,
  );
  return {
    keys,
    claims,
    receipt,
    anchor,
    checkpoint,
    start,
    end,
    checkpointKeys,
    settlement: { ref, amount: "1", currency: "USD", timestampMs: ts },
  };
}


export const METAMORPHIC_SEED = 20261204;

export function rngOf(n: number): () => number {
  let state = (METAMORPHIC_SEED + n) >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

export function orderItems<T>(items: T[], rng: () => number): T[] {
  const out = items.slice();
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    const swap = out[i]!;
    out[i] = out[j]!;
    out[j] = swap;
  }
  return out;
}

export type CorpusRow = { kind: string; input: Record<string, unknown> };

export function metamorphicCorpus(opened: ReturnType<typeof openedWindow>): CorpusRow[] {
  const witness = ed25519Pair();
  const log = new MemoryTransparencyService(witness);
  const keys = opened.checkpointKeys;
  const prev = checkpointHash(opened.anchor.checkpoint);
  const epoch1a = signHybridCheckpoint(buildCheckpointClaims(1, [], opened.start, opened.end, prev), keys.classic, keys.pq);
  const epoch1b = signHybridCheckpoint(
    buildCheckpointClaims(1, [], opened.start, opened.end + 1, prev),
    keys.classic,
    keys.pq,
  );
  const epoch2a = signHybridCheckpoint(
    buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1a.checkpoint)),
    keys.classic,
    keys.pq,
  );
  const epoch2b = signHybridCheckpoint(
    buildCheckpointClaims(2, [], opened.end, opened.end + 60_000, checkpointHash(epoch1b.checkpoint)),
    keys.classic,
    keys.pq,
  );
  const inc = (checkpoint: HybridCheckpoint) => ({
    ...anchorCheckpoint(log, checkpoint.checkpoint),
    checkpoint,
  });
  const inclusions = {
    window: inc(opened.checkpoint),
    anchor: inc(opened.anchor),
    epoch1a: inc(epoch1a),
    epoch1b: inc(epoch1b),
    epoch2a: inc(epoch2a),
    epoch2b: inc(epoch2b),
  };
  const witnessTrust = { publicKeyPem: witness.publicKeyPem };
  const kinds = ["valid", "withheld", "equivocating", "mixed"] as const;
  const inputs: CorpusRow[] = [];
  for (let n = 0; n < 200; n += 1) {
    const rng = rngOf(n);
    const kind = kinds[n % 4]!;
    if (kind === "valid") {
      const listed = n % 8 === 0;
      inputs.push({
        kind,
        input: {
          receipts: [opened.receipt],
          checkpoints: listed ? orderItems([opened.anchor, opened.checkpoint], rng) : [opened.checkpoint],
          settlements: [opened.settlement],
          inclusionReceipts: orderItems([inclusions.anchor, inclusions.window], rng),
          witnessTrust,
          ...(listed ? {} : { anchorCheckpoint: opened.anchor }),
        },
      });
    } else if (kind === "withheld") {
      inputs.push({
        kind,
        input: {
          receipts: [],
          checkpoints: [],
          inclusionReceipts: orderItems([inclusions.window, inclusions.epoch2a], rng),
          witnessTrust,
        },
      });
    } else if (kind === "equivocating") {
      inputs.push({
        kind,
        input: {
          receipts: [],
          checkpoints: [],
          inclusionReceipts: orderItems(
            [inclusions.epoch1a, inclusions.epoch1b, inclusions.epoch2a, inclusions.epoch2b],
            rng,
          ),
          witnessTrust,
        },
      });
    } else {
      inputs.push({
        kind,
        input: {
          receipts: [opened.receipt],
          checkpoints: [opened.checkpoint],
          settlements: [opened.settlement],
          anchorCheckpoint: opened.anchor,
          inclusionReceipts: orderItems(
            [inclusions.window, inclusions.epoch1a, inclusions.epoch1b, inclusions.epoch2a],
            rng,
          ),
          witnessTrust,
        },
      });
    }
  }
  return inputs;
}

export function multiplicityCases(opened: ReturnType<typeof openedWindow>): CorpusRow[] {
  const { receipt, checkpoint, anchor, settlement } = opened;
  return [
    {
      kind: "duplicated-settlement",
      input: {
        receipts: [receipt],
        checkpoints: [checkpoint],
        anchorCheckpoint: anchor,
        settlements: [settlement, structuredClone(settlement)],
      },
    },
    {
      kind: "duplicated-receipt",
      input: {
        receipts: [receipt, structuredClone(receipt)],
        checkpoints: [checkpoint],
        anchorCheckpoint: anchor,
        settlements: [settlement],
      },
    },
    {
      kind: "duplicated-checkpoint",
      input: {
        receipts: [receipt],
        checkpoints: [checkpoint, structuredClone(checkpoint)],
        anchorCheckpoint: anchor,
        settlements: [settlement],
      },
    },
    {
      kind: "duplicated-anchor",
      input: {
        receipts: [],
        checkpoints: [anchor, structuredClone(anchor)],
      },
    },
  ];
}
