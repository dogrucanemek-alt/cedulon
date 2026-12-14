import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { pemPqSigner, pemSigner, type HybridPolicyConfig } from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair } from "../pq-fixtures.ts";

/**
 * Where the checkpoint whose PQ half verified comes from: the `checkpoints`
 * list, the anchor, or a hybrid inclusion body.
 */
export const CLASSIC_BODY_SOURCES = ["checkpoints", "anchor", "inclusion"] as const;
export type ClassicBodySource = (typeof CLASSIC_BODY_SOURCES)[number];

/**
 * How a presented classic inclusion body relates to that checkpoint: the same
 * octets as a fresh string, one middle octet changed, a different validly
 * signed checkpoint, or the same length with the last octet changed.
 */
export const CLASSIC_BODY_VARIANTS = ["same-octets", "one-octet-changed", "other-checkpoint", "last-octet-changed"] as const;
export type ClassicBodyVariant = (typeof CLASSIC_BODY_VARIANTS)[number];

export type ClassicBodyCase = {
  input: Record<string, unknown>;
  /** The finding id of the presented classic body. */
  id: string;
  /** Index of the record that carries the presented classic body. */
  index: number;
  /** That record, as presented. */
  record: Record<string, unknown>;
  /** The classic COSE octets of the checkpoint whose PQ half verifies. */
  verified: Buffer;
  /** The classic COSE octets of the presented body, as `Buffer.from(hex, "hex")` reads its hex. */
  presented: Buffer;
};

export type ClassicBodyFixture = {
  policy: HybridPolicyConfig;
  /** One window per source: the verified checkpoint, then one classic body. */
  caseOf(source: ClassicBodySource, variant: ClassicBodyVariant): ClassicBodyCase;
  /** The same window with a classic body that carries this hex. */
  caseWithHex(source: ClassicBodySource, coseHex: string): ClassicBodyCase;
};

const T0 = 1_700_000_000_000;

function withOctetChanged(hex: string, index: number): string {
  const octets = Buffer.from(hex, "hex");
  octets[index] = octets[index]! ^ 1;
  return octets.toString("hex");
}

/**
 * Three hybrid checkpoints of one issuer (anchor, checkpoint, a body carried
 * by an inclusion receipt), a classic-only checkpoint of the same issuer whose
 * PQ half is never presented, and one witness log.
 */
export function classicBodyFixture(): ClassicBodyFixture {
  const classicKeys = ed25519Pair();
  const pqKeys = mlDsa87Pair();
  const classic = pemSigner(classicKeys.privateKeyPem, classicKeys.publicKeyPem);
  const pq = pemPqSigner(pqKeys.privateKeyPem, pqKeys.publicKeyPem);
  const pair = { ed25519Spki: classicKeys.publicKeyPem, mlDsa87Spki: pqKeys.publicKeyPem };
  const policy: HybridPolicyConfig = {
    mode: "hybrid",
    issuerId: "classic-body",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  };
  const anchor = signHybridCheckpoint(buildCheckpointClaims(0, [], T0 - 60_000, T0, null), classic, pq);
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [], T0, T0 + 60_000, checkpointHash(anchor.checkpoint)),
    classic,
    pq,
  );
  const carried = signHybridCheckpoint(
    buildCheckpointClaims(2, [], T0 + 60_000, T0 + 120_000, checkpointHash(checkpoint.checkpoint)),
    classic,
    pq,
  );
  const other = signCheckpoint(
    buildCheckpointClaims(3, [], T0 + 120_000, T0 + 180_000, checkpointHash(carried.checkpoint)),
    classic,
  );
  const witness = ed25519Pair();
  const log = new MemoryTransparencyService(witness);
  const witnessTrust = { publicKeyPem: witness.publicKeyPem };

  const verifiedOf = (source: ClassicBodySource): SignedCheckpoint =>
    source === "checkpoints" ? checkpoint.checkpoint : source === "anchor" ? anchor.checkpoint : carried.checkpoint;

  const windowWith = (source: ClassicBodySource, body: SignedCheckpoint): ClassicBodyCase => {
    const verified = verifiedOf(source);
    // The witness entry names the verified checkpoint's statement; the body is what is presented with it.
    const record = { ...anchorCheckpoint(log, verified), checkpoint: body } as Record<string, unknown>;
    const lead = source === "inclusion" ? [{ ...anchorCheckpoint(log, carried.checkpoint), checkpoint: carried }] : [];
    const input: Record<string, unknown> = {
      receipts: [],
      checkpoints: source === "checkpoints" ? [checkpoint] : [],
      ...(source === "anchor" ? { anchorCheckpoint: anchor } : {}),
      inclusionReceipts: [...lead, record],
      witnessTrust,
    };
    const index = lead.length;
    return {
      input,
      id: `inclusionReceipts[${index}].checkpoint`,
      index,
      record,
      verified: Buffer.from(verified.coseHex, "hex"),
      presented: Buffer.from(body.coseHex, "hex"),
    };
  };

  return {
    policy,
    caseOf(source, variant) {
      const verified = verifiedOf(source);
      const octets = verified.coseHex.length / 2;
      switch (variant) {
        case "same-octets":
          return windowWith(source, { ...verified, coseHex: Buffer.from(verified.coseHex, "hex").toString("hex") });
        case "one-octet-changed":
          return windowWith(source, { ...verified, coseHex: withOctetChanged(verified.coseHex, Math.floor(octets / 2)) });
        case "other-checkpoint":
          return windowWith(source, other);
        case "last-octet-changed":
          return windowWith(source, { ...verified, coseHex: withOctetChanged(verified.coseHex, octets - 1) });
      }
    },
    caseWithHex(source, coseHex) {
      return windowWith(source, { ...verifiedOf(source), coseHex });
    },
  };
}
