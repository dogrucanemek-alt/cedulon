import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";

import { audit, DECISION_PROFILE } from "@cedulon/audit";
import {
  anchoredExtractOctets,
  buildCheckpointClaims,
  signCheckpoint,
  totalsFromDecisionRecords,
  verifyExtractTimeAnchor,
} from "@cedulon/checkpoint";
import * as cose from "@cedulon/cose";
import {
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  isCborMap,
  kidFromPublicKeyPem,
  mapGet,
  pemPqSigner,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import {
  canonical,
  decisionRecordHash,
  generateDecisionRecordKeys,
  signDecisionRecord,
  type DecisionRecordClaims,
  type SignedDecisionRecord,
} from "@cedulon/core";
import * as effectPackage from "@cedulon/effect-extract";
import { generateEffectExtractKeys, signEffectExtract, verifyEffectExtract } from "@cedulon/effect-extract";
import { generateReceiptKeys, signReceipt } from "@cedulon/receipts";
import * as railPackage from "@cedulon/x402-adapter";
import { generateExtractKeys, signRailExtract, verifyRailExtract } from "@cedulon/x402-adapter";

import type { SignedEffectExtract } from "@cedulon/effect-extract";
import type { SignedRailExtract } from "@cedulon/x402-adapter";

import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, replaceSignature, requirePositiveRuntime, sha384, signedPq } from "./pq-fixtures.ts";

const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;
const MID = NOW + 1_800_000;
const RAIL_CTY = "application/cedulon-rail-extract+json";
const EFFECT_CTY = "application/cedulon-effect-extract+json";
const RECEIPT_CTY = "application/cedulon-receipt+cbor";
/** The per-envelope cap of the hybrid layer: twice CBOR_MAX_BYTES. */
const HYBRID_HEX_MAX = 2 * cose.CBOR_MAX_BYTES;
const EFFECT_HASH = createHash("sha256").update("cedulon/hybrid-extract-test").digest("hex");

type Keys = { publicKeyPem: string; privateKeyPem: string };
type Extract = { body: unknown; signature: string; publicKeyPem: string; pqCoseHex?: string };
type Result = HybridVerifyResult;

type Kind = {
  label: string;
  cty: string;
  otherCty: string;
  keys: Keys;
  body(): Record<string, unknown>;
  changedBody(): Record<string, unknown>;
  /** A body the 0.23.0 shape rule refuses, and the rule's name for it. */
  badShape(): { body: Record<string, unknown>; name: string };
  signClassic(body: Record<string, unknown>, keys?: Keys): Extract;
  verifyClassic(extract: unknown, pin?: string): boolean;
  signHybrid(body: Record<string, unknown>, pq: PqSigner, keys?: Keys): Extract;
  verifyHybrid(extract: unknown, policy: unknown): Result;
  auditOf(extract: Extract, anchor?: AnchorInput): unknown;
};

// The new names are read through the package namespaces, so on a build
// without them each test fails on its own instead of the whole file.
type HybridSign = (body: unknown, privateKeyPem: string, publicKeyPem: string, pq: PqSigner) => Extract;
type HybridVerify = (extract: unknown, policy: unknown) => Result;
const railNew = railPackage as unknown as { signHybridRailExtract: HybridSign; verifyHybridRailExtract: HybridVerify };
const effectNew = effectPackage as unknown as {
  signHybridEffectExtract: HybridSign;
  verifyHybridEffectExtract: HybridVerify;
};
const coseNew = cose as unknown as {
  CTY_RAIL_EXTRACT: string;
  CTY_EFFECT_EXTRACT: string;
  signPqExtractSign1: unknown;
  verifyHybridExtractEnvelope: unknown;
};

const railKeys = generateExtractKeys();
const effectKeys = generateEffectExtractKeys();
const otherEd = ed25519Pair();
const issuer = generateReceiptKeys();
const decider = generateDecisionRecordKeys();

// ---------------------------------------------------------------- time anchor

const OTS_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const BITCOIN = "0588960d73d71901";
const EASY_BITS = 0x1f00ffff;
const HEIGHT = 50;
const SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);

type AnchorInput = {
  otsProofHex: string;
  pinnedBitcoinHeaders: Record<number, string>;
  allowTestNetworkDifficulty: true;
};

function varuint(n: number): Buffer {
  if (n === 0) return Buffer.from([0]);
  const out: number[] = [];
  let x = n;
  while (x > 0) {
    let b = x & 0x7f;
    x = Math.floor(x / 128);
    if (x > 0) b |= 0x80;
    out.push(b);
  }
  return Buffer.from(out);
}

function meetsTarget(header: Buffer): boolean {
  const bits = header.readUInt32LE(72);
  const size = bits >>> 24;
  const target = BigInt(bits & 0x007fffff) << (8n * BigInt(size - 3));
  const hash = createHash("sha256").update(createHash("sha256").update(header).digest()).digest();
  return BigInt(`0x${Buffer.from(hash).reverse().toString("hex")}`) <= target;
}

/** An OpenTimestamps proof over SHA-256 of `octets`, with its pinned header at `timeSec`. */
function anchorOver(octets: Uint8Array, timeSec: number): AnchorInput {
  const digest = createHash("sha256").update(octets).digest();
  const merkle = createHash("sha256").update(Buffer.concat([digest, SUFFIX])).digest();
  const height = varuint(HEIGHT);
  const att = Buffer.concat([Buffer.from([0x00]), Buffer.from(BITCOIN, "hex"), varuint(height.length), height]);
  const proof = Buffer.concat([
    OTS_MAGIC,
    Buffer.from([0x01, 0x08]),
    digest,
    Buffer.from([0xf0]),
    varuint(SUFFIX.length),
    SUFFIX,
    Buffer.from([0x08]),
    att,
  ]);
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(timeSec >>> 0, 68);
  header.writeUInt32LE(EASY_BITS >>> 0, 72);
  for (let nonce = 0; nonce < 0x200000; nonce += 1) {
    header.writeUInt32LE(nonce >>> 0, 76);
    if (meetsTarget(header)) {
      return {
        otsProofHex: proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: header.toString("hex") },
        allowTestNetworkDifficulty: true,
      };
    }
  }
  throw new Error("no nonce met the test target");
}

function anchorFor(extract: Extract): AnchorInput {
  const octets = anchoredExtractOctets(extract);
  assert.ok(octets, "the extract has anchored octets");
  return anchorOver(octets, Math.ceil(END / 1000));
}

function timeAnchorOf(extract: Extract, anchor: AnchorInput): unknown {
  return verifyExtractTimeAnchor(extract, Buffer.from(anchor.otsProofHex, "hex"), {
    pinnedBitcoinHeaders: anchor.pinnedBitcoinHeaders,
    allowTestNetworkDifficulty: true,
  });
}

// ---------------------------------------------------------------- the two kinds

function railBody(ref = "r-1", amount = "1"): Record<string, unknown> {
  return {
    accountId: "acct",
    railId: "rail",
    windowStartMs: NOW,
    windowEndMs: END,
    settlements: [{ ref, amount, currency: "USD", timestampMs: MID }],
  };
}

function effectBody(ref = "ref-1"): Record<string, unknown> {
  return {
    deciderId: "decider-1",
    channelId: "ig-dm",
    windowStartMs: NOW,
    windowEndMs: END,
    effects: [{ ref, effectHash: EFFECT_HASH, effectClass: "ig-dm-reply", timestampMs: MID }],
  };
}

const spendReceipt = signReceipt(
  {
    payer: "payer",
    payee: "payee-1",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "r-1",
    timestampMs: MID,
    nonce: "n-hybrid-extract",
    prevReceiptHash: null,
    outcome: "settled",
  },
  issuer.privateKeyPem,
  issuer.publicKeyPem,
);

const spendCheckpoint = signCheckpoint(
  buildCheckpointClaims(1, [spendReceipt], NOW, END, null),
  issuer.privateKeyPem,
  issuer.publicKeyPem,
);

const decisionClaims: DecisionRecordClaims = {
  decider: "decider-1",
  subject: "subject-1",
  requestHash: EFFECT_HASH,
  policyHash: EFFECT_HASH,
  inputsHash: null,
  decision: "allow",
  reasonCode: "ok",
  ref: "ref-1",
  effectHash: EFFECT_HASH,
  timestampMs: MID,
  nonce: "n-dec".padEnd(16, "-"),
  prevRecordHash: null,
  effectClass: "ig-dm-reply",
};
const decision: SignedDecisionRecord = signDecisionRecord(decisionClaims, decider.privateKeyPem, decider.publicKeyPem);
const decisionCheckpoint = signCheckpoint(
  buildCheckpointClaims(1, [decision], NOW, END, null, totalsFromDecisionRecords, decisionRecordHash),
  decider.privateKeyPem,
  decider.publicKeyPem,
);

const RAIL: Kind = {
  label: "rail",
  cty: RAIL_CTY,
  otherCty: EFFECT_CTY,
  keys: railKeys,
  body: () => railBody(),
  changedBody: () => railBody("r-1", "2"),
  badShape: () => {
    const body = railBody();
    delete body.settlements;
    return { body, name: "missing-extract-settlements" };
  },
  signClassic: (body, keys = railKeys) =>
    signRailExtract(body as never, keys.privateKeyPem, keys.publicKeyPem) as Extract,
  verifyClassic: (extract, pin) => verifyRailExtract(extract as never, pin),
  signHybrid: (body, pq, keys = railKeys) =>
    railNew.signHybridRailExtract(body, keys.privateKeyPem, keys.publicKeyPem, pq),
  verifyHybrid: (extract, policy) => railNew.verifyHybridRailExtract(extract, policy),
  auditOf: (extract, anchor) =>
    audit({
      receipts: [spendReceipt],
      checkpoints: [spendCheckpoint],
      extract: extract as never,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: { publicKeyPem: railKeys.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: NOW, windowEndMs: END },
      ...(anchor === undefined ? {} : { extractAnchors: anchor, requireExtractAnchor: true }),
    }),
};

const EFFECT: Kind = {
  label: "effect",
  cty: EFFECT_CTY,
  otherCty: RAIL_CTY,
  keys: effectKeys,
  body: () => effectBody(),
  changedBody: () => effectBody("ref-2"),
  badShape: () => ({ body: { ...effectBody(), extra: 1 }, name: "unknown-effect-field-extra" }),
  signClassic: (body, keys = effectKeys) =>
    signEffectExtract(body as never, keys.privateKeyPem, keys.publicKeyPem) as Extract,
  verifyClassic: (extract, pin) => verifyEffectExtract(extract as never, pin),
  signHybrid: (body, pq, keys = effectKeys) =>
    effectNew.signHybridEffectExtract(body, keys.privateKeyPem, keys.publicKeyPem, pq),
  verifyHybrid: (extract, policy) => effectNew.verifyHybridEffectExtract(extract, policy),
  auditOf: (extract, anchor) =>
    audit({
      receipts: [decision],
      checkpoints: [decisionCheckpoint],
      issuerTrust: { publicKeyPem: decider.publicKeyPem },
      profile: DECISION_PROFILE,
      extract: extract as never,
      trust: { publicKeyPem: effectKeys.publicKeyPem, accountId: "decider-1", railId: "ig-dm", windowStartMs: NOW, windowEndMs: END },
      ...(anchor === undefined ? {} : { extractAnchors: anchor, requireExtractAnchor: true }),
    }),
};

// ---------------------------------------------------------------- shared fixtures

let pqA: Keys | null = null;
let pqB: Keys | null = null;

/** Keys and policies exist only on a runtime with ML-DSA-87; elsewhere the PQ tests return early. */
function armed(): boolean {
  if (!requirePositiveRuntime()) return false;
  if (pqA === null) {
    pqA = mlDsa87Pair();
    pqB = mlDsa87Pair();
  }
  return true;
}

function signerA(): PqSigner {
  return pemPqSigner(pqA!.privateKeyPem, pqA!.publicKeyPem);
}

function signerB(): PqSigner {
  return pemPqSigner(pqB!.privateKeyPem, pqB!.publicKeyPem);
}

function policyOf(...pairs: Array<{ ed: string; pq: string }>): HybridPolicy {
  const pins = pairs.map((p) => ({ ed25519Spki: p.ed, mlDsa87Spki: p.pq }));
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "extract-signer",
    receiptPairs: pins,
    checkpointPairs: pins,
  });
  if (!created.ok) throw new Error(`${created.code}/${created.detail}`);
  return created.policy;
}

/** The signer's own pair: its Ed25519 extract key and ML-DSA-87 key A. */
function ownPolicy(kind: Kind): HybridPolicy {
  return policyOf({ ed: kind.keys.publicKeyPem, pq: pqA!.publicKeyPem });
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function payloadOf(body: unknown): Buffer {
  return Buffer.from(canonical(body), "utf8");
}

/**
 * The PQ half laid out by hand from the note: payload the RFC 8785 octets of
 * `body`, alg -50, the extract content type, kid, and the pair digest over
 * the anchored extract octets. Each option replaces one of those.
 */
function handHybrid(
  kind: Kind,
  classic: Extract,
  opts: { pq?: PqSigner; payload?: Uint8Array; digestOver?: Uint8Array; contentType?: string } = {},
): Extract {
  const anchored = anchoredExtractOctets(classic);
  assert.ok(anchored, "the classic extract has anchored octets");
  const pqCose = signedPq({
    payload: opts.payload ?? payloadOf(classic.body),
    pq: opts.pq ?? signerA(),
    classicBytes: opts.digestOver ?? anchored,
    contentType: opts.contentType ?? kind.cty,
  });
  return { ...classic, pqCoseHex: hex(pqCose) };
}

function refusal(result: Result): { code: string; detail: string } | "accepted" {
  return result.ok ? "accepted" : { code: result.code, detail: result.detail };
}

function stable(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value));
}

type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
// Checked by tsc: each exported type is the 0.23.0 extract type with `pqCoseHex`.
const railTypeIsTheNoteType: Same<railPackage.HybridRailExtract, SignedRailExtract & { pqCoseHex: string }> = true;
const effectTypeIsTheNoteType: Same<effectPackage.HybridEffectExtract, SignedEffectExtract & { pqCoseHex: string }> =
  true;

describe("hybrid extracts: the new names", () => {
  it("HybridRailExtract and HybridEffectExtract are SignedRailExtract and SignedEffectExtract with pqCoseHex", () => {
    assert.equal(railTypeIsTheNoteType && effectTypeIsTheNoteType, true);
  });

  it("@cedulon/cose exports CTY_RAIL_EXTRACT and CTY_EFFECT_EXTRACT with the note's content types", () => {
    assert.equal(coseNew.CTY_RAIL_EXTRACT, RAIL_CTY);
    assert.equal(coseNew.CTY_EFFECT_EXTRACT, EFFECT_CTY);
  });

  it("@cedulon/cose exports the extract PQ half: signPqExtractSign1 and verifyHybridExtractEnvelope", () => {
    assert.equal(typeof coseNew.signPqExtractSign1, "function");
    assert.equal(typeof coseNew.verifyHybridExtractEnvelope, "function");
  });

  it("@cedulon/x402-adapter exports signHybridRailExtract and verifyHybridRailExtract", () => {
    assert.equal(typeof railNew.signHybridRailExtract, "function");
    assert.equal(typeof railNew.verifyHybridRailExtract, "function");
  });

  it("@cedulon/effect-extract exports signHybridEffectExtract and verifyHybridEffectExtract", () => {
    assert.equal(typeof effectNew.signHybridEffectExtract, "function");
    assert.equal(typeof effectNew.verifyHybridEffectExtract, "function");
  });
});

for (const kind of [RAIL, EFFECT]) {
  describe(`hybrid ${kind.label} extract: signing`, () => {
    it("keeps body, signature and publicKeyPem of the 0.23.0 extract and adds pqCoseHex", () => {
      if (!armed()) return;
      const body = kind.body();
      const hybrid = kind.signHybrid(body, signerA());
      const classic = kind.signClassic(kind.body());
      assert.deepEqual(Object.keys(hybrid), ["body", "signature", "publicKeyPem", "pqCoseHex"]);
      assert.equal(hybrid.body, body);
      assert.equal(hybrid.signature, classic.signature, "the raw Ed25519 signature over the RFC 8785 body");
      assert.equal(hybrid.publicKeyPem, kind.keys.publicKeyPem);
      assert.match(hybrid.pqCoseHex!, /^[0-9a-f]+$/);
    });

    it("a 0.23.0 verifier accepts the signed hybrid extract under the pin, as it accepts the classic one", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      assert.equal(kind.verifyClassic(hybrid, kind.keys.publicKeyPem), true);
      assert.equal(kind.verifyClassic(hybrid, otherEd.publicKeyPem), false);
    });

    it("anchoredExtractOctets of the signed hybrid extract are those of its classic members", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const { pqCoseHex: _pq, ...classic } = hybrid;
      assert.deepEqual(anchoredExtractOctets(hybrid), anchoredExtractOctets(classic));
    });

    it("lays the PQ half out as the note does: alg -50, the extract content type, kid, the pair header", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const msg = decodeCoseSign1(Buffer.from(hybrid.pqCoseHex!, "hex"));
      const header = decodeCbor(msg.protectedHeader);
      assert.ok(isCborMap(header));
      assert.deepEqual(
        header.$map.map(([key]) => key),
        [1, 3, 4, "cedulon-pair"],
      );
      assert.equal(mapGet(header, 1), -50);
      assert.equal(mapGet(header, 3), kind.cty);
      assert.deepEqual(Buffer.from(mapGet(header, 4) as Uint8Array), Buffer.from(kidFromPublicKeyPem(pqA!.publicKeyPem)));
      assert.deepEqual(Buffer.from(msg.payload), payloadOf(hybrid.body), "the payload is the RFC 8785 octets of body");
    });

    it("the pair digest is SHA-384 of the anchored extract octets, not of the body octets", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const header = decodeCbor(decodeCoseSign1(Buffer.from(hybrid.pqCoseHex!, "hex")).protectedHeader);
      assert.ok(isCborMap(header));
      const pair = mapGet(header, "cedulon-pair") as [number, number[], Uint8Array];
      assert.equal(pair[0], 1);
      assert.deepEqual(pair[1], [cose.COSE_ALG_ED25519, cose.COSE_ALG_ML_DSA_87]);
      const anchored = anchoredExtractOctets(hybrid);
      assert.ok(anchored);
      assert.deepEqual(Buffer.from(pair[2]), sha384(anchored));
      assert.notDeepEqual(Buffer.from(pair[2]), sha384(payloadOf(hybrid.body)));
    });

    it("refuses to sign a body the 0.23.0 shape rule refuses, by the rule's name", () => {
      if (!armed()) return;
      const bad = kind.badShape();
      assert.throws(() => kind.signHybrid(bad.body, signerA()), new RegExp(`^Error: ${bad.name}$`));
    });
  });

  describe(`hybrid ${kind.label} extract: verification under the signer's pair`, () => {
    it("accepts the signed hybrid extract under the signer's pair", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      assert.equal(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), "accepted");
    });

    it("refuses the same extract under another signer's pair as issuer-key-mismatch / kid", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const other = policyOf({ ed: otherEd.publicKeyPem, pq: pqB!.publicKeyPem });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, other)), { code: "issuer-key-mismatch", detail: "kid" });
    });

    it("accepts a PQ half laid out by hand from the note", () => {
      if (!armed()) return;
      const hybrid = handHybrid(kind, kind.signClassic(kind.body()));
      assert.equal(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), "accepted");
    });

    it("the extract with pqCoseHex removed, the 0.23.0 classic form, is pq-signature-missing / legacy-object", () => {
      if (!armed()) return;
      const { pqCoseHex: _pq, ...classic } = kind.signHybrid(kind.body(), signerA());
      assert.deepEqual(refusal(kind.verifyHybrid(classic, ownPolicy(kind))), {
        code: "pq-signature-missing",
        detail: "legacy-object",
      });
    });

    it("the same extract with pqCoseHex: \"\" is pq-signature-missing / pq-absent", () => {
      if (!armed()) return;
      const hybrid = { ...kind.signHybrid(kind.body(), signerA()), pqCoseHex: "" };
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-signature-missing",
        detail: "pq-absent",
      });
    });

    it("the hybrid extract without signature is pq-signature-missing / legacy-object", () => {
      if (!armed()) return;
      const { signature: _sig, ...stripped } = kind.signHybrid(kind.body(), signerA());
      assert.deepEqual(refusal(kind.verifyHybrid(stripped, ownPolicy(kind))), {
        code: "pq-signature-missing",
        detail: "legacy-object",
      });
    });

    it("a PQ payload that is the same JSON value but not its RFC 8785 octets is pq-suite-mismatch / payload", () => {
      if (!armed()) return;
      const classic = kind.signClassic(kind.body());
      const spaced = Buffer.from(JSON.stringify(classic.body, null, 1), "utf8");
      assert.notDeepEqual(spaced, payloadOf(classic.body));
      const hybrid = handHybrid(kind, classic, { payload: spaced });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "payload",
      });
    });

    it("a PQ payload over another body is pq-suite-mismatch / payload", () => {
      if (!armed()) return;
      const classic = kind.signClassic(kind.body());
      const hybrid = handHybrid(kind, classic, { payload: payloadOf(kind.changedBody()) });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "payload",
      });
    });

    it("a pair digest over the RFC 8785 octets of body instead of the anchored octets is pq-suite-mismatch / pair-digest", () => {
      if (!armed()) return;
      const classic = kind.signClassic(kind.body());
      const hybrid = handHybrid(kind, classic, { digestOver: payloadOf(classic.body) });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "pair-digest",
      });
    });

    it("a PQ half with the receipt content type is pq-suite-mismatch / content-type", () => {
      if (!armed()) return;
      const hybrid = handHybrid(kind, kind.signClassic(kind.body()), { contentType: RECEIPT_CTY });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "content-type",
      });
    });

    it("a PQ half with the other extract's content type is pq-suite-mismatch / content-type", () => {
      if (!armed()) return;
      const hybrid = handHybrid(kind, kind.signClassic(kind.body()), { contentType: kind.otherCty });
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "content-type",
      });
    });

    it("a changed last octet of the ML-DSA-87 signature is pq-signature-bad / pq-verify", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const msg = decodeCoseSign1(Buffer.from(hybrid.pqCoseHex!, "hex"));
      const sig = Uint8Array.from(msg.signature);
      sig[sig.length - 1] = sig[sig.length - 1]! ^ 0x01;
      const tampered = { ...hybrid, pqCoseHex: hex(replaceSignature(Buffer.from(hybrid.pqCoseHex!, "hex"), sig)) };
      assert.deepEqual(refusal(kind.verifyHybrid(tampered, ownPolicy(kind))), {
        code: "pq-signature-bad",
        detail: "pq-verify",
      });
    });

    it("the PQ half binds the classic signature: another signature under it is pq-suite-mismatch / pair-digest", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const other = kind.signClassic(kind.changedBody());
      const swapped = { ...hybrid, signature: other.signature };
      assert.deepEqual(refusal(kind.verifyHybrid(swapped, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "pair-digest",
      });
    });

    it("a PQ half signed again over a forged classic signature is classic-signature-bad / classic-verify", () => {
      if (!armed()) return;
      const classic = kind.signClassic(kind.body());
      const forgedSig = Buffer.from(classic.signature, "base64");
      forgedSig[0] = forgedSig[0]! ^ 0x01;
      const forged = { ...classic, signature: forgedSig.toString("base64") };
      const hybrid = handHybrid(kind, forged);
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "classic-signature-bad",
        detail: "classic-verify",
      });
    });

    it("a carried Ed25519 key that is not the pair's is issuer-key-mismatch / kid, though both halves verify", () => {
      if (!armed()) return;
      const classic = kind.signClassic(kind.body(), otherEd);
      assert.equal(kind.verifyClassic(classic), true);
      const hybrid = handHybrid(kind, classic);
      assert.deepEqual(refusal(kind.verifyHybrid(hybrid, ownPolicy(kind))), {
        code: "issuer-key-mismatch",
        detail: "kid",
      });
    });

    it("both halves are compared: the Ed25519 half of one pinned pair with the ML-DSA-87 half of another is issuer-key-mismatch / kid", () => {
      if (!armed()) return;
      const both = policyOf(
        { ed: kind.keys.publicKeyPem, pq: pqA!.publicKeyPem },
        { ed: otherEd.publicKeyPem, pq: pqB!.publicKeyPem },
      );
      const mixed = kind.signHybrid(kind.body(), signerB());
      assert.deepEqual(refusal(kind.verifyHybrid(mixed, both)), { code: "issuer-key-mismatch", detail: "kid" });
      const matched = kind.signHybrid(kind.body(), signerB(), otherEd);
      assert.equal(refusal(kind.verifyHybrid(matched, both)), "accepted");
    });

    it("a body the 0.23.0 shape rule refuses is pq-suite-mismatch with the rule's name", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const bad = kind.badShape();
      assert.deepEqual(refusal(kind.verifyHybrid({ ...hybrid, body: bad.body }, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: bad.name,
      });
    });
  });

  describe(`hybrid ${kind.label} extract: trust comes from the argument`, () => {
    it("a plain object, a JSON round trip of the policy, and no policy are hybrid-policy-invalid / policy", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const policy = ownPolicy(kind);
      for (const given of [{}, JSON.parse(JSON.stringify(policy)), undefined, null]) {
        assert.deepEqual(refusal(kind.verifyHybrid(hybrid, given)), {
          code: "hybrid-policy-invalid",
          detail: "policy",
        });
      }
    });

    it("a policy carried in the extract is refused as wrapper-members, also when it is the policy the caller passes", () => {
      if (!armed()) return;
      const policy = ownPolicy(kind);
      const hybrid = kind.signHybrid(kind.body(), signerA());
      for (const name of ["policy", "railPolicy", "effectPolicy", "pins"]) {
        assert.deepEqual(refusal(kind.verifyHybrid({ ...hybrid, [name]: policy }, policy)), {
          code: "pq-suite-mismatch",
          detail: "wrapper-members",
        });
      }
    });

    it("a pair carried in the extract does not replace the caller's: the signer's own policy in the input is refused", () => {
      if (!armed()) return;
      const stranger = kind.signHybrid(kind.body(), signerB(), otherEd);
      const strangerPolicy = policyOf({ ed: otherEd.publicKeyPem, pq: pqB!.publicKeyPem });
      const result = kind.verifyHybrid({ ...stranger, policy: strangerPolicy }, ownPolicy(kind));
      assert.deepEqual(refusal(result), { code: "pq-suite-mismatch", detail: "wrapper-members" });
      assert.deepEqual(refusal(kind.verifyHybrid(stranger, ownPolicy(kind))), {
        code: "issuer-key-mismatch",
        detail: "kid",
      });
    });
  });

  describe(`hybrid ${kind.label} extract: edge-case inputs`, () => {
    it("a getter on any of the four members is never called, and the extract is pq-suite-mismatch / wrapper-members", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      for (const name of ["body", "signature", "publicKeyPem", "pqCoseHex"] as const) {
        let calls = 0;
        const copy: Record<string, unknown> = { ...hybrid };
        const value = copy[name];
        Object.defineProperty(copy, name, {
          enumerable: true,
          get: () => {
            calls += 1;
            return value;
          },
        });
        assert.deepEqual(refusal(kind.verifyHybrid(copy, ownPolicy(kind))), {
          code: "pq-suite-mismatch",
          detail: "wrapper-members",
        });
        assert.equal(calls, 0, `${name} getter`);
      }
    });

    it("a non-enumerable member and a symbol key are pq-suite-mismatch / wrapper-members", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      for (const name of ["body", "signature", "publicKeyPem", "pqCoseHex"] as const) {
        const copy: Record<string, unknown> = { ...hybrid };
        Object.defineProperty(copy, name, { enumerable: false, value: copy[name] });
        assert.deepEqual(refusal(kind.verifyHybrid(copy, ownPolicy(kind))), {
          code: "pq-suite-mismatch",
          detail: "wrapper-members",
        });
      }
      const symbolKeyed = { ...hybrid, [Symbol("extra")]: 1 };
      assert.deepEqual(refusal(kind.verifyHybrid(symbolKeyed, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "wrapper-members",
      });
    });

    it("a getter inside body is never called, and the extract is pq-suite-mismatch / body-not-data", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const body = kind.body();
      const rows = (body.settlements ?? body.effects) as Array<Record<string, unknown>>;
      let calls = 0;
      const ref = rows[0]!.ref;
      Object.defineProperty(rows[0]!, "ref", {
        enumerable: true,
        get: () => {
          calls += 1;
          return ref;
        },
      });
      assert.deepEqual(refusal(kind.verifyHybrid({ ...hybrid, body }, ownPolicy(kind))), {
        code: "pq-suite-mismatch",
        detail: "body-not-data",
      });
      assert.equal(calls, 0);
    });

    it("reads the members through their descriptors: a Proxy's get trap is never called", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      let gets = 0;
      const proxy = new Proxy(hybrid, {
        get: () => {
          gets += 1;
          return "lie";
        },
      });
      assert.equal(refusal(kind.verifyHybrid(proxy, ownPolicy(kind))), "accepted");
      assert.equal(gets, 0);
    });

    it("a Proxy whose ownKeys or getOwnPropertyDescriptor trap throws is pq-suite-mismatch / wrapper-members", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      for (const trap of ["ownKeys", "getOwnPropertyDescriptor"] as const) {
        const proxy = new Proxy(hybrid, {
          [trap]: () => {
            throw new Error("trap");
          },
        });
        assert.deepEqual(refusal(kind.verifyHybrid(proxy, ownPolicy(kind))), {
          code: "pq-suite-mismatch",
          detail: "wrapper-members",
        });
      }
    });

    it("pqCoseHex set only on Object.prototype is not presented: the classic extract stays legacy-object", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const { pqCoseHex, ...classic } = hybrid;
      const proto = Object.prototype as Record<string, unknown>;
      proto.pqCoseHex = pqCoseHex;
      try {
        assert.deepEqual(refusal(kind.verifyHybrid(classic, ownPolicy(kind))), {
          code: "pq-signature-missing",
          detail: "legacy-object",
        });
      } finally {
        delete proto.pqCoseHex;
      }
    });

    it("an extract that is not a plain object is pq-suite-mismatch / wrapper-type", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      for (const given of [null, "extract", [hybrid], Object.create(hybrid)]) {
        assert.deepEqual(refusal(kind.verifyHybrid(given, ownPolicy(kind))), {
          code: "pq-suite-mismatch",
          detail: "wrapper-type",
        });
      }
    });

    it("pqCoseHex longer than the envelope cap is pq-signature-bad / pq-hex-too-long before it is scanned", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const atCap = { ...hybrid, pqCoseHex: "z".repeat(HYBRID_HEX_MAX) };
      assert.deepEqual(refusal(kind.verifyHybrid(atCap, ownPolicy(kind))), {
        code: "pq-signature-bad",
        detail: "hex-not-hex",
      });
      const over = { ...hybrid, pqCoseHex: "z".repeat(HYBRID_HEX_MAX + 1) };
      assert.deepEqual(refusal(kind.verifyHybrid(over, ownPolicy(kind))), {
        code: "pq-signature-bad",
        detail: "pq-hex-too-long",
      });
    });

    it("a pqCoseHex that is not a string, or not lowercase hex, is pq-signature-bad by name", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      assert.deepEqual(refusal(kind.verifyHybrid({ ...hybrid, pqCoseHex: 1 }, ownPolicy(kind))), {
        code: "pq-signature-bad",
        detail: "pq-hex-type",
      });
      assert.deepEqual(
        refusal(kind.verifyHybrid({ ...hybrid, pqCoseHex: hybrid.pqCoseHex!.toUpperCase() }, ownPolicy(kind))),
        { code: "pq-signature-bad", detail: "hex-not-lowercase" },
      );
    });

    it("a signature that is not a string, or not 64 octets, is classic-signature-bad by name", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      assert.deepEqual(refusal(kind.verifyHybrid({ ...hybrid, signature: 7 }, ownPolicy(kind))), {
        code: "classic-signature-bad",
        detail: "classic-signature-type",
      });
      const short = handHybrid(kind, { ...kind.signClassic(kind.body()), signature: Buffer.alloc(63).toString("base64") });
      assert.deepEqual(refusal(kind.verifyHybrid(short, ownPolicy(kind))), {
        code: "classic-signature-bad",
        detail: "classic-signature-length",
      });
    });

    it("a carried key that is absent, a private key, or not Ed25519 is issuer-key-mismatch / carried-key", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const { publicKeyPem: _key, ...keyless } = hybrid;
      for (const given of [keyless, { ...hybrid, publicKeyPem: kind.keys.privateKeyPem }, { ...hybrid, publicKeyPem: pqA!.publicKeyPem }]) {
        assert.deepEqual(refusal(kind.verifyHybrid(given, ownPolicy(kind))), {
          code: "issuer-key-mismatch",
          detail: "carried-key",
        });
      }
    });
  });

  describe(`hybrid ${kind.label} extract: 0.23.0 readers see the classic extract (compatibility)`, () => {
    // These pin today's behaviour, so they hold on the 0.23.0 code too. The
    // PQ half is the one laid out by hand from the note.
    function forms(): Array<{ name: string; extract: Extract }> {
      const classic = kind.signClassic(kind.body());
      return [
        { name: "classic", extract: classic },
        { name: "pqCoseHex empty", extract: { ...classic, pqCoseHex: "" } },
        { name: "pqCoseHex present", extract: handHybrid(kind, classic) },
      ];
    }

    it("the 0.23.0 extract verifier gives the same result with pqCoseHex absent, empty and present", () => {
      if (!armed()) return;
      for (const pin of [kind.keys.publicKeyPem, undefined, otherEd.publicKeyPem]) {
        const results = forms().map((f) => kind.verifyClassic(f.extract, pin));
        assert.deepEqual(results, [results[0], results[0], results[0]], `pin ${pin === undefined ? "absent" : "given"}`);
      }
      const changed = forms().map((f) => kind.verifyClassic({ ...f.extract, body: kind.changedBody() }, kind.keys.publicKeyPem));
      assert.deepEqual(changed, [false, false, false]);
    });

    it("anchoredExtractOctets is the same with pqCoseHex absent, empty and present", () => {
      if (!armed()) return;
      const octets = forms().map((f) => anchoredExtractOctets(f.extract));
      assert.ok(octets[0]);
      assert.deepEqual(octets[1], octets[0]);
      assert.deepEqual(octets[2], octets[0]);
    });

    it("the extract time anchor gives the same result with pqCoseHex absent, empty and present", () => {
      if (!armed()) return;
      const all = forms();
      const anchor = anchorFor(all[0]!.extract);
      const results = all.map((f) => stable(timeAnchorOf(f.extract, anchor)));
      assert.equal((results[0] as { status?: unknown }).status, "anchored");
      assert.deepEqual(results[1], results[0]);
      assert.deepEqual(results[2], results[0]);
    });

    it("the audit report is the same with pqCoseHex absent, empty and present, with and without the extract anchor", () => {
      if (!armed()) return;
      const all = forms();
      const anchor = anchorFor(all[0]!.extract);
      for (const given of [undefined, anchor]) {
        const reports = all.map((f) => stable(kind.auditOf(f.extract, given)));
        assert.deepEqual(reports[1], reports[0], `${kind.label}: empty pqCoseHex`);
        assert.deepEqual(reports[2], reports[0], `${kind.label}: pqCoseHex present`);
      }
    });

    it("the audit report of an extract from the hybrid signer is the report of its classic members", () => {
      if (!armed()) return;
      const hybrid = kind.signHybrid(kind.body(), signerA());
      const { pqCoseHex: _pq, ...classic } = hybrid;
      assert.deepEqual(stable(kind.auditOf(hybrid)), stable(kind.auditOf(classic)));
      assert.equal((stable(kind.auditOf(classic)) as { ok?: unknown }).ok, true);
    });
  });
}
