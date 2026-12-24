/**
 * SHA-512 checkpoint operation in @cedulon/cose, and the comparison that
 * keeps its copied labels, codec, claim rules and canonical form in step
 * with the SHA-256 checkpoint.
 */
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CHECKPOINT_CLAIM,
  checkpointClaimRefusal,
  checkpointFromCbor,
  checkpointToCbor,
  signHybridCheckpoint,
  verifyHybridCheckpoint,
  type CheckpointClaims,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import { canonical as coreCanonical, hashClaimRefusal } from "@cedulon/core";
import {
  CTY_CHECKPOINT,
  asMap,
  cborMap,
  compareEncodedKeys,
  createHybridPolicy,
  decodeCbor,
  encodeCbor,
  mapGet,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type CborVal,
  type HybridEnvelopeClassicResult,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, replaceSignature, requirePositiveRuntime } from "./pq-fixtures.ts";
import { signCborVersion2 } from "./fixtures/sha512-sizes.ts";

const NOW = 1_700_000_000_000;
const H64 = createHash("sha256").update("cedulon/checkpoint-sha512").digest("hex");
const H64_PREV = createHash("sha256").update("cedulon/checkpoint-sha512-prev").digest("hex");
const H128 = createHash("sha512").update("cedulon/checkpoint-sha512").digest("hex");
const H128_PREV = createHash("sha512").update("cedulon/checkpoint-sha512-prev").digest("hex");

type SignedHalves = {
  claims: Sha512Claims;
  publicKeyPem: string;
  classicBytes: Uint8Array;
  pqBytes: Uint8Array;
};

type CheckpointTransition = {
  v: number;
  kind: string;
  lastClassicSha512: string | null;
  classicCount: number;
};

type Sha512Claims = CheckpointClaims & { transition?: CheckpointTransition };

type CoseCheckpointApi = {
  CHECKPOINT_CLAIM_SHA512: Record<string, number>;
  checkpointToCborSha512: (claims: Sha512Claims) => Uint8Array;
  checkpointFromCborSha512: (bytes: Uint8Array) => Sha512Claims;
  assertCheckpointClaimsSha512: (claims: Sha512Claims) => void;
  signHybridCheckpointSha512: (claims: Sha512Claims, signer: Signer, pqSigner: PqSigner) => SignedHalves;
  verifyHybridCheckpointSha512: (evidence: unknown, policy: HybridPolicy) => HybridEnvelopeClassicResult;
};

type CanonicalApi = { canonical: (value: unknown) => string };

type Materials = {
  ed: Signer;
  pq: PqSigner;
  policy: HybridPolicy;
};

async function coseCheckpoint(): Promise<CoseCheckpointApi> {
  return (await import("@cedulon/cose/checkpoint-sha512")) as CoseCheckpointApi;
}

async function canonicalLocal(): Promise<CanonicalApi> {
  return (await import("@cedulon/cose/canonical-local")) as CanonicalApi;
}

function baseClaims(over: Partial<CheckpointClaims> = {}): CheckpointClaims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 2,
    chainHeadHash: H128,
    totals: {},
    prevCheckpointHash: null,
    ...over,
  };
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "checkpoint-sha512",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function materials(): Materials | null {
  if (!requirePositiveRuntime()) return null;
  const edKeys = ed25519Pair();
  const pqKeys = mlDsa87Pair();
  return {
    ed: pemSigner(edKeys.privateKeyPem, edKeys.publicKeyPem),
    pq: pemPqSigner(pqKeys.privateKeyPem, pqKeys.publicKeyPem),
    policy: policyOf(edKeys.publicKeyPem, pqKeys.publicKeyPem),
  };
}

function refusalOf(fn: () => void): string | null {
  try {
    fn();
    return null;
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
}

function revokedThrown(): object {
  const held = Proxy.revocable({}, {});
  held.revoke();
  return held.proxy;
}

function errorWhoseMessageGetterThrows(): Error {
  const err = new Error("hidden-message");
  Object.defineProperty(err, "message", {
    configurable: true,
    get() {
      throw new Error("message-getter-boom");
    },
  });
  return err;
}

function namedRefusalOf(fn: () => void): string | null {
  try {
    fn();
    return null;
  } catch (err) {
    try {
      return err instanceof Error ? err.message : "throw";
    } catch {
      return "throw";
    }
  }
}

function assertSameBytes(a: Uint8Array, b: Uint8Array, label: string): void {
  assert.equal(Buffer.from(a).toString("hex"), Buffer.from(b).toString("hex"), label);
}

function refused(result: HybridEnvelopeClassicResult, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
  }
}

function assertClassic(result: HybridEnvelopeClassicResult, classic: Uint8Array): void {
  assert.equal(result.ok, true);
  if (result.ok) assert.deepEqual(result.classicOctets, classic);
}

function evidenceOf(signed: SignedHalves, claims: unknown, pqBytes: Uint8Array = signed.pqBytes) {
  return {
    hybrid: 1 as const,
    checkpoint: {
      claims,
      publicKeyPem: signed.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(signed.classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
  };
}

function presentedClaims(signed: SignedHalves, over: Partial<Sha512Claims> = {}): Sha512Claims {
  const totals = signed.claims.totals === null ? null : { ...signed.claims.totals };
  const claims = signed.claims as Sha512Claims;
  const copied: Sha512Claims = { ...claims, totals, ...over };
  if (claims.transition !== undefined && over.transition === undefined) {
    copied.transition = { ...claims.transition };
  }
  return copied;
}

function sha256Claims(): CheckpointClaims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 2,
    chainHeadHash: H64,
    totals: { USD: "1" },
    prevCheckpointHash: null,
  };
}

function presentedSha256Claims(signed: HybridCheckpoint): CheckpointClaims {
  const totals = signed.checkpoint.claims.totals === null ? null : { ...signed.checkpoint.claims.totals };
  return { ...signed.checkpoint.claims, totals };
}

function evidenceSha256(signed: HybridCheckpoint, claims: unknown) {
  return {
    hybrid: 1 as const,
    checkpoint: {
      claims,
      publicKeyPem: signed.checkpoint.publicKeyPem,
      encoding: signed.checkpoint.encoding,
      coseHex: signed.checkpoint.coseHex,
    },
    pqCoseHex: signed.pqCoseHex,
  };
}

function assignOwnData(target: object, members: Record<string, unknown>): object {
  for (const key of Object.keys(members)) {
    Object.defineProperty(target, key, {
      value: members[key],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return target;
}

class ClaimBag {}

function customPrototype(): object {
  const proto = {};
  Object.defineProperty(proto, "kind", {
    value: "checkpoint-claims",
    enumerable: false,
    writable: false,
    configurable: true,
  });
  return proto;
}

function outcomeOf(result: HybridVerifyResult | HybridEnvelopeClassicResult): {
  ok: boolean;
  code?: string;
  detail?: string;
} {
  if (result.ok) return { ok: true };
  return { ok: false, code: result.code, detail: result.detail };
}

function assertSameCheckpointOutcome(
  sha256: HybridVerifyResult,
  sha512: HybridEnvelopeClassicResult,
): void {
  assert.deepEqual(outcomeOf(sha512), outcomeOf(sha256));
}

function countSigner(inner: Signer): { signer: Signer; calls: () => number } {
  let calls = 0;
  return {
    calls: () => calls,
    signer: {
      get publicKeyPem() {
        return inner.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        calls += 1;
        return inner.sign(bytes);
      },
    },
  };
}

function countPq(inner: PqSigner): { signer: PqSigner; calls: () => number } {
  let calls = 0;
  return {
    calls: () => calls,
    signer: {
      alg: inner.alg,
      get publicKeyPem() {
        return inner.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        calls += 1;
        return inner.sign(bytes);
      },
    },
  };
}

function mapWith(bytes: Uint8Array, label: number, value: CborVal): Uint8Array {
  const map = asMap(decodeCbor(bytes));
  const kept = map.$map.filter(([key]) => key !== label);
  return encodeCbor(cborMap([...kept, [label, value]]));
}

function withoutLabel(bytes: Uint8Array, label: number): Uint8Array {
  const map = asMap(decodeCbor(bytes));
  return encodeCbor(cborMap(map.$map.filter(([key]) => key !== label)));
}

function duplicateEpochMap(): Uint8Array {
  const one = encodeCbor(cborMap([[CHECKPOINT_CLAIM.epoch, 1]]));
  const pair = one.subarray(1);
  return Buffer.concat([Buffer.from([0xa2]), pair, pair]);
}

function totalsWithProto(): Record<string, string> {
  const totals: Record<string, string> = {};
  Object.defineProperty(totals, "__proto__", {
    value: "5",
    enumerable: true,
    writable: true,
    configurable: true,
  });
  Object.defineProperty(totals, "USD", {
    value: "1",
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return totals;
}

const TRANSITION_LABEL = -70113;

function validTransition(over: Partial<CheckpointTransition> = {}): CheckpointTransition {
  return {
    v: 1,
    kind: "verax.hybrid-sha512",
    lastClassicSha512: H128,
    classicCount: 2,
    ...over,
  };
}

function membersOf(value: object): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    out[key] = (value as Record<string, unknown>)[key];
  }
  return out;
}

function assertSha512Decoded(actual: object, expected: object, label?: string): void {
  assert.equal(Object.getPrototypeOf(actual), null, label);
  assert.deepEqual(membersOf(actual), membersOf(expected), label);
}

function transitionCbor(members: Record<string, CborVal>): CborVal {
  return cborMap(Object.keys(members).sort().map((key) => [key, members[key]!] as [CborVal, CborVal]));
}

function payloadWithTransition(claims: CheckpointClaims, transition: CborVal): Uint8Array {
  const map = asMap(decodeCbor(checkpointToCbor(claims)));
  return encodeCbor(cborMap([...map.$map, [TRANSITION_LABEL, transition]]));
}

function payloadWithRawTransition(claims: CheckpointClaims, transitionBytes: Uint8Array): Uint8Array {
  const map = asMap(decodeCbor(checkpointToCbor(claims)));
  const pairs = map.$map.map(([key, value]) => ({
    key: Buffer.from(encodeCbor(key)),
    val: Buffer.from(encodeCbor(value)),
  }));
  pairs.push({
    key: Buffer.from(encodeCbor(TRANSITION_LABEL)),
    val: Buffer.from(transitionBytes),
  });
  pairs.sort((a, b) => compareEncodedKeys(a.key, b.key));
  const parts: Buffer[] = [Buffer.from([0xa0 + pairs.length])];
  for (const pair of pairs) {
    parts.push(pair.key, pair.val);
  }
  return Buffer.concat(parts);
}

function duplicateKindTransitionBytes(): Uint8Array {
  const parts: Buffer[] = [Buffer.from([0xa5])];
  const entries: Array<[string, CborVal]> = [
    ["classicCount", 2],
    ["kind", "a"],
    ["kind", "b"],
    ["lastClassicSha512", H128],
    ["v", 1],
  ];
  for (const [key, value] of entries) {
    parts.push(Buffer.from(encodeCbor(key)), Buffer.from(encodeCbor(value)));
  }
  return Buffer.concat(parts);
}

function validTransitionCbor(over: Record<string, CborVal> = {}): CborVal {
  return transitionCbor({
    classicCount: 2,
    kind: "verax.hybrid-sha512",
    lastClassicSha512: H128,
    v: 1,
    ...over,
  });
}

describe("SHA-512 checkpoint: labels", () => {
  it("copies the twelve checkpoint label names and values", async () => {
    const api = await coseCheckpoint();
    const reference = CHECKPOINT_CLAIM as Record<string, number>;
    const copy = api.CHECKPOINT_CLAIM_SHA512;
    for (const name of Object.keys(reference)) {
      assert.equal(copy[name], reference[name], name);
    }
    assert.equal(Object.keys(reference).length, 12);
  });

  it("adds the thirteenth label transition only on the SHA-512 codec", async () => {
    const api = await coseCheckpoint();
    const copy = api.CHECKPOINT_CLAIM_SHA512;
    assert.equal(copy.transition, TRANSITION_LABEL);
    assert.equal(Object.keys(copy).length, 13);
    assert.equal(Object.hasOwn(CHECKPOINT_CLAIM, "transition"), false);
    assert.equal((CHECKPOINT_CLAIM as Record<string, number>).transition, undefined);
  });
});

describe("SHA-512 checkpoint: encoder", () => {
  it("emits the same CBOR bytes for each input both encoders accept and the same refusal for each input both refuse", async () => {
    const api = await coseCheckpoint();
    const accepted: Array<{ label: string; claims: CheckpointClaims }> = [
      { label: "64-hex head and null prev", claims: baseClaims({ chainHeadHash: H64 }) },
      { label: "128-hex head and 128-hex prev", claims: baseClaims({ prevCheckpointHash: H128_PREV }) },
      { label: "both hashes null", claims: baseClaims({ chainHeadHash: null }) },
    ];
    for (const { label, claims } of accepted) {
      assertSameBytes(checkpointToCbor(claims), api.checkpointToCborSha512(claims), label);
    }
    const refused: Array<{ label: string; claims: CheckpointClaims; message: string }> = [
      { label: "negative epoch", claims: baseClaims({ epoch: -1 }), message: "checkpoint-uint" },
      { label: "fractional startMs", claims: baseClaims({ startMs: 1.5 }), message: "checkpoint-uint" },
      { label: "NaN receiptCount", claims: baseClaims({ receiptCount: Number.NaN }), message: "checkpoint-uint" },
    ];
    for (const { label, claims, message } of refused) {
      const sha256 = refusalOf(() => checkpointToCbor(claims));
      const sha512 = refusalOf(() => api.checkpointToCborSha512(claims));
      assert.equal(sha256, message, label);
      assert.equal(sha512, sha256, label);
    }
  });

  it("keeps the same CBOR bytes when the hash strings match, and the other members when only the hash width differs", async () => {
    const api = await coseCheckpoint();
    const narrow = baseClaims({ chainHeadHash: H64, prevCheckpointHash: H64_PREV });
    const wide = baseClaims({ chainHeadHash: H128, prevCheckpointHash: H128_PREV });
    const narrowBytes = checkpointToCbor(narrow);
    const wideBytes = checkpointToCbor(wide);
    assertSameBytes(narrowBytes, api.checkpointToCborSha512(narrow), "64-hex strings");
    assertSameBytes(wideBytes, api.checkpointToCborSha512(wide), "128-hex strings");
    assert.notEqual(Buffer.from(narrowBytes).toString("hex"), Buffer.from(wideBytes).toString("hex"));
    const decodedNarrow = checkpointFromCbor(narrowBytes);
    const decodedWide = checkpointFromCbor(wideBytes);
    assert.equal(decodedNarrow.chainHeadHash?.length, 64);
    assert.equal(decodedWide.chainHeadHash?.length, 128);
    assert.equal(decodedNarrow.prevCheckpointHash?.length, 64);
    assert.equal(decodedWide.prevCheckpointHash?.length, 128);
    assert.equal(decodedNarrow.epoch, decodedWide.epoch);
    assert.equal(decodedNarrow.startMs, decodedWide.startMs);
    assert.equal(decodedNarrow.endMs, decodedWide.endMs);
    assert.equal(decodedNarrow.receiptCount, decodedWide.receiptCount);
    assert.deepEqual(decodedNarrow.totals, decodedWide.totals);
    assertSha512Decoded(api.checkpointFromCborSha512(narrowBytes), decodedNarrow, "64-hex decode");
    assertSha512Decoded(api.checkpointFromCborSha512(wideBytes), decodedWide, "128-hex decode");
  });
});

describe("SHA-512 checkpoint: decoder", () => {
  it("returns the same members and the same error names as the SHA-256 decoder", async () => {
    const api = await coseCheckpoint();
    const accepted = checkpointToCbor(baseClaims({ prevCheckpointHash: H64, totals: { EUR: "2", USD: "1" } }));
    const withExtra = mapWith(accepted, -70999, "extra");
    assertSha512Decoded(api.checkpointFromCborSha512(accepted), checkpointFromCbor(accepted), "accepted");
    assertSha512Decoded(api.checkpointFromCborSha512(withExtra), checkpointFromCbor(withExtra), "extra label");
    assertSha512Decoded(api.checkpointFromCborSha512(withExtra), checkpointFromCbor(accepted), "extra ignored");

    const refused: Array<{ label: string; bytes: Uint8Array; message: string }> = [
      { label: "epoch as text", bytes: mapWith(accepted, CHECKPOINT_CLAIM.epoch, "1"), message: "checkpoint-uint" },
      {
        label: "chainHeadHash as a number",
        bytes: mapWith(accepted, CHECKPOINT_CLAIM.chainHeadHash, 1),
        message: "checkpoint-tstr",
      },
      {
        label: "totals absent",
        bytes: withoutLabel(accepted, CHECKPOINT_CLAIM.totals),
        message: "checkpoint-totals",
      },
      {
        label: "totals value is text",
        bytes: mapWith(accepted, CHECKPOINT_CLAIM.totals, "nope"),
        message: "cbor-not-map",
      },
      {
        label: "a totals entry is not text",
        bytes: mapWith(accepted, CHECKPOINT_CLAIM.totals, cborMap([["USD", 1]])),
        message: "totals-types",
      },
      { label: "array payload", bytes: encodeCbor([1, 2, 3]), message: "cbor-not-map" },
      { label: "empty input", bytes: new Uint8Array(0), message: "cbor-eof" },
      { label: "duplicate epoch", bytes: duplicateEpochMap(), message: "cbor-duplicate-key" },
    ];
    for (const { label, bytes, message } of refused) {
      const sha256 = refusalOf(() => checkpointFromCbor(bytes));
      const sha512 = refusalOf(() => api.checkpointFromCborSha512(bytes));
      assert.equal(sha256, message, label);
      assert.equal(sha512, sha256, label);
    }
  });
});

describe("SHA-512 checkpoint: optional members", () => {
  it("agrees on the five optional members when each is present, absent, or invalid", async () => {
    const api = await coseCheckpoint();
    const full = baseClaims({
      retentionUntilMs: NOW + 10_000,
      disputePeriodMs: 0,
      countAudience: "parties",
      identifierScope: "domain",
      timingAudience: "auditor",
    });
    const bare = baseClaims();
    assertSameBytes(checkpointToCbor(full), api.checkpointToCborSha512(full), "present");
    assertSameBytes(checkpointToCbor(bare), api.checkpointToCborSha512(bare), "absent");
    const fullBytes = checkpointToCbor(full);
    const bareBytes = checkpointToCbor(bare);
    assertSha512Decoded(api.checkpointFromCborSha512(fullBytes), checkpointFromCbor(fullBytes), "optional present");
    assertSha512Decoded(api.checkpointFromCborSha512(bareBytes), checkpointFromCbor(bareBytes), "optional absent");
    for (const name of ["retentionUntilMs", "disputePeriodMs", "countAudience", "identifierScope", "timingAudience"]) {
      assert.equal(Object.hasOwn(checkpointFromCbor(bareBytes), name), false, name);
      assert.equal(Object.hasOwn(api.checkpointFromCborSha512(bareBytes), name), false, name);
    }
    assert.equal(refusalOf(() => api.assertCheckpointClaimsSha512(full)), null);

    const invalid: Array<{ label: string; claims: CheckpointClaims; message: string; labelId: number; value: CborVal }> = [
      {
        label: "retentionUntilMs",
        claims: baseClaims({ retentionUntilMs: 1.5 }),
        message: "retention-until-invalid",
        labelId: CHECKPOINT_CLAIM.retentionUntilMs,
        value: "later",
      },
      {
        label: "disputePeriodMs",
        claims: baseClaims({ disputePeriodMs: -1 }),
        message: "dispute-period-invalid",
        labelId: CHECKPOINT_CLAIM.disputePeriodMs,
        value: -1,
      },
      {
        label: "countAudience",
        claims: baseClaims({ countAudience: "world" as CheckpointClaims["countAudience"] }),
        message: "count-audience-invalid",
        labelId: CHECKPOINT_CLAIM.countAudience,
        value: "world",
      },
      {
        label: "identifierScope",
        claims: baseClaims({ identifierScope: "league" as CheckpointClaims["identifierScope"] }),
        message: "identifier-scope-invalid",
        labelId: CHECKPOINT_CLAIM.identifierScope,
        value: "league",
      },
      {
        label: "timingAudience",
        claims: baseClaims({ timingAudience: null as unknown as CheckpointClaims["timingAudience"] }),
        message: "timing-audience-invalid",
        labelId: CHECKPOINT_CLAIM.timingAudience,
        value: null,
      },
    ];
    for (const item of invalid) {
      assert.equal(checkpointClaimRefusal(item.claims), item.message, item.label);
      assert.equal(refusalOf(() => checkpointToCbor(item.claims)), item.message, item.label);
      assert.equal(refusalOf(() => api.checkpointToCborSha512(item.claims)), item.message, item.label);
      assert.equal(refusalOf(() => api.assertCheckpointClaimsSha512(item.claims)), item.message, item.label);
      const bytes = mapWith(bareBytes, item.labelId, item.value);
      assert.equal(refusalOf(() => checkpointFromCbor(bytes)), item.message, `${item.label} decode`);
      assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), item.message, `${item.label} decode`);
    }
  });
});

describe("SHA-512 checkpoint: totals", () => {
  it("agrees on null, an empty map, several currencies, and a __proto__ key", async () => {
    const api = await coseCheckpoint();
    const shapes: Array<{ label: string; totals: CheckpointClaims["totals"] }> = [
      { label: "null", totals: null },
      { label: "empty", totals: {} },
      { label: "several currencies", totals: { USD: "1", EUR: "3", GBP: "2" } },
      { label: "__proto__", totals: totalsWithProto() },
    ];
    for (const { label, totals } of shapes) {
      const claims = baseClaims({ totals });
      const sha256 = checkpointToCbor(claims);
      const sha512 = api.checkpointToCborSha512(claims);
      assertSameBytes(sha256, sha512, label);
      const decoded256 = checkpointFromCbor(sha256);
      const decoded512 = api.checkpointFromCborSha512(sha512);
      assert.equal(coreCanonical(decoded256), coreCanonical(decoded512), label);
      assert.deepEqual(decoded512.totals, decoded256.totals, label);
    }
    const proto = checkpointFromCbor(checkpointToCbor(baseClaims({ totals: totalsWithProto() }))).totals;
    assert.equal(proto?.USD, "1");
    assert.equal(proto?.["__proto__"], "5");
    assert.equal(Object.prototype.hasOwnProperty.call(proto, "__proto__"), true);
  });
});

describe("SHA-512 checkpoint: hash grammar", () => {
  it("accepts 128 hex where SHA-256 accepts 64 hex, both accept null, and both refuse uppercase and a wrong length by the same name", async () => {
    const api = await coseCheckpoint();
    const fields = ["chainHeadHash", "prevCheckpointHash"] as const;
    const values: Array<{ label: string; value: unknown; kind: "sha256" | "sha512" | "both" | "neither" }> = [
      { label: "64 lowercase hex", value: H64, kind: "sha256" },
      { label: "128 lowercase hex", value: H128, kind: "sha512" },
      { label: "null", value: null, kind: "both" },
      { label: "64 uppercase hex", value: H64.toUpperCase(), kind: "neither" },
      { label: "128 uppercase hex", value: H128.toUpperCase(), kind: "neither" },
      { label: "63 hex", value: H64.slice(0, 63), kind: "neither" },
      { label: "65 hex", value: `${H64}0`, kind: "neither" },
      { label: "127 hex", value: H128.slice(0, 127), kind: "neither" },
      { label: "129 hex", value: `${H128}0`, kind: "neither" },
      { label: "empty string", value: "", kind: "neither" },
      { label: "number", value: 64, kind: "neither" },
    ];
    for (const field of fields) {
      for (const { label, value, kind } of values) {
        const record = {
          ...baseClaims(),
          chainHeadHash: field === "chainHeadHash" ? value : H128,
          prevCheckpointHash: field === "prevCheckpointHash" ? value : null,
        } as CheckpointClaims;
        const sha256 = hashClaimRefusal(field, value, true);
        const sha512 = refusalOf(() => api.assertCheckpointClaimsSha512(record));
        const where = `${field} ${label}`;
        if (kind === "both") {
          assert.equal(sha256, null, where);
          assert.equal(sha512, null, where);
        } else if (kind === "neither") {
          assert.equal(sha512, sha256, where);
          assert.equal(sha256, `malformed-${field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`, where);
        } else if (kind === "sha256") {
          assert.equal(sha256, null, where);
          assert.equal(sha512, `malformed-${field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`, where);
        } else {
          assert.equal(sha512, null, where);
          assert.equal(sha256, `malformed-${field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`, where);
        }
      }
    }
  });
});

describe("SHA-512 checkpoint: canonical", () => {
  it("matches core canonical on the same values and fails on the same values", async () => {
    const local = await canonicalLocal();
    const totals = totalsWithProto();
    const accepted: unknown[] = [
      null,
      true,
      false,
      0,
      -0,
      1.5,
      "",
      "checkpoint",
      10n,
      [],
      [1, null, "a"],
      { b: 1, a: 2 },
      { z: { y: null } },
      baseClaims(),
      { totals },
    ];
    for (const value of accepted) {
      assert.equal(local.canonical(value), coreCanonical(value));
    }
    const refused: unknown[] = [
      undefined,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      Symbol("s"),
      () => 1,
      "\uD800",
      { "\uD800": 1 },
    ];
    for (const value of refused) {
      assert.equal(refusalOf(() => local.canonical(value)), refusalOf(() => coreCanonical(value)));
    }
  });
});

describe("SHA-512 checkpoint: sign and verify", () => {
  it("a signed checkpoint with a null prev hash verifies and returns the classic octets", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const result = api.verifyHybridCheckpointSha512(evidenceOf(signed, signed.claims), mat.policy);
    assertClassic(result, signed.classicBytes);
    assert.equal(signed.claims.prevCheckpointHash, null);
  });

  it("a signed checkpoint with a 128-hex prev hash verifies", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ prevCheckpointHash: H128 }), mat.ed, mat.pq);
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, signed.claims), mat.policy), signed.classicBytes);
  });

  it("totals null verifies", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: null }), mat.ed, mat.pq);
    assert.equal(signed.claims.totals, null);
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, signed.claims), mat.policy), signed.classicBytes);
  });

  it("a 64-hex chainHeadHash at signing calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(baseClaims({ chainHeadHash: H64 }), ed.signer, pq.signer)),
      "malformed-chain-head-hash",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a 64-hex prevCheckpointHash at signing calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(baseClaims({ prevCheckpointHash: H64 }), ed.signer, pq.signer)),
      "malformed-prev-checkpoint-hash",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a 64-hex chainHeadHash at verification is malformed-chain-head-hash", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const result = api.verifyHybridCheckpointSha512(
      evidenceOf(signed, presentedClaims(signed, { chainHeadHash: H64 })),
      mat.policy,
    );
    refused(result, "pq-suite-mismatch", "malformed-chain-head-hash");
  });

  it("a 64-hex prevCheckpointHash at verification is malformed-prev-checkpoint-hash", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const result = api.verifyHybridCheckpointSha512(
      evidenceOf(signed, presentedClaims(signed, { prevCheckpointHash: H64 })),
      mat.policy,
    );
    refused(result, "pq-suite-mismatch", "malformed-prev-checkpoint-hash");
  });

  it("a pair version 1 half is pq-suite-mismatch / pair-version", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const version1 = signPqCoseSign1(signed.classicBytes, mat.pq, CTY_CHECKPOINT);
    const result = api.verifyHybridCheckpointSha512(evidenceOf(signed, signed.claims, version1), mat.policy);
    refused(result, "pq-suite-mismatch", "pair-version");
  });

  it("a replaced PQ signature on matching claims is pq-signature-bad", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const bad = replaceSignature(signed.pqBytes, new Uint8Array(4627));
    const result = api.verifyHybridCheckpointSha512(evidenceOf(signed, signed.claims, bad), mat.policy);
    refused(result, "pq-signature-bad", "pq-verify");
  });
});

describe("SHA-512 checkpoint: refusal order", () => {
  it("an invalid policy is the result when the wrapper and the hashes are also wrong", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let ownKeysCalls = 0;
    const evidence = new Proxy(evidenceOf(signed, presentedClaims(signed, { chainHeadHash: H64 })), {
      ownKeys(target) {
        ownKeysCalls += 1;
        return Reflect.ownKeys(target);
      },
    });
    (evidence as { pqCoseHex: string }).pqCoseHex = "";
    const result = api.verifyHybridCheckpointSha512(evidence, {} as HybridPolicy);
    refused(result, "hybrid-policy-invalid", "policy");
    assert.equal(ownKeysCalls, 0);
  });

  it("a missing PQ half is the result when the presented hash is also 64 hex", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const evidence = evidenceOf(signed, presentedClaims(signed, { chainHeadHash: H64 }));
    evidence.pqCoseHex = "";
    refused(api.verifyHybridCheckpointSha512(evidence, mat.policy), "pq-signature-missing", "pq-absent");
  });

  it("a version 1 pair is the result when the presented hash is also 64 hex", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const version1 = signPqCoseSign1(signed.classicBytes, mat.pq, CTY_CHECKPOINT);
    const result = api.verifyHybridCheckpointSha512(
      evidenceOf(signed, presentedClaims(signed, { chainHeadHash: H64 }), version1),
      mat.policy,
    );
    refused(result, "pq-suite-mismatch", "pair-version");
  });

  it("a 64-hex chain head is the result when the prev hash is also 64 hex", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() =>
        api.signHybridCheckpointSha512(
          baseClaims({ chainHeadHash: H64, prevCheckpointHash: H64 }),
          ed.signer,
          pq.signer,
        ),
      ),
      "malformed-chain-head-hash",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    refused(
      api.verifyHybridCheckpointSha512(
        evidenceOf(signed, presentedClaims(signed, { chainHeadHash: H64, prevCheckpointHash: H64 })),
        mat.policy,
      ),
      "pq-suite-mismatch",
      "malformed-chain-head-hash",
    );
  });

  it("an accessor claim is the result when that getter would have returned 64 hex", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let calls = 0;
    const claims = presentedClaims(signed);
    Object.defineProperty(claims, "chainHeadHash", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return H64;
      },
    });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("a claims mismatch is the result when the PQ signature is also wrong", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const bad = replaceSignature(signed.pqBytes, new Uint8Array(4627));
    const claims = presentedClaims(signed, { epoch: signed.claims.epoch + 1 });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims, bad), mat.policy), "pq-suite-mismatch", "claims");
  });

  it("a 64-hex chain head is the result when the presented transition is also invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const claims = presentedClaims(signed, {
      chainHeadHash: H64,
      transition: validTransition({ v: 2 }),
    });
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy),
      "pq-suite-mismatch",
      "malformed-chain-head-hash",
    );
  });

  it("an accessor kind is the result when the presented chain head is also 64 hex", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    let calls = 0;
    const transition = validTransition();
    Object.defineProperty(transition, "kind", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "verax.hybrid-sha512";
      },
    });
    const claims = presentedClaims(signed, { chainHeadHash: H64, transition });
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
    assert.equal(calls, 0);
  });

  it("a signed transition that breaks the grammar is checkpoint-transition-invalid when the presented claims are unmarked", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const claims = baseClaims();
    const payload = payloadWithTransition(claims, validTransitionCbor({ v: 2 }));
    const halves = signCborVersion2(payload, mat.ed, mat.pq, CTY_CHECKPOINT);
    const signed: SignedHalves = {
      claims,
      publicKeyPem: mat.ed.publicKeyPem,
      classicBytes: halves.classicBytes,
      pqBytes: halves.pqBytes,
    };
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
  });

  it("a signed transition that breaks the grammar is the result when the PQ signature is also wrong", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const claims = baseClaims();
    const payload = payloadWithTransition(claims, validTransitionCbor({ v: 2 }));
    const halves = signCborVersion2(payload, mat.ed, mat.pq, CTY_CHECKPOINT);
    const signed: SignedHalves = {
      claims,
      publicKeyPem: mat.ed.publicKeyPem,
      classicBytes: halves.classicBytes,
      pqBytes: halves.pqBytes,
    };
    const bad = replaceSignature(signed.pqBytes, new Uint8Array(4627));
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, claims, bad), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
  });
});

describe("SHA-512 checkpoint: claims copy", () => {
  it("nested.claims given as an accessor is claims and the getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let calls = 0;
    const checkpoint: Record<string, unknown> = {
      publicKeyPem: signed.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(signed.classicBytes).toString("hex"),
    };
    Object.defineProperty(checkpoint, "claims", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return signed.claims;
      },
    });
    const evidence = { hybrid: 1 as const, checkpoint, pqCoseHex: Buffer.from(signed.pqBytes).toString("hex") };
    refused(api.verifyHybridCheckpointSha512(evidence, mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("nested.claims given as an array is claims", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, []), mat.policy), "pq-suite-mismatch", "claims");
  });

  it("nested.claims given as null is claims", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, null), mat.policy), "pq-suite-mismatch", "claims");
  });

  it("an accessor member of claims is claims and the getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let calls = 0;
    const claims = presentedClaims(signed);
    Object.defineProperty(claims, "epoch", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return signed.claims.epoch;
      },
    });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("a symbol key of claims is claims and its getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let calls = 0;
    const claims = presentedClaims(signed);
    Object.defineProperty(claims, Symbol("extra"), {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "x";
      },
    });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("a non-enumerable own member of claims is claims", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    const claims = presentedClaims(signed);
    Object.defineProperty(claims, "hidden", { value: 1, enumerable: false, writable: true, configurable: true });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
  });

  it("an accessor member of totals is claims and the getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    let calls = 0;
    const totals: Record<string, string> = {};
    Object.defineProperty(totals, "USD", { value: "1", enumerable: true, writable: true, configurable: true });
    Object.defineProperty(totals, "EUR", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "2";
      },
    });
    const claims = presentedClaims(signed, { totals });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("a symbol key of totals is claims and its getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    let calls = 0;
    const totals: Record<string, string> = { USD: "1" };
    Object.defineProperty(totals, Symbol("currency"), {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "2";
      },
    });
    const claims = presentedClaims(signed, { totals });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
    assert.equal(calls, 0);
  });

  it("a non-enumerable own member of totals is claims", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const totals: Record<string, string> = { USD: "1" };
    Object.defineProperty(totals, "EUR", { value: "2", enumerable: false, writable: true, configurable: true });
    const claims = presentedClaims(signed, { totals });
    refused(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), "pq-suite-mismatch", "claims");
  });

  it("an inherited member of claims is not read", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    let calls = 0;
    const proto = {};
    Object.defineProperty(proto, "notAClaim", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "x";
      },
    });
    const claims = Object.assign(Object.create(proto), presentedClaims(signed));
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), signed.classicBytes);
    assert.equal(calls, 0);
  });

  it("an inherited member of totals is not read", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    let calls = 0;
    const proto = {};
    Object.defineProperty(proto, "inheritedCurrency", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "9";
      },
    });
    const totals = Object.assign(Object.create(proto), { USD: "1" });
    const claims = presentedClaims(signed, { totals });
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), signed.classicBytes);
    assert.equal(calls, 0);
  });

  it("a Proxy on claims is read without its get trap", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    let gets = 0;
    const claims = new Proxy(presentedClaims(signed), {
      get(target, prop, receiver) {
        gets += 1;
        return Reflect.get(target, prop, receiver);
      },
    });
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), signed.classicBytes);
    assert.equal(gets, 0);
  });

  it("reads the claims descriptor once and the own keys of claims and of totals once", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { EUR: "2", USD: "1" } }), mat.ed, mat.pq);
    let totalsOwnKeys = 0;
    let claimOwnKeys = 0;
    let claimGets = 0;
    let descriptorReads = 0;
    const totals = new Proxy({ EUR: "2", USD: "1" }, {
      ownKeys(target) {
        totalsOwnKeys += 1;
        return Reflect.ownKeys(target);
      },
    });
    const claims = new Proxy(presentedClaims(signed, { totals }), {
      get(target, prop, receiver) {
        claimGets += 1;
        return Reflect.get(target, prop, receiver);
      },
      ownKeys(target) {
        claimOwnKeys += 1;
        return Reflect.ownKeys(target);
      },
    });
    const nested = new Proxy(
      {
        claims,
        publicKeyPem: signed.publicKeyPem,
        encoding: "cose",
        coseHex: Buffer.from(signed.classicBytes).toString("hex"),
      },
      {
        getOwnPropertyDescriptor(target, prop) {
          if (prop === "claims") descriptorReads += 1;
          return Reflect.getOwnPropertyDescriptor(target, prop);
        },
      },
    );
    const evidence = { hybrid: 1 as const, checkpoint: nested, pqCoseHex: Buffer.from(signed.pqBytes).toString("hex") };
    assertClassic(api.verifyHybridCheckpointSha512(evidence, mat.policy), signed.classicBytes);
    assert.equal(descriptorReads, 1);
    assert.equal(claimOwnKeys, 1);
    assert.equal(totalsOwnKeys, 1);
    assert.equal(claimGets, 0);
  });
});

describe("SHA-512 checkpoint: claims objects that are not plain", () => {
  it("claims given as a Date with the checkpoint members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = assignOwnData(new Date(0), presentedSha256Claims(signed256) as unknown as Record<string, unknown>);
    const claims512 = assignOwnData(new Date(0), presentedClaims(signed512) as unknown as Record<string, unknown>);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("claims given as a Date with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, new Date(0)), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, new Date(0)), mat.policy),
    );
  });

  it("claims given as a Map with the checkpoint members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = assignOwnData(new Map(), presentedSha256Claims(signed256) as unknown as Record<string, unknown>);
    const claims512 = assignOwnData(new Map(), presentedClaims(signed512) as unknown as Record<string, unknown>);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("claims given as a Map with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, new Map()), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, new Map()), mat.policy),
    );
  });

  it("claims given as a class instance with the checkpoint members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = assignOwnData(new ClaimBag(), presentedSha256Claims(signed256) as unknown as Record<string, unknown>);
    const claims512 = assignOwnData(new ClaimBag(), presentedClaims(signed512) as unknown as Record<string, unknown>);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("claims given as a class instance with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, new ClaimBag()), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, new ClaimBag()), mat.policy),
    );
  });

  it("claims given as an object with a custom prototype and the checkpoint members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = assignOwnData(
      Object.create(customPrototype()),
      presentedSha256Claims(signed256) as unknown as Record<string, unknown>,
    );
    const claims512 = assignOwnData(
      Object.create(customPrototype()),
      presentedClaims(signed512) as unknown as Record<string, unknown>,
    );
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("claims given as an object with a custom prototype and no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, Object.create(customPrototype())), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, Object.create(customPrototype())), mat.policy),
    );
  });

  it("totals given as a Date with the currency members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = assignOwnData(new Date(0), { USD: "1" }) as CheckpointClaims["totals"];
    claims512.totals = assignOwnData(new Date(0), { USD: "1" }) as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as a Date with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = new Date(0) as unknown as CheckpointClaims["totals"];
    claims512.totals = new Date(0) as unknown as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as a Map with the currency members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = assignOwnData(new Map(), { USD: "1" }) as CheckpointClaims["totals"];
    claims512.totals = assignOwnData(new Map(), { USD: "1" }) as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as a Map with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = new Map() as unknown as CheckpointClaims["totals"];
    claims512.totals = new Map() as unknown as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as a class instance with the currency members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = assignOwnData(new ClaimBag(), { USD: "1" }) as CheckpointClaims["totals"];
    claims512.totals = assignOwnData(new ClaimBag(), { USD: "1" }) as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as a class instance with no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = new ClaimBag() as unknown as CheckpointClaims["totals"];
    claims512.totals = new ClaimBag() as unknown as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as an object with a custom prototype and the currency members as own data match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = assignOwnData(Object.create(customPrototype()), { USD: "1" }) as CheckpointClaims["totals"];
    claims512.totals = assignOwnData(Object.create(customPrototype()), { USD: "1" }) as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("totals given as an object with a custom prototype and no own members match the SHA-256 checkpoint result", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed256 = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    const signed512 = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims256 = presentedSha256Claims(signed256);
    const claims512 = presentedClaims(signed512);
    claims256.totals = Object.create(customPrototype()) as CheckpointClaims["totals"];
    claims512.totals = Object.create(customPrototype()) as CheckpointClaims["totals"];
    assertSameCheckpointOutcome(
      verifyHybridCheckpoint(evidenceSha256(signed256, claims256), mat.policy),
      api.verifyHybridCheckpointSha512(evidenceOf(signed512, claims512), mat.policy),
    );
  });

  it("a null-prototype claims object with the checkpoint members as own data is read", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims({ totals: { USD: "1" } }), mat.ed, mat.pq);
    const claims = assignOwnData(Object.create(null), presentedClaims(signed) as unknown as Record<string, unknown>);
    assertClassic(api.verifyHybridCheckpointSha512(evidenceOf(signed, claims), mat.policy), signed.classicBytes);
  });
});

describe("SHA-512 checkpoint: transition codec", () => {
  it("round-trips a valid transition as own data on a null-prototype object", async () => {
    const api = await coseCheckpoint();
    const mark = validTransition();
    const claims: Sha512Claims = { ...baseClaims(), transition: mark };
    const bytes = api.checkpointToCborSha512(claims);
    const decoded = api.checkpointFromCborSha512(bytes);
    assert.equal(Object.getPrototypeOf(decoded), null);
    assert.equal(Object.hasOwn(decoded, "transition"), true);
    const desc = Object.getOwnPropertyDescriptor(decoded, "transition");
    assert.equal(desc?.enumerable, true);
    assert.equal(desc !== undefined && "value" in desc, true);
    assert.equal(Object.getPrototypeOf(decoded.transition), null);
    assert.deepEqual(membersOf(decoded.transition as object), membersOf(mark));
    const payload = asMap(decodeCbor(bytes));
    assert.notEqual(mapGet(payload, TRANSITION_LABEL), undefined);
  });

  it("omits label -70113 when the claims carry no transition", async () => {
    const api = await coseCheckpoint();
    const bytes = api.checkpointToCborSha512(baseClaims());
    const payload = asMap(decodeCbor(bytes));
    assert.equal(mapGet(payload, TRANSITION_LABEL), undefined);
    const decoded = api.checkpointFromCborSha512(bytes);
    assert.equal(Object.hasOwn(decoded, "transition"), false);
  });

  it("refuses v other than 1 as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ v: 2 }) };
    assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
    assert.equal(refusalOf(() => api.assertCheckpointClaimsSha512(claims)), "checkpoint-transition-invalid");
    const bytes = payloadWithTransition(baseClaims(), validTransitionCbor({ v: 2 }));
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), "checkpoint-transition-invalid");
  });

  it("refuses an empty kind as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind: "" }) };
    assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
    const bytes = payloadWithTransition(baseClaims(), validTransitionCbor({ kind: "" }));
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), "checkpoint-transition-invalid");
  });

  it("refuses a kind of 129 UTF-8 bytes as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind: "k".repeat(129) }) };
    assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
  });

  it("refuses a kind with a lone surrogate as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind: "\uD800" }) };
    assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
  });

  it("accepts a kind of 1 UTF-8 byte", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind: "k" }) };
    const decoded = api.checkpointFromCborSha512(api.checkpointToCborSha512(claims));
    assert.equal(decoded.transition?.kind, "k");
  });

  it("accepts a kind of 128 UTF-8 bytes", async () => {
    const api = await coseCheckpoint();
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind: "k".repeat(128) }) };
    const decoded = api.checkpointFromCborSha512(api.checkpointToCborSha512(claims));
    assert.equal(decoded.transition?.kind, "k".repeat(128));
  });

  it("accepts a kind of 64 two-byte characters, 128 UTF-8 bytes", async () => {
    const api = await coseCheckpoint();
    const kind = "é".repeat(64);
    const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ kind }) };
    const decoded = api.checkpointFromCborSha512(api.checkpointToCborSha512(claims));
    assert.equal(decoded.transition?.kind, kind);
  });

  it("refuses lastClassicSha512 that is not 128 lowercase hex or null", async () => {
    const api = await coseCheckpoint();
    for (const lastClassicSha512 of [H64, H128.toUpperCase(), H128.slice(0, 127), ""]) {
      const claims: Sha512Claims = {
        ...baseClaims(),
        transition: validTransition({ lastClassicSha512 }),
      };
      assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
    }
    const accepted: Sha512Claims = { ...baseClaims(), transition: validTransition({ lastClassicSha512: null }) };
    assert.equal(api.checkpointFromCborSha512(api.checkpointToCborSha512(accepted)).transition?.lastClassicSha512, null);
  });

  it("refuses classicCount that is not a checkpoint unsigned integer", async () => {
    const api = await coseCheckpoint();
    for (const classicCount of [-1, 1.5, Number.NaN]) {
      const claims: Sha512Claims = { ...baseClaims(), transition: validTransition({ classicCount }) };
      assert.equal(refusalOf(() => api.checkpointToCborSha512(claims)), "checkpoint-transition-invalid");
    }
  });

  it("refuses a missing transition key as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const bytes = payloadWithTransition(
      baseClaims(),
      transitionCbor({ classicCount: 2, kind: "verax.hybrid-sha512", lastClassicSha512: H128 }),
    );
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), "checkpoint-transition-invalid");
  });

  it("refuses an extra transition key as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const bytes = payloadWithTransition(baseClaims(), validTransitionCbor({ extra: "no" }));
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), "checkpoint-transition-invalid");
  });

  it("refuses a repeated key inside transition as checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const bytes = payloadWithRawTransition(baseClaims(), duplicateKindTransitionBytes());
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(bytes)), "checkpoint-transition-invalid");
  });

  it("keeps decodeCbor naming a repeated key inside transition as cbor-duplicate-key", () => {
    const bytes = payloadWithRawTransition(baseClaims(), duplicateKindTransitionBytes());
    assert.equal(refusalOf(() => decodeCbor(bytes)), "cbor-duplicate-key");
  });

  it("keeps a repeated epoch key as cbor-duplicate-key", async () => {
    const api = await coseCheckpoint();
    assert.equal(refusalOf(() => api.checkpointFromCborSha512(duplicateEpochMap())), "cbor-duplicate-key");
  });

  it("does not call a setter on Object.prototype.transition and still writes the decoded member", async () => {
    const api = await coseCheckpoint();
    const mark = validTransition();
    const bytes = payloadWithTransition(
      baseClaims(),
      validTransitionCbor({
        classicCount: mark.classicCount,
        kind: mark.kind,
        lastClassicSha512: mark.lastClassicSha512,
        v: mark.v,
      }),
    );
    let calls = 0;
    Object.defineProperty(Object.prototype, "transition", {
      configurable: true,
      set() {
        calls += 1;
      },
    });
    try {
      const decoded = api.checkpointFromCborSha512(bytes);
      assert.equal(calls, 0);
      assert.equal(Object.hasOwn(decoded, "transition"), true);
      assert.equal(Object.getPrototypeOf(decoded.transition), null);
      assert.deepEqual(membersOf(decoded.transition as object), membersOf(mark));
    } finally {
      delete (Object.prototype as { transition?: unknown }).transition;
    }
  });

  it("an invalid transition at signing calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() =>
        api.signHybridCheckpointSha512(
          { ...baseClaims(), transition: validTransition({ v: 2 }) },
          ed.signer,
          pq.signer,
        ),
      ),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("transition undefined at the cose signer is checkpoint-transition-invalid and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() =>
        api.signHybridCheckpointSha512(
          { ...baseClaims(), transition: undefined },
          ed.signer,
          pq.signer,
        ),
      ),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("presented transition undefined is checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(baseClaims(), mat.ed, mat.pq);
    refused(
      api.verifyHybridCheckpointSha512(
        evidenceOf(signed, { ...presentedClaims(signed), transition: undefined }),
        mat.policy,
      ),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
  });
});

describe("SHA-512 checkpoint: transition copy", () => {
  it("an accessor kind is checkpoint-transition-invalid and the getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    let calls = 0;
    const transition = validTransition();
    Object.defineProperty(transition, "kind", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "verax.hybrid-sha512";
      },
    });
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, presentedClaims(signed, { transition })), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
    assert.equal(calls, 0);
  });

  it("a symbol key of transition is checkpoint-transition-invalid and its getter is not called", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    let calls = 0;
    const transition = validTransition();
    Object.defineProperty(transition, Symbol("extra"), {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "x";
      },
    });
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, presentedClaims(signed, { transition })), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
    assert.equal(calls, 0);
  });

  it("a non-enumerable own member of transition is checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    const transition = validTransition();
    Object.defineProperty(transition, "hidden", { value: 1, enumerable: false, writable: true, configurable: true });
    refused(
      api.verifyHybridCheckpointSha512(evidenceOf(signed, presentedClaims(signed, { transition })), mat.policy),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
  });

  it("an inherited member of transition is not read", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    let calls = 0;
    const proto = {};
    Object.defineProperty(proto, "inherited", {
      enumerable: true,
      configurable: true,
      get() {
        calls += 1;
        return "x";
      },
    });
    const transition = Object.assign(Object.create(proto), validTransition());
    assertClassic(
      api.verifyHybridCheckpointSha512(
        evidenceOf(signed, presentedClaims(signed, { transition })),
        mat.policy,
      ),
      signed.classicBytes,
    );
    assert.equal(calls, 0);
  });

  it("reads the transition descriptor and own keys once", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      { ...baseClaims(), transition: validTransition() },
      mat.ed,
      mat.pq,
    );
    let ownKeys = 0;
    let gets = 0;
    let descriptors = 0;
    const transition = new Proxy(validTransition(), {
      get(target, prop, receiver) {
        gets += 1;
        return Reflect.get(target, prop, receiver);
      },
      ownKeys(target) {
        ownKeys += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, prop) {
        descriptors += 1;
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    assertClassic(
      api.verifyHybridCheckpointSha512(
        evidenceOf(signed, presentedClaims(signed, { transition })),
        mat.policy,
      ),
      signed.classicBytes,
    );
    assert.equal(ownKeys, 1);
    assert.equal(gets, 0);
    assert.equal(descriptors, 4);
  });

  it("signing a valid transition reads its descriptor and get once together", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let descriptors = 0;
    let gets = 0;
    const claims = new Proxy(
      { ...baseClaims(), transition: validTransition() },
      {
        get(target, prop, receiver) {
          if (prop === "transition") gets += 1;
          return Reflect.get(target, prop, receiver);
        },
        getOwnPropertyDescriptor(target, prop) {
          if (prop === "transition") descriptors += 1;
          return Reflect.getOwnPropertyDescriptor(target, prop);
        },
      },
    );
    api.signHybridCheckpointSha512(claims, mat.ed, mat.pq);
    assert.equal(descriptors + gets, 1);
  });

  it("signing a transition whose copy fails reads its descriptor and get once together", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let descriptors = 0;
    let gets = 0;
    let getterCalls = 0;
    const inner = { ...baseClaims() } as Sha512Claims;
    Object.defineProperty(inner, "transition", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalls += 1;
        return validTransition();
      },
    });
    const claims = new Proxy(inner, {
      get(target, prop, receiver) {
        if (prop === "transition") gets += 1;
        return Reflect.get(target, prop, receiver);
      },
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "transition") descriptors += 1;
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, mat.ed, mat.pq)),
      "checkpoint-transition-invalid",
    );
    assert.equal(getterCalls, 0);
    assert.equal(descriptors + gets, 1);
  });

  it("signing a plain transition whose nested copy fails reads the claims transition once", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let descriptors = 0;
    let gets = 0;
    let innerGetterCalls = 0;
    const transition = validTransition();
    Object.defineProperty(transition, "kind", {
      enumerable: true,
      configurable: true,
      get() {
        innerGetterCalls += 1;
        return "verax.hybrid-sha512";
      },
    });
    const claims = new Proxy(
      { ...baseClaims(), transition },
      {
        get(target, prop, receiver) {
          if (prop === "transition") gets += 1;
          return Reflect.get(target, prop, receiver);
        },
        getOwnPropertyDescriptor(target, prop) {
          if (prop === "transition") descriptors += 1;
          return Reflect.getOwnPropertyDescriptor(target, prop);
        },
      },
    );
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(descriptors, 1);
    assert.equal(gets, 0);
    assert.equal(descriptors + gets, 1);
    assert.equal(innerGetterCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a later descriptor trap exception does not replace a prior claims accessor fault", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let getterCalls = 0;
    const inner = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(inner, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalls += 1;
        return 1;
      },
    });
    inner.later = 1;
    const claims = new Proxy(inner as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "later") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "claims",
    );
    assert.equal(getterCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a later descriptor trap exception does not replace a prior transition accessor fault", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let getterCalls = 0;
    const inner = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(inner, "transition", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalls += 1;
        return validTransition();
      },
    });
    inner.later = 1;
    const claims = new Proxy(inner as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "later") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(getterCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a later transition descriptor trap exception does not replace a prior claims accessor fault", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let getterCalls = 0;
    const inner = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(inner, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalls += 1;
        return 1;
      },
    });
    inner.transition = validTransition();
    const claims = new Proxy(inner as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "transition") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "claims",
    );
    assert.equal(getterCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("both fault kinds with transition before another bad member keeps checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let transitionCalls = 0;
    let extraCalls = 0;
    const claims = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(claims, "transition", {
      enumerable: true,
      configurable: true,
      get() {
        transitionCalls += 1;
        return validTransition();
      },
    });
    Object.defineProperty(claims, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        extraCalls += 1;
        return 1;
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims as Sha512Claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(transitionCalls, 0);
    assert.equal(extraCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("both fault kinds with another bad member before transition keeps checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    let extraCalls = 0;
    let transitionCalls = 0;
    const claims = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(claims, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        extraCalls += 1;
        return 1;
      },
    });
    Object.defineProperty(claims, "transition", {
      enumerable: true,
      configurable: true,
      get() {
        transitionCalls += 1;
        return validTransition();
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims as Sha512Claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(extraCalls, 0);
    assert.equal(transitionCalls, 0);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });
});

describe("SHA-512 checkpoint: hostile Proxy traps while signing copies claims", () => {
  it("a descriptor trap on a claims member with no earlier fault is claims and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const claims = new Proxy(baseClaims() as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "epoch") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)), "claims");
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a descriptor trap on transition with no earlier fault is checkpoint-transition-invalid and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const claims = new Proxy({ ...baseClaims(), transition: validTransition() } as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "transition") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("an ownKeys trap with no earlier fault is claims and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const claims = new Proxy(baseClaims() as Sha512Claims, {
      ownKeys() {
        throw new Error("ownkeys-trap-boom");
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)), "claims");
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested totals descriptor trap is claims and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw new Error("totals-trap-boom");
        },
      },
    );
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512({ ...baseClaims(), totals } as Sha512Claims, ed.signer, pq.signer)),
      "claims",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested transition descriptor trap is checkpoint-transition-invalid and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw new Error("transition-trap-boom");
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() =>
        api.signHybridCheckpointSha512({ ...baseClaims(), transition } as Sha512Claims, ed.signer, pq.signer),
      ),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("after a first copy fault the walk still reads a remaining member descriptor once", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const inner = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(inner, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        return 1;
      },
    });
    inner.later = 1;
    let laterReads = 0;
    const claims = new Proxy(inner as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "later") laterReads += 1;
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)), "claims");
    assert.equal(laterReads, 1);
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("reading a middle member that turns transition into an accessor is checkpoint-transition-invalid", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const inner = { ...baseClaims() } as Record<string, unknown>;
    Object.defineProperty(inner, "extra", {
      enumerable: true,
      configurable: true,
      get() {
        return 1;
      },
    });
    inner.middle = 1;
    inner.transition = validTransition();
    const claims = new Proxy(inner as Sha512Claims, {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "middle") {
          Object.defineProperty(target, "transition", {
            enumerable: true,
            configurable: true,
            get() {
              return validTransition();
            },
          });
        }
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      refusalOf(() => api.signHybridCheckpointSha512(claims, ed.signer, pq.signer)),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested totals trap that throws a revoked Proxy is claims and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw revokedThrown();
        },
      },
    );
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      namedRefusalOf(() =>
        api.signHybridCheckpointSha512({ ...baseClaims(), totals } as Sha512Claims, ed.signer, pq.signer),
      ),
      "claims",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested totals trap that throws an error whose message getter throws is claims and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw errorWhoseMessageGetterThrows();
        },
      },
    );
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      namedRefusalOf(() =>
        api.signHybridCheckpointSha512({ ...baseClaims(), totals } as Sha512Claims, ed.signer, pq.signer),
      ),
      "claims",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested transition trap that throws a revoked Proxy is checkpoint-transition-invalid and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw revokedThrown();
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      namedRefusalOf(() =>
        api.signHybridCheckpointSha512({ ...baseClaims(), transition } as Sha512Claims, ed.signer, pq.signer),
      ),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });

  it("a nested transition trap that throws an error whose message getter throws is checkpoint-transition-invalid and calls neither signer", async () => {
    const api = await coseCheckpoint();
    const mat = materials();
    if (mat === null) return;
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw errorWhoseMessageGetterThrows();
      },
    });
    const ed = countSigner(mat.ed);
    const pq = countPq(mat.pq);
    assert.equal(
      namedRefusalOf(() =>
        api.signHybridCheckpointSha512({ ...baseClaims(), transition } as Sha512Claims, ed.signer, pq.signer),
      ),
      "checkpoint-transition-invalid",
    );
    assert.equal(ed.calls(), 0);
    assert.equal(pq.calls(), 0);
  });
});
