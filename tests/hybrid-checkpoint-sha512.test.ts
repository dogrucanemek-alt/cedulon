/**
 * SHA-512 checkpoint functions in @cedulon/checkpoint: the hash, the hybrid
 * signer and verifier, the chain walk, and the SLH-DSA object beside a
 * SHA-512 checkpoint. The names are imported from the temporary conditional
 * entry.
 */
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  verifyHybridCheckpoint,
  type CheckpointClaims,
  type HybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  asMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  hexToBytes,
  mapGet,
  pemPqSigner,
  pemSigner,
  pemSlhSigner,
  signPqCoseSign1,
  signSlhCoseSign1,
  type HybridPolicy,
  type HybridPolicyConfig,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
  type SlhSigner,
} from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";
import { signCborVersion2 } from "./fixtures/sha512-sizes.ts";

const NOW = 1_700_000_000_000;
const H64 = createHash("sha256").update("cedulon/hybrid-checkpoint-sha512").digest("hex");
const H128 = createHash("sha512").update("cedulon/hybrid-checkpoint-sha512").digest("hex");
const H128_HEAD = createHash("sha512").update("cedulon/hybrid-checkpoint-sha512-head").digest("hex");

type ChainBreak = { index: number; reason: string };

type CheckpointTransition = {
  v: 1;
  kind: string;
  lastClassicSha512: string | null;
  classicCount: number;
};

type Sha512Claims = CheckpointClaims & { transition?: CheckpointTransition };

type CheckpointSha512Api = {
  checkpointHashSha512: (signed: SignedCheckpoint) => string;
  signHybridCheckpointSha512: (
    claims: Sha512Claims,
    classicSigner: Signer,
    pqSigner: PqSigner,
  ) => HybridCheckpoint;
  verifyHybridCheckpointSha512: (evidence: unknown, policy: HybridPolicy, slh?: unknown) => HybridVerifyResult;
  findCheckpointChainBreakSha512: (
    chain: SignedCheckpoint[],
    verify: (cp: SignedCheckpoint) => boolean,
    expectedFirstPrev?: string | null,
  ) => ChainBreak | null;
};

type SlhObject = { slh: 1; slhCoseHex: string };

type Materials = {
  ed: Signer;
  pq: PqSigner;
  edPem: string;
  pqPem: string;
  policy: HybridPolicy;
};

async function checkpointSha512(): Promise<CheckpointSha512Api> {
  return (await import("@cedulon/checkpoint/checkpoint-sha512")) as CheckpointSha512Api;
}

function sha256Claims(over: Partial<CheckpointClaims> = {}): CheckpointClaims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 1,
    chainHeadHash: H64,
    totals: { USD: "1" },
    prevCheckpointHash: null,
    ...over,
  };
}

function sha512Claims(over: Partial<Sha512Claims> = {}): Sha512Claims {
  return {
    epoch: 1,
    startMs: NOW,
    endMs: NOW + 86_400_000,
    receiptCount: 1,
    chainHeadHash: H128_HEAD,
    totals: { USD: "1" },
    prevCheckpointHash: null,
    ...over,
  };
}

function validTransition(over: Partial<CheckpointTransition> = {}): CheckpointTransition {
  return {
    v: 1,
    kind: "verax.hybrid-sha512",
    lastClassicSha512: H128,
    classicCount: 2,
    ...over,
  };
}

function policyOf(ed: string, pq: string, checkpointSlh?: unknown): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const config: Record<string, unknown> = {
    mode: "hybrid",
    issuerId: "hybrid-checkpoint-sha512",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  };
  if (checkpointSlh !== undefined) config.checkpointSlh = checkpointSlh;
  const created = createHybridPolicy(config as HybridPolicyConfig);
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
    edPem: edKeys.publicKeyPem,
    pqPem: pqKeys.publicKeyPem,
    policy: policyOf(edKeys.publicKeyPem, pqKeys.publicKeyPem),
  };
}

function refused(result: HybridVerifyResult, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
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

function presented(signed: HybridCheckpoint, over: Partial<Sha512Claims> = {}): HybridCheckpoint {
  const source = signed.checkpoint.claims as Sha512Claims;
  const totals = source.totals === null ? null : { ...source.totals };
  const claims: Sha512Claims = { ...source, totals, ...over };
  if (source.transition !== undefined && over.transition === undefined) {
    claims.transition = { ...source.transition };
  }
  return {
    hybrid: 1,
    checkpoint: {
      claims,
      publicKeyPem: signed.checkpoint.publicKeyPem,
      encoding: signed.checkpoint.encoding,
      coseHex: signed.checkpoint.coseHex,
    },
    pqCoseHex: signed.pqCoseHex,
  };
}

function hybridVerify(
  api: CheckpointSha512Api,
  hybrids: HybridCheckpoint[],
  policy: HybridPolicy,
): (cp: SignedCheckpoint) => boolean {
  return (cp) => {
    const found = hybrids.filter((hybrid) => hybrid.checkpoint === cp);
    if (found.length !== 1) return false;
    return api.verifyHybridCheckpointSha512(found[0], policy).ok;
  };
}

function slhKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const { publicKey, privateKey } = generate("slh-dsa-sha2-256s");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

function countingProxy<T extends object>(target: T, counts: { traps: number }): T {
  return new Proxy(target, {
    get(t, p, r) {
      counts.traps += 1;
      return Reflect.get(t, p, r);
    },
    getOwnPropertyDescriptor(t, p) {
      counts.traps += 1;
      return Reflect.getOwnPropertyDescriptor(t, p);
    },
    ownKeys(t) {
      counts.traps += 1;
      return Reflect.ownKeys(t);
    },
    has(t, p) {
      counts.traps += 1;
      return Reflect.has(t, p);
    },
    getPrototypeOf(t) {
      counts.traps += 1;
      return Reflect.getPrototypeOf(t);
    },
  });
}

function coseHexReads(checkpoint: SignedCheckpoint): { nested: SignedCheckpoint; reads: () => number } {
  let reads = 0;
  const nested = new Proxy(checkpoint, {
    get(t, p, r) {
      if (p === "coseHex") reads += 1;
      return Reflect.get(t, p, r);
    },
    getOwnPropertyDescriptor(t, p) {
      if (p === "coseHex") reads += 1;
      return Reflect.getOwnPropertyDescriptor(t, p);
    },
  });
  return { nested, reads: () => reads };
}

describe("SHA-512 checkpoint: checkpointHashSha512", () => {
  it("is SHA-512 of the classic COSE bytes of a SHA-256 checkpoint, 128 lowercase hex", async () => {
    const api = await checkpointSha512();
    const ed = ed25519Pair();
    const signed = signCheckpoint(sha256Claims(), ed.privateKeyPem, ed.publicKeyPem);
    const expected = createHash("sha512").update(Buffer.from(signed.coseHex, "hex")).digest("hex");
    assert.equal(api.checkpointHashSha512(signed), expected);
    assert.equal(api.checkpointHashSha512(signed).length, 128);
    assert.match(api.checkpointHashSha512(signed), /^[0-9a-f]{128}$/);
    assert.notEqual(api.checkpointHashSha512(signed), checkpointHash(signed));
  });

  it("is SHA-512 of the classic COSE bytes of a SHA-512 checkpoint", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const expected = createHash("sha512").update(Buffer.from(signed.checkpoint.coseHex, "hex")).digest("hex");
    assert.equal(api.checkpointHashSha512(signed.checkpoint), expected);
  });

  it("throws cose-hex when the classic hex is not the strict lowercase form", async () => {
    const api = await checkpointSha512();
    const ed = ed25519Pair();
    const signed = signCheckpoint(sha256Claims(), ed.privateKeyPem, ed.publicKeyPem);
    assert.throws(() => api.checkpointHashSha512({ ...signed, coseHex: signed.coseHex.toUpperCase() }), {
      message: "cose-hex",
    });
  });
});

describe("SHA-512 checkpoint: the H3 row", () => {
  it("checkpointHashSha512 of a classic checkpoint links the first SHA-512 checkpoint K_T", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const classicKeys = ed25519Pair();
    const kLast = signCheckpoint(sha256Claims(), classicKeys.privateKeyPem, classicKeys.publicKeyPem);
    const link = api.checkpointHashSha512(kLast);
    const kT = api.signHybridCheckpointSha512(sha512Claims({ prevCheckpointHash: link, epoch: 2 }), mat.ed, mat.pq);
    assert.equal(kT.checkpoint.claims.prevCheckpointHash, link);
    assert.deepEqual(api.verifyHybridCheckpointSha512(kT, mat.policy), { ok: true });
  });

  it("a 64-hex prevCheckpointHash is malformed-prev-checkpoint-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    refused(
      api.verifyHybridCheckpointSha512(presented(signed, { prevCheckpointHash: H64 }), mat.policy),
      "pq-suite-mismatch",
      "malformed-prev-checkpoint-hash",
    );
  });

  it("a 64-hex chainHeadHash is malformed-chain-head-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    refused(
      api.verifyHybridCheckpointSha512(presented(signed, { chainHeadHash: H64 }), mat.policy),
      "pq-suite-mismatch",
      "malformed-chain-head-hash",
    );
  });

  it("findCheckpointChainBreakSha512([K_T], verify, checkpointHashSha512(K_last)) accepts the link", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const classicKeys = ed25519Pair();
    const kLast = signCheckpoint(sha256Claims(), classicKeys.privateKeyPem, classicKeys.publicKeyPem);
    const kT = api.signHybridCheckpointSha512(
      sha512Claims({ prevCheckpointHash: api.checkpointHashSha512(kLast), epoch: 2 }),
      mat.ed,
      mat.pq,
    );
    const verify = hybridVerify(api, [kT], mat.policy);
    assert.equal(api.findCheckpointChainBreakSha512([kT.checkpoint], verify, api.checkpointHashSha512(kLast)), null);
  });

  it("findCheckpointChainBreakSha512([K_T, K_1], verify, checkpointHashSha512(K_last)) accepts both SHA-512 links", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const classicKeys = ed25519Pair();
    const kLast = signCheckpoint(sha256Claims(), classicKeys.privateKeyPem, classicKeys.publicKeyPem);
    const kT = api.signHybridCheckpointSha512(
      sha512Claims({ prevCheckpointHash: api.checkpointHashSha512(kLast), epoch: 2 }),
      mat.ed,
      mat.pq,
    );
    const k1 = api.signHybridCheckpointSha512(
      sha512Claims({ prevCheckpointHash: api.checkpointHashSha512(kT.checkpoint), epoch: 3 }),
      mat.ed,
      mat.pq,
    );
    const verify = hybridVerify(api, [kT, k1], mat.policy);
    assert.equal(
      api.findCheckpointChainBreakSha512([kT.checkpoint, k1.checkpoint], verify, api.checkpointHashSha512(kLast)),
      null,
    );
  });

  it("findCheckpointChainBreakSha512([K_T], verify, checkpointHash(K_last)) refuses the SHA-256 link", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const classicKeys = ed25519Pair();
    const kLast = signCheckpoint(sha256Claims(), classicKeys.privateKeyPem, classicKeys.publicKeyPem);
    const kT = api.signHybridCheckpointSha512(
      sha512Claims({ prevCheckpointHash: api.checkpointHashSha512(kLast), epoch: 2 }),
      mat.ed,
      mat.pq,
    );
    const verify = hybridVerify(api, [kT], mat.policy);
    assert.deepEqual(api.findCheckpointChainBreakSha512([kT.checkpoint], verify, checkpointHash(kLast)), {
      index: 0,
      reason: "broken-link",
    });
  });

  it("prevCheckpointHash: null at epoch 0 verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims({ epoch: 0, prevCheckpointHash: null }), mat.ed, mat.pq);
    assert.equal(signed.checkpoint.claims.epoch, 0);
    assert.equal(signed.checkpoint.claims.prevCheckpointHash, null);
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, mat.policy), { ok: true });
  });

  it("a pair version 1 half is pq-suite-mismatch / pair-version", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const version1 = signPqCoseSign1(hexToBytes(signed.checkpoint.coseHex), mat.pq, CTY_CHECKPOINT);
    refused(
      api.verifyHybridCheckpointSha512({ ...signed, pqCoseHex: Buffer.from(version1).toString("hex") }, mat.policy),
      "pq-suite-mismatch",
      "pair-version",
    );
  });

  it("a chain with a bad signature at 0 and a broken link at 0 reports bad-signature", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims({ prevCheckpointHash: H128 }), mat.ed, mat.pq);
    const verify = () => false;
    assert.deepEqual(api.findCheckpointChainBreakSha512([signed.checkpoint], verify, null), {
      index: 0,
      reason: "bad-signature",
    });
  });
});

describe("SHA-512 checkpoint: SLH-DSA beside the hybrid verifier", () => {
  it("a hybrid refusal is the result when a valid SLH object is presented beside it", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const object: SlhObject = {
      slh: 1,
      slhCoseHex: Buffer.from(
        signSlhCoseSign1(hexToBytes(signed.checkpoint.coseHex), pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem), CTY_CHECKPOINT),
      ).toString("hex"),
    };
    const required = policyOf(mat.edPem, mat.pqPem, { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true });
    const stripped = { hybrid: 1 as const, checkpoint: signed.checkpoint };
    refused(api.verifyHybridCheckpointSha512(stripped, required, object), "pq-signature-missing", "pq-absent");
  });

  it("under a policy without checkpointSlh, the SLH object is not read", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const counts = { getter: 0, traps: 0 };
    const withGetters = {
      get slh() {
        counts.getter += 1;
        return 1;
      },
      get slhCoseHex() {
        counts.getter += 1;
        return "00";
      },
    };
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, mat.policy, withGetters), { ok: true });
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, mat.policy, countingProxy({ slh: 1, slhCoseHex: "00" }, counts)), {
      ok: true,
    });
    assert.equal(counts.getter, 0);
    assert.equal(counts.traps, 0);
  });

  it("a required absent SLH object is slh-absent", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const required = policyOf(mat.edPem, mat.pqPem, { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true });
    refused(api.verifyHybridCheckpointSha512(signed, required), "pq-signature-missing", "slh-absent");
  });

  it("an optional absent SLH object passes", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const optional = policyOf(mat.edPem, mat.pqPem, { pins: [{ slhDsaSpki: slh.publicKeyPem }] });
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, optional), { ok: true });
  });

  it("a present bad SLH object is refused whether the signature is required or optional", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const pin = { pins: [{ slhDsaSpki: slh.publicKeyPem }] };
    const required = policyOf(mat.edPem, mat.pqPem, { ...pin, required: true });
    const optional = policyOf(mat.edPem, mat.pqPem, pin);
    const bad = { slh: 2, slhCoseHex: "00" };
    refused(api.verifyHybridCheckpointSha512(signed, required, bad), "pq-suite-mismatch", "slh-version");
    refused(api.verifyHybridCheckpointSha512(signed, optional, bad), "pq-suite-mismatch", "slh-version");
  });

  it("a present good SLH object passes whether the signature is required or optional", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signer: SlhSigner = pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem);
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const object: SlhObject = {
      slh: 1,
      slhCoseHex: Buffer.from(signSlhCoseSign1(hexToBytes(signed.checkpoint.coseHex), signer, CTY_CHECKPOINT)).toString("hex"),
    };
    const pin = { pins: [{ slhDsaSpki: slh.publicKeyPem }] };
    const required = policyOf(mat.edPem, mat.pqPem, { ...pin, required: true });
    const optional = policyOf(mat.edPem, mat.pqPem, pin);
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, required, object), { ok: true });
    assert.deepEqual(api.verifyHybridCheckpointSha512(signed, optional, object), { ok: true });
  });

  it("reads coseHex once: the get and getOwnPropertyDescriptor reads of evidence.checkpoint total 1", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const slh = slhKeys();
    const signer: SlhSigner = pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem);
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    const object: SlhObject = {
      slh: 1,
      slhCoseHex: Buffer.from(signSlhCoseSign1(hexToBytes(signed.checkpoint.coseHex), signer, CTY_CHECKPOINT)).toString("hex"),
    };
    const required = policyOf(mat.edPem, mat.pqPem, { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true });
    const counted = coseHexReads(signed.checkpoint);
    assert.deepEqual(
      api.verifyHybridCheckpointSha512({ ...signed, checkpoint: counted.nested }, required, object),
      { ok: true },
    );
    assert.equal(counted.reads(), 1);
  });

  it("accepts checkpoint A's SLH object when coseHex answers A to the hybrid steps and B to any later read", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const pairA = materials();
    const pairB = materials();
    if (pairA === null || pairB === null) return;
    const slh = slhKeys();
    const signer: SlhSigner = pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem);
    const claims = sha512Claims();
    const first = api.signHybridCheckpointSha512(claims, pairA.ed, pairA.pq);
    const second = api.signHybridCheckpointSha512(claims, pairB.ed, pairB.pq);
    const objectA: SlhObject = {
      slh: 1,
      slhCoseHex: Buffer.from(signSlhCoseSign1(hexToBytes(first.checkpoint.coseHex), signer, CTY_CHECKPOINT)).toString("hex"),
    };
    const pins = [
      { ed25519Spki: pairA.edPem, mlDsa87Spki: pairA.pqPem },
      { ed25519Spki: pairB.edPem, mlDsa87Spki: pairB.pqPem },
    ];
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "hybrid-checkpoint-sha512-slh",
      receiptPairs: pins,
      checkpointPairs: pins,
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    } as HybridPolicyConfig);
    if (!created.ok) throw new Error(created.code);
    let reads = 0;
    const nested = new Proxy(
      { ...first.checkpoint },
      {
        get(t, p, r) {
          if (p !== "coseHex") return Reflect.get(t, p, r);
          reads += 1;
          return reads === 1 ? first.checkpoint.coseHex : second.checkpoint.coseHex;
        },
        getOwnPropertyDescriptor(t, p) {
          const desc = Reflect.getOwnPropertyDescriptor(t, p);
          if (p !== "coseHex" || desc === undefined) return desc;
          reads += 1;
          return { ...desc, value: reads === 1 ? first.checkpoint.coseHex : second.checkpoint.coseHex };
        },
      },
    );
    assert.deepEqual(api.verifyHybridCheckpointSha512({ ...first, checkpoint: nested }, created.policy, objectA), {
      ok: true,
    });
    assert.equal(reads, 1);
  });

  it("refuses checkpoint B's SLH object as slh-pair-digest when coseHex answers A to the hybrid steps and B to any later read", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const pairA = materials();
    const pairB = materials();
    if (pairA === null || pairB === null) return;
    const slh = slhKeys();
    const signer: SlhSigner = pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem);
    const claims = sha512Claims();
    const first = api.signHybridCheckpointSha512(claims, pairA.ed, pairA.pq);
    const second = api.signHybridCheckpointSha512(claims, pairB.ed, pairB.pq);
    const objectB: SlhObject = {
      slh: 1,
      slhCoseHex: Buffer.from(signSlhCoseSign1(hexToBytes(second.checkpoint.coseHex), signer, CTY_CHECKPOINT)).toString("hex"),
    };
    const pins = [
      { ed25519Spki: pairA.edPem, mlDsa87Spki: pairA.pqPem },
      { ed25519Spki: pairB.edPem, mlDsa87Spki: pairB.pqPem },
    ];
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "hybrid-checkpoint-sha512-slh",
      receiptPairs: pins,
      checkpointPairs: pins,
      checkpointSlh: { pins: [{ slhDsaSpki: slh.publicKeyPem }], required: true },
    } as HybridPolicyConfig);
    if (!created.ok) throw new Error(created.code);
    let reads = 0;
    const nested = new Proxy(
      { ...first.checkpoint },
      {
        get(t, p, r) {
          if (p !== "coseHex") return Reflect.get(t, p, r);
          reads += 1;
          return reads === 1 ? first.checkpoint.coseHex : second.checkpoint.coseHex;
        },
        getOwnPropertyDescriptor(t, p) {
          const desc = Reflect.getOwnPropertyDescriptor(t, p);
          if (p !== "coseHex" || desc === undefined) return desc;
          reads += 1;
          return { ...desc, value: reads === 1 ? first.checkpoint.coseHex : second.checkpoint.coseHex };
        },
      },
    );
    refused(
      api.verifyHybridCheckpointSha512({ ...first, checkpoint: nested }, created.policy, objectB),
      "pq-suite-mismatch",
      "slh-pair-digest",
    );
    assert.equal(reads, 1);
  });
});

describe("SHA-512 checkpoint: existing SHA-256 hybrid results stay", () => {
  it("verifyHybridCheckpoint still accepts a SHA-256 hybrid checkpoint", () => {
    if (!requirePositiveRuntime()) return;
    const mat = materials();
    if (mat === null) return;
    const signed = signHybridCheckpoint(sha256Claims(), mat.ed, mat.pq);
    assert.deepEqual(verifyHybridCheckpoint(signed, mat.policy), { ok: true });
  });
});

describe("SHA-512 checkpoint: signed transition member", () => {
  it("signHybridCheckpointSha512 with a mark verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      sha512Claims({ transition: validTransition() }),
      mat.ed,
      mat.pq,
    );
    assert.deepEqual(api.verifyHybridCheckpointSha512(presented(signed), mat.policy), { ok: true });
    const mark = (signed.checkpoint.claims as Sha512Claims).transition;
    assert.equal(mark?.v, 1);
    assert.equal(mark?.kind, "verax.hybrid-sha512");
    assert.equal(mark?.lastClassicSha512, H128);
    assert.equal(mark?.classicCount, 2);
  });

  it("a marked checkpoint payload carries label -70113", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      sha512Claims({ transition: validTransition() }),
      mat.ed,
      mat.pq,
    );
    const payload = decodeCoseSign1(hexToBytes(signed.checkpoint.coseHex)).payload;
    assert.notEqual(mapGet(asMap(decodeCbor(payload)), -70113), undefined);
  });

  it("a mark stripped from the presented claims is claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      sha512Claims({ transition: validTransition() }),
      mat.ed,
      mat.pq,
    );
    const evidence = presented(signed);
    const claims = { ...(evidence.checkpoint.claims as Sha512Claims) };
    delete claims.transition;
    refused(
      api.verifyHybridCheckpointSha512(
        { ...evidence, checkpoint: { ...evidence.checkpoint, claims } },
        mat.policy,
      ),
      "pq-suite-mismatch",
      "claims",
    );
  });

  it("a mark added to an unmarked checkpoint is claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(sha512Claims(), mat.ed, mat.pq);
    refused(
      api.verifyHybridCheckpointSha512(presented(signed, { transition: validTransition() }), mat.policy),
      "pq-suite-mismatch",
      "claims",
    );
  });

  it("a presented mark that differs in kind is claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const signed = api.signHybridCheckpointSha512(
      sha512Claims({ transition: validTransition() }),
      mat.ed,
      mat.pq,
    );
    refused(
      api.verifyHybridCheckpointSha512(
        presented(signed, { transition: validTransition({ kind: "other.kind" }) }),
        mat.policy,
      ),
      "pq-suite-mismatch",
      "claims",
    );
  });

  it("a signed bad transition built without the SHA-512 encoder is checkpoint-transition-invalid", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    const { checkpointToCbor } = await import("@cedulon/checkpoint");
    const { cborMap, encodeCbor } = await import("@cedulon/cose");
    const claims = sha512Claims({ chainHeadHash: null, prevCheckpointHash: null });
    const base = asMap(decodeCbor(checkpointToCbor(claims)));
    const payload = encodeCbor(
      cborMap([
        ...base.$map,
        [
          -70113,
          cborMap([
            ["classicCount", 2],
            ["kind", "verax.hybrid-sha512"],
            ["lastClassicSha512", H128],
            ["v", 2],
          ]),
        ],
      ]),
    );
    const halves = signCborVersion2(payload, mat.ed, mat.pq, CTY_CHECKPOINT);
    refused(
      api.verifyHybridCheckpointSha512(
        {
          hybrid: 1,
          checkpoint: {
            claims,
            publicKeyPem: mat.ed.publicKeyPem,
            encoding: "cose",
            coseHex: Buffer.from(halves.classicBytes).toString("hex"),
          },
          pqCoseHex: Buffer.from(halves.pqBytes).toString("hex"),
        },
        mat.policy,
      ),
      "pq-suite-mismatch",
      "checkpoint-transition-invalid",
    );
  });

  it("transition undefined at signHybridCheckpointSha512 is checkpoint-transition-invalid and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(
        { ...sha512Claims(), transition: undefined },
        ed,
        pq,
      );
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "checkpoint-transition-invalid");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a later descriptor trap exception does not replace a prior claims accessor fault at signHybridCheckpointSha512", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let getterCalls = 0;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const inner = { ...sha512Claims() } as Record<string, unknown>;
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
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "claims");
    assert.equal(getterCalls, 0);
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a later descriptor trap exception does not replace a prior transition accessor fault at signHybridCheckpointSha512", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let getterCalls = 0;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const inner = { ...sha512Claims() } as Record<string, unknown>;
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
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "checkpoint-transition-invalid");
    assert.equal(getterCalls, 0);
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });
});

describe("SHA-512 hybrid checkpoint: hostile Proxy traps while signing copies claims", () => {
  it("a descriptor trap on a claims member with no earlier fault is claims and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const claims = new Proxy(sha512Claims(), {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "epoch") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "claims");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a descriptor trap on transition with no earlier fault is checkpoint-transition-invalid and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const claims = new Proxy(sha512Claims({ transition: validTransition() }), {
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "transition") throw new Error("descriptor-trap-boom");
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "checkpoint-transition-invalid");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("an ownKeys trap with no earlier fault is claims and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const claims = new Proxy(sha512Claims(), {
      ownKeys() {
        throw new Error("ownkeys-trap-boom");
      },
    });
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "claims");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested totals descriptor trap is claims and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw new Error("totals-trap-boom");
        },
      },
    );
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(sha512Claims({ totals }), ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "claims");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested transition descriptor trap is checkpoint-transition-invalid and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw new Error("transition-trap-boom");
      },
    });
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(sha512Claims({ transition }), ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "checkpoint-transition-invalid");
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("another bad member before a transition accessor stays claims at the package signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let extraCalls = 0;
    let transitionCalls = 0;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const claims = { ...sha512Claims() } as Record<string, unknown>;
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
    let message: string | null = null;
    try {
      api.signHybridCheckpointSha512(claims as Sha512Claims, ed, pq);
    } catch (err) {
      message = err instanceof Error ? err.message : "throw";
    }
    assert.equal(message, "claims");
    assert.equal(extraCalls, 0);
    assert.equal(transitionCalls, 0);
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested totals trap that throws a revoked Proxy is claims and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw revokedThrown();
        },
      },
    );
    assert.equal(
      namedRefusalOf(() => api.signHybridCheckpointSha512(sha512Claims({ totals }), ed, pq)),
      "claims",
    );
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested totals trap that throws an error whose message getter throws is claims and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const totals = new Proxy(
      { USD: "1" },
      {
        getOwnPropertyDescriptor() {
          throw errorWhoseMessageGetterThrows();
        },
      },
    );
    assert.equal(
      namedRefusalOf(() => api.signHybridCheckpointSha512(sha512Claims({ totals }), ed, pq)),
      "claims",
    );
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested transition trap that throws a revoked Proxy is checkpoint-transition-invalid and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw revokedThrown();
      },
    });
    assert.equal(
      namedRefusalOf(() => api.signHybridCheckpointSha512(sha512Claims({ transition }), ed, pq)),
      "checkpoint-transition-invalid",
    );
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });

  it("a nested transition trap that throws an error whose message getter throws is checkpoint-transition-invalid and calls neither signer", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await checkpointSha512();
    const mat = materials();
    if (mat === null) return;
    let edCalls = 0;
    let pqCalls = 0;
    const ed: Signer = {
      get publicKeyPem() {
        return mat.ed.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        edCalls += 1;
        return mat.ed.sign(bytes);
      },
    };
    const pq: PqSigner = {
      alg: mat.pq.alg,
      get publicKeyPem() {
        return mat.pq.publicKeyPem;
      },
      sign(bytes: Uint8Array) {
        pqCalls += 1;
        return mat.pq.sign(bytes);
      },
    };
    const transition = new Proxy(validTransition(), {
      getOwnPropertyDescriptor() {
        throw errorWhoseMessageGetterThrows();
      },
    });
    assert.equal(
      namedRefusalOf(() => api.signHybridCheckpointSha512(sha512Claims({ transition }), ed, pq)),
      "checkpoint-transition-invalid",
    );
    assert.equal(edCalls, 0);
    assert.equal(pqCalls, 0);
  });
});
