/**
 * The optional SLH-DSA signature at the checkpoint API: the third argument of
 * `verifyHybridCheckpoint(evidence, policy, slh?)` and `signCheckpointSlh`.
 * The nine hybrid steps come first; the object is checked against the classic
 * octets those steps verified; a policy without `checkpointSlh` never reads
 * the object and keeps the result without it.
 */
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, it } from "node:test";
import { decode as decodeCborX } from "cbor-x";
import * as checkpointModule from "@cedulon/checkpoint";
import {
  buildCheckpointClaims,
  checkpointHash,
  signHybridCheckpoint,
  type CheckpointClaims,
  type HybridCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  createHybridPolicy,
  decodeCoseSign1,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  pemSlhSigner,
  signSlhCoseSign1,
  type HybridPolicy,
  type HybridPolicyConfig,
  type HybridVerifyResult,
  type SlhSigner,
} from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const ALG_SHA2 = -65537;
const SLH_PAIR = "cedulon-slh-pair";
const SIG_LEN = 29792;

type SlhObject = { slh: 1; slhCoseHex: string };

type Api = {
  signCheckpointSlh(checkpoint: HybridCheckpoint, slhSigner: SlhSigner): SlhObject;
  verifyHybridCheckpoint(evidence: unknown, policy: HybridPolicy, slh?: unknown): HybridVerifyResult;
};

/** Read from the package namespace, so a build without the new name fails by assertion. */
const api = checkpointModule as unknown as Partial<Api>;

type View = { ok: true } | { code: string; detail: string };

function view(result: HybridVerifyResult): View {
  return result.ok ? { ok: true } : { code: result.code, detail: result.detail };
}

/** An empty `slh` list is the two-argument call itself, not a call with `undefined`. */
function verify(evidence: unknown, policy: HybridPolicy, ...slh: [] | [unknown]): View {
  return view(api.verifyHybridCheckpoint!(evidence, policy, ...slh));
}

function signObject(checkpoint: HybridCheckpoint, signer: SlhSigner): SlhObject {
  assert.equal(typeof api.signCheckpointSlh, "function", "signCheckpointSlh is exported");
  return api.signCheckpointSlh!(checkpoint, signer);
}

function thrown(fn: () => unknown): string {
  try {
    fn();
    return "";
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
}

function sha384(bytes: Uint8Array): Uint8Array {
  return Uint8Array.from(createHash("sha384").update(bytes).digest());
}

function slhKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const { publicKey, privateKey } = generate("slh-dsa-sha2-256s");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

type PairKeys = { ed: { publicKeyPem: string; privateKeyPem: string }; pq: { publicKeyPem: string; privateKeyPem: string } };

function pairKeys(): PairKeys {
  return { ed: ed25519Pair(), pq: mlDsa87Pair() };
}

function makeFixture() {
  const pairs = [pairKeys(), pairKeys()];
  const unpinned = pairKeys();
  const slh = slhKeys();
  const otherSlh = slhKeys();
  const pins = pairs.map((p) => ({ ed25519Spki: p.ed.publicKeyPem, mlDsa87Spki: p.pq.publicKeyPem }));
  const policy = (checkpointSlh?: unknown): HybridPolicy => {
    const config: Record<string, unknown> = { mode: "hybrid", issuerId: "issuer-slh", receiptPairs: pins, checkpointPairs: pins };
    if (checkpointSlh !== undefined) config.checkpointSlh = checkpointSlh;
    const created = createHybridPolicy(config as HybridPolicyConfig);
    assert.ok(created.ok, JSON.stringify(created));
    return created.policy;
  };
  // One set of claims, so checkpoints A and B have one payload and different classic octets.
  const claims: CheckpointClaims = buildCheckpointClaims(1, [], 1_700_000_000_000, 1_700_000_060_000, null);
  const hybridOf = (keys: PairKeys): HybridCheckpoint =>
    signHybridCheckpoint(
      claims,
      pemSigner(keys.ed.privateKeyPem, keys.ed.publicKeyPem),
      pemPqSigner(keys.pq.privateKeyPem, keys.pq.publicKeyPem),
    );
  const slhSigner = pemSlhSigner(slh.privateKeyPem, slh.publicKeyPem);
  // Made with the @cedulon/cose signer directly, so that the verification
  // tests also run on a build without signCheckpointSlh.
  const objectFor = (cp: HybridCheckpoint): SlhObject => ({
    slh: 1,
    slhCoseHex: Buffer.from(signSlhCoseSign1(hexToBytes(cp.checkpoint.coseHex), slhSigner, CTY_CHECKPOINT)).toString("hex"),
  });
  const cpA = hybridOf(pairs[0]!);
  const cpB = hybridOf(pairs[1]!);
  const slhPin = { slhDsaSpki: slh.publicKeyPem };
  return {
    claims,
    cpA,
    cpB,
    cpUnpinned: hybridOf(unpinned),
    objA: objectFor(cpA),
    objB: objectFor(cpB),
    slh,
    slhSigner,
    plain: policy(),
    optional: policy({ pins: [slhPin] }),
    required: policy({ pins: [slhPin], required: true }),
    otherKey: policy({ pins: [{ slhDsaSpki: otherSlh.publicKeyPem }], required: true }),
  };
}

const RUNTIME = requirePositiveRuntime();
/** SLH-DSA-SHA2-256s signing takes most of a second: the objects are made once for the file. */
const F = RUNTIME ? makeFixture() : null;

let signedOnce: { input: HybridCheckpoint; before: string; hashBefore: string; object: SlhObject } | null = null;

/** One signCheckpointSlh call on a copy of checkpoint A, shared by the tests that read it. */
function signedByApi(): { input: HybridCheckpoint; before: string; hashBefore: string; object: SlhObject } {
  if (signedOnce !== null) return signedOnce;
  const input = structuredClone(F!.cpA);
  const before = JSON.stringify(input);
  const hashBefore = checkpointHash(input.checkpoint);
  const object = signObject(input, F!.slhSigner);
  signedOnce = { input, before, hashBefore, object };
  return signedOnce;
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

describe("signCheckpointSlh export", () => {
  it("exports signCheckpointSlh from @cedulon/checkpoint", () => {
    assert.equal(typeof api.signCheckpointSlh, "function");
  });
});

describe("verifyHybridCheckpoint with the optional SLH-DSA object", () => {
  it("under a required policy, the two-argument call is slh-absent and the call with the signed object is accepted", () => {
    if (F === null) return;
    assert.deepEqual(verify(F.cpA, F.required), { code: "pq-signature-missing", detail: "slh-absent" });
    assert.deepEqual(verify(F.cpA, F.required, undefined), { code: "pq-signature-missing", detail: "slh-absent" });
    assert.deepEqual(verify(F.cpA, F.required, F.objA), { ok: true });
  });

  it("under an optional policy, an absent object is accepted and a present object that fails is refused", () => {
    if (F === null) return;
    assert.deepEqual(verify(F.cpA, F.optional), { ok: true });
    assert.deepEqual(verify(F.cpA, F.optional, F.objA), { ok: true });
    assert.deepEqual(verify(F.cpA, F.optional, { slh: 2, slhCoseHex: F.objA.slhCoseHex }), {
      code: "pq-suite-mismatch",
      detail: "slh-version",
    });
    assert.deepEqual(verify(F.cpA, F.optional, { slh: 1, slhCoseHex: "" }), {
      code: "pq-signature-missing",
      detail: "slh-absent",
    });
    assert.deepEqual(verify(F.cpA, F.optional, null), { code: "pq-suite-mismatch", detail: "slh-members" });
    // The object's own signature: one changed octet at the end of the COSE_Sign1.
    const hex = F.objA.slhCoseHex;
    const flipped = `${hex.slice(0, -2)}${hex.endsWith("00") ? "01" : "00"}`;
    assert.deepEqual(verify(F.cpA, F.optional, { slh: 1, slhCoseHex: flipped }), {
      code: "pq-signature-bad",
      detail: "slh-verify",
    });
  });

  it("refuses an object signed by an SLH-DSA key the policy does not pin as issuer-key-mismatch / slh-kid", () => {
    if (F === null) return;
    assert.deepEqual(verify(F.cpA, F.required, F.objA), { ok: true });
    assert.deepEqual(verify(F.cpA, F.otherKey, F.objA), { code: "issuer-key-mismatch", detail: "slh-kid" });
  });

  it("refuses checkpoint A's object presented with checkpoint B, which has the same payload, as slh-pair-digest", () => {
    if (F === null) return;
    const payloadA = decodeCoseSign1(hexToBytes(F.cpA.checkpoint.coseHex)).payload;
    const payloadB = decodeCoseSign1(hexToBytes(F.cpB.checkpoint.coseHex)).payload;
    assert.equal(Buffer.from(payloadA).equals(Buffer.from(payloadB)), true, "one payload");
    assert.notEqual(F.cpA.checkpoint.coseHex, F.cpB.checkpoint.coseHex, "different classic octets");
    assert.deepEqual(verify(F.cpB, F.required, F.objB), { ok: true });
    assert.deepEqual(verify(F.cpB, F.required, F.objA), { code: "pq-suite-mismatch", detail: "slh-pair-digest" });
    assert.deepEqual(verify(F.cpA, F.optional, F.objB), { code: "pq-suite-mismatch", detail: "slh-pair-digest" });
  });

  it("decides the pair first: with pqCoseHex stripped, a valid object, a refused object and no object are each pq-absent", () => {
    if (F === null) return;
    const stripped = { hybrid: 1, checkpoint: F.cpA.checkpoint };
    const absent = { code: "pq-signature-missing", detail: "pq-absent" };
    assert.deepEqual(verify(F.cpA, F.required, F.objA), { ok: true });
    assert.deepEqual(verify(stripped, F.required, F.objA), absent);
    assert.deepEqual(verify(stripped, F.optional, F.objA), absent);
    assert.deepEqual(verify(stripped, F.required), absent);
    assert.deepEqual(verify(stripped, F.optional, { slh: 2, slhCoseHex: F.objA.slhCoseHex }), absent);
  });

  it("keeps a checkpoint the hybrid steps refuse refused when a valid object is presented beside it", () => {
    if (F === null) return;
    assert.deepEqual(verify(F.cpA, F.required, F.objA), { ok: true });
    const changedClaims = {
      ...F.cpA,
      checkpoint: { ...F.cpA.checkpoint, claims: { ...F.cpA.checkpoint.claims, endMs: F.claims.endMs + 1 } },
    };
    assert.deepEqual(verify(changedClaims, F.required, F.objA), { code: "pq-suite-mismatch", detail: "claims" });
    assert.deepEqual(verify({ ...F.cpA, pqCoseHex: F.cpB.pqCoseHex }, F.required, F.objA), {
      code: "pq-suite-mismatch",
      detail: "pair-digest",
    });
    assert.deepEqual(verify(F.cpUnpinned, F.optional, F.objA), { code: "issuer-key-mismatch", detail: "kid" });
  });

  it("under a policy without checkpointSlh, never reads the third argument and keeps every 0.24.0 result", () => {
    if (F === null) return;
    const counts = { getter: 0, traps: 0 };
    const withGetters = {
      get slh() {
        counts.getter += 1;
        return 1;
      },
      get slhCoseHex() {
        counts.getter += 1;
        return F.objA.slhCoseHex;
      },
    };
    const thirds: unknown[] = [
      undefined,
      F.objA,
      F.objB,
      { slh: 2, slhCoseHex: F.objA.slhCoseHex },
      { slh: 1, slhCoseHex: "" },
      null,
      "slh",
      0,
      withGetters,
      countingProxy({ ...F.objA }, counts),
    ];
    // Each expected result was measured with the two-argument call on the
    // build before the third argument existed.
    const cases: Array<[string, unknown, View]> = [
      ["accepted", F.cpA, { ok: true }],
      ["pqCoseHex stripped", { hybrid: 1, checkpoint: F.cpA.checkpoint }, { code: "pq-signature-missing", detail: "pq-absent" }],
      ["another checkpoint's PQ half", { ...F.cpA, pqCoseHex: F.cpB.pqCoseHex }, { code: "pq-suite-mismatch", detail: "pair-digest" }],
      [
        "claims changed",
        { ...F.cpA, checkpoint: { ...F.cpA.checkpoint, claims: { ...F.cpA.checkpoint.claims, endMs: F.claims.endMs + 1 } } },
        { code: "pq-suite-mismatch", detail: "claims" },
      ],
      ["classic checkpoint alone", F.cpA.checkpoint, { code: "pq-signature-missing", detail: "legacy-object" }],
      ["wrapper member slhCoseHex", { ...F.cpA, slhCoseHex: F.objA.slhCoseHex }, { code: "pq-suite-mismatch", detail: "wrapper-members" }],
      ["wrapper version 2", { ...F.cpA, hybrid: 2 }, { code: "pq-suite-mismatch", detail: "wrapper-version" }],
      ["not an object", "checkpoint", { code: "pq-suite-mismatch", detail: "wrapper-type" }],
      ["unpinned pair", F.cpUnpinned, { code: "issuer-key-mismatch", detail: "kid" }],
    ];
    for (const [label, evidence, expected] of cases) {
      assert.deepEqual(verify(evidence, F.plain), expected, `${label}: two arguments`);
      for (const [i, third] of thirds.entries()) {
        assert.deepEqual(verify(evidence, F.plain, third), expected, `${label}: third argument ${i}`);
      }
    }
    assert.equal(counts.getter, 0, "no getter of the third argument is called");
    assert.equal(counts.traps, 0, "no trap of the third argument runs");
    // Without checkpointSlh no SLH-specific processing occurs: the classic
    // hex is read as often as without the third argument.
    const coseHexReads = (third: [] | [unknown]): number => {
      let reads = 0;
      const nested = new Proxy(F.cpA.checkpoint, {
        get(t, p, r) {
          if (p === "coseHex") reads += 1;
          return Reflect.get(t, p, r);
        },
        getOwnPropertyDescriptor(t, p) {
          if (p === "coseHex") reads += 1;
          return Reflect.getOwnPropertyDescriptor(t, p);
        },
      });
      assert.deepEqual(verify({ ...F.cpA, checkpoint: nested }, F.plain, ...third), { ok: true });
      return reads;
    };
    assert.equal(coseHexReads([]), 1);
    assert.equal(coseHexReads([F.objA]), 1);
    assert.equal(coseHexReads([{ slh: 2 }]), 1);
  });

  it("reads a presented object once, as own data, under a policy with checkpointSlh", () => {
    if (F === null) return;
    const reads = new Map<PropertyKey, number>();
    const proxied = new Proxy(
      { ...F.objA },
      {
        getOwnPropertyDescriptor(t, p) {
          reads.set(p, (reads.get(p) ?? 0) + 1);
          return Reflect.getOwnPropertyDescriptor(t, p);
        },
        get(t, p, r) {
          reads.set(`get:${String(p)}`, (reads.get(`get:${String(p)}`) ?? 0) + 1);
          return Reflect.get(t, p, r);
        },
      },
    );
    assert.deepEqual(verify(F.cpA, F.optional, proxied), { ok: true });
    assert.deepEqual(Object.fromEntries(reads), { slh: 1, slhCoseHex: 1 });
    let getterCalls = 0;
    const withGetter = {
      slh: 1,
      get slhCoseHex() {
        getterCalls += 1;
        return F.objA.slhCoseHex;
      },
    };
    assert.deepEqual(verify(F.cpA, F.optional, withGetter), { code: "pq-suite-mismatch", detail: "slh-members" });
    assert.equal(getterCalls, 0);
  });

  it("binds the object to the classic octets the hybrid steps verified, not to a later read of coseHex", () => {
    if (F === null) return;
    /** A checkpoint whose claims getter, read by the claims check, replaces coseHex with checkpoint B's octets. */
    const swapping = (): HybridCheckpoint => {
      const nested: Record<string, unknown> = { ...F.cpA.checkpoint };
      delete nested.claims;
      Object.defineProperty(nested, "claims", {
        enumerable: true,
        configurable: true,
        get() {
          nested.coseHex = F.cpB.checkpoint.coseHex;
          return F.cpA.checkpoint.claims;
        },
      });
      return { ...F.cpA, checkpoint: nested as unknown as HybridCheckpoint["checkpoint"] };
    };
    assert.deepEqual(verify(swapping(), F.plain), { ok: true }, "the hybrid steps accept checkpoint A");
    assert.deepEqual(verify(swapping(), F.required, F.objA), { ok: true });
    assert.deepEqual(verify(swapping(), F.required, F.objB), { code: "pq-suite-mismatch", detail: "slh-pair-digest" });
  });
});

/**
 * Checkpoint A whose nested `coseHex` answers checkpoint A's octets on its
 * first read and checkpoint B's octets on every later read, through the
 * `getOwnPropertyDescriptor` and the `get` trap alike. Both checkpoints are
 * pinned and have one payload, so only the binding tells them apart.
 */
function lyingCoseHex(): { evidence: HybridCheckpoint; reads: () => number } {
  let reads = 0;
  const answer = (): string => {
    reads += 1;
    return reads === 1 ? F!.cpA.checkpoint.coseHex : F!.cpB.checkpoint.coseHex;
  };
  const nested = new Proxy(
    { ...F!.cpA.checkpoint },
    {
      get(t, p, r) {
        return p === "coseHex" ? answer() : Reflect.get(t, p, r);
      },
      getOwnPropertyDescriptor(t, p) {
        const desc = Reflect.getOwnPropertyDescriptor(t, p);
        return p === "coseHex" && desc !== undefined ? { ...desc, value: answer() } : desc;
      },
    },
  );
  return { evidence: { ...F!.cpA, checkpoint: nested }, reads: () => reads };
}

describe("verifyHybridCheckpoint: the SLH-DSA object is bound to the classic octets the hybrid verifier returns", () => {
  it("accepts checkpoint A's object when coseHex answers A to the hybrid steps and B to any later read, reading coseHex once", () => {
    if (F === null) return;
    const lying = lyingCoseHex();
    assert.deepEqual(verify(lying.evidence, F.required, F.objA), { ok: true });
    assert.equal(lying.reads(), 1, "coseHex is read once");
  });

  it("refuses checkpoint B's object as slh-pair-digest when coseHex answers A to the hybrid steps and B to any later read", () => {
    if (F === null) return;
    for (const [label, policy] of [
      ["required", F.required],
      ["optional", F.optional],
    ] as const) {
      const lying = lyingCoseHex();
      assert.deepEqual(verify(lying.evidence, policy, F.objB), { code: "pq-suite-mismatch", detail: "slh-pair-digest" }, label);
      assert.equal(lying.reads(), 1, `${label}: coseHex is read once`);
    }
  });

  it("under a policy without checkpointSlh, reads the same coseHex once and accepts it, with or without an object", () => {
    if (F === null) return;
    for (const [label, third] of [
      ["two arguments", []],
      ["checkpoint A's object", [F.objA]],
      ["checkpoint B's object", [F.objB]],
    ] as const) {
      const lying = lyingCoseHex();
      assert.deepEqual(verify(lying.evidence, F.plain, ...(third as [] | [unknown])), { ok: true }, label);
      assert.equal(lying.reads(), 1, `${label}: no read beyond the hybrid steps' own`);
    }
  });
});

describe("signCheckpointSlh", () => {
  it("signs the classic payload, bound to SHA-384 of the exact classic COSE bytes, and the object verifies", () => {
    if (F === null) return;
    const { object } = signedByApi();
    assert.deepEqual(Object.keys(object), ["slh", "slhCoseHex"]);
    assert.equal(object.slh, 1);
    assert.match(object.slhCoseHex, /^[0-9a-f]+$/);
    const classic = hexToBytes(F.cpA.checkpoint.coseHex);
    // An independent decoder: the signature is longer than the package's string bound.
    const sign1 = decodeCborX(hexToBytes(object.slhCoseHex)) as unknown[];
    assert.equal(sign1.length, 4);
    const [protectedHeader, unprotected, payload, signature] = sign1 as [Uint8Array, unknown, Uint8Array, Uint8Array];
    assert.deepEqual(unprotected, {});
    assert.equal(Buffer.from(payload).equals(Buffer.from(decodeCoseSign1(classic).payload)), true);
    assert.equal(signature.length, SIG_LEN);
    const header = decodeCborX(protectedHeader) as Record<string, unknown>;
    assert.deepEqual(Object.keys(header).sort(), ["1", "3", "4", SLH_PAIR].sort());
    assert.equal(header[1], ALG_SHA2);
    assert.equal(header[3], CTY_CHECKPOINT);
    const pair = header[SLH_PAIR] as unknown[];
    assert.deepEqual(pair.slice(0, 2), [1, [-19, ALG_SHA2]]);
    assert.deepEqual(Uint8Array.from(pair[2] as Uint8Array), sha384(classic));
    assert.notDeepEqual(Uint8Array.from(pair[2] as Uint8Array), sha384(hexToBytes(F.cpA.pqCoseHex)));
    assert.deepEqual(verify(F.cpA, F.required, object), { ok: true });
    assert.deepEqual(verify(F.cpA, F.optional, object), { ok: true });
    assert.deepEqual(verify(F.cpB, F.required, object), { code: "pq-suite-mismatch", detail: "slh-pair-digest" });
  });

  it("leaves coseHex, pqCoseHex and checkpointHash of the hybrid checkpoint unchanged", () => {
    if (F === null) return;
    const { input, before, hashBefore } = signedByApi();
    assert.deepEqual(Reflect.ownKeys(input), ["hybrid", "checkpoint", "pqCoseHex"]);
    assert.equal(input.checkpoint.coseHex, F.cpA.checkpoint.coseHex);
    assert.equal(input.pqCoseHex, F.cpA.pqCoseHex);
    assert.equal(checkpointHash(input.checkpoint), hashBefore);
    assert.equal(JSON.stringify(input), before);
    assert.deepEqual(verify(input, F.plain), { ok: true });
  });

  it("throws slh-signer-failed for a signer that returns 29,791 octets, and accepts the honest signer's object", () => {
    if (F === null) return;
    const short: SlhSigner = { alg: ALG_SHA2, publicKeyPem: F.slh.publicKeyPem, sign: () => new Uint8Array(SIG_LEN - 1) };
    assert.equal(thrown(() => signObject(F.cpA, short)), "slh-signer-failed");
    const unsigned: SlhSigner = { alg: ALG_SHA2, publicKeyPem: F.slh.publicKeyPem, sign: () => new Uint8Array(SIG_LEN) };
    assert.equal(thrown(() => signObject(F.cpA, unsigned)), "slh-signer-failed");
    assert.deepEqual(verify(F.cpA, F.required, signedByApi().object), { ok: true });
  });

  it("refuses a wrapper the hybrid verifier refuses, with the verifier's detail, and never calls the signer", () => {
    if (F === null) return;
    let calls = 0;
    const counting: SlhSigner = {
      alg: ALG_SHA2,
      publicKeyPem: F.slh.publicKeyPem,
      sign: (bytes) => {
        calls += 1;
        return F.slhSigner.sign(bytes);
      },
    };
    const accessor: Record<string, unknown> = { ...F.cpA.checkpoint };
    delete accessor.coseHex;
    Object.defineProperty(accessor, "coseHex", { enumerable: true, get: () => F.cpA.checkpoint.coseHex });
    const cases: Array<[string, unknown, string]> = [
      ["not an object", "checkpoint", "wrapper-type"],
      ["extra wrapper member", { ...F.cpA, slhCoseHex: F.objA.slhCoseHex }, "wrapper-members"],
      ["wrapper version 2", { ...F.cpA, hybrid: 2 }, "wrapper-version"],
      ["classic checkpoint alone", F.cpA.checkpoint, "legacy-object"],
      ["pqCoseHex stripped", { hybrid: 1, checkpoint: F.cpA.checkpoint }, "pq-absent"],
      ["coseHex empty", { ...F.cpA, checkpoint: { ...F.cpA.checkpoint, coseHex: "" } }, "classic-hex-absent"],
      ["coseHex behind a getter", { ...F.cpA, checkpoint: accessor }, "classic-hex-absent"],
      [
        "coseHex upper case",
        { ...F.cpA, checkpoint: { ...F.cpA.checkpoint, coseHex: F.cpA.checkpoint.coseHex.toUpperCase() } },
        "hex-not-lowercase",
      ],
    ];
    for (const [label, input, detail] of cases) {
      const verified = verify(input, F.plain);
      assert.equal("detail" in verified ? verified.detail : "ok", detail, `${label}: the verifier's detail`);
      assert.equal(thrown(() => signObject(input as HybridCheckpoint, counting)), detail, label);
    }
    assert.equal(calls, 0);
  });
});
