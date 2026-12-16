/**
 * The separate SLH-DSA checkpoint object and its signatures: the object
 * checks S1 to S9 in their order, the `cedulon-slh-pair` binding to SHA-384
 * of the exact classic COSE_Sign1, algorithms -65537 and -65538, pure SLH-DSA
 * with the empty context, `pemSlhSigner` and `signSlhCoseSign1`.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as cose from "@cedulon/cose";
import {
  CTY_CHECKPOINT,
  CTY_RECEIPT,
  HybridPolicy,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  encodeCbor,
  encodeCoseSign1,
  isCborMap,
  mapGet,
  pemPqSigner,
  sigStructure,
  signCoseSign1,
  signPqCoseSign1,
  type CborVal,
  type HybridPolicyConfig,
  type HybridVerifyResult,
} from "@cedulon/cose";
import * as policyModule from "../packages/cose/dist/pq-policy.js";
import { kidFromDer } from "../packages/cose/dist/pq-spki.js";
import { ed25519Pair, goPins, mlDsa87Pair, pemOf, requirePositiveRuntime } from "./pq-fixtures.ts";

const here = dirname(fileURLToPath(import.meta.url));

const ALG_SHA2 = -65537;
const ALG_SHAKE = -65538;
const SLH_PAIR = "cedulon-slh-pair";
const SIG_LEN = 29792;

type Api = {
  verifyCheckpointSlh(classicCoseBytes: Uint8Array, slh: unknown, policy: HybridPolicy): HybridVerifyResult;
  signSlhCoseSign1(classicCoseBytes: Uint8Array, signer: unknown, expectedContentType: string): Uint8Array;
  pemSlhSigner(privateKeyPem: string, publicKeyPem: string): { alg: number; publicKeyPem: string; sign(b: Uint8Array): Uint8Array };
  COSE_ALG_SLH_DSA_SHA2_256S: number;
  COSE_ALG_SLH_DSA_SHAKE_256S: number;
};

/** The new names, read from the package namespace so a build without them fails by assertion. */
const api = cose as unknown as Partial<Api>;

function verifySlh(classic: Uint8Array, slh: unknown, policy: HybridPolicy): HybridVerifyResult {
  assert.equal(typeof api.verifyCheckpointSlh, "function", "verifyCheckpointSlh is exported");
  return api.verifyCheckpointSlh!(classic, slh, policy);
}

function view(result: HybridVerifyResult): { ok: true } | { code: string; detail: string } {
  return result.ok ? { ok: true } : { code: result.code, detail: result.detail };
}

function throws(fn: () => unknown): string {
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

function slhKeys(kind: "slh-dsa-sha2-256s" | "slh-dsa-shake-256s") {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const { publicKey, privateKey } = generate(kind);
  const der = publicKey.export({ type: "spki", format: "der" });
  return {
    publicKey,
    privateKey,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    kid: Uint8Array.from(kidFromDer(der)),
  };
}

const RUNTIME = requirePositiveRuntime();
// On a runtime without ML-DSA-87 and SLH-DSA (Node 22) no key is made here and every test returns first.
type SlhKeys = ReturnType<typeof slhKeys>;
const NO_KEYS = undefined as unknown as SlhKeys;
const SHA2 = RUNTIME ? slhKeys("slh-dsa-sha2-256s") : NO_KEYS;
const SHAKE = RUNTIME ? slhKeys("slh-dsa-shake-256s") : NO_KEYS;
const UNPINNED = RUNTIME ? slhKeys("slh-dsa-sha2-256s") : NO_KEYS;

const PAYLOAD = Uint8Array.from(encodeCbor(cborMap([["epoch", 1], ["root", new Uint8Array(32).fill(5)]])));
const ED = ed25519Pair();
const CLASSIC = Uint8Array.from(signCoseSign1(PAYLOAD, ED.privateKeyPem, CTY_CHECKPOINT));
/** The same payload under another Ed25519 key: other classic octets, one payload. */
const CLASSIC_OTHER = Uint8Array.from(signCoseSign1(PAYLOAD, ed25519Pair().privateKeyPem, CTY_CHECKPOINT));
const ML = RUNTIME ? mlDsa87Pair() : { publicKeyPem: "", privateKeyPem: "" };
const PQ_HALF = RUNTIME ? Uint8Array.from(signPqCoseSign1(CLASSIC, pemPqSigner(ML.privateKeyPem, ML.publicKeyPem), CTY_CHECKPOINT)) : new Uint8Array(0);

function config(checkpointSlh?: unknown): HybridPolicyConfig {
  const pins = goPins();
  const pin = { ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem };
  const base = { mode: "hybrid", issuerId: "issuer-a", receiptPairs: [pin], checkpointPairs: [pin] } as Record<string, unknown>;
  if (checkpointSlh !== undefined) base.checkpointSlh = checkpointSlh;
  return base as HybridPolicyConfig;
}

function policyOf(checkpointSlh?: unknown): HybridPolicy {
  const created = createHybridPolicy(config(checkpointSlh));
  assert.ok(created.ok, JSON.stringify(created));
  return created.policy;
}

const NO_POLICY = undefined as unknown as HybridPolicy;
const SLH_PINS = RUNTIME ? [{ slhDsaSpki: SHA2.publicKeyPem }, { slhDsaSpki: SHAKE.publicKeyPem }] : [];
const REQUIRED = RUNTIME ? policyOf({ pins: SLH_PINS, required: true }) : NO_POLICY;
const OPTIONAL = RUNTIME ? policyOf({ pins: SLH_PINS }) : NO_POLICY;
const PLAIN = RUNTIME ? policyOf() : NO_POLICY;

type Layout = {
  alg?: number;
  contentType?: string;
  kid?: Uint8Array;
  pair?: CborVal | null;
  digest?: Uint8Array;
  extra?: [CborVal, CborVal][];
  payload?: Uint8Array;
  signWith?: KeyObject;
  context?: Buffer;
  signature?: Uint8Array;
};

/** The protected header of section 2, laid out by the test itself, not by the signer under test. */
function slhHeader(layout: Layout = {}): Uint8Array {
  const alg = layout.alg ?? ALG_SHA2;
  const entries: [CborVal, CborVal][] = [
    [1, alg],
    [3, layout.contentType ?? CTY_CHECKPOINT],
    [4, layout.kid ?? SHA2.kid],
  ];
  if (layout.pair !== null) {
    entries.push([SLH_PAIR, layout.pair ?? [1, [-19, alg], layout.digest ?? sha384(CLASSIC)]]);
  }
  entries.push(...(layout.extra ?? []));
  return Uint8Array.from(encodeCbor(cborMap(entries)));
}

function slhCose(layout: Layout = {}): Uint8Array {
  const protectedHeader = slhHeader(layout);
  const payload = layout.payload ?? PAYLOAD;
  let signature = layout.signature ?? new Uint8Array(SIG_LEN);
  if (layout.signWith !== undefined) {
    const tbs = Buffer.from(sigStructure(protectedHeader, payload));
    const key = layout.context === undefined ? layout.signWith : { key: layout.signWith, context: layout.context };
    signature = Uint8Array.from(sign(null, tbs, key as KeyObject));
  }
  return Uint8Array.from(encodeCoseSign1({ protectedHeader, unprotected: {}, payload, signature }));
}

function objectOf(bytes: Uint8Array): { slh: 1; slhCoseHex: string } {
  return { slh: 1, slhCoseHex: Buffer.from(bytes).toString("hex") };
}

/** Signed once for the whole file: SLH-DSA signing takes most of a second. */
const VALID_SHA2 = RUNTIME ? objectOf(slhCose({ signWith: SHA2.privateKey })) : objectOf(new Uint8Array(0));
const CONTEXT_X = RUNTIME ? objectOf(slhCose({ signWith: SHA2.privateKey, context: Buffer.from("x") })) : objectOf(new Uint8Array(0));

function refused(object: unknown, code: string, detail: string, label: string, classic = CLASSIC): void {
  assert.deepEqual(view(verifySlh(classic, object, REQUIRED)), { code, detail }, label);
}

describe("SLH-DSA checkpoint exports", () => {
  it("exports verifyCheckpointSlh, signSlhCoseSign1, pemSlhSigner and the two algorithm values", () => {
    if (!RUNTIME) return;
    assert.equal(typeof api.verifyCheckpointSlh, "function");
    assert.equal(typeof api.signSlhCoseSign1, "function");
    assert.equal(typeof api.pemSlhSigner, "function");
    assert.equal(api.COSE_ALG_SLH_DSA_SHA2_256S, -65537);
    assert.equal(api.COSE_ALG_SLH_DSA_SHAKE_256S, -65538);
  });
});

describe("verifyCheckpointSlh: the policy decides whether the object is read", () => {
  it("does not read the object under a policy without checkpointSlh", () => {
    if (!RUNTIME) return;
    let calls = 0;
    const object = {};
    for (const name of ["slh", "slhCoseHex"]) {
      Object.defineProperty(object, name, {
        enumerable: true,
        get() {
          calls += 1;
          return 1;
        },
      });
    }
    assert.deepEqual(view(verifySlh(CLASSIC, object, PLAIN)), { ok: true });
    assert.deepEqual(view(verifySlh(CLASSIC, "not an object", PLAIN)), { ok: true });
    assert.equal(calls, 0);
  });

  it("refuses an absent object as slh-absent when required, and accepts it when not", () => {
    if (!RUNTIME) return;
    assert.deepEqual(view(verifySlh(CLASSIC, undefined, REQUIRED)), { code: "pq-signature-missing", detail: "slh-absent" });
    assert.deepEqual(view(verifySlh(CLASSIC, undefined, OPTIONAL)), { ok: true });
  });

  it("refuses a present object that fails even when the signature is not required", () => {
    if (!RUNTIME) return;
    assert.deepEqual(view(verifySlh(CLASSIC, { slh: 2, slhCoseHex: "00" }, OPTIONAL)), {
      code: "pq-suite-mismatch",
      detail: "slh-version",
    });
  });

  it("refuses a policy that createHybridPolicy did not build", () => {
    if (!RUNTIME) return;
    const forged = Object.create(HybridPolicy.prototype) as HybridPolicy;
    assert.deepEqual(view(verifySlh(CLASSIC, VALID_SHA2, forged)), { code: "hybrid-policy-invalid", detail: "policy" });
  });
});

describe("verifyCheckpointSlh: valid objects", () => {
  it("accepts an SLH-DSA-SHA2-256s object laid out and signed independently of the signer under test", () => {
    if (!RUNTIME) return;
    assert.deepEqual(view(verifySlh(CLASSIC, VALID_SHA2, REQUIRED)), { ok: true });
    assert.deepEqual(view(verifySlh(CLASSIC, VALID_SHA2, OPTIONAL)), { ok: true });
  });

  it("reads each member of the object once, as own data, and calls no getter", () => {
    if (!RUNTIME) return;
    const log: string[] = [];
    const proxy = new Proxy(
      { ...VALID_SHA2 },
      {
        get(t, k, r) {
          log.push(`get ${String(k)}`);
          return Reflect.get(t, k, r);
        },
        getOwnPropertyDescriptor(t, k) {
          log.push(`gopd ${String(k)}`);
          return Reflect.getOwnPropertyDescriptor(t, k);
        },
        ownKeys(t) {
          log.push("ownKeys");
          return Reflect.ownKeys(t);
        },
      },
    );
    assert.deepEqual(view(verifySlh(CLASSIC, proxy, REQUIRED)), { ok: true });
    assert.deepEqual(log, ["ownKeys", "gopd slh", "gopd slhCoseHex"]);
  });
});

describe("verifyCheckpointSlh: the refusals of the object, in order", () => {
  it("S1: refuses a value that is not an object, an extra member, a symbol key, an inherited member or a missing slh as slh-members", () => {
    if (!RUNTIME) return;
    const hidden = { slh: 1 } as Record<string, unknown>;
    Object.defineProperty(hidden, "slhCoseHex", { value: VALID_SHA2.slhCoseHex, enumerable: false });
    for (const [label, value] of [
      ["null", null],
      ["string", VALID_SHA2.slhCoseHex],
      ["array", [1, VALID_SHA2.slhCoseHex]],
      ["empty", {}],
      ["no slh", { slhCoseHex: VALID_SHA2.slhCoseHex }],
      ["extra member", { ...VALID_SHA2, kid: "00" }],
      ["a carried policy", { ...VALID_SHA2, policy: REQUIRED }],
      ["symbol key", { ...VALID_SHA2, [Symbol("slh")]: 1 }],
      ["non-enumerable member", hidden],
      ["inherited slhCoseHex", Object.assign(Object.create({ slhCoseHex: VALID_SHA2.slhCoseHex }), { slh: 1 })],
    ] as const) {
      refused(value, "pq-suite-mismatch", "slh-members", label);
    }
  });

  it("S1: refuses an accessor as slh-members without calling it", () => {
    if (!RUNTIME) return;
    const object = { slh: 1 } as Record<string, unknown>;
    let calls = 0;
    Object.defineProperty(object, "slhCoseHex", {
      enumerable: true,
      get() {
        calls += 1;
        return VALID_SHA2.slhCoseHex;
      },
    });
    refused(object, "pq-suite-mismatch", "slh-members", "accessor");
    assert.equal(calls, 0);
  });

  it("S1: refuses an slh other than the number 1 as slh-version", () => {
    if (!RUNTIME) return;
    for (const value of [2, "1", 0, null]) {
      refused({ slh: value, slhCoseHex: VALID_SHA2.slhCoseHex }, "pq-suite-mismatch", "slh-version", String(value));
    }
  });

  it("S1: refuses an absent, undefined or empty slhCoseHex as slh-absent, and a non-string as slh-hex-type", () => {
    if (!RUNTIME) return;
    refused({ slh: 1 }, "pq-signature-missing", "slh-absent", "absent");
    refused({ slh: 1, slhCoseHex: undefined }, "pq-signature-missing", "slh-absent", "undefined");
    refused({ slh: 1, slhCoseHex: "" }, "pq-signature-missing", "slh-absent", "empty");
    refused({ slh: 1, slhCoseHex: 7 }, "pq-signature-bad", "slh-hex-type", "number");
    refused({ slh: 1, slhCoseHex: Buffer.from("00", "hex") }, "pq-signature-bad", "slh-hex-type", "bytes");
  });

  it("S2: refuses slhCoseHex over 131072 code units as slh-hex-too-long before any scan", () => {
    if (!RUNTIME) return;
    refused({ slh: 1, slhCoseHex: "Z".repeat(131073) }, "pq-signature-bad", "slh-hex-too-long", "131073 non-hex units");
    refused({ slh: 1, slhCoseHex: "0".repeat(131074) }, "pq-signature-bad", "slh-hex-too-long", "131074 hex units");
  });

  it("S3: refuses odd, uppercase and non-hex text", () => {
    if (!RUNTIME) return;
    refused({ slh: 1, slhCoseHex: "a0a" }, "pq-signature-bad", "slh-hex-odd", "odd");
    refused({ slh: 1, slhCoseHex: VALID_SHA2.slhCoseHex.toUpperCase() }, "pq-signature-bad", "slh-hex-not-lowercase", "uppercase");
    refused({ slh: 1, slhCoseHex: "zz" }, "pq-signature-bad", "slh-hex-not-hex", "non-hex");
  });

  it("S3: refuses any text that lowercasing changes as slh-hex-not-lowercase before the hex scan, not only an uppercase hex digit", () => {
    if (!RUNTIME) return;
    refused({ slh: 1, slhCoseHex: "G0" }, "pq-signature-bad", "slh-hex-not-lowercase", "uppercase non-hex letter");
    refused({ slh: 1, slhCoseHex: "\u00c40" }, "pq-signature-bad", "slh-hex-not-lowercase", "uppercase non-ASCII letter");
    refused({ slh: 1, slhCoseHex: "g0" }, "pq-signature-bad", "slh-hex-not-hex", "lowercase non-hex letter");
  });

  it("S4: refuses what the COSE decoder refuses, with slh- before the decoder's detail", () => {
    if (!RUNTIME) return;
    refused({ slh: 1, slhCoseHex: `d2${VALID_SHA2.slhCoseHex}` }, "pq-signature-bad", "slh-cbor-unsupported", "tagged");
    refused({ slh: 1, slhCoseHex: `${VALID_SHA2.slhCoseHex}00` }, "pq-signature-bad", "slh-cbor-trailing", "trailing octet");
    const stuffed = Buffer.from(
      encodeCbor([slhHeader(), cborMap([[4, SHA2.kid]]), PAYLOAD, new Uint8Array(SIG_LEN)]),
    ).toString("hex");
    refused({ slh: 1, slhCoseHex: stuffed }, "pq-signature-bad", "slh-cose-sign1-unprotected", "unprotected kid");
    const noKid = encodeCbor(cborMap([[1, ALG_SHA2], [3, CTY_CHECKPOINT], [SLH_PAIR, [1, [-19, ALG_SHA2], sha384(CLASSIC)]]]));
    const bytes = encodeCoseSign1({ protectedHeader: noKid, unprotected: {}, payload: PAYLOAD, signature: new Uint8Array(SIG_LEN) });
    refused(objectOf(bytes), "pq-signature-bad", "slh-cose-protected-header", "no kid");
  });

  it("S4: refuses a protected header that is not a map as slh-cose-protected-header, and a COSE value that is not an array as slh-cbor-not-array", () => {
    if (!RUNTIME) return;
    for (const [header, label] of [
      [encodeCbor([1, ALG_SHA2]), "array header"],
      [encodeCbor(7), "integer header"],
      [encodeCbor("x"), "text header"],
    ] as const) {
      const bytes = encodeCoseSign1({ protectedHeader: header, unprotected: {}, payload: PAYLOAD, signature: new Uint8Array(SIG_LEN) });
      refused(objectOf(bytes), "pq-signature-bad", "slh-cose-protected-header", label);
    }
    refused(objectOf(encodeCbor(cborMap([[1, slhHeader()]]))), "pq-signature-bad", "slh-cbor-not-array", "a map, not an array");
  });

  it("S5: refuses another protected label, including cedulon-pair, as slh-protected-label", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ extra: [[5, new Uint8Array(12)]] })), "pq-suite-mismatch", "slh-protected-label", "label 5");
    refused(objectOf(slhCose({ extra: [["cedulon-pair", 1]] })), "pq-suite-mismatch", "slh-protected-label", "cedulon-pair");
  });

  it("S5: refuses a header without cedulon-slh-pair as slh-pair-missing", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ pair: null })), "pq-suite-mismatch", "slh-pair-missing", "no binding");
  });

  it("S5: refuses an alg other than -65537 and -65538 as slh-alg", () => {
    if (!RUNTIME) return;
    for (const alg of [-50, -19, -65539, -65536]) {
      refused(objectOf(slhCose({ alg })), "pq-suite-mismatch", "slh-alg", String(alg));
    }
  });

  it("S5: refuses another content type as slh-content-type", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ contentType: CTY_RECEIPT })), "pq-suite-mismatch", "slh-content-type", "receipt");
  });

  it("S5: refuses a payload that is not the classic payload as slh-payload", () => {
    if (!RUNTIME) return;
    const other = Uint8Array.from(encodeCbor(cborMap([["epoch", 2]])));
    refused(objectOf(slhCose({ payload: other })), "pq-suite-mismatch", "slh-payload", "other payload");
  });

  it("S5: refuses a binding of another shape as slh-pair-value, including a SHA-256 digest and a mixed alg", () => {
    if (!RUNTIME) return;
    for (const [label, pair] of [
      ["version 2", [2, [-19, ALG_SHA2], sha384(CLASSIC)]],
      ["two items", [1, [-19, ALG_SHA2]]],
      ["ML-DSA-87 pair alg", [1, [-19, -50], sha384(CLASSIC)]],
      ["mixed alg", [1, [-19, ALG_SHAKE], sha384(CLASSIC)]],
      ["classic alg", [1, [-8, ALG_SHA2], sha384(CLASSIC)]],
      ["SHA-256 digest", [1, [-19, ALG_SHA2], Uint8Array.from(createHash("sha256").update(CLASSIC).digest())]],
      ["digest as text", [1, [-19, ALG_SHA2], Buffer.from(sha384(CLASSIC)).toString("hex")]],
    ] as const) {
      refused(objectOf(slhCose({ pair: pair as unknown as CborVal })), "pq-suite-mismatch", "slh-pair-value", label);
    }
  });

  it("S5: refuses an object bound to other classic octets with the same payload as slh-pair-digest", () => {
    if (!RUNTIME) return;
    refused(VALID_SHA2, "pq-suite-mismatch", "slh-pair-digest", "another classic signature", CLASSIC_OTHER);
  });

  it("S5: refuses a digest of the PQ half, of the wrapper or of the payload as slh-pair-digest", () => {
    if (!RUNTIME) return;
    const wrapper = Buffer.from(
      JSON.stringify({
        hybrid: 1,
        checkpoint: { coseHex: Buffer.from(CLASSIC).toString("hex") },
        pqCoseHex: Buffer.from(PQ_HALF).toString("hex"),
      }),
    );
    for (const [label, bytes] of [
      ["PQ half", PQ_HALF],
      ["wrapper", wrapper],
      ["classic payload", PAYLOAD],
    ] as const) {
      refused(objectOf(slhCose({ digest: sha384(bytes) })), "pq-suite-mismatch", "slh-pair-digest", label);
    }
  });

  it("S6: refuses a kid that names no pinned SLH-DSA key as slh-kid", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ kid: UNPINNED.kid })), "issuer-key-mismatch", "slh-kid", "unpinned kid");
  });

  it("S7: refuses an alg that is not the pinned key's parameter set as slh-key-alg", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ alg: ALG_SHAKE, kid: SHA2.kid })), "pq-suite-mismatch", "slh-key-alg", "SHAKE alg, SHA2 key");
    refused(objectOf(slhCose({ alg: ALG_SHA2, kid: SHAKE.kid })), "pq-suite-mismatch", "slh-key-alg", "SHA2 alg, SHAKE key");
  });

  it("S8: refuses a signature of 29,791 or 29,793 octets as slh-signature-length", () => {
    if (!RUNTIME) return;
    refused(objectOf(slhCose({ signature: new Uint8Array(SIG_LEN - 1) })), "pq-signature-bad", "slh-signature-length", "29791");
    refused(objectOf(slhCose({ signature: new Uint8Array(SIG_LEN + 1) })), "pq-signature-bad", "slh-signature-length", "29793");
  });

  it("S9: refuses a changed signature octet as slh-verify", () => {
    if (!RUNTIME) return;
    const bytes = Buffer.from(VALID_SHA2.slhCoseHex, "hex");
    bytes[bytes.length - 1] ^= 1;
    refused(objectOf(bytes), "pq-signature-bad", "slh-verify", "last octet");
  });

  it("S9: refuses a signature made with the context \"x\" as slh-verify: the context is empty", () => {
    if (!RUNTIME) return;
    refused(CONTEXT_X, "pq-signature-bad", "slh-verify", "context x");
  });

  it("returns at the first failing step", () => {
    if (!RUNTIME) return;
    // S2 before S3, S5 before S6, S6 before S7, S7 before S8, S8 before S9.
    refused({ slh: 1, slhCoseHex: "Z".repeat(131073) }, "pq-signature-bad", "slh-hex-too-long", "long and not hex");
    refused(objectOf(slhCose({ kid: UNPINNED.kid, contentType: CTY_RECEIPT })), "pq-suite-mismatch", "slh-content-type", "S5 then S6");
    refused(objectOf(slhCose({ kid: UNPINNED.kid, alg: ALG_SHAKE })), "issuer-key-mismatch", "slh-kid", "S6 then S7");
    refused(
      objectOf(slhCose({ alg: ALG_SHAKE, signature: new Uint8Array(SIG_LEN - 1) })),
      "pq-suite-mismatch",
      "slh-key-alg",
      "S7 then S8",
    );
    refused(objectOf(slhCose({ signature: new Uint8Array(SIG_LEN + 1) })), "pq-signature-bad", "slh-signature-length", "S8 then S9");
  });

  it("takes the key from the policy only: a signature by an unpinned key is slh-kid, and a carried key is slh-members", () => {
    if (!RUNTIME) return;
    const unpinned = slhCose({ kid: UNPINNED.kid, signWith: UNPINNED.privateKey });
    refused(objectOf(unpinned), "issuer-key-mismatch", "slh-kid", "unpinned signer");
    refused({ ...objectOf(unpinned), slhDsaSpki: UNPINNED.publicKeyPem }, "pq-suite-mismatch", "slh-members", "carried key");
  });
});

describe("the SLH-DSA-SHA2-256s test vector of draft-dogru-cose-slh-dsa-256s-00", () => {
  const vector = JSON.parse(readFileSync(join(here, "fixtures", "cose-slh-dsa-256s-00-vector.json"), "utf8")) as {
    alg: string;
    pub: string;
    tbs: string;
    sig: string;
  };
  const spki = Buffer.concat([Buffer.from("3050300b0609608648016503040318034100", "hex"), Buffer.from(vector.pub, "hex")]);

  function vectorKey(): KeyObject {
    const policy = policyOf({ pins: [{ slhDsaSpki: pemOf(spki, "PUBLIC KEY") }] });
    const role = (policyModule as Record<string, unknown>).pinnedSlhRole as (p: HybridPolicy) => {
      key(kid: Uint8Array): { kind: string; key: KeyObject } | undefined;
    };
    const pinned = role(policy).key(kidFromDer(spki));
    assert.equal(pinned?.kind, "slh-dsa-sha2-256s");
    return pinned!.key;
  }

  async function signatureProblem(key: KeyObject, tbs: Uint8Array, signature: Uint8Array): Promise<string | null> {
    const module = (await import("../packages/cose/dist/slh-cose.js")) as {
      slhSignatureProblem(key: KeyObject, tbs: Uint8Array, signature: Uint8Array): string | null;
    };
    return module.slhSignatureProblem(key, tbs, signature);
  }

  it("has the draft's sizes and algorithm value: a 64-octet key, a 29,792-octet signature, alg -65537 in the signed header", () => {
    if (!RUNTIME) return;
    assert.equal(vector.alg, "SLH-DSA-SHA2-256s");
    assert.equal(Buffer.from(vector.pub, "hex").length, 64);
    assert.equal(Buffer.from(vector.sig, "hex").length, SIG_LEN);
    const tbs = decodeCbor(Buffer.from(vector.tbs, "hex")) as CborVal[];
    assert.equal(tbs[0], "Signature1");
    const header = decodeCbor(tbs[1] as Uint8Array);
    assert.ok(isCborMap(header));
    assert.equal(mapGet(header, 1), api.COSE_ALG_SLH_DSA_SHA2_256S);
    assert.deepEqual(Buffer.from(sigStructure(tbs[1] as Uint8Array, tbs[3] as Uint8Array)), Buffer.from(vector.tbs, "hex"));
  });

  it("verifies with the policy's pinned key and the object verification's signature check", async () => {
    if (!RUNTIME) return;
    const key = vectorKey();
    assert.equal(await signatureProblem(key, Buffer.from(vector.tbs, "hex"), Buffer.from(vector.sig, "hex")), null);
  });

  it("fails with one signature octet or one signed octet changed", async () => {
    if (!RUNTIME) return;
    const key = vectorKey();
    const sig = Buffer.from(vector.sig, "hex");
    sig[sig.length - 1] ^= 1;
    assert.equal(await signatureProblem(key, Buffer.from(vector.tbs, "hex"), sig), "slh-verify");
    const tbs = Buffer.from(vector.tbs, "hex");
    tbs[tbs.length - 1] ^= 1;
    assert.equal(await signatureProblem(key, tbs, Buffer.from(vector.sig, "hex")), "slh-verify");
  });
});

describe("pemSlhSigner", () => {
  function signer(privateKeyPem: string, publicKeyPem: string) {
    assert.equal(typeof api.pemSlhSigner, "function", "pemSlhSigner is exported");
    return api.pemSlhSigner!(privateKeyPem, publicKeyPem);
  }

  it("accepts the PKCS#8 of either parameter set with its own SPKI and names the alg from the key", () => {
    if (!RUNTIME) return;
    const sha2 = signer(SHA2.privateKeyPem, SHA2.publicKeyPem);
    assert.equal(sha2.alg, ALG_SHA2);
    assert.equal(sha2.publicKeyPem, SHA2.publicKeyPem);
    assert.equal(signer(SHAKE.privateKeyPem, SHAKE.publicKeyPem).alg, ALG_SHAKE);
  });

  it("refuses an ML-DSA-87 or Ed25519 private key, an over-long text, or the other set's public key as cose-key-type", () => {
    if (!RUNTIME) return;
    assert.equal(throws(() => signer(ML.privateKeyPem, SHA2.publicKeyPem)), "cose-key-type");
    assert.equal(throws(() => signer(ED.privateKeyPem, SHA2.publicKeyPem)), "cose-key-type");
    assert.equal(throws(() => signer(SHA2.privateKeyPem.replace("-----END", `${"A".repeat(260)}\n-----END`), SHA2.publicKeyPem)), "cose-key-type");
    assert.equal(throws(() => signer(SHA2.privateKeyPem, SHAKE.publicKeyPem)), "cose-key-type");
    assert.equal(throws(() => signer(SHA2.privateKeyPem, ED.publicKeyPem)), "cose-key-type");
  });

  it("refuses a public key of another key of the same set as cose-key-mismatch", () => {
    if (!RUNTIME) return;
    assert.equal(throws(() => signer(SHA2.privateKeyPem, UNPINNED.publicKeyPem)), "cose-key-mismatch");
  });
});

describe("signSlhCoseSign1", () => {
  function signSlh(classic: Uint8Array, slhSigner: unknown, contentType = CTY_CHECKPOINT): Uint8Array {
    assert.equal(typeof api.signSlhCoseSign1, "function", "signSlhCoseSign1 is exported");
    return api.signSlhCoseSign1!(classic, slhSigner, contentType);
  }

  function fake(alg: number, publicKeyPem: string, out: () => unknown) {
    return { alg, publicKeyPem, sign: () => out() };
  }

  it("signs both parameter sets with pemSlhSigner, binds SHA-384 of the classic octets, and verifies", () => {
    if (!RUNTIME) return;
    for (const [keys, alg] of [
      [SHA2, ALG_SHA2],
      [SHAKE, ALG_SHAKE],
    ] as const) {
      const bytes = signSlh(CLASSIC, api.pemSlhSigner!(keys.privateKeyPem, keys.publicKeyPem));
      // The signature is the last 29,792 octets; the rest is the layout of section 2, laid out by the test.
      const signature = bytes.subarray(bytes.length - SIG_LEN);
      const expected = encodeCoseSign1({ protectedHeader: slhHeader({ alg, kid: keys.kid }), unprotected: {}, payload: PAYLOAD, signature });
      assert.deepEqual(Buffer.from(bytes), Buffer.from(expected));
      assert.deepEqual(view(verifySlh(CLASSIC, objectOf(bytes), REQUIRED)), { ok: true });
    }
  });

  it("refuses a signer whose result is 29,791 octets, not bytes, a throw, or a signature that does not verify, as slh-signer-failed", () => {
    if (!RUNTIME) return;
    for (const [label, out] of [
      ["29791 octets", () => new Uint8Array(SIG_LEN - 1)],
      ["text", () => "00".repeat(SIG_LEN)],
      ["throw", () => {
        throw new Error("hsm offline");
      }],
      ["zero signature", () => new Uint8Array(SIG_LEN)],
    ] as const) {
      assert.equal(throws(() => signSlh(CLASSIC, fake(ALG_SHA2, SHA2.publicKeyPem, out))), "slh-signer-failed", label);
    }
  });

  it("refuses an alg other than -65537 and -65538, or a public key of another set than alg names, as cose-key-type", () => {
    if (!RUNTIME) return;
    const zero = () => new Uint8Array(SIG_LEN);
    assert.equal(throws(() => signSlh(CLASSIC, fake(-50, SHA2.publicKeyPem, zero))), "cose-key-type");
    assert.equal(throws(() => signSlh(CLASSIC, fake(ALG_SHAKE, SHA2.publicKeyPem, zero))), "cose-key-type");
    assert.equal(throws(() => signSlh(CLASSIC, fake(ALG_SHA2, ML.publicKeyPem, zero))), "cose-key-type");
  });

  it("refuses a classic half of another content type, or a PQ half given as the classic, as pq-suite-mismatch", () => {
    if (!RUNTIME) return;
    const zero = () => new Uint8Array(SIG_LEN);
    assert.equal(throws(() => signSlh(CLASSIC, fake(ALG_SHA2, SHA2.publicKeyPem, zero), CTY_RECEIPT)), "pq-suite-mismatch");
    if (!RUNTIME) return;
    assert.equal(throws(() => signSlh(PQ_HALF, fake(ALG_SHA2, SHA2.publicKeyPem, zero))), "pq-suite-mismatch");
  });

  it("does not call the signer for a classic half it refuses", () => {
    if (!RUNTIME) return;
    let calls = 0;
    const counting = fake(ALG_SHA2, SHA2.publicKeyPem, () => {
      calls += 1;
      return new Uint8Array(SIG_LEN);
    });
    assert.equal(throws(() => signSlh(Uint8Array.from([0xa0]), counting)), "cbor-not-array");
    assert.equal(calls, 0);
  });
});
