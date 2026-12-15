/**
 * Hybrid dispute opening and hybrid recipient retention statement: the
 * wrapper `{ hybrid: 1, receipt, pqCoseHex }`, verified under the caller's
 * pairs, beside the unchanged classic records.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import * as cosePublic from "@cedulon/cose";
import {
  CBOR_MAX_BYTES,
  CTY_DISPUTE_OPENING,
  CTY_RECIPIENT_RETENTION,
  cborMap,
  createHybridPolicy,
  decodeCoseSign1,
  decodeProtectedHeader,
  encodeCbor,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  signPqCoseSign1,
  type HybridPolicy,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import * as receiptsPublic from "@cedulon/receipts";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  generateReceiptKeys,
  keyThumbprint,
  signDisclosureRecord,
  signDisputeOpening,
  signDisputeOpeningUnchecked,
  signRecipientRetention,
  verifyDisclosureRecord,
  verifyDisputeOpening,
  type DisclosureClaims,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeOpeningClaims,
  type HybridDisputeOpening,
  type HybridDisputeRoots,
  type HybridOpeningVerifyResult,
  type HybridRecipientRetention,
  type HybridRetentionVerifyResult,
  type RecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";

import { testHash } from "./hash-fixtures.ts";
import { mlDsa87Pair, PQ_RUNTIME, requirePositiveRuntime } from "./pq-fixtures.ts";

type HybridNames =
  | "signHybridDisputeOpening"
  | "verifyHybridDisputeOpening"
  | "signHybridRecipientRetention"
  | "verifyHybridRecipientRetention";
/** The verifiers take presented input: the tests pass shapes their types refuse. */
type Api = Pick<typeof receiptsPublic, "signHybridDisputeOpening" | "signHybridRecipientRetention"> & {
  verifyHybridDisputeOpening: (opening: unknown, roots: unknown, held: readonly string[]) => HybridOpeningVerifyResult;
  verifyHybridRecipientRetention: (statement: unknown, disclosure: unknown, policy: unknown) => HybridRetentionVerifyResult;
};

const exported = receiptsPublic as Partial<Pick<typeof receiptsPublic, HybridNames>>;
const coseExported = cosePublic as Partial<Pick<typeof cosePublic, "isPinnedPolicy">>;

/** The new functions, or an assertion that names the missing export. */
function api(): Api {
  for (const name of [
    "signHybridDisputeOpening",
    "verifyHybridDisputeOpening",
    "signHybridRecipientRetention",
    "verifyHybridRecipientRetention",
  ] as const) {
    assert.equal(typeof exported[name], "function", `${name} is exported from @cedulon/receipts`);
  }
  return exported as unknown as Api;
}

const HASH_A = testHash("cedulon/dispute-receipt-a");
const HASH_B = testHash("cedulon/dispute-receipt-b");
const UNTIL = 1_700_000_100_000;

type Party = { ed: { publicKeyPem: string; privateKeyPem: string }; pq: { publicKeyPem: string; privateKeyPem: string } };

function party(): Party {
  return { ed: generateReceiptKeys(), pq: mlDsa87Pair() };
}

/**
 * Keys are made only where the runtime has ML-DSA-87 (the same test as
 * `requirePositiveRuntime()`): on Node 22 each test reaches that guard
 * instead of the module failing while it loads.
 */
const NO_PARTY = undefined as unknown as Party;
const issuer = PQ_RUNTIME ? party() : NO_PARTY;
const payee = PQ_RUNTIME ? party() : NO_PARTY;
const arbiter = PQ_RUNTIME ? party() : NO_PARTY;
const other = PQ_RUNTIME ? party() : NO_PARTY;

const edSigner = (p: Party): Signer => pemSigner(p.ed.privateKeyPem, p.ed.publicKeyPem);
const pqSigner = (p: Party): PqSigner => pemPqSigner(p.pq.privateKeyPem, p.pq.publicKeyPem);
const thumb = (p: Party): string => keyThumbprint(p.ed.publicKeyPem);

function policyOf(...parties: Party[]): HybridPolicy {
  const pairs = parties.map((p) => ({ ed25519Spki: p.ed.publicKeyPem, mlDsa87Spki: p.pq.publicKeyPem }));
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "dispute-hybrid", receiptPairs: pairs, checkpointPairs: pairs });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

const NO_POLICY = undefined as unknown as HybridPolicy;
const issuerPolicy = PQ_RUNTIME ? policyOf(issuer) : NO_POLICY;
const payeePolicy = PQ_RUNTIME ? policyOf(payee) : NO_POLICY;
const arbiterPolicy = PQ_RUNTIME ? policyOf(arbiter) : NO_POLICY;

function openingClaims(who: Party, patch: Partial<DisputeOpeningClaims> = {}): DisputeOpeningClaims {
  return {
    disputeId: "dispute-1",
    receiptHashes: [HASH_A],
    opener: thumb(who),
    parties: [thumb(payee)],
    claims: [{ receiptHash: HASH_A, claims: ["amount"] }],
    checks: ["step-8-match"],
    ...patch,
  };
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** A classic record with a PQ half from `pq`, which need not be the classic signer's pair. */
function wrap<T extends { coseHex: string }>(classic: T, pq: Party, contentType: string) {
  return {
    hybrid: 1 as const,
    receipt: classic,
    pqCoseHex: hex(signPqCoseSign1(hexToBytes(classic.coseHex), pqSigner(pq), contentType)),
  };
}

function hybridOpening(who: Party, patch: Partial<DisputeOpeningClaims> = {}) {
  return api().signHybridDisputeOpening(openingClaims(who, patch), edSigner(who), pqSigner(who));
}

function disclosure(recipient: string, patch: Partial<DisclosureClaims> = {}): DisclosureRecord {
  const opening = signDisputeOpening(openingClaims(issuer), edSigner(issuer));
  return signDisclosureRecord(
    {
      disputeId: "dispute-1",
      recipient,
      receiptHashes: [HASH_A],
      claims: [{ receiptHash: HASH_A, claims: ["amount"] }],
      createdMs: 1_700_000_000_000,
      retentionUntilMs: UNTIL,
      openingHash: disputeOpeningHash(opening),
      ...patch,
    },
    edSigner(issuer),
    pqSigner(issuer),
  );
}

function retentionClaims(record: DisclosureRecord, who: string, patch: Partial<RetentionClaims> = {}): RetentionClaims {
  return {
    thumbprint: who,
    disputeId: "dispute-1",
    claims: ["amount"],
    retentionUntilMs: UNTIL,
    checks: ["step-8-match"],
    disclosureHash: disclosureRecordHash(record),
    ...patch,
  };
}

/** A classic retention statement over any claims, signed by `signer`: the honest signer refuses some of these. */
function craftedRetention(claims: RetentionClaims, signer: Party): RecipientRetention {
  const payload = encodeCbor(
    cborMap([
      [-70801, claims.thumbprint],
      [-70802, claims.disputeId],
      [-70803, [...claims.claims]],
      [-70804, claims.retentionUntilMs],
      [-70805, [...claims.checks]],
      [-70806, claims.disclosureHash],
    ]),
  );
  const cose = signCoseSign1(payload, edSigner(signer), CTY_RECIPIENT_RETENTION);
  return {
    claims,
    coseHex: hex(cose),
    publicKeyPem: signer.ed.publicKeyPem,
    signature: Buffer.from(decodeCoseSign1(cose).signature).toString("base64"),
  };
}

function hybridRetention(record: DisclosureRecord, who: Party, patch: Partial<RetentionClaims> = {}) {
  return api().signHybridRecipientRetention(retentionClaims(record, thumb(who), patch), edSigner(who), pqSigner(who));
}

function refusal(result: { ok: boolean }): { code: string; detail: string; hasClaims: boolean } {
  assert.equal(result.ok, false, "refused");
  const r = result as unknown as { code: string; detail: string };
  return { code: r.code, detail: r.detail, hasClaims: Object.hasOwn(result, "claims") };
}

/** Counts every trap on the object; a getter-free read still shows up as a descriptor read. */
function counted<T extends object>(target: T, log: string[], name: string): T {
  return new Proxy(target, {
    get(t, key, receiver) {
      log.push(`get ${name}.${String(key)}`);
      return Reflect.get(t, key, receiver);
    },
    getOwnPropertyDescriptor(t, key) {
      log.push(`descriptor ${name}.${String(key)}`);
      return Reflect.getOwnPropertyDescriptor(t, key);
    },
    ownKeys(t) {
      log.push(`ownKeys ${name}`);
      return Reflect.ownKeys(t);
    },
    has(t, key) {
      log.push(`has ${name}.${String(key)}`);
      return Reflect.has(t, key);
    },
    getPrototypeOf(t) {
      log.push(`prototype ${name}`);
      return Reflect.getPrototypeOf(t);
    },
  });
}

function withGetter<T extends object>(target: T, key: string, value: unknown, counter: { calls: number }): T {
  Object.defineProperty(target, key, {
    enumerable: true,
    configurable: true,
    get() {
      counter.calls += 1;
      return value;
    },
  });
  return target;
}

describe("hybrid dispute records: exports", () => {
  it("isPinnedPolicy is exported from @cedulon/cose and tells a built policy from a copy", () => {
    const isPinnedPolicy = coseExported.isPinnedPolicy;
    assert.equal(typeof isPinnedPolicy, "function");
    if (!requirePositiveRuntime()) return;
    assert.equal(isPinnedPolicy!(issuerPolicy), true);
    assert.equal(isPinnedPolicy!(JSON.parse(JSON.stringify(issuerPolicy)) as HybridPolicy), false);
  });

  it("the hybrid opening and retention functions are exported from @cedulon/receipts", () => {
    assert.equal(typeof api().verifyHybridRecipientRetention, "function");
  });

  it("the wrapper and roots types are exported from @cedulon/receipts", () => {
    // A compile-time check: `npm run build` fails if a type is not exported.
    const shapes: [HybridDisputeRoots, HybridDisputeOpening, HybridRecipientRetention] | null = null;
    assert.equal(shapes, null);
  });
});

describe("signHybridDisputeOpening", () => {
  it("carries the dispute opening content type on both halves", () => {
    if (!requirePositiveRuntime()) return;
    const opening = hybridOpening(issuer);
    assert.deepEqual(Object.keys(opening).sort(), ["hybrid", "pqCoseHex", "receipt"]);
    assert.equal(opening.hybrid, 1);
    for (const coseHex of [opening.receipt.coseHex, opening.pqCoseHex]) {
      const header = decodeProtectedHeader(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader);
      assert.equal(header.contentType, CTY_DISPUTE_OPENING);
    }
  });

  it("refuses an opener that is not the signer's thumbprint", () => {
    if (!requirePositiveRuntime()) return;
    const { signHybridDisputeOpening } = api();
    assert.throws(
      () => signHybridDisputeOpening(openingClaims(issuer, { opener: thumb(payee) }), edSigner(issuer), pqSigner(issuer)),
      /^Error: opener-mismatch$/,
    );
  });

  it("its classic half is a 0.23.0 opening: the classic verifier accepts it under the classic pins", () => {
    if (!requirePositiveRuntime()) return;
    const opening = hybridOpening(issuer);
    const pins = { issuerRootPem: [issuer.ed.publicKeyPem], payeeRootPem: [], arbiterPem: [] };
    const classic = verifyDisputeOpening(opening.receipt, pins, [HASH_A]);
    assert.equal(classic.ok, true);
  });
});

describe("verifyHybridDisputeOpening: acceptance", () => {
  it("accepts an opening by each root of { issuer, payee, arbiter }", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const roots = { issuer: issuerPolicy, payee: payeePolicy, arbiter: arbiterPolicy };
    for (const who of [issuer, payee, arbiter]) {
      const result = verifyHybridDisputeOpening(hybridOpening(who), roots, [HASH_A]);
      assert.equal(result.ok, true);
      if (result.ok) assert.equal(result.claims.opener, thumb(who));
    }
  });

  it("accepts { issuer } alone, and a payee member whose value is undefined counts as absent", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    assert.equal(verifyHybridDisputeOpening(opening, { issuer: issuerPolicy }, [HASH_A]).ok, true);
    assert.equal(verifyHybridDisputeOpening(opening, { issuer: issuerPolicy, payee: undefined }, [HASH_A]).ok, true);
  });

  it("openingHash is the hash of the classic octets, not of the wrapper or the PQ half", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const result = verifyHybridDisputeOpening(opening, { issuer: issuerPolicy }, [HASH_A]);
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.openingHash, sha256(hexToBytes(opening.receipt.coseHex)));
    assert.equal(result.openingHash, disputeOpeningHash(opening.receipt));
    assert.notEqual(result.openingHash, sha256(hexToBytes(opening.pqCoseHex)));
  });

  it("a 0.23.0 disclosure record can name a hybrid opening by its openingHash", () => {
    if (!requirePositiveRuntime()) return;
    const opening = hybridOpening(issuer);
    const pins = { issuerRootPem: [issuer.ed.publicKeyPem], payeeRootPem: [payee.ed.publicKeyPem], arbiterPem: [] };
    const record = disclosure(thumb(payee), { openingHash: disputeOpeningHash(opening.receipt) });
    assert.equal(verifyDisclosureRecord(record, opening.receipt, issuerPolicy, pins, [HASH_A]).ok, true);
  });
});

describe("verifyHybridDisputeOpening: refusals", () => {
  it("a bare 0.23.0 opening under hybrid roots is pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const classic = signDisputeOpening(openingClaims(issuer), edSigner(issuer));
    const result = refusal(verifyHybridDisputeOpening(classic, { issuer: issuerPolicy }, [HASH_A]));
    assert.deepEqual(result, { code: "pq-signature-missing", detail: "legacy-object", hasClaims: false });
  });

  it("a stripped hybrid opening, pqCoseHex absent or empty, is pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    for (const stripped of [{ hybrid: 1, receipt: opening.receipt }, { ...opening, pqCoseHex: "" }]) {
      const result = refusal(verifyHybridDisputeOpening(stripped, { issuer: issuerPolicy }, [HASH_A]));
      assert.deepEqual(result, { code: "pq-signature-missing", detail: "pq-absent", hasClaims: false });
    }
  });

  it("a mixed-pair opening, Ed25519 half of the issuer and ML-DSA-87 half of the payee, is refused under both roots", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const mixed = wrap(signDisputeOpening(openingClaims(issuer), edSigner(issuer)), payee, CTY_DISPUTE_OPENING);
    const result = refusal(verifyHybridDisputeOpening(mixed, { issuer: issuerPolicy, payee: payeePolicy }, [HASH_A]));
    assert.deepEqual(result, { code: "issuer-key-mismatch", detail: "kid", hasClaims: false });
  });

  it("an opening by a pair outside the roots is issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const result = refusal(verifyHybridDisputeOpening(hybridOpening(other), { issuer: issuerPolicy, payee: payeePolicy }, [HASH_A]));
    assert.deepEqual(result, { code: "issuer-key-mismatch", detail: "kid", hasClaims: false });
  });

  it("an opener that is not the thumbprint of the verifying pair's Ed25519 key is opener-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const crafted = wrap(
      signDisputeOpeningUnchecked(openingClaims(issuer, { opener: thumb(payee) }), edSigner(issuer)),
      issuer,
      CTY_DISPUTE_OPENING,
    );
    const roots = { issuer: issuerPolicy, payee: payeePolicy };
    assert.deepEqual(refusal(verifyHybridDisputeOpening(crafted, roots, [HASH_A])), {
      code: "opener-mismatch",
      detail: "",
      hasClaims: false,
    });
  });

  it("a receipt hash the caller does not hold is receipt-unheld", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    assert.equal(verifyHybridDisputeOpening(opening, { issuer: issuerPolicy }, [HASH_A]).ok, true);
    assert.deepEqual(refusal(verifyHybridDisputeOpening(opening, { issuer: issuerPolicy }, [HASH_B])), {
      code: "receipt-unheld",
      detail: "",
      hasClaims: false,
    });
  });

  it("a held list that is not an array of strings is dispute-shape", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    for (const held of [HASH_A, [HASH_A, 1], null]) {
      assert.deepEqual(refusal(verifyHybridDisputeOpening(opening, { issuer: issuerPolicy }, held as never)), {
        code: "dispute-shape",
        detail: "",
        hasClaims: false,
      });
    }
  });

  it("presented claims that differ from the signed claims are dispute-shape", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const changed = { ...opening, receipt: { ...opening.receipt, claims: { ...opening.receipt.claims, disputeId: "dispute-2" } } };
    assert.deepEqual(refusal(verifyHybridDisputeOpening(changed, { issuer: issuerPolicy }, [HASH_A])), {
      code: "dispute-shape",
      detail: "",
      hasClaims: false,
    });
  });
});

describe("verifyHybridDisputeOpening: roots is a container of built policies", () => {
  it("roots that is itself a HybridPolicy, not a plain object, or not an object is hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    class Roots {
      issuer = issuerPolicy;
    }
    for (const roots of [issuerPolicy, [issuerPolicy], new Roots(), Object.create({ issuer: issuerPolicy }), null, undefined, "issuer"]) {
      const result = refusal(verifyHybridDisputeOpening(opening, roots as never, [HASH_A]));
      assert.deepEqual(result, { code: "hybrid-policy-invalid", detail: "roots", hasClaims: false });
    }
  });

  it("roots without issuer is hybrid-policy-invalid, also when issuer is undefined", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(payee);
    for (const roots of [{}, { payee: payeePolicy }, { issuer: undefined, payee: payeePolicy }]) {
      const result = refusal(verifyHybridDisputeOpening(opening, roots as never, [HASH_A]));
      assert.deepEqual(result, { code: "hybrid-policy-invalid", detail: "roots.issuer", hasClaims: false });
    }
  });

  it("roots with another member, a symbol key, or a non-enumerable member is hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const hidden = { issuer: issuerPolicy };
    Object.defineProperty(hidden, "payee", { value: payeePolicy, enumerable: false });
    const cases: Array<[unknown, string]> = [
      [{ issuer: issuerPolicy, policy: issuerPolicy }, "roots"],
      [{ issuer: issuerPolicy, [Symbol("payee")]: payeePolicy }, "roots"],
      [hidden, "roots.payee"],
    ];
    for (const [roots, detail] of cases) {
      const result = refusal(verifyHybridDisputeOpening(opening, roots as never, [HASH_A]));
      assert.deepEqual(result, { code: "hybrid-policy-invalid", detail, hasClaims: false });
    }
  });

  it("each member given a plain object or a JSON round trip of a policy is hybrid-policy-invalid, one case per member", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const roundTrip = JSON.parse(JSON.stringify(payeePolicy)) as unknown;
    const plain = { mode: "hybrid", issuerId: "dispute-hybrid" };
    for (const name of ["issuer", "payee", "arbiter"] as const) {
      for (const value of [roundTrip, plain]) {
        const roots: Record<string, unknown> = { issuer: issuerPolicy, [name]: value };
        const result = refusal(verifyHybridDisputeOpening(opening, roots as never, [HASH_A]));
        assert.deepEqual(result, { code: "hybrid-policy-invalid", detail: `roots.${name}`, hasClaims: false }, name);
      }
    }
  });

  it("a getter on any member of roots is never called, and no evidence is read", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    for (const name of ["issuer", "payee", "arbiter"] as const) {
      const counter = { calls: 0 };
      const log: string[] = [];
      const roots = withGetter<Record<string, unknown>>(
        name === "issuer" ? {} : { issuer: issuerPolicy },
        name,
        issuerPolicy,
        counter,
      );
      const opening = counted(hybridOpening(issuer), log, "opening");
      const held = counted([HASH_A], log, "held");
      const result = refusal(verifyHybridDisputeOpening(opening, roots as never, held));
      assert.deepEqual(result, { code: "hybrid-policy-invalid", detail: `roots.${name}`, hasClaims: false }, name);
      assert.equal(counter.calls, 0, name);
      assert.deepEqual(log, [], name);
    }
  });
});

describe("verifyHybridDisputeOpening: the presented wrapper is plain data, read once", () => {
  it("each wrapper and classic member is read once, by its descriptor, and no getter is called", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const log: string[] = [];
    const opening = hybridOpening(issuer);
    const presented = counted({ ...opening, receipt: counted({ ...opening.receipt }, log, "receipt") }, log, "opening");
    assert.equal(verifyHybridDisputeOpening(presented, { issuer: issuerPolicy }, [HASH_A]).ok, true);
    assert.equal(log.filter((line) => line.startsWith("get ")).length, 0);
    const descriptors = log.filter((line) => line.startsWith("descriptor "));
    assert.equal(new Set(descriptors).size, descriptors.length);
    assert.deepEqual(log.filter((line) => line.startsWith("ownKeys ")), ["ownKeys opening", "ownKeys receipt"]);
  });

  it("an accessor, a symbol key, or a non-enumerable member on the wrapper is wrapper-members, the getter not called", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const counter = { calls: 0 };
    const hidden = { hybrid: 1, receipt: opening.receipt };
    Object.defineProperty(hidden, "pqCoseHex", { value: opening.pqCoseHex, enumerable: false });
    const cases = [
      withGetter({ hybrid: 1, receipt: opening.receipt }, "pqCoseHex", opening.pqCoseHex, counter),
      { ...opening, [Symbol("pqCoseHex")]: opening.pqCoseHex },
      hidden,
      { ...opening, policy: issuerPolicy },
    ];
    for (const presented of cases) {
      const result = refusal(verifyHybridDisputeOpening(presented, { issuer: issuerPolicy }, [HASH_A]));
      assert.deepEqual(result, { code: "pq-suite-mismatch", detail: "wrapper-members", hasClaims: false });
    }
    assert.equal(counter.calls, 0);
  });

  it("a throwing or revoked Proxy as the wrapper or as roots is a named refusal, not a throw", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const throwing = (target: object) =>
      new Proxy(target, {
        ownKeys() {
          throw new Error("ownKeys");
        },
      });
    const revocable = Proxy.revocable({}, {});
    revocable.revoke();
    assert.deepEqual(refusal(verifyHybridDisputeOpening(throwing({ ...opening }), { issuer: issuerPolicy }, [HASH_A])), {
      code: "pq-suite-mismatch",
      detail: "wrapper-members",
      hasClaims: false,
    });
    assert.deepEqual(refusal(verifyHybridDisputeOpening(revocable.proxy, { issuer: issuerPolicy }, [HASH_A])), {
      code: "pq-suite-mismatch",
      detail: "wrapper-type",
      hasClaims: false,
    });
    assert.deepEqual(refusal(verifyHybridDisputeOpening(opening, throwing({ issuer: issuerPolicy }), [HASH_A])), {
      code: "hybrid-policy-invalid",
      detail: "roots",
      hasClaims: false,
    });
  });

  it("a pqCoseHex longer than the per-envelope cap is pq-hex-too-long", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const long = { ...opening, pqCoseHex: "ab".repeat(CBOR_MAX_BYTES + 1) };
    assert.deepEqual(refusal(verifyHybridDisputeOpening(long, { issuer: issuerPolicy }, [HASH_A])), {
      code: "pq-signature-bad",
      detail: "pq-hex-too-long",
      hasClaims: false,
    });
  });

  it("a wrapper whose members sit on its prototype is wrapper-type", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    const inherited = Object.create({ ...opening }) as object;
    const result = refusal(verifyHybridDisputeOpening(inherited, { issuer: issuerPolicy }, [HASH_A]));
    assert.deepEqual(result, { code: "pq-suite-mismatch", detail: "wrapper-type", hasClaims: false });
  });

  it("an accessor on a member of the classic half is dispute-shape, the getter not called", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    for (const name of ["coseHex", "claims"] as const) {
      const counter = { calls: 0 };
      const receipt = withGetter<Record<string, unknown>>({ ...opening.receipt }, name, opening.receipt[name], counter);
      const result = refusal(verifyHybridDisputeOpening({ ...opening, receipt }, { issuer: issuerPolicy }, [HASH_A]));
      assert.deepEqual(result, { code: "dispute-shape", detail: "", hasClaims: false }, name);
      assert.equal(counter.calls, 0, name);
    }
  });

  it("a pqCoseHex on Object.prototype is not read: the wrapper without its own is pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridDisputeOpening } = api();
    const opening = hybridOpening(issuer);
    Object.defineProperty(Object.prototype, "pqCoseHex", { value: opening.pqCoseHex, configurable: true, writable: true });
    try {
      const result = refusal(verifyHybridDisputeOpening({ hybrid: 1, receipt: opening.receipt }, { issuer: issuerPolicy }, [HASH_A]));
      assert.deepEqual(result, { code: "pq-signature-missing", detail: "pq-absent", hasClaims: false });
    } finally {
      delete (Object.prototype as Record<string, unknown>).pqCoseHex;
    }
  });
});

describe("signHybridRecipientRetention", () => {
  it("carries the recipient retention content type on both halves", () => {
    if (!requirePositiveRuntime()) return;
    const statement = hybridRetention(disclosure(thumb(payee)), payee);
    assert.deepEqual(Object.keys(statement).sort(), ["hybrid", "pqCoseHex", "receipt"]);
    for (const coseHex of [statement.receipt.coseHex, statement.pqCoseHex]) {
      const header = decodeProtectedHeader(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader);
      assert.equal(header.contentType, CTY_RECIPIENT_RETENTION);
    }
  });

  it("refuses a thumbprint that is not the signer's", () => {
    if (!requirePositiveRuntime()) return;
    const { signHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    assert.throws(
      () => signHybridRecipientRetention(retentionClaims(record, thumb(issuer)), edSigner(payee), pqSigner(payee)),
      /^Error: retention-thumbprint-mismatch$/,
    );
  });
});

describe("verifyHybridRecipientRetention", () => {
  it("accepts the recipient's statement under the recipient's pair", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const result = verifyHybridRecipientRetention(hybridRetention(record, payee), record, payeePolicy);
    assert.equal(result.ok, true);
    if (result.ok) assert.equal(result.claims.thumbprint, thumb(payee));
  });

  it("a bare 0.23.0 statement under the recipient's pair is pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const classic = signRecipientRetention(retentionClaims(record, thumb(payee)), edSigner(payee));
    assert.deepEqual(refusal(verifyHybridRecipientRetention(classic, record, payeePolicy)), {
      code: "pq-signature-missing",
      detail: "legacy-object",
      hasClaims: false,
    });
  });

  it("a stripped statement, pqCoseHex absent or empty, is pq-absent, and keeps no claims even past its limit", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const late = hybridRetention(record, payee, { retentionUntilMs: UNTIL + 1 });
    for (const stripped of [{ hybrid: 1, receipt: late.receipt }, { ...late, pqCoseHex: "" }]) {
      assert.deepEqual(refusal(verifyHybridRecipientRetention(stripped, record, payeePolicy)), {
        code: "pq-signature-missing",
        detail: "pq-absent",
        hasClaims: false,
      });
    }
  });

  it("a statement by a pair the recipient's policy does not pin is issuer-key-mismatch, even when the disclosure names that signer", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(other));
    const statement = hybridRetention(record, other);
    assert.equal(verifyHybridRecipientRetention(statement, record, policyOf(other)).ok, true);
    assert.deepEqual(refusal(verifyHybridRecipientRetention(statement, record, payeePolicy)), {
      code: "issuer-key-mismatch",
      detail: "kid",
      hasClaims: false,
    });
  });

  it("a mixed-pair statement, Ed25519 half of the recipient and ML-DSA-87 half of another key, is refused", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const mixed = wrap(signRecipientRetention(retentionClaims(record, thumb(payee)), edSigner(payee)), other, CTY_RECIPIENT_RETENTION);
    assert.deepEqual(refusal(verifyHybridRecipientRetention(mixed, record, policyOf(payee, other))), {
      code: "issuer-key-mismatch",
      detail: "kid",
      hasClaims: false,
    });
  });

  it("a thumbprint that is not the verifying pair's Ed25519 key is retention-thumbprint-mismatch", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const crafted = wrap(craftedRetention(retentionClaims(record, thumb(payee)), other), other, CTY_RECIPIENT_RETENTION);
    assert.deepEqual(refusal(verifyHybridRecipientRetention(crafted, record, policyOf(payee, other))), {
      code: "retention-thumbprint-mismatch",
      detail: "",
      hasClaims: false,
    });
  });

  it("a statement for another recipient, dispute, or disclosure is refused by its 0.23.0 name", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const cases: Array<[unknown, DisclosureRecord, string]> = [
      [hybridRetention(record, payee), disclosure(thumb(arbiter)), "retention-thumbprint-mismatch"],
      [hybridRetention(record, payee, { disputeId: "dispute-2" }), record, "retention-dispute-mismatch"],
      [hybridRetention(record, payee, { disclosureHash: HASH_B }), record, "retention-record-hash"],
    ];
    for (const [statement, against, code] of cases) {
      assert.deepEqual(refusal(verifyHybridRecipientRetention(statement, against, payeePolicy)), { code, detail: "", hasClaims: false });
    }
  });

  it("a statement 1 ms past the disclosure's limit is retention-until-exceeded with the signed claims", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const result = verifyHybridRecipientRetention(hybridRetention(record, payee, { retentionUntilMs: UNTIL + 1 }), record, payeePolicy);
    assert.deepEqual(refusal(result), { code: "retention-until-exceeded", detail: "", hasClaims: true });
    assert.equal((result as { claims: RetentionClaims }).claims.retentionUntilMs, UNTIL + 1);
    const atLimit = verifyHybridRecipientRetention(hybridRetention(record, payee), record, payeePolicy);
    assert.equal(atLimit.ok, true);
  });

  it("a statement listing a claim the disclosure did not disclose is retention-claim-undisclosed with the signed claims", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const result = verifyHybridRecipientRetention(hybridRetention(record, payee, { claims: ["amount", "currency"] }), record, payeePolicy);
    assert.deepEqual(refusal(result), { code: "retention-claim-undisclosed", detail: "", hasClaims: true });
    assert.deepEqual((result as { claims: RetentionClaims }).claims.claims, ["amount", "currency"]);
  });

  it("a signed limit decides, not a presented one: an unsigned later or earlier limit is dispute-shape", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    for (const [signed, shown] of [
      [UNTIL, UNTIL + 1],
      [UNTIL + 1, UNTIL],
    ] as const) {
      const statement = hybridRetention(record, payee, { retentionUntilMs: signed });
      const changed = { ...statement, receipt: { ...statement.receipt, claims: { ...statement.receipt.claims, retentionUntilMs: shown } } };
      assert.deepEqual(refusal(verifyHybridRecipientRetention(changed, record, payeePolicy)), {
        code: "dispute-shape",
        detail: "",
        hasClaims: false,
      });
    }
  });

  it("recipientPolicy given a plain object, a JSON round trip, or nothing is hybrid-policy-invalid before any evidence is read", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const statement = hybridRetention(record, payee);
    for (const policy of [JSON.parse(JSON.stringify(payeePolicy)), { mode: "hybrid", issuerId: "x" }, undefined, { issuer: payeePolicy }]) {
      const log: string[] = [];
      const result = refusal(
        verifyHybridRecipientRetention(counted(statement, log, "statement"), counted(record, log, "disclosure"), policy as never),
      );
      assert.deepEqual(result, { code: "hybrid-policy-invalid", detail: "recipientPolicy", hasClaims: false });
      assert.deepEqual(log, []);
    }
  });

  it("each statement member is read once, by its descriptor; an accessor on the wrapper or the classic half is refused uncalled", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const statement = hybridRetention(record, payee);
    const log: string[] = [];
    const presented = counted({ ...statement, receipt: counted({ ...statement.receipt }, log, "receipt") }, log, "statement");
    assert.equal(verifyHybridRecipientRetention(presented, record, payeePolicy).ok, true);
    assert.equal(log.filter((line) => line.startsWith("get ")).length, 0);
    const descriptors = log.filter((line) => line.startsWith("descriptor "));
    assert.equal(new Set(descriptors).size, descriptors.length);
    const counter = { calls: 0 };
    const onWrapper = withGetter({ hybrid: 1, receipt: statement.receipt }, "pqCoseHex", statement.pqCoseHex, counter);
    assert.deepEqual(refusal(verifyHybridRecipientRetention(onWrapper, record, payeePolicy)), {
      code: "pq-suite-mismatch",
      detail: "wrapper-members",
      hasClaims: false,
    });
    const onClassic = { ...statement, receipt: withGetter<Record<string, unknown>>({ ...statement.receipt }, "coseHex", statement.receipt.coseHex, counter) };
    assert.deepEqual(refusal(verifyHybridRecipientRetention(onClassic, record, payeePolicy)), {
      code: "dispute-shape",
      detail: "",
      hasClaims: false,
    });
    assert.equal(counter.calls, 0);
  });

  it("an accessor on the disclosure's receipt is dispute-shape, the getter not called", () => {
    if (!requirePositiveRuntime()) return;
    const { verifyHybridRecipientRetention } = api();
    const record = disclosure(thumb(payee));
    const counter = { calls: 0 };
    const presented = withGetter<Record<string, unknown>>({ hybrid: 1, pqCoseHex: record.pqCoseHex }, "receipt", record.receipt, counter);
    assert.deepEqual(refusal(verifyHybridRecipientRetention(hybridRetention(record, payee), presented, payeePolicy)), {
      code: "dispute-shape",
      detail: "",
      hasClaims: false,
    });
    assert.equal(counter.calls, 0);
  });
});

describe("hybrid dispute records: the disclosure record note", () => {
  it("names the hybrid opening and retention verifiers and the refusals they add", () => {
    const note = readFileSync(new URL("../spec/notes/disclosure-record.md", import.meta.url), "utf8");
    for (const name of [
      "verifyHybridDisputeOpening",
      "verifyHybridRecipientRetention",
      "`hybrid-policy-invalid`",
      "`issuer-key-mismatch`",
      "`legacy-object`",
      "`pq-absent`",
      "`wrapper-members`",
      "`wrapper-type`",
    ]) {
      assert.equal(note.includes(name), true, name);
    }
  });
});
