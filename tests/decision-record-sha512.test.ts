/**
 * SHA-512 decision record and its chain: identity, grammar, the link
 * across profiles, the single-record API, and the exported walk.
 * The names are imported from the temporary conditional entries.
 */
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  decisionRecordFromCbor,
  decisionRecordHash,
  decisionRecordToCbor,
  generateDecisionRecordKeys,
  signDecisionRecord,
  signHybridDecisionRecord,
  verifyHybridDecisionRecord,
  type DecisionRecordClaims,
  type SignedDecisionRecord,
} from "@cedulon/core";
import {
  CTY_DECISION_RECORD,
  cborMap,
  createHybridPolicy,
  encodeCbor,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  type HybridPolicy,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { signPqCoseSign1Version2 } from "../packages/cose/src/pq-cose.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";
import { countedSigners } from "./fixtures/sha512-sizes.ts";

const NOW = 1_700_000_000_000;
const H64 = createHash("sha256").update("cedulon/decision-record-sha512").digest("hex");
const H64b = createHash("sha256").update("cedulon/decision-record-sha512-b").digest("hex");

function sha512Hex(label: string): string {
  return createHash("sha512").update(label).digest("hex");
}

const H512 = sha512Hex("cedulon/decision-record-sha512");
const H512b = sha512Hex("cedulon/decision-record-sha512-b");

type Sha512Api = {
  decisionRecordHashSha512: (signed: SignedDecisionRecord) => string;
  signHybridDecisionRecordSha512: (
    claims: DecisionRecordClaims,
    signer: ReturnType<typeof pemSigner>,
    pqSigner: ReturnType<typeof pemPqSigner>,
  ) => { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string };
  verifyHybridDecisionRecordSha512: (evidence: unknown, policy: HybridPolicy) => HybridVerifyResult;
  findDecisionRecordChainBreakSha512: (
    records: SignedDecisionRecord[],
    pinPems?: readonly string[],
    expectedFirstPrev?: string | null,
  ) => { index: number; reason: string } | null;
  HASH_HEX_SHA512_RE: RegExp;
  hashClaimRefusalSha512: (field: string, value: unknown, nullable?: boolean) => string | null;
};

type CoseSha512Api = {
  assertDecisionRecordClaimsSha512: (claims: DecisionRecordClaims) => void;
  decisionRecordFromCborSha512: (bytes: Uint8Array) => DecisionRecordClaims;
};

async function coreSha512(): Promise<Sha512Api> {
  return (await import("@cedulon/core/decision-record-sha512")) as Sha512Api;
}

async function coseSha512(): Promise<CoseSha512Api> {
  return (await import("@cedulon/cose/decision-record-sha512")) as CoseSha512Api;
}

function claims512(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H512,
    policyHash: H512,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H512,
    timestampMs: NOW,
    nonce: "n-rec".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "payment",
    ...over,
  };
}

function claims256(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H64,
    policyHash: H64,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H64,
    timestampMs: NOW,
    nonce: "n-classic".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "payment",
    ...over,
  };
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "decision-sha512",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function refused(result: HybridVerifyResult, code: string, detail: string): void {
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, code);
    assert.equal(result.detail, detail);
  }
}

const CLAIM = {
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

function encodeClaims(entries: Array<[number, unknown]>): Uint8Array {
  return encodeCbor(cborMap(entries as Array<[number, string | number | null]>));
}

function defaultEntries(over: Record<string, unknown> = {}): Array<[number, unknown]> {
  const c = { ...claims512(), ...over };
  return [
    [CLAIM.decider, c.decider],
    [CLAIM.subject, c.subject],
    [CLAIM.requestHash, c.requestHash],
    [CLAIM.policyHash, c.policyHash],
    [CLAIM.inputsHash, c.inputsHash],
    [CLAIM.decision, c.decision],
    [CLAIM.reasonCode, c.reasonCode],
    [CLAIM.ref, c.ref],
    [CLAIM.effectHash, c.effectHash],
    [CLAIM.timestampMs, c.timestampMs],
    [CLAIM.nonce, c.nonce],
    [CLAIM.prevRecordHash, c.prevRecordHash],
    [CLAIM.effectClass, c.effectClass],
  ];
}

function payloadWithDuplicateKey(): Uint8Array {
  const pairs = defaultEntries().map(([k, v]) => encodeCbor(cborMap([[k, v as string]])).subarray(1));
  const body = Buffer.concat(pairs.map((p) => Buffer.from(p)));
  const dup = Buffer.from(pairs[0]!);
  return Buffer.concat([Buffer.from([0xae]), body, dup]);
}

function wrap(
  classicBytes: Uint8Array,
  pqBytes: Uint8Array,
  publicKeyPem: string,
  presented: unknown,
) {
  return {
    hybrid: 1 as const,
    receipt: {
      claims: presented,
      publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(pqBytes).toString("hex"),
  };
}

function signBelow(
  payload: Uint8Array,
  presented: unknown,
  ed: { privateKeyPem: string; publicKeyPem: string },
  pq: { privateKeyPem: string; publicKeyPem: string },
) {
  const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
  const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  const classicBytes = signCoseSign1(payload, classic, CTY_DECISION_RECORD);
  const pqBytes = signPqCoseSign1Version2(classicBytes, pqSigner, CTY_DECISION_RECORD);
  return wrap(classicBytes, pqBytes, ed.publicKeyPem, presented);
}

describe("SHA-512 decision record: identity and grammar", () => {
  it("decisionRecordHashSha512 is 128 hex and equals SHA-512 of coseHex", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const expected = createHash("sha512").update(Buffer.from(signed.receipt.coseHex, "hex")).digest("hex");
    assert.equal(api.decisionRecordHashSha512(signed.receipt), expected);
    assert.equal(api.decisionRecordHashSha512(signed.receipt).length, 128);
    assert.equal(api.HASH_HEX_SHA512_RE.test(expected), true);
    assert.equal(api.hashClaimRefusalSha512("requestHash", expected), null);
    assert.equal(api.hashClaimRefusalSha512("requestHash", H64), "malformed-request-hash");
  });

  it("decisionRecordHash stays SHA-256 of the same classic half", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.equal(decisionRecordHash(signed.receipt).length, 64);
    assert.notEqual(decisionRecordHash(signed.receipt), api.decisionRecordHashSha512(signed.receipt));
  });
});

describe("SHA-512 decision record: the link across profiles", () => {
  it("T with prevRecordHash = decisionRecordHashSha512(C_last) verifies, C_last a classic record", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const classicKeys = generateDecisionRecordKeys();
    const cLast = signDecisionRecord(claims256(), classicKeys.privateKeyPem, classicKeys.publicKeyPem);
    const link = api.decisionRecordHashSha512(cLast);
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const t = api.signHybridDecisionRecordSha512(
      claims512({ prevRecordHash: link, nonce: "n-t".padEnd(16, "-") }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.equal(t.receipt.claims.prevRecordHash, link);
    assert.deepEqual(api.verifyHybridDecisionRecordSha512(t, policyOf(ed.publicKeyPem, pq.publicKeyPem)), { ok: true });
  });
});

describe("SHA-512 decision record: 64-hex claims", () => {
  const fields = ["requestHash", "policyHash", "inputsHash", "effectHash", "prevRecordHash"] as const;
  for (const field of fields) {
    it(`a 64-hex ${field} is malformed-${field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`, async () => {
      if (!requirePositiveRuntime()) return;
      const api = await coreSha512();
      const ed = ed25519Pair();
      const pq = mlDsa87Pair();
      const presented = claims512({ [field]: H64 } as Partial<DecisionRecordClaims>);
      const evidence = signBelow(
        encodeClaims(defaultEntries({ [field]: H64 })),
        presented,
        ed,
        pq,
      );
      refused(
        api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)),
        "pq-suite-mismatch",
        `malformed-${field.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`,
      );
    });
  }
});

describe("SHA-512 decision record: the null rules", () => {
  it("inputsHash: null verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512({ inputsHash: null }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.deepEqual(api.verifyHybridDecisionRecordSha512(signed, policyOf(ed.publicKeyPem, pq.publicKeyPem)), { ok: true });
  });

  it("prevRecordHash: null verifies", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512({ prevRecordHash: null }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.deepEqual(api.verifyHybridDecisionRecordSha512(signed, policyOf(ed.publicKeyPem, pq.publicKeyPem)), { ok: true });
  });

  it("requestHash: null signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), requestHash: null };
    const evidence = signBelow(encodeClaims(defaultEntries({ requestHash: null })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("policyHash: null signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), policyHash: null };
    const evidence = signBelow(encodeClaims(defaultEntries({ policyHash: null })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("signHybridDecisionRecordSha512 throws malformed-request-hash on requestHash: null with 0 signer calls", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    assert.throws(
      () => api.signHybridDecisionRecordSha512(claims512({ requestHash: null as unknown as string }), keys.classic, keys.pq),
      /malformed-request-hash/,
    );
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });

  it("signHybridDecisionRecordSha512 throws malformed-policy-hash on policyHash: null with 0 signer calls", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const keys = countedSigners(ed, pq);
    assert.throws(
      () => api.signHybridDecisionRecordSha512(claims512({ policyHash: null as unknown as string }), keys.classic, keys.pq),
      /malformed-policy-hash/,
    );
    assert.equal(keys.classicCalls(), 0);
    assert.equal(keys.pqCalls(), 0);
  });
});

describe("SHA-512 decision record: allow and refusal effect-hash rules", () => {
  it("an allow without effectHash is allow-requires-effect-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = claims512({ effectHash: null });
    const evidence = signBelow(decisionRecordToCbor(presented), presented, ed, pq);
    refused(
      api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)),
      "pq-suite-mismatch",
      "allow-requires-effect-hash",
    );
  });

  it("a deny with a 128-hex effectHash is refusal-carries-effect-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = claims512({ decision: "deny", effectHash: H512 });
    const evidence = signBelow(decisionRecordToCbor(presented), presented, ed, pq);
    refused(
      api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)),
      "pq-suite-mismatch",
      "refusal-carries-effect-hash",
    );
  });
});

describe("SHA-512 decision record: wrapper refusals", () => {
  it("a bare classic record is pq-signature-missing / legacy-object", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    refused(api.verifyHybridDecisionRecordSha512(signed.receipt, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-signature-missing", "legacy-object");
  });

  it("a wrapper without pqCoseHex is pq-signature-missing / pq-absent", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const { pqCoseHex: _, ...absent } = signed;
    refused(api.verifyHybridDecisionRecordSha512(absent, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-signature-missing", "pq-absent");
  });

  it("a wrapper whose pqCoseHex is the empty string is pq-signature-missing / pq-absent", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    refused(
      api.verifyHybridDecisionRecordSha512({ ...signed, pqCoseHex: "" }, policyOf(ed.publicKeyPem, pq.publicKeyPem)),
      "pq-signature-missing",
      "pq-absent",
    );
  });

  it("a PQ half with pair version 1 is pq-suite-mismatch / pair-version", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classic = signDecisionRecord(
      claims256(),
      ed.privateKeyPem,
      ed.publicKeyPem,
    );
    const { signPqCoseSign1 } = await import("@cedulon/cose");
    const pqBytes = signPqCoseSign1(Buffer.from(classic.coseHex, "hex"), pemPqSigner(pq.privateKeyPem, pq.publicKeyPem), CTY_DECISION_RECORD);
    const evidence = {
      hybrid: 1 as const,
      receipt: { ...classic, claims: claims512() },
      pqCoseHex: Buffer.from(pqBytes).toString("hex"),
    };
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "pair-version");
  });
});

describe("SHA-512 decision record: the three stages of the claims check", () => {
  it("a duplicate CBOR key signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const evidence = signBelow(payloadWithDuplicateKey(), claims512(), ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("a non-number timestampMs signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), timestampMs: "now" };
    const evidence = signBelow(encodeClaims(defaultEntries({ timestampMs: "now" })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("a decision maybe signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), decision: "maybe" };
    const evidence = signBelow(encodeClaims(defaultEntries({ decision: "maybe" })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("a numeric subject signed below the API is pq-suite-mismatch / claims", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), subject: 1 };
    const evidence = signBelow(encodeClaims(defaultEntries({ subject: 1 })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("a decision maybe with a 64-hex requestHash is claims, because the decoder runs first", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = { ...claims512(), decision: "maybe", requestHash: H64 };
    const evidence = signBelow(encodeClaims(defaultEntries({ decision: "maybe", requestHash: H64 })), presented, ed, pq);
    refused(api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)), "pq-suite-mismatch", "claims");
  });

  it("a 64-hex requestHash with a mismatching presented claim is malformed-request-hash", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = claims512({ requestHash: H512b });
    const evidence = signBelow(encodeClaims(defaultEntries({ requestHash: H64 })), presented, ed, pq);
    refused(
      api.verifyHybridDecisionRecordSha512(evidence, policyOf(ed.publicKeyPem, pq.publicKeyPem)),
      "pq-suite-mismatch",
      "malformed-request-hash",
    );
  });
});

describe("SHA-512 decision record: the walk with expectedFirstPrev", () => {
  it("findDecisionRecordChainBreakSha512([r1], pins, h) is null when h is the SHA-512 of r0", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const r0 = api.signHybridDecisionRecordSha512(claims512({ nonce: "n-a".padEnd(16, "-") }), signer, pqSigner);
    const h = api.decisionRecordHashSha512(r0.receipt);
    const r1 = api.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-b".padEnd(16, "-"), prevRecordHash: h, ref: "ref-2" }),
      signer,
      pqSigner,
    );
    assert.equal(api.findDecisionRecordChainBreakSha512([r1.receipt], [ed.publicKeyPem], h), null);
  });

  it("findDecisionRecordChainBreakSha512([r1], pins, null) is broken-link", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const signer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const r0 = api.signHybridDecisionRecordSha512(claims512({ nonce: "n-a".padEnd(16, "-") }), signer, pqSigner);
    const h = api.decisionRecordHashSha512(r0.receipt);
    const r1 = api.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-b".padEnd(16, "-"), prevRecordHash: h, ref: "ref-2" }),
      signer,
      pqSigner,
    );
    assert.deepEqual(api.findDecisionRecordChainBreakSha512([r1.receipt], [ed.publicKeyPem], null), {
      index: 0,
      reason: "broken-link",
    });
  });
});

describe("SHA-512 decision record: what the exported walk verifies", () => {
  it("with pinPems absent, a record whose carried key did not sign it is bad-signature at its index", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const other = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const carried = { ...signed.receipt, publicKeyPem: other.publicKeyPem };
    assert.deepEqual(api.findDecisionRecordChainBreakSha512([carried]), { index: 0, reason: "bad-signature" });
  });

  it("with pinPems, a record that verifies under none of them is bad-signature", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const other = ed25519Pair();
    const pq = mlDsa87Pair();
    const signed = api.signHybridDecisionRecordSha512(
      claims512(),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    assert.deepEqual(api.findDecisionRecordChainBreakSha512([signed.receipt], [other.publicKeyPem]), {
      index: 0,
      reason: "bad-signature",
    });
  });

  it("a classic half with a 64-hex hash claim is bad-signature", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const presented = claims512({ requestHash: H64 });
    const evidence = signBelow(encodeClaims(defaultEntries({ requestHash: H64 })), presented, ed, pq);
    assert.deepEqual(api.findDecisionRecordChainBreakSha512([evidence.receipt as SignedDecisionRecord], [ed.publicKeyPem]), {
      index: 0,
      reason: "bad-signature",
    });
  });

  it("a chain with a bad signature at 1 and a broken link at 2 gives index 1 only", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const ed = ed25519Pair();
    const other = ed25519Pair();
    const pq = mlDsa87Pair();
    const signer = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const r0 = api.signHybridDecisionRecordSha512(claims512({ nonce: "n-a".padEnd(16, "-") }), signer, pqSigner);
    const h0 = api.decisionRecordHashSha512(r0.receipt);
    const r1bad = api.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-b".padEnd(16, "-"), prevRecordHash: h0, ref: "ref-2" }),
      pemSigner(other.privateKeyPem, other.publicKeyPem),
      pqSigner,
    ).receipt;
    const r2 = api.signHybridDecisionRecordSha512(
      claims512({ nonce: "n-c".padEnd(16, "-"), prevRecordHash: H512b, ref: "ref-3" }),
      signer,
      pqSigner,
    );
    assert.deepEqual(api.findDecisionRecordChainBreakSha512([r0.receipt, r1bad, r2.receipt], [ed.publicKeyPem]), {
      index: 1,
      reason: "bad-signature",
    });
  });
});

describe("SHA-512 decision record: claim-rule drift against the SHA-256 rules", () => {
  it("the SHA-256 and SHA-512 claim rules differ only in the hash width", async () => {
    const coseApi = await coseSha512();
    const keys = generateDecisionRecordKeys();
    const sha256Refusal = (claims: DecisionRecordClaims): string | null => {
      try {
        signDecisionRecord(claims, keys.privateKeyPem, keys.publicKeyPem);
        return null;
      } catch (err) {
        return err instanceof Error ? err.message : "threw";
      }
    };
    const sha512Refusal = (claims: DecisionRecordClaims): string | null => {
      try {
        coseApi.assertDecisionRecordClaimsSha512(claims);
        return null;
      } catch (err) {
        return err instanceof Error ? err.message : "threw";
      }
    };

    const same: DecisionRecordClaims[] = [
      claims256({ requestHash: "zz" }),
      claims256({ policyHash: "zz" }),
      claims256({ inputsHash: "zz" }),
      claims256({ effectHash: "zz" }),
      claims256({ prevRecordHash: "zz" }),
      claims256({ requestHash: null as unknown as string }),
      claims256({ policyHash: null as unknown as string }),
      claims256({ inputsHash: null }),
      claims256({ prevRecordHash: null }),
      claims256({ decision: "allow", ref: null }),
      claims256({ decision: "allow", effectHash: null }),
      claims256({ decision: "allow", effectClass: null }),
      claims256({ decision: "deny", effectHash: H64 }),
      claims256({ timestampMs: -1 }),
    ];
    for (const claims of same) {
      assert.equal(sha512Refusal({ ...claims, requestHash: claims.requestHash === H64 ? H512 : claims.requestHash, policyHash: claims.policyHash === H64 ? H512 : claims.policyHash, inputsHash: claims.inputsHash === H64 ? H512 : claims.inputsHash, effectHash: claims.effectHash === H64 ? H512 : claims.effectHash, prevRecordHash: claims.prevRecordHash === H64 ? H512 : claims.prevRecordHash }), sha256Refusal(claims), JSON.stringify(claims));
    }

    assert.equal(sha256Refusal(claims256()), null);
    assert.equal(sha512Refusal(claims256()), "malformed-request-hash");
    assert.equal(sha512Refusal(claims512()), null);
    assert.equal(sha256Refusal(claims512()), "malformed-request-hash");
    assert.equal(sha256Refusal(claims256({ inputsHash: H64 })), null);
    assert.equal(sha512Refusal(claims512({ inputsHash: H512 })), null);
    assert.equal(sha512Refusal(claims512({ inputsHash: H64 })), "malformed-inputs-hash");
    assert.equal(sha256Refusal(claims256({ inputsHash: H512 })), "malformed-inputs-hash");
  });
});

describe("SHA-512 decision record: plain-data comparison with SHA-256", () => {
  function buildBoth(api: Sha512Api) {
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const policy = policyOf(ed.publicKeyPem, pq.publicKeyPem);
    const rec256 = signHybridDecisionRecord(claims256(), classicSigner, pqSigner);
    const rec512 = api.signHybridDecisionRecordSha512(claims512(), classicSigner, pqSigner);
    return { rec256, rec512, policy };
  }

  function withClaimsAccessor(rec: { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string }) {
    let calls = 0;
    const signedRef = rec.receipt.claims.ref;
    const claims = { ...rec.receipt.claims };
    Object.defineProperty(claims, "ref", {
      enumerable: true,
      configurable: true,
      get: () => {
        calls += 1;
        return signedRef;
      },
    });
    return {
      evidence: { ...rec, receipt: { ...rec.receipt, claims } },
      calls: () => calls,
    };
  }

  it("a member of receipt.claims given as an accessor is wrapper-members and the getter is never called", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const { rec256, rec512, policy } = buildBoth(api);
    const a256 = withClaimsAccessor(rec256);
    const a512 = withClaimsAccessor(rec512);
    const r256 = verifyHybridDecisionRecord(a256.evidence, policy);
    const r512 = api.verifyHybridDecisionRecordSha512(a512.evidence, policy);
    refused(r256, "pq-suite-mismatch", "wrapper-members");
    assert.deepEqual(r512, r256);
    assert.equal(a256.calls(), 0);
    assert.equal(a512.calls(), 0);
  });

  it("receipt.claims behind a Proxy gives the same result and neither verifier calls the get trap", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const { rec256, rec512, policy } = buildBoth(api);
    const withClaimsProxy = (rec: { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string }) => {
      let gets = 0;
      const proxy = new Proxy(rec.receipt.claims, {
        get(target, prop, receiver) {
          gets += 1;
          return Reflect.get(target, prop, receiver);
        },
      });
      return {
        evidence: { ...rec, receipt: { ...rec.receipt, claims: proxy } },
        gets: () => gets,
      };
    };
    const p256 = withClaimsProxy(rec256);
    const p512 = withClaimsProxy(rec512);
    const r256 = verifyHybridDecisionRecord(p256.evidence, policy);
    const r512 = api.verifyHybridDecisionRecordSha512(p512.evidence, policy);
    assert.deepEqual(r256, { ok: true });
    assert.deepEqual(r512, r256);
    assert.equal(p256.gets(), 0);
    assert.equal(p512.gets(), 0);
  });

  it("receipt given as an enumerable accessor is wrapper-members for both verifiers", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const { rec256, rec512, policy } = buildBoth(api);
    const withReceiptAccessor = (rec: { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string }) => {
      let calls = 0;
      const evidence: Record<string, unknown> = { hybrid: rec.hybrid, pqCoseHex: rec.pqCoseHex };
      Object.defineProperty(evidence, "receipt", {
        enumerable: true,
        configurable: true,
        get: () => {
          calls += 1;
          return rec.receipt;
        },
      });
      return { evidence, calls: () => calls };
    };
    const w256 = withReceiptAccessor(rec256);
    const w512 = withReceiptAccessor(rec512);
    const r256 = verifyHybridDecisionRecord(w256.evidence, policy);
    const r512 = api.verifyHybridDecisionRecordSha512(w512.evidence, policy);
    refused(r256, "pq-suite-mismatch", "wrapper-members");
    assert.deepEqual(r512, r256);
    assert.equal(w256.calls(), 0);
    assert.equal(w512.calls(), 0);
  });

  it("an extra member inherited from the prototype of receipt.claims is ok for both verifiers", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const { rec256, rec512, policy } = buildBoth(api);
    const withInheritedClaim = (rec: { hybrid: 1; receipt: SignedDecisionRecord; pqCoseHex: string }) => {
      const claims = Object.assign(Object.create({ inheritedExtra: "ignored" }), rec.receipt.claims);
      return { ...rec, receipt: { ...rec.receipt, claims } };
    };
    const r256 = verifyHybridDecisionRecord(withInheritedClaim(rec256), policy);
    const r512 = api.verifyHybridDecisionRecordSha512(withInheritedClaim(rec512), policy);
    assert.deepEqual(r256, { ok: true });
    assert.deepEqual(r512, r256);
  });

  it("an invalid policy is refused before either verifier reads the evidence object's own keys", async () => {
    if (!requirePositiveRuntime()) return;
    const api = await coreSha512();
    const { rec256, rec512 } = buildBoth(api);
    const invalidPolicy = {} as HybridPolicy;
    const proxyEvidence = (evidence: object) => {
      let ownKeysCalls = 0;
      const wrapped = new Proxy(evidence, {
        ownKeys(target) {
          ownKeysCalls += 1;
          return Reflect.ownKeys(target);
        },
      });
      return { evidence: wrapped, ownKeysCalls: () => ownKeysCalls };
    };
    const p256 = proxyEvidence(rec256);
    const p512 = proxyEvidence(rec512);
    const r256 = verifyHybridDecisionRecord(p256.evidence, invalidPolicy);
    const r512 = api.verifyHybridDecisionRecordSha512(p512.evidence, invalidPolicy);
    refused(r256, "hybrid-policy-invalid", "policy");
    assert.deepEqual(r512, r256);
    assert.equal(p256.ownKeysCalls(), 0);
    assert.equal(p512.ownKeysCalls(), 0);
  });
});

describe("SHA-512 decision record: decoder agreement with SHA-256", () => {
  it("decisionRecordFromCbor and decisionRecordFromCborSha512 agree on accepted and refused CBOR inputs", async () => {
    const coseApi = await coseSha512();
    type DecodeOutcome = { ok: true; claims: DecisionRecordClaims } | { ok: false; message: string };
    const runDecode = (fn: (bytes: Uint8Array) => DecisionRecordClaims, bytes: Uint8Array): DecodeOutcome => {
      try {
        return { ok: true, claims: fn(bytes) };
      } catch (err) {
        return { ok: false, message: err instanceof Error ? err.message : "threw" };
      }
    };

    const accepted: ReadonlyArray<{ label: string; bytes: Uint8Array }> = [
      { label: "valid allow record", bytes: decisionRecordToCbor(claims512()) },
      { label: "valid deny record with nulls", bytes: decisionRecordToCbor(claims256({ decision: "deny", effectHash: null, ref: null, effectClass: null })) },
      { label: "extra unknown label", bytes: encodeClaims([...defaultEntries(), [-70999, "extra"]]) },
    ];
    for (const { label, bytes } of accepted) {
      const out256 = runDecode(decisionRecordFromCbor, bytes);
      const out512 = runDecode(coseApi.decisionRecordFromCborSha512, bytes);
      assert.equal(out256.ok, true, label);
      assert.equal(out512.ok, true, label);
      if (out256.ok && out512.ok) {
        assert.deepEqual(out512.claims, out256.claims, label);
      }
    }

    const refusedCases: ReadonlyArray<{ label: string; bytes: Uint8Array; expected?: string }> = [
      { label: "missing text member", bytes: encodeClaims(defaultEntries().filter(([k]) => k !== CLAIM.decider)), expected: "decision-record-tstr" },
      { label: "missing nullable member", bytes: encodeClaims(defaultEntries().filter(([k]) => k !== CLAIM.inputsHash)), expected: "decision-record-tstr-or-null" },
      { label: "text member given as number", bytes: encodeClaims(defaultEntries({ subject: 1 })), expected: "decision-record-tstr" },
      { label: "nullable member given as number", bytes: encodeClaims(defaultEntries({ inputsHash: 1 })), expected: "decision-record-tstr-or-null" },
      { label: "decision outside allow/deny/defer", bytes: encodeClaims(defaultEntries({ decision: "maybe" })), expected: "decision-record-decision" },
      { label: "timestampMs given as text", bytes: encodeClaims(defaultEntries({ timestampMs: "now" })), expected: "decision-record-uint" },
      { label: "array instead of map", bytes: encodeCbor([1, 2, 3]), expected: "cbor-not-map" },
      { label: "empty input", bytes: new Uint8Array(0), expected: "cbor-eof" },
    ];
    for (const { label, bytes, expected } of refusedCases) {
      const out256 = runDecode(decisionRecordFromCbor, bytes);
      const out512 = runDecode(coseApi.decisionRecordFromCborSha512, bytes);
      assert.equal(out256.ok, false, label);
      assert.equal(out512.ok, false, label);
      if (!out256.ok && !out512.ok) {
        assert.equal(out512.message, out256.message, label);
        if (expected !== undefined) {
          assert.equal(out256.message, expected, label);
        }
      }
    }
  });
});

describe("SHA-512 decision record: hash grammar agreement between core and cose", () => {
  it("hashClaimRefusalSha512 and assertDecisionRecordClaimsSha512 agree across all five hash members", async () => {
    const api = await coreSha512();
    const coseApi = await coseSha512();
    const upper128 = H512.toUpperCase();
    assert.match(upper128, /[A-F]/);

    const fields: ReadonlyArray<{
      name: "requestHash" | "policyHash" | "inputsHash" | "effectHash" | "prevRecordHash";
      nullable: boolean;
    }> = [
      { name: "requestHash", nullable: false },
      { name: "policyHash", nullable: false },
      { name: "inputsHash", nullable: true },
      { name: "effectHash", nullable: true },
      { name: "prevRecordHash", nullable: true },
    ];

    const values: ReadonlyArray<{ label: string; value: unknown }> = [
      { label: "128 lowercase hex", value: H512 },
      { label: "128 uppercase hex", value: upper128 },
      { label: "127 hex", value: H512.slice(0, 127) },
      { label: "129 hex", value: `${H512}0` },
      { label: "128 chars with non-hex", value: `${H512.slice(0, 127)}g` },
      { label: "null", value: null },
      { label: "number", value: 42 },
    ];

    for (const { name, nullable } of fields) {
      for (const { label, value } of values) {
        const record =
          name === "effectHash" && value !== null
            ? claims512({ decision: "allow", effectHash: value as string })
            : claims512({ decision: "deny", effectHash: null, [name]: value } as Partial<DecisionRecordClaims>);
        const coreRefusal = api.hashClaimRefusalSha512(name, value, nullable);
        let coseRefusal: string | null = null;
        try {
          coseApi.assertDecisionRecordClaimsSha512(record);
        } catch (err) {
          coseRefusal = err instanceof Error ? err.message : "threw";
        }
        assert.equal(coseRefusal, coreRefusal, `${name} with ${label}`);
      }
    }
  });
});
