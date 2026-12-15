/**
 * The hybrid dispute report: `verifyDisputeHybrid(input, trust)` and
 * `verifyDisputeHybridStructured(input, trust)` in `@cedulon/audit`, their
 * trust contract, and the 0.23.0 report conversion on hybrid evidence.
 *
 * No ML-DSA-87 key is made while the module loads or while the tests are
 * defined: the fixtures are built on first use, after `requirePositiveRuntime()`.
 */
import assert from "node:assert/strict";
import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import * as auditPublic from "@cedulon/audit";
import type {
  DisputeReport,
  HybridDisputeInput,
  HybridDisputeStructuredResult,
  HybridDisputeTrust,
  HybridDisputeVerified,
} from "@cedulon/audit";
import {
  CTY_RECIPIENT_RETENTION,
  cborMap,
  createHybridPolicy,
  decodeCoseSign1,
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
  signHybridDisputeOpening,
  signHybridRecipientRetention,
  signDisputeOpening,
  verifyDisclosureRecordWithHybridOpening,
  verifyDisclosureRecordWithPair,
  verifyHybridDisputeOpening,
  verifyHybridRecipientRetention,
  type DisclosureClaims,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeOpeningClaims,
  type HybridDisputeOpening,
  type HybridDisputeRoots,
  type HybridRecipientRetention,
  type RecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";

import { testHash } from "./hash-fixtures.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type Verified = {
  disclosure: DisclosureClaims;
  opening: DisputeOpeningClaims;
  coseBytes: Uint8Array;
  disclosureRecordHash: string;
  disclosureRecordHashBytes: Uint8Array;
  retention: RetentionClaims | null;
  pair: { edKey: KeyObject; pqKey: KeyObject };
  policy: unknown;
};
/** The functions take presented input: the tests pass shapes their types refuse. */
type Api = {
  verifyDisputeHybrid: (input: unknown, trust: unknown) => DisputeReport;
  verifyDisputeHybridStructured: (input: unknown, trust: unknown) => { report: DisputeReport; verified: Verified | null };
};

/** The new functions, or an assertion that names the missing export. */
function api(): Api {
  const { verifyDisputeHybrid, verifyDisputeHybridStructured } = auditPublic as unknown as Partial<Api>;
  assert.equal(typeof verifyDisputeHybrid, "function", "verifyDisputeHybrid is exported from @cedulon/audit");
  assert.equal(typeof verifyDisputeHybridStructured, "function", "verifyDisputeHybridStructured is exported from @cedulon/audit");
  return { verifyDisputeHybrid, verifyDisputeHybridStructured } as Api;
}

const HASH_A = testHash("cedulon/dispute-receipt-a");
const UNTIL = 1_700_000_100_000;

type KeyPair = { publicKeyPem: string; privateKeyPem: string };
type Party = { ed: KeyPair; pq: KeyPair };

const edSigner = (p: Party): Signer => pemSigner(p.ed.privateKeyPem, p.ed.publicKeyPem);
const pqSigner = (p: Party): PqSigner => pemPqSigner(p.pq.privateKeyPem, p.pq.publicKeyPem);
const thumb = (p: Party): string => keyThumbprint(p.ed.publicKeyPem);

function policyOf(...parties: Party[]): HybridPolicy {
  return rolePolicy(parties, parties);
}

/** A policy whose `receipt` and `checkpoint` roles pin different parties. */
function rolePolicy(receipt: readonly Party[], checkpoint: readonly Party[]): HybridPolicy {
  const pairs = (parties: readonly Party[]) =>
    parties.map((p) => ({ ed25519Spki: p.ed.publicKeyPem, mlDsa87Spki: p.pq.publicKeyPem }));
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "dispute-hybrid-report",
    receiptPairs: pairs(receipt),
    checkpointPairs: pairs(checkpoint),
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

type World = {
  issuer: Party;
  payee: Party;
  arbiter: Party;
  other: Party;
  issuerPolicy: HybridPolicy;
  payeePolicy: HybridPolicy;
  arbiterPolicy: HybridPolicy;
  otherPolicy: HybridPolicy;
  opening: HybridDisputeOpening;
  record: DisclosureRecord;
  retention: HybridRecipientRetention;
};

let cached: World | undefined;

/** The keys, policies and signed records, made on first use only. */
function world(): World {
  if (cached !== undefined) return cached;
  const party = (): Party => ({ ed: generateReceiptKeys(), pq: mlDsa87Pair() });
  const issuer = party();
  const payee = party();
  const arbiter = party();
  const other = party();
  const base = { issuer, payee, arbiter, other };
  const opening = hybridOpening(base);
  const record = disclosureFor(base, opening, thumb(payee));
  cached = {
    ...base,
    issuerPolicy: policyOf(issuer),
    payeePolicy: policyOf(payee),
    arbiterPolicy: policyOf(arbiter),
    otherPolicy: policyOf(other),
    opening,
    record,
    retention: hybridRetention(base, record),
  };
  return cached;
}

type Parties = Pick<World, "issuer" | "payee" | "arbiter" | "other">;

function openingClaims(w: Parties, patch: Partial<DisputeOpeningClaims> = {}): DisputeOpeningClaims {
  return {
    disputeId: "dispute-1",
    receiptHashes: [HASH_A],
    opener: thumb(w.issuer),
    parties: [thumb(w.payee)],
    claims: [{ receiptHash: HASH_A, claims: ["amount"] }],
    checks: ["step-8-match"],
    ...patch,
  };
}

function hybridOpening(w: Parties, patch: Partial<DisputeOpeningClaims> = {}): HybridDisputeOpening {
  return signHybridDisputeOpening(openingClaims(w, patch), edSigner(w.issuer), pqSigner(w.issuer));
}

function disclosureFor(
  w: Parties,
  opening: HybridDisputeOpening | DisputeOpening,
  recipient: string,
  patch: Partial<DisclosureClaims> = {},
): DisclosureRecord {
  const classic = "hybrid" in opening ? opening.receipt : opening;
  return signDisclosureRecord(
    {
      disputeId: "dispute-1",
      recipient,
      receiptHashes: [HASH_A],
      claims: [{ receiptHash: HASH_A, claims: ["amount"] }],
      createdMs: 1_700_000_000_000,
      retentionUntilMs: UNTIL,
      openingHash: disputeOpeningHash(classic),
      ...patch,
    },
    edSigner(w.issuer),
    pqSigner(w.issuer),
  );
}

function retentionClaims(w: Parties, record: DisclosureRecord, patch: Partial<RetentionClaims> = {}): RetentionClaims {
  return {
    thumbprint: thumb(w.payee),
    disputeId: "dispute-1",
    claims: ["amount"],
    retentionUntilMs: UNTIL,
    checks: ["step-8-match"],
    disclosureHash: disclosureRecordHash(record),
    ...patch,
  };
}

function hybridRetention(w: Parties, record: DisclosureRecord, patch: Partial<RetentionClaims> = {}): HybridRecipientRetention {
  return signHybridRecipientRetention(retentionClaims(w, record, patch), edSigner(w.payee), pqSigner(w.payee));
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** A retention statement over any claims, both halves by `signer`: the honest signer refuses a thumbprint not its own. */
function craftedHybridRetention(claims: RetentionClaims, signer: Party): HybridRecipientRetention {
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
  const classic: RecipientRetention = {
    claims,
    coseHex: hex(cose),
    publicKeyPem: signer.ed.publicKeyPem,
    signature: Buffer.from(decodeCoseSign1(cose).signature).toString("base64"),
  };
  return {
    hybrid: 1,
    receipt: classic,
    pqCoseHex: hex(signPqCoseSign1(hexToBytes(classic.coseHex), pqSigner(signer), CTY_RECIPIENT_RETENTION)),
  };
}

function input(w: World, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return { opening: w.opening, disclosure: w.record, retention: w.retention, heldReceiptHashes: [HASH_A], ...patch };
}

function trust(w: World, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    roots: { issuer: w.issuerPolicy, payee: w.payeePolicy, arbiter: w.arbiterPolicy },
    policy: w.issuerPolicy,
    recipientPolicy: w.payeePolicy,
    ...patch,
  };
}

type Summary = { ok: boolean; guarantee: string; refused: string | undefined; findings: string[]; warnings: string[] };

function summary(report: DisputeReport): Summary {
  return {
    ok: report.ok,
    guarantee: report.guarantee,
    refused: report.refused,
    findings: report.findings.map((f) => f.code),
    warnings: report.warnings.map((f) => f.code),
  };
}

const ACCEPTED: Summary = { ok: true, guarantee: "unconditional", refused: undefined, findings: [], warnings: [] };

function refusedAs(code: string): Summary {
  return { ok: false, guarantee: "conditional", refused: code, findings: [], warnings: [] };
}

const CLAIMS_EXCEED: Summary = {
  ok: false,
  guarantee: "unconditional",
  refused: undefined,
  findings: ["recipient-claims-exceed-check"],
  warnings: [],
};

/** Both functions on the same input: the structured twin's report is the plain report. */
function both(given: unknown, trusted: unknown): Summary {
  const { verifyDisputeHybrid, verifyDisputeHybridStructured } = api();
  const plain = summary(verifyDisputeHybrid(given, trusted));
  const structured = verifyDisputeHybridStructured(given, trusted);
  assert.deepEqual(summary(structured.report), plain, "the structured report is the plain report");
  if (!plain.ok) assert.equal(structured.verified, null, "a report whose ok is false carries no verified facts");
  return plain;
}

/** Logs every trap on the object, a descriptor read as well as a get. */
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

/** The input behind a logging Proxy, each evidence member behind its own. */
function watched(w: World, log: string[], patch: Record<string, unknown> = {}): Record<string, unknown> {
  const evidence = input(w, {
    opening: counted({ ...w.opening }, log, "opening"),
    disclosure: counted({ ...w.record }, log, "disclosure"),
    retention: counted({ ...w.retention }, log, "retention"),
    ...patch,
  });
  return counted(evidence, log, "input");
}

/** Evidence members behind logging proxies, so a test can show none of them was read. */
function watchedEvidence(w: World, log: string[]): Record<string, unknown> {
  return {
    opening: counted({ ...w.opening }, log, "opening"),
    disclosure: counted({ ...w.record }, log, "disclosure"),
    retention: counted({ ...w.retention }, log, "retention"),
    heldReceiptHashes: counted([HASH_A], log, "heldReceiptHashes"),
  };
}

function getter(value: unknown, counter: { calls: number }): PropertyDescriptor {
  return {
    enumerable: true,
    configurable: true,
    get() {
      counter.calls += 1;
      return value;
    },
  };
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function spki(key: KeyObject): string {
  return key.export({ type: "spki", format: "der" }).toString("hex");
}

describe("hybrid dispute report: exports", () => {
  it("verifyDisputeHybrid and verifyDisputeHybridStructured are exported from @cedulon/audit", () => {
    const { verifyDisputeHybrid, verifyDisputeHybridStructured } = api();
    assert.equal(verifyDisputeHybrid.length, 2);
    assert.equal(verifyDisputeHybridStructured.length, 2);
  });

  it("the input, trust, and structured result types are exported from @cedulon/audit", () => {
    // A compile-time check: `npm run build` fails if a type is not exported.
    const shapes: {
      input?: HybridDisputeInput;
      trust?: HybridDisputeTrust;
      result?: HybridDisputeStructuredResult;
      verified?: HybridDisputeVerified;
    } = {};
    assert.deepEqual(shapes, {});
  });

  it("the disclosure verifier with a hybrid opening is exported from @cedulon/receipts", () => {
    const exported = receiptsPublic as unknown as Record<string, unknown>;
    assert.equal(typeof exported.verifyDisclosureRecordWithHybridOpening, "function");
  });
});

describe("hybrid dispute report: the eight dispute vectors", () => {
  it("positive: hybrid opening, disclosure record, hybrid retention, and held hashes are accepted, unconditional", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    assert.deepEqual(both(input(w), trust(w)), ACCEPTED);
  });

  it("no-retention: the same without retention is accepted, conditional, with recipient-retention-unstated", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const given = input(w);
    delete given.retention;
    assert.deepEqual(both(given, trust(w)), {
      ok: true,
      guarantee: "conditional",
      refused: undefined,
      findings: [],
      warnings: ["recipient-retention-unstated"],
    });
  });

  it("neg-opening-hash: a disclosure whose openingHash names another opening is opening-unverified", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const another = hybridOpening(w, { checks: ["step-8-match", "totals"] });
    const record = disclosureFor(w, another, thumb(w.payee));
    assert.deepEqual(both(input(w, { disclosure: record, retention: hybridRetention(w, record) }), trust(w)), refusedAs("opening-unverified"));
  });

  it("neg-recipient: a recipient that is not a party, the opener, or the arbiter is recipient-not-party", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const record = disclosureFor(w, w.opening, thumb(w.other));
    assert.deepEqual(both(input(w, { disclosure: record, retention: undefined }), trust(w)), refusedAs("recipient-not-party"));
  });

  it("neg-opening-stripped: the opening without its ML-DSA half, under hybrid roots, is pq-signature-missing", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const stripped = { hybrid: 1, receipt: w.opening.receipt };
    assert.deepEqual(both(input(w, { opening: stripped }), trust(w)), refusedAs("pq-signature-missing"));
  });

  it("neg-retention-hash: a retention whose disclosureHash names another record is retention-record-hash", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const another = disclosureFor(w, w.opening, thumb(w.payee), { createdMs: 1_700_000_000_001 });
    const retention = hybridRetention(w, w.record, { disclosureHash: disclosureRecordHash(another) });
    assert.deepEqual(both(input(w, { retention }), trust(w)), refusedAs("retention-record-hash"));
  });

  it("neg-retention-signer: a retention naming the recipient, signed by a pair trust.recipientPolicy does not pin, is retention-signature", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = craftedHybridRetention(retentionClaims(w, w.record), w.other);
    assert.deepEqual(both(input(w, { retention }), trust(w)), refusedAs("retention-signature"));
  });

  it("claims-exceed: a retention listing a claim no opened check reads is the finding recipient-claims-exceed-check, unconditional", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { claims: ["amount", "payer"] });
    assert.deepEqual(both(input(w, { retention }), trust(w)), CLAIMS_EXCEED);
  });
});

describe("hybrid dispute report: the disclosure is bound to the verified hybrid opening", () => {
  it("a hybrid opening the classic disclosure verifier refuses as opening-unverified binds the disclosure here", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    assert.equal(verifyHybridDisputeOpening(w.opening, { issuer: w.issuerPolicy }, [HASH_A]).ok, true);
    const pins = { issuerRootPem: [w.issuer.ed.publicKeyPem], payeeRootPem: [w.payee.ed.publicKeyPem], arbiterPem: [] };
    const classic = verifyDisclosureRecordWithPair(w.record, w.opening as unknown as DisputeOpening, w.issuerPolicy, pins, [HASH_A]);
    assert.deepEqual(classic, { ok: false, code: "opening-unverified" });
    assert.deepEqual(both(input(w), trust(w)), ACCEPTED);
  });

  it("a bare classic opening under hybrid roots is pq-signature-missing, not accepted on its classic half", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const classic = signDisputeOpening(openingClaims(w), edSigner(w.issuer));
    const record = disclosureFor(w, classic, thumb(w.payee));
    assert.deepEqual(
      both(input(w, { opening: classic, disclosure: record, retention: undefined }), trust(w)),
      refusedAs("pq-signature-missing"),
    );
  });

  it("the recipient may be the arbiter roots.arbiter pins", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const record = disclosureFor(w, w.opening, thumb(w.arbiter));
    assert.deepEqual(both(input(w, { disclosure: record, retention: undefined }), trust(w)).ok, true);
  });

  it("without roots.arbiter the same arbiter recipient is recipient-not-party", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const record = disclosureFor(w, w.opening, thumb(w.arbiter));
    const roots = { issuer: w.issuerPolicy, payee: w.payeePolicy };
    assert.deepEqual(both(input(w, { disclosure: record, retention: undefined }), trust(w, { roots })), refusedAs("recipient-not-party"));
  });
});

describe("hybrid dispute report: the arbiter is read from the receipt role of roots.arbiter only", () => {
  /** Roots whose arbiter policy pins `receipt` and `checkpoint` as its two roles. */
  function arbiterRoots(w: World, receipt: Party, checkpoint: Party): HybridDisputeRoots {
    return { issuer: w.issuerPolicy, payee: w.payeePolicy, arbiter: rolePolicy([receipt], [checkpoint]) };
  }

  /** The direct receipts verifier and both audit functions on one disclosure to `recipient`. */
  function underArbiter(w: World, roots: HybridDisputeRoots, recipient: Party): { direct: string; report: Summary } {
    const record = disclosureFor(w, w.opening, thumb(recipient));
    const direct = verifyDisclosureRecordWithHybridOpening(record, w.opening, w.issuerPolicy, roots, [HASH_A]);
    const report = both(input(w, { disclosure: record, retention: undefined }), trust(w, { roots }));
    return { direct: direct.ok ? "accepted" : direct.code, report };
  }

  it("a recipient key only in the arbiter's checkpoint pairs is recipient-not-party", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const result = underArbiter(w, arbiterRoots(w, w.other, w.arbiter), w.arbiter);
    assert.deepEqual(result, { direct: "recipient-not-party", report: refusedAs("recipient-not-party") });
  });

  it("a recipient key in the arbiter's receipt pairs is accepted while the checkpoint pairs pin another key", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const result = underArbiter(w, arbiterRoots(w, w.arbiter, w.other), w.arbiter);
    assert.equal(result.direct, "accepted");
    assert.equal(result.report.ok, true);
  });

  it("with the roles swapped, the key the arbiter pins for checkpoints only is recipient-not-party", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const result = underArbiter(w, arbiterRoots(w, w.arbiter, w.other), w.other);
    assert.deepEqual(result, { direct: "recipient-not-party", report: refusedAs("recipient-not-party") });
  });
});

const TRUST_MEMBERS = ["roots", "policy", "recipientPolicy"] as const;
const ROOT_MEMBERS = ["issuer", "payee", "arbiter"] as const;
const POLICY_POSITIONS = ["roots.issuer", "roots.payee", "roots.arbiter", "policy", "recipientPolicy"] as const;

/** `trust` with the policy at `position` replaced by `value`. */
function trustWith(w: World, position: (typeof POLICY_POSITIONS)[number], value: unknown): Record<string, unknown> {
  const t = trust(w);
  if (position.startsWith("roots.")) {
    const roots = { ...(t.roots as Record<string, unknown>) };
    roots[position.slice("roots.".length)] = value;
    t.roots = roots;
  } else {
    t[position] = value;
  }
  return t;
}

describe("hybrid dispute report: trust is the second argument", () => {
  it("roots { issuer, payee, arbiter } of built policies is accepted, and so is { issuer } alone", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    assert.deepEqual(both(input(w), trust(w)), ACCEPTED);
    assert.deepEqual(both(input(w), trust(w, { roots: { issuer: w.issuerPolicy } })), ACCEPTED);
  });

  it("a trust member or a roots member whose value is undefined counts as absent", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const roots = { issuer: w.issuerPolicy, payee: undefined, arbiter: undefined };
    assert.deepEqual(both(input(w, { retention: undefined }), trust(w, { roots, recipientPolicy: undefined })).ok, true);
    assert.deepEqual(both(input(w), trust(w, { policy: undefined })), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(both(input(w), trust(w, { roots: { issuer: undefined, payee: w.payeePolicy } })), refusedAs("hybrid-policy-invalid"));
  });

  it("trust that is not a plain object is hybrid-policy-invalid, before the input is read", () => {
    const log: string[] = [];
    const given = counted({ opening: {}, disclosure: {}, heldReceiptHashes: [] }, log, "input");
    const notPlain: unknown[] = [undefined, null, 1, "trust", [], () => ({}), Object.create({}), new (class Trust {})()];
    if (requirePositiveRuntime()) notPlain.push(world().issuerPolicy);
    for (const value of notPlain) {
      assert.deepEqual(both(given, value), refusedAs("hybrid-policy-invalid"), String(value));
    }
    assert.deepEqual(log, []);
  });

  it("trust with another member, or with a symbol key, is hybrid-policy-invalid, before the input is read", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    assert.deepEqual(both(watched(w, log), trust(w, { pins: {} })), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(both(watched(w, log), trust(w, { [Symbol("policy")]: w.issuerPolicy })), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(log, []);
  });

  it("a non-enumerable member of trust, or of roots, is hybrid-policy-invalid, before the input is read", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    const hiddenPolicy = trust(w);
    Object.defineProperty(hiddenPolicy, "policy", { value: w.issuerPolicy, enumerable: false });
    assert.deepEqual(both(watched(w, log), hiddenPolicy), refusedAs("hybrid-policy-invalid"));
    const roots = { issuer: w.issuerPolicy };
    Object.defineProperty(roots, "arbiter", { value: w.arbiterPolicy, enumerable: false });
    assert.deepEqual(both(watched(w, log), trust(w, { roots })), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(log, []);
  });

  for (const name of TRUST_MEMBERS) {
    it(`a getter on trust.${name} is never called, and the dispute is hybrid-policy-invalid before the input is read`, () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const log: string[] = [];
      const counter = { calls: 0 };
      const t = trust(w);
      Object.defineProperty(t, name, getter(t[name], counter));
      assert.deepEqual(both(watched(w, log), t), refusedAs("hybrid-policy-invalid"));
      assert.equal(counter.calls, 0);
      assert.deepEqual(log, []);
    });
  }

  for (const name of ROOT_MEMBERS) {
    it(`a getter on roots.${name} is never called, and the dispute is hybrid-policy-invalid before the input is read`, () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const log: string[] = [];
      const counter = { calls: 0 };
      const roots: Record<string, unknown> = { issuer: w.issuerPolicy, payee: w.payeePolicy, arbiter: w.arbiterPolicy };
      Object.defineProperty(roots, name, getter(roots[name], counter));
      assert.deepEqual(both(watched(w, log), trust(w, { roots })), refusedAs("hybrid-policy-invalid"));
      assert.equal(counter.calls, 0);
      assert.deepEqual(log, []);
    });
  }

  it("roots that is itself a HybridPolicy is hybrid-policy-invalid, before the input is read", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    assert.deepEqual(both(watched(w, log), trust(w, { roots: w.issuerPolicy })), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(log, []);
  });

  it("roots absent, not a plain object, without issuer, or with another member is hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    const cases: unknown[] = [
      undefined,
      null,
      [w.issuerPolicy],
      Object.create({ issuer: w.issuerPolicy }),
      {},
      { payee: w.payeePolicy },
      { issuer: w.issuerPolicy, other: w.payeePolicy },
      { issuer: w.issuerPolicy, [Symbol("arbiter")]: w.arbiterPolicy },
    ];
    for (const roots of cases) {
      assert.deepEqual(both(watched(w, log), trust(w, { roots })), refusedAs("hybrid-policy-invalid"));
    }
    const noRoots = trust(w);
    delete noRoots.roots;
    assert.deepEqual(both(watched(w, log), noRoots), refusedAs("hybrid-policy-invalid"));
    assert.deepEqual(log, []);
  });

  for (const position of POLICY_POSITIONS) {
    it(`${position} given a plain object or a JSON round trip of a built policy is hybrid-policy-invalid, before the input is read`, () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const built = w.payeePolicy;
      for (const value of [{ mode: "hybrid", issuerId: built.issuerId }, JSON.parse(JSON.stringify(built)) as unknown]) {
        const log: string[] = [];
        assert.deepEqual(both(watched(w, log), trustWith(w, position, value)), refusedAs("hybrid-policy-invalid"));
        assert.deepEqual(log, [], `${position}: no evidence read`);
      }
    });
  }

  it("a throwing or revoked Proxy as trust or as roots is hybrid-policy-invalid, not a throw", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const throwing = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error("ownKeys");
        },
        getPrototypeOf() {
          throw new Error("getPrototypeOf");
        },
      },
    );
    const revocable = Proxy.revocable({}, {});
    revocable.revoke();
    for (const value of [throwing, revocable.proxy]) {
      assert.deepEqual(both(input(w), value), refusedAs("hybrid-policy-invalid"));
      assert.deepEqual(both(input(w), trust(w, { roots: value })), refusedAs("hybrid-policy-invalid"));
    }
  });

  it("trust and roots are read once: one descriptor read per member, and no get", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    const roots = counted({ issuer: w.issuerPolicy, payee: w.payeePolicy, arbiter: w.arbiterPolicy }, log, "roots");
    const t = counted(trust(w, { roots }), log, "trust");
    assert.deepEqual(both(input(w), t), ACCEPTED);
    for (const name of [...TRUST_MEMBERS.map((m) => `trust.${m}`), ...ROOT_MEMBERS.map((m) => `roots.${m}`)]) {
      // `both` makes two calls: one read per member in each.
      assert.equal(log.filter((entry) => entry === `descriptor ${name}`).length, 2, name);
    }
    assert.deepEqual(log.filter((entry) => entry.startsWith("get ")), []);
  });
});

const INPUT_TRUST_NAMES = ["pins", "roots", "policy", "recipientPolicy"] as const;

/** The value a caller could put under a trust name: the very object `trust` holds, or classic pins. */
function trustValue(w: World, name: (typeof INPUT_TRUST_NAMES)[number]): unknown {
  if (name === "pins") return { issuerRootPem: [w.issuer.ed.publicKeyPem], payeeRootPem: [], arbiterPem: [] };
  return trust(w)[name];
}

describe("hybrid dispute report: trust on the input is refused", () => {
  for (const name of INPUT_TRUST_NAMES) {
    it(`an own ${name} member on the input is dispute-trust-not-input, before any evidence is read`, () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const log: string[] = [];
      const given = { ...watchedEvidence(w, log), [name]: trustValue(w, name) };
      assert.deepEqual(both(given, trust(w)), refusedAs("dispute-trust-not-input"));
      assert.deepEqual(log, []);
    });

    it(`an inherited ${name} member on the input is dispute-trust-not-input, before any evidence is read`, () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const log: string[] = [];
      const given = Object.assign(Object.create({ [name]: trustValue(w, name) }) as object, watchedEvidence(w, log));
      assert.deepEqual(both(given, trust(w)), refusedAs("dispute-trust-not-input"));
      assert.deepEqual(log, []);
    });
  }

  it("an accessor named policy on the input is dispute-trust-not-input, and the getter is not called", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const counter = { calls: 0 };
    const given = input(w);
    Object.defineProperty(given, "policy", getter(w.issuerPolicy, counter));
    assert.deepEqual(both(given, trust(w)), refusedAs("dispute-trust-not-input"));
    assert.equal(counter.calls, 0);
  });

  it("a trust name only on Object.prototype is not presented on the input", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const proto = Object.prototype as unknown as Record<string, unknown>;
    try {
      proto.recipientPolicy = w.payeePolicy;
      assert.deepEqual(both(input(w), trust(w)), ACCEPTED);
    } finally {
      delete proto.recipientPolicy;
    }
  });

  it("a recipientPolicy only on Object.prototype is not taken as trust: the retention is retention-signature", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const proto = Object.prototype as unknown as Record<string, unknown>;
    const t = trust(w);
    delete t.recipientPolicy;
    try {
      proto.recipientPolicy = w.payeePolicy;
      assert.deepEqual(both(input(w), t), refusedAs("retention-signature"));
    } finally {
      delete proto.recipientPolicy;
    }
  });
});

describe("hybrid dispute report: retention conversion", () => {
  it("a retention without trust.recipientPolicy is retention-signature", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const t = trust(w);
    delete t.recipientPolicy;
    assert.deepEqual(both(input(w), t), refusedAs("retention-signature"));
  });

  it("the same retention with trust.recipientPolicy is accepted", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    assert.deepEqual(both(input(w), trust(w)), ACCEPTED);
  });

  it("an unpinned retention signer is issuer-key-mismatch for the direct verifier and retention-signature in the report", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record);
    const direct = verifyHybridRecipientRetention(retention, w.record, w.otherPolicy);
    assert.deepEqual({ ok: direct.ok, code: (direct as { code?: string }).code }, { ok: false, code: "issuer-key-mismatch" });
    assert.deepEqual(both(input(w, { retention }), trust(w, { recipientPolicy: w.otherPolicy })), refusedAs("retention-signature"));
  });

  it("retention-until-exceeded whose claims the opened checks read is refused, with empty findings", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { retentionUntilMs: UNTIL + 1 });
    assert.deepEqual(both(input(w, { retention }), trust(w)), refusedAs("retention-until-exceeded"));
  });

  it("retention-until-exceeded listing a claim no opened check reads is the finding recipient-claims-exceed-check", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { retentionUntilMs: UNTIL + 1, claims: ["amount", "payer"] });
    assert.deepEqual(both(input(w, { retention }), trust(w)), CLAIMS_EXCEED);
  });

  it("retention-claim-undisclosed with a claim no opened check reads is the finding recipient-claims-exceed-check", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { claims: ["amount", "payer"] });
    const direct = verifyHybridRecipientRetention(retention, w.record, w.payeePolicy);
    assert.equal((direct as { code?: string }).code, "retention-claim-undisclosed");
    assert.deepEqual(both(input(w, { retention }), trust(w)), CLAIMS_EXCEED);
  });

  it("retention-claim-undisclosed with a claim the opened checks read is refused, with empty findings", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { claims: ["amount", "currency"] });
    assert.deepEqual(both(input(w, { retention }), trust(w)), refusedAs("retention-claim-undisclosed"));
  });

  it("a retention without its ML-DSA half is pq-signature-missing", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const stripped = { hybrid: 1, receipt: w.retention.receipt };
    assert.deepEqual(both(input(w, { retention: stripped }), trust(w)), refusedAs("pq-signature-missing"));
  });

  it("a retention check the opening does not name is retention-check-not-opened", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { checks: ["step-8-match", "totals"] });
    assert.deepEqual(both(input(w, { retention }), trust(w)), refusedAs("retention-check-not-opened"));
  });
});

describe("hybrid dispute report: the structured result", () => {
  it("a refused report has verified: null", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const result = api().verifyDisputeHybridStructured(input(w, { opening: { hybrid: 1, receipt: w.opening.receipt } }), trust(w));
    assert.deepEqual(summary(result.report), refusedAs("pq-signature-missing"));
    assert.equal(result.verified, null);
  });

  it("a findings report has verified: null", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const retention = hybridRetention(w, w.record, { claims: ["amount", "payer"] });
    const result = api().verifyDisputeHybridStructured(input(w, { retention }), trust(w));
    assert.deepEqual(summary(result.report), CLAIMS_EXCEED);
    assert.equal(result.verified, null);
  });

  it("an accepted report carries the verified opening, disclosure, octets, hash, retention, pair, and the trust's sender policy", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const t = trust(w);
    const result = api().verifyDisputeHybridStructured(input(w), t);
    assert.deepEqual(summary(result.report), ACCEPTED);
    const verified = result.verified;
    assert.notEqual(verified, null);
    if (verified === null) return;
    const octets = hexToBytes(w.record.receipt.coseHex);
    assert.deepEqual(verified.opening, w.opening.receipt.claims);
    assert.deepEqual(verified.disclosure, w.record.receipt.claims);
    assert.equal(hex(verified.coseBytes), hex(octets));
    assert.equal(verified.disclosureRecordHash, sha256(octets));
    assert.equal(verified.disclosureRecordHash, disclosureRecordHash(w.record));
    assert.equal(hex(verified.disclosureRecordHashBytes), sha256(octets));
    assert.deepEqual(verified.retention, w.retention.receipt.claims);
    assert.equal(spki(verified.pair.edKey), spki(createPublicKey(w.issuer.ed.publicKeyPem)));
    assert.equal(spki(verified.pair.pqKey), spki(createPublicKey(w.issuer.pq.publicKeyPem)));
    assert.equal(verified.policy, t.policy);
  });

  it("without retention it is a conditional success whose verified.retention is null", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const result = api().verifyDisputeHybridStructured(input(w, { retention: undefined }), trust(w));
    assert.equal(result.report.ok, true);
    assert.equal(result.report.guarantee, "conditional");
    assert.notEqual(result.verified, null);
    assert.equal(result.verified?.retention, null);
    assert.deepEqual(result.verified?.opening, w.opening.receipt.claims);
  });

  it("each input member is read once, by its descriptor, and no getter is called", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const log: string[] = [];
    const disclosure = counted({ ...w.record, receipt: counted({ ...w.record.receipt }, log, "disclosure.receipt") }, log, "disclosure");
    const given = watched(w, log, { disclosure });
    const result = api().verifyDisputeHybridStructured(given, trust(w));
    assert.deepEqual(summary(result.report), ACCEPTED);
    for (const name of ["opening", "disclosure", "retention", "heldReceiptHashes"]) {
      assert.equal(log.filter((entry) => entry === `descriptor input.${name}`).length, 1, name);
    }
    for (const name of ["hybrid", "receipt", "pqCoseHex"]) {
      for (const at of ["opening", "disclosure", "retention"]) {
        assert.equal(log.filter((entry) => entry === `descriptor ${at}.${name}`).length, 1, `${at}.${name}`);
      }
    }
    for (const name of ["claims", "coseHex", "publicKeyPem", "encoding", "signature"]) {
      assert.equal(log.filter((entry) => entry === `descriptor disclosure.receipt.${name}`).length, 1, `disclosure.receipt.${name}`);
    }
    const watchedObjects = ["input", "opening", "disclosure", "disclosure.receipt", "retention"];
    assert.deepEqual(
      log.filter((entry) => watchedObjects.some((at) => entry.startsWith(`get ${at}.`))),
      [],
      "no member of a presented object is read by get",
    );
  });
});

describe("hybrid dispute report: the disclosure record note", () => {
  it("names the hybrid dispute functions and dispute-trust-not-input", () => {
    const note = readFileSync(new URL("../spec/notes/disclosure-record.md", import.meta.url), "utf8");
    for (const name of ["verifyDisputeHybrid", "verifyDisputeHybridStructured", "`dispute-trust-not-input`"]) {
      assert.equal(note.includes(name), true, name);
    }
  });
});
