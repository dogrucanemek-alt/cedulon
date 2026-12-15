/**
 * Structured twins of verifyDisclosureRecord (verifyDisclosureRecordWithPair)
 * and verifyDispute (verifyDisputeStructured): what they return beside the
 * old results, and the compatibility corpus that holds the old functions to
 * their results and read logs.
 */
import assert from "node:assert/strict";
import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { verifyDispute, verifyDisputeStructured, type DisputeReport, type DisputeStructuredResult } from "@cedulon/audit";
import { createHybridPolicy, type HybridPolicy } from "@cedulon/cose";
import {
  disclosureRecordHash,
  verifyDisclosureRecord,
  verifyDisclosureRecordWithPair,
  verifyRecipientRetention,
  type DisclosureRecord,
  type DisclosureVerifyResult,
  type DisputeOpening,
  type RecipientRetention,
} from "@cedulon/receipts";

import { testHash } from "./hash-fixtures.ts";
import {
  HASH_A,
  PROTOTYPE_DECOY,
  appliesToRecord,
  buildCorpus,
  disclosureBody,
  logHash,
  makeMaterial,
  recordSummary,
  runDispute,
  runRecord,
  signDisclosure,
  signedOpening,
  signedRetention,
  type CorpusCase,
  type Material,
} from "./helpers/dispute-structured-corpus.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

type FixtureRow = { result: unknown; reads: number; readsHash: string };
type FixtureCase = {
  family: string;
  dispute: { plain: FixtureRow; proxied: FixtureRow };
  record: { plain: FixtureRow; proxied: FixtureRow } | null;
};

const BASE = JSON.parse(
  readFileSync(new URL("./fixtures/dispute-structured-reads-base.json", import.meta.url), "utf8"),
) as { cases: Record<string, FixtureCase> };

let armed: { m: Material; corpus: CorpusCase[] } | null = null;

function material(): { m: Material; corpus: CorpusCase[] } | null {
  if (!requirePositiveRuntime()) return null;
  if (armed === null) {
    const m = makeMaterial();
    armed = { m, corpus: buildCorpus(m) };
  }
  return armed;
}

function caseOf(corpus: readonly CorpusCase[], id: string): CorpusCase {
  const found = corpus.filter((c) => c.id === id);
  assert.equal(found.length, 1, `corpus case ${id}`);
  return found[0]!;
}

function sameKey(actual: KeyObject, pem: string): boolean {
  return actual.equals(createPublicKey(pem));
}

function policyOf(m: Material, pqs: readonly { publicKeyPem: string }[]): HybridPolicy {
  const pairs = pqs.map((pq) => ({ ed25519Spki: m.issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }));
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "dispute-structured",
    receiptPairs: pairs,
    checkpointPairs: pairs,
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

type DisputeTree = {
  opening: DisputeOpening;
  disclosure: DisclosureRecord;
  retention?: RecipientRetention;
  pins: Material["roots"];
  heldReceiptHashes: string[];
  policy: HybridPolicy;
};

function treeOf(c: CorpusCase): DisputeTree {
  return c.tree as DisputeTree;
}

const VERIFIED_FIELDS = [
  "disclosure",
  "opening",
  "coseBytes",
  "disclosureRecordHash",
  "disclosureRecordHashBytes",
  "retention",
  "pair",
] as const;

/** The verified facts are the signed values the record and the statement carry, each an own data property. */
function assertFactsOf(structured: DisputeStructuredResult, tree: DisputeTree, policy: HybridPolicy, pq: string): void {
  assert.equal(structured.report.ok, true);
  const verified = structured.verified;
  if (verified === null) assert.fail("an accepted report carries the verified facts");
  for (const name of VERIFIED_FIELDS) {
    const desc = Object.getOwnPropertyDescriptor(verified, name);
    assert.ok(desc !== undefined && "value" in desc, `${name} is an own data property`);
    assert.notEqual(desc.value, PROTOTYPE_DECOY, `${name} is not a prototype's value`);
  }
  const record = verifyDisclosureRecord(tree.disclosure, tree.opening, policy, tree.pins, tree.heldReceiptHashes);
  if (!record.ok) assert.fail(`the record verifies: ${record.code}`);
  assert.deepEqual(verified.disclosure, record.claims);
  assert.deepEqual(verified.opening, record.opening);
  assert.deepEqual(verified.coseBytes, record.coseBytes);
  assert.equal(verified.disclosureRecordHash, disclosureRecordHash(tree.disclosure));
  assert.equal(verified.disclosureRecordHash, createHash("sha256").update(verified.coseBytes).digest("hex"));
  assert.equal(verified.disclosureRecordHashBytes.byteLength, 32);
  assert.equal(Buffer.from(verified.disclosureRecordHashBytes).toString("hex"), verified.disclosureRecordHash);
  assert.equal(sameKey(verified.pair.edKey, tree.disclosure.receipt.publicKeyPem), true);
  assert.equal(sameKey(verified.pair.pqKey, pq), true);
  if (tree.retention === undefined) {
    assert.equal(verified.retention, null);
  } else {
    const stated = verifyRecipientRetention(tree.retention, tree.disclosure);
    if (!stated.ok) assert.fail(`the statement verifies: ${stated.code}`);
    assert.deepEqual(verified.retention, stated.claims);
  }
}

describe("verifyDisclosureRecordWithPair", () => {
  it("returns the pair that verified the record when the policy pins two pairs sharing one Ed25519 key", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m } = armedNow;
    const pqB = mlDsa87Pair();
    const policy = policyOf(m, [m.pq, pqB]);
    const opening = signedOpening(m);
    for (const [signer, other] of [
      [pqB, m.pq],
      [m.pq, pqB],
    ] as const) {
      const record = signDisclosure(m, disclosureBody(m, opening), false, signer);
      const result = verifyDisclosureRecordWithPair(record, opening, policy, m.roots, [HASH_A]);
      if (!result.ok) assert.fail(`the record verifies: ${result.code}`);
      assert.equal(sameKey(result.pair.pqKey, signer.publicKeyPem), true);
      assert.equal(sameKey(result.pair.pqKey, other.publicKeyPem), false);
      assert.equal(sameKey(result.pair.edKey, m.issuer.publicKeyPem), true);
      const { pair, ...rest } = result;
      assert.equal(typeof pair, "object");
      assert.deepEqual(rest, verifyDisclosureRecord(record, opening, policy, m.roots, [HASH_A]));
    }
  });

  it("takes the pair from the copy it verified, not from a second read of the record", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m } = armedNow;
    const pqB = mlDsa87Pair();
    const policy = policyOf(m, [m.pq, pqB]);
    const opening = signedOpening(m);
    const underA = signDisclosure(m, disclosureBody(m, opening));
    const underB = signDisclosure(m, disclosureBody(m, opening), false, pqB);
    assert.equal(underA.receipt.coseHex, underB.receipt.coseHex);
    assert.notEqual(underA.pqCoseHex, underB.pqCoseHex);
    let reads = 0;
    const answer = () => (reads++ === 0 ? underA.pqCoseHex : underB.pqCoseHex);
    const changing = new Proxy(
      { ...underA },
      {
        get: (target, key, receiver) => (key === "pqCoseHex" ? answer() : Reflect.get(target, key, receiver)),
        getOwnPropertyDescriptor: (target, key) => {
          const desc = Reflect.getOwnPropertyDescriptor(target, key);
          return key === "pqCoseHex" && desc !== undefined ? { ...desc, value: answer() } : desc;
        },
      },
    );
    const result = verifyDisclosureRecordWithPair(changing, opening, policy, m.roots, [HASH_A]);
    if (!result.ok) assert.fail(`the record verifies: ${result.code}`);
    assert.equal(reads, 1);
    assert.equal(sameKey(result.pair.pqKey, m.pq.publicKeyPem), true);
    assert.equal(sameKey(result.pair.pqKey, pqB.publicKeyPem), false);
  });

  it("refuses each refused corpus input with the code verifyDisclosureRecord gives", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    const codes = new Set<string>();
    for (const c of corpus.filter((x) => (x.family === "fixture" || x.family === "two-faults") && appliesToRecord(x))) {
      const old = runRecord(c, m.policy, false, verifyDisclosureRecord).result;
      const twin = runRecord(c, m.policy, false, verifyDisclosureRecordWithPair).result;
      if (old.ok) {
        assert.equal(twin.ok, true, c.id);
        continue;
      }
      assert.deepEqual(twin, old, c.id);
      codes.add(old.code);
    }
    assert.deepEqual(
      [...codes].sort(),
      [
        "claim-not-requested",
        "claim-outside-check",
        "dispute-id-mismatch",
        "dispute-shape",
        "missing-dispute-id",
        "opening-unverified",
        "pq-signature-missing",
        "pq-suite-mismatch",
        "receipt-unheld",
        "recipient-not-party",
        "structural-claim",
      ],
    );
  });
});

describe("verifyDisputeStructured", () => {
  it("returns verifyDispute's report and the verified facts when no retention statement is given", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    const c = caseOf(corpus, "accepted-no-retention");
    const structured = verifyDisputeStructured(c.tree as never);
    assert.deepEqual(structured.report, verifyDispute(c.tree as never));
    assert.equal(structured.report.guarantee, "conditional");
    assertFactsOf(structured, treeOf(c), m.policy, m.pq.publicKeyPem);
  });

  it("returns verifyDispute's report and the verified facts with a retention statement", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    const c = caseOf(corpus, "accepted-retention");
    const structured = verifyDisputeStructured(c.tree as never);
    assert.deepEqual(structured.report, verifyDispute(c.tree as never));
    assert.equal(structured.report.guarantee, "unconditional");
    assertFactsOf(structured, treeOf(c), m.policy, m.pq.publicKeyPem);
  });

  it("returns the pair that verified the record when the policy pins two pairs sharing one Ed25519 key", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m } = armedNow;
    const pqB = mlDsa87Pair();
    const policy = policyOf(m, [m.pq, pqB]);
    const opening = signedOpening(m);
    const disclosure = signDisclosure(m, disclosureBody(m, opening), false, pqB);
    const tree: DisputeTree = {
      opening,
      disclosure,
      retention: signedRetention(m, disclosure),
      pins: m.roots,
      heldReceiptHashes: [HASH_A],
      policy,
    };
    const structured = verifyDisputeStructured(tree);
    assert.deepEqual(structured.report, verifyDispute(tree));
    assertFactsOf(structured, tree, policy, pqB.publicKeyPem);
  });

  it("takes the facts from the signed record, not from unsigned fields presented beside it", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    const tree = treeOf(caseOf(corpus, "accepted-retention"));
    for (const decoy of [testHash("cedulon/decoy-low"), testHash("cedulon/decoy-high")]) {
      const presented = {
        ...tree,
        disclosureRecordHash: decoy,
        verified: { disclosureRecordHash: decoy },
      };
      const structured = verifyDisputeStructured(presented);
      assert.deepEqual(structured.report, verifyDispute(presented));
      assertFactsOf(structured, tree, m.policy, m.pq.publicKeyPem);
      assert.notEqual(structured.verified?.disclosureRecordHash, decoy);
      // Beside the record's own members, the same fields are extra wrapper members: refused.
      const beside = {
        ...tree,
        disclosure: { ...tree.disclosure, disclosureHash: decoy, pair: { edKey: decoy, pqKey: decoy } },
      };
      const refusedBeside = verifyDisputeStructured(beside);
      assert.deepEqual(refusedBeside.report, verifyDispute(beside));
      assert.equal(refusedBeside.report.refused, "pq-suite-mismatch");
      assert.equal(refusedBeside.verified, null);
    }
  });

  it("carries no facts on a report with findings and no refused field", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { corpus } = armedNow;
    const c = caseOf(corpus, "findings-claims-exceed-check");
    const structured = verifyDisputeStructured(c.tree as never);
    const old = verifyDispute(c.tree as never);
    assert.deepEqual(structured.report, old);
    assert.equal(old.ok, false);
    assert.equal(Object.hasOwn(old, "refused"), false);
    assert.deepEqual(
      old.findings.map((item) => item.code),
      ["recipient-claims-exceed-check"],
    );
    assert.equal(structured.verified, null);
  });

  it("gives the old report and no facts for each 0.22.x dispute refusal a fixture reaches", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { corpus } = armedNow;
    const refusals = new Set<string>();
    for (const c of corpus.filter((x) => x.family === "fixture" || x.family === "two-faults")) {
      const old = verifyDispute(c.tree as never);
      const structured = verifyDisputeStructured(c.tree as never);
      assert.deepEqual(structured.report, old, c.id);
      if (old.ok) continue;
      assert.equal(structured.verified, null, c.id);
      if (old.refused !== undefined) refusals.add(old.refused);
    }
    assert.deepEqual(
      [...refusals].sort(),
      [
        "claim-not-requested",
        "claim-outside-check",
        "dispute-id-mismatch",
        "dispute-shape",
        "missing-dispute-id",
        "opening-unverified",
        "pq-signature-missing",
        "pq-suite-mismatch",
        "receipt-unheld",
        "recipient-not-party",
        "retention-check-not-opened",
        "retention-claim-undisclosed",
        "retention-dispute-mismatch",
        "retention-record-hash",
        "retention-signature",
        "retention-thumbprint-mismatch",
        "retention-until-exceeded",
        "structural-claim",
      ],
    );
  });
});

const FAMILIES = [
  "fixture",
  "two-faults",
  "getter",
  "throwing-getter",
  "prototype",
  "revoked",
  "changed-prototypes",
] as const;

function assertNoPrototypeWrites(log: readonly string[], id: string): void {
  assert.deepEqual(
    log.filter((entry) => entry.startsWith("Object.prototype set")),
    [],
    `${id}: no value is written through Object.prototype`,
  );
}

describe("compatibility corpus: the twins against the old functions in this tree", () => {
  for (const family of FAMILIES) {
    it(`${family}: verifyDisclosureRecordWithPair gives verifyDisclosureRecord's result and read log`, () => {
      const armedNow = material();
      if (armedNow === null) return;
      const { m, corpus } = armedNow;
      const cases = corpus.filter((c) => c.family === family && appliesToRecord(c));
      assert.ok(cases.length > 0);
      for (const c of cases) {
        for (const proxy of [false, true]) {
          const id = `${c.id} (${proxy ? "logging proxy" : "plain"})`;
          const old = runRecord(c, m.policy, proxy, verifyDisclosureRecord);
          const twin = runRecord(c, m.policy, proxy, verifyDisclosureRecordWithPair);
          assert.deepEqual(twin.log, old.log, `${id}: read log`);
          assertNoPrototypeWrites(twin.log, id);
          const oldResult: DisclosureVerifyResult = old.result;
          if (!oldResult.ok) {
            assert.deepEqual(twin.result, oldResult, id);
            continue;
          }
          if (!twin.result.ok) assert.fail(`${id}: refused ${twin.result.code}`);
          const { pair, ...rest } = twin.result;
          assert.deepEqual(rest, oldResult, id);
          const desc = Object.getOwnPropertyDescriptor(twin.result, "pair");
          assert.ok(desc !== undefined && "value" in desc && desc.value !== PROTOTYPE_DECOY, `${id}: own pair`);
          assert.equal(sameKey(pair.pqKey, m.pq.publicKeyPem), true, id);
        }
      }
    });

    it(`${family}: verifyDisputeStructured gives verifyDispute's report and read log`, () => {
      const armedNow = material();
      if (armedNow === null) return;
      const { m, corpus } = armedNow;
      const cases = corpus.filter((c) => c.family === family);
      assert.ok(cases.length > 0);
      for (const c of cases) {
        for (const proxy of [false, true]) {
          const id = `${c.id} (${proxy ? "logging proxy" : "plain"})`;
          const old = runDispute(c, m.policy, proxy, verifyDispute);
          const twin = runDispute(c, m.policy, proxy, verifyDisputeStructured);
          assert.deepEqual(twin.log, old.log, `${id}: read log`);
          assertNoPrototypeWrites(twin.log, id);
          const oldReport: DisputeReport = old.result;
          assert.deepEqual(twin.result.report, oldReport, id);
          if (!oldReport.ok) {
            assert.equal(twin.result.verified, null, id);
            continue;
          }
          if (c.tree !== null && typeof c.tree === "object" && c.at === "") {
            assertFactsOf(twin.result, treeOf(c), m.policy, m.pq.publicKeyPem);
          } else {
            assert.notEqual(twin.result.verified, null, id);
          }
        }
      }
    });
  }
});

/**
 * The base's read log, from a log of this tree. Since the base, a disclosure's
 * key list is read once after its members (`ownKeys disclosure`), so that a
 * wrapper member other than `hybrid`, `receipt` and `pqCoseHex` is refused as
 * pq-hybrid-01 requires. That one read is the only added read: it is removed
 * here, and every other read must equal the base's. The added read is there at
 * most once, and only after the three members were read.
 */
function baseReadsOf(log: readonly string[], id: string): string[] {
  const entry = "ownKeys disclosure";
  const at = log.indexOf(entry);
  if (at < 0) return [...log];
  assert.equal(log.lastIndexOf(entry), at, `${id}: one key-list read`);
  for (const member of ["hybrid", "receipt", "pqCoseHex"]) {
    const read = log.findIndex((line) => line.startsWith("getOwnPropertyDescriptor disclosure ") && line.endsWith(` ${member}`));
    assert.ok(read >= 0 && read < at, `${id}: ${member} read before the key list`);
  }
  return [...log.slice(0, at), ...log.slice(at + 1)];
}

describe("compatibility corpus: the old functions against the base", () => {
  it("the base fixture names every corpus case", () => {
    const armedNow = material();
    if (armedNow === null) return;
    assert.deepEqual(
      armedNow.corpus.map((c) => c.id),
      Object.keys(BASE.cases),
    );
  });

  it("verifyDisclosureRecord gives the base's result and read log on every corpus input", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    let compared = 0;
    for (const c of corpus) {
      const expected = BASE.cases[c.id]!;
      if (!appliesToRecord(c)) {
        assert.equal(expected.record, null, c.id);
        continue;
      }
      for (const mode of ["plain", "proxied"] as const) {
        const run = runRecord(c, m.policy, mode === "proxied", verifyDisclosureRecord);
        const want = expected.record![mode];
        const reads = baseReadsOf(run.log, `${c.id} (${mode})`);
        assert.deepEqual(recordSummary(run.result), want.result, `${c.id} (${mode})`);
        assert.equal(reads.length, want.reads, `${c.id} (${mode}): reads`);
        assert.equal(logHash(reads), want.readsHash, `${c.id} (${mode}): read log`);
        compared += 1;
      }
    }
    assert.ok(compared > 300);
  });

  it("verifyDispute gives the base's report and read log on every corpus input", () => {
    const armedNow = material();
    if (armedNow === null) return;
    const { m, corpus } = armedNow;
    for (const c of corpus) {
      const expected = BASE.cases[c.id]!;
      for (const mode of ["plain", "proxied"] as const) {
        const run = runDispute(c, m.policy, mode === "proxied", verifyDispute);
        const want = expected.dispute[mode];
        const reads = baseReadsOf(run.log, `${c.id} (${mode})`);
        assert.deepEqual(JSON.parse(JSON.stringify(run.result)), want.result, `${c.id} (${mode})`);
        assert.equal(reads.length, want.reads, `${c.id} (${mode}): reads`);
        assert.equal(logHash(reads), want.readsHash, `${c.id} (${mode}): read log`);
      }
    }
  });
});
