/**
 * verifyDisputeSealed end to end: a signed opening, a disclosure record
 * listing two receipts, a recipient retention statement and one sealed object
 * per receipt, sealed by sealDisclosure and opened through the dispute
 * verification. The dispute report is verifyDispute's; the record's facts come
 * from the structured result; the recipient's KEM key statement is bound to
 * the verified record and opening before anything is opened.
 */
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { describe, it } from "node:test";

import { verifyDispute, type DisputeReport } from "@cedulon/audit";
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  MemoryRecipientHistory,
  MemorySenderHistory,
  STRUCTURAL_CLAIMS,
  sealDisclosure,
  verifyDisputeSealed,
  type HybridRecord,
  type OpenedReceipt,
  type VerifyDisputeSealedOptions,
  type VerifyDisputeSealedResult,
} from "@cedulon/disclosure-hpke";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  keyThumbprint,
  signDisclosureRecord,
  signDisputeOpening,
  signHybridBlindedReceipt,
  signRecipientRetention,
  type DisclosureClaims,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeRoots,
  type RecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";

import { buildCorpus, makeMaterial, runDispute, type CorpusCase, type Material, type Outcome } from "./helpers/dispute-structured-corpus.ts";
import { requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OTHER_DISPUTE,
  OTHER_OPENING,
  acceptedStatus,
  bytesOf,
  checkOptions,
  checked,
  holder,
  provePossession,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";
import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";

/** The five claims a blinded receipt can redact, in the order the issuer writes their disclosures. */
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];
const RETENTION_UNTIL = NOW + 30 * DAY;

type Keys = { publicKeyPem: string; privateKeyPem: string };
/** A party whose Ed25519 key pair is known, so it can also sign 0.22.x dispute objects. */
type Member = Party & { ed: Keys };

function member(): Member {
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  return {
    ed,
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    pin: { ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem },
    thumbprint: keyThumbprint(ed.publicKeyPem),
  };
}

function policyOf(pins: Party["pin"][]): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "dispute-sealed", receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(`${created.code}: ${created.detail}`);
  return created.policy;
}

type Receipt = { hash: string; issued: Uint8Array; pqCoseHex: string; disclosures: readonly Uint8Array[] };
type Row = { receiptHash: string; claims: string[] };

type World = {
  issuer: Member;
  /** Opens the dispute and signs the disclosure record and the sealed objects. */
  sender: Member;
  recipient: Member;
  stranger: Member;
  holderKeys: Keys;
  receiptPolicy: HybridPolicy;
  recordPolicy: HybridPolicy;
  a: Receipt;
  b: Receipt;
  /** The two listed receipt hashes, sorted. */
  hashes: string[];
  /** A authorizes payee and amount, B amount only. */
  rows: Row[];
  opening: DisputeOpening;
  openingHash: string;
  roots: DisputeRoots;
  record: DisclosureRecord;
  retention: RecipientRetention;
};

let made: World | undefined;

function world(): World {
  if (made !== undefined) return made;
  const issuer = member();
  const sender = member();
  const recipient = member();
  const holderKeys = ed25519Pair();
  const receipt = (): Receipt => {
    const signed = signHybridBlindedReceipt(receiptClaims(), issuer.signer, holderKeys.publicKeyPem, issuer.pqSigner);
    return { hash: signed.receiptHash, issued: signed.issued, pqCoseHex: signed.pqCoseHex, disclosures: signed.disclosures };
  };
  const a = receipt();
  const b = receipt();
  const hashes = [a.hash, b.hash].sort();
  const rows = hashes.map((hash) => ({ receiptHash: hash, claims: hash === a.hash ? ["payee", "amount"] : ["amount"] }));
  const opening = signDisputeOpening(
    { disputeId: DISPUTE, receiptHashes: hashes, opener: sender.thumbprint, parties: [recipient.thumbprint], claims: rows, checks: ["manifest-terms"] },
    sender.ed.privateKeyPem,
    sender.ed.publicKeyPem,
  );
  const w0 = { issuer, sender, recipient, hashes, rows, opening, openingHash: disputeOpeningHash(opening) };
  const record = recordOf(w0);
  made = {
    ...w0,
    stranger: member(),
    holderKeys,
    receiptPolicy: policyOf([issuer.pin]),
    recordPolicy: policyOf([sender.pin]),
    a,
    b,
    roots: { issuerRootPem: [sender.ed.publicKeyPem], payeeRootPem: [recipient.ed.publicKeyPem], arbiterPem: [] },
    record,
    retention: retentionOf({ recipient }, record),
  };
  return made;
}

type RecordParts = Pick<World, "sender" | "recipient" | "hashes" | "rows" | "openingHash">;

function recordOf(w: RecordParts, over: Partial<DisclosureClaims> = {}): DisclosureRecord {
  return signDisclosureRecord(
    {
      disputeId: DISPUTE,
      recipient: w.recipient.thumbprint,
      receiptHashes: w.hashes,
      claims: w.rows,
      createdMs: NOW,
      retentionUntilMs: RETENTION_UNTIL,
      openingHash: w.openingHash,
      ...over,
    },
    w.sender.signer,
    w.sender.pqSigner,
  );
}

function retentionOf(w: Pick<World, "recipient">, record: DisclosureRecord, over: Partial<RetentionClaims> = {}): RecipientRetention {
  return signRecipientRetention(
    {
      thumbprint: w.recipient.thumbprint,
      disputeId: DISPUTE,
      claims: ["amount"],
      retentionUntilMs: RETENTION_UNTIL,
      checks: ["manifest-terms"],
      disclosureHash: disclosureRecordHash(record),
      ...over,
    },
    w.recipient.ed.privateKeyPem,
    w.recipient.ed.publicKeyPem,
  );
}

type DisputeInput = Parameters<typeof verifyDispute>[0];

function inputOf(over: Partial<DisputeInput> = {}): DisputeInput {
  const w = world();
  return {
    opening: w.opening,
    disclosure: w.record,
    retention: w.retention,
    pins: w.roots,
    heldReceiptHashes: w.hashes,
    policy: w.recordPolicy,
    ...over,
  };
}

/** A recipient KEM key for one (disputeId, opening), in a fresh recipient history, with its signed statement. */
function keyFor(p: Party, over: { disputeId?: string; openingHash?: Uint8Array } = {}): Promise<KeyHolder> {
  return holder(new MemoryRecipientHistory(), p, { disputeId: DISPUTE, openingHash: bytesOf(world().openingHash), ...over });
}

type Sealed = { key: KeyHolder; sealed: readonly HybridRecord[] };
let sealedMade: Promise<Sealed> | undefined;

/** The sender's side: a proof of possession, a fresh status, and one sealed object per listed receipt. */
function sealedOnce(): Promise<Sealed> {
  sealedMade ??= (async () => {
    const w = world();
    const recipients = new MemoryRecipientHistory();
    const opening = bytesOf(w.openingHash);
    const key = await holder(recipients, w.recipient, { disputeId: DISPUTE, openingHash: opening });
    const history = new MemorySenderHistory();
    const verified = checked(key.statement, checkOptions(w.recipient, { disputeId: DISPUTE, openingHash: opening }));
    await provePossession(history, recipients, key, verified);
    const status = await acceptedStatus(history, w.recipient, verified);
    const byHash = new Map([w.a, w.b].map((r) => [r.hash, r]));
    const result = await sealDisclosure(history, {
      record: {
        recipient: w.recipient.thumbprint,
        disclosureRecordHash: disclosureRecordHash(w.record),
        receiptHashes: w.hashes,
        claims: w.rows,
        retentionUntilMs: RETENTION_UNTIL,
        pair: { edKey: createPublicKey(w.sender.pin.ed25519Spki), pqKey: createPublicKey(w.sender.pin.mlDsa87Spki) },
      },
      disputeId: DISPUTE,
      openingHash: w.openingHash,
      recipientRetentionUntilMs: RETENTION_UNTIL,
      receipts: w.rows.map((row) => {
        const r = byHash.get(row.receiptHash)!;
        return { receiptHash: r.hash, issued: r.issued, pqCoseHex: r.pqCoseHex, disclosures: row.claims.map((name) => r.disclosures[HIDEABLE.indexOf(name)]!) };
      }),
      receiptPolicy: w.receiptPolicy,
      holder: pemSigner(w.holderKeys.privateKeyPem, w.holderKeys.publicKeyPem),
      kemStatement: key.statement,
      kemPins: [w.recipient.pin],
      status,
      signer: w.sender.signer,
      pqSigner: w.sender.pqSigner,
      clock: () => NOW,
    });
    assert.equal(result.ok, true, result.ok ? "" : `${result.code}: ${result.detail}`);
    if (!result.ok) throw new Error("unreachable");
    return { key, sealed: result.sealed };
  })();
  return sealedMade;
}

function optionsOf(key: KeyHolder, over: Partial<VerifyDisputeSealedOptions> = {}): VerifyDisputeSealedOptions {
  return { receiptPolicy: world().receiptPolicy, kemStatement: key.statement, kemPins: [key.party.pin], recipientPrivateKey: key.privateKey, ...over };
}

async function verifyBaseline(input: DisputeInput = inputOf(), over: Partial<VerifyDisputeSealedOptions> = {}): Promise<VerifyDisputeSealedResult> {
  const s = await sealedOnce();
  return verifyDisputeSealed(input, s.sealed, optionsOf(s.key, over));
}

function opened(result: VerifyDisputeSealedResult): readonly OpenedReceipt[] {
  if (!result.ok) assert.fail(result.refusal === null ? `dispute refused: ${JSON.stringify(result.report)}` : `${result.refusal.code}: ${result.refusal.detail}`);
  return result.receipts;
}

function refusalOf(result: VerifyDisputeSealedResult, code: string, detail?: RegExp): void {
  assert.equal(result.ok, false, "refused");
  if (result.ok) return;
  assert.ok(result.refusal !== null, "the dispute verified; the refusal is the opening side's");
  assert.equal(result.refusal.code, code, result.refusal.detail);
  if (detail !== undefined) assert.match(result.refusal.detail, detail);
  assert.equal(result.report.ok, true);
}

/** Per listed receipt, in the record's order: the opened business claims equal the record's row, with the issuer's values. */
function assertRowsOpened(receipts: readonly OpenedReceipt[]): void {
  const w = world();
  assert.deepEqual(
    receipts.map((r) => r.receiptHash),
    w.hashes,
  );
  const issued = receiptClaims();
  for (const row of w.rows) {
    const found = receipts.filter((r) => r.receiptHash === row.receiptHash);
    assert.equal(found.length, 1);
    const claims = found[0]!.claims;
    assert.deepEqual(claims.map((c) => c.name).sort(), [...row.claims].sort());
    for (const claim of claims) {
      assert.equal(STRUCTURAL_CLAIMS.includes(claim.name), false, `${claim.name} is a business claim`);
      assert.equal(claim.value, issued[claim.name as "payee" | "amount"]);
    }
  }
}

describe("verifyDisputeSealed: end to end", () => {
  it("accepts an opening, a record listing two receipts, a retention statement and two sealed objects: the opened business claims equal the record's rows", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const input = inputOf();
    const result = await verifyBaseline(input);
    assert.deepEqual(result.report, verifyDispute(inputOf()));
    assert.equal(result.report.ok, true);
    assert.equal(result.report.guarantee, "unconditional");
    assertRowsOpened(opened(result));
  });

  it("accepts the same objects without a retention statement: conditional, with the 0.22.x warning recipient-retention-unstated", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { retention: _retention, ...withoutRetention } = inputOf();
    const result = await verifyBaseline(withoutRetention);
    assert.deepEqual(result.report, verifyDispute({ ...withoutRetention }));
    assert.equal(result.report.ok, true);
    assert.equal(result.report.guarantee, "conditional");
    assert.deepEqual(
      result.report.warnings.map((x) => x.code),
      ["recipient-retention-unstated"],
    );
    assertRowsOpened(opened(result));
  });
});

type FailedCase = { name: string; refused: string | undefined; input: () => DisputeInput };

/** Dispute inputs whose report's `ok` is false, each reached from the end-to-end world by one change. */
function failedCases(): FailedCase[] {
  const w = () => world();
  return [
    { name: "a disclosure that is not a record", refused: "dispute-shape", input: () => inputOf({ disclosure: {} as DisclosureRecord }) },
    {
      name: "a record without its ML-DSA-87 half",
      refused: "pq-signature-missing",
      input: () => inputOf({ disclosure: { ...w().record, pqCoseHex: "" } }),
    },
    {
      name: "a record verified under a policy that pins another pair",
      refused: "issuer-key-mismatch",
      input: () => inputOf({ policy: policyOf([w().stranger.pin]) }),
    },
    { name: "a listed receipt the verifier does not hold", refused: "opening-unverified", input: () => inputOf({ heldReceiptHashes: [w().hashes[0]!] }) },
    { name: "a record for another disputeId", refused: "dispute-id-mismatch", input: () => inputOf({ disclosure: recordOf(w(), { disputeId: OTHER_DISPUTE }) }) },
    {
      name: "a record for a recipient that is not a party",
      refused: "recipient-not-party",
      input: () => inputOf({ disclosure: recordOf(w(), { recipient: w().stranger.thumbprint }) }),
    },
    {
      name: "a record row with a claim the opening did not request",
      refused: "claim-not-requested",
      input: () => {
        const rows = w().rows.map((row) => ({ receiptHash: row.receiptHash, claims: ["payee", "amount"] }));
        return inputOf({ disclosure: recordOf({ ...w(), rows }) });
      },
    },
    {
      name: "a retention statement that outlives the record",
      refused: "retention-until-exceeded",
      input: () => inputOf({ retention: retentionOf(w(), w().record, { retentionUntilMs: RETENTION_UNTIL + DAY }) }),
    },
    {
      name: "a retention statement for a check the opening did not open",
      refused: "retention-check-not-opened",
      input: () => inputOf({ retention: retentionOf(w(), w().record, { checks: ["totals"] }) }),
    },
    {
      name: "a retention statement for a claim no opened check reads (findings, no refused)",
      refused: undefined,
      input: () => inputOf({ retention: retentionOf(w(), w().record, { claims: ["amount", "x402PaymentRef"] }) }),
    },
  ];
}

describe("verifyDisputeSealed: a failed dispute report is returned as it is and nothing is opened", () => {
  for (const c of failedCases()) {
    it(`${c.name}: ${c.refused ?? "findings"}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const result = await verifyBaseline(c.input());
      const expected = verifyDispute(c.input());
      assert.equal(expected.ok, false);
      assert.equal(expected.refused, c.refused);
      if (c.refused === undefined) assert.ok(expected.findings.length > 0);
      assert.deepEqual(result.report, expected);
      assert.equal(result.ok, false);
      if (result.ok) return;
      assert.equal(result.refusal, null, "nothing was opened or refused on the opening side");
      assert.equal(Object.hasOwn(result, "receipts"), false);
    });
  }
});

describe("verifyDisputeSealed: the record's facts and policy come from the dispute verification", () => {
  /** A valid record of the same dispute that lists receipt A only. */
  function recordOfA(): DisclosureRecord {
    const w = world();
    const rows = w.rows.filter((row) => row.receiptHash === w.a.hash);
    return recordOf({ ...w, hashes: [w.a.hash], rows });
  }

  it("opens by the record the dispute verified: a getter on input.disclosure that answers another record on a second read is read once", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const other = recordOfA();
    const reads = { n: 0 };
    const input = inputOf();
    Object.defineProperty(input, "disclosure", {
      enumerable: true,
      configurable: true,
      get() {
        reads.n += 1;
        return reads.n === 1 ? world().record : other;
      },
    });
    const result = await verifyBaseline(input);
    assert.equal(reads.n, 1);
    assert.deepEqual(result.report, verifyDispute(inputOf()));
    assertRowsOpened(opened(result));
  });

  it("refuses receipt A's sealed object under that other record alone: it was sealed under the verified record's hash (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = await sealedOnce();
    const objectOfA = s.sealed[world().hashes.indexOf(world().a.hash)]!;
    const result = await verifyDisputeSealed(inputOf({ disclosure: recordOfA(), retention: undefined }), [objectOfA], optionsOf(s.key));
    refusalOf(result, "disclosure-open-failed");
  });

  it("verifies the envelopes under the policy the record verified under: a getter on input.policy that answers another policy on a second read is read once", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const another = policyOf([world().stranger.pin]);
    const reads = { n: 0 };
    const input = inputOf();
    Object.defineProperty(input, "policy", {
      enumerable: true,
      configurable: true,
      get() {
        reads.n += 1;
        return reads.n === 1 ? world().recordPolicy : another;
      },
    });
    const result = await verifyBaseline(input);
    assert.equal(reads.n, 1);
    assertRowsOpened(opened(result));
  });

  it("refuses a separate record policy carried in the options, by name (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = await sealedOnce();
    const options = { ...optionsOf(s.key), recordPolicy: world().recordPolicy };
    const result = await verifyDisputeSealed(inputOf(), s.sealed, options as VerifyDisputeSealedOptions);
    refusalOf(result, "disclosure-encoding", /recordPolicy/);
  });
});

describe("verifyDisputeSealed: the recipient's KEM key statement is bound before opening", () => {
  it("accepts the recipient's own statement for this dispute and opening, verified under its own pins", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    assertRowsOpened(opened(await verifyBaseline()));
  });

  it("refuses a statement for another dispute before opening (kem-key-dispute)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const key = await keyFor(world().recipient, { disputeId: OTHER_DISPUTE });
    refusalOf(await verifyBaseline(inputOf(), { kemStatement: key.statement, recipientPrivateKey: key.privateKey }), "kem-key-dispute", /disputeId/);
  });

  it("refuses a statement for another opening of the dispute before opening (kem-key-dispute)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const key = await keyFor(world().recipient, { openingHash: OTHER_OPENING });
    refusalOf(await verifyBaseline(inputOf(), { kemStatement: key.statement, recipientPrivateKey: key.privateKey }), "kem-key-dispute", /opening/);
  });

  it("refuses another recipient's statement under that recipient's pins before opening (disclosure-thumbprint)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const stranger = world().stranger;
    const key = await keyFor(stranger);
    const result = await verifyBaseline(inputOf(), { kemStatement: key.statement, kemPins: [stranger.pin], recipientPrivateKey: key.privateKey });
    refusalOf(result, "disclosure-thumbprint");
  });

  it("refuses the recipient's statement under another party's pins (kem-key-unpinned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await verifyBaseline(inputOf(), { kemPins: [world().stranger.pin] }), "kem-key-unpinned");
  });

  it("refuses the dispute's roots given as kemPins (kem-key-unpinned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await verifyBaseline(inputOf(), { kemPins: world().roots as never }), "kem-key-unpinned");
  });
});

describe("verifyDisputeSealed: malformed options and sealed lists are refused by name before opening", () => {
  async function withOptions(change: (o: Record<string, unknown>) => void): Promise<VerifyDisputeSealedResult> {
    const s = await sealedOnce();
    const options: Record<string, unknown> = { ...optionsOf(s.key) };
    change(options);
    return verifyDisputeSealed(inputOf(), s.sealed, options as VerifyDisputeSealedOptions);
  }

  it("refuses an absent kemStatement (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await withOptions((o) => delete o.kemStatement), "disclosure-encoding", /kemStatement is absent/);
  });

  it("refuses a kemStatement without its ML-DSA-87 half (pq-signature-missing)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await withOptions((o) => (o.kemStatement = { ...(o.kemStatement as HybridRecord), pqCoseHex: "" })), "pq-signature-missing");
  });

  it("refuses absent kemPins (kem-key-unpinned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await withOptions((o) => delete o.kemPins), "kem-key-unpinned", /kemPins is absent/);
  });

  it("refuses an absent recipientPrivateKey (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(await withOptions((o) => delete o.recipientPrivateKey), "disclosure-open-failed", /recipientPrivateKey is absent/);
  });

  it("refuses a recipientPrivateKey of 31 octets before opening (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    refusalOf(
      await withOptions((o) => (o.recipientPrivateKey = (o.recipientPrivateKey as Uint8Array).subarray(1))),
      "disclosure-open-failed",
      /31 octets/,
    );
  });

  it("refuses a recipientPrivateKey behind a getter without calling it (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const calls = { n: 0 };
    const result = await withOptions((o) => {
      const key = o.recipientPrivateKey;
      Object.defineProperty(o, "recipientPrivateKey", {
        enumerable: true,
        configurable: true,
        get() {
          calls.n += 1;
          return key;
        },
      });
    });
    refusalOf(result, "disclosure-open-failed", /accessor/);
    assert.equal(calls.n, 0);
  });

  it("refuses options that are a Proxy (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = await sealedOnce();
    const result = await verifyDisputeSealed(inputOf(), s.sealed, new Proxy(optionsOf(s.key), {}));
    refusalOf(result, "disclosure-encoding", /Proxy/);
  });

  it("refuses a sealed list that is not an array (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = await sealedOnce();
    refusalOf(await verifyDisputeSealed(inputOf(), { 0: s.sealed[0] } as never, optionsOf(s.key)), "disclosure-encoding", /not an array/);
  });

  it("refuses an empty sealed list (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = await sealedOnce();
    refusalOf(await verifyDisputeSealed(inputOf(), [], optionsOf(s.key)), "disclosure-receipt-set");
  });
});

let corpusMade: { m: Material; corpus: CorpusCase[] } | null = null;

function corpus(): { m: Material; corpus: CorpusCase[] } | null {
  if (!requirePositiveRuntime()) return null;
  if (corpusMade === null) {
    const m = makeMaterial();
    corpusMade = { m, corpus: buildCorpus(m) };
  }
  return corpusMade;
}

const FAMILIES = ["fixture", "two-faults", "getter", "throwing-getter", "prototype", "revoked", "changed-prototypes"] as const;

describe("verifyDisputeSealed compatibility: the dispute input is read as verifyDispute reads it", () => {
  for (const family of FAMILIES) {
    it(`${family}: verifyDispute's report and read log, a failed report returned with nothing opened`, async () => {
      const armed = corpus();
      if (armed === null) return;
      const cases = armed.corpus.filter((c) => c.family === family);
      assert.ok(cases.length > 0);
      for (const c of cases) {
        for (const proxy of [false, true]) {
          const id = `${c.id} (${proxy ? "logging proxy" : "plain"})`;
          const old: Outcome<DisputeReport> = runDispute(c, armed.m.policy, proxy, verifyDispute);
          // No sealed object and options that are not an object: an accepted report stops at the options, before any of them is read.
          const run: Outcome<Promise<VerifyDisputeSealedResult>> = runDispute(c, armed.m.policy, proxy, (input) =>
            verifyDisputeSealed(input, [], null as never),
          );
          assert.deepEqual(run.log, old.log, `${id}: read log`);
          const result = await run.result;
          assert.deepEqual(result.report, old.result, id);
          assert.equal(result.ok, false, id);
          if (result.ok) continue;
          if (!old.result.ok) assert.equal(result.refusal, null, `${id}: nothing opened`);
          else assert.equal(result.refusal?.code, "disclosure-encoding", id);
        }
      }
    });
  }
});
