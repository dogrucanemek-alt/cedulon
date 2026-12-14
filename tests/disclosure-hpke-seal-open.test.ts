import assert from "node:assert/strict";
import { createPublicKey, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { cborMap, createHybridPolicy, decodeCbor, encodeCbor, pemSigner, verifyHybridEnvelope, type CborVal, type HybridPolicy } from "@cedulon/cose";
import {
  CTY_SEALED_DISCLOSURE,
  MemoryRecipientHistory,
  MemorySenderHistory,
  STRUCTURAL_CLAIMS,
  encodeSealedPlaintext,
  openEncrypt0,
  openSealedDisclosure,
  sealDisclosure,
  type AcceptedKemKeyStatus,
  type HybridRecord,
  type KemStatementClaims,
  type OpenSealedDisclosureInput,
  type OpenedReceipt,
  type SealDisclosureInput,
  type SealRecordFacts,
  type VerifiedKemStatement,
} from "@cedulon/disclosure-hpke";
import { presentBlindedReceipt, signHybridBlindedReceipt, type BlindedSignOptions } from "@cedulon/receipts";
import { assemble, encStructure, outcome, protectedBytes, rawSuite, requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OPENING,
  OTHER_OPENING,
  acceptedStatus,
  bytesOf,
  checkOptions,
  checked,
  hexOf,
  holder,
  party,
  provePossession,
  signRaw,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";
import { ed25519Pair, receiptClaims } from "./pq-fixtures.ts";

/** The five claims a blinded receipt can redact, in the order the issuer writes their disclosures. */
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];
const RECORD_HASH = "4d".repeat(32);
const OTHER_RECORD_HASH = "4e".repeat(32);

type Receipt = {
  readonly hash: string;
  readonly issued: Uint8Array;
  readonly pqCoseHex: string;
  readonly redacted: readonly string[];
  disclosure(name: string): Uint8Array;
};

type World = {
  issuer: Party;
  sender: Party;
  /** Shares the sender's Ed25519 key, with another ML-DSA-87 key; the record policy pins both. */
  senderTwin: Party;
  stranger: Party;
  recipient: Party;
  holderSigner: ReturnType<typeof pemSigner>;
  receiptPolicy: HybridPolicy;
  recordPolicy: HybridPolicy;
  a: Receipt;
  b: Receipt;
  /** A receipt that redacts only `amount`: payer, payee, currency and reference stay in the clear. */
  clear: Receipt;
};

let made: World | undefined;

function policyOf(pins: Party["pin"][]): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "seal-open", receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(`${created.code}: ${created.detail}`);
  return created.policy;
}

function world(): World {
  if (made !== undefined) return made;
  const issuer = party("seal-issuer");
  const keys = ed25519Pair();
  const holderSigner = pemSigner(keys.privateKeyPem, keys.publicKeyPem);
  const receipt = (options?: BlindedSignOptions): Receipt => {
    const signed = signHybridBlindedReceipt(receiptClaims(), issuer.signer, keys.publicKeyPem, issuer.pqSigner, options);
    const redacted = options?.redactable ?? HIDEABLE;
    return {
      hash: signed.receiptHash,
      issued: signed.issued,
      pqCoseHex: signed.pqCoseHex,
      redacted,
      disclosure: (name) => {
        const index = redacted.indexOf(name);
        if (index < 0) throw new Error(`${name} is not redacted`);
        return signed.disclosures[index]!;
      },
    };
  };
  made = {
    issuer,
    sender: party("seal-sender"),
    senderTwin: party("seal-sender-twin", "seal-sender"),
    stranger: party("seal-stranger"),
    recipient: party("seal-recipient"),
    holderSigner,
    receiptPolicy: policyOf([issuer.pin]),
    recordPolicy: policyOf([party("seal-sender").pin, party("seal-sender-twin", "seal-sender").pin]),
    a: receipt(),
    b: receipt(),
    clear: receipt({ redactable: ["amount"] }),
  };
  return made;
}

/** A receipt with the claims its row authorizes; `disclosed` names the disclosures given, by default the authorized redacted ones. */
type Entry = { receipt: Receipt; row: string[]; disclosed?: string[] };

function recordFacts(entries: Entry[], over: Partial<SealRecordFacts> = {}): SealRecordFacts {
  const w = world();
  const rows = entries.map((e) => ({ receiptHash: e.receipt.hash, claims: e.row }));
  return {
    recipient: w.recipient.thumbprint,
    disclosureRecordHash: RECORD_HASH,
    receiptHashes: rows.map((row) => row.receiptHash).sort(),
    claims: rows,
    retentionUntilMs: NOW + 30 * DAY,
    pair: { edKey: createPublicKey(w.sender.pin.ed25519Spki), pqKey: createPublicKey(w.sender.pin.mlDsa87Spki) },
    ...over,
  };
}

function disclosuresOf(e: Entry): Uint8Array[] {
  const names = e.disclosed ?? e.row.filter((name) => e.receipt.redacted.includes(name));
  return names.map((name) => e.receipt.disclosure(name));
}

/** The sender's side for one recipient key: a key the recipient generated, its verified statement, a passed proof and a fresh status. */
type Prepared = { key: KeyHolder; verified: VerifiedKemStatement; status: AcceptedKemKeyStatus };

async function prepare(
  history: MemorySenderHistory,
  recipients: MemoryRecipientHistory,
  p: Party,
  over: Partial<KemStatementClaims> = {},
  prove = true,
): Promise<Prepared> {
  const key = await holder(recipients, p, over);
  const verified = checked(key.statement, checkOptions(p, over));
  if (prove) await provePossession(history, recipients, key, verified);
  const status = await acceptedStatus(history, p, verified);
  return { key, verified, status };
}

function sealInput(prepared: Prepared, entries: Entry[], over: Partial<SealDisclosureInput> = {}): SealDisclosureInput {
  const w = world();
  return {
    record: recordFacts(entries),
    disputeId: DISPUTE,
    openingHash: hexOf(OPENING),
    recipientRetentionUntilMs: NOW + 30 * DAY,
    receipts: entries.map((e) => ({ receiptHash: e.receipt.hash, issued: e.receipt.issued, pqCoseHex: e.receipt.pqCoseHex, disclosures: disclosuresOf(e) })),
    receiptPolicy: w.receiptPolicy,
    holder: w.holderSigner,
    kemStatement: prepared.key.statement,
    kemPins: [prepared.key.party.pin],
    status: prepared.status,
    signer: w.sender.signer,
    pqSigner: w.sender.pqSigner,
    clock: () => NOW,
    ...over,
  };
}

function openInput(prepared: Prepared, facts: SealRecordFacts, sealed: readonly unknown[], over: Partial<OpenSealedDisclosureInput> = {}): OpenSealedDisclosureInput {
  const w = world();
  const { retentionUntilMs: _retention, ...record } = facts;
  return {
    record,
    recordPolicy: w.recordPolicy,
    receiptPolicy: w.receiptPolicy,
    kemStatementHash: hexOf(prepared.verified.kemStatementHash),
    recipientPrivateKey: prepared.key.privateKey,
    sealed,
    ...over,
  };
}

function expectCode(result: { ok: true } | { ok: false; code: string; detail: string }, code: string, detail?: RegExp): void {
  assert.equal(outcome(result), code, result.ok ? "accepted" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

/** The two receipts of the end-to-end case: A authorizes payee and amount, B amount only, every claim of both redacted. */
function twoReceipts(): Entry[] {
  const w = world();
  return [
    { receipt: w.a, row: ["payee", "amount"] },
    { receipt: w.b, row: ["amount"] },
  ];
}

type Baseline = { history: MemorySenderHistory; prepared: Prepared; facts: SealRecordFacts; sealed: readonly HybridRecord[] };
let baselineMade: Promise<Baseline> | undefined;

/** One accepted seal of the two receipts, shared by the opening cases (opening changes no state). */
function baseline(): Promise<Baseline> {
  baselineMade ??= (async () => {
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const entries = twoReceipts();
    const result = await sealDisclosure(history, sealInput(prepared, entries));
    assert.equal(result.ok, true, result.ok ? "" : `${result.code}: ${result.detail}`);
    if (!result.ok) throw new Error("unreachable");
    return { history, prepared, facts: recordFacts(entries), sealed: result.sealed };
  })();
  return baselineMade;
}

/** The sealed object of the baseline for one receipt, found by the order of the record's receiptHashes. */
async function sealedFor(receipt: Receipt): Promise<HybridRecord> {
  const base = await baseline();
  return base.sealed[base.facts.receiptHashes.indexOf(receipt.hash)]!;
}

type Forge = {
  receipt: Receipt;
  /** The presentation sealed inside; by default the receipt presented for the recipient with its row's disclosures. */
  presentation?: Uint8Array;
  disclosures?: Uint8Array[];
  aud?: string;
  /** The whole plaintext, when a test writes it itself. */
  plaintext?: Uint8Array;
  /** The protected receiptHash, by default the receipt's. */
  receiptHash?: string;
  kid?: string;
  extraProtected?: Array<[CborVal, CborVal]>;
  alg?: number;
  ek?: (ek: Uint8Array) => Uint8Array;
  signer?: Party;
};

/** A sealed object written without `sealDisclosure`, so a test can put in it what the sealer would refuse, signed by the record's pair by default. */
async function forge(spec: Forge): Promise<{ object: HybridRecord; encrypt0: Uint8Array }> {
  const w = world();
  const base = await baseline();
  const presentation =
    spec.presentation ??
    presentBlindedReceipt(spec.receipt.issued, spec.disclosures ?? [], w.holderSigner, { aud: spec.aud ?? w.recipient.thumbprint });
  let plaintext = spec.plaintext;
  if (plaintext === undefined) {
    const encoded = encodeSealedPlaintext({ presentation, pqHalf: bytesOf(spec.receipt.pqCoseHex) });
    assert.equal(encoded.ok, true);
    if (!encoded.ok) throw new Error("unreachable");
    plaintext = encoded.plaintext;
  }
  const entries: Array<[CborVal, CborVal]> = [
    [1, spec.alg ?? -65601],
    [4, new Uint8Array(Buffer.from(spec.kid ?? w.recipient.thumbprint, "utf8"))],
    [-71001, base.prepared.verified.kemStatementHash],
    [-71002, bytesOf(spec.receiptHash ?? spec.receipt.hash)],
    ...(spec.extraProtected ?? []),
  ];
  const header = protectedBytes(entries);
  const suite = rawSuite();
  const key = await suite.DeserializePublicKey(base.prepared.key.publicKey);
  const sealed = await suite.Seal(key, plaintext, { aad: encStructure(header, bytesOf(RECORD_HASH)), info: new Uint8Array(0) });
  const ek = spec.ek ? spec.ek(sealed.encapsulatedSecret) : sealed.encapsulatedSecret;
  const encrypt0 = assemble(header, cborMap([[-4, ek]]), sealed.ciphertext);
  return { object: signRaw(spec.signer ?? w.sender, encrypt0, CTY_SEALED_DISCLOSURE), encrypt0 };
}

/** Open the baseline record with the object for receipt A replaced. */
async function openWithA(object: unknown): Promise<Awaited<ReturnType<typeof openSealedDisclosure>>> {
  const base = await baseline();
  return openSealedDisclosure(openInput(base.prepared, base.facts, [object, await sealedFor(world().b)]));
}

function businessNames(claims: readonly { name: string }[]): string[] {
  return claims.map((claim) => claim.name).filter((name) => !STRUCTURAL_CLAIMS.includes(name)).sort();
}

/** A plaintext map with the given presentation array and pad, written without the encoder. */
function plaintextOf(pair: Uint8Array[], pad: Uint8Array | undefined): Uint8Array {
  const entries: Array<[CborVal, CborVal]> = [[-71011, pair]];
  if (pad !== undefined) entries.push([-71012, pad]);
  return new Uint8Array(encodeCbor(cborMap(entries)));
}

/** The smallest pad that makes the plaintext a multiple of 1024 octets. */
function fittingPad(pair: Uint8Array[]): Uint8Array {
  for (let length = 0; length < 1300; length += 1) {
    if (plaintextOf(pair, new Uint8Array(length)).length % 1024 === 0) return new Uint8Array(length);
  }
  throw new Error("no pad fits");
}

describe("disclosure-hpke seal and open: one sealed object per receipt, end to end", () => {
  it("seals two receipts with a subset authorized for each and opens them: the claim lists equal the record's rows", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    assert.equal(base.sealed.length, 2);
    const opened = await openSealedDisclosure(openInput(base.prepared, base.facts, base.sealed));
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    assert.deepEqual(
      opened.receipts.map((r) => r.receiptHash),
      base.facts.receiptHashes,
    );
    for (const row of base.facts.claims) {
      const receipt: OpenedReceipt | undefined = opened.receipts.find((r) => r.receiptHash === row.receiptHash);
      assert.ok(receipt !== undefined);
      assert.deepEqual(businessNames(receipt.claims), [...row.claims].sort());
    }
  });

  it("accepts the same objects presented in reverse order, with the same result", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const inOrder = await openSealedDisclosure(openInput(base.prepared, base.facts, base.sealed));
    const reversed = await openSealedDisclosure(openInput(base.prepared, base.facts, [...base.sealed].reverse()));
    assert.equal(reversed.ok, true, reversed.ok ? "" : `${reversed.code}: ${reversed.detail}`);
    assert.deepEqual(reversed, inOrder);
  });

  it("seals one hybrid receipt with every claim disclosed in a padded plaintext under 14336 octets", async (t) => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const entries: Entry[] = [{ receipt: w.a, row: [...HIDEABLE] }];
    const result = await sealDisclosure(history, sealInput(prepared, entries));
    assert.equal(result.ok, true, result.ok ? "" : `${result.code}: ${result.detail}`);
    if (!result.ok) return;
    const object = result.sealed[0]!;
    const encrypt0 = (decodeCbor(bytesOf(object.receipt.coseHex)) as CborVal[])[2] as Uint8Array;
    const opened = await openEncrypt0(encrypt0, {
      recipientPrivateKey: prepared.key.privateKey,
      kid: w.recipient.thumbprint,
      kemStatementHash: prepared.verified.kemStatementHash,
      receiptHash: bytesOf(w.a.hash),
      externalAad: bytesOf(RECORD_HASH),
    });
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    t.diagnostic(`padded plaintext ${opened.plaintext.length} octets; COSE_Encrypt0 ${encrypt0.length} octets; envelope classic half ${object.receipt.coseHex.length / 2} octets`);
    assert.equal(opened.plaintext.length % 1024, 0);
    assert.ok(opened.plaintext.length < 14336, `padded plaintext is ${opened.plaintext.length} octets`);
    const all = await openSealedDisclosure(openInput(prepared, recordFacts(entries), result.sealed));
    assert.equal(all.ok, true, all.ok ? "" : `${all.code}: ${all.detail}`);
  });
});

describe("disclosure-hpke seal: refusals", () => {
  it("refuses a sender whose Ed25519 key is not the record's before any receipt (disclosure-envelope-unsigned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const result = await sealDisclosure(history, sealInput(prepared, twoReceipts(), { signer: w.stranger.signer }));
    expectCode(result, "disclosure-envelope-unsigned", /both halves/);
    const kemKeyHash = hexOf(prepared.verified.kemKeyHash);
    assert.equal(await history.transaction((state) => ({ writes: [], result: state.key(kemKeyHash) })), undefined);
  });

  it("refuses a sender with the record's Ed25519 key and another ML-DSA-87 key (disclosure-envelope-unsigned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const result = await sealDisclosure(history, sealInput(prepared, twoReceipts(), { pqSigner: w.senderTwin.pqSigner }));
    expectCode(result, "disclosure-envelope-unsigned", /both halves/);
  });

  it("is all or nothing: the second receipt fails its claim scope, no object is returned, the first receipt's history entry stays", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const [first, second] = [w.a, w.b].sort((x, y) => (x.hash < y.hash ? -1 : 1));
    // The second receipt in the record's order authorizes payer, which the sender does not disclose.
    const entries: Entry[] = [
      { receipt: first!, row: ["amount"] },
      { receipt: second!, row: ["amount", "payer"], disclosed: ["amount"] },
    ];
    const kemKeyHash = hexOf(prepared.verified.kemKeyHash);
    const read = () => history.transaction((state) => ({ writes: [], result: { key: state.key(kemKeyHash), opening: state.opening(DISPUTE) } }));
    assert.deepEqual(await read(), { key: undefined, opening: undefined });
    const result = await sealDisclosure(history, sealInput(prepared, entries));
    expectCode(result, "disclosure-claim-set", new RegExp(`receipt ${second!.hash}`));
    assert.equal(Object.hasOwn(result, "sealed"), false);
    assert.deepEqual(await read(), {
      key: {
        disputeId: DISPUTE,
        openingHash: hexOf(OPENING),
        statementHash: hexOf(prepared.verified.kemStatementHash),
        identity: prepared.verified.signer.identity,
      },
      opening: hexOf(OPENING),
    });
  });

  it("refuses a seal for which no proof of possession passed for that key and identity (kem-key-pop-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient, {}, false);
    expectCode(await sealDisclosure(history, sealInput(prepared, twoReceipts())), "kem-key-pop-failed");
  });

  it("refuses a KEM key statement made for another opening of the dispute (kem-key-dispute)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient, { openingHash: OTHER_OPENING });
    expectCode(await sealDisclosure(history, sealInput(prepared, twoReceipts())), "kem-key-dispute", /another opening/);
  });

  it("refuses a second valid seal with the same disputeId, another opening and another KEM key (dispute-id-ambiguous through commitSeal)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const recipients = new MemoryRecipientHistory();
    const first = await prepare(history, recipients, w.recipient);
    expectCode(await sealDisclosure(history, sealInput(first, twoReceipts())), "ok");
    const other = { openingHash: OTHER_OPENING };
    const second = await prepare(history, recipients, w.recipient, other);
    const result = await sealDisclosure(history, sealInput(second, twoReceipts(), { openingHash: hexOf(OTHER_OPENING) }));
    expectCode(result, "dispute-id-ambiguous");
  });

  it("accepts a seal to an authorized party with its own key, and refuses that party's statement under another party's record (disclosure-thumbprint)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const q = party("seal-recipient-q");
    const history = new MemorySenderHistory();
    const recipients = new MemoryRecipientHistory();
    const forQ = await prepare(history, recipients, q);
    const own = sealInput(forQ, twoReceipts(), { record: recordFacts(twoReceipts(), { recipient: q.thumbprint }) });
    expectCode(await sealDisclosure(history, own), "ok");
    const swapped = sealInput(forQ, twoReceipts(), { kemPins: [w.recipient.pin, q.pin] });
    expectCode(await sealDisclosure(history, swapped), "disclosure-thumbprint");
  });

  it("refuses a receipt that shows an unauthorized claim in the clear (disclosure-clear-claim-unauthorized)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const result = await sealDisclosure(history, sealInput(prepared, [{ receipt: world().clear, row: ["amount"] }]));
    expectCode(result, "disclosure-clear-claim-unauthorized");
  });

  it("refuses a receipt without its ML-DSA-87 half (pq-signature-missing)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const input = sealInput(prepared, twoReceipts());
    const receipts = input.receipts.map((r, i) => (i === 0 ? { ...r, pqCoseHex: "" } : r));
    expectCode(await sealDisclosure(history, { ...input, receipts }), "pq-signature-missing");
  });

  it("refuses a disclosure moved from another receipt (disclosure-digest-mismatch)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const entries: Entry[] = [{ receipt: w.a, row: ["amount"], disclosed: [] }];
    const input = sealInput(prepared, entries);
    const receipts = [{ ...input.receipts[0]!, disclosures: [w.b.disclosure("amount")] }];
    expectCode(await sealDisclosure(history, { ...input, receipts }), "disclosure-digest-mismatch");
  });

  for (const [label, disclosed] of [
    ["an extra claim", ["payee", "amount", "payer"]],
    ["a missing claim", ["amount"]],
    ["a repeated claim", ["payee", "amount", "amount"]],
  ] as const) {
    it(`refuses ${label} against the record's row (disclosure-claim-set)`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const w = world();
      const history = new MemorySenderHistory();
      const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
      const entries: Entry[] = [{ receipt: w.a, row: ["payee", "amount"], disclosed: [...disclosed] }];
      expectCode(await sealDisclosure(history, sealInput(prepared, entries)), "disclosure-claim-set");
    });
  }

  it("refuses a receipt list that names a receipt the record does not list (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), w.recipient);
    const input = sealInput(prepared, twoReceipts(), { record: recordFacts([{ receipt: w.a, row: ["payee", "amount"] }]) });
    expectCode(await sealDisclosure(history, input), "disclosure-receipt-set", /does not list/);
  });
});

describe("disclosure-hpke open: the content of a sealed object", () => {
  it("refuses re-sealed forged content under the same record (disclosure-digest-mismatch)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const [salt, , key] = decodeCbor(w.a.disclosure("amount")) as CborVal[];
    const forged = new Uint8Array(encodeCbor([salt!, "999", key!]));
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), forged] });
    expectCode(await openWithA(object), "disclosure-digest-mismatch");
  });

  it("refuses a disclosure moved from another receipt (disclosure-digest-mismatch)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.b.disclosure("amount")] });
    expectCode(await openWithA(object), "disclosure-digest-mismatch");
  });

  it("accepts a forged-path object that holds exactly the row's disclosures", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")] });
    expectCode(await openWithA(object), "ok");
  });

  for (const [label, names] of [
    ["an extra claim", ["payee", "amount", "payer"]],
    ["a missing claim", ["amount"]],
    ["a repeated claim", ["payee", "amount", "amount"]],
  ] as const) {
    it(`refuses ${label} after opening (disclosure-claim-set)`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const w = world();
      const { object } = await forge({ receipt: w.a, disclosures: names.map((name) => w.a.disclosure(name)) });
      expectCode(await openWithA(object), "disclosure-claim-set");
    });
  }

  it("refuses an unauthorized claim left in the clear after opening (disclosure-clear-claim-unauthorized)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const base = await baseline();
    const facts = recordFacts([{ receipt: w.clear, row: ["amount"] }]);
    const { object } = await forge({ receipt: w.clear, disclosures: [w.clear.disclosure("amount")] });
    expectCode(await openSealedDisclosure(openInput(base.prepared, facts, [object])), "disclosure-clear-claim-unauthorized");
  });

  it("refuses a sealed presentation without its ML-DSA-87 half, otherwise padded (pq-signature-missing)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const presentation = presentBlindedReceipt(w.a.issued, [w.a.disclosure("payee"), w.a.disclosure("amount")], w.holderSigner, { aud: w.recipient.thumbprint });
    const plaintext = plaintextOf([presentation], fittingPad([presentation]));
    assert.equal(plaintext.length % 1024, 0);
    expectCode(await openWithA((await forge({ receipt: w.a, plaintext })).object), "pq-signature-missing");
  });

  it("keeps part 1's order: a missing PQ half with a wrong pad is pq-signature-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const presentation = presentBlindedReceipt(w.a.issued, [w.a.disclosure("amount")], w.holderSigner, { aud: w.recipient.thumbprint });
    const plaintext = plaintextOf([presentation], new Uint8Array(5));
    expectCode(await openWithA((await forge({ receipt: w.a, plaintext })).object), "pq-signature-missing");
  });

  it("keeps part 1's order: a missing PQ half with no pad member is disclosure-padding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const presentation = presentBlindedReceipt(w.a.issued, [w.a.disclosure("amount")], w.holderSigner, { aud: w.recipient.thumbprint });
    expectCode(await openWithA((await forge({ receipt: w.a, plaintext: plaintextOf([presentation], undefined) })).object), "disclosure-padding");
  });

  it("refuses a presentation with its PQ half and a wrong pad (disclosure-padding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const presentation = presentBlindedReceipt(w.a.issued, [w.a.disclosure("amount")], w.holderSigner, { aud: w.recipient.thumbprint });
    const plaintext = plaintextOf([presentation, bytesOf(w.a.pqCoseHex)], new Uint8Array(5));
    expectCode(await openWithA((await forge({ receipt: w.a, plaintext })).object), "disclosure-padding");
  });

  it("refuses an issued receipt sealed without a Key Binding Token (missing-kbt)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    expectCode(await openWithA((await forge({ receipt: w.a, presentation: w.a.issued })).object), "missing-kbt");
  });

  it("refuses a Key Binding Token for another audience (kbt-aud)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const disclosures = [w.a.disclosure("payee"), w.a.disclosure("amount")];
    expectCode(await openWithA((await forge({ receipt: w.a, disclosures, aud: party("seal-stranger").thumbprint })).object), "kbt-aud");
  });
});

describe("disclosure-hpke open: the envelope and the COSE_Encrypt0", () => {
  it("refuses an object without the outer signature (disclosure-envelope-unsigned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { encrypt0 } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")] });
    expectCode(await openWithA(encrypt0), "disclosure-envelope-unsigned");
  });

  it("refuses an envelope signed by another key pair (disclosure-envelope-unsigned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], signer: w.stranger });
    expectCode(await openWithA(object), "disclosure-envelope-unsigned");
  });

  it("refuses an envelope by the record's Ed25519 key with another ML-DSA-87 key that the policy also pins (disclosure-envelope-unsigned)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], signer: w.senderTwin });
    // The policy admits the twin pair, so only the pair comparison refuses it.
    assert.equal(verifyHybridEnvelope(object, w.recordPolicy, "receipt", CTY_SEALED_DISCLOSURE, () => null).ok, true);
    expectCode(await openWithA(object), "disclosure-envelope-unsigned", /both halves/);
  });

  it("refuses an envelope with its ML-DSA-87 half removed (pq-signature-missing)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { pqCoseHex: _removed, ...classicOnly } = await sealedFor(world().a);
    expectCode(await openWithA(classicOnly), "pq-signature-missing");
  });

  it("refuses an alg other than -65601 (disclosure-alg)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], alg: -65600 });
    expectCode(await openWithA(object), "disclosure-alg");
  });

  it("refuses an ek that is not 1665 octets (disclosure-ek)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], ek: (ek) => ek.subarray(0, 1664) });
    expectCode(await openWithA(object), "disclosure-ek");
  });

  it("refuses a kid that is not the record's recipient (disclosure-kid)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], kid: w.stranger.thumbprint });
    expectCode(await openWithA(object), "disclosure-kid", /recipient/);
  });

  it("decides no COSE_Encrypt0 fault before the outer signature: a header fault under another signer is disclosure-envelope-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const { object } = await forge({ receipt: w.a, alg: -65600, signer: w.stranger });
    expectCode(await openWithA(object), "disclosure-envelope-unsigned");
  });

  it("refuses a sealed object moved under another disclosure record (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const moved = { ...base.facts, disclosureRecordHash: OTHER_RECORD_HASH };
    expectCode(await openSealedDisclosure(openInput(base.prepared, moved, base.sealed)), "disclosure-open-failed");
  });

  it("refuses another recipient's private key (disclosure-open-failed)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const other = await holder(new MemoryRecipientHistory(), world().recipient);
    const result = await openSealedDisclosure(openInput(base.prepared, base.facts, base.sealed, { recipientPrivateKey: other.privateKey }));
    expectCode(result, "disclosure-open-failed");
  });
});

describe("disclosure-hpke open: one object per listed receipt", () => {
  it("refuses an object for a receipt the record does not list (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const base = await baseline();
    const onlyA = recordFacts([{ receipt: w.a, row: ["payee", "amount"] }]);
    expectCode(await openSealedDisclosure(openInput(base.prepared, onlyA, base.sealed)), "disclosure-receipt-set", /not a receipt the record lists/);
  });

  it("refuses two objects for one receipt (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const a = await sealedFor(world().a);
    expectCode(await openSealedDisclosure(openInput(base.prepared, base.facts, [...base.sealed, a])), "disclosure-receipt-set", /named by 2/);
  });

  it("refuses two objects for one receipt whatever their order (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const a = await sealedFor(world().a);
    expectCode(await openSealedDisclosure(openInput(base.prepared, base.facts, [a, ...[...base.sealed].reverse()])), "disclosure-receipt-set", /named by 2/);
  });

  it("refuses a listed receipt with no object (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const a = await sealedFor(world().a);
    expectCode(await openSealedDisclosure(openInput(base.prepared, base.facts, [a])), "disclosure-receipt-set", /no sealed object is presented for listed receipt/);
  });

  it("refuses no object at all (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    expectCode(await openSealedDisclosure(openInput(base.prepared, base.facts, [])), "disclosure-receipt-set");
  });

  it("refuses an object whose protected receiptHash names receipt A while it holds receipt B (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    // Receipt B with the claims A's row authorizes, so only the receipt hash differs.
    const { object } = await forge({ receipt: w.b, disclosures: [w.b.disclosure("payee"), w.b.disclosure("amount")], receiptHash: w.a.hash });
    expectCode(await openWithA(object), "disclosure-receipt-set");
  });

  it("refuses an unlisted protected receiptHash at the value stage (disclosure-receipt-set)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const unlisted = randomBytes(32).toString("hex");
    const { object } = await forge({ receipt: w.a, disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")], receiptHash: unlisted });
    expectCode(await openWithA(object), "disclosure-receipt-set", /not a receipt the record lists/);
  });

  it("lets a header fault win over an unlisted protected receiptHash (disclosure-header)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const unlisted = randomBytes(32).toString("hex");
    const { object } = await forge({
      receipt: w.a,
      disclosures: [w.a.disclosure("payee"), w.a.disclosure("amount")],
      receiptHash: unlisted,
      extraProtected: [[5, new Uint8Array(12)]],
    });
    expectCode(await openWithA(object), "disclosure-header");
  });
});

describe("disclosure-hpke seal and open: inputs read once, copied before the first await", () => {
  it("refuses a getter on a seal input field without calling it (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const input = sealInput(prepared, twoReceipts());
    let calls = 0;
    const withGetter = { ...input };
    Object.defineProperty(withGetter, "disputeId", { enumerable: true, get: () => ((calls += 1), DISPUTE) });
    expectCode(await sealDisclosure(history, withGetter), "disclosure-encoding", /accessor/);
    assert.equal(calls, 0);
  });

  it("seals what the caller passed when the caller changes its octets and lists after the call", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const entries = twoReceipts();
    const input = sealInput(prepared, entries);
    const receipts = input.receipts.map((r) => ({ ...r, issued: Uint8Array.from(r.issued), disclosures: r.disclosures.map((d) => Uint8Array.from(d)) }));
    const pending = sealDisclosure(history, { ...input, receipts });
    for (const r of receipts) {
      r.issued.fill(0);
      for (const d of r.disclosures) d.fill(0);
      (r.disclosures as Uint8Array[]).length = 0;
    }
    receipts.length = 0;
    const result = await pending;
    assert.equal(result.ok, true, result.ok ? "" : `${result.code}: ${result.detail}`);
    if (!result.ok) return;
    expectCode(await openSealedDisclosure(openInput(prepared, recordFacts(entries), result.sealed)), "ok");
  });

  it("opens what the caller passed when the caller empties its list after the call", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const base = await baseline();
    const sealed = [...base.sealed];
    const pending = openSealedDisclosure(openInput(base.prepared, base.facts, sealed));
    sealed.length = 0;
    expectCode(await pending, "ok");
  });

  it("gives commitSeal a fresh reading of the sender's clock, not the time the statement was checked at", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    // The statement and the status are fresh at NOW; the commit reads the clock again, past the status window.
    const readings = [NOW, NOW + 300_001];
    let calls = 0;
    const clock = () => readings[Math.min(calls++, readings.length - 1)]!;
    expectCode(await sealDisclosure(history, sealInput(prepared, twoReceipts(), { clock })), "kem-key-status-stale", /older than now 1800000300001/);
    assert.equal(calls, 2);
  });

  it("names a claim-scope refusal by its own code while Object.prototype has a cause", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    const input = sealInput(prepared, [{ receipt: world().clear, row: ["amount"] }]);
    Object.defineProperty(Object.prototype, "cause", { configurable: true, get: () => "planted-cause" });
    try {
      expectCode(await sealDisclosure(history, input), "disclosure-clear-claim-unauthorized");
    } finally {
      delete (Object.prototype as { cause?: unknown }).cause;
    }
  });
});

describe("seal: freshness at commit time", () => {
  it("reads the clock inside a commit transaction that waits, so a status that went stale while it waited is refused", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const history = new MemorySenderHistory();
    const prepared = await prepare(history, new MemoryRecipientHistory(), world().recipient);
    let now = NOW;
    let waited = 0;
    const waiting = {
      transaction(step: never) {
        waited += 1;
        now = NOW + 7 * 60_000;
        return history.transaction(step);
      },
    };
    const result = await sealDisclosure(waiting as never, sealInput(prepared, twoReceipts(), { clock: () => now }));
    assert.equal(waited, 1);
    expectCode(result, "kem-key-status-stale");
  });
});
