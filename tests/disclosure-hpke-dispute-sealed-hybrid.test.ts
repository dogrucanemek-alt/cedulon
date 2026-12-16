/**
 * verifyDisputeSealedHybrid(input, trust, sealed, options) in
 * `@cedulon/disclosure-hpke`: the hybrid dispute report of
 * `verifyDisputeHybridStructured(input, trust)`, then the sealed objects
 * presented for the record it verified, opened with real HPKE under the
 * recipient's KEM key. The opening is signed by the opener, whom
 * `trust.roots.issuer` pins; the disclosure record and the sealed objects by
 * the sender, whom `trust.policy` pins; the record's recipient is a party of
 * the opening, pinned by `trust.roots.payee` and `trust.recipientPolicy`.
 *
 * No ML-DSA-87 key is made while the module loads or while the tests are
 * defined: the fixtures are built on first use, after the runtime gates.
 */
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  verifyDisputeHybrid,
  verifyDisputeHybridStructured,
  type DisputeReport,
  type HybridDisputeInput,
  type HybridDisputeTrust,
} from "@cedulon/audit";
import { createHybridPolicy, pemSigner, verifyHybridEnvelopeWithPair, type HybridEnvelopePairResult, type HybridPolicy } from "@cedulon/cose";
import * as hpkePublic from "@cedulon/disclosure-hpke";
import {
  CTY_SEALED_DISCLOSURE,
  MemoryRecipientHistory,
  MemorySenderHistory,
  STRUCTURAL_CLAIMS,
  encodeSealedPlaintext,
  openEncrypt0,
  sealDisclosure,
  sealEncrypt0,
  verifyKemStatement,
  type HybridRecord,
  type OpenedReceipt,
  type VerifyDisputeSealedOptions,
  type VerifyDisputeSealedResult,
} from "@cedulon/disclosure-hpke";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  presentBlindedReceipt,
  signDisclosureRecord,
  signHybridBlindedReceipt,
  signHybridDisputeOpening,
  signHybridRecipientRetention,
  type DisclosureClaims,
  type DisclosureRecord,
  type HybridDisputeOpening,
  type HybridRecipientRetention,
  type RetentionClaims,
} from "@cedulon/receipts";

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
  hexOf,
  holder,
  party,
  provePossession,
  sha256,
  signRaw,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";
import { ed25519Pair, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";

type SealedHybrid = (input: unknown, trust: unknown, sealed: readonly unknown[], options: unknown) => Promise<VerifyDisputeSealedResult>;

/** The function from the package's entry point; a test fails here while it is not exported. */
function sealedHybrid(): SealedHybrid {
  const fn = (hpkePublic as unknown as Record<string, unknown>).verifyDisputeSealedHybrid;
  assert.equal(typeof fn, "function", "verifyDisputeSealedHybrid is exported from @cedulon/disclosure-hpke");
  return fn as SealedHybrid;
}

/** Both runtimes the positive cases need: ML-DSA-87 for the records, the HPKE suite for opening. */
function positive(): boolean {
  return requirePositiveRuntime() && requirePositiveHpkeRuntime();
}

/** The five claims a blinded receipt can redact, in the order the issuer writes their disclosures. */
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];
const RETENTION_UNTIL = NOW + 30 * DAY;

type Receipt = { hash: string; issued: Uint8Array; pqCoseHex: string; disclosures: readonly Uint8Array[] };
type Row = { receiptHash: string; claims: string[] };
type KeyPair = { publicKeyPem: string; privateKeyPem: string };

type World = {
  issuer: Party;
  opener: Party;
  sender: Party;
  recipient: Party;
  stranger: Party;
  holderKeys: KeyPair;
  receiptPolicy: HybridPolicy;
  openerPolicy: HybridPolicy;
  senderPolicy: HybridPolicy;
  recipientPolicy: HybridPolicy;
  strangerPolicy: HybridPolicy;
  a: Receipt;
  b: Receipt;
  /** The two listed receipt hashes, sorted. */
  hashes: string[];
  /** A authorizes payee and amount, B amount only. */
  rows: Row[];
  opening: HybridDisputeOpening;
  /** SHA-256 of the opening's classic octets, as the record names it. */
  openingHash: string;
  record: DisclosureRecord;
  /** A valid record of the same dispute, receipts and rows, created a second later: another record hash. */
  otherRecord: DisclosureRecord;
  retention: HybridRecipientRetention;
  otherRetention: HybridRecipientRetention;
};

function policyOf(p: Party): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "dispute-sealed-hybrid", receiptPairs: [p.pin], checkpointPairs: [p.pin] });
  if (!created.ok) throw new Error(`${created.code}: ${created.detail}`);
  return created.policy;
}

let made: World | undefined;

/** The keys, policies and signed records, made on first use only. */
function world(): World {
  if (made !== undefined) return made;
  const issuer = party("sealed-hybrid-issuer");
  const opener = party("sealed-hybrid-opener");
  const sender = party("sealed-hybrid-sender");
  const recipient = party("sealed-hybrid-recipient");
  const holderKeys = ed25519Pair();
  const receipt = (): Receipt => {
    const signed = signHybridBlindedReceipt(receiptClaims(), issuer.signer, holderKeys.publicKeyPem, issuer.pqSigner);
    return { hash: signed.receiptHash, issued: signed.issued, pqCoseHex: signed.pqCoseHex, disclosures: signed.disclosures };
  };
  const a = receipt();
  const b = receipt();
  const hashes = [a.hash, b.hash].sort();
  const rows = hashes.map((hash) => ({ receiptHash: hash, claims: hash === a.hash ? ["payee", "amount"] : ["amount"] }));
  const opening = signHybridDisputeOpening(
    { disputeId: DISPUTE, receiptHashes: hashes, opener: opener.thumbprint, parties: [recipient.thumbprint], claims: rows, checks: ["manifest-terms"] },
    opener.signer,
    opener.pqSigner,
  );
  const openingHash = disputeOpeningHash(opening.receipt);
  const recordOf = (over: Partial<DisclosureClaims>): DisclosureRecord =>
    signDisclosureRecord(
      {
        disputeId: DISPUTE,
        recipient: recipient.thumbprint,
        receiptHashes: hashes,
        claims: rows,
        createdMs: NOW,
        retentionUntilMs: RETENTION_UNTIL,
        openingHash,
        ...over,
      },
      sender.signer,
      sender.pqSigner,
    );
  const record = recordOf({});
  const otherRecord = recordOf({ createdMs: NOW + 1000 });
  made = {
    issuer,
    opener,
    sender,
    recipient,
    stranger: party("sealed-hybrid-stranger"),
    holderKeys,
    receiptPolicy: policyOf(issuer),
    openerPolicy: policyOf(opener),
    senderPolicy: policyOf(sender),
    recipientPolicy: policyOf(recipient),
    strangerPolicy: policyOf(party("sealed-hybrid-stranger")),
    a,
    b,
    hashes,
    rows,
    opening,
    openingHash,
    record,
    otherRecord,
    retention: retentionOf(recipient, record),
    otherRetention: retentionOf(recipient, otherRecord),
  };
  return made;
}

function retentionOf(recipient: Party, record: DisclosureRecord, over: Partial<RetentionClaims> = {}): HybridRecipientRetention {
  return signHybridRecipientRetention(
    {
      thumbprint: recipient.thumbprint,
      disputeId: DISPUTE,
      claims: ["amount"],
      retentionUntilMs: RETENTION_UNTIL,
      checks: ["manifest-terms"],
      disclosureHash: disclosureRecordHash(record),
      ...over,
    },
    recipient.signer,
    recipient.pqSigner,
  );
}

function inputOf(w: World, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return { opening: w.opening, disclosure: w.record, retention: w.retention, heldReceiptHashes: w.hashes, ...patch };
}

function trustOf(w: World, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return { roots: { issuer: w.openerPolicy, payee: w.recipientPolicy }, policy: w.senderPolicy, recipientPolicy: w.recipientPolicy, ...patch };
}

type Keys = {
  /** The recipient's KEM key for this dispute and opening. */
  own: KeyHolder;
  /** A second key of the recipient for the same dispute and opening, with its own statement. */
  second: KeyHolder;
  /** Another party's key for the same dispute and opening. */
  stranger: KeyHolder;
  /** The recipient's key for another dispute. */
  otherDispute: KeyHolder;
  /** The recipient's key for another opening of the dispute. */
  otherOpening: KeyHolder;
};

let keysMade: Promise<Keys> | undefined;

/** The recipients' KEM keys and signed statements, each in a fresh recipient history. */
function keys(): Promise<Keys> {
  keysMade ??= (async () => {
    const w = world();
    const opening = bytesOf(w.openingHash);
    const fresh = (p: Party, over: { disputeId?: string; openingHash?: Uint8Array } = {}) =>
      holder(new MemoryRecipientHistory(), p, { disputeId: DISPUTE, openingHash: opening, ...over });
    return {
      own: await fresh(w.recipient),
      second: await fresh(w.recipient),
      stranger: await fresh(w.stranger),
      otherDispute: await fresh(w.recipient, { disputeId: OTHER_DISPUTE }),
      otherOpening: await fresh(w.recipient, { openingHash: OTHER_OPENING }),
    };
  })();
  return keysMade;
}

function statementHashOf(key: KeyHolder): Uint8Array {
  const verified = verifyKemStatement(key.statement, [key.party.pin]);
  assert.ok(verified.ok, verified.ok ? "" : `${verified.code}: ${verified.detail}`);
  return verified.statement.kemStatementHash;
}

type ByParts = { sealed: readonly HybridRecord[]; plaintexts: readonly Uint8Array[] };
type PartsChange = { kid?: string; kemStatementHash?: Uint8Array; externalAad?: Uint8Array; signer?: Party };

/**
 * One sealed object per listed receipt, in the record's order, sealed from the
 * exported parts so the test holds each plaintext it encrypted: the holder's
 * presentation for the recipient, `encodeSealedPlaintext`, `sealEncrypt0` to
 * the key's KEM public key, and the hybrid envelope by the sender. `change`
 * replaces one header or envelope value for a refusal case.
 */
async function sealByParts(key: KeyHolder, change: PartsChange = {}): Promise<ByParts> {
  const w = world();
  const holderSigner = pemSigner(w.holderKeys.privateKeyPem, w.holderKeys.publicKeyPem);
  const sealed: HybridRecord[] = [];
  const plaintexts: Uint8Array[] = [];
  for (const row of w.rows) {
    const r = row.receiptHash === w.a.hash ? w.a : w.b;
    const disclosures = row.claims.map((name) => r.disclosures[HIDEABLE.indexOf(name)]!);
    const presentation = presentBlindedReceipt(r.issued, disclosures, holderSigner, { aud: w.recipient.thumbprint });
    const plaintext = encodeSealedPlaintext({ presentation, pqHalf: bytesOf(r.pqCoseHex) });
    assert.ok(plaintext.ok, plaintext.ok ? "" : `${plaintext.code}: ${plaintext.detail}`);
    const encrypted = await sealEncrypt0({
      plaintext: plaintext.plaintext,
      recipientPublicKey: key.publicKey,
      kid: change.kid ?? w.recipient.thumbprint,
      kemStatementHash: change.kemStatementHash ?? statementHashOf(key),
      receiptHash: bytesOf(row.receiptHash),
      externalAad: change.externalAad ?? bytesOf(disclosureRecordHash(w.record)),
    });
    assert.ok(encrypted.ok, encrypted.ok ? "" : `${encrypted.code}: ${encrypted.detail}`);
    sealed.push(signRaw(change.signer ?? w.sender, encrypted.encrypt0, CTY_SEALED_DISCLOSURE));
    plaintexts.push(Uint8Array.from(plaintext.plaintext));
  }
  return { sealed, plaintexts };
}

let partsMade: Promise<ByParts> | undefined;

/** The objects for the recipient's own key, sealed once. */
async function byParts(): Promise<ByParts> {
  partsMade ??= keys().then((k) => sealByParts(k.own));
  return partsMade;
}

type BySender = { key: KeyHolder; sealed: readonly HybridRecord[] };
let senderMade: Promise<BySender> | undefined;

/** The sender's own path: a proof of possession, a fresh status, and `sealDisclosure` for the verified record. */
function bySender(): Promise<BySender> {
  senderMade ??= (async () => {
    const w = world();
    const recipients = new MemoryRecipientHistory();
    const opening = bytesOf(w.openingHash);
    const key = await holder(recipients, w.recipient, { disputeId: DISPUTE, openingHash: opening });
    const history = new MemorySenderHistory();
    const verified = checked(key.statement, checkOptions(w.recipient, { disputeId: DISPUTE, openingHash: opening }));
    await provePossession(history, recipients, key, verified);
    const status = await acceptedStatus(history, w.recipient, verified);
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
        const r = row.receiptHash === w.a.hash ? w.a : w.b;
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
  return senderMade;
}

function optionsOf(key: KeyHolder, over: Partial<VerifyDisputeSealedOptions> = {}): VerifyDisputeSealedOptions {
  return { receiptPolicy: world().receiptPolicy, kemStatement: key.statement, kemPins: [key.party.pin], recipientPrivateKey: key.privateKey, ...over };
}

function opened(result: VerifyDisputeSealedResult): readonly OpenedReceipt[] {
  if (!result.ok) assert.fail(result.refusal === null ? `dispute refused: ${JSON.stringify(result.report)}` : `${result.refusal.code}: ${result.refusal.detail}`);
  return result.receipts;
}

/** A sealed refusal: the dispute report verified, and the opening side refused with `code`. */
function refusalOf(result: VerifyDisputeSealedResult, code: string): void {
  assert.equal(result.ok, false, "refused");
  if (result.ok) return;
  assert.ok(result.refusal !== null, `the dispute verified; the refusal is the opening side's (report ${JSON.stringify(result.report)})`);
  assert.equal(result.refusal.code, code, result.refusal.detail);
  assert.equal(result.report.ok, true);
  assert.equal(Object.hasOwn(result, "receipts"), false);
}

/** Per listed receipt, in the record's order: the opened business claims equal the record's row, with the issuer's values. */
function assertRowsOpened(receipts: readonly OpenedReceipt[]): void {
  const w = world();
  assert.deepEqual(
    receipts.map((r) => r.receiptHash),
    w.hashes,
  );
  const issued = receiptClaims();
  for (let i = 0; i < w.rows.length; i += 1) {
    const row = w.rows[i]!;
    const receipt = receipts[i]!;
    assert.deepEqual(Object.keys(receipt), ["receiptHash", "claims", "presentation"]);
    assert.deepEqual(receipt.claims.map((c) => c.name).sort(), [...row.claims].sort());
    for (const claim of receipt.claims) {
      assert.equal(STRUCTURAL_CLAIMS.includes(claim.name), false, `${claim.name} is a business claim`);
      assert.equal(claim.value, issued[claim.name as "payee" | "amount"]);
      assert.equal(claim.disclosed, true);
    }
  }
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

/** The input and its evidence members behind logging proxies. */
function watchedInput(w: World, log: string[], patch: Record<string, unknown> = {}): Record<string, unknown> {
  const members = inputOf(w, {
    opening: counted({ ...w.opening }, log, "opening"),
    disclosure: counted({ ...w.record, receipt: counted({ ...w.record.receipt }, log, "disclosure.receipt") }, log, "disclosure"),
    retention: counted({ ...w.retention }, log, "retention"),
    heldReceiptHashes: counted([...w.hashes], log, "heldReceiptHashes"),
    ...patch,
  });
  return counted(members, log, "input");
}

/** The trust and its roots behind logging proxies. */
function watchedTrust(w: World, log: string[]): Record<string, unknown> {
  return counted(trustOf(w, { roots: counted({ issuer: w.openerPolicy, payee: w.recipientPolicy }, log, "roots") }), log, "trust");
}

describe("verifyDisputeSealedHybrid: the entry point", () => {
  it("is exported from @cedulon/disclosure-hpke with the hybrid input, the trust, the sealed list and the options", () => {
    type Expected = (
      input: HybridDisputeInput,
      trust: HybridDisputeTrust,
      sealed: readonly unknown[],
      options: VerifyDisputeSealedOptions,
    ) => Promise<VerifyDisputeSealedResult>;
    const typed: Expected = hpkePublic.verifyDisputeSealedHybrid;
    assert.equal(typeof typed, "function");
    assert.equal(typed, sealedHybrid());
  });

  it("spec/notes/disclosure-encryption.md names it beside verifyDisputeSealed", () => {
    const note = readFileSync(new URL("../spec/notes/disclosure-encryption.md", import.meta.url), "utf8");
    assert.ok(note.includes("`verifyDisputeSealedHybrid(input, trust, sealed, options)`"), "the entry point is named");
    assert.ok(note.includes("`verifyDisputeHybridStructured(input, trust)`"), "the dispute verification it runs is named");
    assert.ok(note.includes("`dispute-trust-not-input`"), "the hybrid report's refusal is named");
  });
});

describe("verifyDisputeSealedHybrid: a hybrid dispute opens with valid HPKE options", () => {
  it("opens the objects sealDisclosure sealed for the verified record: the report is verifyDisputeHybrid's, the receipts carry the business claims and the presentation", async () => {
    if (!positive()) return;
    const w = world();
    const s = await bySender();
    const result = await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(s.key));
    assert.deepEqual(result.report, verifyDisputeHybrid(inputOf(w) as HybridDisputeInput, trustOf(w) as HybridDisputeTrust));
    assert.equal(result.report.ok, true);
    assert.equal(result.report.guarantee, "unconditional");
    assert.deepEqual(Object.keys(result), ["ok", "report", "receipts"]);
    assertRowsOpened(opened(result));
  });

  it("opens the objects sealed from their parts, and each object's plaintext, through verifyHybridEnvelopeWithPair and openEncrypt0 under the verified facts, equals the octets that were encrypted", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const result = await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own));
    assert.equal(result.report.guarantee, "unconditional");
    assert.deepEqual(Object.keys(result), ["ok", "report", "receipts"], "the opened receipts, no plaintext");
    assertRowsOpened(opened(result));

    const { verified } = verifyDisputeHybridStructured(inputOf(w) as HybridDisputeInput, trustOf(w) as HybridDisputeTrust);
    assert.notEqual(verified, null);
    if (verified === null) return;
    assert.equal(s.sealed.length, 2);
    for (let i = 0; i < s.sealed.length; i += 1) {
      // The verified payload, copied as the first stage of openSealedDisclosure takes it.
      const box: { payload: Uint8Array | null } = { payload: null };
      const copyPayload = (octets: Uint8Array): null => {
        box.payload = Uint8Array.from(octets);
        return null;
      };
      const envelope: HybridEnvelopePairResult = verifyHybridEnvelopeWithPair(s.sealed[i], verified.policy, "receipt", CTY_SEALED_DISCLOSURE, copyPayload);
      assert.equal(envelope.ok, true, envelope.ok ? "" : `${envelope.code}: ${envelope.detail}`);
      const payload = box.payload;
      assert.ok(payload !== null);
      const plain = await openEncrypt0(payload, {
        recipientPrivateKey: k.own.privateKey,
        kid: verified.disclosure.recipient,
        kemStatementHash: statementHashOf(k.own),
        receiptHash: bytesOf(verified.disclosure.receiptHashes[i]!),
        externalAad: verified.disclosureRecordHashBytes,
      });
      assert.equal(plain.ok, true, plain.ok ? "" : `${plain.code}: ${plain.detail}`);
      if (!plain.ok) return;
      assert.equal(plain.plaintext.length, s.plaintexts[i]!.length);
      assert.equal(hexOf(plain.plaintext), hexOf(s.plaintexts[i]!), `object ${i}: the octets that were encrypted`);
      assert.equal(plain.plaintext.length % 1024, 0, "padded to whole blocks");
    }
  });

  it("without a retention statement the report stays conditional with recipient-retention-unstated, and the objects open", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const { retention: _retention, ...withoutRetention } = inputOf(w);
    const result = await sealedHybrid()(withoutRetention, trustOf(w), s.sealed, optionsOf(k.own));
    assert.deepEqual(result.report, verifyDisputeHybrid({ ...withoutRetention } as HybridDisputeInput, trustOf(w) as HybridDisputeTrust));
    assert.equal(result.report.ok, true);
    assert.equal(result.report.guarantee, "conditional");
    assert.deepEqual(
      result.report.warnings.map((x) => x.code),
      ["recipient-retention-unstated"],
    );
    assertRowsOpened(opened(result));
  });
});

type FailedCase = { name: string; refused: string | undefined; input: (w: World) => Record<string, unknown>; trust: (w: World) => Record<string, unknown> };

/** Hybrid dispute inputs or trusts whose report's `ok` is false, each one change from the accepted world. */
const FAILED: readonly FailedCase[] = [
  {
    name: "a sender policy given as a JSON round trip",
    refused: "hybrid-policy-invalid",
    input: (w) => inputOf(w),
    trust: (w) => trustOf(w, { policy: JSON.parse(JSON.stringify(w.senderPolicy)) as unknown }),
  },
  {
    name: "the sender policy carried on the input",
    refused: "dispute-trust-not-input",
    input: (w) => inputOf(w, { policy: w.senderPolicy }),
    trust: (w) => trustOf(w),
  },
  {
    name: "a disclosure record with an empty ML-DSA-87 half",
    refused: "pq-signature-missing",
    input: (w) => inputOf(w, { disclosure: { ...w.record, pqCoseHex: "" } }),
    trust: (w) => trustOf(w),
  },
  {
    name: "a retention statement without trust.recipientPolicy",
    refused: "retention-signature",
    input: (w) => inputOf(w),
    trust: (w) => trustOf(w, { recipientPolicy: undefined }),
  },
  {
    name: "a retention statement for another record",
    refused: "retention-record-hash",
    input: (w) => inputOf(w, { retention: w.otherRetention }),
    trust: (w) => trustOf(w),
  },
  {
    name: "a retention statement that keeps a claim no opened check reads",
    refused: undefined,
    input: (w) => inputOf(w, { retention: retentionOf(w.recipient, w.record, { claims: ["amount", "payer"] }) }),
    trust: (w) => trustOf(w),
  },
];

describe("verifyDisputeSealedHybrid: a failed dispute report is returned with refusal null, and the sealed list and options are not read", () => {
  for (const c of FAILED) {
    it(`${c.name}: ${c.refused ?? "findings"}`, async () => {
      if (!requirePositiveRuntime()) return;
      const w = world();
      const log: string[] = [];
      const sealed = counted([{ hybrid: 1 }], log, "sealed");
      const options = counted({ receiptPolicy: w.receiptPolicy }, log, "options");
      const result = await sealedHybrid()(c.input(w), c.trust(w), sealed, options);
      const expected: DisputeReport = verifyDisputeHybrid(c.input(w) as HybridDisputeInput, c.trust(w) as HybridDisputeTrust);
      assert.equal(expected.ok, false);
      assert.equal(expected.refused, c.refused);
      if (c.refused === undefined) assert.ok(expected.findings.length > 0);
      assert.deepEqual(result.report, expected);
      assert.equal(result.ok, false);
      if (result.ok) return;
      assert.equal(result.refusal, null, "nothing was opened or refused on the opening side");
      assert.equal(Object.hasOwn(result, "receipts"), false);
      assert.deepEqual(log, [], "the sealed list and the options were not read");
    });
  }
});

describe("verifyDisputeSealedHybrid: the sealed stage uses only what the structured result verified", () => {
  it("reads the input and the trust exactly as verifyDisputeHybridStructured reads them, and nothing more, before it opens", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const alone: string[] = [];
    const structured = verifyDisputeHybridStructured(watchedInput(w, alone) as HybridDisputeInput, watchedTrust(w, alone) as HybridDisputeTrust);
    assert.equal(structured.report.ok, true);
    const log: string[] = [];
    const result = await sealedHybrid()(watchedInput(w, log), watchedTrust(w, log), s.sealed, optionsOf(k.own));
    assertRowsOpened(opened(result));
    assert.deepEqual(log, alone);
    // The held hashes are an array the held snapshot iterates, as the 0.23.0 path does; no other member is read by get.
    assert.deepEqual(
      log.filter((entry) => entry.startsWith("get ") && !entry.startsWith("get heldReceiptHashes.")),
      [],
      "no member is read by get",
    );
  });

  it("verifies the envelopes under the sender policy as trust.policy was read once: a trust that answers another policy on a second read opens", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const log: string[] = [];
    let policyReads = 0;
    const lying = new Proxy(trustOf(w), {
      getOwnPropertyDescriptor(t, key) {
        log.push(`descriptor trust.${String(key)}`);
        const desc = Reflect.getOwnPropertyDescriptor(t, key);
        if (key !== "policy" || desc === undefined) return desc;
        policyReads += 1;
        return policyReads === 1 ? desc : { ...desc, value: w.receiptPolicy };
      },
      get(t, key, receiver) {
        log.push(`get trust.${String(key)}`);
        return key === "policy" ? w.receiptPolicy : Reflect.get(t, key, receiver);
      },
    });
    const result = await sealedHybrid()(inputOf(w), lying, s.sealed, optionsOf(k.own));
    assertRowsOpened(opened(result));
    assert.equal(policyReads, 1);
    assert.deepEqual(
      log.filter((entry) => entry === "descriptor trust.policy" || entry.startsWith("get ")),
      ["descriptor trust.policy"],
    );
  });

  it("refuses objects signed by the opener, whom trust.roots.issuer pins but trust.policy does not (disclosure-envelope-unsigned)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await sealByParts(k.own, { signer: w.opener });
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own)), "disclosure-envelope-unsigned");
  });
});

describe("verifyDisputeSealedHybrid: the sealed objects are bound to the verified record and its recipient", () => {
  it("accepts the recipient's own statement for this dispute and opening, under its own pins, and objects sealed for the verified record", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    assertRowsOpened(opened(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own))));
  });

  it("refuses objects sealed for another disclosure record of the dispute when the dispute verified this one (disclosure-open-failed)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const input = inputOf(w, { disclosure: w.otherRecord, retention: w.otherRetention });
    assert.equal(verifyDisputeHybrid(input as HybridDisputeInput, trustOf(w) as HybridDisputeTrust).ok, true, "the other record verifies");
    refusalOf(await sealedHybrid()(input, trustOf(w), s.sealed, optionsOf(k.own)), "disclosure-open-failed");
  });

  it("refuses objects sealed under another record hash as external_aad (disclosure-open-failed)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await sealByParts(k.own, { externalAad: sha256(new TextEncoder().encode("another disclosure record")) });
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own)), "disclosure-open-failed");
  });

  it("refuses objects whose kid is another recipient's (disclosure-kid)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await sealByParts(k.own, { kid: w.stranger.thumbprint });
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own)), "disclosure-kid");
  });

  it("refuses another recipient's statement, verified under that recipient's pins (disclosure-thumbprint)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.stranger)), "disclosure-thumbprint");
  });

  it("refuses the recipient's statement for another disputeId (kem-key-dispute)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.otherDispute)), "kem-key-dispute");
  });

  it("refuses the recipient's statement for another openingHash (kem-key-dispute)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.otherOpening)), "kem-key-dispute");
  });

  it("refuses the recipient's statement under kemPins that do not pin its pair (kem-key-unpinned)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own, { kemPins: [w.stranger.pin] })), "kem-key-unpinned");
  });

  it("refuses objects sealed under another statement's kemStatementHash (disclosure-statement-hash)", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await sealByParts(k.own, { kemStatementHash: statementHashOf(k.second) });
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own)), "disclosure-statement-hash");
  });
});

describe("verifyDisputeSealedHybrid: malformed options keep verifyDisputeSealed's refusal names", () => {
  it("refuses an absent kemStatement, a 31-octet private key, and a sealed list that is not an array, before opening", async () => {
    if (!positive()) return;
    const w = world();
    const k = await keys();
    const s = await byParts();
    const { kemStatement: _statement, ...noStatement } = optionsOf(k.own);
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, noStatement), "disclosure-encoding");
    refusalOf(
      await sealedHybrid()(inputOf(w), trustOf(w), s.sealed, optionsOf(k.own, { recipientPrivateKey: k.own.privateKey.subarray(0, 31) })),
      "disclosure-open-failed",
    );
    refusalOf(await sealedHybrid()(inputOf(w), trustOf(w), { 0: s.sealed[0], length: 1 } as never, optionsOf(k.own)), "disclosure-encoding");
  });
});
