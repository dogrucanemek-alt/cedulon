/**
 * A sealed disclosure that carries a hybrid holder presentation: the holder's
 * ML-DSA-87 half travels in the padded plaintext, the opener rebuilds the
 * issuer half, and the opened presentation is one `auditHybrid` accepts with
 * `holder: true`. A 0.24.0 two-element plaintext stays the two-element shape.
 */
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { describe, it } from "node:test";
import { auditHybrid, type AuditReport } from "@cedulon/audit";
import { buildCheckpointClaims, checkpointHash, signHybridCheckpoint } from "@cedulon/checkpoint";
import {
  cborMap,
  createHybridPolicy,
  decodeCbor,
  encodeCbor,
  type CborVal,
  type HybridPolicy,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  CTY_SEALED_DISCLOSURE,
  MemoryRecipientHistory,
  MemorySenderHistory,
  STRUCTURAL_CLAIMS,
  decodeSealedPlaintext,
  encodeSealedPlaintext,
  openEncrypt0,
  openSealedDisclosure,
  sealDisclosure,
  sealEncrypt0,
  verifyDisputeSealedHybrid,
  type AcceptedKemKeyStatus,
  type HybridRecord,
  type SealDisclosureInput,
  type SealRecordFacts,
  type SealedDisclosureRefusal,
  type SealedPresentation,
  type VerifiedKemStatement,
} from "@cedulon/disclosure-hpke";
import { sealedPadLength } from "../packages/disclosure-hpke/dist/plaintext.js";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  presentBlindedReceipt,
  presentHybridBlindedReceipt,
  signDisclosureRecord,
  signHybridBlindedReceipt,
  signHybridDisputeOpening,
  signHybridHolderBlindedReceipt,
  signHybridRecipientRetention,
  verifyHybridBlindedReceiptStructured,
  type DisclosureRecord,
  type HybridBlindedPresentation,
  type HybridDisputeOpening,
  type HybridRecipientRetention,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";
import { asSigned } from "./helpers/blinded-present.ts";
import { outcome, requirePositiveHpkeRuntime, toHex } from "./helpers/disclosure-hpke.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OPENING,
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
import { receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";

const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"] as const;
const RECORD_HASH = "4d".repeat(32);
const RETENTION_UNTIL = NOW + 30 * DAY;

type Issued = {
  hash: string;
  issued: Uint8Array;
  pqCoseHex: string;
  disclosures: readonly Uint8Array[];
  body: SpendReceiptClaims;
};

type Prepared = { key: KeyHolder; verified: VerifiedKemStatement; status: AcceptedKemKeyStatus };

type World = {
  issuer: Party;
  sender: Party;
  recipient: Party;
  opener: Party;
  holder: Signer;
  holderPq: PqSigner;
  receiptPolicy: HybridPolicy;
  recordPolicy: HybridPolicy;
  openerPolicy: HybridPolicy;
  senderPolicy: HybridPolicy;
  recipientPolicy: HybridPolicy;
  classic: Issued;
  hybrid: Issued;
  other: Issued;
};

type Session = { history: MemorySenderHistory; prepared: Prepared };

function positive(): boolean {
  return requirePositiveRuntime() && requirePositiveHpkeRuntime();
}

function policyOf(p: Party, issuerId: string): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId, receiptPairs: [p.pin], checkpointPairs: [p.pin] });
  if (!created.ok) throw new Error(`${created.code}: ${created.detail}`);
  return created.policy;
}

function pinned(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return receiptClaims({
    x402PaymentRef: "rail-node-1",
    timestampMs: 1_700_000_000_001,
    nonce: "pq00000000000001",
    ...over,
  });
}

function issuedOf(
  signed: { receiptHash: string; issued: Uint8Array; pqCoseHex: string; disclosures: readonly Uint8Array[] },
  body: SpendReceiptClaims,
): Issued {
  return { hash: signed.receiptHash, issued: signed.issued, pqCoseHex: signed.pqCoseHex, disclosures: signed.disclosures, body };
}

let made: World | undefined;

function world(): World {
  if (made !== undefined) return made;
  const issuer = party("h1-holder-issuer");
  const sender = party("h1-holder-sender");
  const recipient = party("h1-holder-recipient");
  const opener = party("h1-holder-opener");
  const wallet = party("h1-holder-wallet");
  const classicBody = pinned();
  const classic = signHybridBlindedReceipt(classicBody, issuer.signer, wallet.pin.ed25519Spki, issuer.pqSigner);
  const hybridBody = pinned();
  const holderKeys = { ed25519Spki: wallet.pin.ed25519Spki, mlDsa87Spki: wallet.pin.mlDsa87Spki };
  const hybrid = signHybridHolderBlindedReceipt(hybridBody, issuer.signer, holderKeys, issuer.pqSigner);
  const otherBody = pinned({ x402PaymentRef: "rail-node-2", nonce: "pq00000000000002" });
  const other = signHybridHolderBlindedReceipt(otherBody, issuer.signer, holderKeys, issuer.pqSigner);
  made = {
    issuer,
    sender,
    recipient,
    opener,
    holder: wallet.signer,
    holderPq: wallet.pqSigner,
    receiptPolicy: policyOf(issuer, "h1-holder-receipts"),
    recordPolicy: policyOf(sender, "h1-holder-record"),
    openerPolicy: policyOf(opener, "h1-holder-opener"),
    senderPolicy: policyOf(sender, "h1-holder-sender"),
    recipientPolicy: policyOf(recipient, "h1-holder-recipient"),
    classic: issuedOf(classic, classicBody),
    hybrid: issuedOf(hybrid, hybridBody),
    other: issuedOf(other, otherBody),
  };
  return made;
}

function disclosures(receipt: Issued, names: readonly string[]): Uint8Array[] {
  return names.map((name) => {
    const index = HIDEABLE.indexOf(name as (typeof HIDEABLE)[number]);
    if (index < 0) throw new Error(`${name} is not a hideable claim`);
    return receipt.disclosures[index]!;
  });
}

function recordFacts(receipt: Issued, row: string[], recordHash = RECORD_HASH): SealRecordFacts {
  const w = world();
  return {
    recipient: w.recipient.thumbprint,
    disclosureRecordHash: recordHash,
    receiptHashes: [receipt.hash],
    claims: [{ receiptHash: receipt.hash, claims: row }],
    retentionUntilMs: RETENTION_UNTIL,
    pair: { edKey: createPublicKey(w.sender.pin.ed25519Spki), pqKey: createPublicKey(w.sender.pin.mlDsa87Spki) },
  };
}

async function prepare(openingHash: Uint8Array = OPENING): Promise<Session> {
  const w = world();
  const history = new MemorySenderHistory();
  const recipients = new MemoryRecipientHistory();
  const key = await holder(recipients, w.recipient, { disputeId: DISPUTE, openingHash });
  const verified = checked(key.statement, checkOptions(w.recipient, { disputeId: DISPUTE, openingHash }));
  await provePossession(history, recipients, key, verified);
  const status = await acceptedStatus(history, w.recipient, verified);
  return { history, prepared: { key, verified, status } };
}

function withHolderPq(input: SealDisclosureInput, holderPq: PqSigner | undefined): SealDisclosureInput {
  if (holderPq === undefined) return input;
  Object.defineProperty(input, "holderPq", { value: holderPq, enumerable: true, writable: true, configurable: true });
  return input;
}

function sealInput(session: Session, receipt: Issued, row: string[], holderPq?: PqSigner, recordHash = RECORD_HASH, openingHash = hexOf(OPENING)): SealDisclosureInput {
  const w = world();
  return withHolderPq(
    {
      record: recordFacts(receipt, row, recordHash),
      disputeId: DISPUTE,
      openingHash,
      recipientRetentionUntilMs: RETENTION_UNTIL,
      receipts: [{ receiptHash: receipt.hash, issued: receipt.issued, pqCoseHex: receipt.pqCoseHex, disclosures: disclosures(receipt, row) }],
      receiptPolicy: w.receiptPolicy,
      holder: w.holder,
      kemStatement: session.prepared.key.statement,
      kemPins: [session.prepared.key.party.pin],
      status: session.prepared.status,
      signer: w.sender.signer,
      pqSigner: w.sender.pqSigner,
      clock: () => NOW,
    },
    holderPq,
  );
}

function openOf(session: Session, facts: SealRecordFacts, sealed: readonly unknown[]) {
  const w = world();
  const { retentionUntilMs: _retention, ...record } = facts;
  return {
    record,
    recordPolicy: w.recordPolicy,
    receiptPolicy: w.receiptPolicy,
    kemStatementHash: hexOf(session.prepared.verified.kemStatementHash),
    recipientPrivateKey: session.prepared.key.privateKey,
    sealed,
  };
}

function expectRefusal(result: { ok: true } | SealedDisclosureRefusal, code: string, detail?: RegExp): void {
  assert.equal(result.ok, false, result.ok ? "accepted" : result.detail);
  if (result.ok) return;
  assert.equal(result.code, code, result.detail);
  if (detail !== undefined) assert.match(result.detail, detail);
}

async function plaintextOf(object: HybridRecord, session: Session, receiptHash: string, recordHash = RECORD_HASH): Promise<Uint8Array> {
  const w = world();
  const encrypt0 = (decodeCbor(bytesOf(object.receipt.coseHex)) as CborVal[])[2] as Uint8Array;
  const opened = await openEncrypt0(encrypt0, {
    recipientPrivateKey: session.prepared.key.privateKey,
    kid: w.recipient.thumbprint,
    kemStatementHash: session.prepared.verified.kemStatementHash,
    receiptHash: bytesOf(receiptHash),
    externalAad: bytesOf(recordHash),
  });
  assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
  if (!opened.ok) throw new Error("unreachable");
  return opened.plaintext;
}

async function reseal(session: Session, receiptHash: string, plaintext: Uint8Array, recordHash = RECORD_HASH): Promise<HybridRecord> {
  const w = world();
  const encrypted = await sealEncrypt0({
    plaintext,
    recipientPublicKey: session.prepared.key.publicKey,
    kid: w.recipient.thumbprint,
    kemStatementHash: session.prepared.verified.kemStatementHash,
    receiptHash: bytesOf(receiptHash),
    externalAad: bytesOf(recordHash),
  });
  assert.equal(encrypted.ok, true, encrypted.ok ? "" : `${encrypted.code}: ${encrypted.detail}`);
  if (!encrypted.ok) throw new Error("unreachable");
  return signRaw(w.sender, encrypted.encrypt0, CTY_SEALED_DISCLOSURE);
}

function presentationOf(receipt: object): HybridBlindedPresentation | undefined {
  return Object.getOwnPropertyDescriptor(receipt, "presentation")?.value as HybridBlindedPresentation | undefined;
}

function claimRows(evidence: HybridBlindedPresentation, policy: HybridPolicy, aud: string) {
  const verified = verifyHybridBlindedReceiptStructured(evidence, policy, aud);
  assert.equal(verified.ok, true, verified.ok ? "" : `${verified.code}: ${verified.detail}`);
  if (!verified.ok) throw new Error("unreachable");
  return verified.claims.map((claim) => ({ name: claim.name, key: claim.key, value: claim.value, disclosed: claim.disclosed }));
}

function holderHalfOf(decoded: { ok: true; holderPqHalf?: Uint8Array } | SealedDisclosureRefusal): Uint8Array | undefined {
  if (!decoded.ok) return undefined;
  return Object.getOwnPropertyDescriptor(decoded, "holderPqHalf")?.value as Uint8Array | undefined;
}

function withHolderHalf(presentation: Uint8Array, pqHalf: Uint8Array, holderPqHalf: Uint8Array): SealedPresentation {
  const value: SealedPresentation = { presentation, pqHalf };
  Object.defineProperty(value, "holderPqHalf", { value: holderPqHalf, enumerable: true, writable: true, configurable: true });
  return value;
}

function head(n: number): number {
  return n < 24 ? 1 : n < 256 ? 2 : n < 65536 ? 3 : 5;
}

type DisputeContext = {
  session: Session;
  opening: HybridDisputeOpening;
  record: DisclosureRecord;
  retention: HybridRecipientRetention;
  openingHash: string;
  recordHash: string;
};

/** One dispute whose record lists the hybrid-holder receipt, and a KEM key for that opening. */
function disputeContext(): Promise<DisputeContext> {
  return (async () => {
    const w = world();
    const row = [{ receiptHash: w.hybrid.hash, claims: ["amount"] }];
    const opening = signHybridDisputeOpening(
      { disputeId: DISPUTE, receiptHashes: [w.hybrid.hash], opener: w.opener.thumbprint, parties: [w.recipient.thumbprint], claims: row, checks: ["manifest-terms"] },
      w.opener.signer,
      w.opener.pqSigner,
    );
    const openingHash = disputeOpeningHash(opening.receipt);
    const record = signDisclosureRecord(
      { disputeId: DISPUTE, recipient: w.recipient.thumbprint, receiptHashes: [w.hybrid.hash], claims: row, createdMs: NOW, retentionUntilMs: RETENTION_UNTIL, openingHash },
      w.sender.signer,
      w.sender.pqSigner,
    );
    const retention = signHybridRecipientRetention(
      { thumbprint: w.recipient.thumbprint, disputeId: DISPUTE, claims: ["amount"], retentionUntilMs: RETENTION_UNTIL, checks: ["manifest-terms"], disclosureHash: disclosureRecordHash(record) },
      w.recipient.signer,
      w.recipient.pqSigner,
    );
    const session = await prepare(bytesOf(openingHash));
    return { session, opening, record, retention, openingHash, recordHash: disclosureRecordHash(record) };
  })();
}

function disputeCall(ctx: DisputeContext, sealed: readonly unknown[]) {
  const w = world();
  return verifyDisputeSealedHybrid(
    { opening: ctx.opening, disclosure: ctx.record, retention: ctx.retention, heldReceiptHashes: [w.hybrid.hash] },
    { roots: { issuer: w.openerPolicy, payee: w.recipientPolicy }, policy: w.senderPolicy, recipientPolicy: w.recipientPolicy },
    sealed,
    { receiptPolicy: w.receiptPolicy, kemStatement: ctx.session.prepared.key.statement, kemPins: [w.recipient.pin], recipientPrivateKey: ctx.session.prepared.key.privateKey },
  );
}

describe("disclosure-hpke: a sealed disclosure carries a hybrid holder presentation", () => {
  it("seals with the holder ML-DSA-87 signer, opens, and auditHybrid with holder true matches a direct presentation", async () => {
    if (!positive()) return;
    const w = world();
    const reads = { n: 0 };
    const holderPq: PqSigner = {
      alg: -50,
      publicKeyPem: w.holderPq.publicKeyPem,
      sign(bytes) {
        reads.n += 1;
        return w.holderPq.sign(bytes);
      },
    };
    const session = await prepare();
    const row = [...HIDEABLE];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.hybrid, row, holderPq));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    assert.equal(reads.n, 1);
    const opened = await openSealedDisclosure(openOf(session, recordFacts(w.hybrid, row), sealed.sealed));
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    const presentation = presentationOf(opened.receipts[0]!);
    assert.ok(presentation !== undefined, "the opened receipt carries its presentation");
    assert.equal(Object.isFrozen(presentation), true);
    assert.equal(Object.isFrozen(presentation.receipt), true);
    assert.equal(presentation.hybrid, 1);
    assert.equal(presentation.receipt.encoding, "cose");
    assert.equal(typeof presentation.receipt.holderPqCoseHex, "string");
    assert.equal(presentation.pqCoseHex, w.hybrid.pqCoseHex);
    assert.equal(w.recipient.thumbprint.length, 64);

    const direct = presentHybridBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, row), w.holder, w.holderPq, { aud: w.recipient.thumbprint });
    const directPresentation: HybridBlindedPresentation = {
      hybrid: 1,
      receipt: { encoding: "cose", coseHex: direct.coseHex, holderPqCoseHex: direct.holderPqCoseHex },
      pqCoseHex: w.hybrid.pqCoseHex,
    };
    assert.deepEqual(claimRows(presentation, w.receiptPolicy, w.recipient.thumbprint), claimRows(directPresentation, w.receiptPolicy, w.recipient.thumbprint));

    const start = w.hybrid.body.timestampMs;
    const end = start + 10_000;
    const rail = generateExtractKeys();
    const issuedReceipt = asSigned(w.hybrid.issued, w.issuer.pin.ed25519Spki, w.hybrid.body);
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: end,
        settlements: [{ ref: w.hybrid.body.x402PaymentRef!, amount: w.hybrid.body.amount, currency: w.hybrid.body.currency, timestampMs: start, beneficiary: w.hybrid.body.payee }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const anchor = signHybridCheckpoint(buildCheckpointClaims(0, [], start - 10_000, start, null), w.issuer.signer, w.issuer.pqSigner);
    const checkpoint = signHybridCheckpoint(
      buildCheckpointClaims(1, [issuedReceipt], start, end, checkpointHash(anchor.checkpoint)),
      w.issuer.signer,
      w.issuer.pqSigner,
    );
    const policy = { mode: "hybrid" as const, issuerId: "h1-holder-audit", receiptPairs: [w.issuer.pin], checkpointPairs: [w.issuer.pin] };
    const inputFor = (receipt: HybridBlindedPresentation) => ({
      receipts: [receipt],
      checkpoints: [checkpoint],
      anchorCheckpoint: anchor,
      extract,
      trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: start, windowEndMs: end },
      presentationAudience: w.recipient.thumbprint,
    });
    const fromSeal: AuditReport = auditHybrid(inputFor(presentation), policy, { holder: true });
    const fromDirect: AuditReport = auditHybrid(inputFor(directPresentation), policy, { holder: true });
    assert.equal(fromSeal.ok, true, JSON.stringify(fromSeal.findings));
    assert.equal(fromDirect.ok, true, JSON.stringify(fromDirect.findings));
    assert.deepEqual(fromSeal, fromDirect);
  });

  it("refuses a holder half whose last byte was changed, through the open path, as pq-signature-bad", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = [...HIDEABLE];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.hybrid, row, w.holderPq));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const decoded = decodeSealedPlaintext(await plaintextOf(sealed.sealed[0]!, session, w.hybrid.hash));
    const holderHalf = holderHalfOf(decoded);
    assert.ok(holderHalf !== undefined, decoded.ok ? "no holder half" : `${decoded.code}: ${decoded.detail}`);
    if (holderHalf === undefined || !decoded.ok) return;
    const altered = Uint8Array.from(holderHalf);
    altered[altered.length - 1] = (altered[altered.length - 1]! + 1) & 0xff;
    const again = encodeSealedPlaintext(withHolderHalf(decoded.presentation, decoded.pqHalf, altered));
    assert.equal(again.ok, true, again.ok ? "" : `${again.code}: ${again.detail}`);
    if (!again.ok) return;
    const opened = await openSealedDisclosure(openOf(session, recordFacts(w.hybrid, row), [await reseal(session, w.hybrid.hash, again.plaintext)]));
    expectRefusal(opened, "pq-signature-bad");
  });

  it("refuses a holder half taken from another receipt, through the open path, as pq-suite-mismatch", async () => {
    if (!positive()) return;
    const w = world();
    const first = await prepare();
    const second = await prepare();
    const row = [...HIDEABLE];
    const sealedFirst = await sealDisclosure(first.history, sealInput(first, w.hybrid, row, w.holderPq));
    const sealedSecond = await sealDisclosure(second.history, sealInput(second, w.other, row, w.holderPq));
    assert.equal(sealedFirst.ok, true, sealedFirst.ok ? "" : `${sealedFirst.code}: ${sealedFirst.detail}`);
    assert.equal(sealedSecond.ok, true, sealedSecond.ok ? "" : `${sealedSecond.code}: ${sealedSecond.detail}`);
    if (!sealedFirst.ok || !sealedSecond.ok) return;
    const decoded = decodeSealedPlaintext(await plaintextOf(sealedFirst.sealed[0]!, first, w.hybrid.hash));
    const swappedFrom = decodeSealedPlaintext(await plaintextOf(sealedSecond.sealed[0]!, second, w.other.hash));
    const foreign = holderHalfOf(swappedFrom);
    assert.ok(foreign !== undefined && decoded.ok, "both plaintexts carry a holder half");
    if (foreign === undefined || !decoded.ok) return;
    const again = encodeSealedPlaintext(withHolderHalf(decoded.presentation, decoded.pqHalf, foreign));
    assert.equal(again.ok, true, again.ok ? "" : `${again.code}: ${again.detail}`);
    if (!again.ok) return;
    const opened = await openSealedDisclosure(openOf(first, recordFacts(w.hybrid, row), [await reseal(first, w.hybrid.hash, again.plaintext)]));
    expectRefusal(opened, "pq-suite-mismatch");
  });

  it("refuses to seal a receipt that names claim -71101 without the holder ML-DSA-87 signer, as pq-signature-missing", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const sealed = await sealDisclosure(session.history, sealInput(session, w.hybrid, ["amount"]));
    expectRefusal(sealed, "pq-signature-missing", /-71101/);
  });

  it("refuses a 0.24.0 two-element object of a receipt that names claim -71101, as pq-signature-missing", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = [...HIDEABLE];
    const presentation = presentBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, row), w.holder, { aud: w.recipient.thumbprint });
    const encoded = encodeSealedPlaintext({ presentation, pqHalf: bytesOf(w.hybrid.pqCoseHex) });
    assert.equal(encoded.ok, true, encoded.ok ? "" : encoded.detail);
    if (!encoded.ok) return;
    assert.equal(encoded.plaintext.length, 12288);
    const opened = await openSealedDisclosure(openOf(session, recordFacts(w.hybrid, row), [await reseal(session, w.hybrid.hash, encoded.plaintext)]));
    expectRefusal(opened, "pq-signature-missing");
  });

  it("opens a 0.24.0 two-element object that does not name claim -71101, with the issuer half and no holder half", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = [...HIDEABLE];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.classic, row));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const plaintext = await plaintextOf(sealed.sealed[0]!, session, w.classic.hash);
    assert.equal(plaintext.length, 7168);
    assert.equal(toHex(plaintext.subarray(0, 7)), "a23a0001156282");
    const opened = await openSealedDisclosure(openOf(session, recordFacts(w.classic, row), sealed.sealed));
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    const presentation = presentationOf(opened.receipts[0]!);
    assert.ok(presentation !== undefined, "the opened receipt carries its presentation");
    assert.equal(presentation.pqCoseHex, w.classic.pqCoseHex);
    assert.equal(Object.hasOwn(presentation.receipt, "holderPqCoseHex"), false);
    const names = opened.receipts[0]!.claims.map((claim) => claim.name).filter((name) => !STRUCTURAL_CLAIMS.includes(name)).sort();
    assert.deepEqual(names, [...HIDEABLE].sort());
  });

  it("does not call a holderPqHalf getter on Object.prototype when a two-element object opens", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = ["amount"];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.classic, row));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    let reads = 0;
    const previous = Object.getOwnPropertyDescriptor(Object.prototype, "holderPqHalf");
    Object.defineProperty(Object.prototype, "holderPqHalf", {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return new Uint8Array([1, 2, 3, 4]);
      },
    });
    try {
      const opened = await openSealedDisclosure(openOf(session, recordFacts(w.classic, row), sealed.sealed));
      assert.equal(reads, 0);
      assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
      if (!opened.ok) return;
      const presentation = presentationOf(opened.receipts[0]!);
      assert.ok(presentation !== undefined);
      assert.equal(Object.hasOwn(presentation.receipt, "holderPqCoseHex"), false);
    } finally {
      if (previous === undefined) delete (Object.prototype as { holderPqHalf?: unknown }).holderPqHalf;
      else Object.defineProperty(Object.prototype, "holderPqHalf", previous);
    }
  });

  it("keeps the measured padded sizes: classic 7168, hybrid without a holder half 12288, plain triple 17408", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const aud = w.recipient.thumbprint;
    const classicPresentation = presentBlindedReceipt(w.classic.issued, disclosures(w.classic, HIDEABLE), w.holder, { aud });
    const classicEncoded = encodeSealedPlaintext({ presentation: classicPresentation, pqHalf: bytesOf(w.classic.pqCoseHex) });
    assert.equal(outcome(classicEncoded), "ok");
    if (classicEncoded.ok) assert.equal(classicEncoded.plaintext.length, 7168);
    const hybridPresentation = presentBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, HIDEABLE), w.holder, { aud });
    const hybridEncoded = encodeSealedPlaintext({ presentation: hybridPresentation, pqHalf: bytesOf(w.hybrid.pqCoseHex) });
    assert.equal(outcome(hybridEncoded), "ok");
    if (hybridEncoded.ok) assert.equal(hybridEncoded.plaintext.length, 12288);
    const presented = presentHybridBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, HIDEABLE), w.holder, w.holderPq, { aud });
    const parts = [bytesOf(presented.coseHex), bytesOf(w.hybrid.pqCoseHex), bytesOf(presented.holderPqCoseHex)];
    assert.deepEqual(parts.map((part) => part.length), [3690, 7953, 4825]);
    const unpadded = 1 + 5 + 1 + parts.reduce((sum, part) => sum + head(part.length) + part.length, 0) + 5;
    const pad = sealedPadLength(unpadded);
    assert.equal(unpadded + head(pad) + pad, 17408);
    const written = encodeCbor(cborMap([[-71011, parts], [-71012, new Uint8Array(pad)]]));
    assert.equal(written.length, 17408);
  });

  it("encodes the compact triple at 13312 octets and restores the issuer half byte for byte", () => {
    if (!requirePositiveRuntime()) return;
    const w = world();
    const presented = presentHybridBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, HIDEABLE), w.holder, w.holderPq, {
      aud: w.recipient.thumbprint,
    });
    const encoded = encodeSealedPlaintext(withHolderHalf(bytesOf(presented.coseHex), bytesOf(w.hybrid.pqCoseHex), bytesOf(presented.holderPqCoseHex)));
    assert.equal(encoded.ok, true, encoded.ok ? "" : `${encoded.code}: ${encoded.detail}`);
    if (!encoded.ok) return;
    assert.equal(encoded.plaintext.length, 13312);
    const decoded = decodeSealedPlaintext(encoded.plaintext);
    assert.equal(decoded.ok, true, decoded.ok ? "" : `${decoded.code}: ${decoded.detail}`);
    if (!decoded.ok) return;
    assert.equal(toHex(decoded.pqHalf), w.hybrid.pqCoseHex);
    assert.equal(toHex(holderHalfOf(decoded) ?? new Uint8Array()), presented.holderPqCoseHex);
  });

  it("refuses a bstr of 17408 octets as cbor-too-large when it is decoded", () => {
    assert.throws(
      () => decodeCbor(encodeCbor(new Uint8Array(17408))),
      (err: unknown) => err instanceof Error && err.message === "cbor-too-large",
    );
  });

  it("refuses an own holderPq getter as disclosure-encoding and does not call it", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const input = sealInput(session, w.classic, ["amount"]);
    let reads = 0;
    Object.defineProperty(input, "holderPq", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return w.holderPq;
      },
    });
    const sealed = await sealDisclosure(session.history, input);
    assert.equal(reads, 0);
    expectRefusal(sealed, "disclosure-encoding", /accessor/);
  });

  it("refuses a non-enumerable holderPq as disclosure-encoding", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const input = sealInput(session, w.classic, ["amount"]);
    Object.defineProperty(input, "holderPq", { value: w.holderPq, enumerable: false, writable: true, configurable: true });
    const sealed = await sealDisclosure(session.history, input);
    expectRefusal(sealed, "disclosure-encoding", /not enumerable/);
  });

  it("treats a holderPq only on the prototype as not presented and does not call it", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    let reads = 0;
    const previous = Object.getOwnPropertyDescriptor(Object.prototype, "holderPq");
    Object.defineProperty(Object.prototype, "holderPq", {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return w.holderPq;
      },
    });
    try {
      const sealed = await sealDisclosure(session.history, sealInput(session, w.hybrid, ["amount"]));
      assert.equal(reads, 0);
      expectRefusal(sealed, "pq-signature-missing");
    } finally {
      if (previous === undefined) delete (Object.prototype as { holderPq?: unknown }).holderPq;
      else Object.defineProperty(Object.prototype, "holderPq", previous);
    }
  });

  it("refuses to seal with a holder signer on a receipt that does not name claim -71101, as pq-signature-missing", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = ["amount"];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.classic, row, w.holderPq));
    expectRefusal(sealed, "pq-signature-missing", /legacy-object/);
  });

  it("refuses to seal with a holder ML-DSA-87 signer whose key is not the one claim -71101 names", async () => {
    if (!positive()) return;
    const w = world();
    const session = await prepare();
    const row = ["amount"];
    const sealed = await sealDisclosure(session.history, sealInput(session, w.hybrid, row, w.opener.pqSigner));
    // The opener's code for a holder half under another key.
    expectRefusal(sealed, "issuer-key-mismatch");
    // The same input with the key claim -71101 names still seals.
    const fresh = await prepare();
    const good = await sealDisclosure(fresh.history, sealInput(fresh, w.hybrid, row, w.holderPq));
    assert.equal(good.ok, true, good.ok ? "" : `${good.code}: ${good.detail}`);
  });

  it("opens a hybrid holder seal through verifyDisputeSealedHybrid and returns receiptHash, claims and the presentation", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, ["amount"], w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const result = await disputeCall(ctx, sealed.sealed);
    assert.equal(result.ok, true, result.ok ? "" : result.refusal === null ? JSON.stringify(result.report.findings) : `${result.refusal.code}: ${result.refusal.detail}`);
    if (!result.ok) return;
    assert.equal(result.report.ok, true);
    assert.deepEqual(Object.keys(result.receipts[0]!), ["receiptHash", "claims", "presentation"]);
    assert.deepEqual(result.receipts[0]!.claims.map((claim) => claim.name), ["amount"]);
  });

  it("reports an altered holder half as pq-signature-bad beside an ok dispute report", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, ["amount"], w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const decoded = decodeSealedPlaintext(await plaintextOf(sealed.sealed[0]!, ctx.session, w.hybrid.hash, ctx.recordHash));
    const holderHalf = holderHalfOf(decoded);
    assert.ok(holderHalf !== undefined && decoded.ok);
    if (holderHalf === undefined || !decoded.ok) return;
    const altered = Uint8Array.from(holderHalf);
    altered[altered.length - 1] = (altered[altered.length - 1]! + 1) & 0xff;
    const again = encodeSealedPlaintext(withHolderHalf(decoded.presentation, decoded.pqHalf, altered));
    assert.equal(again.ok, true, again.ok ? "" : `${again.code}: ${again.detail}`);
    if (!again.ok) return;
    const object = await reseal(ctx.session, w.hybrid.hash, again.plaintext, ctx.recordHash);
    const result = await disputeCall(ctx, [object]);
    assert.equal(result.ok, false);
    if (result.ok) return;
    assert.ok(result.refusal !== null);
    assert.equal(result.refusal.code, "pq-signature-bad", result.refusal.detail);
    assert.equal(result.report.ok, true);
    const alteredCodes: readonly string[] = result.report.findings.map((finding) => finding.code);
    assert.equal(alteredCodes.includes("pq-signature-bad"), false);
  });

  it("reports a 0.24.0 two-element object of a claim -71101 receipt as pq-signature-missing beside an ok dispute report", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const presentation = presentBlindedReceipt(w.hybrid.issued, disclosures(w.hybrid, ["amount"]), w.holder, { aud: w.recipient.thumbprint });
    const encoded = encodeSealedPlaintext({ presentation, pqHalf: bytesOf(w.hybrid.pqCoseHex) });
    assert.equal(encoded.ok, true, encoded.ok ? "" : encoded.detail);
    if (!encoded.ok) return;
    const object = await reseal(ctx.session, w.hybrid.hash, encoded.plaintext, ctx.recordHash);
    const result = await disputeCall(ctx, [object]);
    assert.equal(result.ok, false, result.ok ? "accepted" : "");
    if (result.ok) return;
    assert.ok(result.refusal !== null, "the dispute verified; the refusal is the opening");
    assert.equal(result.refusal.code, "pq-signature-missing", result.refusal.detail);
    assert.equal(result.report.ok, true);
    const missingCodes: readonly string[] = result.report.findings.map((finding) => finding.code);
    assert.equal(missingCodes.includes("pq-signature-missing"), false);
  });
});

/** One audit fixture, so two presentations are judged under the same rail, checkpoints and audience. */
function holderAuditReports(left: HybridBlindedPresentation, right: HybridBlindedPresentation): { left: AuditReport; right: AuditReport } {
  const w = world();
  const start = w.hybrid.body.timestampMs;
  const end = start + 10_000;
  const rail = generateExtractKeys();
  const issuedReceipt = asSigned(w.hybrid.issued, w.issuer.pin.ed25519Spki, w.hybrid.body);
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
      settlements: [{ ref: w.hybrid.body.x402PaymentRef!, amount: w.hybrid.body.amount, currency: w.hybrid.body.currency, timestampMs: start, beneficiary: w.hybrid.body.payee }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const anchor = signHybridCheckpoint(buildCheckpointClaims(0, [], start - 10_000, start, null), w.issuer.signer, w.issuer.pqSigner);
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(1, [issuedReceipt], start, end, checkpointHash(anchor.checkpoint)),
    w.issuer.signer,
    w.issuer.pqSigner,
  );
  const policy = { mode: "hybrid" as const, issuerId: "h1-holder-audit", receiptPairs: [w.issuer.pin], checkpointPairs: [w.issuer.pin] };
  const inputFor = (receipt: HybridBlindedPresentation) => ({
    receipts: [receipt],
    checkpoints: [checkpoint],
    anchorCheckpoint: anchor,
    extract,
    trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct-1", railId: "mock-rail", windowStartMs: start, windowEndMs: end },
    presentationAudience: w.recipient.thumbprint,
  });
  return {
    left: auditHybrid(inputFor(left), policy, { holder: true }),
    right: auditHybrid(inputFor(right), policy, { holder: true }),
  };
}

describe("verifyDisputeSealedHybrid: a successful receipt carries the opened presentation", () => {
  it("audits the dispute presentation the same as openSealedDisclosure", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const row = ["amount"];
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, row, w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const result = await disputeCall(ctx, sealed.sealed);
    assert.equal(result.ok, true, result.ok ? "" : result.refusal === null ? JSON.stringify(result.report.findings) : `${result.refusal.code}: ${result.refusal.detail}`);
    if (!result.ok) return;
    const fromDispute = result.receipts[0]!.presentation;
    assert.ok(fromDispute, "the dispute receipt carries its presentation");
    assert.equal(typeof fromDispute.receipt.holderPqCoseHex, "string");
    const opened = await openSealedDisclosure(openOf(ctx.session, recordFacts(w.hybrid, row, ctx.recordHash), sealed.sealed));
    assert.equal(opened.ok, true, opened.ok ? "" : `${opened.code}: ${opened.detail}`);
    if (!opened.ok) return;
    const fromOpen = presentationOf(opened.receipts[0]!);
    assert.ok(fromOpen, "openSealedDisclosure returns the presentation");
    assert.equal(fromDispute.receipt.coseHex, fromOpen.receipt.coseHex);
    assert.equal(fromDispute.receipt.holderPqCoseHex, fromOpen.receipt.holderPqCoseHex);
    assert.equal(fromDispute.pqCoseHex, fromOpen.pqCoseHex);
    const reports = holderAuditReports(fromDispute, fromOpen);
    assert.deepEqual(reports.left, reports.right);
    assert.deepEqual(result.receipts[0]!.claims.map((claim) => claim.name), ["amount"]);
  });

  it("a copy of the dispute presentation with a changed holder half fails the audit", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, ["amount"], w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const result = await disputeCall(ctx, sealed.sealed);
    assert.equal(result.ok, true);
    if (!result.ok) return;
    const fromDispute = result.receipts[0]!.presentation;
    const half = fromDispute.receipt.holderPqCoseHex!;
    const last = half.slice(-1) === "0" ? "1" : "0";
    const changed: HybridBlindedPresentation = {
      hybrid: 1,
      receipt: { encoding: "cose", coseHex: fromDispute.receipt.coseHex, holderPqCoseHex: `${half.slice(0, -1)}${last}` },
      pqCoseHex: fromDispute.pqCoseHex,
    };
    const reports = holderAuditReports(fromDispute, changed);
    // Only `amount` is disclosed here, so both audits also report the checkpoint totals; the holder half is the difference.
    const pq = (report: AuditReport) => report.findings.map((f) => f.code).filter((code) => code.startsWith("pq-"));
    assert.deepEqual(pq(reports.left), [], JSON.stringify(reports.left.findings));
    assert.equal(reports.right.ok, false);
    assert.ok(pq(reports.right).length > 0, JSON.stringify(reports.right.findings));
  });

  it("a refused hybrid dispute returns no receipts", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, ["amount"], w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const input = {
      opening: ctx.opening,
      disclosure: ctx.record,
      retention: ctx.retention,
      heldReceiptHashes: [w.hybrid.hash],
    };
    // A caller who puts the sender policy on the dispute input. Trust is not read from the input.
    Object.defineProperty(input, "policy", { value: w.senderPolicy, enumerable: true, writable: true, configurable: true });
    const result = await verifyDisputeSealedHybrid(
      input,
      { roots: { issuer: w.openerPolicy, payee: w.recipientPolicy }, policy: w.senderPolicy, recipientPolicy: w.recipientPolicy },
      sealed.sealed,
      { receiptPolicy: w.receiptPolicy, kemStatement: ctx.session.prepared.key.statement, kemPins: [w.recipient.pin], recipientPrivateKey: ctx.session.prepared.key.privateKey },
    );
    assert.equal(result.ok, false);
    if (result.ok) return;
    assert.equal(result.report.refused, "dispute-trust-not-input");
    assert.equal(result.refusal, null);
    assert.equal(Object.hasOwn(result, "receipts"), false);
  });

  it("freezes the dispute presentation so the caller cannot change it", async () => {
    if (!positive()) return;
    const w = world();
    const ctx = await disputeContext();
    const sealed = await sealDisclosure(ctx.session.history, sealInput(ctx.session, w.hybrid, ["amount"], w.holderPq, ctx.recordHash, ctx.openingHash));
    assert.equal(sealed.ok, true, sealed.ok ? "" : `${sealed.code}: ${sealed.detail}`);
    if (!sealed.ok) return;
    const result = await disputeCall(ctx, sealed.sealed);
    assert.equal(result.ok, true, result.ok ? "" : result.refusal === null ? JSON.stringify(result.report.findings) : `${result.refusal.code}: ${result.refusal.detail}`);
    if (!result.ok) return;
    const receipt = result.receipts[0]!;
    const presentation = receipt.presentation;
    assert.ok(presentation, "the dispute receipt carries its presentation");
    assert.equal(Object.isFrozen(result), true);
    assert.equal(Object.isFrozen(result.receipts), true);
    assert.equal(Object.isFrozen(receipt), true);
    assert.equal(Object.isFrozen(receipt.claims), true);
    assert.equal(Object.isFrozen(presentation), true);
    assert.equal(Object.isFrozen(presentation.receipt), true);
    const before = presentation.receipt.holderPqCoseHex;
    assert.throws(() => {
      (presentation as { hybrid: number }).hybrid = 2;
    }, TypeError);
    assert.throws(() => {
      (presentation as { extra?: number }).extra = 1;
    }, TypeError);
    assert.throws(() => {
      (presentation.receipt as { coseHex: string }).coseHex = "00";
    }, TypeError);
    assert.throws(() => {
      (receipt as { presentation?: unknown }).presentation = undefined;
    }, TypeError);
    assert.equal(presentation.hybrid, 1);
    assert.equal(presentation.receipt.holderPqCoseHex, before);
  });
});
