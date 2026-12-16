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
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA384, KEM_MLKEM1024_P384 } from "hpke";

import { verifyDispute, type DisputeReport } from "@cedulon/audit";
import { createHybridPolicy, decodeCoseSign1, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  MemoryRecipientHistory,
  MemorySenderHistory,
  STRUCTURAL_CLAIMS,
  openEncrypt0,
  openSealedDisclosure,
  sealDisclosure,
  verifyDisputeSealed,
  verifyKemStatement,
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
  claimsFor,
  hexOf,
  holder,
  provePossession,
  sha256,
  signStatement,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";
import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";
import {
  V2_KEM_RECIPIENT_SEED,
  VectorFileError,
  buildCaller,
  canonicalJson,
  checkExpected,
  readVectorFile,
  referenceExpected,
  sealedRecordFacts,
  seedOf,
  signerKeys,
  type V2Signer,
  type VectorFile,
} from "./pq-v2-vectors.ts";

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

describe("verifyDisputeSealed: a successful receipt carries the opened presentation", () => {
  it("a classic seal has no holder half and verifyDisputeSealed still returns the presentation", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const s = await sealedOnce();
    const result = await verifyBaseline();
    const receipts = opened(result);
    assert.deepEqual(Object.keys(receipts[0]!), ["receiptHash", "claims", "presentation"]);
    const verified = verifyKemStatement(s.key.statement, [w.recipient.pin]);
    assert.equal(verified.ok, true, verified.ok ? "" : `${verified.code}: ${verified.detail}`);
    if (!verified.ok) return;
    const direct = await openSealedDisclosure({
      record: {
        recipient: w.recipient.thumbprint,
        disclosureRecordHash: disclosureRecordHash(w.record),
        receiptHashes: w.hashes,
        claims: w.rows,
        pair: { edKey: createPublicKey(w.sender.pin.ed25519Spki), pqKey: createPublicKey(w.sender.pin.mlDsa87Spki) },
      },
      recordPolicy: w.recordPolicy,
      receiptPolicy: w.receiptPolicy,
      kemStatementHash: hexOf(verified.statement.kemStatementHash),
      recipientPrivateKey: s.key.privateKey,
      sealed: s.sealed,
    });
    assert.equal(direct.ok, true, direct.ok ? "" : `${direct.code}: ${direct.detail}`);
    if (!direct.ok) return;
    assert.equal(receipts.length, direct.receipts.length);
    for (let i = 0; i < receipts.length; i += 1) {
      const presentation = receipts[i]!.presentation;
      assert.ok(presentation, "the dispute receipt carries its presentation");
      assert.equal(Object.hasOwn(presentation.receipt, "holderPqCoseHex"), false);
      assert.equal(canonicalJson(presentation), canonicalJson(direct.receipts[i]!.presentation));
      for (const claim of receipts[i]!.claims) assert.equal(STRUCTURAL_CLAIMS.includes(claim.name), false);
    }
  });

  it("a refused classic dispute returns no receipts", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const w = world();
    const result = await verifyBaseline(inputOf({ retention: retentionOf(w, w.record, { retentionUntilMs: RETENTION_UNTIL + DAY }) }));
    assert.equal(result.ok, false);
    if (result.ok) return;
    assert.equal(result.report.ok, false);
    assert.equal(result.report.refused, "retention-until-exceeded");
    assert.equal(result.refusal, null);
    assert.equal(Object.hasOwn(result, "receipts"), false);
  });
});

/** A member whose keys are the v2 signer's, derived from its labels, so its pins are `interop/pq/v2/pins/<signer>.json`. */
function v2Member(signer: V2Signer): Member {
  const k = signerKeys(signer);
  return {
    ed: k.ed,
    signer: pemSigner(k.ed.privateKeyPem, k.ed.publicKeyPem),
    pqSigner: pemPqSigner(k.ml.privateKeyPem, k.ml.publicKeyPem),
    pin: { ed25519Spki: k.ed.publicKeyPem, mlDsa87Spki: k.ml.publicKeyPem },
    thumbprint: keyThumbprint(k.ed.publicKeyPem),
  };
}

/** The recipient's MLKEM1024-P384 public key for the 32-octet private key the seed label names. */
async function kemPublicKeyOf(privateKey: Uint8Array): Promise<Uint8Array> {
  const suite = new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM);
  const priv = await suite.DeserializePrivateKey(privateKey, true);
  const subtle = globalThis.crypto.subtle as SubtleCrypto & { getPublicKey(key: CryptoKey, usages: string[]): Promise<CryptoKey> };
  return new Uint8Array(await suite.SerializePublicKey(await subtle.getPublicKey(priv as unknown as CryptoKey, ["encapsulateBits"]) as never));
}

type SealedVector = {
  /** The vector file as JSON data, `expected` still to be set. */
  file: Record<string, unknown>;
  hashes: string[];
  /** Each sealed object's plaintext, opened here from its classic payload with that object's own receipt hash. */
  plaintexts: { receiptHash: string; plaintextHex: string }[];
  /** The receipts verifyDisputeSealed opens from the same objects: business claims and the presentation. */
  receipts: readonly OpenedReceipt[];
  kemStatementHash: string;
  record: DisclosureRecord;
};

let sealedVectorMade: Promise<SealedVector> | undefined;

/**
 * The world of the two-object test above, with v2 keys: the issuer signs the
 * receipts, the opening, the record and the sealed objects; the recipient is
 * the payee party and holds the KEM key of `cedulon-pq-v2 kem recipient seed`.
 */
function sealedVector(): Promise<SealedVector> {
  sealedVectorMade ??= (async () => {
    const issuer = v2Member("issuer");
    const recipient = v2Member("recipient");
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
      { disputeId: DISPUTE, receiptHashes: hashes, opener: issuer.thumbprint, parties: [recipient.thumbprint], claims: rows, checks: ["manifest-terms"] },
      issuer.ed.privateKeyPem,
      issuer.ed.publicKeyPem,
    );
    const openingHash = disputeOpeningHash(opening);
    const record = recordOf({ sender: issuer, recipient, hashes, rows, openingHash });
    const receiptPolicy = policyOf([issuer.pin]);
    const recordPolicy = policyOf([issuer.pin]);
    const roots = { issuerRootPem: [issuer.ed.publicKeyPem], payeeRootPem: [recipient.ed.publicKeyPem], arbiterPem: [] };

    const privateKey = seedOf(V2_KEM_RECIPIENT_SEED);
    const publicKey = await kemPublicKeyOf(privateKey);
    const openingBytes = bytesOf(openingHash);
    const imported = MemoryRecipientHistory.importData({
      version: 1,
      keys: [{ kemKeyHash: hexOf(sha256(publicKey)), disputeId: DISPUTE, openingHash }],
      revocations: [],
    });
    assert.ok(imported.ok, imported.ok ? "" : `${imported.code}: ${imported.detail}`);
    if (!imported.ok) throw new Error("unreachable");
    const key: KeyHolder = {
      party: recipient,
      publicKey,
      privateKey,
      statement: signStatement(recipient, claimsFor(recipient, publicKey, { disputeId: DISPUTE, openingHash: openingBytes })),
    };
    const history = new MemorySenderHistory();
    const verified = checked(key.statement, checkOptions(recipient, { disputeId: DISPUTE, openingHash: openingBytes }));
    await provePossession(history, imported.history, key, verified);
    const status = await acceptedStatus(history, recipient, verified);
    const byHash = new Map([a, b].map((r) => [r.hash, r]));
    const sealedResult = await sealDisclosure(history, {
      record: {
        recipient: recipient.thumbprint,
        disclosureRecordHash: disclosureRecordHash(record),
        receiptHashes: hashes,
        claims: rows,
        retentionUntilMs: RETENTION_UNTIL,
        pair: { edKey: createPublicKey(issuer.pin.ed25519Spki), pqKey: createPublicKey(issuer.pin.mlDsa87Spki) },
      },
      disputeId: DISPUTE,
      openingHash,
      recipientRetentionUntilMs: RETENTION_UNTIL,
      receipts: rows.map((row) => {
        const r = byHash.get(row.receiptHash)!;
        return { receiptHash: r.hash, issued: r.issued, pqCoseHex: r.pqCoseHex, disclosures: row.claims.map((name) => r.disclosures[HIDEABLE.indexOf(name)]!) };
      }),
      receiptPolicy,
      holder: pemSigner(holderKeys.privateKeyPem, holderKeys.publicKeyPem),
      kemStatement: key.statement,
      kemPins: [recipient.pin],
      status,
      signer: issuer.signer,
      pqSigner: issuer.pqSigner,
      clock: () => NOW,
    });
    assert.equal(sealedResult.ok, true, sealedResult.ok ? "" : `${sealedResult.code}: ${sealedResult.detail}`);
    if (!sealedResult.ok) throw new Error("unreachable");
    const sealed = sealedResult.sealed;
    assert.equal(sealed.length, 2);

    const kemStatementHash = hexOf(verified.kemStatementHash);
    const plaintexts: SealedVector["plaintexts"] = [];
    for (let i = 0; i < sealed.length; i += 1) {
      const encrypt0 = decodeCoseSign1(Buffer.from(sealed[i]!.receipt.coseHex, "hex")).payload;
      const plain = await openEncrypt0(encrypt0, {
        recipientPrivateKey: seedOf(V2_KEM_RECIPIENT_SEED),
        kid: recipient.thumbprint,
        kemStatementHash: bytesOf(kemStatementHash),
        receiptHash: bytesOf(hashes[i]!),
        externalAad: bytesOf(disclosureRecordHash(record)),
      });
      assert.equal(plain.ok, true, plain.ok ? "" : `${plain.code}: ${plain.detail}`);
      if (!plain.ok) throw new Error("unreachable");
      plaintexts.push({ receiptHash: hashes[i]!, plaintextHex: hexOf(plain.plaintext) });
    }
    const disputed = await verifyDisputeSealed(
      { opening, disclosure: record, pins: roots, heldReceiptHashes: hashes, policy: recordPolicy },
      sealed,
      { receiptPolicy, kemStatement: key.statement, kemPins: [recipient.pin], recipientPrivateKey: seedOf(V2_KEM_RECIPIENT_SEED) },
    );
    const receipts = opened(disputed);
    const file = {
      record: "sealed",
      verify: "openSealedDisclosure",
      input: {
        evidence: { record, opening, sealed },
        caller: {
          recordPolicy: { issuerId: "cedulon-pq-v2 issuer", pins: ["issuer"] },
          receiptPolicy: { issuerId: "cedulon-pq-v2 issuer", pins: ["issuer"] },
          kemStatementHash,
          recipientSeed: V2_KEM_RECIPIENT_SEED,
          roots: { issuer: ["issuer"], payee: ["recipient"], arbiter: [] },
          heldReceiptHashes: hashes,
        },
      },
      expected: null as unknown,
    };
    return { file, hashes, plaintexts, receipts, kemStatementHash, record };
  })();
  return sealedVectorMade;
}

/** The file through JSON, as it would be read from disk, with this `expected`. */
function sealedFile(v: SealedVector, expected: unknown, edit?: (file: Record<string, any>) => void): VectorFile {
  const copy = JSON.parse(JSON.stringify({ ...v.file, expected })) as Record<string, any>;
  edit?.(copy);
  return readVectorFile(Buffer.from(JSON.stringify(copy)), "sealed/positive.json");
}

type StatedSealed = { verdict: string; receipts: { receiptHash: string; claims: { value: unknown }[] }[]; plaintexts: { receiptHash: string; plaintextHex: string }[] };

/** The expected a positive sealed file states: the reference's receipts, and the plaintexts opened here object by object. */
async function statedExpected(v: SealedVector): Promise<StatedSealed> {
  const reference = (await referenceExpected(sealedFile(v, null))) as { receipts: unknown };
  return JSON.parse(JSON.stringify({ verdict: "opened", receipts: reference.receipts, plaintexts: v.plaintexts }));
}

function flipHex(hex: string, at: number): string {
  return hex.slice(0, at) + (hex[at] === "0" ? "1" : "0") + hex.slice(at + 1);
}

describe("v2 sealed form: a disclosure record listing two receipts, opened in two stages", () => {
  it("opens both sealed objects: receipts equal verifyDisputeSealed's, and each plaintext equals its own object's opening with its own receipt hash", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const v = await sealedVector();
    assert.notEqual(v.plaintexts[0]!.plaintextHex, v.plaintexts[1]!.plaintextHex);
    const reference = (await referenceExpected(sealedFile(v, null))) as { verdict: string; receipts: OpenedReceipt[]; plaintexts: unknown };
    assert.equal(reference.verdict, "opened");
    assert.equal(canonicalJson(reference.plaintexts), canonicalJson(v.plaintexts));
    assert.deepEqual(
      reference.receipts.map((r) => r.receiptHash),
      v.hashes,
    );
    const disputeReceipts = reference.receipts.map((r) => ({
      receiptHash: r.receiptHash,
      claims: r.claims.filter((c) => !STRUCTURAL_CLAIMS.includes(c.name)),
      presentation: r.presentation,
    }));
    assert.equal(canonicalJson(disputeReceipts), canonicalJson(JSON.parse(JSON.stringify(v.receipts))));
    await checkExpected(sealedFile(v, await statedExpected(v)));
  });

  for (const [what, edit] of [
    ["the first object's plaintext changed", (e: StatedSealed) => { e.plaintexts[0]!.plaintextHex = flipHex(e.plaintexts[0]!.plaintextHex, 0); }],
    ["the second object's plaintext changed", (e: StatedSealed) => { e.plaintexts[1]!.plaintextHex = flipHex(e.plaintexts[1]!.plaintextHex, 10); }],
    ["the plaintexts in the other order", (e: StatedSealed) => { e.plaintexts.reverse(); }],
    ["the second object's plaintext under the first object's receiptHash", (e: StatedSealed) => { e.plaintexts[1]!.receiptHash = e.plaintexts[0]!.receiptHash; }],
    ["the first object's plaintext only", (e: StatedSealed) => { e.plaintexts.pop(); }],
    ["the second receipt's claims changed", (e: StatedSealed) => { e.receipts[1]!.claims[0]!.value = "changed"; }],
    ["the receipts in the other order", (e: StatedSealed) => { e.receipts.reverse(); }],
  ] as const) {
    it(`fails a sealed file whose expected has ${what}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const v = await sealedVector();
      const expected = await statedExpected(v);
      edit(expected);
      await assert.rejects(() => checkExpected(sealedFile(v, expected)), (err: unknown) => err instanceof VectorFileError && err.fault === "expected-mismatch");
    });
  }

  it("refuses the parsed disclosure record in place of the facts verifyDisclosureRecordWithPair establishes (disclosure-encoding)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const v = await sealedVector();
    const file = sealedFile(v, null);
    const c = buildCaller(file);
    const result = await openSealedDisclosure({
      record: file.evidence.record as never,
      recordPolicy: c.recordPolicy as HybridPolicy,
      receiptPolicy: c.receiptPolicy as HybridPolicy,
      kemStatementHash: v.kemStatementHash,
      recipientPrivateKey: seedOf(V2_KEM_RECIPIENT_SEED),
      sealed: file.evidence.sealed as unknown[],
    });
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-encoding");
  });

  it("a JSON round trip of a built policy passed to openSealedDisclosure is refused: hybrid-policy-invalid as the receipt policy, and as the cause of disclosure-envelope-unsigned as the record policy", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const v = await sealedVector();
    const file = sealedFile(v, null);
    const c = buildCaller(file);
    const facts = sealedRecordFacts(file.evidence, c);
    // openSealedDisclosure names an envelope that does not verify disclosure-envelope-unsigned, with the cause in the detail.
    const MEASURED = { recordPolicy: "disclosure-envelope-unsigned", receiptPolicy: "hybrid-policy-invalid" } as const;
    for (const member of ["recordPolicy", "receiptPolicy"] as const) {
      const result = await openSealedDisclosure({
        record: facts as never,
        recordPolicy: (member === "recordPolicy" ? JSON.parse(JSON.stringify(c.recordPolicy)) : c.recordPolicy) as HybridPolicy,
        receiptPolicy: (member === "receiptPolicy" ? JSON.parse(JSON.stringify(c.receiptPolicy)) : c.receiptPolicy) as HybridPolicy,
        kemStatementHash: v.kemStatementHash,
        recipientPrivateKey: seedOf(V2_KEM_RECIPIENT_SEED),
        sealed: file.evidence.sealed as unknown[],
      });
      assert.equal(result.ok, false, member);
      if (!result.ok) {
        assert.equal(result.code, MEASURED[member], `${member}: ${result.detail}`);
        assert.match(result.detail, /hybrid-policy-invalid/);
      }
    }
  });

  it("states a stage-one refusal as { verdict: refused, code }: one of the two sealed objects alone", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const v = await sealedVector();
    const reference = await referenceExpected(sealedFile(v, null, (f) => f.input.evidence.sealed.pop()));
    assert.deepEqual(reference, { verdict: "refused", code: "disclosure-receipt-set" });
  });

  it("fails a file whose record does not verify under its own references, with the file's name; it is never a verdict", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const v = await sealedVector();
    const file = sealedFile(v, null, (f) => {
      f.input.caller.heldReceiptHashes = [v.hashes[0]];
    });
    await assert.rejects(() => referenceExpected(file), (err: unknown) => {
      assert.ok(err instanceof VectorFileError);
      assert.equal(err.fault, "reference-refused");
      assert.equal(err.file, "sealed/positive.json");
      return true;
    });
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
