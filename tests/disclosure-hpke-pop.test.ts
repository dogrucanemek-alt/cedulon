import assert from "node:assert/strict";
import { createHmac, hkdfSync, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { decodeCbor, decodeCoseSign1, encodeCbor, encodeCoseSign1, isCborMap, type CborVal } from "@cedulon/cose";
import {
  CTY_KEM_KEY,
  CTY_KEM_KEY_POP,
  MemoryRecipientHistory,
  MemorySenderHistory,
  acceptPopAnswer,
  answerPopChallenge,
  commitSeal,
  issuePopChallenge,
  revokeRecipientKemKey,
  type HybridRecord,
  type PopChallenge,
  type VerifiedKemStatement,
} from "@cedulon/disclosure-hpke";
import { KEM_MLKEM1024_P384 } from "hpke";
import { outcome, requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import {
  NOW,
  OTHER_DISPUTE,
  OTHER_OPENING,
  SENDER,
  acceptedStatus,
  bytesOf,
  checkOptions,
  checked,
  claimsFor,
  hexOf,
  holder,
  mapBytes,
  party,
  rawMap,
  signRaw,
  signStatement,
  withPqHalf,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";

type Context = {
  sender: MemorySenderHistory;
  recipientHistory: MemoryRecipientHistory;
  p: Party;
  key: KeyHolder;
  statement: VerifiedKemStatement;
};

async function setup(name = "a"): Promise<Context> {
  const recipientHistory = new MemoryRecipientHistory();
  const p = party(name);
  const key = await holder(recipientHistory, p);
  return { sender: new MemorySenderHistory(), recipientHistory, p, key, statement: checked(key.statement, checkOptions(p)) };
}

async function issue(ctx: Context, now = NOW, sender = ctx.sender): Promise<PopChallenge> {
  const issued = await issuePopChallenge(sender, { statement: ctx.statement, senderThumbprint: SENDER, now });
  assert.ok(issued.ok, issued.ok ? "" : issued.detail);
  return issued.challenge;
}

async function answer(ctx: Context, challenge: PopChallenge): Promise<HybridRecord> {
  const answered = await answerPopChallenge(ctx.recipientHistory, challenge, {
    statement: ctx.key.statement,
    pin: ctx.p.pin,
    kemPrivateKey: ctx.key.privateKey,
    signer: ctx.p.signer,
    pqSigner: ctx.p.pqSigner,
  });
  assert.ok(answered.ok, answered.ok ? "" : answered.detail);
  return answered.answer;
}

function accept(ctx: Context, record: unknown, now = NOW) {
  return acceptPopAnswer(ctx.sender, record, { statement: ctx.statement, now });
}

function payloadOf(record: HybridRecord): Map<number, CborVal> {
  const map = decodeCbor(decodeCoseSign1(bytesOf(record.receipt.coseHex)).payload);
  assert.ok(isCborMap(map));
  return new Map(map.$map as Array<[number, CborVal]>);
}

/** The answer's payload with one value changed, signed again by `by`. */
function resigned(record: HybridRecord, by: Party, label: number, value: CborVal): HybridRecord {
  const entries = payloadOf(record);
  entries.set(label, value);
  return signRaw(by, mapBytes([...entries.entries()]), CTY_KEM_KEY_POP);
}

function expectCode(result: { ok: true } | { ok: false; code: string; detail: string }, code: string, detail?: RegExp): void {
  assert.equal(outcome(result), code, result.ok ? "accepted" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

function head(major: number, length: number): Buffer {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  return Buffer.from([(major << 5) | 25, length >> 8, length & 0xff]);
}

describe("disclosure-hpke proof of possession: accepted", () => {
  it("accepts the holder's answer, and the seal then passes", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    expectCode(await accept(ctx, await answer(ctx, await issue(ctx))), "ok");
    const status = await acceptedStatus(ctx.sender, ctx.p, ctx.statement);
    expectCode(await commitSeal(ctx.sender, { statement: ctx.statement, status, now: NOW }), "ok");
  });

  it("issues a fresh 1665-octet encapsulation and 32 random octets, recorded unused until now + 300000", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const one = await issuePopChallenge(ctx.sender, { statement: ctx.statement, senderThumbprint: SENDER, now: NOW });
    const two = await issuePopChallenge(ctx.sender, { statement: ctx.statement, senderThumbprint: SENDER, now: NOW });
    assert.ok(one.ok && two.ok);
    assert.equal(one.challenge.enc.length, 1665);
    assert.equal(one.challenge.challenge.length, 32);
    assert.equal(one.expiresAt, NOW + 300_000);
    assert.notDeepEqual(one.challenge.enc, two.challenge.enc);
    assert.notDeepEqual(one.challenge.challenge, two.challenge.challenge);
  });

  it("computes the MAC of section 8 exactly: HMAC-SHA-384 under HKDF-SHA384(shared secret, empty salt, info, 48) over the CBOR array", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const challenge = await issue(ctx);
    const record = await answer(ctx, challenge);
    const kem = KEM_MLKEM1024_P384();
    const shared = await kem.Decap(challenge.enc, await kem.DeserializePrivateKey(ctx.key.privateKey, false), undefined);
    const key = Buffer.from(hkdfSync("sha384", shared, Buffer.alloc(0), Buffer.from("cedulon kem key confirmation", "utf8"), 48));
    const text = (s: string) => Buffer.concat([head(3, Buffer.byteLength(s)), Buffer.from(s, "utf8")]);
    const bytes = (b: Uint8Array) => Buffer.concat([head(2, b.length), Buffer.from(b)]);
    const input = Buffer.concat([
      Buffer.from([0x87]),
      text("cedulon kem key confirmation v1"),
      text(SENDER),
      text(ctx.p.thumbprint),
      bytes(challenge.enc),
      bytes(challenge.challenge),
      bytes(ctx.statement.kemStatementHash),
      bytes(ctx.statement.openingHash),
    ]);
    const payload = payloadOf(record);
    assert.deepEqual(Buffer.from(payload.get(-71044) as Uint8Array), createHmac("sha384", key).update(input).digest());
    assert.deepEqual(payload.get(-71041), challenge.challenge);
    assert.deepEqual(payload.get(-71042), ctx.statement.kemStatementHash);
    assert.deepEqual(payload.get(-71043), ctx.statement.openingHash);
  });
});

describe("disclosure-hpke proof of possession: MAC and bound hashes", () => {
  it("refuses an answer whose MAC has one bit changed as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const mac = (payloadOf(record).get(-71044) as Uint8Array).slice();
    mac[0]! ^= 1;
    expectCode(await accept(ctx, resigned(record, ctx.p, -71044, mac)), "kem-key-pop-failed", /MAC/);
  });

  it("refuses an answer whose payload writes the MAC with a longer head than it needs as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const entries = [...payloadOf(record)].map(([label, value]): [number, Uint8Array] => [label, new Uint8Array(encodeCbor(value))]);
    const at = entries.findIndex(([label]) => label === -71044);
    assert.ok(at >= 0);
    const mac = payloadOf(record).get(-71044) as Uint8Array;
    entries[at] = [-71044, new Uint8Array(Buffer.concat([Uint8Array.of(0x59, 0x00, mac.length), mac]))];
    expectCode(await accept(ctx, signRaw(ctx.p, rawMap(entries), CTY_KEM_KEY_POP)), "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("refuses an answer with a changed statementHash as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    expectCode(await accept(ctx, resigned(record, ctx.p, -71042, new Uint8Array(32).fill(7))), "kem-key-pop-failed", /statementHash/);
  });

  it("refuses an answer with a changed openingHash as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    expectCode(await accept(ctx, resigned(record, ctx.p, -71043, OTHER_OPENING)), "kem-key-pop-failed", /openingHash/);
  });

  it("accepts the correct answer after a failed MAC for the same challenge: a failed MAC consumes nothing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const mac = (payloadOf(record).get(-71044) as Uint8Array).slice();
    mac[47]! ^= 0x80;
    expectCode(await accept(ctx, resigned(record, ctx.p, -71044, mac)), "kem-key-pop-failed");
    expectCode(await accept(ctx, record), "ok");
  });
});

describe("disclosure-hpke proof of possession: signature", () => {
  it("refuses an answer signed by another pinned party as kem-key-pop-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const mac = payloadOf(record).get(-71044) as Uint8Array;
    expectCode(await accept(ctx, resigned(record, party("b"), -71044, mac)), "kem-key-pop-unsigned", /issuer-key-mismatch/);
  });

  it("refuses an answer signed by the statement's Ed25519 key with another ML-DSA-87 key as kem-key-pop-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    expectCode(await accept(ctx, withPqHalf(record, party("a-other-pq", "a").pqSigner, CTY_KEM_KEY_POP)), "kem-key-pop-unsigned");
  });

  it("refuses an answer whose signature is zeroed (unsigned) as kem-key-pop-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const msg = decodeCoseSign1(bytesOf(record.receipt.coseHex));
    const unsigned = hexOf(encodeCoseSign1({ ...msg, signature: new Uint8Array(64) }));
    expectCode(await accept(ctx, { ...record, receipt: { coseHex: unsigned } }), "kem-key-pop-unsigned");
  });

  it("refuses an answer whose ML-DSA-87 half is removed as pq-signature-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    expectCode(await accept(ctx, { hybrid: 1, receipt: record.receipt }), "pq-signature-missing");
  });

  it("accepts the correct answer after an unsigned one for the same challenge: a failed signature consumes nothing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    expectCode(await accept(ctx, resigned(record, party("b"), -71044, payloadOf(record).get(-71044)!)), "kem-key-pop-unsigned");
    expectCode(await accept(ctx, record), "ok");
  });

  it("refuses an answer to a challenge issued for another party's statement as disclosure-thumbprint", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const b = await setup("b");
    const challengeForA = await issue(ctx);
    const fromB = await answer(b, challengeForA);
    expectCode(await acceptPopAnswer(ctx.sender, fromB, { statement: b.statement, now: NOW }), "disclosure-thumbprint");
  });
});

describe("disclosure-hpke proof of possession: challenge", () => {
  it("refuses an answer to a challenge this sender never issued as kem-key-pop-replayed, before the signature and the MAC", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const record = await answer(ctx, await issue(ctx));
    const forged = resigned(record, party("b"), -71041, new Uint8Array(randomBytes(32)));
    expectCode(await accept(ctx, forged), "kem-key-pop-replayed", /never issued/);
  });

  it("refuses an answer to a challenge another sender issued as kem-key-pop-replayed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const elsewhere = new MemorySenderHistory();
    const record = await answer(ctx, await issue(ctx, NOW, elsewhere));
    expectCode(await accept(ctx, record), "kem-key-pop-replayed", /never issued/);
    expectCode(await acceptPopAnswer(elsewhere, record, { statement: ctx.statement, now: NOW }), "ok");
  });

  it("refuses a second answer to a used challenge as kem-key-pop-replayed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const challenge = await issue(ctx);
    expectCode(await accept(ctx, await answer(ctx, challenge)), "ok");
    expectCode(await accept(ctx, await answer(ctx, challenge)), "kem-key-pop-replayed", /already been answered/);
  });

  it("accepts an answer one millisecond before expiresAt", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    expectCode(await accept(ctx, await answer(ctx, await issue(ctx)), NOW + 300_000 - 1), "ok");
  });

  it("refuses an answer at expiresAt as kem-key-pop-replayed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    expectCode(await accept(ctx, await answer(ctx, await issue(ctx)), NOW + 300_000), "kem-key-pop-replayed", /expired/);
  });

  for (const reversed of [false, true]) {
    it(`accepts one of two concurrent answers to one challenge and refuses the other as kem-key-pop-replayed${reversed ? " (order reversed)" : ""}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const ctx = await setup();
      const challenge = await issue(ctx);
      const answers = [await answer(ctx, challenge), await answer(ctx, challenge)];
      if (reversed) answers.reverse();
      const results = await Promise.all(answers.map((record) => accept(ctx, record)));
      assert.deepEqual(results.map(outcome), ["ok", "kem-key-pop-replayed"]);
    });
  }
});

describe("disclosure-hpke proof of possession: the recipient's side", () => {
  it("refuses to answer for a key it holds under another dispute (kem-key-reused); the sender's seal is then kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const elsewhere = signStatement(ctx.p, claimsFor(ctx.p, ctx.key.publicKey, { disputeId: OTHER_DISPUTE, openingHash: OTHER_OPENING }));
    const sender = new MemorySenderHistory();
    const statement = checked(elsewhere, checkOptions(ctx.p, { disputeId: OTHER_DISPUTE, openingHash: OTHER_OPENING }));
    const issued = await issuePopChallenge(sender, { statement, senderThumbprint: SENDER, now: NOW });
    assert.ok(issued.ok);
    const refused = await answerPopChallenge(ctx.recipientHistory, issued.challenge, {
      statement: elsewhere,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    expectCode(refused, "kem-key-reused");
    const status = await acceptedStatus(sender, ctx.p, statement);
    expectCode(await commitSeal(sender, { statement, status, now: NOW }), "kem-key-pop-failed");
  });

  it("refuses to answer for a key it revoked as kem-key-revoked", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    expectCode(await revokeRecipientKemKey(ctx.recipientHistory, ctx.statement.kemKeyHash), "ok");
    const refused = await answerPopChallenge(ctx.recipientHistory, await issue(ctx), {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    expectCode(refused, "kem-key-revoked");
  });

  it("refuses to answer for a statement that is not its own: signed by another pair (kem-key-unpinned) or naming another thumbprint (disclosure-thumbprint)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const b = party("b");
    const challenge = await issue(ctx);
    const options = { pin: ctx.p.pin, kemPrivateKey: ctx.key.privateKey, signer: ctx.p.signer, pqSigner: ctx.p.pqSigner };
    const byB = signStatement(b, claimsFor(b, ctx.key.publicKey));
    expectCode(await answerPopChallenge(ctx.recipientHistory, challenge, { ...options, statement: byB }), "kem-key-unpinned");
    const namingB = signStatement(ctx.p, claimsFor(ctx.p, ctx.key.publicKey, { thumbprint: b.thumbprint }));
    expectCode(await answerPopChallenge(ctx.recipientHistory, challenge, { ...options, statement: namingB }), "disclosure-thumbprint");
  });

  it("reads the challenge before the first await: changing it afterwards changes nothing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const challenge = await issue(ctx);
    const mutable = { enc: challenge.enc.slice(), challenge: challenge.challenge.slice(), senderThumbprint: SENDER };
    const pending = answerPopChallenge(ctx.recipientHistory, mutable, {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    mutable.enc.fill(0);
    mutable.challenge.fill(0);
    const answered = await pending;
    assert.ok(answered.ok);
    expectCode(await accept(ctx, answered.answer), "ok");
  });

  it("refuses a challenge that is not plain data as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const challenge = await issue(ctx);
    let calls = 0;
    const tricky = { enc: challenge.enc, senderThumbprint: SENDER };
    Object.defineProperty(tricky, "challenge", { enumerable: true, get: () => (calls += 1, challenge.challenge) });
    const refused = await answerPopChallenge(ctx.recipientHistory, tricky as PopChallenge, {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    expectCode(refused, "disclosure-encoding", /accessor/);
    assert.equal(calls, 0);
  });

  it("does not let a proof under one pair count for the same statement under a pair sharing its Ed25519 key", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const a2 = party("a-other-pq", "a");
    const pins = { pins: [ctx.p.pin, a2.pin] };
    const underA = checked(ctx.key.statement, checkOptions(ctx.p, pins));
    const underA2 = checked(withPqHalf(ctx.key.statement, a2.pqSigner, CTY_KEM_KEY), checkOptions(ctx.p, pins));
    const issued = await issuePopChallenge(ctx.sender, { statement: underA, senderThumbprint: SENDER, now: NOW });
    assert.ok(issued.ok);
    const record = await answer(ctx, issued.challenge);
    const asA2 = withPqHalf(record, a2.pqSigner, CTY_KEM_KEY_POP);
    expectCode(await acceptPopAnswer(ctx.sender, asA2, { statement: underA2, now: NOW }), "kem-key-pop-unsigned", /another pair/);
    expectCode(await acceptPopAnswer(ctx.sender, record, { statement: underA, now: NOW }), "ok");
  });
});

async function storedMac(sender: MemorySenderHistory, challenge: Uint8Array): Promise<Uint8Array | undefined> {
  return sender.transaction((state) => ({ writes: [], result: state.challenge(hexOf(challenge))?.expectedMac }));
}

function liveMac(mac: Uint8Array | undefined): asserts mac is Uint8Array {
  assert.ok(mac !== undefined);
  assert.equal(mac.length, 48);
  assert.ok(mac.some((byte) => byte !== 0));
}

describe("pinned signer", () => {
  it("a signer swapped after the first await still answers under the original pair", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const b = party("b");
    const mutable = {
      alg: -50 as const,
      publicKeyPem: ctx.p.pqSigner.publicKeyPem,
      sign: ctx.p.pqSigner.sign,
    };
    const pending = answerPopChallenge(ctx.recipientHistory, await issue(ctx), {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: mutable,
    });
    mutable.publicKeyPem = b.pqSigner.publicKeyPem;
    mutable.sign = b.pqSigner.sign;
    const answered = await pending;
    assert.ok(answered.ok, answered.ok ? "" : answered.detail);
    expectCode(await accept(ctx, answered.answer), "ok");
  });

  it("refuses an answer produced under the wrong pair before returning it", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const b = party("b");
    const refused = await answerPopChallenge(ctx.recipientHistory, await issue(ctx), {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: b.signer,
      pqSigner: b.pqSigner,
    });
    expectCode(refused, "kem-key-pop-unsigned");
    assert.equal(Object.hasOwn(refused, "answer"), false);
  });

  it("a signer that throws while signing an answer is kem-key-sign-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const bad = {
      alg: -50 as const,
      publicKeyPem: ctx.p.pqSigner.publicKeyPem,
      sign(): Uint8Array {
        throw new Error("sign-broke");
      },
    };
    expectCode(
      await answerPopChallenge(ctx.recipientHistory, await issue(ctx), {
        statement: ctx.key.statement,
        pin: ctx.p.pin,
        kemPrivateKey: ctx.key.privateKey,
        signer: ctx.p.signer,
        pqSigner: bad,
      }),
      "kem-key-sign-failed",
    );
  });
});

describe("recipient answers only for its own keys", () => {
  it("answers a challenge for a KEM key generateRecipientKemKey recorded", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const before = ctx.recipientHistory.exportData();
    await answer(ctx, await issue(ctx));
    assert.deepEqual(ctx.recipientHistory.exportData(), before);
  });

  it("refuses a challenge for a KEM key the recipient history does not hold, as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const empty = new MemoryRecipientHistory();
    const refused = await answerPopChallenge(empty, await issue(ctx), {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    expectCode(refused, "kem-key-pop-failed");
    assert.deepEqual(empty.exportData(), { version: 1, keys: [], revocations: [] });
  });

  it("a failed decapsulation of an unknown key leaves no record", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const issued = await issue(ctx);
    const empty = new MemoryRecipientHistory();
    const refused = await answerPopChallenge(empty, { ...issued, enc: new Uint8Array(issued.enc.length) }, {
      statement: ctx.key.statement,
      pin: ctx.p.pin,
      kemPrivateKey: ctx.key.privateKey,
      signer: ctx.p.signer,
      pqSigner: ctx.p.pqSigner,
    });
    expectCode(refused, "kem-key-pop-failed");
    assert.deepEqual(empty.exportData(), { version: 1, keys: [], revocations: [] });
  });

  it("a failed decapsulation of a held key leaves the history unchanged", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const issued = await issue(ctx);
    const before = ctx.recipientHistory.exportData();
    expectCode(
      await answerPopChallenge(ctx.recipientHistory, { ...issued, enc: new Uint8Array(issued.enc.length) }, {
        statement: ctx.key.statement,
        pin: ctx.p.pin,
        kemPrivateKey: ctx.key.privateKey,
        signer: ctx.p.signer,
        pqSigner: ctx.p.pqSigner,
      }),
      "kem-key-pop-failed",
    );
    assert.deepEqual(ctx.recipientHistory.exportData(), before);
  });
});

describe("expired challenge MAC", () => {
  it("refusing an expired answer drops every expired expected MAC", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const old1 = await issue(ctx, NOW);
    const old2 = await issue(ctx, NOW);
    const fresh = await issue(ctx, NOW + 1);
    liveMac(await storedMac(ctx.sender, old1.challenge));
    liveMac(await storedMac(ctx.sender, old2.challenge));
    const answered = await answer(ctx, old1);
    expectCode(await accept(ctx, answered, NOW + 300_000), "kem-key-pop-replayed", /expired/);
    assert.equal(await storedMac(ctx.sender, old1.challenge), undefined);
    assert.equal(await storedMac(ctx.sender, old2.challenge), undefined);
    liveMac(await storedMac(ctx.sender, fresh.challenge));
  });

  it("issuing a challenge drops every expired expected MAC", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const ctx = await setup();
    const old1 = await issue(ctx, NOW);
    const old2 = await issue(ctx, NOW);
    const fresh = await issue(ctx, NOW + 1);
    liveMac(await storedMac(ctx.sender, old1.challenge));
    const later = await issue(ctx, NOW + 300_000);
    assert.equal(await storedMac(ctx.sender, old1.challenge), undefined);
    assert.equal(await storedMac(ctx.sender, old2.challenge), undefined);
    liveMac(await storedMac(ctx.sender, fresh.challenge));
    liveMac(await storedMac(ctx.sender, later.challenge));
  });
});
