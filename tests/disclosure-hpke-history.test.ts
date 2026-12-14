import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CTY_KEM_KEY,
  MemoryRecipientHistory,
  MemorySenderHistory,
  answerPopChallenge,
  checkKemKeyStatus,
  commitSeal,
  generateRecipientKemKey,
  type SenderHistoryStore,
  issuePopChallenge,
  revokeRecipientKemKey,
  type KemStatementCheckOptions,
} from "@cedulon/disclosure-hpke";
import type { HybridRecord } from "@cedulon/disclosure-hpke";
import { outcome, requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OPENING,
  OTHER_DISPUTE,
  OTHER_OPENING,
  SENDER,
  acceptedStatus,
  checkOptions,
  checked,
  claimsFor,
  hexOf,
  holder,
  party,
  provePossession,
  sha256,
  signStatement,
  statusRecord,
  withPqHalf,
  type KeyHolder,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";

function expectCode(result: { ok: true } | { ok: false; code: string; detail: string }, code: string, detail?: RegExp): void {
  assert.equal(outcome(result), code, result.ok ? "accepted" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

const ELSEWHERE = { disputeId: OTHER_DISPUTE, openingHash: OTHER_OPENING };

/** The sender's whole path for one statement it already proved: check it, accept a fresh status, commit the seal. */
async function seal(sender: MemorySenderHistory, p: Party, statement: HybridRecord, options: KemStatementCheckOptions) {
  const verified = checked(statement, options);
  const status = await acceptedStatus(sender, p, verified);
  return commitSeal(sender, { statement: verified, status, now: options.now });
}

async function provenKey(sender: MemorySenderHistory, recipients: MemoryRecipientHistory, p: Party, over = {}): Promise<KeyHolder> {
  const key = await holder(recipients, p, over);
  await provePossession(sender, recipients, key, checked(key.statement, checkOptions(p, over)));
  return key;
}

describe("disclosure-hpke sender history: the seal transaction", () => {
  it("accepts a first seal, and a second seal in the same dispute with the same statement and identity", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const key = await provenKey(sender, new MemoryRecipientHistory(), a);
    expectCode(await seal(sender, a, key.statement, checkOptions(a)), "ok");
    expectCode(await seal(sender, a, key.statement, checkOptions(a)), "ok");
  });

  it("refuses the same KEM key under a second dispute as kem-key-reused", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const key = await provenKey(sender, new MemoryRecipientHistory(), a);
    expectCode(await seal(sender, a, key.statement, checkOptions(a)), "ok");
    const second = signStatement(a, claimsFor(a, key.publicKey, ELSEWHERE));
    expectCode(await seal(sender, a, second, checkOptions(a, ELSEWHERE)), "kem-key-reused");
  });

  it("refuses a statement re-signed with only destroyByMs changed, same identity and key, as kem-key-statement-conflict", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const key = await provenKey(sender, new MemoryRecipientHistory(), a);
    expectCode(await seal(sender, a, key.statement, checkOptions(a)), "ok");
    const resigned = signStatement(a, claimsFor(a, key.publicKey, { destroyByMs: NOW + 7 * DAY - 1 }));
    expectCode(await seal(sender, a, resigned, checkOptions(a)), "kem-key-statement-conflict", /another statement/);
  });

  it("refuses the same KEM key under a second identity that shares the Ed25519 key as kem-key-statement-conflict", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const a2 = party("a-other-pq", "a");
    const options = checkOptions(a, { pins: [a.pin, a2.pin] });
    const key = await provenKey(sender, new MemoryRecipientHistory(), a);
    expectCode(await seal(sender, a, key.statement, options), "ok");
    const twin = withPqHalf(key.statement, a2.pqSigner, CTY_KEM_KEY);
    expectCode(await seal(sender, a2, twin, options), "kem-key-statement-conflict", /another signing identity/);
  });

  it("refuses a second opening of the same disputeId with another key as dispute-id-ambiguous", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const recipients = new MemoryRecipientHistory();
    const a = party("a");
    const first = await provenKey(sender, recipients, a);
    expectCode(await seal(sender, a, first.statement, checkOptions(a)), "ok");
    const other = { openingHash: OTHER_OPENING };
    const second = await provenKey(sender, recipients, a, other);
    expectCode(await seal(sender, a, second.statement, checkOptions(a, other)), "dispute-id-ambiguous");
  });

  it("refuses a seal for which no proof of possession passed as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const key = await holder(new MemoryRecipientHistory(), a);
    expectCode(await seal(sender, a, key.statement, checkOptions(a)), "kem-key-pop-failed", /no proof of possession/);
  });

  it("refuses a first seal under pair B after a proof passed under pair A sharing its Ed25519 key, as kem-key-pop-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const a2 = party("a-other-pq", "a");
    const options = checkOptions(a, { pins: [a.pin, a2.pin] });
    const recipients = new MemoryRecipientHistory();
    const key = await holder(recipients, a);
    await provePossession(sender, recipients, key, checked(key.statement, options));
    const twin = withPqHalf(key.statement, a2.pqSigner, CTY_KEM_KEY);
    expectCode(await seal(sender, a2, twin, options), "kem-key-pop-failed");
    expectCode(await seal(sender, a, key.statement, options), "ok");
  });

  it("refuses a seal without an accepted status, or with one for another key, as kem-key-status-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const recipients = new MemoryRecipientHistory();
    const a = party("a");
    const key = await provenKey(sender, recipients, a);
    const statement = checked(key.statement, checkOptions(a));
    expectCode(await commitSeal(sender, { statement } as never), "kem-key-status-missing");
    const other = await holder(recipients, a);
    const otherStatus = await acceptedStatus(sender, a, checked(other.statement, checkOptions(a)));
    expectCode(await commitSeal(sender, { statement, status: otherStatus, now: NOW }), "kem-key-status-missing", /another KEM key/);
    expectCode(await commitSeal(sender, { statement, status: { ...otherStatus }, now: NOW }), "kem-key-status-missing", /not a result/);
  });

  it("refuses a seal once the key's revocation was seen, under every identity, as kem-key-revoked", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sender = new MemorySenderHistory();
    const a = party("a");
    const key = await provenKey(sender, new MemoryRecipientHistory(), a);
    const statement = checked(key.statement, checkOptions(a));
    const status = await acceptedStatus(sender, a, statement);
    expectCode(await checkKemKeyStatus(sender, statusRecord(a, statement.kemKeyHash, "revoked"), { statement, now: NOW }), "kem-key-revoked");
    expectCode(await commitSeal(sender, { statement, status, now: NOW }), "kem-key-revoked");
  });
});

describe("disclosure-hpke sender history: concurrent seals", () => {
  for (const reversed of [false, true]) {
    it(`passes one of two concurrent seals with one key under two disputes; the other is kem-key-reused${reversed ? " (order reversed)" : ""}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const sender = new MemorySenderHistory();
      const a = party("a");
      const key = await provenKey(sender, new MemoryRecipientHistory(), a);
      const second = signStatement(a, claimsFor(a, key.publicKey, ELSEWHERE));
      const runs = [() => seal(sender, a, key.statement, checkOptions(a)), () => seal(sender, a, second, checkOptions(a, ELSEWHERE))];
      if (reversed) runs.reverse();
      const results = await Promise.all(runs.map((run) => run()));
      assert.deepEqual(results.map(outcome), ["ok", "kem-key-reused"]);
    });

    it(`passes one of two concurrent seals under two openings of one disputeId with different keys; the other is dispute-id-ambiguous${reversed ? " (order reversed)" : ""}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const sender = new MemorySenderHistory();
      const recipients = new MemoryRecipientHistory();
      const a = party("a");
      const other = { openingHash: OTHER_OPENING };
      const first = await provenKey(sender, recipients, a);
      const second = await provenKey(sender, recipients, a, other);
      const runs = [() => seal(sender, a, first.statement, checkOptions(a)), () => seal(sender, a, second.statement, checkOptions(a, other))];
      if (reversed) runs.reverse();
      const results = await Promise.all(runs.map((run) => run()));
      assert.deepEqual(results.map(outcome), ["ok", "dispute-id-ambiguous"]);
    });
  }
});

describe("disclosure-hpke recipient history", () => {
  async function answerFor(recipients: MemoryRecipientHistory, key: KeyHolder, statement: HybridRecord, options: KemStatementCheckOptions) {
    const verified = checked(statement, options);
    const issued = await issuePopChallenge(new MemorySenderHistory(), { statement: verified, senderThumbprint: SENDER, now: NOW });
    assert.ok(issued.ok);
    return answerPopChallenge(recipients, issued.challenge, {
      statement,
      pin: key.party.pin,
      kemPrivateKey: key.privateKey,
      signer: key.party.signer,
      pqSigner: key.party.pqSigner,
    });
  }

  it("generates a fresh KEM key per pair and records the pairing in the same transaction", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const recipients = new MemoryRecipientHistory();
    const generated = await generateRecipientKemKey(recipients, { disputeId: DISPUTE, openingHash: OPENING });
    assert.ok(generated.ok);
    assert.equal(generated.publicKey.length, 1665);
    assert.equal(generated.privateKey.length, 32);
    assert.deepEqual(generated.kemKeyHash, sha256(generated.publicKey));
    assert.deepEqual(recipients.exportData(), {
      version: 1,
      keys: [{ kemKeyHash: hexOf(generated.kemKeyHash), disputeId: DISPUTE, openingHash: hexOf(OPENING) }],
      revocations: [],
    });
  });

  it("answers for its key under its own pair and refuses under another pair as kem-key-reused", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const recipients = new MemoryRecipientHistory();
    const a = party("a");
    const key = await holder(recipients, a);
    expectCode(await answerFor(recipients, key, key.statement, checkOptions(a)), "ok");
    const elsewhere = signStatement(a, claimsFor(a, key.publicKey, ELSEWHERE));
    expectCode(await answerFor(recipients, key, elsewhere, checkOptions(a, ELSEWHERE)), "kem-key-reused");
  });

  it("refuses, after a reopen from its export, the pairing and the revocation the old store refused", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const recipients = new MemoryRecipientHistory();
    const a = party("a");
    const paired = await holder(recipients, a);
    const revoked = await holder(recipients, a);
    expectCode(await revokeRecipientKemKey(recipients, sha256(revoked.publicKey)), "ok");
    const elsewhere = signStatement(a, claimsFor(a, paired.publicKey, ELSEWHERE));
    expectCode(await answerFor(recipients, paired, elsewhere, checkOptions(a, ELSEWHERE)), "kem-key-reused");
    expectCode(await answerFor(recipients, revoked, revoked.statement, checkOptions(a)), "kem-key-revoked");

    const data = JSON.parse(JSON.stringify(recipients.exportData())) as unknown;
    const reopened = MemoryRecipientHistory.importData(data);
    assert.ok(reopened.ok);
    assert.deepEqual(reopened.history.exportData(), recipients.exportData());
    expectCode(await answerFor(reopened.history, paired, elsewhere, checkOptions(a, ELSEWHERE)), "kem-key-reused");
    expectCode(await answerFor(reopened.history, revoked, revoked.statement, checkOptions(a)), "kem-key-revoked");
    expectCode(await answerFor(reopened.history, paired, paired.statement, checkOptions(a)), "ok");
  });

  it("refuses history data that is not plain or not well formed as disclosure-encoding, whole", () => {
    const hash = "ab".repeat(32);
    const entry = { kemKeyHash: hash, disputeId: DISPUTE, openingHash: hash };
    let calls = 0;
    const tricky = { version: 1, revocations: [] };
    Object.defineProperty(tricky, "keys", { enumerable: true, get: () => (calls += 1, []) });
    for (const data of [
      tricky,
      { version: 2, keys: [], revocations: [] },
      { version: 1, keys: [entry, entry], revocations: [] },
      { version: 1, keys: [{ ...entry, kemKeyHash: hash.toUpperCase() }], revocations: [] },
      { version: 1, keys: [], revocations: [hash, hash] },
      { version: 1, keys: [], revocations: [], extra: true },
    ]) {
      expectCode(MemoryRecipientHistory.importData(data), "disclosure-encoding");
    }
    assert.equal(calls, 0);
    const accepted = MemoryRecipientHistory.importData({ version: 1, keys: [entry], revocations: [hash] });
    assert.ok(accepted.ok);
  });

  it("refuses a revoked Proxy in history import data as disclosure-encoding", () => {
    const { proxy, revoke } = Proxy.revocable([], {});
    revoke();
    expectCode(MemoryRecipientHistory.importData({ version: 1, keys: proxy as never, revocations: [] }), "disclosure-encoding", /Proxy/);
  });
});

describe("freshness at commit", () => {
  async function readySeal(times?: { notAfterMs?: number; destroyByMs?: number }, window?: { maxAgeMs?: number; skewMs?: number }) {
    if (!requirePositiveHpkeRuntime()) return undefined;
    const sender = new MemorySenderHistory();
    const recipients = new MemoryRecipientHistory();
    const p = party("a");
    const key = await holder(recipients, p, times ?? {});
    const statement = checked(key.statement, checkOptions(p));
    await provePossession(sender, recipients, key, statement);
    const status = await checkKemKeyStatus(sender, statusRecord(p, statement.kemKeyHash, "valid", NOW), {
      statement,
      now: NOW,
      ...window,
    });
    assert.ok(status.ok, status.ok ? "" : status.detail);
    return { sender, p, statement, status: status.status };
  }

  it("commit freshness refuses a status past the accepted window as kem-key-status-stale", async () => {
    const ready = await readySeal();
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 300_001 }), "kem-key-status-stale");
  });

  it("commit freshness refuses a statement past notAfterMs as kem-key-expired", async () => {
    const ready = await readySeal({ notAfterMs: NOW + 1_000 });
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 1_001 }), "kem-key-expired");
  });

  it("commit freshness refuses a statement at destroyByMs as kem-key-destroy-passed", async () => {
    const ready = await readySeal({ destroyByMs: NOW + 1_000 });
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 1_000 }), "kem-key-destroy-passed");
  });

  it("commit freshness uses the caller's narrow window, not the default", async () => {
    const ready = await readySeal(undefined, { maxAgeMs: 1_000, skewMs: 500 });
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 1_001 }), "kem-key-status-stale");
  });

  it("commit freshness refuses when the clock moves back as kem-key-status-future", async () => {
    const ready = await readySeal();
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW - 60_001 }), "kem-key-status-future");
  });

  it("commit freshness refuses when the clock moves while the transaction waits", async () => {
    const ready = await readySeal();
    if (ready === undefined) return;
    const options = { statement: ready.statement, status: ready.status, now: NOW };
    const store: SenderHistoryStore = {
      async transaction(step) {
        await Promise.resolve();
        options.now = NOW + 300_001;
        return ready.sender.transaction(step);
      },
    };
    expectCode(await commitSeal(store, options), "kem-key-status-stale");
  });

  it("commit freshness accepts a commit inside the bounds", async () => {
    const ready = await readySeal();
    if (ready === undefined) return;
    expectCode(await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 1_000 }), "ok");
  });

  it("commit freshness names a seen revocation before a stale window", async () => {
    const ready = await readySeal();
    if (ready === undefined) return;
    expectCode(
      await checkKemKeyStatus(ready.sender, statusRecord(ready.p, ready.statement.kemKeyHash, "revoked"), {
        statement: ready.statement,
        now: NOW,
      }),
      "kem-key-revoked",
    );
    expectCode(
      await commitSeal(ready.sender, { statement: ready.statement, status: ready.status, now: NOW + 300_001 }),
      "kem-key-revoked",
    );
  });
});
