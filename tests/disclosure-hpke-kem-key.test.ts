import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { encodeCbor } from "@cedulon/cose";
import {
  CTY_KEM_KEY,
  CTY_KEM_KEY_STATUS,
  MemoryRecipientHistory,
  MemorySenderHistory,
  checkKemKeyStatus,
  checkKemStatement,
  commitSeal,
  signKemKeyStatus,
  signKemStatement,
  verifyKemStatement,
  type HybridRecord,
  type KemStatementClaims,
} from "@cedulon/disclosure-hpke";
import { outcome, recipient, requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OPENING,
  OTHER_DISPUTE,
  OTHER_OPENING,
  bytesOf,
  checkOptions,
  checked,
  claimsFor,
  mapBytes,
  party,
  rawMap,
  sha256,
  signRaw,
  signStatement,
  statementEntries,
  statusRecord,
  withPqHalf,
  type Party,
} from "./helpers/disclosure-hpke-kem.ts";

async function keyA(): Promise<Uint8Array> {
  return (await recipient("kem-a")).publicKey;
}

async function statementOf(p: Party, over: Partial<KemStatementClaims> = {}): Promise<HybridRecord> {
  return signStatement(p, claimsFor(p, await keyA(), over));
}

function expectCode(result: { ok: true } | { ok: false; code: string; detail: string }, code: string, detail?: RegExp): void {
  assert.equal(outcome(result), code, result.ok ? "accepted" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

describe("disclosure-hpke KEM key statement: pinned pair", () => {
  it("accepts a statement signed by the pinned pair; kemStatementHash is over the classic octets, kemKeyHash over the key", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const result = checkKemStatement(statement, checkOptions(a));
    expectCode(result, "ok");
    if (!result.ok) return;
    assert.deepEqual(result.statement.kemStatementHash, sha256(bytesOf(statement.receipt.coseHex)));
    assert.deepEqual(result.statement.kemKeyHash, sha256(await keyA()));
    assert.equal(result.statement.signer.thumbprint, a.thumbprint);
    assert.equal(result.statement.signer.identity.ed25519, a.thumbprint);
  });

  it("refuses a statement signed by a pair the caller did not pin as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const b = party("b");
    expectCode(checkKemStatement(await statementOf(b), checkOptions(party("a"), { recipient: b.thumbprint })), "kem-key-unpinned", /issuer-key-mismatch/);
  });

  it("refuses a statement signed by the same Ed25519 key with another ML-DSA-87 key as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(party("a-other-pq", "a"));
    expectCode(checkKemStatement(statement, checkOptions(a)), "kem-key-unpinned", /issuer-key-mismatch/);
  });

  it("verifies one classic statement with two ML-DSA-87 halves under each single pair, with one kemStatementHash", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const a2 = party("a-other-pq", "a");
    const first = await statementOf(a);
    const second = withPqHalf(first, a2.pqSigner, CTY_KEM_KEY);
    const both = checkOptions(a, { pins: [a.pin, a2.pin] });
    const one = checked(first, both);
    const two = checked(second, both);
    assert.deepEqual(one.kemStatementHash, two.kemStatementHash);
    assert.equal(one.signer.identity.ed25519, two.signer.identity.ed25519);
    assert.notEqual(one.signer.identity.mlDsa87, two.signer.identity.mlDsa87);
    assert.equal(two.signer.pin.mlDsa87Spki, a2.pin.mlDsa87Spki);
    expectCode(checkKemStatement(second, checkOptions(a)), "kem-key-unpinned", /issuer-key-mismatch/);
  });

  it("refuses a statement whose ML-DSA-87 half is removed as pq-signature-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    expectCode(checkKemStatement({ hybrid: 1, receipt: statement.receipt }, checkOptions(a)), "pq-signature-missing");
    expectCode(checkKemStatement({ ...statement, pqCoseHex: "" }, checkOptions(a)), "pq-signature-missing");
  });

  it("refuses a pin list that is empty or holds a malformed pin as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    expectCode(checkKemStatement(statement, checkOptions(a, { pins: [] })), "kem-key-unpinned", /empty/);
    expectCode(checkKemStatement(statement, checkOptions(a, { pins: [{ ed25519Spki: "x", mlDsa87Spki: "y" }] })), "kem-key-unpinned", /hybrid-pin-invalid/);
  });

  it("verifies a statement alone with verifyKemStatement, and a sender function refuses that result", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const verified = verifyKemStatement(await statementOf(a), [a.pin]);
    expectCode(verified, "ok");
    if (!verified.ok) return;
    const status = await checkKemKeyStatus(new MemorySenderHistory(), statusRecord(a, verified.statement.kemKeyHash, "valid"), {
      statement: verified.statement,
      now: NOW,
    });
    expectCode(status, "disclosure-encoding", /not a result of checkKemStatement/);
  });
});

describe("disclosure-hpke KEM key statement: thumbprint chain", () => {
  it("accepts when the verifying key's thumbprint, statement.thumbprint and the recipient are equal", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(checkKemStatement(await statementOf(a), checkOptions(a)), "ok");
  });

  it("refuses a statement naming a thumbprint other than its signer's as disclosure-thumbprint", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const b = party("b");
    const statement = await statementOf(a, { thumbprint: b.thumbprint });
    expectCode(checkKemStatement(statement, checkOptions(a, { recipient: b.thumbprint })), "disclosure-thumbprint", /key that verified/);
  });

  it("refuses keys swapped between two authorized parties as disclosure-thumbprint", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const b = party("b");
    const bStatement = signStatement(b, claimsFor(b, (await recipient("kem-b")).publicKey));
    const options = checkOptions(a, { pins: [a.pin, b.pin] });
    expectCode(checkKemStatement(bStatement, options), "disclosure-thumbprint", /recipient/);
    expectCode(checkKemStatement(await statementOf(a), options), "ok");
  });
});

describe("disclosure-hpke KEM key statement: suite and key", () => {
  async function rawStatement(change: (entries: Array<[number, unknown]>) => void): Promise<HybridRecord> {
    const a = party("a");
    const entries = statementEntries(claimsFor(a, await keyA())) as Array<[number, unknown]>;
    change(entries);
    return signRaw(a, mapBytes(entries as never), CTY_KEM_KEY);
  }

  it("refuses kemSuite 0x647a (MLKEM768-X25519) as kem-key-length", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await rawStatement((e) => (e[1]![1] = 0x647a));
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "kem-key-length", /0x647a/);
  });

  it("refuses a 1664-octet kemPublicKey as kem-key-length", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await rawStatement((e) => (e[2]![1] = new Uint8Array(1664)));
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "kem-key-length", /1664 octets/);
  });

  it("refuses a kemPublicKey that is not a bstr as kem-key-length", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await rawStatement((e) => (e[2]![1] = "key"));
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "kem-key-length", /not a bstr/);
  });

  it("refuses to sign kemSuite 0x647a or a 1664-octet key as kem-key-length", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(signKemStatement(claimsFor(a, await keyA(), { kemSuite: 0x647a }), a.signer, a.pqSigner), "kem-key-length");
    expectCode(signKemStatement(claimsFor(a, new Uint8Array(1664)), a.signer, a.pqSigner), "kem-key-length");
  });
});

describe("disclosure-hpke KEM key statement: clock edges", () => {
  async function check(over: Partial<KemStatementClaims>, options: Parameters<typeof checkOptions>[1] = {}) {
    const a = party("a");
    return checkKemStatement(await statementOf(a, over), checkOptions(a, options));
  }

  it("accepts notAfterMs equal to now: the key is expired only when now > notAfterMs", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ notAfterMs: NOW }), "ok");
  });

  it("refuses notAfterMs one millisecond before now as kem-key-expired", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ notAfterMs: NOW - 1 }), "kem-key-expired");
  });

  it("refuses destroyByMs equal to now as kem-key-destroy-passed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW }), "kem-key-destroy-passed");
  });

  it("accepts destroyByMs one millisecond after now", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW + 1 }), "ok");
  });

  it("accepts destroyByMs equal to the record's retentionUntilMs", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW + 10 * DAY }, { recordRetentionUntilMs: NOW + 10 * DAY }), "ok");
  });

  it("refuses destroyByMs one millisecond past the record's retentionUntilMs as kem-key-destroy-late", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW + 10 * DAY + 1 }, { recordRetentionUntilMs: NOW + 10 * DAY }), "kem-key-destroy-late", /record's/);
  });

  it("accepts destroyByMs equal to the recipient retention statement's retentionUntilMs", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW + 10 * DAY }, { recipientRetentionUntilMs: NOW + 10 * DAY }), "ok");
  });

  it("refuses destroyByMs one millisecond past the recipient retention statement's retentionUntilMs as kem-key-destroy-late", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    expectCode(await check({ destroyByMs: NOW + 10 * DAY + 1 }, { recipientRetentionUntilMs: NOW + 10 * DAY }), "kem-key-destroy-late", /recipient retention/);
  });

  it("refuses a statement when the sender holds no recipient retention statement as disclosure-retention-unstated", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const { recipientRetentionUntilMs: _, ...without } = checkOptions(a);
    expectCode(checkKemStatement(statement, without), "disclosure-retention-unstated");
    expectCode(checkKemStatement(statement, checkOptions(a, { recipientRetentionUntilMs: undefined })), "disclosure-retention-unstated");
  });
});

describe("disclosure-hpke KEM key statement: dispute", () => {
  it("refuses a statement for another disputeId as kem-key-dispute", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(checkKemStatement(await statementOf(a, { disputeId: OTHER_DISPUTE }), checkOptions(a)), "kem-key-dispute", /disputeId/);
  });

  it("refuses a statement for another opening of the dispute as kem-key-dispute", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(checkKemStatement(await statementOf(a, { openingHash: OTHER_OPENING }), checkOptions(a)), "kem-key-dispute", /opening/);
  });
});

describe("disclosure-hpke KEM key statement: deterministic encoding", () => {
  async function encodedEntries(): Promise<Array<[number, Uint8Array]>> {
    const entries = statementEntries(claimsFor(party("a"), await keyA()));
    return entries.map(([key, value]) => [key, new Uint8Array(encodeCbor(value))]);
  }

  it("refuses a payload whose kemSuite takes a longer head than it needs as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const entries = await encodedEntries();
    const long = new Uint8Array(9);
    long[0] = 0x1b;
    long[8] = 0x51;
    entries[1] = [entries[1]![0], long];
    const statement = signRaw(party("a"), rawMap(entries), CTY_KEM_KEY);
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("refuses a payload whose labels are out of order as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const entries = await encodedEntries();
    [entries[0], entries[1]] = [entries[1]!, entries[0]!];
    const statement = signRaw(party("a"), rawMap(entries), CTY_KEM_KEY);
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("accepts the same entries written in order", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = signRaw(party("a"), rawMap(await encodedEntries()), CTY_KEM_KEY);
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "ok");
  });

  it("refuses a payload with an extra label or a missing one as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const entries = statementEntries(claimsFor(a, await keyA()));
    const extra = signRaw(a, mapBytes([...entries, [-71028, 1]]), CTY_KEM_KEY);
    const missing = signRaw(a, mapBytes(entries.slice(0, 6)), CTY_KEM_KEY);
    expectCode(checkKemStatement(extra, checkOptions(a)), "disclosure-encoding", /label -71028/);
    expectCode(checkKemStatement(missing, checkOptions(a)), "disclosure-encoding", /6 of its 7/);
  });

  it("refuses a classic half whose outer array takes a longer head as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await statementOf(party("a"));
    const coseHex = `9804${statement.receipt.coseHex.slice(2)}`;
    const result = checkKemStatement({ ...statement, receipt: { coseHex } }, checkOptions(party("a")));
    expectCode(result, "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("refuses a KEM key status presented as a statement as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const status = statusRecord(a, sha256(await keyA()), "valid");
    expectCode(checkKemStatement(status, checkOptions(a)), "disclosure-encoding", /content type/);
  });
});

describe("disclosure-hpke KEM key statement: plain data, read once", () => {
  it("refuses an accessor in the statement without calling its getter as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await statementOf(party("a"));
    let calls = 0;
    const tricky = { hybrid: 1, receipt: statement.receipt };
    Object.defineProperty(tricky, "pqCoseHex", { enumerable: true, get: () => (calls += 1, statement.pqCoseHex) });
    expectCode(checkKemStatement(tricky, checkOptions(party("a"))), "disclosure-encoding", /accessor/);
    assert.equal(calls, 0);
  });

  it("refuses a Proxy statement and an unsigned claims copy beside coseHex as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const statement = await statementOf(party("a"));
    expectCode(checkKemStatement(new Proxy(statement, {}), checkOptions(party("a"))), "disclosure-encoding", /Proxy/);
    const withClaims = { ...statement, receipt: { coseHex: statement.receipt.coseHex, claims: { notAfterMs: NOW + 99 * DAY } } };
    expectCode(checkKemStatement(withClaims, checkOptions(party("a"))), "disclosure-encoding", /no field "claims"/);
  });

  it("refuses an option held by an accessor without calling its getter as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    let calls = 0;
    const options = checkOptions(a);
    Object.defineProperty(options, "now", { enumerable: true, get: () => (calls += 1, NOW) });
    expectCode(checkKemStatement(await statementOf(a), options), "disclosure-encoding", /now is an accessor/);
    assert.equal(calls, 0);
  });

  it("decides from the verified values, not from the handle's fields: a changed or copied handle changes nothing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = checked(await statementOf(a), checkOptions(a));
    const status = statusRecord(a, statement.kemKeyHash, "valid");
    statement.kemKeyHash.fill(0);
    const history = new MemorySenderHistory();
    expectCode(await checkKemKeyStatus(history, status, { statement, now: NOW }), "ok");
    expectCode(await checkKemKeyStatus(history, status, { statement: { ...statement }, now: NOW }), "disclosure-encoding");
  });
});

describe("disclosure-hpke KEM key statement: refusal order", () => {
  it("names kem-key-unpinned before disclosure-thumbprint", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const b = party("b");
    const statement = await statementOf(b, { thumbprint: party("a").thumbprint });
    expectCode(checkKemStatement(statement, checkOptions(party("a"))), "kem-key-unpinned");
  });

  it("names disclosure-thumbprint before kem-key-expired", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a, { notAfterMs: NOW - 1 });
    expectCode(checkKemStatement(statement, checkOptions(a, { recipient: party("b").thumbprint })), "disclosure-thumbprint");
  });

  it("names kem-key-expired before kem-key-dispute", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(checkKemStatement(await statementOf(a, { notAfterMs: NOW - 1 }), checkOptions(a, { disputeId: OTHER_DISPUTE })), "kem-key-expired");
  });

  it("names kem-key-dispute before kem-key-destroy-passed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    expectCode(checkKemStatement(await statementOf(a, { destroyByMs: NOW }), checkOptions(a, { disputeId: OTHER_DISPUTE })), "kem-key-dispute");
  });

  it("names kem-key-destroy-passed before disclosure-retention-unstated", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const result = checkKemStatement(await statementOf(a, { destroyByMs: NOW }), checkOptions(a, { recipientRetentionUntilMs: undefined }));
    expectCode(result, "kem-key-destroy-passed");
  });

  it("names disclosure-retention-unstated before kem-key-destroy-late", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const options = checkOptions(a, { recordRetentionUntilMs: NOW + DAY, recipientRetentionUntilMs: undefined });
    expectCode(checkKemStatement(await statementOf(a), options), "disclosure-retention-unstated");
  });
});

describe("disclosure-hpke KEM key status", () => {
  async function setup() {
    const a = party("a");
    const statement = checked(await statementOf(a), checkOptions(a));
    return { a, statement, history: new MemorySenderHistory() };
  }

  it("accepts a valid status signed by the statement's pair inside the window", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const result = await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "valid"), { statement, now: NOW });
    expectCode(result, "ok");
    if (result.ok) assert.equal(result.status.checkedAtMs, NOW);
  });

  it("refuses when no status is presented as kem-key-status-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { statement, history } = await setup();
    expectCode(await checkKemKeyStatus(history, undefined, { statement, now: NOW }), "kem-key-status-missing");
  });

  it("refuses a valid status for another KEM key as kem-key-status-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const other = statusRecord(a, sha256((await recipient("kem-b")).publicKey), "valid");
    expectCode(await checkKemKeyStatus(history, other, { statement, now: NOW }), "kem-key-status-missing", /another KEM key/);
  });

  it("refuses a status signed by another pinned pair as kem-key-status-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { statement, history } = await setup();
    const byB = statusRecord(party("b"), statement.kemKeyHash, "valid");
    expectCode(await checkKemKeyStatus(history, byB, { statement, now: NOW }), "kem-key-status-unsigned", /issuer-key-mismatch/);
  });

  it("refuses a status signed by the statement's Ed25519 key with another ML-DSA-87 key as kem-key-status-unsigned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { statement, history } = await setup();
    const status = statusRecord(party("a-other-pq", "a"), statement.kemKeyHash, "valid");
    expectCode(await checkKemKeyStatus(history, status, { statement, now: NOW }), "kem-key-status-unsigned");
  });

  it("refuses a status whose ML-DSA-87 half is removed as pq-signature-missing", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const status = statusRecord(a, statement.kemKeyHash, "valid");
    expectCode(await checkKemKeyStatus(history, { hybrid: 1, receipt: status.receipt }, { statement, now: NOW }), "pq-signature-missing");
  });

  it("refuses a status value other than 0 or 1, and a non-deterministic status payload, as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const two = signRaw(a, mapBytes([[-71031, statement.kemKeyHash], [-71032, 2], [-71033, NOW]]), CTY_KEM_KEY_STATUS);
    expectCode(await checkKemKeyStatus(history, two, { statement, now: NOW }), "disclosure-encoding", /0 or 1/);
    const long = rawMap([
      [-71031, new Uint8Array(encodeCbor(statement.kemKeyHash))],
      [-71032, Uint8Array.of(0x18, 0x00)],
      [-71033, new Uint8Array(encodeCbor(NOW))],
    ]);
    expectCode(await checkKemKeyStatus(history, signRaw(a, long, CTY_KEM_KEY_STATUS), { statement, now: NOW }), "disclosure-encoding", /cbor-non-deterministic/);
  });

  for (const [label, checkedAtMs, code] of [
    ["at now - 300000", NOW - 300_000, "ok"],
    ["one millisecond older than now - 300000", NOW - 300_001, "kem-key-status-stale"],
    ["at now + 60000", NOW + 60_000, "ok"],
    ["one millisecond later than now + 60000", NOW + 60_001, "kem-key-status-future"],
  ] as const) {
    it(`with the default window, a status checked ${label} is ${code}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const { a, statement, history } = await setup();
      expectCode(await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "valid", checkedAtMs), { statement, now: NOW }), code);
    });
  }

  for (const [label, checkedAtMs, code] of [
    ["at now - 1000", NOW - 1000, "ok"],
    ["one millisecond older than now - 1000", NOW - 1001, "kem-key-status-stale"],
    ["at now + 500", NOW + 500, "ok"],
    ["one millisecond later than now + 500", NOW + 501, "kem-key-status-future"],
  ] as const) {
    it(`with a caller window of 1000 and 500 ms, a status checked ${label} is ${code}`, async () => {
      if (!requirePositiveHpkeRuntime()) return;
      const { a, statement, history } = await setup();
      const status = statusRecord(a, statement.kemKeyHash, "valid", checkedAtMs);
      expectCode(await checkKemKeyStatus(history, status, { statement, now: NOW, maxAgeMs: 1000, skewMs: 500 }), code);
    });
  }

  it("refuses a caller window wider than the defaults as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const status = statusRecord(a, statement.kemKeyHash, "valid");
    expectCode(await checkKemKeyStatus(history, status, { statement, now: NOW, maxAgeMs: 300_001 }), "disclosure-encoding", /not widen/);
    expectCode(await checkKemKeyStatus(history, status, { statement, now: NOW, skewMs: 60_001 }), "disclosure-encoding", /not widen/);
  });

  it("refuses a revoked status as kem-key-revoked, and then a fresh valid status too", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    expectCode(await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "revoked", NOW - 1000), { statement, now: NOW }), "kem-key-revoked");
    const later = statusRecord(a, statement.kemKeyHash, "valid", NOW + 1000);
    expectCode(await checkKemKeyStatus(history, later, { statement, now: NOW + 1000 }), "kem-key-revoked", /does not undo/);
  });

  it("keeps a revocation presented outside the window: a stale revoked status is still kem-key-revoked", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    expectCode(await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "revoked", NOW - DAY), { statement, now: NOW }), "kem-key-revoked");
    expectCode(await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "valid"), { statement, now: NOW }), "kem-key-revoked");
  });

  it("accepts a valid status signed before a revocation the sender has not seen, inside the window (the stated risk)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const before = statusRecord(a, statement.kemKeyHash, "valid", NOW - 120_000);
    statusRecord(a, statement.kemKeyHash, "revoked", NOW - 60_000);
    expectCode(await checkKemKeyStatus(history, before, { statement, now: NOW }), "ok");
  });

  it("refuses the same key under a second pinned identity once a revocation was seen under the first, as kem-key-revoked", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const { a, statement, history } = await setup();
    const b = party("b");
    const bStatement = checked(signStatement(b, claimsFor(b, await keyA())), checkOptions(b));
    const bStatus = await checkKemKeyStatus(history, statusRecord(b, bStatement.kemKeyHash, "valid"), { statement: bStatement, now: NOW });
    expectCode(bStatus, "ok");
    expectCode(await checkKemKeyStatus(history, statusRecord(a, statement.kemKeyHash, "revoked"), { statement, now: NOW }), "kem-key-revoked");
    expectCode(await checkKemKeyStatus(history, statusRecord(b, bStatement.kemKeyHash, "valid"), { statement: bStatement, now: NOW }), "kem-key-revoked");
    if (bStatus.ok) expectCode(await commitSeal(history, { statement: bStatement, status: bStatus.status, now: NOW }), "kem-key-revoked");
  });
});

async function withPrototypeValue(value: unknown, run: () => Promise<void> | void): Promise<void> {
  Object.defineProperty(Object.prototype, "value", { configurable: true, writable: true, enumerable: false, value });
  try {
    await run();
  } finally {
    delete (Object.prototype as Record<string, unknown>).value;
  }
}

describe("own descriptor values", { concurrency: 1 }, () => {
  it("accepts own pins and now while Object.prototype.value is set", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    await withPrototypeValue("inherited", () => {
      expectCode(checkKemStatement(statement, checkOptions(a)), "ok");
    });
  });

  it("refuses a pin-list index getter while Object.prototype.value holds a pin, as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const pins: unknown[] = [];
    let calls = 0;
    Object.defineProperty(pins, "0", {
      enumerable: true,
      configurable: true,
      get: () => (calls += 1, a.pin),
    });
    await withPrototypeValue(a.pin, () => {
      const options = checkOptions(a);
      options.pins = pins as never;
      expectCode(checkKemStatement(statement, options), "kem-key-unpinned", /accessor/);
      assert.equal(calls, 0);
    });
  });

  it("refuses a now getter while Object.prototype.value holds a time, as disclosure-encoding", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    let calls = 0;
    const options = checkOptions(a);
    Object.defineProperty(options, "now", {
      enumerable: true,
      configurable: true,
      get: () => (calls += 1, "not-a-time"),
    });
    await withPrototypeValue(NOW, () => {
      expectCode(checkKemStatement(statement, options), "disclosure-encoding", /now is an accessor/);
      assert.equal(calls, 0);
    });
  });

  it("refuses a hole in a pin list as kem-key-unpinned, the same code as a malformed element", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const malformed = checkKemStatement(statement, { ...checkOptions(a), pins: [1] as never });
    const pins = [a.pin];
    delete pins[0];
    await withPrototypeValue(a.pin, () => {
      const options = checkOptions(a);
      options.pins = pins as never;
      const hole = checkKemStatement(statement, options);
      expectCode(hole, "kem-key-unpinned", /hole/);
      assert.equal(outcome(hole), outcome(malformed));
    });
  });

  it("refuses a non-enumerable pin-list index as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const pins: unknown[] = [];
    Object.defineProperty(pins, "0", { enumerable: false, configurable: true, writable: true, value: a.pin });
    await withPrototypeValue(a.pin, () => {
      const options = checkOptions(a);
      options.pins = pins as never;
      expectCode(checkKemStatement(statement, options), "kem-key-unpinned", /not enumerable/);
    });
  });

  it("refuses a history-import index getter while Object.prototype.value holds a hash, as disclosure-encoding", async () => {
    const hash = "ab".repeat(32);
    const revocations: unknown[] = [];
    let calls = 0;
    Object.defineProperty(revocations, "0", {
      enumerable: true,
      configurable: true,
      get: () => (calls += 1, hash),
    });
    await withPrototypeValue(hash, () => {
      const result = MemoryRecipientHistory.importData({ version: 1, keys: [], revocations: revocations as string[] });
      expectCode(result, "disclosure-encoding", /accessor/);
      assert.equal(calls, 0);
    });
  });

  it("refuses a non-enumerable history-import index as disclosure-encoding", async () => {
    const hash = "ab".repeat(32);
    const revocations: unknown[] = [];
    Object.defineProperty(revocations, "0", { enumerable: false, configurable: true, writable: true, value: hash });
    await withPrototypeValue(hash, () => {
      expectCode(
        MemoryRecipientHistory.importData({ version: 1, keys: [], revocations: revocations as string[] }),
        "disclosure-encoding",
        /not enumerable/,
      );
    });
  });

  it("refuses a revoked Proxy pin list as kem-key-unpinned", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const statement = await statementOf(a);
    const { proxy, revoke } = Proxy.revocable([a.pin], {});
    revoke();
    const options = checkOptions(a);
    options.pins = proxy as never;
    expectCode(checkKemStatement(statement, options), "kem-key-unpinned", /Proxy/);
  });
});

describe("signing failure name", () => {
  it("a signer that throws while signing a statement is kem-key-sign-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const bad = {
      publicKeyPem: a.signer.publicKeyPem,
      sign(): Uint8Array {
        throw new Error("sign-broke");
      },
    };
    expectCode(signKemStatement(claimsFor(a, new Uint8Array(1665)), bad, a.pqSigner), "kem-key-sign-failed");
  });

  it("a signer that throws while signing a status is kem-key-sign-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const bad = {
      publicKeyPem: a.signer.publicKeyPem,
      sign(): Uint8Array {
        throw new Error("sign-broke");
      },
    };
    expectCode(signKemKeyStatus({ kemKeyHash: new Uint8Array(32), status: "valid", checkedAtMs: NOW }, bad, a.pqSigner), "kem-key-sign-failed");
  });

  it("a thrown pq-unsupported-runtime while signing a statement stays pq-unsupported-runtime", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const a = party("a");
    const runtime = {
      publicKeyPem: a.signer.publicKeyPem,
      sign(): Uint8Array {
        throw new Error("pq-unsupported-runtime");
      },
    };
    expectCode(signKemStatement(claimsFor(a, new Uint8Array(1665)), runtime, a.pqSigner), "pq-unsupported-runtime");
  });
});
