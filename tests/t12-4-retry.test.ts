import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";

import {
  CedulonSession,
  type IndeterminateEvidence,
  type SpendArgs,
} from "../packages/mcp-server/src/session.ts";
import { foldJournal, MockExternalRail, type JournalEntry } from "../packages/mcp-server/src/journal.ts";
import { generateExtractKeys, signRailExtract, verifyRailExtract, type SignedRailExtract } from "@cedulon/x402-adapter";

import { tempDir } from "./helpers/temp-dir.ts";

const NOW = 1_700_000_000_000;

function nonce(label: string): string {
  return label.padEnd(16, "-");
}

function statePath(t: TestContext): string {
  return join(tempDir(t, "cedulon-t12-4-"), "state.json");
}

function spendArgs(n: string, amount = "1"): SpendArgs {
  return { amount, currency: "USD", payee: "payee-1", nonce: n };
}

function foldedPhase(session: CedulonSession, n: string): string | undefined {
  return foldJournal(session.journal).find((row) => row.nonce === n)?.phase;
}

function diskPhases(path: string, n: string): string[] {
  const disk = JSON.parse(readFileSync(path, "utf8")) as { journal?: JournalEntry[] };
  return (disk.journal ?? []).filter((entry) => entry.nonce === n).map((entry) => entry.phase);
}

function openIndeterminate(t: TestContext, n: string, amount = "1") {
  const path = statePath(t);
  const policy = {
    ...new CedulonSession({ statePath: null }).engine.policy,
    maxAmount: 10n,
    maxCumulative: 10n,
    maxPayments: 5,
  };
  const first = new CedulonSession({ statePath: path, policy });
  assert.throws(
    () => first.submitExternal(spendArgs(n, amount), new MockExternalRail("crash"), NOW),
    /cedulon-rail-crash/,
  );
  const session = new CedulonSession({
    statePath: path,
    keys: first.keys,
    policy,
  });
  assert.equal(foldedPhase(session, n), "indeterminate");
  return { session, path, keys: first.keys, policy };
}

/** A refused reservation, then the same nonce reserved again and left indeterminate. */
function reservedAgainIndeterminate(t: TestContext, n: string, firstAt: number, againAt: number): CedulonSession {
  const path = statePath(t);
  const policy = {
    ...new CedulonSession({ statePath: null }).engine.policy,
    maxAmount: 10n,
    maxCumulative: 10n,
    maxPayments: 5,
  };
  const first = new CedulonSession({ statePath: path, policy });
  const refused = first.submitExternal(spendArgs(n), new MockExternalRail("failed"), firstAt);
  assert.equal(refused.ok, false);
  assert.equal(!refused.ok && refused.reason, "rail-failed");
  assert.throws(
    () => first.submitExternal(spendArgs(n), new MockExternalRail("crash"), againAt),
    /cedulon-rail-crash/,
  );
  const session = new CedulonSession({ statePath: path, keys: first.keys, policy });
  assert.equal(foldedPhase(session, n), "indeterminate");
  return session;
}

function probeExtract(
  n: string,
  windowStartMs: number,
  windowEndMs: number,
  timestamps: number[],
): { extract: SignedRailExtract; railKeyPem: string } {
  const rail = generateExtractKeys();
  return {
    extract: signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs,
        windowEndMs,
        settlements: timestamps.map((timestampMs) => ({
          ref: `x402-${n}`,
          amount: "1",
          currency: "USD",
          timestampMs,
        })),
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    ),
    railKeyPem: rail.publicKeyPem,
  };
}

describe("MUST-T12-4 re-submission does not return spending authority", () => {
  it("a failed re-submission stays indeterminate and returns rail-failed-unverified", (t) => {
    const n = nonce("failed");
    const { session, path } = openIndeterminate(t, n);
    const out = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      NOW + 1,
    );
    assert.equal(out.ok, false);
    if (out.ok) return;
    assert.equal(out.reason, "rail-failed-unverified");
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.journal.some((entry) => entry.nonce === n && entry.phase === "failed"), false);
    assert.equal(diskPhases(path, n).at(-1), "indeterminate");
    assert.equal(diskPhases(path, n).includes("failed"), false);
    assert.equal(session.engine.store.usedNonces.has(n), true);
  });

  it("after that failed re-submission the same nonce is refused as replay-nonce", (t) => {
    const n = nonce("replay");
    const { session } = openIndeterminate(t, n);
    const out = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      NOW + 1,
    );
    assert.equal(out.ok, false);
    const again = session.spend(spendArgs(n), NOW + 2);
    assert.equal(again.ok, false);
    if (again.ok) return;
    assert.equal(again.reason, "replay-nonce");
  });

  it("after that failed re-submission the allowance is not returned", (t) => {
    const n = nonce("allow");
    const { session } = openIndeterminate(t, n, "6");
    const out = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      NOW + 1,
    );
    assert.equal(out.ok, false);
    // 6 is still reserved against a cumulative limit of 10, so 5 fits only if the first amount came back.
    const second = session.spend(spendArgs(nonce("next"), "5"), NOW + 2);
    assert.equal(second.ok, false);
    if (second.ok) return;
    assert.equal(second.reason, "limit-cumulative");
  });

  it("a second session on the same state file still sees the payment indeterminate", (t) => {
    const n = nonce("disk");
    const { session, path, keys, policy } = openIndeterminate(t, n, "6");
    const out = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      NOW + 1,
    );
    assert.equal(out.ok, false);
    const restarted = new CedulonSession({ statePath: path, keys, policy });
    assert.equal(foldedPhase(restarted, n), "indeterminate");
    assert.equal(restarted.engine.store.usedNonces.has(n), true);
    const again = restarted.spend(spendArgs(n), NOW + 2);
    assert.equal(again.ok, false);
    if (again.ok) return;
    assert.equal(again.reason, "replay-nonce");
    // 6 is still reserved after the reopen, so 5 fits only if that reserve had been returned.
    const second = restarted.spend(spendArgs(nonce("disk-next"), "5"), NOW + 3);
    assert.equal(second.ok, false);
    if (second.ok) return;
    assert.equal(second.reason, "limit-cumulative");
    // That spend still fails when the count was returned and the sum was not.
    // A count limit of the one reserved payment refuses an amount that fits
    // beside the reserved 6 only while that payment is still counted.
    const counted = new CedulonSession({
      statePath: path,
      keys,
      policy: { ...policy, maxPayments: 1 },
    });
    const third = counted.spend(spendArgs(nonce("disk-count"), "1"), NOW + 4);
    assert.equal(third.ok, false, JSON.stringify(third));
    if (third.ok) return;
    assert.equal(third.reason, "velocity");
  });

  it("a verified extract with no row for the payment still releases it", (t) => {
    // Today's resolveIndeterminate: a verified extract whose window covers every
    // submit since the reserve, and whose settlements have no row for x402-<nonce>,
    // returns the reserve and journals failed. The result is { ok: true, released: true }.
    const n = nonce("absent");
    const { session } = openIndeterminate(t, n);
    const rail = generateExtractKeys();
    const extract: SignedRailExtract = signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: NOW,
        windowEndMs: NOW + 10,
        settlements: [],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const out = session.resolveIndeterminate(n, { extract, railKeyPem: rail.publicKeyPem }, NOW + 1);
    assert.equal(out.ok, true);
    assert.equal("released" in out && out.released, true);
    assert.equal(foldedPhase(session, n), "failed");
    assert.equal(session.engine.store.usedNonces.has(n), false);
    assert.equal(session.spend(spendArgs(n), NOW + 2).ok, true);
  });

  it("an extract covering the first submission settles after a failed retry in a later window", (t) => {
    const n = nonce("earlier");
    const t1 = NOW;
    const t2 = NOW + 100;
    const { session } = openIndeterminate(t, n);
    const failed = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      t2,
    );
    assert.equal(failed.ok, false);
    const rail = generateExtractKeys();
    const extract: SignedRailExtract = signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: t1,
        windowEndMs: t1 + 50,
        settlements: [{ ref: `x402-${n}`, amount: "1", currency: "USD", timestampMs: t1 + 1 }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const out = session.resolveIndeterminate(n, { extract, railKeyPem: rail.publicKeyPem }, t2 + 1);
    assert.equal(out.ok, true, JSON.stringify(out));
    assert.equal("receipt" in out, true, JSON.stringify(out));
    if (!out.ok || !("receipt" in out)) return;
    assert.equal(out.receipt.claims.nonce, n);
    assert.equal(out.receipt.claims.x402PaymentRef, `x402-${n}`);
    assert.equal(out.receipt.claims.outcome, "settled");
    assert.equal(out.receipt.claims.amount, "1");
    assert.equal(foldedPhase(session, n), "settled");
    assert.equal(session.receipts.length, 1);
    assert.equal(session.engine.store.usedNonces.has(n), true);
  });

  it("an extract covering only the failed retry, with no row, leaves the payment indeterminate", (t) => {
    const n = nonce("later");
    const t2 = NOW + 100;
    const { session } = openIndeterminate(t, n, "6");
    const failed = session.retryIndeterminate(
      n,
      new MockExternalRail("failed", { idempotentSubmit: true }),
      t2,
    );
    assert.equal(failed.ok, false);
    const rail = generateExtractKeys();
    const extract: SignedRailExtract = signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: t2,
        windowEndMs: t2 + 50,
        settlements: [],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const out = session.resolveIndeterminate(n, { extract, railKeyPem: rail.publicKeyPem }, t2 + 1);
    assert.equal(out.ok, false, JSON.stringify(out));
    if (out.ok) return;
    assert.equal(out.reason, "window-not-covering");
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.journal.some((entry) => entry.nonce === n && entry.phase === "failed"), false);
    assert.equal(session.receipts.length, 0);
    assert.equal(session.engine.store.usedNonces.has(n), true);
    const second = session.spend(spendArgs(nonce("later-next"), "5"), t2 + 2);
    assert.equal(second.ok, false);
    if (second.ok) return;
    assert.equal(second.reason, "limit-cumulative");
  });

  it("a row timestamped before a later reservation of the same nonce does not settle it", (t) => {
    const n = nonce("oldrow");
    const firstAt = NOW;
    const againAt = NOW + 1_000;
    const session = reservedAgainIndeterminate(t, n, firstAt, againAt);
    const { extract, railKeyPem } = probeExtract(n, againAt, againAt + 50, [againAt - 1]);
    const journalBefore = session.journal.length;
    const out = session.resolveIndeterminate(n, { extract, railKeyPem }, againAt + 1);
    assert.equal(out.ok, false, JSON.stringify(out));
    if (out.ok) return;
    assert.equal(out.reason, "evidence-mismatch");
    assert.equal("receipt" in out, false, JSON.stringify(out));
    assert.equal(session.journal.length, journalBefore);
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.receipts.length, 0);
    assert.equal(session.engine.store.usedNonces.has(n), true);
    // 1 is still reserved against a cumulative limit of 10, so 10 fits only if that reserve had been returned.
    const second = session.spend(spendArgs(nonce("oldrow-next"), "10"), againAt + 2);
    assert.equal(second.ok, false);
    if (second.ok) return;
    assert.equal(second.reason, "limit-cumulative");
  });

  it("a first-use nonce settles on a named row one millisecond before the reserve", (t) => {
    const n = nonce("firstms");
    const { session } = openIndeterminate(t, n);
    const { extract, railKeyPem } = probeExtract(n, NOW, NOW + 50, [NOW - 1]);
    const out = session.resolveIndeterminate(n, { extract, railKeyPem }, NOW + 1);
    assert.equal(out.ok && "receipt" in out, true, JSON.stringify(out));
    if (!out.ok || !("receipt" in out)) return;
    assert.equal(out.receipt.claims.timestampMs, NOW - 1);
    assert.equal(out.receipt.claims.nonce, n);
    assert.equal(out.receipt.claims.outcome, "settled");
    assert.equal(foldedPhase(session, n), "settled");
  });

  it("among rows named for the nonce, one timestamped at the new reserve settles it", (t) => {
    const n = nonce("pickrow");
    const firstAt = NOW;
    const againAt = NOW + 1_000;
    const session = reservedAgainIndeterminate(t, n, firstAt, againAt);
    const { extract, railKeyPem } = probeExtract(n, againAt, againAt + 50, [firstAt, againAt]);
    const out = session.resolveIndeterminate(n, { extract, railKeyPem }, againAt + 1);
    assert.equal(out.ok && "receipt" in out, true, JSON.stringify(out));
    if (!out.ok || !("receipt" in out)) return;
    assert.equal(out.receipt.claims.timestampMs, againAt);
    assert.equal(out.receipt.claims.nonce, n);
    assert.equal(out.receipt.claims.outcome, "settled");
    assert.equal(foldedPhase(session, n), "settled");
    assert.equal(session.engine.store.usedNonces.has(n), true);
  });

  // The extract is signed by a rail key this call never supplies. Omitting
  // railKeyPem, or passing "", must not verify against the key the extract
  // carries: a named match would settle, and absence would release.
  function unpinnedExtract(n: string, start: number, end: number, timestamps: number[]): SignedRailExtract {
    const rail = generateExtractKeys();
    return signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: start,
        windowEndMs: end,
        settlements: timestamps.map((timestampMs) => ({
          ref: `x402-${n}`,
          amount: "1",
          currency: "USD",
          timestampMs,
        })),
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
  }

  function evidenceMissingKey(extract: SignedRailExtract, railKey: "omitted" | "empty"): IndeterminateEvidence {
    if (railKey === "empty") return { extract, railKeyPem: "" };
    return { extract } as IndeterminateEvidence;
  }

  function assertReserveKept(
    session: CedulonSession,
    n: string,
    out: { ok: boolean; reason?: string },
    journalBefore: number,
  ): void {
    assert.equal(out.ok, false, JSON.stringify(out));
    if (out.ok) return;
    assert.equal(out.reason, "evidence-unverified");
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.engine.store.usedNonces.has(n), true);
    assert.equal(session.journal.length, journalBefore);
    assert.equal(session.receipts.length, 0);
    assert.equal(
      session.journal.some((entry) => entry.nonce === n && (entry.phase === "failed" || entry.phase === "settled")),
      false,
    );
  }

  for (const railKey of ["omitted", "empty"] as const) {
    it(`a named matching row stays indeterminate when the rail key is ${railKey}`, (t) => {
      const n = nonce(`named-${railKey}`);
      const { session } = openIndeterminate(t, n);
      const extract = unpinnedExtract(n, NOW, NOW + 10, [NOW]);
      const journalBefore = session.journal.length;
      const out = session.resolveIndeterminate(n, evidenceMissingKey(extract, railKey), NOW + 1);
      assertReserveKept(session, n, out, journalBefore);
    });

    it(`absence of the name stays indeterminate when the rail key is ${railKey}`, (t) => {
      const n = nonce(`absent-${railKey}`);
      const { session } = openIndeterminate(t, n);
      const extract = unpinnedExtract(n, NOW, NOW + 10, []);
      const journalBefore = session.journal.length;
      const out = session.resolveIndeterminate(n, evidenceMissingKey(extract, railKey), NOW + 1);
      assertReserveKept(session, n, out, journalBefore);
    });
  }

  // Evidence is read once. A member that answers differently on a second
  // read must not change what was checked into something that was not.
  it("a rail key that reads differently later is the key that was checked", (t) => {
    const n = nonce("key-getter");
    const { session } = openIndeterminate(t, n);
    const extract = unpinnedExtract(n, NOW, NOW + 10, []);
    const otherKey = generateExtractKeys().publicKeyPem;
    let reads = 0;
    const evidence = {
      extract,
      get railKeyPem(): string | undefined {
        reads += 1;
        return reads <= 2 ? otherKey : undefined;
      },
    } as unknown as IndeterminateEvidence;
    const journalBefore = session.journal.length;
    const out = session.resolveIndeterminate(n, evidence, NOW + 1);
    assertReserveKept(session, n, out, journalBefore);
    assert.equal(reads, 1, "the rail key is read once");
  });

  it("the extract body that is used is the body that was verified", (t) => {
    const n = nonce("body-getter");
    const { session } = openIndeterminate(t, n);
    const rail = generateExtractKeys();
    // Verified body: a named row whose amount differs, so the answer is
    // evidence-mismatch and the reserve stays.
    const real = signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: NOW,
        windowEndMs: NOW + 10,
        settlements: [{ ref: `x402-${n}`, amount: "2", currency: "USD", timestampMs: NOW }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    // A body with no row would release the reserve if it were used unverified.
    const forgedBody = { ...real.body, settlements: [] };
    // How many times verification reads `body`, measured, not assumed.
    let measured = 0;
    const counting = { ...real, get body() { measured += 1; return real.body; } } as SignedRailExtract;
    assert.equal(verifyRailExtract(counting, rail.publicKeyPem), true);
    let reads = 0;
    const swapping = {
      ...real,
      get body() {
        reads += 1;
        return reads <= measured ? real.body : forgedBody;
      },
    } as SignedRailExtract;
    const journalBefore = session.journal.length;
    const out = session.resolveIndeterminate(n, { extract: swapping, railKeyPem: rail.publicKeyPem }, NOW + 1);
    assert.equal(out.ok, false, JSON.stringify(out));
    if (out.ok) return;
    assert.equal(out.reason, "evidence-mismatch");
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.engine.store.usedNonces.has(n), true);
    assert.equal(session.journal.length, journalBefore);
    assert.equal(reads, 1, "the extract body is read once");
  });

  it("the extract member is read once, and an extract that is not data is refused", (t) => {
    const n = nonce("extract-once");
    const { session } = openIndeterminate(t, n);
    const { extract, railKeyPem } = probeExtract(n, NOW, NOW + 10, []);
    let reads = 0;
    const counted = {
      railKeyPem,
      get extract(): SignedRailExtract {
        reads += 1;
        return extract;
      },
    } as unknown as IndeterminateEvidence;
    // Absence over a covering window releases the reserve: the read count is
    // what this case pins, so the outcome is only checked to be a release.
    const released = session.resolveIndeterminate(n, counted, NOW + 1);
    assert.equal(released.ok, true, JSON.stringify(released));
    assert.equal(reads, 1, "the extract member is read once");

    const m = nonce("extract-fn");
    const second = openIndeterminate(t, m);
    const notData = { ...probeExtract(m, NOW, NOW + 10, []).extract, extra: () => 1 } as unknown as SignedRailExtract;
    const journalBefore = second.session.journal.length;
    const out = second.session.resolveIndeterminate(m, { extract: notData, railKeyPem }, NOW + 1);
    assertReserveKept(second.session, m, out, journalBefore);
  });

  it("a later row with the right amount does not repair the first counted row", (t) => {
    const n = nonce("first-row");
    const { session } = openIndeterminate(t, n);
    const rail = generateExtractKeys();
    const extract = signRailExtract(
      {
        accountId: "probe-account",
        railId: "probe-rail",
        windowStartMs: NOW,
        windowEndMs: NOW + 10,
        settlements: [
          { ref: `x402-${n}`, amount: "2", currency: "USD", timestampMs: NOW },
          { ref: `x402-${n}`, amount: "1", currency: "USD", timestampMs: NOW + 1 },
        ],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const journalBefore = session.journal.length;
    const out = session.resolveIndeterminate(n, { extract, railKeyPem: rail.publicKeyPem }, NOW + 1);
    assert.equal(out.ok, false, JSON.stringify(out));
    if (out.ok) return;
    assert.equal(out.reason, "evidence-mismatch");
    assert.equal(foldedPhase(session, n), "indeterminate");
    assert.equal(session.journal.length, journalBefore);
  });
});
