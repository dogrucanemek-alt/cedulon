import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, type TestContext } from "node:test";

import { CedulonSession, type SpendArgs } from "../packages/mcp-server/src/session.ts";
import { foldJournal, MockExternalRail, type JournalEntry } from "../packages/mcp-server/src/journal.ts";
import { generateExtractKeys, signRailExtract, type SignedRailExtract } from "@cedulon/x402-adapter";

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
    const { session, path, keys, policy } = openIndeterminate(t, n);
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
});
