/**
 * Records the H5a equality inputs and reports from the current audit.
 * Run once on the base tree, before the identity-object change.
 */
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { DECISION_PROFILE, audit, auditHybrid, auditWindows, auditWindowsHybrid } from "@cedulon/audit";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
  totalsFromDecisionRecords,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_DECISION_RECORD,
  createHybridPolicy,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  signPqCoseSign1,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import {
  decisionRecordHash,
  generateDecisionRecordKeys,
  signDecisionRecord,
  type DecisionRecordClaims,
  type SignedDecisionRecord,
} from "@cedulon/core";
import { generateEffectExtractKeys, signEffectExtract, signHybridEffectExtract, type EffectRow } from "@cedulon/effect-extract";
import { generateReceiptKeys, receiptHash, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";

import { TEST_HASH, TEST_HASH_OTHER } from "../hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "../pq-fixtures.ts";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "fixtures");
const T0 = 1_700_000_000_000;
const NOW = T0;
const END = NOW + 3_600_000;
const MID = NOW + 1_800_000;
const H = createHash("sha256").update("cedulon/decision-profile").digest("hex");
const HD = createHash("sha256").update("cedulon/hybrid-decision-audit").digest("hex");
const HEX128 = "ab".repeat(64);

type Keys = { privateKeyPem: string; publicKeyPem: string };
type CaseKind = "audit" | "auditHybrid" | "auditWindows" | "auditWindowsHybrid";
type Recorded = {
  name: string;
  kind: CaseKind;
  hybrid: boolean;
  input: unknown;
  policy?: unknown;
  records?: unknown;
};

function chainReceipts(keys: Keys, amounts: string[]): SignedReceipt[] {
  const out: SignedReceipt[] = [];
  let prev: string | null = null;
  amounts.forEach((amount, i) => {
    const signed = signReceipt(
      {
        payer: "p",
        payee: "q",
        amount,
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: `x402-n${i}`,
        timestampMs: T0 + i,
        nonce: `n${i}`.padEnd(16, "-"),
        prevReceiptHash: prev,
        outcome: "settled",
      },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    out.push(signed);
    prev = receiptHash(signed);
  });
  return out;
}

function settlementsOf(receipts: SignedReceipt[]): RailSettlement[] {
  return receipts.map((r) => ({
    ref: r.claims.x402PaymentRef ?? r.claims.nonce,
    amount: r.claims.amount,
    currency: r.claims.currency,
    timestampMs: r.claims.timestampMs,
  }));
}

function oneCheckpoint(keys: Keys, receipts: SignedReceipt[]): SignedCheckpoint {
  return signCheckpoint(
    buildCheckpointClaims(1, receipts, T0, T0 + 10, null),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function emptyCheckpoint(
  keys: Keys,
  epoch: number,
  startMs: number,
  endMs: number,
  prevCheckpointHash: string | null,
): SignedCheckpoint {
  return signCheckpoint(
    buildCheckpointClaims(epoch, [], startMs, endMs, prevCheckpointHash),
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function spendReceipt(
  keys: Keys,
  over: Partial<SignedReceipt["claims"]> = {},
): SignedReceipt {
  return signReceipt(
    {
      payer: "p",
      payee: "q",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "ref-1",
      timestampMs: T0,
      prevReceiptHash: null,
      outcome: "settled",
      ...over,
      nonce: (over.nonce ?? "n0--------------").padEnd(16, "-"),
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function checkpointFor(
  keys: Keys,
  recs: SignedReceipt[],
  extra: Record<string, unknown> = {},
  window: { start: number; end: number; epoch?: number; prev?: string | null } = { start: T0, end: T0 + 10_000 },
): SignedCheckpoint {
  const base = buildCheckpointClaims(
    window.epoch ?? 1,
    recs,
    window.start,
    window.end,
    window.prev === undefined ? null : window.prev,
  );
  return signCheckpoint({ ...base, ...extra }, keys.privateKeyPem, keys.publicKeyPem);
}

function scopeRun(opts: {
  keys: Keys;
  receipts: SignedReceipt[];
  checkpoints: SignedCheckpoint[];
  rows: RailSettlement[];
  window?: { start: number; end: number };
  verifierRole?: "public" | "parties" | "auditor";
  issuerPem?: string | null;
}): unknown {
  const rail = generateExtractKeys();
  const start = opts.window?.start ?? T0;
  const end = opts.window?.end ?? T0 + 10_000;
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
      clockSkewMs: 0,
      settlements: opts.rows,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return {
    receipts: opts.receipts,
    checkpoints: opts.checkpoints,
    extract,
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
    },
    ...(opts.issuerPem === null ? {} : { issuerTrust: { publicKeyPem: opts.issuerPem ?? opts.keys.publicKeyPem } }),
    ...(opts.verifierRole !== undefined ? { verifierRole: opts.verifierRole } : {}),
  };
}

function decisionClaims(over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H,
    policyHash: H,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H,
    timestampMs: MID,
    nonce: "n-dec".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "ig-dm-reply",
    ...over,
  };
}

function classicOctetsHash(record: SignedDecisionRecord): string {
  return createHash("sha256").update(Buffer.from(record.coseHex, "hex")).digest("hex");
}

function markProfile(input: Record<string, unknown>): Record<string, unknown> {
  return { ...input, profile: "DECISION_PROFILE" };
}

function cases(): Recorded[] {
  const out: Recorded[] = [];

  {
    const k = generateReceiptKeys();
    const receipts = chainReceipts(k, ["1", "1", "1"]);
    out.push({
      name: "clean-chain",
      kind: "audit",
      hybrid: false,
      input: { receipts, checkpoints: [oneCheckpoint(k, receipts)], settlements: settlementsOf(receipts) },
    });
  }

  {
    const k = generateReceiptKeys();
    const receipts = chainReceipts(k, ["1", "2"]);
    const broken = [
      receipts[0],
      signReceipt({ ...receipts[1]!.claims, prevReceiptHash: TEST_HASH_OTHER }, k.privateKeyPem, k.publicKeyPem),
    ];
    out.push({
      name: "record-break",
      kind: "audit",
      hybrid: false,
      input: { receipts: broken, checkpoints: [oneCheckpoint(k, broken)], settlements: settlementsOf(broken) },
    });
  }

  {
    const k = generateReceiptKeys();
    const receipts = chainReceipts(k, ["1", "2"]);
    const bad = signCheckpoint(
      { ...buildCheckpointClaims(1, receipts, T0, T0 + 10, null), totals: { USD: "99" } },
      k.privateKeyPem,
      k.publicKeyPem,
    );
    out.push({
      name: "totals-fault",
      kind: "audit",
      hybrid: false,
      input: { receipts, checkpoints: [bad], settlements: settlementsOf(receipts) },
    });
  }

  {
    const k = generateReceiptKeys();
    const receipts = chainReceipts(k, ["1"]);
    const garbage = signCheckpoint(
      { ...buildCheckpointClaims(1, receipts, T0, T0 + 10, null), chainHeadHash: TEST_HASH_OTHER },
      k.privateKeyPem,
      k.publicKeyPem,
    );
    out.push({
      name: "head-fault",
      kind: "audit",
      hybrid: false,
      input: { receipts, checkpoints: [garbage], settlements: settlementsOf(receipts) },
    });
  }

  {
    const issuer = generateReceiptKeys();
    const stranger = generateReceiptKeys();
    const T1 = T0 + 1_000;
    const T2 = T1 + 1_000;
    const T3 = T2 + 1_000;
    const cp1 = emptyCheckpoint(issuer, 1, T0, T1, null);
    const foreign = emptyCheckpoint(stranger, 2, T1, T2, checkpointHash(cp1));
    const cp3 = emptyCheckpoint(issuer, 3, T2, T3, checkpointHash(foreign));
    const input = {
      receipts: [],
      checkpoints: [cp1, foreign, cp3],
      settlements: [],
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    };
    out.push({ name: "window-gap", kind: "audit", hybrid: false, input });
    out.push({ name: "foreign-issuer", kind: "audit", hybrid: false, input });
  }

  {
    const k = generateReceiptKeys();
    const T1 = T0 + 1_000;
    const T2 = T1 + 1_000;
    const T3 = T2 + 1_000;
    const cp3 = emptyCheckpoint(k, 3, T2, T3, null);
    const cp1 = emptyCheckpoint(k, 1, T0, T1, checkpointHash(cp3));
    const cp2 = emptyCheckpoint(k, 2, T1, T2, checkpointHash(cp1));
    out.push({
      name: "checkpoint-break",
      kind: "audit",
      hybrid: false,
      input: { receipts: [], checkpoints: [cp3, cp1, cp2], settlements: [] },
    });
  }

  {
    const issuer = generateReceiptKeys();
    const stranger = generateReceiptKeys();
    const rail = generateExtractKeys();
    const S = T0;
    const E = S + 3_600_000;
    const receipt = (nonce: string, ref: string): SignedReceipt =>
      signReceipt(
        {
          payer: "payer",
          payee: "payee-1",
          amount: "1",
          currency: "USD",
          policyHash: TEST_HASH,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: ref,
          timestampMs: S + 1_800_000,
          nonce: nonce.padEnd(16, "-"),
          prevReceiptHash: null,
          outcome: "settled",
        },
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
    const a = receipt("pk-c", "ref-c");
    const b = receipt("pk-d", "ref-d");
    const first = signCheckpoint(buildCheckpointClaims(1, [a], S, E, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const second = signCheckpoint(buildCheckpointClaims(1, [b], S, E, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const swapped = { ...second, publicKeyPem: stranger.publicKeyPem };
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: S,
        windowEndMs: E,
        settlements: [{ ref: "ref-c", amount: "1", currency: "USD", timestampMs: S + 1_800_000 }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    out.push({
      name: "equivocation-changed-carried-key",
      kind: "audit",
      hybrid: false,
      input: {
        receipts: [a],
        checkpoints: [first, swapped],
        extract,
        trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: S, windowEndMs: E },
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      },
    });

    const presented = signCheckpoint(buildCheckpointClaims(1, [receipt("pk-e", "ref-e")], S, E, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const other = signCheckpoint(buildCheckpointClaims(1, [receipt("pk-f", "ref-f")], S, E, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const ts = new MemoryTransparencyService(issuer);
    const presentedReceipt = anchorCheckpoint(ts, presented);
    const otherReceipt = anchorCheckpoint(ts, other);
    const tampered = { ...otherReceipt, checkpoint: { ...otherReceipt.checkpoint!, publicKeyPem: stranger.publicKeyPem } };
    const witnessExtract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: S,
        windowEndMs: E,
        settlements: [{ ref: "ref-e", amount: "1", currency: "USD", timestampMs: S + 1_800_000 }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    out.push({
      name: "equivocation-through-witness",
      kind: "audit",
      hybrid: false,
      input: {
        receipts: [receipt("pk-e", "ref-e")],
        checkpoints: [presented],
        extract: witnessExtract,
        trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: S, windowEndMs: E },
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
        witnessTrust: { publicKeyPem: ts.publicKeyPem },
        inclusionReceipts: [presentedReceipt, tampered],
      },
    });
  }

  {
    const keys = generateReceiptKeys();
    const rail = generateExtractKeys();
    const start = T0;
    const end = T0 + 10;
    const rec = spendReceipt(keys, { x402PaymentRef: "x402-n0", nonce: "n0--------------", timestampMs: start });
    const claims = { ...buildCheckpointClaims(1, [rec], start, end, null), retentionUntilMs: end - 1, disputePeriodMs: 0 };
    const checkpoint = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
    out.push({
      name: "retention",
      kind: "audit",
      hybrid: false,
      input: {
        receipts: [rec],
        checkpoints: [checkpoint],
        extract: signRailExtract(
          {
            accountId: "acct-1",
            railId: "mock-rail",
            windowStartMs: start,
            windowEndMs: end,
            settlements: [{ ref: "x402-n0", amount: "1", currency: "USD", timestampMs: start }],
          },
          rail.privateKeyPem,
          rail.publicKeyPem,
        ),
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: start,
          windowEndMs: end,
        },
        issuerTrust: { publicKeyPem: keys.publicKeyPem },
      },
    });
  }

  {
    const hour = 3_600_000;
    const nStart = NOW + 10 * hour;
    const nEnd = nStart + hour;
    const pStart = nStart - hour;
    const issuer = generateReceiptKeys();
    const rail = generateExtractKeys();
    const claims = (ref: string, ts: number, nonce: string, prev: string | null) => ({
      payer: "payer",
      payee: "payee-1",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: ref,
      timestampMs: ts,
      nonce: nonce.padEnd(16, "-"),
      prevReceiptHash: prev,
      outcome: "settled" as const,
    });
    const r0 = signReceipt(claims("w-prev", pStart + 600_000, "a-prev", null), issuer.privateKeyPem, issuer.publicKeyPem);
    const cpPrev = signCheckpoint(buildCheckpointClaims(1, [r0], pStart, nStart, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const r1 = signReceipt(claims("w-n", nStart + 600_000, "a-n", receiptHash(r0)), issuer.privateKeyPem, issuer.publicKeyPem);
    const cpN = signCheckpoint(buildCheckpointClaims(2, [r1], nStart, nEnd, checkpointHash(cpPrev)), issuer.privateKeyPem, issuer.publicKeyPem);
    const extract = signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: nStart,
        windowEndMs: nEnd,
        settlements: [{ ref: "w-n", amount: "1", currency: "USD", timestampMs: nStart + 600_000 }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    const trust = { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: nStart, windowEndMs: nEnd };
    const base = {
      receipts: [r1],
      checkpoints: [cpN],
      extract,
      trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    };
    out.push({ name: "accepted-anchor", kind: "audit", hybrid: false, input: { ...base, anchorCheckpoint: cpPrev } });
    const stranger = generateReceiptKeys();
    const forged = signCheckpoint(cpPrev.claims, stranger.privateKeyPem, stranger.publicKeyPem);
    out.push({ name: "refused-anchor", kind: "audit", hybrid: false, input: { ...base, anchorCheckpoint: forged } });
    const swappedAnchor = { ...cpPrev, publicKeyPem: stranger.publicKeyPem };
    out.push({
      name: "anchor-carried-key-changed",
      kind: "audit",
      hybrid: false,
      input: { ...base, anchorCheckpoint: swappedAnchor },
    });
  }

  {
    const keys = generateReceiptKeys();
    const openReceipt = spendReceipt(keys, {
      timestampMs: T0 + 15_000,
      nonce: "n-open----------",
      x402PaymentRef: "ref-open",
    });
    const closedReceipt = spendReceipt(keys, {
      timestampMs: T0 + 15_000,
      nonce: "n-closed--------",
      x402PaymentRef: "ref-closed",
      prevReceiptHash: receiptHash(openReceipt),
    });
    const open = checkpointFor(keys, [openReceipt], { timingAudience: "public", receiptCount: 0 }, { start: T0, end: T0 + 10_000, epoch: 1 });
    const closed = checkpointFor(
      keys,
      [closedReceipt],
      { timingAudience: "auditor", receiptCount: 0 },
      { start: T0 + 10_000, end: T0 + 20_000, epoch: 2, prev: checkpointHash(open) },
    );
    out.push({
      name: "mixed-visibility",
      kind: "audit",
      hybrid: false,
      input: scopeRun({
        keys,
        receipts: [openReceipt, closedReceipt],
        checkpoints: [open, closed],
        rows: [
          { ref: "ref-open", amount: "1", currency: "USD", timestampMs: T0 + 15_000, beneficiary: "q" },
          { ref: "ref-closed", amount: "1", currency: "USD", timestampMs: T0 + 15_000, beneficiary: "q" },
        ],
        verifierRole: "public",
        window: { start: T0, end: T0 + 20_000 },
      }),
    });
  }

  {
    const keys = generateReceiptKeys();
    const closedReceipt = spendReceipt(keys, { nonce: "closed----------", x402PaymentRef: "ref-closed" });
    const openReceipt = spendReceipt(keys, {
      nonce: "open------------",
      x402PaymentRef: "ref-open",
      timestampMs: T0 + 20_000,
      prevReceiptHash: receiptHash(closedReceipt),
    });
    const closed = checkpointFor(keys, [closedReceipt], { timingAudience: "auditor" });
    const open = checkpointFor(
      keys,
      [openReceipt],
      { timingAudience: "public", prevCheckpointHash: TEST_HASH },
      { start: T0 + 10_000, end: T0 + 30_000, epoch: 2, prev: checkpointHash(closed) },
    );
    out.push({
      name: "unnamed-segment",
      kind: "audit",
      hybrid: false,
      input: scopeRun({
        keys,
        receipts: [closedReceipt, openReceipt],
        checkpoints: [closed, open],
        rows: [
          { ref: "ref-closed", amount: "1", currency: "USD", timestampMs: T0, beneficiary: "q" },
          { ref: "ref-open", amount: "1", currency: "USD", timestampMs: T0 + 20_000, beneficiary: "q" },
        ],
        window: { start: T0, end: T0 + 30_000 },
        verifierRole: "public",
      }),
    });
  }

  {
    const keys = generateReceiptKeys();
    const firstReceipt = spendReceipt(keys, { nonce: "first-----------", x402PaymentRef: "ref-first" });
    const hiddenReceipt = spendReceipt(keys, {
      nonce: "hidden----------",
      x402PaymentRef: "ref-hidden",
      timestampMs: T0 + 20_000,
      prevReceiptHash: receiptHash(firstReceipt),
    });
    const first = checkpointFor(keys, [firstReceipt], { timingAudience: "public" });
    const withheld = checkpointFor(
      keys,
      [hiddenReceipt],
      { timingAudience: "auditor", prevCheckpointHash: TEST_HASH },
      { start: T0 + 10_000, end: T0 + 30_000, epoch: 2, prev: checkpointHash(first) },
    );
    out.push({
      name: "all-times-withheld",
      kind: "audit",
      hybrid: false,
      input: scopeRun({
        keys,
        receipts: [firstReceipt, hiddenReceipt],
        checkpoints: [first, withheld],
        rows: [
          { ref: "ref-first", amount: "1", currency: "USD", timestampMs: T0, beneficiary: "q" },
          { ref: "ref-hidden", amount: "1", currency: "USD", timestampMs: T0 + 20_000, beneficiary: "q" },
        ],
        window: { start: T0, end: T0 + 30_000 },
        verifierRole: "public",
      }),
    });
  }

  {
    const attacker = generateReceiptKeys();
    const outside = spendReceipt(attacker, { timestampMs: T0 - 1 });
    const forged = checkpointFor(attacker, [outside], { timingAudience: "auditor" });
    out.push({
      name: "unreadable-issuer-pin",
      kind: "audit",
      hybrid: false,
      input: scopeRun({
        keys: attacker,
        receipts: [outside],
        checkpoints: [forged],
        rows: [{ ref: "ref-1", amount: "1", currency: "USD", timestampMs: T0 - 1, beneficiary: "q" }],
        verifierRole: "public",
        issuerPem: "not-a-key",
      }),
    });
  }

  {
    const k = generateReceiptKeys();
    const receipt = signReceipt(
      {
        payer: "p",
        payee: "q",
        amount: "1",
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: "n-upper",
        timestampMs: T0,
        nonce: "n-upper".padEnd(16, "-"),
        prevReceiptHash: null,
        outcome: "settled",
      },
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const signed = signCheckpoint(
      buildCheckpointClaims(1, [receipt], T0, T0 + 3_600_000, null),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const head = signed.claims.chainHeadHash;
    const dirty = { ...signed, claims: { ...signed.claims, chainHeadHash: head!.toUpperCase() } };
    out.push({
      name: "checkpoint-hash-grammar",
      kind: "audit",
      hybrid: false,
      input: { receipts: [receipt], checkpoints: [dirty], issuerTrust: { publicKeyPem: k.publicKeyPem } },
    });
    out.push({
      name: "anchor-hash-grammar",
      kind: "audit",
      hybrid: false,
      input: {
        receipts: [receipt],
        checkpoints: [],
        anchorCheckpoint: dirty,
        issuerTrust: { publicKeyPem: k.publicKeyPem },
      },
    });
    const hex128 = { ...signed, claims: { ...signed.claims, chainHeadHash: HEX128 } };
    out.push({
      name: "chain-head-hash-128",
      kind: "audit",
      hybrid: false,
      input: { receipts: [receipt], checkpoints: [hex128], issuerTrust: { publicKeyPem: k.publicKeyPem } },
    });
  }

  {
    const keys = generateReceiptKeys();
    const rail = generateExtractKeys();
    const start = T0;
    const mid = T0 + 3_600_000;
    const far = mid + 3_600_000;
    const t0 = start + 1_800_000;
    const t1 = mid + 1_800_000;
    const r0 = spendReceipt(keys, { x402PaymentRef: "x402-w0", nonce: "w0--------------", timestampMs: t0, prevReceiptHash: null });
    const r1 = spendReceipt(keys, { x402PaymentRef: "x402-w1", nonce: "w1--------------", timestampMs: t1, prevReceiptHash: receiptHash(r0) });
    const cp0 = signCheckpoint(buildCheckpointClaims(1, [r0], start, mid, null), keys.privateKeyPem, keys.publicKeyPem);
    const cp1 = signCheckpoint(buildCheckpointClaims(2, [r1], mid, far, checkpointHash(cp0)), keys.privateKeyPem, keys.publicKeyPem);
    const railExtract = (windowStartMs: number, windowEndMs: number, ref: string, timestampMs: number) =>
      signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs,
          windowEndMs,
          settlements: [{ ref, amount: "1", currency: "USD", timestampMs }],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    out.push({
      name: "classic-multi-window",
      kind: "auditWindows",
      hybrid: false,
      input: {
        trust: {
          publicKeyPem: rail.publicKeyPem,
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: start,
          windowEndMs: far,
        },
        issuerTrust: { publicKeyPem: keys.publicKeyPem },
        windows: [
          { receipts: [r0], checkpoints: [cp0], extract: railExtract(start, mid, "x402-w0", t0) },
          { receipts: [r1], checkpoints: [cp1], extract: railExtract(mid, far, "x402-w1", t1) },
        ],
      },
    });
  }

  {
    const decider = generateDecisionRecordKeys();
    const effect = generateEffectExtractKeys();
    const stranger = generateDecisionRecordKeys();
    const foreign = signDecisionRecord(decisionClaims({ nonce: "n-17".padEnd(16, "-") }), stranger.privateKeyPem, stranger.publicKeyPem);
    const pin = {
      publicKeyPem: effect.publicKeyPem,
      accountId: "decider-1",
      railId: "ig-dm",
      windowStartMs: NOW,
      windowEndMs: END,
    };
    const extract = signEffectExtract(
      { deciderId: "decider-1", channelId: "ig-dm", windowStartMs: NOW, windowEndMs: END, effects: [{ ref: "ref-1", effectHash: H, effectClass: "ig-dm-reply", timestampMs: MID }] },
      effect.privateKeyPem,
      effect.publicKeyPem,
    );
    out.push({
      name: "decision-issuer",
      kind: "audit",
      hybrid: false,
      input: markProfile({
        receipts: [foreign],
        checkpoints: [
          signCheckpoint(
            buildCheckpointClaims(1, [foreign], NOW, END, null, totalsFromDecisionRecords, decisionRecordHash),
            stranger.privateKeyPem,
            stranger.publicKeyPem,
          ),
        ],
        issuerTrust: { publicKeyPem: decider.publicKeyPem },
        extract,
        trust: pin,
      }),
    });
    const honest = signDecisionRecord(decisionClaims({ nonce: "n-18".padEnd(16, "-") }), decider.privateKeyPem, decider.publicKeyPem);
    const other = generateDecisionRecordKeys();
    const swapped: SignedDecisionRecord = { ...honest, publicKeyPem: other.publicKeyPem };
    out.push({
      name: "decision-carried-key",
      kind: "audit",
      hybrid: false,
      input: markProfile({
        receipts: [swapped],
        checkpoints: [
          signCheckpoint(
            buildCheckpointClaims(1, [honest], NOW, END, null, totalsFromDecisionRecords, decisionRecordHash),
            decider.privateKeyPem,
            decider.publicKeyPem,
          ),
        ],
        issuerTrust: { publicKeyPem: decider.publicKeyPem },
        extract,
        trust: pin,
      }),
    });

    const first = signDecisionRecord(
      decisionClaims({ nonce: "n-mix-a".padEnd(16, "-"), timestampMs: T0 + 1_000, ref: "ref-a" }),
      decider.privateKeyPem,
      decider.publicKeyPem,
    );
    const second = signDecisionRecord(
      decisionClaims({
        nonce: "n-mix-b".padEnd(16, "-"),
        timestampMs: T0 + 15_000,
        ref: "ref-b",
        prevRecordHash: decisionRecordHash(first),
      }),
      decider.privateKeyPem,
      decider.publicKeyPem,
    );
    const open = signCheckpoint(
      {
        ...buildCheckpointClaims(1, [first], T0, T0 + 10_000, null, totalsFromDecisionRecords, decisionRecordHash),
        timingAudience: "public",
        receiptCount: 0,
      },
      decider.privateKeyPem,
      decider.publicKeyPem,
    );
    const closed = signCheckpoint(
      {
        ...buildCheckpointClaims(2, [second], T0 + 10_000, T0 + 20_000, checkpointHash(open), totalsFromDecisionRecords, decisionRecordHash),
        timingAudience: "auditor",
        receiptCount: 0,
      },
      decider.privateKeyPem,
      decider.publicKeyPem,
    );
    const mixRows: EffectRow[] = [
      { ref: "ref-a", effectHash: H, effectClass: "ig-dm-reply", timestampMs: T0 + 1_000 },
      { ref: "ref-b", effectHash: H, effectClass: "ig-dm-reply", timestampMs: T0 + 15_000 },
    ];
    out.push({
      name: "decision-mixed-visibility",
      kind: "audit",
      hybrid: false,
      input: markProfile({
        receipts: [first, second],
        checkpoints: [open, closed],
        issuerTrust: { publicKeyPem: decider.publicKeyPem },
        extract: signEffectExtract(
          { deciderId: "decider-1", channelId: "ig-dm", windowStartMs: T0, windowEndMs: T0 + 20_000, effects: mixRows },
          effect.privateKeyPem,
          effect.publicKeyPem,
        ),
        trust: { ...pin, windowStartMs: T0, windowEndMs: T0 + 20_000 },
        verifierRole: "public",
      }),
    });
  }

  if (!requirePositiveRuntime()) {
    throw new Error("hybrid equality cases need ML-DSA");
  }

  {
    const signerPair = () => ({ ed: ed25519Pair(), pq: mlDsa87Pair() });
    const edOf = (pair: { ed: Keys; pq: Keys }) => pemSigner(pair.ed.privateKeyPem, pair.ed.publicKeyPem);
    const pqOf = (pair: { ed: Keys; pq: Keys }) => pemPqSigner(pair.pq.privateKeyPem, pair.pq.publicKeyPem);
    const pinOf = (pair: { ed: Keys; pq: Keys }) => ({ ed25519Spki: pair.ed.publicKeyPem, mlDsa87Spki: pair.pq.publicKeyPem });
    const decider = signerPair();
    const checkpointSigner = signerPair();
    const effect = signerPair();
    const config: HybridPolicyConfig = {
      mode: "hybrid",
      issuerId: "decider-1",
      receiptPairs: [pinOf(decider)],
      checkpointPairs: [pinOf(checkpointSigner)],
    };
    const hdClaims = (over: Partial<DecisionRecordClaims> = {}): DecisionRecordClaims => ({
      decider: "decider-1",
      subject: "subject-1",
      requestHash: HD,
      policyHash: HD,
      inputsHash: null,
      decision: "allow",
      reasonCode: "ok",
      ref: "ref-1",
      effectHash: HD,
      timestampMs: MID,
      nonce: "hd-allow".padEnd(16, "-"),
      prevRecordHash: null,
      effectClass: "ig-dm-reply",
      ...over,
    });
    const sealDecision = (recordClaims: DecisionRecordClaims) => {
      const receipt = signDecisionRecord(recordClaims, edOf(decider));
      const pqCose = signPqCoseSign1(hexToBytes(receipt.coseHex), pqOf(decider), CTY_DECISION_RECORD);
      return { hybrid: 1 as const, receipt, pqCoseHex: Buffer.from(pqCose).toString("hex") };
    };
    const allowClaims = hdClaims();
    const allow = sealDecision(allowClaims);
    const deny = sealDecision(
      hdClaims({
        decision: "deny",
        reasonCode: "over-limit",
        ref: "ref-2",
        effectHash: null,
        effectClass: null,
        timestampMs: MID + 1,
        nonce: "hd-deny".padEnd(16, "-"),
        prevRecordHash: classicOctetsHash(allow.receipt),
      }),
    );
    const classicRecords = [allow.receipt, deny.receipt];
    const checkpoint = signHybridCheckpoint(
      buildCheckpointClaims(1, classicRecords, NOW, END, null, totalsFromDecisionRecords, classicOctetsHash),
      edOf(checkpointSigner),
      pqOf(checkpointSigner),
    );
    const row: EffectRow = { ref: "ref-1", effectHash: HD, effectClass: "ig-dm-reply", timestampMs: MID };
    const extract = signHybridEffectExtract(
      { deciderId: "decider-1", channelId: "ig-dm", windowStartMs: NOW, windowEndMs: END, effects: [row] },
      effect.ed.privateKeyPem,
      effect.ed.publicKeyPem,
      pqOf(effect),
    );
    const trust = {
      publicKeyPem: effect.ed.publicKeyPem,
      accountId: "decider-1",
      railId: "ig-dm",
      windowStartMs: NOW,
      windowEndMs: END,
    };
    const effectConfig: HybridPolicyConfig = {
      mode: "hybrid",
      issuerId: "channel",
      receiptPairs: [pinOf(effect)],
      checkpointPairs: [pinOf(effect)],
    };
    out.push({
      name: "hybrid-decision-acceptance",
      kind: "auditHybrid",
      hybrid: true,
      input: markProfile({
        receipts: [allow, deny],
        checkpoints: [checkpoint],
        extract,
        trust,
      }),
      policy: config,
      records: { effectConfig },
    });
    const overPqHalf = createHash("sha256").update(Buffer.from(allow.pqCoseHex, "hex")).digest("hex");
    const denyBreak = sealDecision(
      hdClaims({
        decision: "deny",
        reasonCode: "over-limit",
        ref: "ref-2",
        effectHash: null,
        effectClass: null,
        timestampMs: MID + 1,
        nonce: "hd-deny".padEnd(16, "-"),
        prevRecordHash: overPqHalf,
      }),
    );
    out.push({
      name: "hybrid-decision-chain-break",
      kind: "auditHybrid",
      hybrid: true,
      input: markProfile({
        receipts: [allow, denyBreak],
        checkpoints: [checkpoint],
        extract,
        trust,
      }),
      policy: config,
      records: { effectConfig },
    });
  }

  {
    const issuer = { ed: ed25519Pair(), pq: mlDsa87Pair() };
    const classic = pemSigner(issuer.ed.privateKeyPem, issuer.ed.publicKeyPem);
    const pq = pemPqSigner(issuer.pq.privateKeyPem, issuer.pq.publicKeyPem);
    const policy: HybridPolicyConfig = {
      mode: "hybrid",
      issuerId: "windows-1",
      receiptPairs: [{ ed25519Spki: issuer.ed.publicKeyPem, mlDsa87Spki: issuer.pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: issuer.ed.publicKeyPem, mlDsa87Spki: issuer.pq.publicKeyPem }],
    };
    const span = 5_000;
    const cps: unknown[] = [];
    let prev: string | null = null;
    for (let i = 0; i < 3; i += 1) {
      const start = T0 + i * span;
      const signed = signHybridCheckpoint(buildCheckpointClaims(i + 1, [], start, start + span, prev), classic, pq);
      cps.push(signed);
      prev = checkpointHash(signed.checkpoint);
    }
    out.push({
      name: "hybrid-multi-window",
      kind: "auditWindowsHybrid",
      hybrid: true,
      input: {
        windows: [0, 1, 2].map((i) => ({
          receipts: [],
          checkpoints: [cps[i]],
          extract: {
            body: {
              accountId: "acct-1",
              railId: "mock-rail",
              windowStartMs: T0 + i * span,
              windowEndMs: T0 + (i + 1) * span,
              settlements: [],
            },
            signature: "00",
          },
        })),
      },
      policy,
      records: {},
    });
  }

  return out;
}

function revive(input: unknown): unknown {
  if (input === null || typeof input !== "object") return input;
  if (Array.isArray(input)) return input.map(revive);
  const rec = input as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rec)) {
    out[key] = key === "profile" && value === "DECISION_PROFILE" ? DECISION_PROFILE : revive(value);
  }
  return out;
}

function runCase(item: Recorded): unknown {
  const input = revive(item.input);
  if (item.kind === "audit") return audit(input as Parameters<typeof audit>[0]);
  if (item.kind === "auditWindows") return auditWindows(input as Parameters<typeof auditWindows>[0]);
  if (item.kind === "auditHybrid") {
    const stored = (item.records ?? {}) as { effectConfig?: HybridPolicyConfig };
    const built = stored.effectConfig === undefined ? undefined : createHybridPolicy(stored.effectConfig);
    if (built !== undefined && !built.ok) throw new Error(built.code);
    return auditHybrid(
      input as Parameters<typeof auditHybrid>[0],
      item.policy as HybridPolicyConfig,
      built === undefined ? {} : { effect: built.policy },
    );
  }
  return auditWindowsHybrid(
    input as Parameters<typeof auditWindowsHybrid>[0],
    item.policy as HybridPolicyConfig,
    (item.records ?? {}) as Parameters<typeof auditWindowsHybrid>[2],
  );
}

if (process.env.CEDULON_H5A_RECORD !== "1") {
  process.stderr.write("write the H5a equality fixtures only with CEDULON_H5A_RECORD=1\n");
  process.exit(1);
}

if (process.env.CEDULON_REQUIRE_PQ !== "1") {
  throw new Error("record with CEDULON_REQUIRE_PQ=1");
}

mkdirSync(fixtures, { recursive: true });
const recorded = cases();
const reports: Record<string, string> = {};
const inputs: Record<string, Omit<Recorded, "name">> = {};
for (const item of recorded) {
  const report = runCase(item);
  reports[item.name] = JSON.stringify(report);
  inputs[item.name] = {
    kind: item.kind,
    hybrid: item.hybrid,
    input: item.input,
    ...(item.policy !== undefined ? { policy: item.policy } : {}),
    ...(item.records !== undefined ? { records: item.records } : {}),
  };
  process.stdout.write(`${item.name}\n`);
}
writeFileSync(join(fixtures, "h5a-audit-equality-inputs.json"), `${JSON.stringify(inputs, null, 2)}\n`);
writeFileSync(join(fixtures, "h5a-audit-equality-reports.json"), `${JSON.stringify(reports, null, 2)}\n`);
process.stdout.write(`recorded ${recorded.length} cases\n`);
