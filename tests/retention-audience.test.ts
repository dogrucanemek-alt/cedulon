import { TEST_HASH } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows, type AuditReport } from "@cedulon/audit";
import {
  CHECKPOINT_CLAIM,
  buildCheckpointClaims,
  checkpointClaimRefusal,
  checkpointFromCbor,
  checkpointHash,
  checkpointToCbor,
  redactCheckpointTotals,
  signCheckpoint,
  verifyCheckpoint,
  verifyCheckpointIgnoringFurtherLabels,
  verifyCheckpointUnderPin,
  type CheckpointClaims,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  asMap,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  signCoseSign1,
  type CborVal,
} from "@cedulon/cose";
import {
  RECEIPT_CLAIM,
  generateReceiptKeys,
  receiptHash,
  signReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type SignedRailExtract } from "@cedulon/x402-adapter";

const END = 1_700_000_000_000;
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const ONE_BASELINE =
  '{"ok":true,"findings":[],"warnings":[{"code":"counterparty-unbound","id":"counterparty","severity":"warn","detail":"counterparty identity was not bound in the presented evidence: no manifest payload states a payee and no presented settlement row names a beneficiary"}],"guarantee":"unconditional","summary":"audit: balanced","counts":{"receipts":{"submitted":1,"attested":1,"covering":1,"inScope":1,"aborted":0,"settled":1,"matched":1,"deferred":0,"carried":0,"unmatched":0,"repeated":0,"unreconciled":0},"settlements":{"rows":1,"matched":1,"deferred":0,"unmatched":0,"repeated":0,"unreconciled":0}},"scope":{"accountId":"acct-1","railId":"mock-rail","windowStartMs":1700000000000,"windowEndMs":1700000000010}}';

const RUN_BASELINE =
  '{"ok":true,"guarantee":"unconditional","summary":"audit: balanced","windows":[{"ok":true,"findings":[],"warnings":[{"code":"counterparty-unbound","id":"counterparty","severity":"warn","detail":"counterparty identity was not bound in the presented evidence: no manifest payload states a payee and no presented settlement row names a beneficiary"}],"guarantee":"unconditional","summary":"audit: balanced","counts":{"receipts":{"submitted":1,"attested":1,"covering":1,"inScope":1,"aborted":0,"settled":1,"matched":1,"deferred":0,"carried":0,"unmatched":0,"repeated":0,"unreconciled":0},"settlements":{"rows":1,"matched":1,"deferred":0,"unmatched":0,"repeated":0,"unreconciled":0}},"scope":{"accountId":"acct-1","railId":"mock-rail","windowStartMs":1700000000000,"windowEndMs":1700003600000}},{"ok":true,"findings":[],"warnings":[{"code":"counterparty-unbound","id":"counterparty","severity":"warn","detail":"counterparty identity was not bound in the presented evidence: no manifest payload states a payee and no presented settlement row names a beneficiary"}],"guarantee":"unconditional","summary":"audit: balanced","counts":{"receipts":{"submitted":1,"attested":1,"covering":1,"inScope":1,"aborted":0,"settled":1,"matched":1,"deferred":0,"carried":0,"unmatched":0,"repeated":0,"unreconciled":0},"settlements":{"rows":1,"matched":1,"deferred":0,"unmatched":0,"repeated":0,"unreconciled":0}},"scope":{"accountId":"acct-1","railId":"mock-rail","windowStartMs":1700003600000,"windowEndMs":1700007200000}}],"findings":[],"warnings":[],"resolved":0}';

type Keys = { privateKeyPem: string; publicKeyPem: string };

function spendReceipt(
  keys: Keys,
  ref: string,
  nonce: string,
  timestampMs: number,
  prev: string | null,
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
      x402PaymentRef: ref,
      timestampMs,
      nonce: nonce.padEnd(16, "-"),
      prevReceiptHash: prev,
      outcome: "settled",
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function railExtract(
  rail: Keys,
  windowStartMs: number,
  windowEndMs: number,
  ref: string,
  timestampMs: number,
): SignedRailExtract {
  return signRailExtract(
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
}

function stated(base: CheckpointClaims, extra: Partial<CheckpointClaims>): CheckpointClaims {
  const claims: CheckpointClaims = { ...base };
  if (extra.retentionUntilMs !== undefined) claims.retentionUntilMs = extra.retentionUntilMs;
  if (extra.disputePeriodMs !== undefined) claims.disputePeriodMs = extra.disputePeriodMs;
  if (extra.countAudience !== undefined) claims.countAudience = extra.countAudience;
  return claims;
}

function oneWindow(extra?: Partial<CheckpointClaims>) {
  const keys = generateReceiptKeys();
  const rail = generateExtractKeys();
  const start = END;
  const end = END + 10;
  const receipt = spendReceipt(keys, "x402-n0", "n0", start, null);
  const claims = stated(buildCheckpointClaims(1, [receipt], start, end, null), extra ?? {});
  const checkpoint = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
  const input = {
    receipts: [receipt],
    checkpoints: [checkpoint],
    extract: railExtract(rail, start, end, "x402-n0", start),
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
    },
    issuerTrust: { publicKeyPem: keys.publicKeyPem },
  };
  return { keys, start, end, claims, checkpoint, input };
}

function twoWindows(mutate?: {
  first?: Partial<CheckpointClaims>;
  second?: Partial<CheckpointClaims>;
}) {
  const keys = generateReceiptKeys();
  const rail = generateExtractKeys();
  const start = END;
  const mid = END + 3_600_000;
  const far = mid + 3_600_000;
  const t0 = start + 1_800_000;
  const t1 = mid + 1_800_000;
  const r0 = spendReceipt(keys, "x402-w0", "w0", t0, null);
  const r1 = spendReceipt(keys, "x402-w1", "w1", t1, receiptHash(r0));
  const c0 = stated(buildCheckpointClaims(1, [r0], start, mid, null), mutate?.first ?? {});
  const cp0 = signCheckpoint(c0, keys.privateKeyPem, keys.publicKeyPem);
  const c1 = stated(buildCheckpointClaims(2, [r1], mid, far, checkpointHash(cp0)), mutate?.second ?? {});
  const cp1 = signCheckpoint(c1, keys.privateKeyPem, keys.publicKeyPem);
  return {
    keys,
    start,
    mid,
    far,
    cp0,
    cp1,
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
        { receipts: [r0], checkpoints: [cp0], extract: railExtract(rail, start, mid, "x402-w0", t0) },
        { receipts: [r1], checkpoints: [cp1], extract: railExtract(rail, mid, far, "x402-w1", t1) },
      ],
    },
  };
}

function finding(report: AuditReport, code: string) {
  return report.findings.find((item) => item.code === code);
}

function warning(report: AuditReport, code: string) {
  return report.warnings.find((item) => item.code === code);
}

function mapWith(bytes: Uint8Array, label: number, value: CborVal): Uint8Array {
  const map = asMap(decodeCbor(bytes));
  const kept = map.$map.filter(([key]) => key !== label);
  return encodeCbor(cborMap([...kept, [label, value]]));
}

describe("retention and audience, existing checkpoints", () => {
  it("a single audit without the new options is byte-for-byte the base report", () => {
    const { input } = oneWindow();
    assert.equal(JSON.stringify(audit(input)), ONE_BASELINE);
    assert.equal(
      JSON.stringify(audit({ ...input, disputePeriodMs: undefined, verifierRole: undefined, requireRetention: undefined, requireCountAudience: undefined })),
      ONE_BASELINE,
    );
    assert.equal(JSON.stringify(audit({ ...input, requireRetention: false, requireCountAudience: false })), ONE_BASELINE);
  });

  it("a run of windows without the new options is byte-for-byte the base report", () => {
    const { input } = twoWindows();
    assert.equal(JSON.stringify(auditWindows(input)), RUN_BASELINE);
    assert.equal(
      JSON.stringify(
        auditWindows({
          ...input,
          disputePeriodMs: undefined,
          verifierRole: undefined,
          requireRetention: undefined,
          requireCountAudience: undefined,
        }),
      ),
      RUN_BASELINE,
    );
  });
});

describe("retention and audience claims", () => {
  it("a checkpoint that carries the three claims verifies, and the signature covers them", () => {
    const end = END + 10;
    const { keys, checkpoint } = oneWindow({
      retentionUntilMs: end + 5_000,
      disputePeriodMs: 5_000,
      countAudience: "parties",
    });
    assert.equal(verifyCheckpoint(checkpoint), true);
    assert.equal(verifyCheckpoint(checkpoint, keys.publicKeyPem), true);
    assert.equal(verifyCheckpointUnderPin(checkpoint, keys.publicKeyPem), true);
    const payload = decodeCoseSign1(Buffer.from(checkpoint.coseHex, "hex")).payload;
    const decoded = checkpointFromCbor(payload);
    assert.equal(decoded.retentionUntilMs, end + 5_000);
    assert.equal(decoded.disputePeriodMs, 5_000);
    assert.equal(decoded.countAudience, "parties");
  });

  it("changing a signed claim breaks the signature, including under the pin", () => {
    const end = END + 10;
    const { keys, checkpoint } = oneWindow({
      retentionUntilMs: end + 5_000,
      disputePeriodMs: 5_000,
      countAudience: "parties",
    });
    const changed: CheckpointClaims[] = [
      { ...checkpoint.claims, retentionUntilMs: end + 5_001 },
      { ...checkpoint.claims, disputePeriodMs: 5_001 },
      { ...checkpoint.claims, countAudience: "auditor" },
    ];
    for (const claims of changed) {
      const presented = { ...checkpoint, claims };
      assert.equal(verifyCheckpoint(presented), false);
      assert.equal(verifyCheckpointUnderPin(presented, keys.publicKeyPem), false);
    }
    assert.equal(verifyCheckpoint(checkpoint), true);
  });

  it("an old verifier path ignores the new labels and still checks the structural ones", () => {
    const end = END + 10;
    const { checkpoint } = oneWindow({
      retentionUntilMs: end + 5_000,
      disputePeriodMs: 5_000,
      countAudience: "parties",
    });
    assert.equal(verifyCheckpointIgnoringFurtherLabels(checkpoint), true);
    const stripped: SignedCheckpoint = {
      ...checkpoint,
      claims: {
        epoch: checkpoint.claims.epoch,
        startMs: checkpoint.claims.startMs,
        endMs: checkpoint.claims.endMs,
        receiptCount: checkpoint.claims.receiptCount,
        chainHeadHash: checkpoint.claims.chainHeadHash,
        totals: checkpoint.claims.totals,
        prevCheckpointHash: checkpoint.claims.prevCheckpointHash,
      },
    };
    assert.equal(verifyCheckpoint(stripped), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(stripped), true);
    const mutated = { ...checkpoint, claims: { ...checkpoint.claims, countAudience: "public" as const } };
    assert.equal(verifyCheckpoint(mutated), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(mutated), true);
    const structural = { ...checkpoint, claims: { ...checkpoint.claims, receiptCount: checkpoint.claims.receiptCount + 1 } };
    assert.equal(verifyCheckpointIgnoringFurtherLabels(structural), false);
    assert.equal(verifyCheckpoint(structural), false);
  });

  it("a further signed label this verifier does not know is ignored", () => {
    const { keys, claims } = oneWindow();
    const payload = mapWith(checkpointToCbor(claims), -70199, "later-label");
    const cose = signCoseSign1(payload, keys.privateKeyPem, CTY_CHECKPOINT);
    const signed: SignedCheckpoint = {
      claims,
      publicKeyPem: keys.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyCheckpoint(signed), true);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(signed), true);
    assert.equal(checkpointFromCbor(payload).epoch, claims.epoch);
    assert.equal("retentionUntilMs" in checkpointFromCbor(payload), false);
  });

  it("FAZ-A checkpoint-02 accepts -70110 future-role and the new path refuses count-audience-invalid", () => {
    const { keys, claims } = oneWindow();
    const payload = mapWith(checkpointToCbor(claims), -70110, "future-role");
    assert.throws(
      () => checkpointFromCbor(payload),
      (err: unknown) => err instanceof Error && err.message === "count-audience-invalid",
    );
    const cose = signCoseSign1(payload, keys.privateKeyPem, CTY_CHECKPOINT);
    const signed: SignedCheckpoint = {
      claims,
      publicKeyPem: keys.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyCheckpoint(signed), false);
    assert.equal(verifyCheckpointUnderPin(signed, keys.publicKeyPem), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(signed), true);
  });

  it("refuses an audience outside the three roles, and refuses a bad period or retention integer", () => {
    const { claims, keys } = oneWindow();
    assert.equal(checkpointClaimRefusal({ ...claims, countAudience: "world" as "public" }), "count-audience-invalid");
    assert.equal(checkpointClaimRefusal({ ...claims, countAudience: null as unknown as "public" }), "count-audience-invalid");
    assert.throws(
      () => signCheckpoint({ ...claims, countAudience: "world" as "public" }, keys.privateKeyPem, keys.publicKeyPem),
      (err: unknown) => err instanceof Error && err.message === "count-audience-invalid",
    );
    assert.throws(
      () => checkpointFromCbor(mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.countAudience, "world")),
      (err: unknown) => err instanceof Error && err.message === "count-audience-invalid",
    );
    assert.equal(checkpointClaimRefusal({ ...claims, disputePeriodMs: -1 }), "dispute-period-invalid");
    assert.equal(checkpointClaimRefusal({ ...claims, disputePeriodMs: 1.5 }), "dispute-period-invalid");
    assert.throws(
      () => signCheckpoint({ ...claims, disputePeriodMs: -1 }, keys.privateKeyPem, keys.publicKeyPem),
      (err: unknown) => err instanceof Error && err.message === "dispute-period-invalid",
    );
    assert.equal(checkpointClaimRefusal({ ...claims, retentionUntilMs: 1.5 }), "retention-until-invalid");
    assert.equal(checkpointClaimRefusal({ ...claims, retentionUntilMs: Number.NaN }), "retention-until-invalid");
    const end = claims.endMs;
    assert.equal(checkpointClaimRefusal({ ...claims, retentionUntilMs: end - 1 }), null);
    assert.equal(verifyCheckpoint(signCheckpoint({ ...claims, retentionUntilMs: end - 1 }, keys.privateKeyPem, keys.publicKeyPem)), true);
  });

  it("encodes the optional labels in deterministic CBOR and omits them when absent", () => {
    const end = END + 10;
    const { claims } = oneWindow({
      retentionUntilMs: end + 5_000,
      disputePeriodMs: 0,
      countAudience: "auditor",
    });
    const first = checkpointToCbor(claims);
    const second = checkpointToCbor({ ...claims });
    assert.equal(Buffer.from(first).toString("hex"), Buffer.from(second).toString("hex"));
    const keys = asMap(decodeCbor(first)).$map.map(([key]) => key);
    assert.deepEqual(keys, [
      CHECKPOINT_CLAIM.epoch,
      CHECKPOINT_CLAIM.startMs,
      CHECKPOINT_CLAIM.endMs,
      CHECKPOINT_CLAIM.receiptCount,
      CHECKPOINT_CLAIM.chainHeadHash,
      CHECKPOINT_CLAIM.totals,
      CHECKPOINT_CLAIM.prevCheckpointHash,
      CHECKPOINT_CLAIM.retentionUntilMs,
      CHECKPOINT_CLAIM.disputePeriodMs,
      CHECKPOINT_CLAIM.countAudience,
    ]);
    assert.deepEqual(checkpointFromCbor(first), claims);
    const bare = buildCheckpointClaims(claims.epoch, [], claims.startMs, claims.endMs, null);
    bare.receiptCount = claims.receiptCount;
    bare.chainHeadHash = claims.chainHeadHash;
    bare.totals = claims.totals;
    const bareBytes = checkpointToCbor(bare);
    assert.notEqual(Buffer.from(bareBytes).toString("hex"), Buffer.from(first).toString("hex"));
    const decodedBare = checkpointFromCbor(bareBytes);
    assert.equal("retentionUntilMs" in decodedBare, false);
    assert.equal("disputePeriodMs" in decodedBare, false);
    assert.equal("countAudience" in decodedBare, false);
    assert.equal(CHECKPOINT_CLAIM.retentionUntilMs, -70108);
    assert.equal(CHECKPOINT_CLAIM.disputePeriodMs, -70109);
    assert.equal(CHECKPOINT_CLAIM.countAudience, -70110);
  });

  it("does not redact the new claims when totals are withheld", () => {
    const end = END + 10;
    const { keys, claims } = oneWindow({
      retentionUntilMs: end + 5_000,
      disputePeriodMs: 5_000,
      countAudience: "public",
    });
    const redacted = redactCheckpointTotals(claims);
    assert.equal(redacted.totals, null);
    assert.equal(redacted.retentionUntilMs, end + 5_000);
    assert.equal(redacted.disputePeriodMs, 5_000);
    assert.equal(redacted.countAudience, "public");
    const signed = signCheckpoint(redacted, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyCheckpoint(signed), true);
    assert.equal(checkpointFromCbor(decodeCoseSign1(Buffer.from(signed.coseHex, "hex")).payload).countAudience, "public");
    assert.equal(Object.keys(RECEIPT_CLAIM).length, 12);
  });
});

describe("audit retention and audience", () => {
  it("reports retention-before-window-end when retention is below endMs", () => {
    const end = END + 10;
    const { input, checkpoint } = oneWindow({ retentionUntilMs: end - 1 });
    const report = audit(input);
    assert.equal(report.ok, false);
    const hit = finding(report, "retention-before-window-end");
    assert.ok(hit);
    assert.equal(hit.severity, undefined);
    assert.equal(hit.id, `epoch-${checkpoint.claims.epoch}`);
    assert.equal(
      hit.detail,
      `checkpoint epoch ${checkpoint.claims.epoch} states retentionUntilMs ${end - 1}, which is before the window end ${end}`,
    );
    assert.equal(warning(report, "retention-before-window-end"), undefined);
    assert.equal(finding(report, "retention-short"), undefined);
  });

  it("reports retention-before-window-end and retention-short when a period is known and retention is below endMs", () => {
    const end = END + 10;
    const { input, checkpoint } = oneWindow({ retentionUntilMs: end - 1, disputePeriodMs: 0 });
    const report = audit(input);
    assert.equal(report.ok, false);
    assert.equal(
      finding(report, "retention-short")?.detail,
      `checkpoint epoch ${checkpoint.claims.epoch} states retentionUntilMs ${end - 1}, which is before endMs ${end} plus dispute period 0`,
    );
    assert.ok(finding(report, "retention-before-window-end"));
  });

  it("warns retention-unstated only when the caller requires it, and that warning makes the guarantee conditional", () => {
    const { input, checkpoint } = oneWindow();
    const quiet = audit(input);
    assert.equal(warning(quiet, "retention-unstated"), undefined);
    assert.equal(quiet.guarantee, "unconditional");
    const report = audit({ ...input, requireRetention: true });
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    const hit = warning(report, "retention-unstated");
    assert.ok(hit);
    assert.equal(hit.severity, "warn");
    assert.equal(hit.id, `epoch-${checkpoint.claims.epoch}`);
    assert.equal(
      hit.detail,
      `checkpoint epoch ${checkpoint.claims.epoch} does not state retentionUntilMs, so retention is unstated and the completeness guarantee is conditional`,
    );
    assert.equal(finding(report, "retention-unstated"), undefined);
    const statedEnough = oneWindow({ retentionUntilMs: END + 10 });
    const covered = audit({ ...statedEnough.input, requireRetention: true });
    assert.equal(warning(covered, "retention-unstated"), undefined);
    assert.equal(covered.ok, true);
    assert.equal(covered.guarantee, "unconditional");
  });

  it("warns count-audience-unstated only when the caller requires it", () => {
    const { input, checkpoint } = oneWindow();
    assert.equal(warning(audit(input), "count-audience-unstated"), undefined);
    const report = audit({ ...input, requireCountAudience: true });
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    const hit = warning(report, "count-audience-unstated");
    assert.ok(hit);
    assert.equal(hit.id, `epoch-${checkpoint.claims.epoch}`);
    assert.equal(
      hit.detail,
      `checkpoint epoch ${checkpoint.claims.epoch} does not state countAudience, so who may see the count is unstated and the completeness guarantee is conditional`,
    );
    const statedAudience = oneWindow({ countAudience: "public" });
    assert.equal(warning(audit({ ...statedAudience.input, requireCountAudience: true }), "count-audience-unstated"), undefined);
  });

  it("treats equal to endMs, equal to endMs plus the period, and one millisecond short as three different results", () => {
    const end = END + 10;
    const period = 5_000;
    const atEnd = audit(oneWindow({ retentionUntilMs: end }).input);
    assert.equal(finding(atEnd, "retention-before-window-end"), undefined);
    assert.equal(finding(atEnd, "retention-short"), undefined);

    const dayLater = audit(oneWindow({ retentionUntilMs: end + 86_400_000 }).input);
    assert.equal(finding(dayLater, "retention-short"), undefined);

    const atPeriod = audit({
      ...oneWindow({ retentionUntilMs: end + period, disputePeriodMs: period }).input,
    });
    assert.equal(finding(atPeriod, "retention-short"), undefined);
    assert.equal(finding(atPeriod, "retention-before-window-end"), undefined);

    const callerOnly = oneWindow({ retentionUntilMs: end + period });
    const callerExact = audit({ ...callerOnly.input, disputePeriodMs: period });
    assert.equal(finding(callerExact, "retention-short"), undefined);

    const shortByOne = oneWindow({ retentionUntilMs: end + period - 1, disputePeriodMs: period });
    const short = audit(shortByOne.input);
    assert.equal(short.ok, false);
    assert.equal(finding(short, "retention-before-window-end"), undefined);
    assert.equal(
      finding(short, "retention-short")?.detail,
      `checkpoint epoch 1 states retentionUntilMs ${end + period - 1}, which is before endMs ${end} plus dispute period ${period}`,
    );
    const callerShort = audit({
      ...oneWindow({ retentionUntilMs: end + period - 1 }).input,
      disputePeriodMs: period,
    });
    assert.ok(finding(callerShort, "retention-short"));
    assert.equal(callerShort.guarantee, "unconditional");
  });

  it("uses the greater of the caller period and the issuer period, and ignores a caller period that is not a known one", () => {
    const end = END + 10;
    const issuerSmall = oneWindow({
      retentionUntilMs: end + 1_000,
      disputePeriodMs: 1_000,
    });
    const raised = audit({ ...issuerSmall.input, disputePeriodMs: 5_000 });
    assert.equal(raised.ok, false);
    assert.equal(
      finding(raised, "retention-short")?.detail,
      `checkpoint epoch 1 states retentionUntilMs ${end + 1_000}, which is before endMs ${end} plus dispute period 5000`,
    );
    const meetsMax = audit({
      ...oneWindow({ retentionUntilMs: end + 5_000, disputePeriodMs: 1_000 }).input,
      disputePeriodMs: 5_000,
    });
    assert.equal(finding(meetsMax, "retention-short"), undefined);

    const issuerLarger = audit({
      ...oneWindow({ retentionUntilMs: end + 5_000, disputePeriodMs: 8_000 }).input,
      disputePeriodMs: 5_000,
    });
    assert.equal(
      finding(issuerLarger, "retention-short")?.detail,
      `checkpoint epoch 1 states retentionUntilMs ${end + 5_000}, which is before endMs ${end} plus dispute period 8000`,
    );

    const ignoredCaller = audit({
      ...oneWindow({ retentionUntilMs: end + 999, disputePeriodMs: 1_000 }).input,
      disputePeriodMs: -1,
    });
    assert.equal(
      finding(ignoredCaller, "retention-short")?.detail,
      `checkpoint epoch 1 states retentionUntilMs ${end + 999}, which is before endMs ${end} plus dispute period 1000`,
    );
  });

  it("warns count-audience-exceeded when the verifier role is outside the stated audience", () => {
    const cases: Array<{ audience: "public" | "parties" | "auditor"; role: "public" | "parties" | "auditor"; exceeded: boolean }> = [
      { audience: "public", role: "public", exceeded: false },
      { audience: "public", role: "parties", exceeded: false },
      { audience: "public", role: "auditor", exceeded: false },
      { audience: "parties", role: "public", exceeded: true },
      { audience: "parties", role: "parties", exceeded: false },
      { audience: "parties", role: "auditor", exceeded: false },
      { audience: "auditor", role: "public", exceeded: true },
      { audience: "auditor", role: "parties", exceeded: true },
      { audience: "auditor", role: "auditor", exceeded: false },
    ];
    for (const item of cases) {
      const { input, checkpoint } = oneWindow({ countAudience: item.audience });
      const report = audit({ ...input, verifierRole: item.role });
      const hit = warning(report, "count-audience-exceeded");
      assert.equal(hit !== undefined, item.exceeded, `${item.role} reading ${item.audience}`);
      assert.equal(report.ok, true);
      if (item.exceeded) {
        assert.equal(report.guarantee, "conditional");
        assert.equal(finding(report, "count-audience-exceeded"), undefined);
        assert.equal(
          hit?.detail,
          `checkpoint epoch ${checkpoint.claims.epoch} states countAudience ${item.audience}, and verifier role ${item.role} is outside that audience`,
        );
      } else {
        assert.equal(report.guarantee, "unconditional");
      }
    }
    const unstatedRole = oneWindow({ countAudience: "auditor" });
    assert.equal(warning(audit(unstatedRole.input), "count-audience-exceeded"), undefined);
  });

  it("names each checkpoint in one audit", () => {
    const keys = generateReceiptKeys();
    const rail = generateExtractKeys();
    const start = END;
    const mid = END + 10;
    const end = mid + 10;
    const first = spendReceipt(keys, "x402-n0", "n0", start, null);
    const second = spendReceipt(keys, "x402-n1", "n1", mid, receiptHash(first));
    const cp0 = signCheckpoint(buildCheckpointClaims(1, [first], start, mid, null), keys.privateKeyPem, keys.publicKeyPem);
    const cp1 = signCheckpoint(
      buildCheckpointClaims(2, [second], mid, end, checkpointHash(cp0)),
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    const report = audit({
      receipts: [first, second],
      checkpoints: [cp0, cp1],
      extract: signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: start,
          windowEndMs: end,
          settlements: [
            { ref: "x402-n0", amount: "1", currency: "USD", timestampMs: start },
            { ref: "x402-n1", amount: "1", currency: "USD", timestampMs: mid },
          ],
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
      requireRetention: true,
      requireCountAudience: true,
    });
    const retention = report.warnings.filter((item) => item.code === "retention-unstated");
    const audience = report.warnings.filter((item) => item.code === "count-audience-unstated");
    assert.deepEqual(retention.map((item) => item.id), ["epoch-1", "epoch-2"]);
    assert.deepEqual(audience.map((item) => item.id), ["epoch-1", "epoch-2"]);
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
  });
});

describe("runWindows retention and audience", () => {
  it("applies the absence warnings to every checkpoint in the run", () => {
    const { input } = twoWindows();
    const report = auditWindows({ ...input, requireRetention: true, requireCountAudience: true });
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    for (const window of report.windows) {
      assert.equal(window.warnings.filter((item) => item.code === "retention-unstated").length, 1);
      assert.equal(window.warnings.filter((item) => item.code === "count-audience-unstated").length, 1);
      assert.equal(window.ok, true);
      assert.equal(window.guarantee, "conditional");
    }
  });

  it("puts retention-short on the checkpoint that is one millisecond short, and not on the other", () => {
    const period = 5_000;
    const mid = END + 3_600_000;
    const far = mid + 3_600_000;
    const { input } = twoWindows({
      first: { retentionUntilMs: mid + period, disputePeriodMs: period },
      second: { retentionUntilMs: far + period - 1, disputePeriodMs: period },
    });
    const report = auditWindows(input);
    assert.equal(report.ok, false);
    assert.equal(report.windows[0]?.ok, true);
    assert.equal(report.windows[0]?.findings.some((item) => item.code === "retention-short"), false);
    assert.equal(report.windows[1]?.ok, false);
    assert.equal(report.windows[1]?.findings.some((item) => item.code === "retention-short"), true);
    assert.equal(report.windows[1]?.findings.some((item) => item.code === "retention-before-window-end"), false);
  });

  it("records count-audience-exceeded on the window whose audience excludes the role", () => {
    const { input } = twoWindows({
      first: { countAudience: "parties" },
      second: { countAudience: "public" },
    });
    const report = auditWindows({ ...input, verifierRole: "public" });
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    assert.equal(report.windows[0]?.warnings.some((item) => item.code === "count-audience-exceeded"), true);
    assert.equal(report.windows[1]?.warnings.some((item) => item.code === "count-audience-exceeded"), false);
  });
});

describe("retention and audience documentation", () => {
  it("the checkpoint readme and the checkpoint-03 note state the rules", () => {
    const readme = readFileSync(join(root, "packages", "checkpoint", "README.md"), "utf8");
    const note = readFileSync(join(root, "spec", "notes", "retention-audience.md"), "utf8");
    for (const code of [
      "retention-before-window-end",
      "retention-unstated",
      "retention-short",
      "count-audience-unstated",
      "count-audience-exceeded",
      "count-audience-invalid",
    ]) {
      assert.equal(readme.includes(code), true, code);
      assert.equal(note.includes(code), true, code);
    }
    assert.equal(readme.includes("not redactable"), true);
    assert.equal(readme.includes("requireRetention"), true);
    assert.equal(readme.includes("requireCountAudience"), true);
    assert.equal(note.includes("Spend receipts keep their twelve labels. This note adds nothing to a receipt."), true);
    assert.equal(note.includes("A retentionUntilMs below endMs MUST be reported as `retention-before-window-end`."), true);
    assert.equal(note.includes("retentionUntilMs < endMs + max(caller disputePeriodMs, issuer disputePeriodMs)"), true);
    assert.equal(note.includes("The check MUST run only when at least one of those periods is known."), true);
    assert.equal(note.includes("There is no default dispute period."), true);
    assert.equal(note.includes("An absent retentionUntilMs MUST be reported as `retention-unstated` when the caller sets `requireRetention`."), true);
    assert.equal(note.includes("That warning MUST leave the guarantee conditional."), true);
    assert.equal(note.includes("An absent countAudience MUST be reported as `count-audience-unstated` when the caller sets `requireCountAudience`."), true);
    assert.equal(note.includes("A verifier role outside the stated audience MUST be reported as `count-audience-exceeded`."), true);
    assert.equal(note.includes("The audience order is public, then parties, then auditor."), true);
    assert.equal(note.includes("An auditor MAY read a parties count."), true);
    assert.equal(note.includes("Only a public count is open to every role."), true);
    assert.equal(note.includes("Any other countAudience MUST be refused as `count-audience-invalid`."), true);
    assert.equal(note.includes("These claims MUST be covered by the issuer signature and MUST NOT be redactable."), true);
    assert.equal(note.includes("A further signed label MUST be ignored."), true);
    assert.equal(note.includes("A caller that sets none of the new options MUST receive the same report as before."), true);
    assert.equal(note.includes("A consecutive-window run MUST apply these rules to every checkpoint."), true);
    assert.equal(note.includes("Absent claims MUST be omitted, not encoded as null."), true);
    assert.equal(note.includes("This note is not a posted draft."), true);
  });
});
