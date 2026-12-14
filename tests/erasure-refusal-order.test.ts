/**
 * When two bounds are crossed, the first refusal stays the one round 7 measured.
 * One row of the upgrading table is one subject.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_RECEIPTS,
  HYBRID_AUDIT_HEX_BUDGET,
  audit,
  auditWindows,
} from "@cedulon/audit";
import { createHybridPolicy, type HybridPolicyConfig } from "@cedulon/cose";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const RECEIPT_BOUND = AUDIT_MAX_RECEIPTS + 1;
const RECORD_BOUND = AUDIT_MAX_CHECKPOINTS + 1;

function tooLarge(axis: string) {
  return (err: unknown) => {
    assert.ok(err instanceof Error);
    assert.equal((err as { code?: string }).code, "audit-too-large");
    assert.match(err.message, new RegExp(`^audit-too-large: ${axis} `));
    return true;
  };
}

function receipts(count: number): unknown[] {
  return Array.from({ length: count }, () => ({ coseHex: "aa", claims: {} }));
}

function records(count: number, coseHex = "bb"): unknown[] {
  return Array.from({ length: count }, () => ({ coseHex }));
}

describe("refusal order", () => {
  it("audit refuses 4097 receipts before 257 erasure records", () => {
    assert.throws(
      () =>
        audit({
          receipts: receipts(RECEIPT_BOUND),
          checkpoints: [],
          erasureRecords: records(RECORD_BOUND),
        } as never),
      tooLarge("receipts"),
    );
  });

  it("audit refuses 257 erasure records before 257 extract anchors", () => {
    assert.throws(
      () =>
        audit({
          receipts: [],
          checkpoints: [],
          extractAnchors: records(RECORD_BOUND),
          erasureRecords: records(RECORD_BOUND),
        } as never),
      tooLarge("erasureRecords"),
    );
  });

  it("auditWindows refuses 257 erasure records before 4097 receipts", () => {
    assert.throws(
      () =>
        auditWindows({
          windows: [{ receipts: receipts(RECEIPT_BOUND), checkpoints: [], extract: {} }],
          erasureRecords: records(RECORD_BOUND),
        } as never),
      tooLarge("erasureRecords"),
    );
  });

  it("auditWindows refuses 257 extract anchors before 257 erasure records", () => {
    assert.throws(
      () =>
        auditWindows({
          windows: [],
          extractAnchors: records(RECORD_BOUND),
          erasureRecords: records(RECORD_BOUND),
        } as never),
      tooLarge("extractAnchors"),
    );
  });

  it("hybrid refuses 4097 receipts before 257 erasure records", () => {
    const policy = hybridPolicy();
    if (policy === undefined) return;
    assert.throws(
      () =>
        audit(
          {
            receipts: receipts(RECEIPT_BOUND),
            checkpoints: [],
            erasureRecords: records(RECORD_BOUND),
          } as never,
          policy,
        ),
      tooLarge("receipts"),
    );
  });

  it("hybrid refuses an own erasurePolicy before the size check", () => {
    const policy = hybridPolicy();
    if (policy === undefined) return;
    const report = audit(
      {
        receipts: receipts(RECEIPT_BOUND),
        checkpoints: [],
        erasurePolicy: undefined,
      } as never,
      policy,
    );
    assert.equal(report.findings[0]?.detail, "erasure-policy-not-input");
  });

  it("hybrid refuses the erasure record bound before the hex budget", () => {
    const policy = hybridPolicy();
    if (policy === undefined) return;
    const piece = "ab".repeat(Math.floor(HYBRID_AUDIT_HEX_BUDGET / AUDIT_MAX_CHECKPOINTS) + 1);
    assert.throws(
      () =>
        audit(
          {
            receipts: [{ coseHex: "aa", claims: {} }],
            checkpoints: [],
            erasureRecords: records(RECORD_BOUND, piece),
          } as never,
          policy,
        ),
      tooLarge("erasureRecords"),
    );
  });
});

function hybridPolicy(): HybridPolicyConfig | undefined {
  if (!requirePositiveRuntime()) return undefined;
  const issuer = ed25519Pair();
  const pq = mlDsa87Pair();
  const config: HybridPolicyConfig = {
    mode: "hybrid",
    issuerId: "erasure-refusal",
    receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
  };
  const created = createHybridPolicy(config);
  if (!created.ok) throw new Error(created.code);
  return config;
}
