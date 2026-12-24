/**
 * Type cases of the public `auditHybrid` for SHA-512 decision records. This
 * file is compiled, never run: `tsc --noEmit` checks it with the rest of the
 * tree, and tests/hybrid-audit-sha512-public.test.ts compiles it again without
 * the `@ts-expect-error` lines to name each error. Every case is one line.
 */
import {
  auditHybrid,
  auditWindowsHybrid,
  DECISION_PROFILE,
  type AuditReport,
  type HybridRecordOptions,
  type HybridRecordsAuditInput,
  type HybridSha512AuditInput,
  type HybridSha512RecordOptions,
  type HybridWindowsInput,
} from "@cedulon/audit";
import type { HybridCheckpoint } from "@cedulon/checkpoint";
import type { HybridDecisionRecord, SignedDecisionRecord } from "@cedulon/core";
import type { HybridPolicyConfig } from "@cedulon/cose";

declare const record: HybridDecisionRecord;
declare const classic: SignedDecisionRecord;
declare const checkpoint: HybridCheckpoint;
declare const policy: HybridPolicyConfig;
declare const shaInput: HybridSha512AuditInput;
declare const shaRecords: HybridSha512RecordOptions;
declare const todayInput: HybridRecordsAuditInput;
declare const todayRecords: HybridRecordOptions;
declare const unionInput: HybridRecordsAuditInput | HybridSha512AuditInput;
declare const windows: HybridWindowsInput;
declare const report: AuditReport;

type TodayParams = [input: HybridRecordsAuditInput, policy: HybridPolicyConfig, records: HybridRecordOptions];
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

// The input the design names for this part, as a literal and in the call.
export const acceptedInput: HybridSha512AuditInput = {
  receipts: [record],
  checkpoints: [checkpoint],
  profile: DECISION_PROFILE,
  prevRecordHash: "a".repeat(128),
  anchorRecords: [classic],
  anchorCheckpoint: checkpoint,
};
export const acceptedCall = auditHybrid(acceptedInput, policy, { identity: "sha512", anchorIssuer: { publicKeyPem: "pem" } });
export const shaLiteral = auditHybrid({ receipts: [record], checkpoints: [checkpoint], profile: DECISION_PROFILE }, policy, { identity: "sha512" });
export const shaVariable = auditHybrid(shaInput, policy, shaRecords);
export const shaVariableEmpty = auditHybrid(shaInput, policy, {});
export const windowsShaVariable = auditWindowsHybrid(windows, policy, shaRecords);
export const todayCall = auditHybrid(todayInput, policy, todayRecords);
export const coverage: AuditReport = { ...report, anchorCoverage: "passed" };

// `Parameters` sees the last signature, which is today's.
export const paramsEqual: Equal<Parameters<typeof auditHybrid>, TodayParams> = true;
export function wrapped(...args: Parameters<typeof auditHybrid>): AuditReport {
  return auditHybrid(...args);
}
export const wrappedToday = wrapped(todayInput, policy, todayRecords);
export const wrappedUnion = wrapped(unionInput, policy, todayRecords);
export const wrappedShaVariable = wrapped(shaInput, policy, shaRecords);
export const unionShaVariable = auditHybrid(unionInput, policy, shaRecords);

// @ts-expect-error a literal with `identity` is not today's options
export const wrappedShaLiteral = wrapped(shaInput, policy, { identity: "sha512" });
// @ts-expect-error a union input takes no literal with `identity`
export const unionShaLiteral = auditHybrid(unionInput, policy, { identity: "sha512" });
// @ts-expect-error the windows options have no `identity`
export const windowsIdentityLiteral = auditWindowsHybrid(windows, policy, { identity: "sha512" });
// @ts-expect-error today's input has no `prevRecordHash`
export const todayPrev: HybridRecordsAuditInput = { receipts: [], checkpoints: [], prevRecordHash: null };
// @ts-expect-error `prevRecordHash` is a string or null
export const numericPrev: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint], profile: DECISION_PROFILE, prevRecordHash: 1 };
// @ts-expect-error `anchorRecords` are classic records
export const hybridAnchor: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint], profile: DECISION_PROFILE, anchorRecords: [record] };
// @ts-expect-error the only value of `identity` is "sha512"
export const wrongIdentity: HybridSha512RecordOptions = { identity: "SHA512" };
// @ts-expect-error a SHA-512 input has a profile
export const missingProfile: HybridSha512AuditInput = { receipts: [record], checkpoints: [checkpoint] };
