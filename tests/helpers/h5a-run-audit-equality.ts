/**
 * Runs one recorded H5a equality input through the public audit functions
 * other than classic `auditWindows`. That call is made in a child process so
 * the v0.23.0 inventory of `tests/*.test.ts` stays the list those tests count.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { DECISION_PROFILE, audit, auditHybrid, auditWindowsHybrid } from "@cedulon/audit";
import { createHybridPolicy, type HybridPolicyConfig } from "@cedulon/cose";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "fixtures");

export type H5aEqualityInput = {
  kind: "audit" | "auditHybrid" | "auditWindows" | "auditWindowsHybrid";
  hybrid: boolean;
  input: unknown;
  policy?: HybridPolicyConfig;
  records?: { effectConfig?: HybridPolicyConfig };
};

export const h5aEqualityInputs = JSON.parse(readFileSync(join(fixtures, "h5a-audit-equality-inputs.json"), "utf8")) as Record<
  string,
  H5aEqualityInput
>;

export const h5aEqualityReports = JSON.parse(readFileSync(join(fixtures, "h5a-audit-equality-reports.json"), "utf8")) as Record<
  string,
  string
>;

export function reviveH5aEqualityInput(input: unknown): unknown {
  if (input === null || typeof input !== "object") return input;
  if (Array.isArray(input)) return input.map(reviveH5aEqualityInput);
  const rec = input as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(rec)) {
    out[key] = key === "profile" && value === "DECISION_PROFILE" ? DECISION_PROFILE : reviveH5aEqualityInput(value);
  }
  return out;
}

export function runH5aEqualityCase(name: string): unknown {
  const item = h5aEqualityInputs[name];
  assert.ok(item, name);
  const input = reviveH5aEqualityInput(item.input);
  if (item.kind === "audit") return audit(input as Parameters<typeof audit>[0]);
  if (item.kind === "auditWindows") {
    throw new Error(`${name}: classic auditWindows runs in the child process`);
  }
  if (item.kind === "auditHybrid") {
    const built = item.records?.effectConfig === undefined ? undefined : createHybridPolicy(item.records.effectConfig);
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
    {},
  );
}
