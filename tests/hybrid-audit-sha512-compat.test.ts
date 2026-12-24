/**
 * Compatibility of the public hybrid audit with the two option names
 * `identity` and `anchorIssuer`, and of the package root with a consumer
 * that does not set the internal condition. Empty evidence under those
 * names is `input` / `hybrid-evidence-empty`. Inputs without those names
 * still give the stored equality reports. `auditWindowsHybrid` still
 * refuses both names.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { audit, auditHybrid, auditWindowsHybrid, DECISION_PROFILE, type AuditReport } from "@cedulon/audit";
import { type HybridPolicyConfig } from "@cedulon/cose";
import { h5aEqualityInputs, h5aEqualityReports, runH5aEqualityCase } from "./helpers/h5a-run-audit-equality.ts";
import { makePair, pinOf, sha512Fixture } from "./helpers/hybrid-audit-sha512.ts";
import { issuerTrustReads } from "./helpers/issuer-trust-reads.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const REFUSAL = {
  code: "presented-object-malformed",
  id: "records",
  detail: "hybrid-policy-invalid",
};

const EMPTY = {
  code: "presented-object-malformed",
  id: "input",
  detail: "hybrid-evidence-empty",
};

function hybridPolicy(): HybridPolicyConfig {
  const pair = makePair();
  return {
    mode: "hybrid",
    issuerId: "compat-sha512",
    receiptPairs: [pinOf(pair)],
    checkpointPairs: [pinOf(pair)],
  };
}

function findingOf(report: AuditReport): { code: string; id: string; detail: string } {
  const finding = report.findings[0];
  assert.ok(finding);
  return { code: finding.code, id: finding.id, detail: finding.detail };
}

describe("public auditHybrid with identity and anchorIssuer", () => {
  it("empty evidence with identity sha512 is input / hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditHybrid(
      { receipts: [], checkpoints: [] } as never,
      hybridPolicy(),
      { identity: "sha512" } as never,
    );
    assert.deepEqual(findingOf(report), EMPTY);
  });

  it("empty evidence with anchorIssuer is input / hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditHybrid(
      { receipts: [], checkpoints: [] } as never,
      hybridPolicy(),
      { anchorIssuer: { publicKeyPem: "pem" } } as never,
    );
    assert.deepEqual(findingOf(report), EMPTY);
  });

  it("empty evidence with identity and anchorIssuer is input / hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditHybrid(
      { receipts: [], checkpoints: [] } as never,
      hybridPolicy(),
      { identity: "sha512", anchorIssuer: { publicKeyPem: "pem" } } as never,
    );
    assert.deepEqual(findingOf(report), EMPTY);
  });

  // The fixture's record is attested on a SHA-512 run and has no effect row. The
  // same input under today's options gives two `pq-suite-mismatch` findings.
  function assertSha512Run(report: AuditReport): void {
    assert.deepEqual(report.findings, [
      {
        code: "decision-without-effect",
        id: "n-sha512--------",
        detail: "decision nonce=n-sha512-------- ref=ref-1 has no effect row on the extract",
      },
    ]);
    assert.equal(report.counts.receipts.attested, 1);
    assert.equal(Object.hasOwn(report, "anchorCoverage"), false);
  }

  it("the same evidence without the option is today's run and attests nothing", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const report = auditHybrid({ ...f.input(), profile: DECISION_PROFILE } as never, f.config, {});
    assert.deepEqual(report.findings, [
      { code: "pq-suite-mismatch", id: "receipts[0]", detail: "pair-value" },
      { code: "pq-suite-mismatch", id: "checkpoints[0]", detail: "pair-value" },
    ]);
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(Object.hasOwn(report, "anchorCoverage"), false);
  });

  it("identity sha512 with evidence that reaches the option check is accepted as that option", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), profile: DECISION_PROFILE };
    const report = auditHybrid(input as never, f.config, { identity: "sha512" } as never);
    assertSha512Run(report);
  });

  it("anchorIssuer with evidence that reaches the option check is records.anchorIssuer", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), profile: DECISION_PROFILE };
    const report = auditHybrid(input as never, f.config, { anchorIssuer: { publicKeyPem: f.receipt.edPem } } as never);
    assert.deepEqual(findingOf(report), {
      code: "presented-object-malformed",
      id: "records.anchorIssuer",
      detail: "hybrid-policy-invalid",
    });
  });

  it("identity and anchorIssuer with evidence that reaches the option check are accepted as those options", async () => {
    if (!requirePositiveRuntime()) return;
    const f = await sha512Fixture();
    const input = { ...f.input(), profile: DECISION_PROFILE };
    const report = auditHybrid(
      input as never,
      f.config,
      { identity: "sha512", anchorIssuer: { publicKeyPem: f.receipt.edPem } } as never,
    );
    assertSha512Run(report);
  });

  it("auditWindowsHybrid refuses identity as records / hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditWindowsHybrid(
      { windows: [] } as never,
      hybridPolicy(),
      { identity: "sha512" } as never,
    );
    assert.equal(report.findings[0]?.code, REFUSAL.code);
    assert.equal(report.findings[0]?.id, REFUSAL.id);
    assert.equal(report.findings[0]?.detail, REFUSAL.detail);
  });

  it("auditWindowsHybrid refuses anchorIssuer as records / hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditWindowsHybrid(
      { windows: [] } as never,
      hybridPolicy(),
      { anchorIssuer: { publicKeyPem: "pem" } } as never,
    );
    assert.equal(report.findings[0]?.id, REFUSAL.id);
    assert.equal(report.findings[0]?.detail, REFUSAL.detail);
  });

  it("auditWindowsHybrid refuses identity and anchorIssuer together as records / hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const report = auditWindowsHybrid(
      { windows: [] } as never,
      hybridPolicy(),
      { identity: "sha512", anchorIssuer: { publicKeyPem: "pem" } } as never,
    );
    assert.equal(report.findings[0]?.code, REFUSAL.code);
    assert.equal(report.findings[0]?.id, REFUSAL.id);
    assert.equal(report.findings[0]?.detail, REFUSAL.detail);
  });
});

describe("inputs without identity and anchorIssuer keep the stored equality reports", () => {
  it("hybrid-decision-acceptance matches the stored report", () => {
    const item = h5aEqualityInputs["hybrid-decision-acceptance"];
    assert.ok(item);
    if (item.hybrid && !requirePositiveRuntime()) return;
    const live = JSON.stringify(runH5aEqualityCase("hybrid-decision-acceptance"));
    assert.equal(live, h5aEqualityReports["hybrid-decision-acceptance"]);
  });

  it("hybrid-decision-chain-break matches the stored report", () => {
    const item = h5aEqualityInputs["hybrid-decision-chain-break"];
    assert.ok(item);
    if (item.hybrid && !requirePositiveRuntime()) return;
    const live = JSON.stringify(runH5aEqualityCase("hybrid-decision-chain-break"));
    assert.equal(live, h5aEqualityReports["hybrid-decision-chain-break"]);
  });
});

describe("audit reads issuerTrust where it did before the SHA-512 core", () => {
  // Recorded from the revision before that core. The getter changes its answer
  // at every read in turn, so a read added, dropped or moved gives another report.
  const recorded = JSON.parse(
    readFileSync(join(root, "tests", "fixtures", "issuer-trust-reads.json"), "utf8"),
  ) as Record<string, { order: string; answers: string }>;

  it("covers every stored audit input with an issuer pin", () => {
    const names = Object.entries(h5aEqualityInputs)
      .filter(([, item]) => item.kind === "audit" && Boolean((item.input as { issuerTrust?: unknown }).issuerTrust))
      .map(([name]) => name);
    assert.deepEqual(Object.keys(recorded), names);
  });

  for (const [name, expected] of Object.entries(recorded)) {
    it(`${name}: same reads in the same order, same answers`, () => {
      assert.deepEqual(issuerTrustReads(audit, h5aEqualityInputs[name]!.input), expected);
    });
  }
});

describe("the packed audit package: the root and the internal entry", () => {
  it("a consumer without the internal condition still loads @cedulon/audit", () => {
    const result = spawnSync(process.execPath, ["--input-type=module", "-e", "await import('@cedulon/audit');"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stderr);
  });

  it("without the internal condition the hybrid-audit-sha512 entry is not reachable", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/audit/hybrid-audit-sha512');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, result.stderr);
  });

  it("the package root does not export the SHA-512 audit names", async () => {
    const audit = await import("@cedulon/audit");
    for (const name of [
      "HybridSha512AuditInput",
      "prepareHybridSha512Input",
      "HybridSha512RecordOptions",
      "auditHybridSha512",
      "sha512AuditIdentity",
      "sha512CoreInput",
    ]) {
      assert.equal(name in audit, false, name);
    }
  });
});

void isDeepStrictEqual;
