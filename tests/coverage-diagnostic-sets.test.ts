import { TEST_HASH } from "./hash-fixtures.ts";
import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit } from "@cedulon/audit";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
} from "@cedulon/checkpoint";
import { generateReceiptKeys, receiptHash, signReceipt, signReceiptUnchecked } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const P_START = 1_700_000_000_000;
const H = 3_600_000;
const N_START = P_START + H;
const N_END = N_START + H;

function claims(ref: string, ts: number, nonce: string, prev: string | null) {
  return {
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
  };
}

function stream() {
  const issuer = generateReceiptKeys();
  const rail = generateExtractKeys();
  const r0 = signReceipt(
    claims("w-prev", P_START + 600_000, "a-prev", null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const cpPrev = signCheckpoint(
    buildCheckpointClaims(1, [r0], P_START, N_START, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const r1 = signReceipt(
    claims("w-n", N_START + 600_000, "a-n", receiptHash(r0)),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const cpN = signCheckpoint(
    buildCheckpointClaims(2, [r1], N_START, N_END, checkpointHash(cpPrev)),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const extract = signRailExtract(
    {
      accountId: "acct",
      railId: "rail",
      windowStartMs: N_START,
      windowEndMs: N_END,
      settlements: [{ ref: "w-n", amount: "1", currency: "USD", timestampMs: N_START + 600_000 }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct",
    railId: "rail",
    windowStartMs: N_START,
    windowEndMs: N_END,
  };
  return { issuer, r0, r1, cpPrev, cpN, extract, trust };
}

function mismatchIds(report: ReturnType<typeof audit>): string[] {
  return report.findings
    .filter((f) => f.code === "checkpoint-total-mismatch" || f.code === "checkpoint-head-mismatch")
    .filter((f) => /-(count|head)$/.test(f.id) || /^epoch-\d+$/.test(f.id))
    .map((f) => `${f.code}:${f.id}`);
}

/**
 * Four pin states × (honest chain, refused checkpoint, epoch gap).
 * Coverage set drives attested count and settlement; diagnostic set drives
 * refusal naming and genesis/epoch/window continuity. Totals/count/head
 * compare only within one set, so an empty coverage set must not invent
 * mismatches against an honest diagnostic chain.
 *
 * One describe only: nested describes made Node's JUnit reporter emit a
 * parent suite whose tests attribute named the child suites, and the
 * impl-status gate that summed every suite attribute counted those cases
 * twice. Flat names keep the matrix readable without that hazard.
 */
describe("coverage set vs diagnostic set (pin matrix)", () => {
  it("usable pin / honest chain: attested covers settlement and raises no diagnostic noise", () => {
    const s = stream();
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    });
    assert.equal(report.counts.receipts.attested, 2);
    assert.equal(report.counts.receipts.covering, 2);
    assert.equal(report.ok, true);
    assert.deepEqual(mismatchIds(report), []);
  });

  it("usable pin / refused checkpoint: named and outside the coverage set", () => {
    const s = stream();
    const refused = { ...s.cpPrev, coseHex: s.cpPrev.coseHex + "00" };
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [refused, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    });
    assert.ok(
      report.findings.some((f) => f.id === "epoch-1" && /refused:/.test(f.detail ?? "")),
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, false);
  });

  it("usable pin / epoch gap: window-coverage on the attested set", () => {
    const s = stream();
    const gap = signCheckpoint(
      buildCheckpointClaims(3, [s.r1], N_START, N_END, checkpointHash(s.cpPrev)),
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, gap],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    });
    assert.ok(
      report.findings.some(
        (f) => f.code === "window-coverage" && f.id === "epoch-3" && /consecutive/.test(f.detail ?? ""),
      ),
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, false);
  });

  it("no pin / honest chain: presented-unattested covers conditionally and invents no mismatch", () => {
    const s = stream();
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
    });
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 2);
    assert.equal(report.ok, true);
    assert.equal(report.guarantee, "conditional");
    assert.deepEqual(mismatchIds(report), []);
  });

  it("no pin / refused checkpoint: named and excluded from the working set", () => {
    const s = stream();
    const refused = { ...s.cpPrev, coseHex: s.cpPrev.coseHex + "00" };
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [refused, s.cpN],
      extract: s.extract,
      trust: s.trust,
    });
    assert.ok(
      report.findings.some((f) => f.id === "epoch-1" && /refused:/.test(f.detail ?? "")),
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, false);
  });

  it("no pin / epoch gap: window-coverage on the pinless working set", () => {
    const s = stream();
    const gap = signCheckpoint(
      buildCheckpointClaims(3, [s.r1], N_START, N_END, checkpointHash(s.cpPrev)),
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, gap],
      extract: s.extract,
      trust: s.trust,
    });
    assert.ok(
      report.findings.some(
        (f) => f.code === "window-coverage" && f.id === "epoch-3" && /consecutive/.test(f.detail ?? ""),
      ),
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, false);
  });

  it("fully unreadable pin / RED then GREEN: honest chain keeps coverage empty without inventing total/count/head mismatches", () => {
    const s = stream();
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: "not a key" },
    } as Parameters<typeof audit>[0]);
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 0);
    assert.equal(report.findings.some((f) => f.code === "trust-key-unreadable"), true);
    assert.ok(
      report.findings.some((f) => f.code === "settlement-without-receipt"),
      JSON.stringify(report.findings),
    );
    assert.deepEqual(
      mismatchIds(report),
      [],
      `empty coverage must not invent mismatches against the diagnostic chain: ${JSON.stringify(report.findings)}`,
    );
    assert.equal(report.ok, false);
  });

  it("fully unreadable pin / refused checkpoint stays named; honest diagnostic survivors invent no coverage mismatch", () => {
    const s = stream();
    const refused = { ...s.cpPrev, coseHex: s.cpPrev.coseHex + "00" };
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [refused, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: "not a key" },
    } as Parameters<typeof audit>[0]);
    assert.ok(
      report.findings.some((f) => f.id === "epoch-1" && /refused: cbor-trailing/.test(f.detail ?? "")),
      JSON.stringify(report.findings),
    );
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 0);
    assert.equal(
      report.findings.some(
        (f) =>
          (f.code === "checkpoint-total-mismatch" || f.code === "checkpoint-head-mismatch") &&
          /^epoch-2/.test(f.id),
      ),
      false,
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, false);
  });

  it("fully unreadable pin / epoch gap stays visible on the diagnostic set without coverage-set total noise", () => {
    const s = stream();
    const gap = signCheckpoint(
      buildCheckpointClaims(3, [s.r1], N_START, N_END, checkpointHash(s.cpPrev)),
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, gap],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: "not a key" },
    } as Parameters<typeof audit>[0]);
    assert.ok(
      report.findings.some(
        (f) => f.code === "window-coverage" && f.id === "epoch-3" && /consecutive/.test(f.detail ?? ""),
      ),
      JSON.stringify(report.findings),
    );
    assert.equal(report.counts.receipts.attested, 0);
    assert.equal(report.counts.receipts.covering, 0);
    assert.deepEqual(mismatchIds(report), [], JSON.stringify(report.findings));
    assert.equal(report.ok, false);
  });

  it("partially readable pin / honest chain under a mixed pin: readable keys still attest; unreadable sibling fails the audit", () => {
    const s = stream();
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: [s.issuer.publicKeyPem, "not a key"] },
    });
    assert.equal(report.counts.receipts.attested, 2);
    assert.equal(report.counts.receipts.covering, 2);
    assert.equal(report.findings.some((f) => f.code === "trust-key-unreadable"), true);
    assert.deepEqual(mismatchIds(report), []);
    assert.equal(report.ok, false);
  });

  it("partially readable pin / refused checkpoint under a mixed pin is still named", () => {
    const s = stream();
    const refused = { ...s.cpPrev, coseHex: s.cpPrev.coseHex + "00" };
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [refused, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: [s.issuer.publicKeyPem, "not a key"] },
    });
    assert.ok(
      report.findings.some((f) => f.id === "epoch-1" && /refused:/.test(f.detail ?? "")),
      JSON.stringify(report.findings),
    );
    assert.equal(report.findings.some((f) => f.code === "trust-key-unreadable"), true);
    assert.equal(report.ok, false);
  });

  it("partially readable pin / epoch gap under a mixed pin is still window-coverage", () => {
    const s = stream();
    const gap = signCheckpoint(
      buildCheckpointClaims(3, [s.r1], N_START, N_END, checkpointHash(s.cpPrev)),
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const report = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, gap],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: [s.issuer.publicKeyPem, "not a key"] },
    });
    assert.ok(
      report.findings.some(
        (f) => f.code === "window-coverage" && f.id === "epoch-3" && /consecutive/.test(f.detail ?? ""),
      ),
      JSON.stringify(report.findings),
    );
    assert.equal(report.findings.some((f) => f.code === "trust-key-unreadable"), true);
    assert.equal(report.ok, false);
  });
});

/**
 * Each needle is a caller-visible 0.19.0 change. The GREEN test below binds
 * every needle to a live finding code, field, refusal, or warning the suite
 * already measures (see the assert block that follows the needle check).
 */
function upgrading019Failures(section: string): string[] {
  const failures: string[] = [];
  for (const needle of [
    "counts.receipts.attested",
    "counts.receipts.covering",
    "checkpoint-withheld",
    "equivocation",
    "witness-entry-unattributable",
    "verdict change",
    "trust-key-unreadable",
    "audit-too-large",
    "issuer-key-mismatch",
    "settlement-comparison-skipped",
    "unauthenticated-issuer",
    "witness-inclusion-not-exercised",
    "malformed-timestampMs",
    "malformed-expiresAtMs",
    "malformed-expiryMs",
    "hex-not-hex",
    "non-finite-number",
    "receipt-without-settlement",
    "What breaks",
    "Under a usable issuer root",
  ]) {
    if (!section.includes(needle)) failures.push(`0.19.0 section omits ${needle}`);
  }
  if (
    /`auditWindows` anchors window i>0 on the last\s+coverage-set checkpoint of window i-1/.test(section) &&
    !/Under a usable issuer root,\s*`auditWindows` anchors window i>0/.test(section)
  ) {
    failures.push("0.19.0 section still lets auditWindows anchor without a usable issuer root");
  }
  const prose = section.replace(/\s+/g, " ");
  if (/with or without an issuer pin/.test(prose)) {
    failures.push("0.19.0 section reports the null-ref finding with or without an issuer pin");
  }
  if (/with a usable issuer pin or with none/.test(prose)) {
    failures.push("0.19.0 section reports the null-ref finding under any usable issuer pin");
  }
  if (
    !prose.includes(
      "with no issuer pin when the receipt is not refused by name, or under a usable issuer pin when the receipt verifies under it",
    )
  ) {
    failures.push(
      "0.19.0 section does not scope the null-ref finding to a receipt that is not refused by name, or to a pin the receipt verifies under",
    );
  }
  if (
    !/Under a usable issuer pin the receipt does not verify under[^.]*`settled-without-ref` and the pin's refusal of the receipt \(`issuer-key-mismatch` when it carries its own key, `receipt-chain-break` when it carries the pinned key\) and no `receipt-without-settlement`/.test(
      prose,
    )
  ) {
    failures.push("0.19.0 section omits the null-ref receipt another key signed under a usable issuer pin");
  }
  if (
    !/Under an issuer pin that cannot be read, the coverage set is empty[^.]*`trust-key-unreadable` and `settled-without-ref` and no `receipt-without-settlement`/.test(
      prose,
    )
  ) {
    failures.push("0.19.0 section omits the null-ref receipt under an issuer pin that cannot be read");
  }
  if (!/outside an accepted extract's window/.test(prose)) {
    failures.push("0.19.0 section does not limit receipt-without-settlement when the receipt is outside an accepted extract window");
  }
  if (!/stated rail pin refuses the extract/.test(prose)) {
    failures.push("0.19.0 section does not limit receipt-without-settlement when a stated rail pin refuses the extract");
  }
  if (!/verified under a usable witness pin that does not bind a presented checkpoint/.test(prose)) {
    failures.push("0.19.0 section does not limit witness-entry-unattributable to a usable witness pin and a log entry that is not a presented checkpoint");
  }
  if (!/does not publish the launchers/.test(prose)) {
    failures.push("0.19.0 section lets the launcher paragraph read as published by the tag");
  }
  if (!/witness that only verifies the presented checkpoint raises neither/.test(prose)) {
    failures.push("0.19.0 section does not say a witness of only the presented checkpoint stays quiet");
  }
  if (!/no usable witness pin/.test(prose) || !prose.includes("`unauthenticated-witness`")) {
    failures.push("0.19.0 section does not name unauthenticated-witness when no usable witness pin is supplied");
  }
  if (!prose.includes("when inclusion receipts are supplied")) {
    failures.push("0.19.0 section does not limit unauthenticated-witness to inclusion receipts that were supplied");
  }
  if (!/when no tier-2 input was supplied/.test(prose)) {
    failures.push("0.19.0 section does not limit the empty inclusion list warning to the absence of a tier-2 input");
  }
  return failures;
}

describe("UPGRADING 0.19.0 names the counter and verdict changes the code makes", () => {
  function section019(md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8")): string {
    const m = /## 0\.19\.0(?: \(prepared, not published\)|:[^\n]*)\n([\s\S]*?)(?=\n## )/.exec(md);
    assert.ok(m, "docs/UPGRADING.md has no ## 0.19.0 section");
    return m[1]!;
  }

  it("the section stays bound to every caller-visible 0.19.0 change the code makes", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    assert.match(md, /^## 0\.19\.0: /m);
    assert.doesNotMatch(md, /^## 0\.19\.0 \(prepared, not published\)/m);
    assert.deepEqual(upgrading019Failures(section019(md)), []);
    const status = readFileSync(join(root, "docs", "STATUS.md"), "utf8");
    // Prepared before the tag, published after it; the same changes are listed either way.
    const status019 = /`0\.19\.0` is (?:prepared in this tree|published on npm)[\s\S]*?(?=\n\n`0\.18\.0` is published)/.exec(status);
    assert.ok(status019, "docs/STATUS.md has no 0.19.0 paragraph");
    const statusProse = status019[0].replace(/\s+/g, " ");
    for (const phrase of [
      "outside an accepted extract's window",
      "stated rail pin refuses the extract",
      "verified under a usable witness pin that does not bind a presented checkpoint",
      "witness that only verifies the presented checkpoint raises neither",
      "no usable witness pin",
      "when inclusion receipts are supplied",
      "not refused by name",
      "`unauthenticated-witness`",
      "when no tier-2 input was supplied",
      "does not publish the launchers",
    ]) {
      assert.ok(statusProse.includes(phrase), `STATUS 0.19.0 omits ${phrase}`);
    }

    const s = stream();
    const pinless = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
    });
    assert.equal(pinless.counts.receipts.attested, 0);
    assert.equal(pinless.counts.receipts.covering, 2);

    const unreadable = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: "not a key" },
    });
    assert.equal(unreadable.counts.receipts.attested, 0);
    assert.equal(unreadable.counts.receipts.covering, 0);
    assert.ok(unreadable.findings.some((f) => f.code === "trust-key-unreadable"));

    const foreign = generateReceiptKeys();
    const refused = signCheckpoint(
      buildCheckpointClaims(1, [s.r0], P_START, N_START, null),
      foreign.privateKeyPem,
      foreign.publicKeyPem,
    );
    const rejected = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [refused, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    });
    assert.ok(rejected.findings.some((f) => f.code === "issuer-key-mismatch" && f.id === "epoch-1"));
    assert.equal(
      rejected.counts.receipts.covering,
      rejected.counts.receipts.attested,
      "under a usable pin covering tracks attested; a rejected checkpoint is outside both",
    );

    // settlement-comparison-skipped ← tests/refusal-names.test.ts (named extract body)
    const dirtyExtract = {
      body: { ...s.extract.body, settlements: s.extract.body.settlements, extra: Infinity },
      signature: "x",
      publicKeyPem: "y",
    };
    const skipped = audit({ receipts: [], checkpoints: [], extract: dirtyExtract as never });
    assert.ok(skipped.warnings.some((w) => w.code === "settlement-comparison-skipped"));

    // unauthenticated-issuer on anchor ← tests/audit-transparency.test.ts
    const noRoot = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpN],
      extract: s.extract,
      trust: s.trust,
      anchorCheckpoint: s.cpPrev,
    });
    assert.ok(
      noRoot.warnings.some((w) => w.code === "unauthenticated-issuer" && w.id === "anchor"),
    );

    // witness-inclusion-not-exercised ← tests/audit-transparency.test.ts
    const emptyList = audit({
      receipts: [s.r0, s.r1],
      checkpoints: [s.cpPrev, s.cpN],
      extract: s.extract,
      trust: s.trust,
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
      witnessTrust: { publicKeyPem: s.issuer.publicKeyPem },
      inclusionReceipts: [],
    });
    assert.ok(emptyList.warnings.some((w) => w.code === "witness-inclusion-not-exercised"));

    // receipt-without-settlement on a null rail ref ← tests/audit-counts.test.ts (step 8)
    const nullRef = signReceiptUnchecked(
      { ...claims("unused", N_START + 600_000, "a-null", null), x402PaymentRef: null },
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const noRef = audit({
      receipts: [nullRef],
      checkpoints: [],
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    });
    for (const code of ["settled-without-ref", "receipt-without-settlement"]) {
      assert.ok(
        noRef.findings.some((f) => f.code === code && f.id === nullRef.claims.nonce),
        `${code}: ${JSON.stringify(noRef.findings)}`,
      );
    }

    // the same receipt under an unreadable issuer pin ← tests/audit-counts.test.ts (step 8)
    const unreadableNoRef = audit({
      receipts: [nullRef],
      checkpoints: [],
      issuerTrust: { publicKeyPem: "not a key" },
    });
    for (const code of ["trust-key-unreadable", "settled-without-ref"]) {
      assert.ok(
        unreadableNoRef.findings.some((f) => f.code === code),
        `${code}: ${JSON.stringify(unreadableNoRef.findings)}`,
      );
    }
    assert.equal(
      unreadableNoRef.findings.some((f) => f.code === "receipt-without-settlement"),
      false,
      JSON.stringify(unreadableNoRef.findings),
    );
    assert.equal(unreadableNoRef.counts!.receipts.submitted, 1);
    assert.equal(unreadableNoRef.counts!.receipts.unmatched, 0);
    assert.equal(unreadableNoRef.ok, false);

    // the same receipt signed by another key under a usable issuer pin ← tests/audit-counts.test.ts (step 8)
    for (const [carried, refusal] of [
      [foreign.publicKeyPem, "issuer-key-mismatch"],
      [s.issuer.publicKeyPem, "receipt-chain-break"],
    ] as const) {
      const foreignNoRef = audit({
        receipts: [signReceiptUnchecked(nullRef.claims, foreign.privateKeyPem, carried)],
        checkpoints: [],
        issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
      });
      for (const code of ["settled-without-ref", refusal]) {
        assert.ok(
          foreignNoRef.findings.some((f) => f.code === code && f.id === nullRef.claims.nonce),
          `${code}: ${JSON.stringify(foreignNoRef.findings)}`,
        );
      }
      assert.equal(
        foreignNoRef.findings.some((f) => f.code === "receipt-without-settlement"),
        false,
        JSON.stringify(foreignNoRef.findings),
      );
      assert.equal(foreignNoRef.counts!.receipts.submitted, 1);
      assert.equal(foreignNoRef.counts!.receipts.covering, 0);
      assert.equal(foreignNoRef.counts!.receipts.unmatched, 0);
      assert.equal(foreignNoRef.ok, false);
    }

    // Codex reproduction, 26 Nov 2026: a usable issuer pin, receipt verifies.
    // Outside an accepted extract window, or an extract the rail pin refuses,
    // settled-without-ref is reported and receipt-without-settlement is not.
    const t0 = 1_700_000_000_000;
    const rail = generateExtractKeys();
    const foreignRail = generateExtractKeys();
    const windowReceipt = signReceiptUnchecked(
      { ...claims("unused", t0 + 1_000, "n-noref", null), x402PaymentRef: null },
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const windowCheckpoint = signCheckpoint(
      buildCheckpointClaims(1, [windowReceipt], t0, t0 + 3_600_000, null),
      s.issuer.privateKeyPem,
      s.issuer.publicKeyPem,
    );
    const body = {
      accountId: "acct",
      railId: "rail",
      windowStartMs: t0,
      windowEndMs: t0 + 3_600_000,
      settlements: [] as { ref: string; amount: string; currency: string; timestampMs: number }[],
    };
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: body.accountId,
      railId: body.railId,
      windowStartMs: body.windowStartMs,
      windowEndMs: body.windowEndMs,
    };
    const pinned = {
      receipts: [windowReceipt],
      checkpoints: [windowCheckpoint],
      issuerTrust: { publicKeyPem: s.issuer.publicKeyPem },
    };
    const outside = audit({
      ...pinned,
      extract: signRailExtract({ ...body, windowStartMs: t0 + 2_000 }, rail.privateKeyPem, rail.publicKeyPem),
      trust,
    });
    assert.equal(outside.counts!.receipts.inScope, 0, JSON.stringify(outside.counts));
    assert.equal(outside.findings.some((f) => f.code === "settled-without-ref"), true);
    assert.equal(outside.findings.some((f) => f.code === "receipt-without-settlement"), false, JSON.stringify(outside.findings));
    assert.equal(outside.warnings.some((w) => w.code === "settlement-comparison-skipped"), false);
    const refusedExtract = audit({
      ...pinned,
      extract: signRailExtract(body, foreignRail.privateKeyPem, foreignRail.publicKeyPem),
      trust,
    });
    assert.equal(refusedExtract.findings.some((f) => f.code === "settled-without-ref"), true);
    assert.equal(refusedExtract.findings.some((f) => f.code === "extract-key-mismatch"), true);
    assert.equal(
      refusedExtract.findings.some((f) => f.code === "receipt-without-settlement"),
      false,
      JSON.stringify(refusedExtract.findings),
    );
    assert.equal(refusedExtract.warnings.some((w) => w.code === "settlement-comparison-skipped"), true);

    // Same reproduction: no issuer pin. A witness that only verifies the
    // presented checkpoint is not witness-entry-unattributable. No usable
    // witness pin is unauthenticated-witness. An empty inclusion list beside
    // a tier-2 input does not raise witness-inclusion-not-exercised.
    const presentedLog = new MemoryTransparencyService(generateReceiptKeys());
    const presentedProof = anchorCheckpoint(presentedLog, windowCheckpoint);
    const presentedOnly = audit({
      receipts: [windowReceipt],
      checkpoints: [windowCheckpoint],
      inclusionReceipts: [presentedProof],
      witnessTrust: { publicKeyPem: presentedLog.publicKeyPem },
    });
    assert.equal(presentedOnly.warnings.some((w) => w.code === "witness-entry-unattributable"), false);
    assert.equal(presentedOnly.findings.some((f) => f.code === "checkpoint-withheld"), false);
    const noWitnessPin = audit({
      receipts: [windowReceipt],
      checkpoints: [windowCheckpoint],
      inclusionReceipts: [presentedProof],
    });
    assert.equal(noWitnessPin.warnings.some((w) => w.code === "unauthenticated-witness"), true);
    assert.equal(noWitnessPin.warnings.some((w) => w.code === "witness-entry-unattributable"), false);
    const emptyBesideTier2 = audit({
      ...pinned,
      inclusionReceipts: [],
      layer2: { candidateStatementHex: "00" },
    });
    assert.equal(emptyBesideTier2.warnings.some((w) => w.code === "witness-inclusion-not-exercised"), false);
    assert.equal(emptyBesideTier2.findings.some((f) => f.code === "witness-inclusion-invalid"), true);
    const strangerLog = new MemoryTransparencyService(generateReceiptKeys());
    const strangerIssuer = generateReceiptKeys();
    const presentedOnStranger = anchorCheckpoint(strangerLog, windowCheckpoint);
    const stranger = signCheckpoint(
      buildCheckpointClaims(9, [windowReceipt], t0 + 10, t0 + 20, null),
      strangerIssuer.privateKeyPem,
      strangerIssuer.publicKeyPem,
    );
    const strangerProof = anchorCheckpoint(strangerLog, stranger);
    const unattributable = audit({
      receipts: [windowReceipt],
      checkpoints: [windowCheckpoint],
      inclusionReceipts: [presentedOnStranger, strangerProof],
      witnessTrust: { publicKeyPem: strangerLog.publicKeyPem },
    });
    assert.equal(unattributable.warnings.some((w) => w.code === "witness-entry-unattributable"), true);
  });

  it("RED: a 0.19.0 section that omitted the later caller-visible changes is caught", () => {
    const oldMd = readFileSync(
      join(root, "tests", "fixtures", "wording-red", "upgrading-019-incomplete-later.md"),
      "utf8",
    );
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(failures.some((f) => f.includes("settlement-comparison-skipped")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("witness-inclusion-not-exercised")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("malformed-timestampMs")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("hex-not-hex")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("non-finite-number")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("receipt-without-settlement")), failures.join(" | "));
  });

  function nullRefSentences(md: string) {
    const scoped =
      /with no issuer pin when the receipt is not refused by\s+name, or under a usable issuer pin when\s+the receipt verifies under it\./.exec(
        md,
      );
    const foreign = /Under a usable issuer pin\s+the receipt does not verify under,[\s\S]*?and the audit fails\. /.exec(md);
    const unreadable = /Under an issuer pin that cannot be read,[\s\S]*?fails\.\n/.exec(md);
    assert.ok(scoped && foreign && unreadable, "docs/UPGRADING.md no longer carries the scoped null-ref sentences");
    return { scoped: scoped[0], foreign: foreign[0], unreadable: unreadable[0] };
  }

  it("RED: a 0.19.0 section that states the null-ref finding with or without an issuer pin is caught", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const { scoped, foreign, unreadable } = nullRefSentences(md);
    const oldMd = md
      .replace(scoped, "with or without an issuer pin.")
      .replace(foreign, "")
      .replace(unreadable, "\n");
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(failures.some((f) => f.includes("with or without an issuer pin")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("a pin the receipt verifies under")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("another key signed")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("cannot be read")), failures.join(" | "));
  });

  it("RED: a 0.19.0 section that states the null-ref finding under any usable issuer pin is caught", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const { scoped, foreign } = nullRefSentences(md);
    const oldMd = md.replace(scoped, "with a usable issuer pin or with none.").replace(foreign, "");
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(failures.some((f) => f.includes("under any usable issuer pin")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("a pin the receipt verifies under")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("another key signed")), failures.join(" | "));
    assert.equal(failures.some((f) => f.includes("cannot be read")), false, failures.join(" | "));
  });

  it("RED: a 0.19.0 section that drops the window, rail-pin, witness-pin and tier-2 conditions is caught", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const broad = md
      .replace(
        /The finding is limited to receipts that enter the comparison and are\s+in scope\. When the receipt's timestamp sits outside an accepted extract's\s+window,[\s\S]*?pin's refusal of the extract and no `receipt-without-settlement`\./,
        "",
      )
      .replace(
        /A log entry\s+verified under a usable witness pin that does not bind a presented checkpoint\s+is reported as the conditional warning `witness-entry-unattributable` instead\s+\(MUST-T11-16\)\. A witness that only verifies the presented checkpoint raises neither\s+warning nor that failing verdict\. With no usable witness pin, when\s+inclusion receipts are supplied, the report carries\s+`unauthenticated-witness` and does not carry\s+`witness-entry-unattributable`\./,
        "That body is reported as the conditional warning `witness-entry-unattributable` instead (MUST-T11-16).",
      )
      .replace(
        /It reports\s+`witness-inclusion-not-exercised` when no tier-2 input was supplied\s+\(MUST-T11-10, MUST-T11-19\)\. A tier-2 input supplied beside that empty list\s+does not raise the warning; the tier-2 walk reports its own result,\s+`witness-inclusion-invalid` when the input does not verify\./,
        "Tier 2 was not exercised, so the audit reports the conditional warning `witness-inclusion-not-exercised` (MUST-T11-10, MUST-T11-19).",
      );
    assert.notEqual(broad, md, "the broad fixture did not change the 0.19.0 section");
    const failures = upgrading019Failures(section019(broad));
    assert.ok(failures.some((f) => f.includes("outside an accepted extract window")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("stated rail pin refuses")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("usable witness pin")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("presented checkpoint stays quiet")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("unauthenticated-witness")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("tier-2 input")), failures.join(" | "));
  });

  it("RED: a 0.19.0 section that omitted the pinless witness verdict is caught", () => {
    const oldMd = readFileSync(
      join(root, "tests", "fixtures", "wording-red", "upgrading-019-before-witness-verdict.md"),
      "utf8",
    );
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(failures.some((f) => f.includes("witness-entry-unattributable")), failures.join(" | "));
    assert.ok(failures.some((f) => f.includes("verdict change")), failures.join(" | "));
  });

  it("RED: a null-ref sentence that counts every pinless receipt, including one refused by name, is caught", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const { scoped } = nullRefSentences(md);
    const oldMd = md.replace(
      scoped,
      "with no issuer pin, or under a usable issuer pin when the receipt verifies under it.",
    );
    assert.notEqual(oldMd, md);
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(failures.some((f) => f.includes("not refused by name")), failures.join(" | "));
  });

  it("RED: unauthenticated-witness stated with no inclusion-receipt condition is caught", () => {
    const md = readFileSync(join(root, "docs", "UPGRADING.md"), "utf8");
    const oldMd = md.replace(
      /With no usable witness pin, when\s+inclusion receipts are supplied, the report/,
      "With no usable witness pin the report",
    );
    assert.notEqual(oldMd, md, "the inclusion-receipt qualifier was not in the 0.19.0 section");
    const failures = upgrading019Failures(section019(oldMd));
    assert.ok(
      failures.some((f) => f.includes("inclusion receipts that were supplied")),
      failures.join(" | "),
    );
  });
});
