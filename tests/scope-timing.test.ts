/**
 * Scoped identifiers (B4) and timing audience (B6).
 * Accepted cases sit beside the refusals. The base tree has neither claim.
 */
import { assertSchema } from "./helpers/finding-schema.ts";
import { createHash, createHmac } from "node:crypto";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { FINDING_CODES, SPEND_PROFILE, audit, auditWindows, formatAudit, formatWindows, toFindingObject, type AuditReport } from "@cedulon/audit";
import * as checkpointMod from "@cedulon/checkpoint";
import {
  CHECKPOINT_CLAIM,
  buildCheckpointClaims,
  checkpointClaimRefusal,
  checkpointFromCbor,
  checkpointHash,
  checkpointToCbor,
  redactCheckpointTotals,
  signCheckpoint,
  signHybridCheckpoint,
  verifyCheckpoint,
  verifyCheckpointIgnoringFurtherLabels,
  verifyCheckpointUnderPin,
  verifyHybridCheckpoint,
  type CheckpointClaims,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  asMap,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  encodeCbor,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  type CborVal,
} from "@cedulon/cose";
import { generateManifestKeys, manifestHash, signManifest } from "@cedulon/manifest";
import * as receipts from "@cedulon/receipts";
import { receiptHash, signReceipt, type SignedReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const T0 = 1_700_000_000_000;
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
/**
 * Published 0.21.0 verifier, checked in under tests/fixtures so a clean
 * clone does not need a developer worktree. Its dist is the verifier under test.
 */
const RELEASED_0210 = join(root, "tests", "fixtures", "verifier-0.21.0", "node_modules", "@cedulon");

/** Checks that read receipt timestampMs, in control-fields table order. */
const RECEIPT_TIME_CHECKS = [
  "window",
  "count",
  "totals",
  "checkpoint head",
  "step 4 manifest terms",
  "step 5 ref sieve",
  "step 5 boundary",
] as const;

const TIME_REASON = "per-receipt timestamps were not available to this verifier";

type Keys = { privateKeyPem: string; publicKeyPem: string };
type Role = "public" | "parties" | "auditor";
type Scope = "interaction" | "domain" | "global";

function scopedIdentifier(domainKey: string | Uint8Array, role: "payer" | "payee", interactionId: string): string {
  const fn = receipts.scopedIdentifier;
  assert.equal(typeof fn, "function");
  return fn(domainKey, role, interactionId);
}

/**
 * Fixed encoding the helper must use: ASCII domain, a zero, the role tag,
 * a zero, a big-endian length, then the UTF-8 interaction id.
 * Role tag 1 is payer and 2 is payee.
 */
function expectedIdentifier(domainKey: string, role: "payer" | "payee", interactionId: string): string {
  const id = Buffer.from(interactionId, "utf8");
  const message = Buffer.concat([
    Buffer.from("cedulon-scoped-identifier-v1", "ascii"),
    Buffer.from([0x00, role === "payer" ? 0x01 : 0x02, 0x00]),
    Buffer.from([(id.length >>> 24) & 0xff, (id.length >>> 16) & 0xff, (id.length >>> 8) & 0xff, id.length & 0xff]),
    id,
  ]);
  return createHmac("sha256", Buffer.from(domainKey, "utf8")).update(message).digest("hex");
}

function spend(keys: Keys, over: Partial<SpendReceiptClaims> = {}): SignedReceipt {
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
      nonce: "n0--------------",
      prevReceiptHash: null,
      outcome: "settled",
      ...over,
    },
    keys.privateKeyPem,
    keys.publicKeyPem,
  );
}

function checkpointFor(
  keys: Keys,
  recs: SignedReceipt[],
  extra: Partial<CheckpointClaims> = {},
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

function row(ref: string, over: Partial<RailSettlement> = {}): RailSettlement {
  return { ref, amount: "1", currency: "USD", timestampMs: T0, beneficiary: "q", ...over };
}

function run(opts: {
  keys: Keys;
  receipts: SignedReceipt[];
  checkpoints: SignedCheckpoint[];
  rows: RailSettlement[];
  window?: { start: number; end: number; skew?: number };
  verifierRole?: Role;
  /** Null omits the issuer pin. A string replaces the checkpoint signer's key. */
  issuerPem?: string | null;
  requireIdentifierScope?: boolean;
  manifest?: ReturnType<typeof signManifest>;
  manifestKey?: string;
}): AuditReport {
  const rail = generateExtractKeys();
  const start = opts.window?.start ?? T0;
  const end = opts.window?.end ?? T0 + 10_000;
  const extract = signRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: start,
      windowEndMs: end,
      clockSkewMs: opts.window?.skew ?? 0,
      settlements: opts.rows,
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  return audit({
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
    ...(opts.issuerPem === null
      ? {}
      : { issuerTrust: { publicKeyPem: opts.issuerPem ?? opts.keys.publicKeyPem } }),
    ...(opts.verifierRole !== undefined ? { verifierRole: opts.verifierRole } : {}),
    ...(opts.requireIdentifierScope !== undefined ? { requireIdentifierScope: opts.requireIdentifierScope } : {}),
    ...(opts.manifest !== undefined ? { manifest: opts.manifest } : {}),
    ...(opts.manifestKey !== undefined ? { manifestTrust: { publicKeyPem: opts.manifestKey } } : {}),
  });
}

function finding(report: AuditReport, code: string, id?: string) {
  return report.findings.find((item) => item.code === code && (id === undefined || item.id === id));
}

function warning(report: AuditReport, code: string) {
  return report.warnings.find((item) => item.code === code);
}

function skipped(report: AuditReport): string[] {
  return (report.checksNotRun ?? []).map((item) => item.check);
}

function mapWith(bytes: Uint8Array, label: number, value: CborVal): Uint8Array {
  const map = asMap(decodeCbor(bytes));
  const kept = map.$map.filter(([key]) => key !== label);
  return encodeCbor(cborMap([...kept, [label, value]]));
}

function messageOf(fn: () => void): string {
  try {
    fn();
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
  return "";
}

describe("scoped identifier", () => {
  it("is deterministic and uses the fixed encoding of role and interaction id", () => {
    const key = "domain-key";
    const first = scopedIdentifier(key, "payee", "ix-1");
    const second = scopedIdentifier(key, "payee", "ix-1");
    assert.equal(first, second);
    assert.equal(first, expectedIdentifier(key, "payee", "ix-1"));
    assert.equal(scopedIdentifier(key, "payer", "ix-1"), expectedIdentifier(key, "payer", "ix-1"));
    assert.match(first, /^[0-9a-f]{64}$/);
    const bytes = Buffer.from(key, "utf8");
    assert.equal(scopedIdentifier(bytes, "payee", "ix-1"), first);
    assert.equal(scopedIdentifier(key, "payee", "iş-1"), expectedIdentifier(key, "payee", "iş-1"));
  });

  it("a different role or interaction id changes the identifier", () => {
    const key = "domain-key";
    const payee = scopedIdentifier(key, "payee", "ix-1");
    assert.notEqual(payee, scopedIdentifier(key, "payer", "ix-1"));
    assert.notEqual(payee, scopedIdentifier(key, "payee", "ix-2"));
    assert.notEqual(payee, scopedIdentifier("other-domain-key", "payee", "ix-1"));
  });

  it("refuses an empty key, an empty interaction id, and any other role", () => {
    assert.equal(messageOf(() => scopedIdentifier("", "payee", "ix-1")), "scoped-identifier-key-empty");
    assert.equal(messageOf(() => scopedIdentifier(new Uint8Array(), "payer", "ix-1")), "scoped-identifier-key-empty");
    assert.equal(messageOf(() => scopedIdentifier("k", "payee", "")), "scoped-identifier-interaction-empty");
    assert.equal(messageOf(() => scopedIdentifier("k", "world" as "payer", "ix-1")), "scoped-identifier-role-invalid");
    assert.equal(messageOf(() => scopedIdentifier("k", "" as "payer", "ix-1")), "scoped-identifier-role-invalid");
    assert.equal(scopedIdentifier("k", "payer", "ix-1"), expectedIdentifier("k", "payer", "ix-1"));
  });

  it("refuses an interaction id that is not well-formed Unicode", () => {
    assert.equal(messageOf(() => scopedIdentifier("k", "payee", "\uD800")), "scoped-identifier-interaction-malformed");
    assert.equal(messageOf(() => scopedIdentifier("k", "payer", "\uDFFF")), "scoped-identifier-interaction-malformed");
    assert.equal(messageOf(() => scopedIdentifier("k", "payee", "a\uD800b")), "scoped-identifier-interaction-malformed");
    assert.equal(scopedIdentifier("k", "payer", "\uD83D\uDE00"), expectedIdentifier("k", "payer", "\uD83D\uDE00"));
    const note = readFileSync(join(root, "spec", "notes", "scoped-identifiers.md"), "utf8");
    assert.equal(note.includes("scoped-identifier-interaction-malformed"), true);
  });

  it("keeps a fixed HMAC vector for a raw key that is not valid UTF-8", () => {
    const rawKey = Uint8Array.of(0xff, 0xfe, 0x80);
    assert.equal(
      scopedIdentifier(rawKey, "payee", "ix-1"),
      "f2ed9640c97f5542a81d85a525723de4e97c7657fffec4714e2b4e7b05e482ca",
    );
  });

  it("a scoped payee passes step 8 and beneficiary-mismatch when the row carries the same text", () => {
    const keys = receipts.generateReceiptKeys();
    const id = scopedIdentifier("domain-key", "payee", "trade-9");
    const rec = spend(keys, { payee: id, payer: scopedIdentifier("domain-key", "payer", "trade-9") });
    const matched = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1", { beneficiary: id })],
    });
    assert.equal(finding(matched, "settlement-mismatch"), undefined);
    assert.equal(finding(matched, "beneficiary-mismatch"), undefined);
    assert.equal(matched.ok, true);

    const differed = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1", { beneficiary: "someone-else" })],
    });
    assert.equal(finding(differed, "settlement-mismatch"), undefined);
    assert.ok(finding(differed, "beneficiary-mismatch"));
    assert.equal(differed.ok, false);
  });

  it("compares a manifest payee to the scoped text as exact octets", () => {
    const keys = receipts.generateReceiptKeys();
    const merchant = generateManifestKeys();
    const id = scopedIdentifier("domain-key", "payee", "trade-9");
    const same = signManifest(
      {
        description: "same payee",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 + 60_000,
        payee: id,
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const rec = spend(keys, {
      payee: id,
      manifestHash: manifestHash(same),
      noManifest: false,
    });
    const passed = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1", { beneficiary: id })],
      manifest: same,
      manifestKey: merchant.publicKeyPem,
    });
    assert.equal(finding(passed, "manifest-terms-mismatch"), undefined);
    assert.equal(finding(passed, "beneficiary-mismatch"), undefined);

    const other = signManifest(
      {
        description: "other payee",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 + 60_000,
        payee: "clear-name",
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const departed = spend(keys, { payee: id, manifestHash: manifestHash(other), noManifest: false });
    const failed = run({
      keys,
      receipts: [departed],
      checkpoints: [checkpointFor(keys, [departed])],
      rows: [row("ref-1", { beneficiary: id })],
      manifest: other,
      manifestKey: merchant.publicKeyPem,
    });
    assert.ok(finding(failed, "manifest-terms-mismatch"));
    assert.equal(finding(failed, "beneficiary-mismatch"), undefined);
    assert.equal(finding(failed, "settlement-mismatch"), undefined);
  });
});

describe("identifierScope", () => {
  it("accepts interaction, domain, and global, and the signature covers the claim", () => {
    assert.equal(CHECKPOINT_CLAIM.identifierScope, -70111);
    const keys = receipts.generateReceiptKeys();
    for (const scope of ["interaction", "domain", "global"] as const) {
      const rec = spend(keys);
      const claims: CheckpointClaims = { ...buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null), identifierScope: scope };
      const signed = signCheckpoint(claims, keys.privateKeyPem, keys.publicKeyPem);
      assert.equal(verifyCheckpoint(signed), true, scope);
      assert.equal(verifyCheckpoint(signed, keys.publicKeyPem), true, scope);
      assert.equal(verifyCheckpointUnderPin(signed, keys.publicKeyPem), true, scope);
      assert.equal(checkpointFromCbor(checkpointToCbor(claims)).identifierScope, scope);
      const moved: Scope = scope === "global" ? "domain" : "global";
      assert.equal(verifyCheckpoint({ ...signed, claims: { ...signed.claims, identifierScope: moved } }), false);
      assert.equal(verifyCheckpointUnderPin({ ...signed, claims: { ...signed.claims, identifierScope: moved } }, keys.publicKeyPem), false);
    }
  });

  it("null identifierScope is refused and is not a redaction", () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const claims = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    assert.equal(
      checkpointClaimRefusal({ ...claims, identifierScope: null as unknown as Scope }),
      "identifier-scope-invalid",
    );
    assert.equal(
      checkpointClaimRefusal({ ...claims, identifierScope: "league" as Scope }),
      "identifier-scope-invalid",
    );
    assert.equal(messageOf(() => signCheckpoint({ ...claims, identifierScope: null as unknown as Scope }, keys.privateKeyPem, keys.publicKeyPem)), "identifier-scope-invalid");
    assert.equal(messageOf(() => signCheckpoint({ ...claims, identifierScope: "league" as Scope }, keys.privateKeyPem, keys.publicKeyPem)), "identifier-scope-invalid");
    assert.equal(
      messageOf(() => checkpointFromCbor(mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.identifierScope, null))),
      "identifier-scope-invalid",
    );
    assert.equal(
      messageOf(() => checkpointFromCbor(mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.identifierScope, "league"))),
      "identifier-scope-invalid",
    );
    const kept = redactCheckpointTotals({ ...claims, identifierScope: "domain", timingAudience: "parties" });
    assert.equal(kept.totals, null);
    assert.equal(kept.identifierScope, "domain");
    assert.equal(kept.timingAudience, "parties");
    const signed = signCheckpoint(kept, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyCheckpoint(signed), true);
    assert.equal(checkpointFromCbor(checkpointToCbor(kept)).identifierScope, "domain");
  });

  it("omits an absent identifierScope and encodes the label when it is present", () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const bare = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    const decodedBare = checkpointFromCbor(checkpointToCbor(bare));
    assert.equal("identifierScope" in decodedBare, false);
    assert.equal("timingAudience" in decodedBare, false);
    const end = T0 + 10_000;
    const full: CheckpointClaims = {
      ...bare,
      retentionUntilMs: end,
      disputePeriodMs: 0,
      countAudience: "public",
      identifierScope: "interaction",
      timingAudience: "auditor",
    };
    const bytes = checkpointToCbor(full);
    assert.equal(Buffer.from(bytes).toString("hex"), Buffer.from(checkpointToCbor({ ...full })).toString("hex"));
    assert.deepEqual(
      asMap(decodeCbor(bytes)).$map.map(([key]) => key),
      [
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
        CHECKPOINT_CLAIM.identifierScope,
        CHECKPOINT_CLAIM.timingAudience,
      ],
    );
    assert.deepEqual(checkpointFromCbor(bytes), full);
  });

  it("warns when requireIdentifierScope is set and the claim is absent or global", () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const absent = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1")],
      requireIdentifierScope: true,
    });
    const unstated = warning(absent, "identifier-scope-unstated");
    assert.ok(unstated);
    assert.equal(unstated?.severity, "warn");
    assert.equal(unstated?.id, "epoch-1");
    assert.equal(
      unstated?.detail,
      "checkpoint epoch 1 does not state identifierScope, so the identifier scope is unstated and the completeness guarantee is conditional",
    );
    assert.equal(absent.ok, true);
    assert.equal(absent.guarantee, "conditional");
    assert.equal(finding(absent, "identifier-scope-unstated"), undefined);
    assert.equal(warning(run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1")],
    }), "identifier-scope-unstated"), undefined);

    const global = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec], { identifierScope: "global" })],
      rows: [row("ref-1")],
      requireIdentifierScope: true,
    });
    const globalHit = warning(global, "identifier-scope-global");
    assert.ok(globalHit);
    assert.equal(globalHit?.severity, "warn");
    assert.equal(
      globalHit?.detail,
      "checkpoint epoch 1 states identifierScope global, so AUDIT item 2 is not met and the completeness guarantee is conditional",
    );
    assert.equal(warning(global, "identifier-scope-unstated"), undefined);
    assert.equal(global.ok, true);
    assert.equal(global.guarantee, "conditional");
    assert.equal(warning(run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec], { identifierScope: "global" })],
      rows: [row("ref-1")],
    }), "identifier-scope-global"), undefined);

    for (const scope of ["interaction", "domain"] as const) {
      const stated = run({
        keys,
        receipts: [rec],
        checkpoints: [checkpointFor(keys, [rec], { identifierScope: scope })],
        rows: [row("ref-1")],
        requireIdentifierScope: true,
      });
      assert.equal(warning(stated, "identifier-scope-unstated"), undefined, scope);
      assert.equal(warning(stated, "identifier-scope-global"), undefined, scope);
      assert.equal(stated.guarantee, "unconditional", scope);
    }
  });

  it("an older verifier accepts the claim, including a value this verifier refuses", () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const claims = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    const signed = signCheckpoint(
      { ...claims, identifierScope: "interaction", timingAudience: "parties" },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal(verifyCheckpoint(signed), true);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(signed), true);
    const stripped: SignedCheckpoint = {
      ...signed,
      claims: {
        epoch: signed.claims.epoch,
        startMs: signed.claims.startMs,
        endMs: signed.claims.endMs,
        receiptCount: signed.claims.receiptCount,
        chainHeadHash: signed.claims.chainHeadHash,
        totals: signed.claims.totals,
        prevCheckpointHash: signed.claims.prevCheckpointHash,
      },
    };
    assert.equal(verifyCheckpoint(stripped), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(stripped), true);
    const moved = { ...signed, claims: { ...signed.claims, identifierScope: "global" as const, timingAudience: "auditor" as const } };
    assert.equal(verifyCheckpoint(moved), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(moved), true);
    const payload = mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.identifierScope, "not-a-scope");
    const cose = signCoseSign1(payload, keys.privateKeyPem, CTY_CHECKPOINT);
    const unknown: SignedCheckpoint = {
      claims,
      publicKeyPem: keys.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyCheckpoint(unknown), false);
    assert.equal(verifyCheckpointIgnoringFurtherLabels(unknown), true);
    const quiet = run({
      keys,
      receipts: [rec],
      checkpoints: [signed],
      rows: [row("ref-1")],
    });
    assert.equal(warning(quiet, "identifier-scope-unstated"), undefined);
    assert.equal(warning(quiet, "identifier-scope-global"), undefined);
    assert.equal(quiet.ok, true);
  });

  it("a true seven-field helper attests only the seven structural claims", async () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const claims = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    const signed = signCheckpoint(
      { ...claims, retentionUntilMs: T0 + 86_400_000, identifierScope: "interaction", timingAudience: "parties" },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal(verifyCheckpointIgnoringFurtherLabels(signed), true);
    const mod = (await import("@cedulon/checkpoint")) as {
      verifiedStructuralClaims?: (signed: SignedCheckpoint) => Record<string, unknown> | null;
    };
    assert.equal(typeof mod.verifiedStructuralClaims, "function");
    const structural = mod.verifiedStructuralClaims!(signed);
    assert.deepEqual(structural === null ? null : Object.keys(structural).sort(), [
      "chainHeadHash",
      "endMs",
      "epoch",
      "prevCheckpointHash",
      "receiptCount",
      "startMs",
      "totals",
    ]);
    assert.equal(structural?.retentionUntilMs, undefined);
    const tampered = {
      ...signed,
      claims: { ...signed.claims, retentionUntilMs: T0 + 1 },
    };
    assert.equal(verifyCheckpointIgnoringFurtherLabels(tampered), true);
    const still = mod.verifiedStructuralClaims!(tampered);
    assert.equal(still?.endMs, claims.endMs);
    assert.equal(still?.retentionUntilMs, undefined);
    const broken = { ...signed, claims: { ...signed.claims, receiptCount: signed.claims.receiptCount + 1 } };
    assert.equal(mod.verifiedStructuralClaims!(broken), null);
  });

  it("the 0.21.0 fixture matches its SHA-256 manifest", () => {
    const fixtureRoot = join(root, "tests", "fixtures", "verifier-0.21.0");
    const manifestPath = join(fixtureRoot, "SHA256SUMS");
    const listed = new Map<string, string>();
    for (const line of readFileSync(manifestPath, "utf8").split(/\r?\n/)) {
      if (line.length === 0) continue;
      const hash = line.slice(0, 64);
      const rel = line.slice(66);
      assert.equal(/^[0-9a-f]{64}$/.test(hash), true, line);
      assert.equal(rel.includes(".."), false);
      listed.set(rel.replaceAll("\\", "/"), hash);
    }
    const found: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if (!path.endsWith("SHA256SUMS")) found.push(path);
      }
    };
    walk(fixtureRoot);
    const relativePosix = (path: string) => path.slice(fixtureRoot.length + 1).replaceAll("\\", "/");
    assert.deepEqual(found.map(relativePosix).sort(), [...listed.keys()].sort());
    for (const path of found) {
      const rel = relativePosix(path);
      const hash = createHash("sha256").update(readFileSync(path)).digest("hex");
      assert.equal(hash, listed.get(rel), rel);
    }
  });

  it("0.21.0 verifyCheckpoint, verifyCheckpointUnderPin and verifyHybridCheckpoint refuse the new claims", async () => {
    const checkpointEntry = join(RELEASED_0210, "checkpoint", "dist", "index.js");
    const coseEntry = join(RELEASED_0210, "cose", "dist", "index.js");
    assert.equal(checkpointEntry.includes("cedulon-surum-0210"), false);
    assert.equal(coseEntry.includes("cedulon-surum-0210"), false);
    const fixturePkg = JSON.parse(readFileSync(join(RELEASED_0210, "checkpoint", "package.json"), "utf8")) as {
      version: string;
    };
    assert.equal(fixturePkg.version, "0.21.0");
    const oldCheckpoint = (await import(pathToFileURL(checkpointEntry).href)) as {
      verifyCheckpoint: typeof verifyCheckpoint;
      verifyCheckpointUnderPin: typeof verifyCheckpointUnderPin;
      verifyCheckpointIgnoringFurtherLabels: typeof verifyCheckpointIgnoringFurtherLabels;
      verifyHybridCheckpoint: typeof verifyHybridCheckpoint;
    };
    const oldCose = (await import(pathToFileURL(coseEntry).href)) as {
      createHybridPolicy: typeof createHybridPolicy;
    };
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const claims = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    const withBoth = signCheckpoint(
      { ...claims, identifierScope: "domain", timingAudience: "auditor", countAudience: "parties" },
      keys.privateKeyPem,
      keys.publicKeyPem,
    );
    assert.equal(oldCheckpoint.verifyCheckpoint(withBoth), false);
    assert.equal(oldCheckpoint.verifyCheckpointUnderPin(withBoth, keys.publicKeyPem), false);
    assert.equal(oldCheckpoint.verifyCheckpointIgnoringFurtherLabels(withBoth), true);
    const known = {
      epoch: withBoth.claims.epoch,
      startMs: withBoth.claims.startMs,
      endMs: withBoth.claims.endMs,
      receiptCount: withBoth.claims.receiptCount,
      chainHeadHash: withBoth.claims.chainHeadHash,
      totals: withBoth.claims.totals,
      prevCheckpointHash: withBoth.claims.prevCheckpointHash,
      countAudience: withBoth.claims.countAudience,
    };
    const handed = { ...withBoth, claims: known };
    assert.equal(oldCheckpoint.verifyCheckpoint(handed), true);
    assert.equal(oldCheckpoint.verifyCheckpointUnderPin(handed, keys.publicKeyPem), true);
    for (const only of ["identifierScope", "timingAudience"] as const) {
      const one = signCheckpoint({ ...claims, [only]: only === "identifierScope" ? "interaction" : "parties" }, keys.privateKeyPem, keys.publicKeyPem);
      assert.equal(oldCheckpoint.verifyCheckpoint(one), false, only);
      const { [only]: _dropped, ...rest } = one.claims;
      assert.equal(oldCheckpoint.verifyCheckpoint({ ...one, claims: rest }), true, only);
    }
    const viewFn = (checkpointMod as { checkpointClaimsFor0210Verifier?: (claims: CheckpointClaims) => CheckpointClaims })
      .checkpointClaimsFor0210Verifier;
    assert.equal(typeof viewFn, "function");
    const view = viewFn!(withBoth.claims);
    assert.equal(view.identifierScope, undefined);
    assert.equal(view.timingAudience, undefined);
    assert.equal(view.countAudience, "parties");
    assert.equal(oldCheckpoint.verifyCheckpoint({ ...withBoth, claims: view }), true);
    assert.equal(oldCheckpoint.verifyCheckpointUnderPin({ ...withBoth, claims: view }, keys.publicKeyPem), true);
    const scopedNote = readFileSync(join(root, "spec", "notes", "scoped-identifiers.md"), "utf8");
    const timingNote = readFileSync(join(root, "spec", "notes", "timing-audience.md"), "utf8");
    const retentionNote = readFileSync(join(root, "spec", "notes", "retention-audience.md"), "utf8");
    for (const note of [scopedNote, timingNote, retentionNote]) {
      assert.equal(note.includes("verifyCheckpoint"), true);
      assert.equal(note.includes("verifyCheckpointUnderPin"), true);
      assert.equal(note.includes("verifyHybridCheckpoint"), true);
      assert.equal(note.includes("verifyCheckpointIgnoringFurtherLabels"), true);
      assert.equal(note.includes("0.21.0"), true);
    }
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const created = oldCose.createHybridPolicy({
      mode: "hybrid",
      issuerId: "scope-timing-0210",
      receiptPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const hybrid = signHybridCheckpoint(
      { ...claims, identifierScope: "interaction", timingAudience: "auditor" },
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const refused = oldCheckpoint.verifyHybridCheckpoint(hybrid, created.policy);
    assert.equal(refused.ok, false);
    const accepted = oldCheckpoint.verifyHybridCheckpoint(
      { ...hybrid, checkpoint: { ...hybrid.checkpoint, claims: viewFn!(hybrid.checkpoint.claims) } },
      created.policy,
    );
    assert.equal(accepted.ok, true);
  });
});

describe("timingAudience", () => {
  it("accepts the three audiences and refuses null or any other value", () => {
    assert.equal(CHECKPOINT_CLAIM.timingAudience, -70112);
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const claims = buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null);
    for (const audience of ["public", "parties", "auditor"] as const) {
      const signed = signCheckpoint({ ...claims, timingAudience: audience }, keys.privateKeyPem, keys.publicKeyPem);
      assert.equal(verifyCheckpoint(signed), true, audience);
      assert.equal(checkpointFromCbor(checkpointToCbor(signed.claims)).timingAudience, audience);
      const moved = audience === "public" ? "auditor" : "public";
      assert.equal(verifyCheckpoint({ ...signed, claims: { ...signed.claims, timingAudience: moved } }), false);
    }
    assert.equal(checkpointClaimRefusal({ ...claims, timingAudience: null as unknown as Role }), "timing-audience-invalid");
    assert.equal(checkpointClaimRefusal({ ...claims, timingAudience: "world" as Role }), "timing-audience-invalid");
    assert.equal(messageOf(() => signCheckpoint({ ...claims, timingAudience: null as unknown as Role }, keys.privateKeyPem, keys.publicKeyPem)), "timing-audience-invalid");
    assert.equal(
      messageOf(() => checkpointFromCbor(mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.timingAudience, "world"))),
      "timing-audience-invalid",
    );
    assert.equal(
      messageOf(() => checkpointFromCbor(mapWith(checkpointToCbor(claims), CHECKPOINT_CLAIM.timingAudience, null))),
      "timing-audience-invalid",
    );
  });

  it("warns timing-audience-exceeded only when the role is outside the stated audience", () => {
    const keys = receipts.generateReceiptKeys();
    const rec = spend(keys);
    const cases: Array<{ audience: Role; role: Role; exceeded: boolean }> = [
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
      const report = run({
        keys,
        receipts: [rec],
        checkpoints: [checkpointFor(keys, [rec], { timingAudience: item.audience })],
        rows: [row("ref-1")],
        verifierRole: item.role,
      });
      const hit = warning(report, "timing-audience-exceeded");
      assert.equal(hit !== undefined, item.exceeded, `${item.role} reading ${item.audience}`);
      assert.equal(finding(report, "timing-audience-exceeded"), undefined);
      if (item.exceeded) {
        assert.equal(report.guarantee, "conditional");
        assert.equal(
          hit?.detail,
          `checkpoint epoch 1 states timingAudience ${item.audience}, and verifier role ${item.role} is outside that audience`,
        );
        assert.deepEqual(skipped(report), [...RECEIPT_TIME_CHECKS]);
      } else {
        assert.equal(report.checksNotRun, undefined);
        assert.equal(report.guarantee, "unconditional");
      }
    }
    const noRole = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec], { timingAudience: "auditor" })],
      rows: [row("ref-1")],
    });
    assert.equal(warning(noRole, "timing-audience-exceeded"), undefined);
    assert.equal(noRole.checksNotRun, undefined);
    const noClaim = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec])],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.equal(warning(noClaim, "timing-audience-exceeded"), undefined);
    assert.equal(noClaim.checksNotRun, undefined);
  });

  it("a verifier outside timingAudience does not pass window membership", () => {
    const keys = receipts.generateReceiptKeys();
    const inside = spend(keys, { timestampMs: T0 + 10 });
    const held = run({
      keys,
      receipts: [inside],
      checkpoints: [checkpointFor(keys, [inside], { timingAudience: "auditor" })],
      rows: [row("ref-1", { timestampMs: T0 + 10 })],
      verifierRole: "public",
    });
    assert.equal(held.ok, true);
    assert.equal(finding(held, "window-coverage"), undefined);
    assert.equal(held.checksNotRun?.some((item) => item.check === "window" && item.reason === TIME_REASON), true);
    assert.equal("checksPassed" in held, false);
    for (const item of held.checksNotRun ?? []) assert.equal("passed" in item, false);
    const text = formatAudit(held);
    assert.equal(text.includes("check-not-run\twindow\t" + TIME_REASON), true);
    assert.equal(text.includes("result\tconditional findings=0\t" + TIME_REASON), true);
    assert.equal(text.includes("result\tbalanced findings=0"), false);
    assert.equal(held.summary.includes("conditional"), true);
    assert.equal(held.summary.includes(TIME_REASON), true);

    const outside = spend(keys, { timestampMs: T0 - 1, nonce: "n-out-----------" });
    const withheld = run({
      keys,
      receipts: [outside],
      checkpoints: [checkpointFor(keys, [outside], { timingAudience: "parties" })],
      rows: [row("ref-1", { timestampMs: T0 })],
      verifierRole: "public",
    });
    assert.equal(finding(withheld, "window-coverage", outside.claims.nonce), undefined);
    assert.equal(skipped(withheld).includes("window"), true);

    const open = run({
      keys,
      receipts: [outside],
      checkpoints: [checkpointFor(keys, [outside], { timingAudience: "public" })],
      rows: [row("ref-1", { timestampMs: T0 })],
      verifierRole: "public",
    });
    assert.ok(finding(open, "window-coverage", outside.claims.nonce));
    assert.equal(open.checksNotRun, undefined);
  });

  it("still runs the chain, and does not run or pass the checks that read receipt timestampMs", () => {
    const keys = receipts.generateReceiptKeys();
    const broken = spend(keys, { prevReceiptHash: TEST_HASH });
    const chain = run({
      keys,
      receipts: [broken],
      checkpoints: [checkpointFor(keys, [broken], { timingAudience: "auditor" })],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.ok(finding(chain, "receipt-chain-break"));
    assert.deepEqual(skipped(chain), [...RECEIPT_TIME_CHECKS]);
    assert.equal(chain.checksNotRun?.every((item) => item.reason === TIME_REASON), true);

    const counted = spend(keys);
    const badCount = checkpointFor(keys, [counted], { timingAudience: "auditor", receiptCount: 0 });
    const countHeld = run({
      keys,
      receipts: [counted],
      checkpoints: [badCount],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.equal(finding(countHeld, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    assert.equal(skipped(countHeld).includes("count"), true);
    const countOpen = run({
      keys,
      receipts: [counted],
      checkpoints: [checkpointFor(keys, [counted], { timingAudience: "public", receiptCount: 0 })],
      rows: [row("ref-1")],
      verifierRole: "auditor",
    });
    assert.ok(finding(countOpen, "checkpoint-total-mismatch", "epoch-1-count"));

    const badTotals = checkpointFor(keys, [counted], { timingAudience: "auditor", totals: { USD: "9" } });
    const totalsHeld = run({
      keys,
      receipts: [counted],
      checkpoints: [badTotals],
      rows: [row("ref-1")],
      verifierRole: "parties",
    });
    assert.equal(finding(totalsHeld, "checkpoint-total-mismatch", "epoch-1"), undefined);
    const totalsOpen = run({
      keys,
      receipts: [counted],
      checkpoints: [checkpointFor(keys, [counted], { timingAudience: "parties", totals: { USD: "9" } })],
      rows: [row("ref-1")],
      verifierRole: "auditor",
    });
    assert.ok(finding(totalsOpen, "checkpoint-total-mismatch", "epoch-1"));

    const badHead = checkpointFor(keys, [counted], { timingAudience: "auditor", chainHeadHash: TEST_HASH });
    const headHeld = run({
      keys,
      receipts: [counted],
      checkpoints: [badHead],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.equal(finding(headHeld, "checkpoint-head-mismatch"), undefined);
    const headOpen = run({
      keys,
      receipts: [counted],
      checkpoints: [checkpointFor(keys, [counted], { timingAudience: "public", chainHeadHash: TEST_HASH })],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.ok(finding(headOpen, "checkpoint-head-mismatch"));

    const r1 = spend(keys, { nonce: "n0--------------", timestampMs: T0 + 1_000, x402PaymentRef: "ref-a" });
    const r2 = spend(keys, {
      nonce: "n1--------------",
      timestampMs: T0 + 10_000,
      x402PaymentRef: "ref-b",
      prevReceiptHash: receiptHash(r1),
    });
    const cp1 = checkpointFor(keys, [r1], { timingAudience: "auditor" }, { start: T0, end: T0 + 10_000 });
    const cp2 = checkpointFor(
      keys,
      [r2],
      { timingAudience: "auditor" },
      { start: T0 + 20_000, end: T0 + 30_000, epoch: 2, prev: checkpointHash(cp1) },
    );
    const adjacent = audit({
      receipts: [r1, r2],
      checkpoints: [cp1, cp2],
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      verifierRole: "public",
    });
    assert.ok(finding(adjacent, "window-coverage", "epoch-2-adjacent"));
    assert.equal(finding(adjacent, "window-coverage", r2.claims.nonce), undefined);
    assert.equal(finding(adjacent, "receipt-chain-break"), undefined);
    assert.deepEqual(skipped(adjacent), [...RECEIPT_TIME_CHECKS]);
    const adjacentOpen = audit({
      receipts: [r1, r2],
      checkpoints: [
        checkpointFor(keys, [r1], { timingAudience: "public" }, { start: T0, end: T0 + 10_000 }),
        checkpointFor(keys, [r2], { timingAudience: "public" }, { start: T0 + 20_000, end: T0 + 30_000, epoch: 2, prev: checkpointHash(cp1) }),
      ],
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      verifierRole: "public",
    });
    assert.ok(finding(adjacentOpen, "window-coverage", r2.claims.nonce));

    const linked2 = spend(keys, {
      nonce: "n1--------------",
      timestampMs: T0 + 11_000,
      x402PaymentRef: "ref-b",
      prevReceiptHash: receiptHash(r1),
    });
    const first = checkpointFor(keys, [r1], { timingAudience: "auditor" }, { start: T0, end: T0 + 10_000 });
    const second = checkpointFor(
      keys,
      [linked2],
      { timingAudience: "auditor", prevCheckpointHash: null },
      { start: T0 + 10_000, end: T0 + 20_000, epoch: 2, prev: checkpointHash(first) },
    );
    const linked = audit({
      receipts: [r1, linked2],
      checkpoints: [first, second],
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      verifierRole: "public",
    });
    assert.ok(finding(linked, "checkpoint-total-mismatch", "checkpoint-chain-1"));
    assert.equal(finding(linked, "window-coverage", "epoch-2-adjacent"), undefined);
  });

  it("does not use receipt time for the ref sieve, the boundary, or manifest expiry", () => {
    const keys = receipts.generateReceiptKeys();
    const unnamed = spend(keys, { x402PaymentRef: "not-on-extract", timestampMs: T0 + 10 });
    const heldSieve = run({
      keys,
      receipts: [unnamed],
      checkpoints: [checkpointFor(keys, [unnamed], { timingAudience: "auditor" })],
      rows: [row("other-row")],
      verifierRole: "public",
    });
    assert.equal(finding(heldSieve, "receipt-without-settlement"), undefined);
    assert.ok(finding(heldSieve, "settlement-without-receipt"));
    assert.equal(skipped(heldSieve).includes("step 5 ref sieve"), true);
    const openSieve = run({
      keys,
      receipts: [unnamed],
      checkpoints: [checkpointFor(keys, [unnamed], { timingAudience: "public" })],
      rows: [row("other-row")],
      verifierRole: "public",
    });
    assert.ok(finding(openSieve, "receipt-without-settlement"));

    const merchant = generateManifestKeys();
    const late = signManifest(
      {
        description: "already expired",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 - 1,
        payee: "q",
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const rec = spend(keys, { manifestHash: manifestHash(late), noManifest: false, timestampMs: T0 });
    const heldTerms = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec], { timingAudience: "auditor" })],
      rows: [row("ref-1")],
      verifierRole: "public",
      manifest: late,
      manifestKey: merchant.publicKeyPem,
    });
    assert.equal(finding(heldTerms, "manifest-terms-mismatch"), undefined);
    assert.equal(skipped(heldTerms).includes("step 4 manifest terms"), true);
    const openTerms = run({
      keys,
      receipts: [rec],
      checkpoints: [checkpointFor(keys, [rec], { timingAudience: "public" })],
      rows: [row("ref-1")],
      verifierRole: "public",
      manifest: late,
      manifestKey: merchant.publicKeyPem,
    });
    assert.ok(finding(openTerms, "manifest-terms-mismatch"));

    const short = signManifest(
      {
        description: "wrong amount",
        amount: "2",
        currency: "USD",
        acceptanceCriteriaHash: TEST_HASH,
        cancelCondition: "none",
        expiresAtMs: T0 - 1,
        payee: "q",
      },
      merchant.privateKeyPem,
      merchant.publicKeyPem,
    );
    const amountRec = spend(keys, { manifestHash: manifestHash(short), noManifest: false });
    const amountStill = run({
      keys,
      receipts: [amountRec],
      checkpoints: [checkpointFor(keys, [amountRec], { timingAudience: "auditor" })],
      rows: [row("ref-1")],
      verifierRole: "public",
      manifest: short,
      manifestKey: merchant.publicKeyPem,
    });
    assert.ok(finding(amountStill, "manifest-terms-mismatch"));
    assert.equal(finding(amountStill, "manifest-terms-mismatch")?.detail.includes("amount"), true);
  });

  it("records the warning and the skipped checks on the window that excludes the role", () => {
    const keys = receipts.generateReceiptKeys();
    const rail = generateExtractKeys();
    const start = T0;
    const mid = T0 + 3_600_000;
    const far = mid + 3_600_000;
    const r0 = spend(keys, { nonce: "w0--------------", timestampMs: start + 1_800_000, x402PaymentRef: "x402-w0" });
    const r1 = spend(keys, {
      nonce: "w1--------------",
      timestampMs: mid + 1_800_000,
      x402PaymentRef: "x402-w1",
      prevReceiptHash: receiptHash(r0),
    });
    const cp0 = checkpointFor(keys, [r0], { timingAudience: "parties", identifierScope: "interaction" }, { start, end: mid });
    const cp1 = checkpointFor(
      keys,
      [r1],
      { timingAudience: "public" },
      { start: mid, end: far, epoch: 2, prev: checkpointHash(cp0) },
    );
    const extract = (from: number, to: number, ref: string, ts: number) =>
      signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: from,
          windowEndMs: to,
          settlements: [{ ref, amount: "1", currency: "USD", timestampMs: ts, beneficiary: "q" }],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    const report = auditWindows({
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: far,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      verifierRole: "public",
      requireIdentifierScope: true,
      windows: [
        { receipts: [r0], checkpoints: [cp0], extract: extract(start, mid, "x402-w0", start + 1_800_000) },
        { receipts: [r1], checkpoints: [cp1], extract: extract(mid, far, "x402-w1", mid + 1_800_000) },
      ],
    });
    assert.equal(report.windows[0]?.warnings.some((item) => item.code === "timing-audience-exceeded"), true);
    assert.deepEqual(report.windows[0]?.checksNotRun?.map((item) => item.check), [...RECEIPT_TIME_CHECKS]);
    assert.equal(report.windows[0]?.warnings.some((item) => item.code === "identifier-scope-unstated"), false);
    assert.equal(report.windows[1]?.warnings.some((item) => item.code === "timing-audience-exceeded"), false);
    assert.equal(report.windows[1]?.checksNotRun, undefined);
    assert.equal(report.windows[1]?.warnings.some((item) => item.code === "identifier-scope-unstated"), true);
    assert.equal(report.guarantee, "conditional");
  });

  it("a forged checkpoint does not withhold checks when no issuer pin is set", () => {
    const attacker = receipts.generateReceiptKeys();
    const inside = spend(attacker, { timestampMs: T0, nonce: "n-inside--------", x402PaymentRef: "ref-in" });
    const outside = spend(attacker, {
      timestampMs: T0 - 1,
      nonce: "n-outside-------",
      x402PaymentRef: "ref-out",
      prevReceiptHash: receiptHash(inside),
    });
    const forged = checkpointFor(attacker, [inside], { timingAudience: "auditor", receiptCount: 0 });
    const report = run({
      keys: attacker,
      receipts: [inside, outside],
      checkpoints: [forged],
      rows: [row("ref-in"), row("ref-out", { timestampMs: T0 - 1 })],
      verifierRole: "public",
      issuerPem: null,
    });
    assert.notEqual(finding(report, "window-coverage", outside.claims.nonce), undefined);
    assert.notEqual(finding(report, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    assert.equal(report.checksNotRun, undefined);
  });

  it("a pinned checkpoint that excludes the role withholds the checks and is not a pass", () => {
    const keys = receipts.generateReceiptKeys();
    const inside = spend(keys, { timestampMs: T0 });
    const report = run({
      keys,
      receipts: [inside],
      checkpoints: [checkpointFor(keys, [inside], { timingAudience: "auditor", receiptCount: 0 })],
      rows: [row("ref-1")],
      verifierRole: "public",
    });
    assert.equal(report.guarantee, "conditional");
    assert.deepEqual(skipped(report), [...RECEIPT_TIME_CHECKS]);
    assert.equal(skipped(report).every((check) => (report.checksNotRun ?? []).find((item) => item.check === check)?.reason === TIME_REASON), true);
    assert.notEqual(warning(report, "timing-audience-exceeded"), undefined);
    assert.equal(finding(report, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    const note = readFileSync(join(root, "spec", "notes", "timing-audience.md"), "utf8");
    assert.equal(note.includes("usable issuer pin"), true);
    assert.equal(note.includes("only for that checkpoint's window"), true);
  });

  it("an unpinned forged checkpoint does not hide a pinned checkpoint's checks", () => {
    const honest = receipts.generateReceiptKeys();
    const attacker = receipts.generateReceiptKeys();
    const outside = spend(honest, { timestampMs: T0 - 1 });
    const honestCp = checkpointFor(honest, [outside], { timingAudience: "public" });
    const forged = checkpointFor(
      attacker,
      [],
      { timingAudience: "auditor", receiptCount: 0 },
      { start: T0 - 10_000, end: T0, epoch: 2, prev: checkpointHash(honestCp) },
    );
    const report = run({
      keys: honest,
      receipts: [outside],
      checkpoints: [honestCp, forged],
      rows: [row("ref-1", { timestampMs: T0 - 1 })],
      verifierRole: "public",
      window: { start: T0 - 10_000, end: T0 + 10_000 },
    });
    assert.notEqual(finding(report, "window-coverage", outside.claims.nonce), undefined);
    assert.equal(report.checksNotRun, undefined);
  });

  it("withholds receipt-time checks only for the trusted checkpoints that exclude the role", () => {
    const keys = receipts.generateReceiptKeys();
    const first = spend(keys, { timestampMs: T0, nonce: "n1--------------", x402PaymentRef: "ref-1" });
    const second = spend(keys, {
      timestampMs: T0 + 10_000,
      nonce: "n2--------------",
      x402PaymentRef: "ref-2",
      prevReceiptHash: receiptHash(first),
    });
    const open = checkpointFor(keys, [first], { timingAudience: "public", receiptCount: 0 }, { start: T0, end: T0 + 10_000, epoch: 1 });
    const closed = checkpointFor(
      keys,
      [second],
      { timingAudience: "auditor", receiptCount: 0 },
      { start: T0 + 10_000, end: T0 + 20_000, epoch: 2, prev: checkpointHash(open) },
    );
    const report = run({
      keys,
      receipts: [first, second],
      checkpoints: [open, closed],
      rows: [row("ref-1"), row("ref-2", { timestampMs: T0 + 10_000 })],
      verifierRole: "public",
      window: { start: T0, end: T0 + 20_000 },
    });
    assert.notEqual(finding(report, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    assert.equal(finding(report, "checkpoint-total-mismatch", "epoch-2-count"), undefined);
    assert.notEqual(warning(report, "timing-audience-exceeded"), undefined);
    assert.equal(report.guarantee, "conditional");
    assert.equal(
      (report.checksNotRun ?? []).some(
        (item) => item.check === "count" && item.window?.includes(checkpointHash(closed)),
      ),
      true,
    );
    assert.equal(
      (report.checksNotRun ?? []).some((item) => item.window?.includes(checkpointHash(open))),
      false,
    );
    // The JSON form of this report, with a window-scoped checksNotRun item, meets the published schema.
    assertSchema(toFindingObject(report));
  });

  it("does not read receipt timestampMs when manifest expiry is withheld", () => {
    let reads = 0;
    const record = {
      claims: {
        amount: "9",
        currency: "EUR",
        payee: "other",
        get timestampMs() {
          reads += 1;
          return 50;
        },
      },
    };
    const broken = SPEND_PROFILE.terms(
      record as never,
      { amount: "1", currency: "USD", expiresAtMs: 10, payee: "q" },
      { omitReceiptTime: true },
    );
    assert.equal(reads, 0);
    assert.equal(broken.some((line) => line.includes("amount")), true);
    assert.equal(broken.some((line) => line.includes("currency")), true);
    assert.equal(broken.some((line) => line.includes("payee")), true);
    assert.equal(broken.some((line) => line.startsWith("settled at ")), false);
  });

  it("does not warn timing-audience-exceeded from a carried key when no issuer pin is set", () => {
    const attacker = receipts.generateReceiptKeys();
    const inside = spend(attacker, { timestampMs: T0 });
    const report = run({
      keys: attacker,
      receipts: [inside],
      checkpoints: [checkpointFor(attacker, [inside], { timingAudience: "auditor" })],
      rows: [row("ref-1")],
      verifierRole: "public",
      issuerPem: null,
    });
    assert.equal(warning(report, "timing-audience-exceeded"), undefined);
    assert.equal(report.checksNotRun, undefined);
  });

  it("two trusted checkpoints of one epoch do not share a withheld audience", () => {
    const keys = receipts.generateReceiptKeys();
    const first = spend(keys, { timestampMs: T0 + 1, nonce: "n1--------------", x402PaymentRef: "ref-1" });
    const second = spend(keys, {
      timestampMs: T0 + 2,
      nonce: "n2--------------",
      x402PaymentRef: "ref-2",
      prevReceiptHash: receiptHash(first),
    });
    const open = checkpointFor(
      keys,
      [first],
      { timingAudience: "public", receiptCount: 0 },
      { start: T0, end: T0 + 10_000, epoch: 1 },
    );
    const closed = checkpointFor(
      keys,
      [second],
      { timingAudience: "auditor", receiptCount: 0 },
      { start: T0, end: T0 + 10_000, epoch: 1, prev: checkpointHash(open) },
    );
    const report = run({
      keys,
      receipts: [first, second],
      checkpoints: [open, closed],
      rows: [row("ref-1", { timestampMs: T0 + 1 }), row("ref-2", { timestampMs: T0 + 2 })],
      verifierRole: "public",
    });
    assert.notEqual(finding(report, "equivocation"), undefined);
    assert.notEqual(finding(report, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    assert.equal(finding(report, "checkpoint-total-mismatch", "epoch-1"), undefined);
    const windows = (report.checksNotRun ?? []).map((item) => item.window);
    assert.equal(windows.some((window) => window?.includes(checkpointHash(closed))), true);
    assert.equal(windows.some((window) => window?.includes(checkpointHash(open))), false);
  });

  it("mixed audiences place a receipt by the checkpoint chain, not by its timestamp", () => {
    const keys = receipts.generateReceiptKeys();
    const openReceipt = spend(keys, {
      timestampMs: T0 + 15_000,
      nonce: "n-open----------",
      x402PaymentRef: "ref-open",
    });
    const closedReceipt = spend(keys, {
      timestampMs: T0 + 15_000,
      nonce: "n-closed--------",
      x402PaymentRef: "ref-closed",
      prevReceiptHash: receiptHash(openReceipt),
    });
    const open = checkpointFor(
      keys,
      [openReceipt],
      { timingAudience: "public", receiptCount: 0 },
      { start: T0, end: T0 + 10_000, epoch: 1 },
    );
    const closed = checkpointFor(
      keys,
      [closedReceipt],
      { timingAudience: "auditor", receiptCount: 0 },
      { start: T0 + 10_000, end: T0 + 20_000, epoch: 2, prev: checkpointHash(open) },
    );
    const report = run({
      keys,
      receipts: [openReceipt, closedReceipt],
      checkpoints: [open, closed],
      rows: [
        row("ref-open", { timestampMs: T0 + 15_000 }),
        row("ref-closed", { timestampMs: T0 + 15_000 }),
      ],
      verifierRole: "public",
      window: { start: T0, end: T0 + 20_000 },
    });
    assert.notEqual(finding(report, "checkpoint-total-mismatch", "epoch-1-count"), undefined);
    assert.equal(finding(report, "checkpoint-total-mismatch", "epoch-2-count"), undefined);
    assert.equal(
      (report.checksNotRun ?? []).some(
        (item) => item.check === "count" && item.window?.includes(checkpointHash(closed)),
      ),
      true,
    );
  });

  it("an unreadable issuer pin does not let a carried key withhold checks", () => {
    const attacker = receipts.generateReceiptKeys();
    const outside = spend(attacker, { timestampMs: T0 - 1 });
    const forged = checkpointFor(attacker, [outside], { timingAudience: "auditor" });
    const report = run({
      keys: attacker,
      receipts: [outside],
      checkpoints: [forged],
      rows: [row("ref-1", { timestampMs: T0 - 1 })],
      verifierRole: "public",
      issuerPem: "not-a-key",
    });
    assert.notEqual(finding(report, "window-coverage", outside.claims.nonce), undefined);
    assert.equal(report.checksNotRun, undefined);
  });
});

describe("pq-hybrid coverage", () => {
  it("refuses a pq-hybrid checkpoint whose identifierScope or timingAudience was removed or changed", () => {
    if (!requirePositiveRuntime()) return;
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "scope-timing",
      receiptPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
      checkpointPairs: [{ ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }],
    });
    assert.equal(created.ok, true);
    if (!created.ok) return;
    const rec = spend(ed);
    const claims: CheckpointClaims = {
      ...buildCheckpointClaims(1, [rec], T0, T0 + 10_000, null),
      identifierScope: "interaction",
      timingAudience: "parties",
    };
    const signed = signHybridCheckpoint(claims, classic, pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
    assert.deepEqual(verifyHybridCheckpoint(signed, created.policy), { ok: true });
    assert.equal(verifyCheckpoint(signed.checkpoint, ed.publicKeyPem), true);

    const changedScope = {
      ...signed,
      checkpoint: {
        ...signed.checkpoint,
        claims: { ...signed.checkpoint.claims, identifierScope: "domain" as const },
      },
    };
    assert.equal(changedScope.checkpoint.coseHex, signed.checkpoint.coseHex);
    assert.equal(changedScope.pqCoseHex, signed.pqCoseHex);
    const scopeRefused = verifyHybridCheckpoint(changedScope, created.policy);
    assert.equal(scopeRefused.ok, false);
    if (!scopeRefused.ok) {
      assert.equal(scopeRefused.code, "pq-suite-mismatch");
      assert.equal(scopeRefused.detail, "claims");
    }

    const withoutScope = { ...signed.checkpoint.claims };
    delete withoutScope.identifierScope;
    const removedScope = verifyHybridCheckpoint(
      { ...signed, checkpoint: { ...signed.checkpoint, claims: withoutScope } },
      created.policy,
    );
    assert.equal(removedScope.ok, false);
    if (!removedScope.ok) assert.equal(removedScope.detail, "claims");

    const changedTiming = {
      ...signed,
      checkpoint: {
        ...signed.checkpoint,
        claims: { ...signed.checkpoint.claims, timingAudience: "auditor" as const },
      },
    };
    const timingRefused = verifyHybridCheckpoint(changedTiming, created.policy);
    assert.equal(timingRefused.ok, false);
    if (!timingRefused.ok) assert.equal(timingRefused.detail, "claims");

    const withoutTiming = { ...signed.checkpoint.claims };
    delete withoutTiming.timingAudience;
    const removedTiming = verifyHybridCheckpoint(
      { ...signed, checkpoint: { ...signed.checkpoint, claims: withoutTiming } },
      created.policy,
    );
    assert.equal(removedTiming.ok, false);
    if (!removedTiming.ok) assert.equal(removedTiming.detail, "claims");
  });
});

describe("notes and finding codes", () => {
  it("the notes state the construction, the refusals, and which checks read receipt time", () => {
    const scoped = readFileSync(join(root, "spec", "notes", "scoped-identifiers.md"), "utf8");
    const timing = readFileSync(join(root, "spec", "notes", "timing-audience.md"), "utf8");
    const controls = readFileSync(join(root, "spec", "notes", "control-fields.md"), "utf8");
    assert.equal(scoped.includes("This note is not a posted draft."), true);
    assert.equal(scoped.includes("HMAC-SHA-256"), true);
    assert.equal(scoped.includes("cedulon-scoped-identifier-v1"), true);
    assert.equal(scoped.includes("identifier-scope-invalid"), true);
    assert.equal(scoped.includes("identifier-scope-unstated"), true);
    assert.equal(scoped.includes("identifier-scope-global"), true);
    assert.equal(scoped.includes("Only the domain can resolve an identifier, and it discloses the mapping in a dispute."), true);
    assert.equal(scoped.includes("Step 8 does not read `payee`."), true);
    assert.equal(scoped.includes("beneficiary-mismatch"), true);
    assert.equal(scoped.includes("the same scoped text must be used on both sides"), true);
    assert.equal(timing.includes("timing-audience-invalid"), true);
    assert.equal(timing.includes("timing-audience-exceeded"), true);
    assert.equal(timing.includes("does not report a pass"), true);
    assert.equal(timing.includes("Handing out receipts one by one reveals a count."), true);
    assert.equal(timing.includes("receipt `timestampMs`"), true);
    assert.equal(controls.includes("identifierScope"), true);
    assert.equal(controls.includes("-70111"), true);
    assert.equal(controls.includes("timingAudience"), true);
    assert.equal(controls.includes("-70112"), true);
    assert.equal(controls.includes("identifier-scope-unstated"), true);
    assert.equal(controls.includes("timing-audience-exceeded"), true);
    for (const code of ["identifier-scope-unstated", "identifier-scope-global", "timing-audience-exceeded"]) {
      assert.equal(FINDING_CODES.includes(code as (typeof FINDING_CODES)[number]), true, code);
    }
    assert.equal(FINDING_CODES.includes("identifier-scope-invalid" as (typeof FINDING_CODES)[number]), false);
    assert.equal(FINDING_CODES.includes("timing-audience-invalid" as (typeof FINDING_CODES)[number]), false);
  });

  it("names the open checkpoint's count, totals, and head when its chain segment cannot be authenticated", () => {
    const keys = receipts.generateReceiptKeys();
    const closedReceipt = spend(keys, { nonce: "closed----------", x402PaymentRef: "ref-closed" });
    const openReceipt = spend(keys, {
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
    const report = run({
      keys,
      receipts: [closedReceipt, openReceipt],
      checkpoints: [closed, open],
      rows: [row("ref-closed"), row("ref-open", { timestampMs: T0 + 20_000 })],
      window: { start: T0, end: T0 + 30_000 },
      verifierRole: "public",
    });
    const openWindow = `epoch-2:${checkpointHash(open)}`;
    const skipped = (report.checksNotRun ?? []).filter((item) => item.window === openWindow);
    for (const check of ["count", "totals", "checkpoint head"]) {
      const item = skipped.find((row) => row.check === check);
      assert.ok(item, check);
      assert.equal(item.reason.includes("previous checkpoint is not in the set"), true);
      assert.equal(item.reason === "pass", false);
    }
  });

  it("withholds every receipt time when a withheld checkpoint's chain segment cannot be authenticated", () => {
    const keys = receipts.generateReceiptKeys();
    const firstReceipt = spend(keys, { nonce: "first-----------", x402PaymentRef: "ref-first" });
    const hiddenReceipt = spend(keys, {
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
    const report = run({
      keys,
      receipts: [firstReceipt, hiddenReceipt],
      checkpoints: [first, withheld],
      rows: [row("ref-first"), row("ref-hidden", { timestampMs: T0 + 20_000 })],
      window: { start: T0, end: T0 + 30_000 },
      verifierRole: "public",
    });
    // Which records the withheld window covers cannot be told without its chain, so no receipt
    // time may be used: the time checks are reported as not run for the whole audit.
    const wholeAudit = (report.checksNotRun ?? []).filter((item) => item.window === undefined);
    assert.ok(wholeAudit.length > 0, JSON.stringify(report.checksNotRun));
  });

  it("withholds every receipt time when a middle receipt is missing under a mixed timing audience", () => {
    const keys = receipts.generateReceiptKeys();
    const firstReceipt = spend(keys, { nonce: "first-----------", x402PaymentRef: "ref-first" });
    const middle = spend(keys, {
      nonce: "middle----------",
      x402PaymentRef: "ref-middle",
      timestampMs: T0 + 10_000,
      prevReceiptHash: receiptHash(firstReceipt),
    });
    const later = spend(keys, {
      nonce: "later-----------",
      x402PaymentRef: "ref-later",
      timestampMs: T0 + 20_000,
      prevReceiptHash: receiptHash(middle),
    });
    const open = checkpointFor(keys, [firstReceipt], { timingAudience: "public" });
    const withheld = checkpointFor(
      keys,
      [middle, later],
      { timingAudience: "auditor" },
      { start: T0 + 10_000, end: T0 + 30_000, epoch: 2, prev: checkpointHash(open) },
    );
    const report = run({
      keys,
      receipts: [firstReceipt, later],
      checkpoints: [open, withheld],
      rows: [row("ref-first"), row("ref-later", { timestampMs: T0 + 20_000 })],
      window: { start: T0, end: T0 + 30_000 },
      verifierRole: "public",
    });
    const wholeAudit = (report.checksNotRun ?? []).filter((item) => item.window === undefined);
    assert.ok(wholeAudit.length > 0, JSON.stringify(report.checksNotRun));
    assert.equal(wholeAudit.some((item) => item.reason === TIME_REASON), true);
    assert.equal(
      (report.checksNotRun ?? []).some((item) => item.reason === "pass"),
      false,
    );
  });

  it("says conditional on the multi-window summary when a window's time checks did not run", () => {
    const keys = receipts.generateReceiptKeys();
    const rail = generateExtractKeys();
    const start = T0;
    const mid = T0 + 3_600_000;
    const far = mid + 3_600_000;
    const r0 = spend(keys, { nonce: "w0--------------", timestampMs: start + 1_800_000, x402PaymentRef: "x402-w0" });
    const r1 = spend(keys, {
      nonce: "w1--------------",
      timestampMs: mid + 1_800_000,
      x402PaymentRef: "x402-w1",
      prevReceiptHash: receiptHash(r0),
    });
    const cp0 = checkpointFor(keys, [r0], { timingAudience: "parties" }, { start, end: mid });
    const cp1 = checkpointFor(
      keys,
      [r1],
      { timingAudience: "public" },
      { start: mid, end: far, epoch: 2, prev: checkpointHash(cp0) },
    );
    const extract = (from: number, to: number, ref: string, ts: number) =>
      signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: from,
          windowEndMs: to,
          settlements: [{ ref, amount: "1", currency: "USD", timestampMs: ts, beneficiary: "q" }],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    const report = auditWindows({
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: far,
      },
      issuerTrust: { publicKeyPem: keys.publicKeyPem },
      verifierRole: "public",
      windows: [
        { receipts: [r0], checkpoints: [cp0], extract: extract(start, mid, "x402-w0", start + 1_800_000) },
        { receipts: [r1], checkpoints: [cp1], extract: extract(mid, far, "x402-w1", mid + 1_800_000) },
      ],
    });
    assert.equal(report.summary.includes("conditional"), true);
    assert.equal(report.summary.includes(TIME_REASON), true);
    assert.equal(report.summary === "audit: balanced", false);
    const printed = formatWindows(report);
    assert.equal(printed.includes("result\tconditional findings=0\t"), true);
    assert.equal(printed.includes(TIME_REASON), true);
  });
});
