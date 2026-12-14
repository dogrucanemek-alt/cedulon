/**
 * Erasure record. Each accepted case sits beside a refusal.
 * Positive ML-DSA cases run when the runtime has the algorithm.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  AUDIT_MAX_CHECKPOINTS,
  AUDIT_MAX_RECEIPTS,
  ERASURE_TRUSTED_TIME_SKEW_MS,
  FINDING_CODES,
  HYBRID_AUDIT_HEX_BUDGET,
  audit,
  auditWindows,
  formatAudit,
  type AuditReport,
} from "@cedulon/audit";
import {
  anchoredExtractOctets,
  buildCheckpointClaims,
  signCheckpoint,
  signHybridCheckpoint,
  type ExtractAnchorSource,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_ERASURE_RECORD,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  decodeProtectedHeader,
  hexToBytes,
  pemPqSigner,
  pemSigner,
  pqRuntimeAccounting,
  type HybridPolicy,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import {
  RECEIPT_CLAIM,
  keyThumbprint,
  presentBlindedReceipt,
  receiptHash,
  signBlindedReceipt,
  signReceipt,
  signErasureRecord,
  signErasureRecordUnchecked,
  signHybridBlindedReceipt,
  verifyErasureRecord,
  type ErasureClaims,
  type ErasureRecord,
  type SignedReceipt,
  type SpendReceiptClaims,
} from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type RailSettlement } from "@cedulon/x402-adapter";
import {
  RETENTION_UNTIL_MS,
  WINDOW_END_MS,
  WINDOW_START_MS,
  buildWorkedExample,
  hybridPolicyConfig,
} from "../examples/worked-10try/run.ts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { anchorOverOctets } from "./helpers/time-anchor-baseline.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const T0 = 1_700_000_000_000;
const AUD = "recipient-1";
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);

function keyOf(inner: Uint8Array): number {
  const decoded = decodeCbor(inner);
  if (!Array.isArray(decoded) || typeof decoded[2] !== "number") throw new Error("disclosure-shape");
  return decoded[2];
}

function spend(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  return {
    payer: "payer-1",
    payee: "payee-1",
    amount: "10",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-erasure-1",
    timestampMs: T0 + 1_000,
    nonce: "n-erasure-1-----",
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

function codesOf(report: AuditReport, kind: "findings" | "warnings"): string[] {
  return report[kind].map((item) => item.code).sort();
}

describe("erasure record bounds", () => {
  it("appends the erasure codes and refuses an oversized list by name", () => {
    assert.equal(FINDING_CODES.length, 103);
    assert.equal(FINDING_CODES.at(-4), "claim-erased");
    assert.equal(FINDING_CODES.at(-3), "erasure-of-financial-claim");
    assert.equal(FINDING_CODES.at(-2), "erasure-record-unmatched");
    assert.equal(FINDING_CODES.at(-1), "erasure-record-invalid");
    assert.equal(ERASURE_TRUSTED_TIME_SKEW_MS, 5 * 60 * 1000);
    assert.equal(AUDIT_MAX_CHECKPOINTS, 256);
    assert.throws(
      () => audit({ receipts: [], checkpoints: [], erasureRecords: Array.from({ length: 257 }, () => null) }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /erasureRecords/);
        assert.equal((err as { code?: string }).code, "audit-too-large");
        return true;
      },
    );
    assert.doesNotThrow(() => audit({ receipts: [], checkpoints: [], erasureRecords: 1 }));
    assert.doesNotThrow(() => audit({ receipts: [], checkpoints: [], erasureRecords: null }));
  });

  it("does not read a 257th erasure record through an index getter", () => {
    let reads = 0;
    const records = new Array<unknown>(AUDIT_MAX_CHECKPOINTS + 1);
    for (let i = 0; i < records.length; i += 1) {
      Object.defineProperty(records, String(i), {
        enumerable: true,
        configurable: true,
        get() {
          reads += 1;
          return null;
        },
      });
    }
    assert.throws(
      () => audit({ receipts: [], checkpoints: [], erasureRecords: records }),
      (err: unknown) => (err as { code?: string }).code === "audit-too-large",
    );
    assert.equal(reads, 0);
  });

  it("auditWindows checks the receipt bound before reading receipts", () => {
    let reads = 0;
    const receipts = new Array<unknown>(AUDIT_MAX_RECEIPTS + 1);
    for (let i = 0; i < receipts.length; i += 1) {
      Object.defineProperty(receipts, String(i), {
        enumerable: true,
        configurable: true,
        get() {
          reads += 1;
          return {};
        },
      });
    }
    assert.throws(
      () => auditWindows({ windows: [{ receipts: receipts as never, checkpoints: [], extract: { body: {} } as never }] }),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, new RegExp(`receipts ${AUDIT_MAX_RECEIPTS + 1}`));
        return true;
      },
    );
    assert.equal(reads, 0);
  });

  it("reads an own enumerable erasureRecords getter once and does not read a hidden one", () => {
    const readsOf = (enumerable: boolean, run: (input: object) => void): number => {
      let reads = 0;
      const input = { receipts: [] as never[], checkpoints: [] as never[], windows: [] as never[] };
      Object.defineProperty(input, "erasureRecords", {
        enumerable,
        configurable: true,
        get() {
          reads += 1;
          return undefined;
        },
      });
      run(input);
      return reads;
    };
    assert.equal(readsOf(true, (input) => audit(input as never)), 1);
    assert.equal(readsOf(false, (input) => audit(input as never)), 0);
    assert.equal(readsOf(true, (input) => auditWindows(input as never)), 1);
    assert.equal(readsOf(false, (input) => auditWindows(input as never)), 0);
  });

  it("does not read receipt elements behind a getter before the receipt bound", () => {
    let reads = 0;
    const receipts = new Array<unknown>(AUDIT_MAX_RECEIPTS + 1);
    for (let i = 0; i < receipts.length; i += 1) {
      Object.defineProperty(receipts, String(i), {
        enumerable: true,
        configurable: true,
        get() {
          reads += 1;
          return {};
        },
      });
    }
    const window = { checkpoints: [] as never[], extract: { body: {} } as never };
    Object.defineProperty(window, "receipts", {
      enumerable: true,
      configurable: true,
      get() {
        return receipts;
      },
    });
    assert.throws(
      () => auditWindows({ windows: [window as never] }),
      (err: unknown) => (err as { code?: string }).code === "audit-too-large",
    );
    assert.equal(reads, 0);
  });

  it("does not read a checkpoint element before refusing 257 checkpoints", () => {
    let reads = 0;
    const trapping = (): unknown[] => {
      const checkpoints = new Array<unknown>(AUDIT_MAX_CHECKPOINTS + 1);
      for (let i = 0; i < checkpoints.length; i += 1) {
        Object.defineProperty(checkpoints, String(i), {
          enumerable: true,
          configurable: true,
          get() {
            reads += 1;
            return {};
          },
        });
      }
      return checkpoints;
    };
    const listed = trapping();
    assert.throws(
      () => audit({ receipts: [], checkpoints: listed as never, timeAnchor: { otsProofHex: "aa" } }),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /checkpoints/);
        return true;
      },
    );
    assert.equal(reads, 0);
    reads = 0;
    const checkpoints = trapping();
    const window = { receipts: [] as never[], extract: { body: {} } as never };
    Object.defineProperty(window, "checkpoints", {
      enumerable: true,
      configurable: true,
      get() {
        return checkpoints;
      },
    });
    assert.throws(
      () => auditWindows({ windows: [window as never], timeAnchor: { otsProofHex: "aa" } }),
      (err: unknown) => {
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match((err as Error).message, /checkpoints/);
        return true;
      },
    );
    assert.equal(reads, 0);
  });
});

describe("erasure record", () => {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  let pqPublic = "";
  let pqPrivate = "";
  let policy!: HybridPolicy;
  let policyConfig!: HybridPolicyConfig;

  function arm(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (pqPublic === "") {
      const pq = mlDsa87Pair();
      pqPublic = pq.publicKeyPem;
      pqPrivate = pq.privateKeyPem;
      policyConfig = {
        mode: "hybrid",
        issuerId: "erasure-record",
        receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pqPublic }],
        checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pqPublic }],
      };
      const created = createHybridPolicy(policyConfig);
      if (!created.ok) throw new Error(created.code);
      policy = created.policy;
    }
    return true;
  }

  function pqSigner() {
    return pemPqSigner(pqPrivate, pqPublic);
  }

  function claimsFor(hashes: string[], names: string[][], over: Partial<ErasureClaims> = {}): ErasureClaims {
    return {
      receiptHashes: hashes,
      claims: hashes.map((hash, index) => ({ receiptHash: hash, claims: names[index] ?? ["payer"] })),
      erasedAtMs: 50,
      basis: "subject-request",
      signer: keyThumbprint(issuer.publicKeyPem),
      ...over,
    };
  }

  function asSigned(cose: Uint8Array, body: SpendReceiptClaims): SignedReceipt {
    return {
      claims: body,
      signature: "",
      publicKeyPem: issuer.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(cose).toString("hex"),
    };
  }

  function presented(
    body: SpendReceiptClaims,
    hide: Array<keyof typeof RECEIPT_CLAIM>,
  ): { presentation: SignedReceipt; issued: SignedReceipt; hash: string } {
    const signed = signBlindedReceipt(body, issuerSigner, holder.publicKeyPem);
    const shown = signed.disclosures.filter((item) => !hide.includes(claimName(keyOf(item))));
    const presentation = asSigned(presentBlindedReceipt(signed.issued, shown, holderSigner, { aud: AUD }), body);
    const issued = asSigned(signed.issued, body);
    return { presentation, issued, hash: receiptHash(issued) };
  }

  function claimName(label: number): keyof typeof RECEIPT_CLAIM {
    const found = (Object.keys(RECEIPT_CLAIM) as Array<keyof typeof RECEIPT_CLAIM>).find(
      (name) => RECEIPT_CLAIM[name] === label,
    );
    if (found === undefined) throw new Error("disclosure-shape");
    return found;
  }

  function checkpointFor(
    issued: SignedReceipt,
    retentionUntilMs?: number,
    totals: "keep" | "null" = "keep",
  ): SignedCheckpoint {
    const built = buildCheckpointClaims(1, [issued], T0, T0 + 10_000, null);
    return signCheckpoint(
      {
        ...built,
        ...(retentionUntilMs === undefined ? {} : { retentionUntilMs }),
        ...(totals === "null" ? { totals: null } : {}),
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  }

  function extractFor(ref: string, beneficiary?: string) {
    const rail = generateExtractKeys();
    const row: RailSettlement = {
      ref,
      amount: "10",
      currency: "USD",
      timestampMs: T0 + 1_000,
      ...(beneficiary === undefined ? {} : { beneficiary }),
    };
    const extract = signRailExtract(
      {
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
        settlements: [row],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
    return {
      extract,
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: T0,
        windowEndMs: T0 + 10_000,
      },
    };
  }

  function auditHidden(opts: {
    hide: Array<keyof typeof RECEIPT_CLAIM>;
    names: string[];
    erasedAtMs: number;
    retentionUntilMs?: number;
    record: boolean;
    basis?: ErasureClaims["basis"];
    outcome?: SpendReceiptClaims["outcome"];
    withExtract?: boolean;
    totals?: "keep" | "null";
    beneficiary?: string;
    policy?: "hybrid" | "null" | "empty" | "omit";
    records?: ErasureRecord[];
    trustedNowMs?: number | "omit";
  }): { report: AuditReport; hash: string } {
    const body = spend(opts.outcome === undefined ? {} : { outcome: opts.outcome });
    const blind = presented(body, opts.hide);
    const rail = extractFor(body.x402PaymentRef as string, opts.beneficiary);
    const signed = opts.record
      ? signErasureRecord(
          claimsFor([blind.hash], [opts.names], { erasedAtMs: opts.erasedAtMs, basis: opts.basis ?? "subject-request" }),
          issuerSigner,
          pqSigner(),
        )
      : undefined;
    const records = opts.records ?? (signed === undefined ? undefined : [signed]);
    const policyChoice = opts.policy ?? "hybrid";
    const withExtract = opts.withExtract !== false;
    const input: Record<string, unknown> = {
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, opts.retentionUntilMs, opts.totals)],
      ...(withExtract ? { extract: rail.extract, trust: rail.trust } : {}),
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
    };
    if (records !== undefined) input.erasureRecords = records;
    if (records !== undefined && policyChoice === "hybrid") input.erasurePolicy = policy;
    if (records !== undefined && policyChoice === "null") input.erasurePolicy = null;
    if (records !== undefined && policyChoice === "empty") input.erasurePolicy = {};
    if (records === undefined && policyChoice === "null") input.erasurePolicy = null;
    if (records === undefined && policyChoice === "empty") input.erasurePolicy = {};
    if (opts.trustedNowMs !== "omit") {
      (input as { trustedNowMs?: number }).trustedNowMs =
        typeof opts.trustedNowMs === "number" ? opts.trustedNowMs : opts.erasedAtMs;
    }
    const report = audit(input as never);
    return { report, hash: blind.hash };
  }

  it("accepts a sorted hybrid record", () => {
    if (!arm()) return;
    const good = claimsFor([HASH_A, HASH_B], [["payee", "payer"], ["amount"]]);
    const signed = signErasureRecord(good, issuerSigner, pqSigner());
    const verified = verifyErasureRecord(signed, issuer.publicKeyPem, policy);
    assert.equal(verified.ok, true);
    const classic = decodeCoseSign1(hexToBytes(signed.receipt.coseHex));
    const pq = decodeCoseSign1(hexToBytes(signed.pqCoseHex));
    assert.equal(decodeProtectedHeader(classic.protectedHeader).contentType, CTY_ERASURE_RECORD);
    assert.equal(decodeProtectedHeader(pq.protectedHeader).contentType, CTY_ERASURE_RECORD);
    const ended = signErasureRecord({ ...good, basis: "retention-ended" }, issuerSigner, pqSigner());
    assert.equal(verifyErasureRecord(ended, issuer.publicKeyPem, policy).ok, true);
  });

  it("refuses unsorted hashes as erasure-shape", () => {
    if (!arm()) return;
    const unsorted = claimsFor([HASH_B, HASH_A], [["payer"], ["payer"]]);
    assert.throws(() => signErasureRecord(unsorted, issuerSigner, pqSigner()), /erasure-shape/);
    const result = verifyErasureRecord(signErasureRecordUnchecked(unsorted, issuerSigner, pqSigner()), issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
  });

  it("refuses repeated hashes as erasure-shape", () => {
    if (!arm()) return;
    const repeated = claimsFor([HASH_A, HASH_A], [["payer"], ["payee"]]);
    assert.throws(() => signErasureRecord(repeated, issuerSigner, pqSigner()), /erasure-shape/);
    const result = verifyErasureRecord(signErasureRecordUnchecked(repeated, issuerSigner, pqSigner()), issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
  });

  it("refuses an empty claim list as erasure-shape", () => {
    if (!arm()) return;
    const empty = claimsFor([HASH_A], [[]]);
    assert.throws(() => signErasureRecord(empty, issuerSigner, pqSigner()), /erasure-shape/);
  });

  it("refuses an unpinned key", () => {
    if (!arm()) return;
    const good = claimsFor([HASH_A], [["payer"]]);
    const stranger = ed25519Pair();
    const strangerPq = mlDsa87Pair();
    const foreign = signErasureRecord(
      { ...good, signer: keyThumbprint(stranger.publicKeyPem) },
      pemSigner(stranger.privateKeyPem, stranger.publicKeyPem),
      pemPqSigner(strangerPq.privateKeyPem, strangerPq.publicKeyPem),
    );
    const unpinned = verifyErasureRecord(foreign, issuer.publicKeyPem, policy);
    assert.equal(unpinned.ok, false);
    if (!unpinned.ok) assert.equal(unpinned.code, "unpinned-signer");
  });

  it("refuses a record whose ML-DSA half was removed", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    const stripped = verifyErasureRecord({ ...signed, pqCoseHex: "" }, issuer.publicKeyPem, policy);
    assert.equal(stripped.ok, false);
    if (!stripped.ok) assert.equal(stripped.code, "pq-signature-missing");
  });

  it("refuses a getter on the record and does not call it", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    let reads = 0;
    const trapped = { ...signed };
    Object.defineProperty(trapped, "receipt", {
      enumerable: true,
      get() {
        reads += 1;
        return signed.receipt;
      },
    });
    const getter = verifyErasureRecord(trapped, issuer.publicKeyPem, policy);
    assert.equal(getter.ok, false);
    if (!getter.ok) assert.equal(getter.code, "erasure-shape");
    assert.equal(reads, 0);
  });

  it("refuses an inherited field and does not call its getter", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    let reads = 0;
    const proto = {};
    Object.defineProperty(proto, "extra", {
      enumerable: true,
      get() {
        reads += 1;
        return 1;
      },
    });
    const inherited = Object.assign(Object.create(proto), signed);
    const result = verifyErasureRecord(inherited, issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
    assert.equal(reads, 0);
  });

  it("refuses a non-enumerable getter and does not call it", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    let reads = 0;
    const trapped = { ...signed };
    Object.defineProperty(trapped, "extra", {
      enumerable: false,
      get() {
        reads += 1;
        return 1;
      },
    });
    const result = verifyErasureRecord(trapped, issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
    assert.equal(reads, 0);
  });

  it("a payer erasure record does not invent a warning when no check reads payer", () => {
    if (!arm()) return;
    const erased = auditHidden({
      hide: ["payer"],
      names: ["payer"],
      erasedAtMs: T0 + 1_000,
      retentionUntilMs: T0 + 50_000,
      record: true,
    });
    const absent = auditHidden({
      hide: ["payer"],
      names: ["payer"],
      erasedAtMs: T0 + 1_000,
      retentionUntilMs: T0 + 50_000,
      record: false,
    });
    assert.deepEqual(codesOf(erased.report, "warnings"), codesOf(absent.report, "warnings"));
    assert.deepEqual(codesOf(erased.report, "findings"), codesOf(absent.report, "findings"));
    assert.equal(erased.report.ok, absent.report.ok);
    assert.equal(erased.report.guarantee, absent.report.guarantee);
    assert.equal(erased.report.warnings.some((item) => item.code === "claim-erased"), false);
    assert.equal(erased.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(erased.report.counts.receipts.matched, 1);
    assert.equal(erased.report.findings.some((item) => item.code === "receipt-chain-break"), false);
  });

  it("with no erasure records, hidden payer and payee match the 0.22.0 result", () => {
    if (!arm()) return;
    const hides: Array<Array<keyof typeof RECEIPT_CLAIM>> = [[], ["payer"], ["payee"], ["payer", "payee"]];
    for (const hide of hides) {
      const seen = auditHidden({
        hide,
        names: ["payer"],
        erasedAtMs: T0,
        retentionUntilMs: T0 + 50_000,
        record: false,
      });
      assert.equal(seen.report.ok, true, hide.join(","));
      assert.equal(seen.report.guarantee, "unconditional", JSON.stringify(seen.report.warnings));
      assert.deepEqual(codesOf(seen.report, "warnings"), ["counterparty-unbound"]);
      assert.deepEqual(codesOf(seen.report, "findings"), []);
    }
  });

  it("a hidden payee record replaces the beneficiary disclosure-absent", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const erased = auditHidden({
      hide: ["payee"],
      names: ["payee"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      beneficiary: "payee-1",
    });
    assert.equal(erased.report.ok, true, JSON.stringify(erased.report.findings));
    assert.equal(erased.report.guarantee, "conditional");
    assert.equal(
      erased.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim payee") && item.detail.includes("basis subject-request")),
      true,
    );
    assert.equal(erased.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    const absent = auditHidden({
      hide: ["payee"],
      names: ["payee"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: false,
      beneficiary: "payee-1",
    });
    assert.equal(absent.report.warnings.some((item) => item.code === "disclosure-absent"), true);
    assert.equal(absent.report.warnings.some((item) => item.code === "claim-erased"), false);
    assert.equal(absent.report.guarantee, "conditional");
  });

  it("names a visible amount erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({ hide: [], names: ["amount"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(early.report.ok, false);
    assert.equal(
      early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim amount") && item.detail.includes(`receipt ${early.hash}`)),
      true,
    );
    assert.equal(early.report.warnings.some((item) => item.code === "claim-erased"), false);
  });

  it("names a hidden amount erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({ hide: ["amount"], names: ["amount"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(early.report.ok, false);
    assert.equal(
      early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim amount")),
      true,
    );
    assert.equal(early.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim amount")), false);
    assert.equal(early.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(early.report.findings.some((item) => item.code === "receipt-chain-break"), false);
  });

  it("names a visible currency erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({ hide: [], names: ["currency"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(early.report.ok, false);
    assert.equal(early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim currency")), true);
  });

  it("names a hidden currency erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({
      hide: ["currency"],
      names: ["currency"],
      erasedAtMs: until - 1,
      retentionUntilMs: until,
      record: true,
      totals: "null",
    });
    assert.equal(early.report.ok, false);
    assert.equal(early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim currency")), true);
    assert.equal(early.report.warnings.some((item) => item.code === "claim-erased"), false);
    assert.equal(early.report.warnings.some((item) => item.code === "disclosure-absent"), false);
  });

  it("names a visible x402PaymentRef erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({ hide: [], names: ["x402PaymentRef"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(early.report.ok, false);
    assert.equal(
      early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim x402PaymentRef")),
      true,
    );
  });

  it("names a hidden x402PaymentRef erased before retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({
      hide: ["x402PaymentRef"],
      names: ["x402PaymentRef"],
      erasedAtMs: until - 1,
      retentionUntilMs: until,
      record: true,
    });
    assert.equal(early.report.ok, false);
    assert.equal(
      early.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("claim x402PaymentRef")),
      true,
    );
    assert.equal(early.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(early.report.warnings.some((item) => item.code === "claim-erased"), false);
  });

  it("names a hidden amount erased after retention as claim-erased", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const late = auditHidden({ hide: ["amount"], names: ["amount"], erasedAtMs: until + 1, retentionUntilMs: until, record: true });
    assert.equal(late.report.ok, true, JSON.stringify(late.report.findings));
    assert.equal(late.report.guarantee, "conditional");
    assert.equal(
      late.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim amount") && item.detail.includes(`receipt ${late.hash}`)),
      true,
    );
    assert.equal(late.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(late.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(late.report.summary.includes("claim-erased"), true);
    assert.equal(formatAudit(late.report).includes("claim-erased"), true);
  });

  it("names a hidden currency erased after retention as claim-erased", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const late = auditHidden({
      hide: ["currency"],
      names: ["currency"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
      totals: "null",
    });
    assert.equal(late.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(late.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim currency")), true);
    assert.equal(late.report.warnings.some((item) => item.code === "disclosure-absent"), false);
  });

  it("an erased-after-retention hidden x402PaymentRef is claim-erased only", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const late = auditHidden({
      hide: ["x402PaymentRef"],
      names: ["x402PaymentRef"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
    });
    assert.equal(late.report.ok, true, JSON.stringify({ findings: late.report.findings, warnings: late.report.warnings }));
    assert.equal(late.report.guarantee, "conditional");
    assert.equal(late.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim x402PaymentRef")), true);
    assert.equal(late.report.warnings.some((item) => item.code === "disclosure-absent"), false);
    assert.equal(late.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
  });

  it("treats erasedAtMs equal to retentionUntilMs as claim-erased", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const equal = auditHidden({ hide: ["amount"], names: ["amount"], erasedAtMs: until, retentionUntilMs: until, record: true });
    assert.equal(equal.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(equal.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim amount")), true);
  });

  it("names a financial erasure with no signed retention as erasure-of-financial-claim", () => {
    if (!arm()) return;
    const unstated = auditHidden({ hide: ["amount"], names: ["amount"], erasedAtMs: T0 + 1_000, record: true });
    assert.equal(unstated.report.ok, false);
    assert.equal(
      unstated.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("no retentionUntilMs")),
      true,
    );
  });

  it("an aborted receipt with an erased hidden amount is not balanced or unconditional", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const aborted = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
      outcome: "aborted",
      withExtract: false,
    });
    assert.equal(aborted.report.ok, true, JSON.stringify(aborted.report.findings));
    assert.equal(aborted.report.guarantee, "conditional");
    assert.notEqual(aborted.report.summary, "audit: balanced");
    assert.equal(aborted.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim amount")), true);
    assert.equal(aborted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
  });

  it("warns erasure-record-unmatched for a receipt the audit was not given", () => {
    if (!arm()) return;
    const hash = HASH_A;
    const record = signErasureRecord(claimsFor([hash], [["payer"]]), issuerSigner, pqSigner());
    const report = audit({
      receipts: [],
      checkpoints: [],
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [record],
      erasurePolicy: policy,
    });
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.guarantee, "conditional");
    assert.equal(report.warnings.some((item) => item.code === "erasure-record-unmatched" && item.detail.includes(hash)), true);
    assert.equal(report.warnings.some((item) => item.code === "claim-erased"), false);
    assert.notEqual(report.summary, "audit: balanced");
    assert.equal(formatAudit(report).includes("erasure-record-unmatched"), true);
  });

  it("chooses the earlier basis independent of input order", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const body = spend();
    const blind = presented(body, ["amount"]);
    const rail = extractFor(body.x402PaymentRef as string);
    const make = (basis: ErasureClaims["basis"]) =>
      signErasureRecord(
        claimsFor([blind.hash], [["amount"]], { erasedAtMs: until + 1, basis }),
        issuerSigner,
        pqSigner(),
      );
    const run = (order: ErasureRecord[]) =>
      audit({
        receipts: [blind.presentation],
        checkpoints: [checkpointFor(blind.issued, until)],
        extract: rail.extract,
        trust: rail.trust,
        issuerTrust: { publicKeyPem: issuer.publicKeyPem },
        presentationAudience: AUD,
        erasureRecords: order,
        erasurePolicy: policy,
        trustedNowMs: until + 1,
      });
    const details = (report: AuditReport) =>
      report.warnings
        .filter((item) => item.code === "claim-erased" && item.detail.includes("claim amount"))
        .map((item) => item.detail)
        .sort();
    const forward = run([make("subject-request"), make("retention-ended")]);
    const reverse = run([make("retention-ended"), make("subject-request")]);
    assert.deepEqual(details(forward), details(reverse));
    assert.equal(details(forward).length > 0, true);
    assert.equal(details(forward).every((detail) => detail.includes("basis retention-ended")), true);
    assert.equal(details(forward).some((detail) => detail.includes("basis subject-request")), false);
  });

  it("a repeated identical record does not change the warnings", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const body = spend();
    const blind = presented(body, ["amount"]);
    const rail = extractFor(body.x402PaymentRef as string);
    const record = signErasureRecord(
      claimsFor([blind.hash], [["amount"]], { erasedAtMs: until + 1 }),
      issuerSigner,
      pqSigner(),
    );
    const input = {
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, until)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
      erasurePolicy: policy,
      trustedNowMs: until + 1,
    };
    const once = audit({ ...input, erasureRecords: [record] });
    const twice = audit({ ...input, erasureRecords: [record, record] });
    const lines = (report: AuditReport) =>
      report.warnings.filter((item) => item.code === "claim-erased").map((item) => item.detail).sort();
    assert.equal(lines(once).length > 0, true);
    assert.deepEqual(lines(once), lines(twice));
  });

  it("a changing length does not admit a 257th erasure record", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = auditHidden({ hide: [], names: ["amount"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(early.report.findings.some((item) => item.code === "erasure-of-financial-claim"), true);
    const body = spend();
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const record = signErasureRecord(
      claimsFor([blind.hash], [["amount"]], { erasedAtMs: until - 1 }),
      issuerSigner,
      pqSigner(),
    );
    const backing: unknown[] = Array.from({ length: AUDIT_MAX_CHECKPOINTS }, () => null);
    backing.push(record);
    let lengthReads = 0;
    const records = new Proxy(backing, {
      get(target, prop, receiver) {
        if (prop === "length") {
          lengthReads += 1;
          return lengthReads === 1 ? AUDIT_MAX_CHECKPOINTS : target.length;
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    const report = audit({
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, until)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
      erasureRecords: records as never,
      erasurePolicy: policy,
    });
    assert.equal(lengthReads, 1);
    assert.equal(report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
  });

  it("classic null and {} erasurePolicy values do not turn a financial erasure into a pass", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const held = auditHidden({ hide: [], names: ["amount"], erasedAtMs: until - 1, retentionUntilMs: until, record: true });
    assert.equal(held.report.ok, false);
    for (const policyChoice of ["null", "empty"] as const) {
      const refused = auditHidden({
        hide: [],
        names: ["amount"],
        erasedAtMs: until - 1,
        retentionUntilMs: until,
        record: true,
        policy: policyChoice,
      });
      assert.equal(refused.report.ok, false, policyChoice);
      assert.equal(
        refused.report.findings.some(
          (item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy" && item.detail === "erasure-policy-invalid",
        ),
        true,
        policyChoice,
      );
    }
    const body = spend();
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const record = signErasureRecord(
      claimsFor([blind.hash], [["amount"]], { erasedAtMs: until - 1 }),
      issuerSigner,
      pqSigner(),
    );
    const input = {
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, until)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
      erasureRecords: [record],
      erasurePolicy: policy,
    };
    const classic = audit(input, { mode: "classic" });
    assert.equal(classic.findings.some((item) => item.code === "erasure-of-financial-claim"), true);
    const classicNull = audit({ ...input, erasurePolicy: null as never }, { mode: "classic" });
    assert.equal(classicNull.ok, false);
    assert.equal(
      classicNull.findings.some((item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy"),
      true,
    );
  });

  it("classic null and {} erasurePolicy values are ignored when no records are given", () => {
    if (!arm()) return;
    const plain = auditHidden({ hide: ["payer"], names: ["payer"], erasedAtMs: T0, record: false });
    const asNull = auditHidden({ hide: ["payer"], names: ["payer"], erasedAtMs: T0, record: false, policy: "null" });
    const asEmpty = auditHidden({ hide: ["payer"], names: ["payer"], erasedAtMs: T0, record: false, policy: "empty" });
    assert.deepEqual(codesOf(asNull.report, "warnings"), codesOf(plain.report, "warnings"));
    assert.deepEqual(codesOf(asEmpty.report, "warnings"), codesOf(plain.report, "warnings"));
    assert.deepEqual(codesOf(asNull.report, "findings"), codesOf(plain.report, "findings"));
    assert.deepEqual(codesOf(asEmpty.report, "findings"), codesOf(plain.report, "findings"));
    assert.equal(asNull.report.ok, plain.report.ok);
    assert.equal(asEmpty.report.guarantee, plain.report.guarantee);
  });

  it("a hybrid audit refuses an erasurePolicy field and keeps the second argument", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const body = spend();
    const signed = signHybridBlindedReceipt(body, issuerSigner, holder.publicKeyPem, pqSigner());
    const presentedBytes = presentBlindedReceipt(signed.issued, signed.disclosures, holderSigner, { aud: AUD });
    const presentation = asSigned(presentedBytes, body);
    const issued = asSigned(signed.issued, body);
    const hash = receiptHash(issued);
    const built = buildCheckpointClaims(1, [issued], T0, T0 + 10_000, null);
    const checkpoint = signHybridCheckpoint({ ...built, retentionUntilMs: until }, issuerSigner, pqSigner());
    const rail = extractFor(body.x402PaymentRef as string);
    const record = signErasureRecord(
      claimsFor([hash], [["amount"]], { erasedAtMs: until - 1 }),
      issuerSigner,
      pqSigner(),
    );
    const base = {
      receipts: [{ hybrid: 1 as const, receipt: presentation, pqCoseHex: signed.pqCoseHex }],
      checkpoints: [checkpoint],
      extract: rail.extract,
      trust: rail.trust,
      presentationAudience: AUD,
      erasureRecords: [record],
    };
    const held = audit(base, policyConfig);
    assert.equal(held.findings.some((item) => item.code === "erasure-of-financial-claim"), true, JSON.stringify(held.findings));
    assert.equal(held.ok, false);
    for (const erasurePolicy of [null, {}]) {
      const refused = audit({ ...base, erasurePolicy } as never, policyConfig);
      assert.equal(refused.ok, false, JSON.stringify(erasurePolicy));
      assert.equal(
        refused.findings.some(
          (item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy" && item.detail === "erasure-policy-not-input",
        ),
        true,
        JSON.stringify(refused.findings),
      );
    }
  });

  it("still reconciles the worked example when payer and payee are erased", () => {
    if (!arm()) return;
    const example = buildWorkedExample();
    if (example.issuerMlDsa87 === null || example.pq.skipped) {
      assert.fail("worked example has no ML-DSA key on this runtime");
    }
    const exampleSigner = pemSigner(example.issuerEd25519.privateKeyPem, example.issuerEd25519.publicKeyPem);
    const examplePq = pemPqSigner(example.issuerMlDsa87.privateKeyPem, example.issuerMlDsa87.publicKeyPem);
    const created = createHybridPolicy(hybridPolicyConfig(example));
    if (!created.ok) throw new Error(created.code);
    // The published nonce sits inside the published ref, which a blinded receipt
    // refuses. The extract, amount, currency, and ref stay the example's.
    const body = { ...example.receipt.claims, nonce: "n-10try-erasure-01" };
    const signed = signBlindedReceipt(body, exampleSigner, holder.publicKeyPem);
    const shown = signed.disclosures.filter((item) => {
      const name = claimName(keyOf(item));
      return name !== "payer" && name !== "payee";
    });
    const presentation = {
      claims: body,
      signature: "",
      publicKeyPem: example.issuerEd25519.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(presentBlindedReceipt(signed.issued, shown, holderSigner, { aud: AUD })).toString("hex"),
    };
    const issued: SignedReceipt = {
      ...presentation,
      coseHex: Buffer.from(signed.issued).toString("hex"),
    };
    const hash = receiptHash(issued);
    const checkpoint = signCheckpoint(
      {
        ...buildCheckpointClaims(1, [issued], WINDOW_START_MS, WINDOW_END_MS, null),
        retentionUntilMs: RETENTION_UNTIL_MS,
      },
      example.issuerEd25519.privateKeyPem,
      example.issuerEd25519.publicKeyPem,
    );
    const record = signErasureRecord(
      {
        receiptHashes: [hash],
        claims: [{ receiptHash: hash, claims: ["payee", "payer"] }],
        erasedAtMs: WINDOW_END_MS,
        basis: "subject-request",
        signer: keyThumbprint(example.issuerEd25519.publicKeyPem),
      },
      exampleSigner,
      examplePq,
    );
    const report = audit({
      receipts: [presentation],
      checkpoints: [checkpoint],
      extract: example.extract,
      issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
      trust: {
        publicKeyPem: example.rail.publicKeyPem,
        accountId: "acct-1",
        railId: "rail-1",
        windowStartMs: WINDOW_START_MS,
        windowEndMs: WINDOW_END_MS,
      },
      presentationAudience: AUD,
      erasureRecords: record,
      erasurePolicy: created.policy,
    });
    assert.equal(report.ok, true, JSON.stringify({ findings: report.findings, warnings: report.warnings }));
    assert.equal(report.counts.receipts.matched, 1);
    assert.equal(report.findings.some((item) => item.code === "settlement-mismatch"), false);
    assert.equal(report.findings.some((item) => item.code === "receipt-chain-break"), false);
    assert.equal(report.warnings.some((item) => item.code === "claim-erased"), false);
    assert.equal(report.guarantee, "unconditional");

    const run = auditWindows({
      windows: [{ receipts: [presentation], checkpoints: [checkpoint], extract: example.extract }],
      issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
      trust: {
        publicKeyPem: example.rail.publicKeyPem,
        accountId: "acct-1",
        railId: "rail-1",
        windowStartMs: WINDOW_START_MS,
        windowEndMs: WINDOW_END_MS,
      },
      presentationAudience: AUD,
      erasureRecords: [record],
      erasurePolicy: created.policy,
    });
    assert.equal(run.windows[0]?.ok, true, JSON.stringify(run.windows[0]?.findings));
    assert.equal(run.windows[0]?.counts.receipts.matched, 1);
    assert.equal(run.windows[0]?.warnings.some((item) => item.code === "claim-erased"), false);
  });

  const SKEW_MS = 5 * 60 * 1000;
  const YEAR_2099 = Date.UTC(2099, 0, 1);

  function invalid(report: AuditReport, text: string): boolean {
    return report.findings.some((item) => item.code === "erasure-record-invalid" && item.detail.includes(text));
  }

  it("refuses a 2099 retention erasure without a trusted clock", () => {
    if (!arm()) return;
    const until = YEAR_2099;
    const accepted = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: until,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(accepted.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("claim amount")), true);
    const visible = auditHidden({
      hide: [],
      names: ["amount"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: "omit",
    });
    assert.equal(visible.report.ok, false);
    assert.equal(visible.report.guarantee === "unconditional" && visible.report.ok, false);
    assert.equal(
      visible.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("no trusted time") && item.detail.includes("claim amount")),
      true,
    );
    const hidden = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until + 1,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: "omit",
    });
    assert.equal(hidden.report.ok, false);
    assert.equal(
      hidden.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("no trusted time")),
      true,
    );
  });

  it("refuses an erasure dated after the trusted clock", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const now = until;
    const bound = now + SKEW_MS;
    const accepted = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: bound,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: now,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-record-invalid"), false);
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    const future = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: bound + 1,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: now,
    });
    assert.equal(future.report.ok, false);
    assert.equal(invalid(future.report, "later than trusted time"), true);
  });

  it("refuses an erasure dated before the receipt", () => {
    if (!arm()) return;
    const stamp = T0 + 1_000;
    const accepted = auditHidden({
      hide: [],
      names: ["payer"],
      erasedAtMs: stamp,
      retentionUntilMs: T0 + 50_000,
      record: true,
      trustedNowMs: stamp,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-record-invalid"), false);
    const early = auditHidden({
      hide: [],
      names: ["payer"],
      erasedAtMs: stamp - 1,
      retentionUntilMs: T0 + 50_000,
      record: true,
      trustedNowMs: stamp,
    });
    assert.equal(early.report.ok, false);
    assert.equal(invalid(early.report, "earlier than receipt"), true);
  });

  it("names a visible amount erased with no trusted time", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const accepted = auditHidden({
      hide: [],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: until,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    const refused = auditHidden({
      hide: [],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: "omit",
    });
    assert.equal(refused.report.ok, false);
    assert.equal(
      refused.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("no trusted time") && item.detail.includes("claim amount")),
      true,
    );
  });

  it("names a hidden amount erased with no trusted time", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const accepted = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: until,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(accepted.report.warnings.some((item) => item.code === "claim-erased"), true);
    const refused = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: "omit",
    });
    assert.equal(refused.report.ok, false);
    assert.equal(
      refused.report.findings.some((item) => item.code === "erasure-of-financial-claim" && item.detail.includes("no trusted time") && item.detail.includes("claim amount")),
      true,
    );
    assert.equal(refused.report.warnings.some((item) => item.code === "claim-erased"), false);
  });

  it("refuses retention-ended before the signed retention", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const accepted = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      basis: "retention-ended",
      trustedNowMs: until,
    });
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-record-invalid"), false);
    assert.equal(accepted.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
    assert.equal(accepted.report.warnings.some((item) => item.code === "claim-erased" && item.detail.includes("basis retention-ended")), true);
    const early = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until - 1,
      retentionUntilMs: until,
      record: true,
      basis: "retention-ended",
      trustedNowMs: until,
    });
    assert.equal(early.report.ok, false);
    assert.equal(invalid(early.report, "retention-ended"), true);
    assert.equal(early.report.findings.some((item) => item.code === "erasure-of-financial-claim"), false);
  });

  it("verifies one erasure record once across three windows", () => {
    if (!arm()) return;
    const rail = generateExtractKeys();
    const start = T0;
    const step = 10_000;
    const extracts = [0, 1, 2].map((i) =>
      signRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: start + i * step,
          windowEndMs: start + (i + 1) * step,
          settlements: [],
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      ),
    );
    const record = signErasureRecord(claimsFor([HASH_A], [["payer"]], { erasedAtMs: start + 1 }), issuerSigner, pqSigner());
    const before = pqRuntimeAccounting().pqEvidenceVerifyCalls;
    auditWindows({
      windows: extracts.map((extract) => ({ receipts: [], checkpoints: [], extract })),
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct-1",
        railId: "mock-rail",
        windowStartMs: start,
        windowEndMs: start + 3 * step,
      },
      erasureRecords: [record],
      erasurePolicy: policy,
    });
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls - before, 1);
  });

  it("verifies an erasure record once when a run has no windows", () => {
    if (!arm()) return;
    const record = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    const before = pqRuntimeAccounting().pqEvidenceVerifyCalls;
    const report = auditWindows({
      windows: [],
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [record],
      erasurePolicy: policy,
    });
    assert.equal(pqRuntimeAccounting().pqEvidenceVerifyCalls - before, 1);
    assert.equal(report.warnings.some((item) => item.code === "erasure-record-unmatched"), true);
  });

  it("charges erasure record hex to the hybrid budget", () => {
    if (!arm()) return;
    const huge = "a".repeat(HYBRID_AUDIT_HEX_BUDGET);
    assert.throws(
      () =>
        audit(
          {
            receipts: [{ coseHex: "aa", claims: {} }],
            checkpoints: [],
            erasureRecords: [{ pqCoseHex: "bb", receipt: { coseHex: huge } }],
          } as never,
          policyConfig,
        ),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal((err as { code?: string }).code, "audit-too-large");
        assert.match(err.message, /hybrid-hex/);
        return true;
      },
    );
  });

  it("keeps prototype window fields when no erasure records are given", () => {
    const rail = extractFor("ref-proto");
    const window = { receipts: [] as never[], checkpoints: [] as never[], extract: rail.extract };
    const shared = {
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: rail.trust,
    };
    const plain = auditWindows({ ...shared, windows: [window] });
    const ghost = Object.create({ receipts: window.receipts, checkpoints: window.checkpoints, extract: window.extract });
    const viaProto = auditWindows({ ...shared, windows: [ghost] });
    assert.equal(viaProto.ok, plain.ok);
    assert.equal(viaProto.guarantee, plain.guarantee);
    assert.equal(JSON.stringify(viaProto), JSON.stringify(plain));
  });

  it("keeps a non-enumerable checkpoints field when no erasure records are given", () => {
    const rail = extractFor("ref-hidden-cp");
    const window = { receipts: [] as never[], checkpoints: [] as never[], extract: rail.extract };
    const shared = {
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: rail.trust,
    };
    const plain = auditWindows({ ...shared, windows: [window] });
    const hidden = { receipts: window.receipts, extract: window.extract };
    Object.defineProperty(hidden, "checkpoints", {
      value: window.checkpoints,
      enumerable: false,
      writable: true,
      configurable: true,
    });
    const via = auditWindows({ ...shared, windows: [hidden as never] });
    assert.equal(via.ok, plain.ok);
    assert.equal(via.guarantee, plain.guarantee);
    assert.equal(JSON.stringify(via), JSON.stringify(plain));
  });

  it("names a presented record whose ML-DSA half is missing", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    const direct = verifyErasureRecord({ ...signed, pqCoseHex: "" }, issuer.publicKeyPem, policy);
    assert.equal(direct.ok, false);
    if (direct.ok) return;
    const report = audit({
      receipts: [],
      checkpoints: [],
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      erasureRecords: [{ ...signed, pqCoseHex: "" }],
      erasurePolicy: policy,
    });
    assert.equal(report.ok, false);
    assert.equal(
      report.findings.some((item) => item.code === "erasure-record-invalid" && item.detail.includes(direct.code)),
      true,
    );
    assert.equal(formatAudit(report).includes("erasure-record-invalid"), true);
  });

  it("appends erasure-record-invalid after erasure-record-unmatched", () => {
    assert.equal(FINDING_CODES.at(-1), "erasure-record-invalid");
    assert.equal(FINDING_CODES.at(-2), "erasure-record-unmatched");
    const schema = JSON.parse(readFileSync(join("docs", "finding-object.schema.json"), "utf8")) as {
      $defs: { finding: { properties: { code: { enum: string[] } } } };
    };
    assert.equal(schema.$defs.finding.properties.code.enum.at(-1), "erasure-record-invalid");
    const upgrading = readFileSync(join("docs", "UPGRADING.md"), "utf8");
    assert.equal(upgrading.includes("erasure-record-invalid"), true);
  });

  it("refuses a symbol-keyed getter on an erasure record without calling it", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    let reads = 0;
    const trapped = { ...signed };
    Object.defineProperty(trapped, Symbol("erasure"), {
      configurable: true,
      get() {
        reads += 1;
        return 1;
      },
    });
    const result = verifyErasureRecord(trapped, issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
    assert.equal(reads, 0);
  });

  it("refuses a non-enumerable pqCoseHex", () => {
    if (!arm()) return;
    const signed = signErasureRecord(claimsFor([HASH_A], [["payer"]]), issuerSigner, pqSigner());
    const hidden: { hybrid: 1; receipt: ErasureRecord["receipt"]; pqCoseHex?: string } = {
      hybrid: signed.hybrid,
      receipt: signed.receipt,
    };
    Object.defineProperty(hidden, "pqCoseHex", {
      value: signed.pqCoseHex,
      enumerable: false,
      writable: true,
      configurable: true,
    });
    const result = verifyErasureRecord(hidden, issuer.publicKeyPem, policy);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "erasure-shape");
  });

  it("an empty erasureRecords list needs no policy", () => {
    const rail = extractFor("ref-empty-list");
    const body = spend();
    const blind = presented(body, ["payer"]);
    const base = {
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, T0 + 50_000)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
    };
    const plain = audit(base);
    const empty = audit({ ...base, erasureRecords: [] });
    const emptyNull = audit({ ...base, erasureRecords: [], erasurePolicy: null as never });
    assert.equal(empty.ok, plain.ok);
    assert.equal(empty.guarantee, plain.guarantee);
    assert.deepEqual(
      empty.findings.map((item) => item.code),
      plain.findings.map((item) => item.code),
    );
    assert.deepEqual(
      empty.warnings.map((item) => item.code).sort(),
      plain.warnings.map((item) => item.code).sort(),
    );
    assert.equal(emptyNull.ok, plain.ok);
    assert.equal(
      emptyNull.findings.some((item) => item.code === "presented-object-malformed" && item.id === "erasurePolicy"),
      false,
    );
  });

  type Named = { code: string; detail?: string };
  type NamedReport = { findings: Named[]; warnings: Named[]; windows?: Array<{ findings: Named[]; warnings: Named[] }> };

  function namedOf(report: NamedReport, kind: "findings" | "warnings"): Named[] {
    return [...report[kind], ...(report.windows ?? []).flatMap((window) => window[kind])];
  }

  function has(items: Named[], code: string, text?: string): boolean {
    return items.some((item) => item.code === code && (text === undefined || (item.detail ?? "").includes(text)));
  }

  function erasureInput(opts: {
    hide: Array<keyof typeof RECEIPT_CLAIM>;
    names: string[];
    erasedAtMs: number;
    retentionUntilMs?: number;
    beneficiary?: string;
    trustedNowMs?: number;
  }): Record<string, unknown> {
    const body = spend();
    const blind = presented(body, opts.hide);
    const rail = extractFor(body.x402PaymentRef as string, opts.beneficiary);
    const record = signErasureRecord(
      claimsFor([blind.hash], [opts.names], { erasedAtMs: opts.erasedAtMs }),
      issuerSigner,
      pqSigner(),
    );
    const input: Record<string, unknown> = {
      receipts: [blind.presentation],
      checkpoints: [checkpointFor(blind.issued, opts.retentionUntilMs)],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
      erasureRecords: [record],
      erasurePolicy: policy,
    };
    if (opts.trustedNowMs !== undefined) input.trustedNowMs = opts.trustedNowMs;
    return input;
  }

  function withAnchor(input: Record<string, unknown>, kind: "checkpoint" | "extract", timeSec: number): Record<string, unknown> {
    const octets =
      kind === "checkpoint"
        ? Buffer.from((input.checkpoints as SignedCheckpoint[])[0]!.coseHex, "hex")
        : anchoredExtractOctets(input.extract as ExtractAnchorSource | null);
    if (!octets) throw new Error("anchor-octets");
    const anchor = anchorOverOctets(octets, timeSec);
    if (kind === "checkpoint") input.timeAnchor = anchor;
    else input.extractAnchors = anchor;
    return input;
  }

  function eachApi(input: Record<string, unknown>, check: (findings: Named[], warnings: Named[], label: string) => void): void {
    const classic = audit(input as never);
    check(classic.findings, classic.warnings, "audit");
    const run = auditWindows({
      windows: [{ receipts: input.receipts, checkpoints: input.checkpoints, extract: input.extract }],
      issuerTrust: input.issuerTrust,
      trust: input.trust,
      presentationAudience: input.presentationAudience,
      erasureRecords: input.erasureRecords,
      erasurePolicy: input.erasurePolicy,
      ...(input.timeAnchor === undefined ? {} : { timeAnchor: input.timeAnchor }),
      ...(input.extractAnchors === undefined ? {} : { extractAnchors: input.extractAnchors }),
      ...(input.trustedNowMs === undefined ? {} : { trustedNowMs: input.trustedNowMs }),
    } as never);
    check(namedOf(run, "findings"), namedOf(run, "warnings"), "auditWindows");
  }

  const windowEndSec = Math.floor((T0 + 10_000) / 1000);
  const oldBlockSec = windowEndSec - 3 * 3600;

  it("does not let the clock skew shorten retention", () => {
    if (!arm()) return;
    const clock = T0 + 50_000;
    const until = clock + SKEW_MS;
    const visible = auditHidden({
      hide: [],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: clock,
    });
    assert.equal(visible.report.ok, false);
    assert.equal(has(visible.report.findings, "erasure-of-financial-claim", "claim amount"), true);
    assert.equal(has(visible.report.warnings, "claim-erased", "claim amount"), false);
    const hidden = auditHidden({
      hide: ["amount"],
      names: ["amount"],
      erasedAtMs: until,
      retentionUntilMs: until,
      record: true,
      trustedNowMs: clock,
    });
    assert.equal(has(hidden.report.findings, "erasure-of-financial-claim", "claim amount"), true);
    assert.equal(has(hidden.report.warnings, "claim-erased", "claim amount"), false);
    const exact = auditHidden({
      hide: [],
      names: ["amount"],
      erasedAtMs: clock,
      retentionUntilMs: clock,
      record: true,
      trustedNowMs: clock,
    });
    assert.equal(has(exact.report.findings, "erasure-of-financial-claim"), false);
    assert.equal(exact.report.ok, true, JSON.stringify(exact.report.findings));
    assert.equal(exact.report.guarantee, "unconditional");
  });

  it("an old checkpoint anchor is not an upper bound on an amount erasure", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = withAnchor(
      erasureInput({ hide: [], names: ["amount"], erasedAtMs: until, retentionUntilMs: until }),
      "checkpoint",
      oldBlockSec,
    );
    eachApi(early, (findings, _warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid", "later than trusted time"), false, label);
      assert.equal(has(findings, "erasure-of-financial-claim", "no trusted time"), true, label);
      assert.equal(has(findings, "erasure-of-financial-claim", "claim amount"), true, label);
    });
    const blockSec = Math.ceil(until / 1000);
    const later = withAnchor(
      erasureInput({ hide: ["amount"], names: ["amount"], erasedAtMs: blockSec * 1000 + 60_000, retentionUntilMs: until }),
      "checkpoint",
      blockSec,
    );
    eachApi(later, (findings, warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(findings, "erasure-of-financial-claim"), false, label);
      assert.equal(has(warnings, "claim-erased", "claim amount"), true, label);
    });
  });

  it("an old extract anchor is not an upper bound on an amount erasure", () => {
    if (!arm()) return;
    const until = T0 + 50_000;
    const early = withAnchor(
      erasureInput({ hide: [], names: ["amount"], erasedAtMs: until, retentionUntilMs: until }),
      "extract",
      oldBlockSec,
    );
    eachApi(early, (findings, _warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid", "later than trusted time"), false, label);
      assert.equal(has(findings, "erasure-of-financial-claim", "no trusted time"), true, label);
    });
    const blockSec = Math.ceil(until / 1000);
    const later = withAnchor(
      erasureInput({ hide: ["amount"], names: ["amount"], erasedAtMs: blockSec * 1000 + 60_000, retentionUntilMs: until }),
      "extract",
      blockSec,
    );
    eachApi(later, (findings, warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(warnings, "claim-erased", "claim amount"), true, label);
    });
  });

  it("an old checkpoint anchor is not an upper bound on a payer erasure", () => {
    if (!arm()) return;
    const blockSec = windowEndSec;
    const erasedAtMs = blockSec * 1000 + 86_400_000;
    const payer = withAnchor(
      erasureInput({ hide: ["payer"], names: ["payer"], erasedAtMs, retentionUntilMs: T0 + 50_000 }),
      "checkpoint",
      blockSec,
    );
    eachApi(payer, (findings, _warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(findings, "erasure-of-financial-claim"), false, label);
    });
    const payee = withAnchor(
      erasureInput({
        hide: ["payee"],
        names: ["payee"],
        erasedAtMs,
        retentionUntilMs: T0 + 50_000,
        beneficiary: "payee-1",
      }),
      "checkpoint",
      blockSec,
    );
    eachApi(payee, (findings, warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(warnings, "claim-erased", "claim payee"), true, label);
    });
  });

  it("an old extract anchor is not an upper bound on a payer erasure", () => {
    if (!arm()) return;
    const blockSec = windowEndSec;
    const erasedAtMs = blockSec * 1000 + 86_400_000;
    const payer = withAnchor(
      erasureInput({ hide: ["payer"], names: ["payer"], erasedAtMs, retentionUntilMs: T0 + 50_000 }),
      "extract",
      blockSec,
    );
    eachApi(payer, (findings, _warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(findings, "erasure-of-financial-claim"), false, label);
    });
    const payee = withAnchor(
      erasureInput({
        hide: ["payee"],
        names: ["payee"],
        erasedAtMs,
        retentionUntilMs: T0 + 50_000,
        beneficiary: "payee-1",
      }),
      "extract",
      blockSec,
    );
    eachApi(payee, (findings, warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid"), false, label);
      assert.equal(has(warnings, "claim-erased", "claim payee"), true, label);
    });
  });

  it("a later block does not raise the erasedAt ceiling", () => {
    if (!arm()) return;
    const clock = T0 + 50_000;
    const erasedAtMs = clock + SKEW_MS + 1_000;
    const input = withAnchor(
      erasureInput({
        hide: ["amount"],
        names: ["amount"],
        erasedAtMs,
        retentionUntilMs: clock,
        trustedNowMs: clock,
      }),
      "checkpoint",
      Math.ceil((clock + 3_600_000) / 1000),
    );
    eachApi(input, (findings, _warnings, label) => {
      assert.equal(has(findings, "erasure-record-invalid", "later than trusted time"), true, label);
    });
  });

  it("reads trustedNowMs once", () => {
    if (!arm()) return;
    const clock = T0 + 50_000;
    const future = YEAR_2099;
    const input = erasureInput({ hide: [], names: ["amount"], erasedAtMs: future, retentionUntilMs: future });
    let reads = 0;
    Object.defineProperty(input, "trustedNowMs", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return reads === 1 ? clock : future;
      },
    });
    const report = audit(input as never);
    assert.equal(reads, 1);
    assert.equal(report.ok, false);
    assert.equal(invalid(report, "later than trusted time"), true);
    let windowReads = 0;
    const windowInput: Record<string, unknown> = {
      windows: [{ receipts: input.receipts, checkpoints: input.checkpoints, extract: input.extract }],
      issuerTrust: input.issuerTrust,
      trust: input.trust,
      presentationAudience: input.presentationAudience,
      erasureRecords: input.erasureRecords,
      erasurePolicy: input.erasurePolicy,
    };
    Object.defineProperty(windowInput, "trustedNowMs", {
      enumerable: true,
      configurable: true,
      get() {
        windowReads += 1;
        return windowReads === 1 ? clock : future;
      },
    });
    const run = auditWindows(windowInput as never);
    assert.equal(windowReads, 1);
    assert.equal(has(namedOf(run, "findings"), "erasure-record-invalid", "later than trusted time"), true);
  });

  it("a frozen input and a getter-only windows list match the report with no erasure records", () => {
    const body = spend({ nonce: "n-freeze-1------", x402PaymentRef: "ref-freeze-1" });
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const checkpoint = checkpointFor(blind.issued, T0 + 50_000);
    const window = { receipts: [blind.presentation], checkpoints: [checkpoint], extract: rail.extract };
    const shared = {
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: rail.trust,
      presentationAudience: AUD,
    };
    const plain = auditWindows({ ...shared, windows: [window] });
    assert.equal(plain.ok, true, JSON.stringify({ findings: plain.findings, warnings: plain.warnings }));
    assert.equal(plain.guarantee, "unconditional");
    const same = (report: typeof plain) => {
      assert.equal(report.ok, plain.ok);
      assert.equal(report.guarantee, plain.guarantee);
      assert.equal(JSON.stringify(report), JSON.stringify(plain));
    };
    same(auditWindows(Object.freeze({ ...shared, windows: [{ ...window }] }) as never));
    same(auditWindows({ ...shared, windows: [Object.freeze({ ...window })] }));
    let reads = 0;
    const viaGetter: Record<string, unknown> = { ...shared };
    Object.defineProperty(viaGetter, "windows", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return [{ ...window }];
      },
    });
    same(auditWindows(viaGetter as never));
    assert.equal(reads, 1);
    const classicInput = {
      receipts: [blind.presentation],
      checkpoints: [checkpoint],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: shared.issuerTrust,
      presentationAudience: AUD,
    };
    const classic = audit(classicInput);
    assert.equal(classic.ok, true, JSON.stringify(classic.findings));
    assert.equal(classic.guarantee, "unconditional");
    const frozenClassic = audit(Object.freeze({ ...classicInput, receipts: [...classicInput.receipts], checkpoints: [...classicInput.checkpoints] }));
    assert.equal(JSON.stringify(frozenClassic), JSON.stringify(classic));
  });

  function privateCollections(
    own: Record<string, unknown>,
    checkpoints: unknown,
    extract: unknown,
    reads: { checkpoints: number; extract: number },
  ): object {
    class Box {
      #checkpoints: unknown;
      #extract: unknown;
      constructor() {
        this.#checkpoints = checkpoints;
        this.#extract = extract;
        for (const [key, value] of Object.entries(own)) {
          Object.defineProperty(this, key, { value, enumerable: true, writable: true, configurable: true });
        }
        const install = (key: "checkpoints" | "extract", read: () => unknown) => {
          Object.defineProperty(this, key, {
            enumerable: true,
            configurable: true,
            get() {
              reads[key] += 1;
              return read.call(this);
            },
          });
        };
        install("checkpoints", function (this: Box) {
          return this.#checkpoints;
        });
        install("extract", function (this: Box) {
          return this.#extract;
        });
      }
    }
    return new Box();
  }

  it("audit reads private checkpoints and extract as 0.22.0 does and matches that result", () => {
    const body = spend({ nonce: "n-private-audit-", x402PaymentRef: "ref-private-audit" });
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const checkpoint = checkpointFor(blind.issued, T0 + 50_000);
    const plainInput = {
      receipts: [blind.presentation],
      checkpoints: [checkpoint],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
    };
    const plain = audit(plainInput);
    assert.equal(plain.ok, true, JSON.stringify(plain.findings));
    assert.equal(plain.guarantee, "unconditional");
    const reads = { checkpoints: 0, extract: 0 };
    const { checkpoints, extract, ...own } = plainInput;
    const report = audit(privateCollections(own, checkpoints, extract, reads) as never);
    assert.equal(reads.checkpoints, 3);
    assert.equal(reads.extract, 4);
    assert.equal(report.ok, plain.ok);
    assert.equal(report.guarantee, plain.guarantee);
    assert.equal(JSON.stringify(report), JSON.stringify(plain));
  });

  it("audit refuses a private checkpoints getter that does not return a list", () => {
    const body = spend({ nonce: "n-private-bad-c-", x402PaymentRef: "ref-private-bad-c" });
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const fields = {
      receipts: [blind.presentation],
      extract: rail.extract,
      trust: rail.trust,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      presentationAudience: AUD,
    };
    const listed = audit({ ...fields, checkpoints: 5 as never });
    const reads = { checkpoints: 0, extract: 0 };
    const held = audit(privateCollections(fields, 5, rail.extract, reads) as never);
    assert.equal(reads.checkpoints, 3);
    assert.equal(reads.extract, 4);
    assert.equal(listed.ok, false);
    assert.equal(listed.findings[0]?.code, "presented-object-malformed");
    assert.equal(JSON.stringify(held), JSON.stringify(listed));
  });

  it("auditWindows reads private checkpoints and extract as 0.22.0 does and matches that result", () => {
    const body = spend({ nonce: "n-private-win---", x402PaymentRef: "ref-private-win" });
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const checkpoint = checkpointFor(blind.issued, T0 + 50_000);
    const shared = {
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: rail.trust,
      presentationAudience: AUD,
    };
    const plain = auditWindows({
      ...shared,
      windows: [{ receipts: [blind.presentation], checkpoints: [checkpoint], extract: rail.extract }],
    });
    assert.equal(plain.ok, true, JSON.stringify({ findings: plain.findings, warnings: plain.warnings }));
    assert.equal(plain.guarantee, "unconditional");
    const reads = { checkpoints: 0, extract: 0 };
    const window = privateCollections({ receipts: [blind.presentation] }, [checkpoint], rail.extract, reads);
    const report = auditWindows({ ...shared, windows: [window as never] });
    assert.equal(reads.checkpoints, 2);
    assert.equal(reads.extract, 3);
    assert.equal(report.ok, plain.ok);
    assert.equal(report.guarantee, plain.guarantee);
    assert.equal(JSON.stringify(report), JSON.stringify(plain));
  });

  it("auditWindows refuses a private extract getter that does not return an extract", () => {
    const body = spend({ nonce: "n-private-bad-e-", x402PaymentRef: "ref-private-bad-e" });
    const blind = presented(body, []);
    const rail = extractFor(body.x402PaymentRef as string);
    const checkpoint = checkpointFor(blind.issued, T0 + 50_000);
    const shared = {
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: rail.trust,
      presentationAudience: AUD,
    };
    const receipts = [blind.presentation];
    const listed = auditWindows({
      ...shared,
      windows: [{ receipts, checkpoints: [checkpoint], extract: 5 as never }],
    });
    const reads = { checkpoints: 0, extract: 0 };
    const held = auditWindows({
      ...shared,
      windows: [privateCollections({ receipts }, [checkpoint], 5, reads) as never],
    });
    assert.equal(reads.checkpoints, 0);
    assert.equal(reads.extract, 1);
    assert.equal(listed.ok, false);
    assert.equal(listed.findings[0]?.code, "presented-object-malformed");
    assert.equal(JSON.stringify(held), JSON.stringify(listed));
  });

  it("counts receiptHash calls for 1, 2 and 4 records over 8 receipts", () => {
    const hook = new URL("./helpers/count-receipt-hash.ts", import.meta.url).href;
    const main = fileURLToPath(new URL("./helpers/hash-cost-main.ts", import.meta.url));
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", "--import", hook, main],
      { encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
    const counts = JSON.parse(result.stdout) as { skipped?: boolean; one: number; two: number; four: number };
    if (counts.skipped === true) return;
    assert.equal(counts.one, 40, `receiptHash calls 1=${counts.one} 2=${counts.two} 4=${counts.four}`);
    assert.equal(counts.two, 40, `receiptHash calls 1=${counts.one} 2=${counts.two} 4=${counts.four}`);
    assert.equal(counts.four, 40, `receiptHash calls 1=${counts.one} 2=${counts.two} 4=${counts.four}`);
  });

  it("documents that an anchor does not time the destruction", () => {
    const note = readFileSync(join("spec", "notes", "erasure-record.md"), "utf8");
    const upgrading = readFileSync(join("docs", "UPGRADING.md"), "utf8");
    for (const text of [note, upgrading]) {
      assert.equal(text.includes("when the record was made"), true);
      assert.equal(text.includes("when the data was destroyed"), true);
      assert.equal(text.includes("what was kept before"), true);
      assert.equal(text.includes("must not be taken from the presented package"), true);
    }
  });
});
