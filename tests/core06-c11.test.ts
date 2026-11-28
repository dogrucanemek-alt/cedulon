/**
 * The 14 scenarios the narrow check of 796b6f1 still found open.
 * Behaviour is what that check measured. The prose assertion is the
 * sentence that check found still contradicting the measurement, so
 * the test fails on 796b6f1 until that sentence is gone.
 */
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { audit, auditWindows, type AuditReport, type Finding } from "@cedulon/audit";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  buildCheckpointClaims,
  checkpointHash,
  rfc9162LeafHash,
  signCheckpoint,
  validInclusionProof,
  verifyInclusionEnvelope,
  type InclusionReceipt,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import { decisionTokenToCbor, verifyDecisionToken, type DecisionTokenClaims } from "@cedulon/core";
import { CTY_DECISION, CTY_INCLUSION, CTY_MANIFEST, cborMap, encodeCbor, signCoseSign1 } from "@cedulon/cose";
import { manifestHash, manifestToCbor, signManifest, type TradeManifestBody } from "@cedulon/manifest";
import { counterSign, generateReceiptKeys, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { gatedSettle, generateExtractKeys, signRailExtract, unguardedSettle } from "@cedulon/x402-adapter";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const coreText = () => readFileSync(join(root, "spec/draft-dogru-cedulon-core-06.md"), "utf8");
const checkpointText = () => readFileSync(join(root, "spec/draft-dogru-cedulon-checkpoint-02.md"), "utf8");
const flat = (s: string) => s.replace(/\s+/g, " ").trim();

function between(text: string, start: string, end: string): string {
  const normalized = text.replace(/\r\n/g, "\n");
  const i = normalized.indexOf(start);
  assert.notEqual(i, -1, `missing start: ${start}`);
  const j = normalized.indexOf(end, i + start.length);
  assert.notEqual(j, -1, `missing end: ${end}`);
  return normalized.slice(i, j);
}

function lineStarting(text: string, prefix: string): string {
  const line = text.split("\n").find((entry) => entry.startsWith(prefix));
  assert.ok(line, prefix);
  return line;
}

function codes(report: { findings: Finding[]; warnings?: Finding[] }): string[] {
  return [...report.findings, ...(report.warnings ?? [])].map((f) => `${f.code}@${f.id}`);
}

function has(report: { findings: Finding[]; warnings?: Finding[] }, code: string, id?: string): boolean {
  return [...report.findings, ...(report.warnings ?? [])].some(
    (f) => f.code === code && (id === undefined || f.id === id),
  );
}

function run(input: object): AuditReport {
  return audit(input as never);
}

describe("core-06 c11 narrow check", () => {
  const H = "ab".repeat(32);

  function world() {
    const issuer = generateReceiptKeys();
    const payee = generateReceiptKeys();
    const rail = generateExtractKeys();
    const claims = {
      payer: "p",
      payee: "q",
      amount: "1",
      currency: "USD",
      policyHash: H,
      manifestHash: null as string | null,
      noManifest: true,
      x402PaymentRef: "r",
      nonce: "n".repeat(16),
      prevReceiptHash: null as string | null,
      timestampMs: 50,
      outcome: "settled" as const,
    };
    const receipt = (over: Record<string, unknown> = {}) =>
      signReceipt({ ...claims, ...over }, issuer.privateKeyPem, issuer.publicKeyPem);
    const checkpoint = (rs: SignedReceipt[] = [], start = 0, end = 100, epoch = 1, prev: SignedCheckpoint | null = null) =>
      signCheckpoint(
        buildCheckpointClaims(epoch, rs, start, end, prev ? checkpointHash(prev) : null),
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
    const row = (ref = "r", timestampMs = 50, over: Record<string, unknown> = {}) => ({
      ref,
      amount: "1",
      currency: "USD",
      timestampMs,
      ...over,
    });
    const ex = (
      settlements: ReturnType<typeof row>[] = [],
      windowStartMs = 0,
      windowEndMs = 100,
      clockSkewMs = 0,
      over: Record<string, unknown> = {},
    ) =>
      signRailExtract(
        { accountId: "a", railId: "x", windowStartMs, windowEndMs, clockSkewMs, settlements, ...over },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    const pin = (windowStartMs = 0, windowEndMs = 100) => ({
      publicKeyPem: rail.publicKeyPem,
      accountId: "a",
      railId: "x",
      windowStartMs,
      windowEndMs,
    });
    return { issuer, payee, receipt, checkpoint, row, ex, pin, ia: { publicKeyPem: issuer.publicKeyPem } };
  }

  it("B4: empty requestHash does not verify at exact expiry, and a bad acceptance hash is not a delivery mismatch", () => {
    const { issuer, payee, receipt, checkpoint, row, ex, pin, ia } = world();
    const claims: DecisionTokenClaims = {
      requestHash: "",
      policyHash: H,
      expiryMs: 1000,
      nonce: "n".repeat(16),
      singleUseId: "once",
    };
    const cose = signCoseSign1(decisionTokenToCbor(claims), issuer.privateKeyPem, CTY_DECISION);
    assert.equal(
      verifyDecisionToken(
        {
          claims,
          publicKeyPem: issuer.publicKeyPem,
          encoding: "cose",
          coseHex: Buffer.from(cose).toString("hex"),
        },
        1000,
        issuer.publicKeyPem,
      ),
      false,
    );

    const body: TradeManifestBody = {
      description: "d",
      amount: "1",
      currency: "USD",
      acceptanceCriteriaHash: "bad",
      cancelCondition: "none",
      expiresAtMs: 10_000,
    };
    const manifest = {
      body,
      signature: "",
      publicKeyPem: issuer.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(signCoseSign1(manifestToCbor(body), issuer.privateKeyPem, CTY_MANIFEST)).toString("hex"),
    };
    const settled = gatedSettle(
      null,
      {
        req: { amount: 1n, currency: "USD", payee: "q", nonce: "n".repeat(16), nowMs: 1 },
        payer: "p",
        paymentHeader: "mock",
        manifest,
        manifestTrust: issuer.publicKeyPem,
      },
      { receiptPrivatePem: issuer.privateKeyPem, receiptPublicPem: issuer.publicKeyPem },
      1,
    );
    assert.equal(settled.status, 402);
    if (settled.status === 402) assert.equal(settled.reason, "malformed-acceptance-criteria-hash");

    const signed = counterSign(
      receipt({ manifestHash: manifestHash(manifest), noManifest: false }),
      payee.privateKeyPem,
      payee.publicKeyPem,
      issuer.publicKeyPem,
      H,
    );
    const report = run({
      receipts: [signed],
      checkpoints: [checkpoint([signed])],
      extract: ex([row()]),
      trust: pin(),
      issuerTrust: ia,
      manifest,
      manifestTrust: ia,
      payeeTrust: { q: payee.publicKeyPem },
    });
    assert.equal(has(report, "malformed-acceptance-criteria-hash"), true);
    assert.equal(has(report, "delivery-mismatch"), false);

    const may = lineStarting(coreText(), "| MAY-T8-11 |");
    const delivery = lineStarting(coreText(), "| delivery-mismatch |");
    const skip = "comparison is not made when `acceptanceCriteriaHash` is not 64 lowercase hex";
    assert.match(may, new RegExp(skip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(delivery, new RegExp(skip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  });

  it("B8: an empty neighbour hardens, a neighbour whose rows are outside its window stays deferred, and [0, 20) does not cover [0, 19)", () => {
    const { receipt, checkpoint, row, ex, pin, ia } = world();
    const signed = receipt({ timestampMs: 95 });
    const base = {
      receipts: [signed],
      checkpoints: [checkpoint([signed])],
      extract: ex([], 0, 100, 10),
      trust: pin(),
      issuerTrust: ia,
    };
    const empty = run({ ...base, nextExtract: ex([], 100, 200, 10) });
    const outside = run({ ...base, nextExtract: ex([row("other", 99)], 100, 200, 10) });
    const windows = [
      { receipts: [], checkpoints: [], extract: ex([row("both", 5)], 0, 10, 6) },
      { receipts: [], checkpoints: [], extract: ex([], 10, 20, 6) },
    ];
    const both = auditWindows({ windows, trust: pin(0, 20), issuerTrust: ia });
    const tooWide = auditWindows({ windows, trust: pin(0, 19), issuerTrust: ia });
    assert.equal(empty.ok, false);
    assert.equal(has(empty, "receipt-without-settlement"), true);
    assert.equal(outside.ok, false);
    assert.equal(outside.guarantee, "conditional");
    assert.equal(has(outside, "boundary-deferred"), true);
    assert.equal(has(outside, "extract-scope-mismatch", "other"), true);
    assert.equal(both.ok, true);
    assert.equal(both.guarantee, "conditional");
    assert.equal(has(both.windows[0]!, "boundary-deferred", "both"), true);
    assert.equal(tooWide.ok, false);
    assert.equal(tooWide.findings.some((f) => f.code === "extract-scope-mismatch" && f.id === "windows"), true);

    const must = lineStarting(coreText(), "| MUST-T10-17 |");
    assert.doesNotMatch(
      must,
      /each hardens into the completeness finding when that adjacent extract is presented, verifies, abuts the window, and does not name the `ref`\./,
    );
    assert.match(
      must,
      /single-window warning stands when the adjacent extract is not presented/,
    );
    assert.match(
      must,
      /A neighbour whose every row falls outside its own window leaves the receipt `boundary-deferred`/,
    );
    const step5 = flat(between(coreText(), "5. Scope the receipts.", "6. Walk the receipts"));
    assert.match(step5, /every row falls outside its own window leaves the receipt `boundary-deferred`/);
    const narrative = flat(between(coreText(), "The boundary allowance of `MUST-T10-17`", "| ID | Requirement |"));
    assert.doesNotMatch(narrative, /the receipt side hardens when the adjacent window's extract is presented,/);
    assert.match(narrative, /every row falls outside its own window leaves the receipt `boundary-deferred`/);
  });

  it("M3: uppercase anchor coseHex is a named refusal, and a pinless anchor on a genesis chain does not break it", () => {
    const { receipt, checkpoint, row, ex, pin, ia } = world();
    const signed = receipt();
    const cp = checkpoint([signed]);
    const anchor = checkpoint([], 0, 1, 0);
    const pinned = run({
      receipts: [signed],
      checkpoints: [cp],
      extract: ex([row()]),
      trust: pin(),
      issuerTrust: ia,
      anchorCheckpoint: { ...anchor, coseHex: anchor.coseHex.toUpperCase() },
    });
    const pinless = run({
      receipts: [signed],
      checkpoints: [cp],
      extract: ex([row()]),
      trust: pin(),
      anchorCheckpoint: anchor,
    });
    assert.equal(
      pinned.findings.some(
        (f) => f.code === "checkpoint-total-mismatch" && f.id === "anchor" && f.detail.includes("hex-not-lowercase"),
      ),
      true,
    );
    assert.equal(pinned.findings.some((f) => f.code === "issuer-key-mismatch" && f.id === "anchor"), false);
    assert.equal(pinless.ok, true);
    assert.equal(has(pinless, "receipt-chain-break"), false);

    const para = flat(between(coreText(), "A pinless anchor is ignored on this revision", "\n\nAn empty epoch"));
    assert.doesNotMatch(para, /and the chain break is reported/);
    assert.match(para, /a genesis chain does not break/);
  });

  it("M6: an unreadable pin still measures rows, a body that omits accountId is not well-formed, and 0 and empty string are absence", () => {
    const { row, ex, pin } = world();
    const signed = ex([row("rail-only", 50)]);
    const broken = { ...signed, signature: Buffer.alloc(64).toString("base64") };
    const unread = run({ receipts: [], checkpoints: [], extract: broken, trust: { ...pin(), publicKeyPem: "not-a-key" } });
    assert.equal(has(unread, "trust-key-unreadable"), true);
    assert.equal(has(unread, "settlement-without-receipt"), true);
    assert.equal(has(unread, "extract-key-mismatch"), false);

    const body: Record<string, unknown> = { ...signed.body };
    delete body.accountId;
    const noAccount = run({ receipts: [], checkpoints: [], extract: { ...signed, body } });
    assert.equal(noAccount.ok, true);
    assert.equal(noAccount.guarantee, "conditional");
    assert.equal(has(noAccount, "settlement-comparison-skipped"), true);
    assert.equal(has(noAccount, "extract-scope-mismatch"), false);
    assert.equal(
      noAccount.warnings.some(
        (f) => f.code === "settlement-comparison-skipped" && f.detail.includes("missing-extract-accountId"),
      ),
      true,
    );
    assert.equal(JSON.parse(JSON.stringify(noAccount.scope ?? {})).accountId, undefined);

    const shapes = [0, "", []].map((extract) => run({ receipts: [], checkpoints: [], extract, trust: pin() }));
    assert.deepEqual(
      shapes.map((rep) => has(rep, "presented-object-malformed")),
      [false, false, true],
    );
    const readable = run({ receipts: [], checkpoints: [], extract: broken, trust: pin() });
    assert.equal(has(readable, "extract-key-mismatch"), true);

    const text = flat(coreText());
    assert.doesNotMatch(text, /well-formed body that omits `accountId`/);
    assert.match(text, /a body that omits `accountId` is not well-formed/);
    assert.match(text, /scope record does not name `accountId`/);
  });

  it("M7: an empty inclusion list warns only when no tier-2 input was supplied, and {} is witness-inclusion-invalid", () => {
    const cp = checkpointWorld();
    const base = cp.common();
    const absent = run(base);
    const empty = run({ ...base, inclusionReceipts: [] });
    const emptyPair = run({ ...base, inclusionReceipts: [], layer2: {} });
    assert.equal(has(absent, "witness-inclusion-not-exercised"), false);
    assert.equal(has(absent, "witness-inclusion-invalid"), false);
    assert.equal(empty.ok, true);
    assert.equal(has(empty, "witness-inclusion-not-exercised"), true);
    assert.equal(has(empty, "witness-inclusion-invalid"), false);
    assert.equal(emptyPair.ok, false);
    assert.equal(has(emptyPair, "witness-inclusion-invalid"), true);
    assert.equal(has(emptyPair, "witness-inclusion-not-exercised"), false);

    const impl = flat(between(coreText(), "A pinless anchor is ignored on this revision", "\n\nAn empty epoch"));
    assert.match(impl, /only when no tier-2 input was supplied/);
    assert.match(impl, /Beside `layer2: \{\}` the warning is absent and the only code is `witness-inclusion-invalid`/);
    assert.match(impl, /Absence of the list warns nothing/);
    const bullet = coreText().split("\n").find((entry) => entry.includes("an empty inclusion list warns")) ?? "";
    assert.match(bullet, /only when no tier-2 input was supplied/);
    assert.match(bullet, /Beside `\{\}` the warning is absent and the only code is `witness-inclusion-invalid`/);
    assert.match(bullet, /Absence of the list warns nothing/);
  });

  it("M9: gatedSettle refuses before it settles, unguardedSettle can settle, and audit ignores a token", () => {
    const { issuer } = world();
    const req = { amount: 1n, currency: "USD", payee: "q", nonce: "0123456789abcdef", nowMs: 20 };
    const input = { req, payer: "p", paymentHeader: "mock" };
    const keys = { receiptPrivatePem: issuer.privateKeyPem, receiptPublicPem: issuer.publicKeyPem };
    const expired = signManifest(
      {
        description: "d",
        amount: "1",
        currency: "USD",
        acceptanceCriteriaHash: H,
        cancelCondition: "none",
        expiresAtMs: 19,
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const cases = [
      { ...input, paymentHeader: "" },
      { ...input, req: { ...req, nonce: "short" } },
      { ...input, manifest: expired },
      input,
    ].map((item) => gatedSettle(null, item, keys, 20));
    assert.deepEqual(
      cases.map((result) => result.status),
      [402, 402, 402, 402],
    );
    assert.deepEqual(
      cases.map((result) => (result.status === 402 ? result.reason : "settled")),
      ["payment-required", "nonce-too-short", "manifest-unauthenticated", "engine-unavailable"],
    );
    assert.deepEqual(
      cases.map((result) => "receipt" in result),
      [false, false, false, false],
    );
    const unsafe = unguardedSettle({ ...input, manifest: expired }, keys, 20);
    assert.equal(unsafe.status, 200);
    const plain = run({ receipts: [], checkpoints: [] });
    const withToken = run({ receipts: [], checkpoints: [], decisionToken: { dummy: true } });
    assert.deepEqual(plain, withToken);

    const text = flat(coreText());
    assert.doesNotMatch(
      text,
      /The reference audit, and `unguardedSettle`, the path that takes no policy engine, can settle a payment/,
    );
    assert.match(text, /`audit\(\)` does not settle, and a token on the input does not change the report/);
  });

  it("M15: an empty caller list beside extract rows is a mismatch, and MCP accepts an empty extraSettlements list", async () => {
    const { receipt, checkpoint, row, ex, pin, ia } = world();
    const signed = receipt();
    const base = {
      receipts: [signed],
      checkpoints: [checkpoint([signed])],
      extract: ex([row()]),
      trust: pin(),
      issuerTrust: ia,
    };
    const reps = [[row()], [row("other")], []].map((settlements) => run({ ...base, settlements }));
    assert.deepEqual(
      reps.map((rep) => rep.ok),
      [true, false, false],
    );
    assert.deepEqual(
      reps[1]!.findings.map((f) => f.code),
      ["extract-settlement-mismatch"],
    );
    assert.equal(reps[1]!.counts.receipts.matched, 1);
    assert.equal(reps[2]!.ok, false);
    assert.equal(has(reps[2]!, "extract-settlement-mismatch"), true);

    const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
    const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const probe = globalThis as typeof globalThis & { cedulonProbeTransport?: unknown };
    probe.cedulonProbeTransport = serverTransport;
    const hook = registerHooks({
      resolve(specifier, context, next) {
        if (specifier === "@modelcontextprotocol/sdk/server/stdio.js") {
          return {
            url: "data:text/javascript,export class StdioServerTransport { constructor() { return globalThis.cedulonProbeTransport; } }",
            shortCircuit: true,
          };
        }
        return next(specifier, context);
      },
    });
    const client = new Client({ name: "local-conformance-fixture", version: "1" });
    try {
      await import(new URL("../packages/mcp-server/src/index.ts", import.meta.url).href);
      await client.connect(clientTransport);
      const extract = ex([row()]);
      const reasons: Array<string | undefined> = [];
      const errors: boolean[] = [];
      for (const extraSettlements of [[row()], []]) {
        const rep = await client.callTool({
          name: "cedulon_audit",
          arguments: { extract, extraSettlements, trust: pin(), issuerTrust: ia },
        });
        const content = rep.content as Array<{ text?: string }>;
        const result = JSON.parse(content[0]?.text ?? "{}") as { reason?: string };
        reasons.push(result.reason);
        errors.push(Boolean(rep.isError));
      }
      assert.deepEqual(reasons, ["extra-settlements-with-extract", undefined]);
      assert.equal(errors[1], false);
    } finally {
      await client.close();
      await clientTransport.close();
      await serverTransport.close();
      hook.deregister();
      delete probe.cedulonProbeTransport;
    }

    const text = coreText();
    assert.doesNotMatch(text, /An empty caller list adds nothing/);
    assert.doesNotMatch(text, /An empty list adds nothing/);
    assert.match(text, /An empty caller list beside an extract that carries rows is `extract-settlement-mismatch`/);
    assert.match(text, /An empty `extraSettlements` list is accepted/);
  });
});

function checkpointWorld() {
  const issuer = generateReceiptKeys();
  const witnessKeys = generateReceiptKeys();
  const rail = generateExtractKeys();
  let seq = 0;
  const T = 1_700_000_000_000;
  const ip = { issuerTrust: { publicKeyPem: issuer.publicKeyPem } };
  const wp = { witnessTrust: { publicKeyPem: witnessKeys.publicKeyPem } };
  const rec = (ts: number, prev: string | null = null, other: Record<string, unknown> = {}) =>
    signReceipt(
      {
        payer: "p",
        payee: "q",
        amount: "5",
        currency: "USD",
        policyHash: "a".repeat(64),
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: `ref-${++seq}`,
        timestampMs: ts,
        nonce: `nonce-${seq}`.padEnd(16, "-"),
        prevReceiptHash: prev,
        outcome: "settled",
        ...other,
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const ck = (
    epoch: number,
    rs: SignedReceipt[],
    start: number,
    end: number,
    prev: string | null = null,
    other: Record<string, unknown> = {},
  ) =>
    signCheckpoint(
      { ...buildCheckpointClaims(epoch, rs, start, end, prev), ...other },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  const ro = rec(T + 1);
  const c1 = ck(1, [ro], T, T + 10);
  const scope = { accountId: "acct", railId: "rail", windowStartMs: T, windowEndMs: T + 10 };
  const settlements = [
    {
      ref: ro.claims.x402PaymentRef ?? "",
      timestampMs: ro.claims.timestampMs,
      amount: ro.claims.amount,
      currency: ro.claims.currency,
    },
  ];
  const extract = signRailExtract({ ...scope, settlements }, rail.privateKeyPem, rail.publicKeyPem);
  const trust = { ...scope, publicKeyPem: rail.publicKeyPem };
  const common = () => ({ receipts: [ro], checkpoints: [c1], extract, trust, settlements, ...ip, ...wp });
  const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
  const rfcAlg = "rfc9162-sha256" as const;
  function inclusion(
    candidate: Uint8Array,
    opts: { isRfc?: boolean; root?: string; index?: number; size?: number } = {},
  ): InclusionReceipt {
    const statementHash = sha(candidate);
    const index = opts.index ?? 0;
    const size = opts.size ?? 1;
    const treeHead = opts.root ?? statementHash;
    const entries: Array<[number, string | number]> = [
      [1, statementHash],
      [2, index],
      [3, treeHead],
    ];
    if (opts.isRfc) entries.push([4, size], [5, rfcAlg]);
    const coseHex = Buffer.from(
      signCoseSign1(encodeCbor(cborMap(entries)), witnessKeys.privateKeyPem, CTY_INCLUSION),
    ).toString("hex");
    return {
      statementHash,
      index,
      treeHead,
      issuerPublicKeyPem: witnessKeys.publicKeyPem,
      coseHex,
      inclusionProof: {
        leafIndex: index,
        siblings: [],
        ...(opts.isRfc ? { alg: rfcAlg, treeSize: size } : {}),
      },
      ...(opts.isRfc ? { alg: rfcAlg, treeSize: size } : {}),
    };
  }
  const inner = Buffer.from(c1.coseHex, "hex");
  return { T, ip, wp, rec, ck, ro, c1, common, inclusion, inner, witnessKeys, issuer };
}

describe("checkpoint-02 c11 narrow check", () => {
  it("MAJOR 1: a sibling is 64 lowercase hex, and a partial tier-2 object is invalid", () => {
    const cp = checkpointWorld();
    const rfcLeaf = cp.inclusion(cp.inner, { isRfc: true, root: rfc9162LeafHash(cp.inner) });
    const base = { ...cp.common(), inclusionReceipts: [rfcLeaf] };
    const shape = (layer2: unknown) => run({ ...base, layer2 });
    const hx = cp.inner.toString("hex");
    const invalid = [{}, [], { inclusionProof: rfcLeaf.inclusionProof }, { candidateStatementHex: hx }].map(shape);
    for (const rep of invalid) {
      assert.equal(rep.ok, false);
      assert.equal(has(rep, "witness-inclusion-invalid", "witness-layer2"), true);
    }
    for (const layer2 of [undefined, null, "", 0, false]) {
      const rep = shape(layer2);
      assert.equal(rep.ok, true);
      assert.equal(has(rep, "witness-inclusion-not-exercised", "witness-layer2"), true);
    }
    const candidates = [hx, hx.toUpperCase(), "", "a", 42].map((candidateStatementHex) =>
      shape({ candidateStatementHex, inclusionProof: rfcLeaf.inclusionProof }),
    );
    assert.equal(candidates[0]!.ok, true);
    assert.equal(has(candidates[0]!, "witness-inclusion-invalid"), false);
    for (const rep of candidates.slice(1)) {
      assert.equal(rep.ok, false);
      assert.equal(has(rep, "witness-inclusion-invalid", "witness-layer2"), true);
    }
    assert.deepEqual(
      [2, 62, 64, 66].map((n) => validInclusionProof({ leafIndex: 0, siblings: ["a".repeat(n)] })),
      [false, false, true, false],
    );
    assert.equal(validInclusionProof({ leafIndex: 0, siblings: ["aa"] }), false);
    assert.equal(validInclusionProof({ leafIndex: 0, siblings: ["a".repeat(64)] }), true);

    const text = checkpointText();
    assert.doesNotMatch(text, /A sibling hash has the same hex form/);
    assert.match(text, /A sibling hash is 64 lowercase hexadecimal characters/);
    assert.match(text, /`aa` does not verify/);
  });

  it("MAJOR 3: a broken receipt under a usable witness pin is checkpoint-not-anchored, not unauthenticated-witness", () => {
    const cp = checkpointWorld();
    const rfcLeaf = cp.inclusion(cp.inner, { isRfc: true, root: rfc9162LeafHash(cp.inner) });
    const altered = Buffer.from(rfcLeaf.coseHex, "hex");
    altered[altered.length - 1] ^= 1;
    const broken = { ...rfcLeaf, coseHex: altered.toString("hex") };
    const witnessCase = (trust: object | undefined, layer2?: object) =>
      run({ ...cp.common(), witnessTrust: trust, inclusionReceipts: [broken], ...(layer2 === undefined ? {} : { layer2 }) });
    const pinned = witnessCase(cp.wp.witnessTrust);
    const unpinned = witnessCase(undefined);
    const pinnedPair = witnessCase(cp.wp.witnessTrust, {});
    assert.equal(pinned.ok, true);
    assert.equal(has(pinned, "checkpoint-not-anchored", "epoch-1"), true);
    assert.equal(has(pinned, "witness-inclusion-not-exercised", "witness-layer2"), true);
    assert.equal(has(pinned, "unauthenticated-witness"), false);
    assert.equal(has(unpinned, "unauthenticated-witness", "witness"), true);
    assert.equal(has(unpinned, "witness-inclusion-not-exercised", "witness-layer2"), true);
    assert.equal(pinnedPair.ok, false);
    assert.equal(has(pinnedPair, "witness-inclusion-invalid", "witness-layer2"), true);
    assert.equal(has(pinnedPair, "checkpoint-not-anchored", "epoch-1"), true);
    assert.equal(has(pinnedPair, "witness-inclusion-not-exercised"), false);
    assert.equal(has(pinnedPair, "unauthenticated-witness"), false);

    const text = checkpointText();
    assert.doesNotMatch(
      text,
      /unpinned or unverifiable inclusion receipt reaches it alongside `unauthenticated-witness`/,
    );
    assert.match(
      text,
      /an unverifiable inclusion receipt reaches it alongside `unauthenticated-witness` only when no usable witness pin is held/,
    );
  });

  it("MAJOR 4: an empty inclusion list warns only with no tier-2 input, and {} suppresses that warning", () => {
    const cp = checkpointWorld();
    const base = cp.common();
    const absent = run(base);
    const empty = run({ ...base, inclusionReceipts: [] });
    const emptyPair = run({ ...base, inclusionReceipts: [], layer2: {} });
    assert.equal(has(absent, "witness-inclusion-not-exercised"), false);
    assert.equal(empty.ok, true);
    assert.equal(has(empty, "witness-inclusion-not-exercised", "witness-layer2"), true);
    assert.equal(emptyPair.ok, false);
    assert.equal(codes(emptyPair).some((code) => code.startsWith("witness-inclusion-invalid@")), true);
    assert.equal(has(emptyPair, "witness-inclusion-not-exercised"), false);

    const impl = flat(between(coreText(), "A pinless anchor is ignored on this revision", "\n\nAn empty epoch"));
    assert.match(impl, /only when no tier-2 input was supplied/);
    assert.match(impl, /Beside `layer2: \{\}` the warning is absent and the only code is `witness-inclusion-invalid`/);
    const bullet = coreText().split("\n").find((entry) => entry.includes("an empty inclusion list warns")) ?? "";
    assert.match(bullet, /only when no tier-2 input was supplied/);
    assert.match(bullet, /Beside `\{\}` the warning is absent and the only code is `witness-inclusion-invalid`/);
  });

  it("MAJOR 5: a receipt the walk cannot place is receipt-chain-break, and the head rule depends on where it sits", () => {
    const cp = checkpointWorld();
    const outside = cp.rec(cp.T + 10, "b".repeat(64));
    const inside = cp.rec(cp.T + 9, "b".repeat(64));
    const emptyCp = cp.ck(1, [], cp.T, cp.T + 10);
    const unplacedCp = cp.ck(1, [inside], cp.T, cp.T + 10, null, { chainHeadHash: null });
    const wrongHead = cp.ck(1, [inside], cp.T, cp.T + 10);
    const coverage = (receipt: SignedReceipt, checkpoint: SignedCheckpoint) =>
      run({ ...cp.ip, receipts: [receipt], checkpoints: [checkpoint] });
    const outsideReport = coverage(outside, emptyCp);
    const insideReport = coverage(inside, unplacedCp);
    const hashHead = coverage(inside, wrongHead);
    assert.equal(has(outsideReport, "receipt-chain-break"), true);
    assert.equal(has(outsideReport, "window-coverage"), true);
    assert.equal(has(insideReport, "receipt-chain-break"), true);
    assert.equal(has(insideReport, "checkpoint-head-mismatch"), false);
    assert.equal(has(insideReport, "window-coverage"), false);
    assert.equal(has(hashHead, "receipt-chain-break"), true);
    assert.equal(has(hashHead, "checkpoint-head-mismatch", "epoch-1-head"), true);

    const step2 = flat(
      between(
        checkpointText(),
        "2. Every chained receipt MUST fall in exactly one checkpoint",
        "3. Walk the checkpoints",
      ),
    );
    assert.match(step2, /receipt the walk cannot place/);
    assert.match(step2, /exact `endMs`/);
    assert.match(step2, /null head is accepted/);
    assert.match(step2, /`checkpoint-head-mismatch`/);
  });

  it("MAJOR 10: the -01 changes state that head and chain findings need a signed value matching the presented copy", () => {
    const changes = between(checkpointText(), "# Changes since -01", "# IANA Considerations");
    assert.match(changes, /broken value was signed and matches the presented copy/);
    assert.match(changes, /Changing only the JSON copy made the anchor and the main checkpoint `issuer-key-mismatch`/);
    assert.match(changes, /that checkpoint does not verify/);
  });

  it("MAJOR 11: index equal to tree size equal to 1 verifies at tier 1 and fails tier 2, and that is not internal consistency of a log", () => {
    const cp = checkpointWorld();
    const impossible = cp.inclusion(cp.inner, { isRfc: true, index: 1, size: 1, root: rfc9162LeafHash(cp.inner) });
    assert.equal(verifyInclusionEnvelope(impossible, cp.witnessKeys.publicKeyPem), true);
    const tier1 = run({ ...cp.common(), inclusionReceipts: [impossible] });
    assert.equal(tier1.ok, true);
    assert.equal(has(tier1, "witness-inclusion-not-exercised", "witness-layer2"), true);
    const tier2 = run({
      ...cp.common(),
      inclusionReceipts: [impossible],
      layer2: { candidateStatementHex: cp.inner.toString("hex"), inclusionProof: impossible.inclusionProof },
    });
    assert.equal(tier2.ok, false);
    assert.equal(has(tier2, "witness-inclusion-invalid", "witness-layer2"), true);

    const witness = flat(between(checkpointText(), "## The witness root", "## Checkpoint claims"));
    assert.doesNotMatch(witness, /says that some log is internally consistent/);
    assert.match(witness, /says that key signed the statement/);
    assert.match(witness, /index equal to tree size equal to 1/);
    const iana = flat(between(checkpointText(), "## application/cedulon-inclusion+cbor", "Interoperability considerations:"));
    assert.doesNotMatch(iana, /establishes that some log is internally/);
    assert.match(iana, /establishes that the key signed that statement and nothing about which log/);
  });

  it("MAJOR 12: presentation order can report epoch 10, and a verifying anchor receipt can still fail as equivocation", () => {
    const cp = checkpointWorld();
    const fork1 = cp.ck(1, [], cp.T, cp.T + 10);
    const e10 = cp.ck(10, [], cp.T + 90, cp.T + 100);
    const e10fork = cp.ck(10, [], cp.T + 90, cp.T + 101);
    const order = run({
      receipts: [],
      settlements: [],
      inclusionReceipts: [],
      ...cp.ip,
      ...cp.wp,
      checkpoints: [e10, cp.c1, fork1, e10fork],
    });
    assert.equal(has(order, "equivocation", "epoch-10"), true);
    const log = new MemoryTransparencyService(cp.witnessKeys);
    const own = anchorCheckpoint(log, cp.c1);
    const anchor = run({
      receipts: [],
      settlements: [],
      ...cp.ip,
      ...cp.wp,
      anchorCheckpoint: cp.c1,
      checkpoints: [fork1],
      inclusionReceipts: [own],
    });
    assert.equal(has(anchor, "equivocation", "epoch-1"), true);
    assert.equal(has(anchor, "window-coverage", "anchor"), true);
    assert.equal(has(anchor, "checkpoint-withheld"), false);

    const text = checkpointText();
    assert.doesNotMatch(text, /its receipt does not fail the audit/);
    assert.doesNotMatch(text, /its own receipt does not fail the audit/);
    assert.match(text, /Its receipt can still fail the audit as `equivocation`/);
    const step = between(text, "6. Compare the surviving witness records", "## Finding codes");
    assert.match(step, /This is a finding and the audit MUST fail/);
    assert.ok(step.indexOf("`checkpoint-withheld` SHOULD be used") < step.indexOf("This is a finding and the audit MUST fail"));
  });
});
