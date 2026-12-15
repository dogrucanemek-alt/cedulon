/**
 * A hybrid run over windows walks a gap, keeps that window's time anchors,
 * and reviews erasure records once for the run.
 * Verifier and review calls are counted by a load hook on the built packages,
 * registered before any package loads. Every key is made inside a test,
 * after the runtime guard.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";

type GapNote = { window: number | null; finding: { code: string; detail: string; id: string } };
type GapNotes = { findings: GapNote[] };
type GapGlobal = typeof globalThis & {
  __gapReview: number;
  __gapBind: number;
  __gapClock: unknown[];
  __gapAnchorNotes: GapNotes | undefined;
};

const gap = globalThis as GapGlobal;
gap.__gapReview = 0;
gap.__gapBind = 0;
gap.__gapClock = [];
gap.__gapAnchorNotes = undefined;

function afterBrace(source: string, marker: string, body: string): string {
  const at = source.indexOf(marker);
  if (at < 0) throw new Error(`count hook: ${marker} not found`);
  const brace = source.indexOf("{", at);
  if (brace < 0) throw new Error(`count hook: brace missing after ${marker}`);
  return `${source.slice(0, brace + 1)}${body}${source.slice(brace + 1)}`;
}

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    if (path.includes("/packages/audit/dist/erasure-review.js")) {
      source = afterBrace(source, "export function reviewPresentedErasure", "\n    globalThis.__gapReview = (globalThis.__gapReview ?? 0) + 1;");
      source = afterBrace(source, "export function bindErasureRun", "\n    globalThis.__gapBind = (globalThis.__gapBind ?? 0) + 1;");
      source = afterBrace(
        source,
        "export function erasureClock",
        "\n    globalThis.__gapClock = globalThis.__gapClock ?? []; globalThis.__gapClock.push(nowMs);",
      );
    }
    if (path.includes("/packages/audit/dist/index.js")) {
      const needle = "anchorNotesCache.set(input, notes);";
      if (!source.includes(needle)) throw new Error(`count hook: anchor note cache not found in ${url}`);
      source = source.replace(needle, `${needle} globalThis.__gapAnchorNotes = notes;`);
    }
    return { ...loaded, source };
  },
});

const auditPublic = await import("@cedulon/audit");
const checkpointPkg = await import("@cedulon/checkpoint");
const cosePkg = await import("@cedulon/cose");
const receiptsPkg = await import("@cedulon/receipts");
const railPkg = await import("@cedulon/x402-adapter");
const worked = await import("../examples/worked-10try/run.ts");
const holderApi = await import("./helpers/hybrid-holder-api.ts");
const blindedHolder = await import("./helpers/blinded-holder.ts");
const pqFixtures = await import("./pq-fixtures.ts");

const { SPEND_PROFILE, auditWindows, auditWindowsHybrid } = auditPublic;
const { anchoredExtractOctets, buildCheckpointClaims, checkpointHash, signHybridCheckpoint } = checkpointPkg;
const { createHybridPolicy } = cosePkg;
const { keyThumbprint, receiptHash, signErasureRecord, signHybridReceipt } = receiptsPkg;
const { generateExtractKeys, signHybridRailExtract, signRailExtract } = railPkg;
const { buildWorkedExample, hybridPolicyConfig } = worked;
const { apiHolder } = holderApi;
const { holderAudits, pairPolicy } = blindedHolder;
const { receiptClaims, requirePositiveRuntime } = pqFixtures;
const { anchorOverOctets } = await import("./helpers/time-anchor-baseline.ts");

type HybridPolicyConfig = import("@cedulon/cose").HybridPolicyConfig;
type HybridRecordOptions = import("@cedulon/audit").HybridRecordOptions;
type WindowsInput = import("@cedulon/audit").WindowsInput;
type WindowsReport = import("@cedulon/audit").WindowsReport;
type Finding = WindowsReport["findings"][number];
type SignedCheckpoint = import("@cedulon/checkpoint").SignedCheckpoint;
type RailSettlement = import("@cedulon/x402-adapter").RailSettlement;

const S = 1_700_000_000_000;
const H = 3_600_000;

type Fix = {
  policy: HybridPolicyConfig;
  rail: HybridRecordOptions["rail"];
  railKeys: ReturnType<typeof generateExtractKeys>;
  classic: Parameters<typeof signHybridCheckpoint>[1];
  pq: Parameters<typeof signHybridCheckpoint>[2];
  issuerPem: string;
};

let cache: Fix | undefined;
function fx(): Fix {
  if (cache) return cache;
  const holder = apiHolder();
  const audits = holderAudits(holder);
  const railKeys = generateExtractKeys();
  cache = {
    policy: audits.policy,
    rail: pairPolicy("rail", railKeys.publicKeyPem, holder.issuerPq.publicKeyPem),
    railKeys,
    classic: holder.k.issuerSigner,
    pq: holder.issuerPqSigner,
    issuerPem: holder.k.issuer.publicKeyPem,
  };
  return cache;
}

function resetCounters(): void {
  gap.__gapReview = 0;
  gap.__gapBind = 0;
  gap.__gapClock = [];
  gap.__gapAnchorNotes = undefined;
}

function hybridExtract(start: number, end: number, settlements: RailSettlement[] = []) {
  const f = fx();
  return signHybridRailExtract(
    { accountId: "acct-1", railId: "mock-rail", windowStartMs: start, windowEndMs: end, settlements },
    f.railKeys.privateKeyPem,
    f.railKeys.publicKeyPem,
    f.pq,
  );
}

function classicExtract(start: number, end: number, settlements: RailSettlement[] = []) {
  const f = fx();
  return signRailExtract(
    { accountId: "acct-1", railId: "mock-rail", windowStartMs: start, windowEndMs: end, settlements },
    f.railKeys.privateKeyPem,
    f.railKeys.publicKeyPem,
  );
}

function checkpoints(spans: Array<readonly [number, number]>): unknown[] {
  const f = fx();
  const out: unknown[] = [];
  let prev: string | null = null;
  spans.forEach(([start, end], index) => {
    const signed = signHybridCheckpoint(buildCheckpointClaims(index + 1, [], start, end, prev), f.classic, f.pq);
    out.push(signed);
    prev = checkpointHash(signed.checkpoint as SignedCheckpoint);
  });
  return out;
}

function windowAt(checkpoint: unknown, extract: unknown | undefined, receipts: unknown[] = []): Record<string, unknown> {
  const window: Record<string, unknown> = { receipts, checkpoints: [checkpoint] };
  if (extract !== undefined) window.extract = extract;
  return window;
}

function threeWindows(extracts: Array<unknown | undefined>, spans: Array<readonly [number, number]>, receipts: unknown[][] = [[], [], []]): unknown[] {
  const cps = checkpoints(spans);
  return [0, 1, 2].map((index) => windowAt(cps[index], extracts[index], receipts[index] ?? []));
}

function trustOf(start?: number, end?: number): Record<string, unknown> {
  const f = fx();
  return {
    publicKeyPem: f.railKeys.publicKeyPem,
    accountId: "acct-1",
    railId: "mock-rail",
    ...(start !== undefined && end !== undefined ? { windowStartMs: start, windowEndMs: end } : {}),
  };
}

function run(windows: unknown[], extra: Record<string, unknown> = {}): WindowsReport {
  resetCounters();
  const f = fx();
  return auditWindowsHybrid({ windows, ...extra } as never, f.policy, { rail: f.rail });
}

function contiguous(): Array<readonly [number, number]> {
  return [0, 1, 2].map((index) => [S + index * H, S + (index + 1) * H] as const);
}

function tile(report: WindowsReport): Finding | undefined {
  return report.findings.find((finding) => finding.code === "extract-scope-mismatch" && finding.id === "windows");
}

function ownExtractFinding(report: WindowsReport, index: number): boolean {
  const onWindow = report.windows[index]?.findings.some((finding) => finding.id === "extract") ?? false;
  const onRun = report.findings.some((finding) => finding.id === "extract" && finding.window === index);
  return onWindow || onRun;
}

function legacyAt(report: WindowsReport, index: number): boolean {
  const match = (finding: { code: string; id: string; detail: string; window?: number }) =>
    finding.code === "pq-signature-missing" && finding.id === "extract" && finding.detail === "legacy-object" &&
    (finding.window === undefined || finding.window === index);
  return (report.windows[index]?.findings.some(match) ?? false) || report.findings.some((finding) => match(finding) && finding.window === index);
}

const spans = contiguous;

describe("hybrid windows: a gap keeps its index", () => {
  it("walks a window that presents no extract and names that window in the tiling finding", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const report = run(threeWindows([hybridExtract(times[0]![0], times[0]![1]), undefined, hybridExtract(times[2]![0], times[2]![1])], times));
    assert.equal(report.windows.length, 3);
    assert.equal(report.ok, false);
    assert.equal(tile(report)?.detail, "window 1 has no accepted extract");
    assert.equal(Object.hasOwn(tile(report) ?? {}, "window"), false);
    assert.equal(ownExtractFinding(report, 1), false);
    assert.equal(report.findings.some((finding) => finding.code === "presented-object-malformed" && finding.id === "input"), false);
    assert.equal(report.findings.some((finding) => finding.detail === "windows-extract-deferred"), false);
  });

  it("walks a refused extract at the end and names that window in the tiling finding", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const report = run(
      threeWindows(
        [hybridExtract(times[0]![0], times[0]![1]), hybridExtract(times[1]![0], times[1]![1]), classicExtract(times[2]![0], times[2]![1])],
        times,
      ),
    );
    assert.equal(report.windows.length, 3);
    assert.equal(report.ok, false);
    assert.equal(legacyAt(report, 2), true);
    assert.equal(tile(report)?.detail, "window 2 has no accepted extract");
    assert.equal(report.findings.some((finding) => finding.code === "presented-object-malformed" && finding.id === "input"), false);
  });

  it("walks a refused extract in the middle window and names the lowest refused window", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const report = run(
      threeWindows(
        [hybridExtract(times[0]![0], times[0]![1]), classicExtract(times[1]![0], times[1]![1]), hybridExtract(times[2]![0], times[2]![1])],
        times,
      ),
    );
    const row = (finding: Finding): [string, string, string] | [string, string, string, number] =>
      Object.hasOwn(finding, "window")
        ? [finding.code, finding.id, finding.detail, finding.window!]
        : [finding.code, finding.id, finding.detail];
    assert.equal(report.windows.length, 3);
    assert.equal(report.ok, false);
    assert.equal(report.summary, "audit: 2 finding(s) → FAIL");
    assert.deepEqual(report.findings.map(row), [
      ["pq-signature-missing", "extract", "legacy-object", 1],
      ["extract-scope-mismatch", "windows", "window 1 has no accepted extract"],
    ]);
    assert.equal(Object.hasOwn(report.findings[1]!, "window"), false);
    assert.deepEqual(report.windows.map((window) => window.summary), [
      "audit: balanced",
      "audit: 1 finding(s) → FAIL",
      "audit: balanced",
    ]);
    assert.deepEqual(report.windows.map((window) => window.findings.map(row)), [
      [],
      [["pq-signature-missing", "extract", "legacy-object"]],
      [],
    ]);
    assert.equal(Object.hasOwn(report.windows[1]!.findings[0]!, "window"), false);
  });

  it("names the lowest gap when one window presents nothing and a later window is refused", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const report = run(
      threeWindows([hybridExtract(times[0]![0], times[0]![1]), undefined, classicExtract(times[2]![0], times[2]![1])], times),
    );
    assert.equal(report.windows.length, 3);
    assert.equal(ownExtractFinding(report, 1), false);
    assert.equal(legacyAt(report, 2), true);
    assert.equal(tile(report)?.detail, "window 1 has no accepted extract");
  });

  it("leaves a receipt facing a gap deferred for the next extract", () => {
    if (!requirePositiveRuntime()) return;
    const ref = "gap-receipt";
    const times: Array<readonly [number, number]> = [
      [S, S + H],
      [S + H, S + 2 * H],
      [S + H, S + 2 * H],
    ];
    const signed = signHybridReceipt(
      receiptClaims({ x402PaymentRef: ref, timestampMs: S + H - 1_000, amount: "1", currency: "USD", nonce: "nonce-gap-receipt" }),
      fx().classic,
      fx().pq,
    );
    const settlement: RailSettlement = { ref, amount: "1", currency: "USD", timestampMs: S + H + 1_000 };
    const report = run(
      threeWindows(
        [hybridExtract(times[0]![0], times[0]![1]), undefined, hybridExtract(times[2]![0], times[2]![1], [settlement])],
        times,
        [[signed], [], []],
      ),
    );
    const deferred = report.windows[0]?.warnings.find((warning) => warning.code === "boundary-deferred" && warning.needs?.ref === ref);
    assert.equal(deferred?.needs?.evidence, "nextExtract");
    assert.equal(report.windows.length, 3);
  });

  it("leaves a row facing a gap deferred and does not harden it", () => {
    if (!requirePositiveRuntime()) return;
    const ref = "gap-row";
    const times = spans();
    const settlement: RailSettlement = { ref, amount: "1", currency: "USD", timestampMs: S + H - 1_000 };
    const report = run(
      threeWindows(
        [hybridExtract(times[0]![0], times[0]![1], [settlement]), undefined, hybridExtract(times[2]![0], times[2]![1])],
        times,
      ),
    );
    const deferred = report.windows[0]?.warnings.find((warning) => warning.code === "boundary-deferred" && warning.id === ref);
    assert.equal(deferred?.needs?.evidence, "receipts");
    assert.equal(report.findings.some((finding) => finding.code === "settlement-without-receipt" && finding.id === ref), false);
    assert.equal(report.resolved, 0);
  });

  it("audits every window without the stated run bounds when a gap breaks the tile", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const report = run(
      threeWindows([hybridExtract(times[0]![0], times[0]![1]), undefined, hybridExtract(times[2]![0], times[2]![1])], times),
      { trust: trustOf(S - 1, S + 3 * H) },
    );
    assert.equal(report.windows.length, 3);
    assert.equal(tile(report)?.detail, "window 1 has no accepted extract");
    const details = [...report.findings, ...report.windows.flatMap((window) => window.findings)].map((finding) => finding.detail);
    assert.equal(details.some((detail) => detail.includes("expected window") || detail.includes("stated run")), false);
  });
});

describe("hybrid windows: time anchors keep a gap's accepted set", () => {
  it("places a gap window's checkpoint anchor on that window", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const cps = checkpoints(times);
    const classic = (cps[1] as { checkpoint: SignedCheckpoint }).checkpoint;
    const anchor = { ...anchorOverOctets(Buffer.from(classic.coseHex, "hex"), 1_700_000_100), endMs: 1 };
    const windows = [0, 1, 2].map((index) =>
      windowAt(cps[index], index === 1 ? undefined : hybridExtract(times[index]![0], times[index]![1])),
    );
    const report = run(windows, { timeAnchor: anchor, trust: trustOf() });
    assert.equal(report.windows.length, 3);
    assert.equal(report.windows[1]?.findings.some((finding) => finding.code === "time-anchor-endms-mismatch"), true);
    assert.equal(report.windows[0]?.findings.some((finding) => finding.code === "time-anchor-endms-mismatch"), false);
    assert.equal(report.windows[2]?.findings.some((finding) => finding.code === "time-anchor-endms-mismatch"), false);
  });

  it("keeps an anchor of a refused extract off every window", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const refused = classicExtract(times[1]![0], times[1]![1]);
    const octets = anchoredExtractOctets(refused);
    assert.ok(octets);
    const anchor = { ...anchorOverOctets(octets, 1_700_000_100), endMs: 1 };
    const windows = threeWindows(
      [hybridExtract(times[0]![0], times[0]![1]), refused, hybridExtract(times[2]![0], times[2]![1])],
      times,
    );
    const report = run(windows, { extractAnchors: anchor, trust: trustOf() });
    const notes = gap.__gapAnchorNotes;
    assert.ok(notes);
    const missed = notes.findings.filter((note) => note.finding.code === "time-anchor-digest-mismatch");
    assert.equal(missed.length, 1);
    assert.equal(missed[0]?.window, null);
    assert.equal(missed[0]?.finding.detail.includes("anchored extract octets"), true);
    const published = report.findings.filter((finding) => finding.code === "time-anchor-digest-mismatch");
    assert.equal(published.length, 1);
    assert.equal(Object.hasOwn(published[0]!, "window"), false);
    assert.equal(
      report.windows.some((window) => window.findings.some((finding) => finding.code === "time-anchor-digest-mismatch")),
      false,
    );
  });
});

describe("hybrid windows: erasure records are reviewed once", () => {
  function receipt(ref: string, timestampMs: number) {
    return signHybridReceipt(
      receiptClaims({ x402PaymentRef: ref, timestampMs, amount: "1", currency: "USD", nonce: `nonce-${ref}` }),
      fx().classic,
      fx().pq,
    );
  }

  function twoWindows(records: unknown, nowMs?: number): WindowsReport {
    const times = spans();
    const left = receipt("present-left", S + 1_000);
    const right = receipt("present-right", S + H + 1_000);
    const windows = [
      windowAt(checkpoints([times[0]!])[0], hybridExtract(times[0]![0], times[0]![1]), [left]),
      windowAt(checkpoints([times[1]!])[0], hybridExtract(times[1]![0], times[1]![1]), [right]),
    ];
    return run(windows, {
      erasureRecords: records,
      ...(nowMs !== undefined ? { trustedNowMs: nowMs } : {}),
      trust: trustOf(),
    });
  }

  it("reviews one record list for every window and warns once for the receipt that was not given", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const times = spans();
    const left = receipt("present-left", S + 1_000);
    const right = receipt("present-right", S + H + 1_000);
    const missing = createHash("sha256").update("missing-receipt").digest("hex");
    const hashes = [receiptHash(left.receipt), receiptHash(right.receipt), missing].sort();
    const record = signErasureRecord(
      {
        receiptHashes: hashes,
        claims: hashes.map((hash) => ({ receiptHash: hash, claims: ["payer"] })),
        erasedAtMs: S + 10 * H,
        basis: "subject-request",
        signer: keyThumbprint(f.issuerPem),
      },
      f.classic,
      f.pq,
    );
    const cps = checkpoints(times);
    const report = run(
      [
        windowAt(cps[0], hybridExtract(times[0]![0], times[0]![1]), [left]),
        windowAt(cps[1], hybridExtract(times[1]![0], times[1]![1]), [right]),
      ],
      { erasureRecords: [record], trust: trustOf() },
    );
    assert.equal(report.windows.length, 2);
    assert.equal(gap.__gapReview, 1);
    assert.equal(gap.__gapBind, 2);
    const unmatched = report.warnings.filter((warning) => warning.code === "erasure-record-unmatched");
    assert.equal(unmatched.length, 1);
    assert.equal(unmatched[0]?.id, missing);
    assert.equal(
      report.windows.some((window) =>
        [...window.findings, ...window.warnings].some((finding) => finding.code === "erasure-record-unmatched"),
      ),
      false,
    );
    assert.equal(report.findings.some((finding) => finding.detail === "windows-erasure-deferred"), false);
  });

  it("reads the run clock once and leaves it off each window", () => {
    if (!requirePositiveRuntime()) return;
    const now = S + 10 * H;
    const report = twoWindows({}, now);
    assert.equal(report.windows.length, 2);
    assert.deepEqual(gap.__gapClock, [now, undefined, undefined]);
  });

  it("gives one erasure record the report of the one-element list", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const left = receipt("present-left", S + 1_000);
    const right = receipt("present-right", S + H + 1_000);
    const cps = checkpoints(times);
    const windows = [
      windowAt(cps[0], hybridExtract(times[0]![0], times[0]![1]), [left]),
      windowAt(cps[1], hybridExtract(times[1]![0], times[1]![1]), [right]),
    ];
    const single = run(windows, { erasureRecords: {}, trust: trustOf() });
    const singleReview = gap.__gapReview;
    const listed = run(windows, { erasureRecords: [{}], trust: trustOf() });
    assert.equal(single.windows.length, 2);
    assert.equal(listed.windows.length, 2);
    assert.equal(singleReview, 1);
    assert.equal(gap.__gapReview, 1);
    assert.deepEqual(single, listed);
    assert.equal(single.findings.some((finding) => finding.detail === "windows-erasure-deferred"), false);
    const invalid = single.findings.filter((finding) => finding.code === "erasure-record-invalid" && finding.id === "erasureRecords");
    assert.equal(invalid.length, 1);
    assert.equal(Object.hasOwn(invalid[0]!, "window"), false);
  });

  it("opens the run for null and gives one erasure-record-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const report = twoWindows(null);
    assert.equal(report.windows.length, 2);
    assert.equal(gap.__gapReview, 1);
    assert.equal(gap.__gapBind, 2);
    const invalid = report.findings.filter((finding) => finding.code === "erasure-record-invalid" && finding.id === "erasureRecords");
    assert.equal(invalid.length, 1);
    assert.equal(Object.hasOwn(invalid[0]!, "window"), false);
  });

  it("leaves an empty erasure list the same as a run with the field off", () => {
    if (!requirePositiveRuntime()) return;
    const times = spans();
    const windows = threeWindows(
      [0, 1, 2].map((index) => hybridExtract(times[index]![0], times[index]![1])),
      times,
    );
    const empty = run(windows, { erasureRecords: [], trust: trustOf() });
    const emptyReview = gap.__gapReview;
    const omitted = run(windows, { trust: trustOf() });
    assert.equal(empty.windows.length, 3);
    assert.equal(omitted.windows.length, 3);
    assert.equal(emptyReview, 0);
    assert.equal(gap.__gapReview, 0);
    assert.deepEqual(empty, omitted);
  });
});

describe("hybrid windows: the post-quantum guarantee survives an erasure finding", () => {
  it("stays conditional when one window has a pq-* finding and the erasure record is invalid", () => {
    if (!requirePositiveRuntime()) return;
    const example = buildWorkedExample();
    if (example.pq.skipped || example.issuerMlDsa87 === null) throw new Error("pq-unsupported-runtime");
    const body = example.extract.body;
    resetCounters();
    const report = auditWindowsHybrid(
      {
        windows: [
          {
            receipts: [example.pq.receipt, example.receipt],
            checkpoints: [example.pq.checkpoint],
            extract: example.extract,
          },
        ],
        erasureRecords: {},
        trust: {
          publicKeyPem: example.rail.publicKeyPem,
          accountId: body.accountId,
          railId: body.railId,
          windowStartMs: body.windowStartMs,
          windowEndMs: body.windowEndMs,
        },
      },
      hybridPolicyConfig(example),
      {},
    );
    assert.equal(report.windows.length, 1);
    const pq = report.windows[0]!.findings.filter((finding) => finding.code.startsWith("pq-"));
    assert.equal(pq.length, 1);
    const invalid = report.findings.filter((finding) => finding.code === "erasure-record-invalid");
    assert.equal(invalid.length, 1);
    assert.equal(Object.hasOwn(invalid[0]!, "window"), false);
    assert.equal(report.findings.some((finding) => finding.detail === "windows-erasure-deferred"), false);
    assert.equal(report.guarantee, "conditional");
    // One erasure review for the run, the two findings counted once each, and
    // no other reason for the conditional guarantee.
    assert.equal(gap.__gapReview, 1);
    assert.deepEqual(
      report.findings.map((finding) => finding.code),
      ["pq-signature-missing", "erasure-record-invalid"],
    );
    assert.equal(report.summary, "audit: 2 finding(s) → FAIL");
    assert.deepEqual((report as unknown as { warnings: unknown[] }).warnings, []);
    assert.deepEqual(
      report.windows[0]!.warnings.map((warning) => warning.code),
      ["counterparty-unbound"],
    );
  });

  it("leaves a classic custom profile unconditional when the erasure record is invalid", () => {
    if (!requirePositiveRuntime()) return;
    const example = buildWorkedExample();
    const body = example.extract.body;
    const built = createHybridPolicy(hybridPolicyConfig(example));
    if (!built.ok) throw new Error(built.code);
    const report = auditWindows({
      windows: [{ receipts: [example.receipt], checkpoints: [example.checkpoint], extract: example.extract }],
      issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
      erasureRecords: {},
      erasurePolicy: built.policy,
      trust: {
        publicKeyPem: example.rail.publicKeyPem,
        accountId: body.accountId,
        railId: body.railId,
        windowStartMs: body.windowStartMs,
        windowEndMs: body.windowEndMs,
      },
      profile: {
        ...SPEND_PROFILE,
        bind: () => ({ ok: false as const, detail: "custom bind", code: "pq-signature-missing" }),
      },
    } as unknown as WindowsInput);
    assert.equal(report.windows.length, 1);
    assert.equal(report.guarantee, "unconditional");
    assert.equal(report.findings.some((finding) => finding.code === "erasure-record-invalid"), true);
    // The custom profile does produce the post-quantum finding; the classic
    // run does not turn it into a conditional guarantee.
    assert.deepEqual(
      report.windows[0]!.findings.map((finding) => finding.code),
      ["pq-signature-missing"],
    );
  });
});
