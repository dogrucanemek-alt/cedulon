/**
 * The public hybrid audit over windows: the classic walk of the accepted
 * sets, the carried checkpoint, the per-window inclusion use, and the run
 * report. Verifier calls are counted by a load hook on the built packages,
 * registered before any package loads. Every key is made inside a test,
 * after the runtime guard.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridWindowsWalkCalls: Calls }).__hybridWindowsWalkCalls = calls;

const COUNTED: ReadonlyArray<readonly [string, string, string]> = [
  ["/packages/cose/dist/pq-cose.js", "function pqVerify(opened, pqKey) {", "pqVerify"],
  ["/packages/x402-adapter/dist/hybrid-rail.js", "export function verifyHybridRailExtract(extract, railPolicy) {", "rail"],
  ["/packages/effect-extract/dist/hybrid-effect.js", "export function verifyHybridEffectExtract(extract, effectPolicy) {", "effect"],
  ["/packages/manifest/dist/index.js", "export function verifyHybridManifest(evidence, manifestPolicy) {", "manifest"],
  ["/packages/checkpoint/dist/transparency.js", "export function verifyHybridInclusionEnvelope(receipt, witnessPolicy) {", "witness"],
  ["/packages/receipts/dist/index.js", "export function verifyHybridCounterSignature(signed, payeePolicy) {", "payee"],
  ["/packages/receipts/dist/blinded.js", "export function verifyHybridHolderPresentation(evidence, policy, aud) {", "holder"],
];

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const targets = COUNTED.filter(([file]) => path.includes(file));
    if (targets.length === 0) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    for (const [, needle, name] of targets) {
      if (!source.includes(needle)) throw new Error(`count hook: ${name} not found in ${url}`);
      source = source.replace(
        needle,
        `${needle}\n    { const c = globalThis.__hybridWindowsWalkCalls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }`,
      );
    }
    return { ...loaded, source };
  },
});

const auditPublic = await import("@cedulon/audit");
const checkpointPkg = await import("@cedulon/checkpoint");
const cosePkg = await import("@cedulon/cose");
const manifestPkg = await import("@cedulon/manifest");
const receiptsPkg = await import("@cedulon/receipts");
const railPkg = await import("@cedulon/x402-adapter");
const worked = await import("../examples/worked-10try/run.ts");
const blindedPresent = await import("./helpers/blinded-present.ts");
const blindedHolder = await import("./helpers/blinded-holder.ts");
const holderApi = await import("./helpers/hybrid-holder-api.ts");
const pqFixtures = await import("./pq-fixtures.ts");

const { AUDIT_MAX_WINDOWS, DECISION_PROFILE, SPEND_PROFILE, auditWindows, auditWindowsHybrid, formatWindows } = auditPublic;
const {
  MemoryTransparencyService,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  signHybridCheckpoint,
} = checkpointPkg;
const { createHybridPolicy } = cosePkg;
const { signHybridManifest } = manifestPkg;
const { counterSignHybrid, signHybridReceipt } = receiptsPkg;
const { generateExtractKeys, signHybridRailExtract } = railPkg;
const { buildWorkedExample, hybridPolicyConfig } = worked;
const { AUD } = blindedPresent;
const { holderAudits, pairPolicy } = blindedHolder;
const { apiHolder } = holderApi;
const { receiptClaims, requirePositiveRuntime } = pqFixtures;

type HybridPolicyConfig = import("@cedulon/cose").HybridPolicyConfig;
type HybridRecordOptions = import("@cedulon/audit").HybridRecordOptions;
type HybridWindowsInput = import("@cedulon/audit").HybridWindowsInput;
type WindowsInput = import("@cedulon/audit").WindowsInput;
type WindowsReport = import("@cedulon/audit").WindowsReport;
type SignedCheckpoint = import("@cedulon/checkpoint").SignedCheckpoint;

type Rec = Record<string, unknown>;
type Row = [string, string, string] | [string, string, string, number];
type Finding = { code: string; id: string; detail: string; window?: number };

const T0 = 1_700_000_000_000;
const SPAN = 5_000;

function counted<T>(fn: () => T): { value: T; calls: Calls } {
  const before = { ...calls };
  const value = fn();
  const out: Calls = {};
  for (const [, , name] of COUNTED) out[name] = (calls[name] ?? 0) - (before[name] ?? 0);
  return { value, calls: out };
}

const ZERO: Calls = Object.fromEntries(COUNTED.map(([, , name]) => [name, 0]));

function run(input: unknown, policy: unknown, records: unknown = {}): WindowsReport {
  return auditWindowsHybrid(input as HybridWindowsInput, policy as HybridPolicyConfig, records as HybridRecordOptions);
}

function rows(findings: readonly Finding[]): Row[] {
  return findings.map((f) =>
    f.window === undefined ? [f.code, f.id, f.detail] : [f.code, f.id, f.detail, f.window],
  );
}

function assertReport(report: WindowsReport, expected: Row[]): void {
  assert.deepEqual(rows(report.findings), expected);
  assert.equal(report.ok, false);
  assert.deepEqual(report.windows, []);
  assert.deepEqual(report.warnings, []);
  assert.equal(report.resolved, 0);
  assert.equal(report.guarantee, "conditional");
  assert.equal(report.summary, `audit: ${expected.length} finding(s) → FAIL`);
}

const malformed = (id: string, detail: string): Row => ["presented-object-malformed", id, detail];
const legacy = (id: string, window?: number): Row =>
  window === undefined
    ? ["pq-signature-missing", id, "legacy-object"]
    : ["pq-signature-missing", id, "legacy-object", window];
const findingsLine = (n: number): string => `audit: ${n} finding(s) → FAIL`;
const local = (row: Row): Row => [row[0], row[1], row[2]];
const DECISION_TOTAL: Row = [
  "checkpoint-total-mismatch",
  "epoch-1",
  'checkpoint epoch 1 totals {} != decision records {"allow":"0","deny":"0","defer":"0"}',
];
const COVERAGE_N0: Row = [
  "window-coverage",
  "n0--------------",
  "receipt nonce=n0-------------- ts=1700000000000 is in no checkpoint window",
];
const NO_EXTRACT: Row = ["extract-scope-mismatch", "windows", "window 0 has no accepted extract"];
const ERASURE_SHAPE: Row = ["erasure-record-invalid", "erasureRecords", "erasure-shape"];
const CHAIN_PQ3: Row = [
  "receipt-chain-break",
  "pq00000000000003",
  "receipt chain could not place nonce=pq00000000000003; issuer order is the prevReceiptHash links, not presentation order",
];
const COVERAGE_PQ3: Row = [
  "window-coverage",
  "pq00000000000003",
  "receipt nonce=pq00000000000003 ts=1700000000003 is in no checkpoint window",
];
const UNSETTLED: Row = [
  "receipt-without-settlement",
  "n0--------------",
  "receipt nonce=n0-------------- ref=ref-blind-1 is not on the rail extract",
];

type Walked = {
  summary: string;
  findings: Row[];
  windows: Array<{ summary: string; findings: Row[] }>;
};

function walked(summaryFindings: number, findings: Row[], windowSummary: number, windowFindings: Row[]): Walked {
  return {
    summary: findingsLine(summaryFindings),
    findings,
    windows: [{ summary: findingsLine(windowSummary), findings: windowFindings }],
  };
}

/** The public report of a cell whose deferral is gone: the walk, the copies, and the classic findings. */
function assertWalkedReport(report: WindowsReport, expected: Walked): void {
  assert.equal(report.ok, false);
  assert.deepEqual(report.warnings, []);
  assert.equal(report.resolved, 0);
  assert.equal(report.guarantee, "conditional");
  assert.equal(report.summary, expected.summary);
  assert.deepEqual(rows(report.findings), expected.findings, JSON.stringify(rows(report.findings)));
  assert.equal(report.windows.length, expected.windows.length);
  report.windows.forEach((window, index) => {
    const item = expected.windows[index]!;
    assert.equal(window.ok, false);
    assert.equal(window.summary, item.summary);
    assert.deepEqual(rows(window.findings), item.findings, JSON.stringify(rows(window.findings)));
    for (const finding of window.findings) assert.equal(finding.detail.endsWith("-deferred"), false);
  });
  for (const finding of report.findings) {
    assert.equal(finding.detail.endsWith("-deferred"), false);
    if (finding.window === undefined) continue;
    const onWindow = report.windows[finding.window]?.findings.find(
      (item) => item.code === finding.code && item.id === finding.id && item.detail === finding.detail,
    );
    assert.ok(onWindow, JSON.stringify(rows(report.windows[finding.window]?.findings ?? [])));
    assert.notEqual(onWindow, finding);
  }
}

function win(receipts: unknown[], checkpoints: unknown[], ...extract: unknown[]): Rec {
  return extract.length === 0 ? { receipts, checkpoints } : { receipts, checkpoints, extract: extract[0] };
}

function plainExtract(i: number): Rec {
  return {
    body: {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0 + i * 1_000,
      windowEndMs: T0 + (i + 1) * 1_000,
      settlements: [],
    },
    signature: "00",
  };
}

function spanExtract(i: number): Rec {
  const start = T0 + i * SPAN;
  return {
    body: { accountId: "acct-1", railId: "mock-rail", windowStartMs: start, windowEndMs: start + SPAN, settlements: [] },
    signature: "00",
  };
}

function withoutKey(rec: Rec, key: string): Rec {
  const out = { ...rec };
  delete out[key];
  return out;
}

function makeFixtures() {
  const h = apiHolder();
  const audits = holderAudits(h);
  const holderInput = audits.hybrid(h.holderPqCoseHex) as unknown as Rec;
  const presentation = (holderInput.receipts as Rec[])[0]!;
  const noHolderPq = ((audits.hybrid() as unknown as Rec).receipts as Rec[])[0]!;
  const anchor = holderInput.anchorCheckpoint as Rec;
  const classic = h.k.issuerSigner;
  const pq = h.issuerPqSigner;
  const checkpoints = [1, 2, 3, 4].map((epoch) =>
    signHybridCheckpoint(
      buildCheckpointClaims(epoch, [], T0 + epoch * 10_000, T0 + epoch * 10_000 + 5_000, null),
      classic,
      pq,
    ) as unknown as Rec,
  );
  const receipts = [0, 1, 2].map(() => signHybridReceipt(receiptClaims(), classic, pq) as unknown as Rec);
  const railKeys = generateExtractKeys();
  const railExtracts = [0, 1, 2].map(
    (i) =>
      signHybridRailExtract(
        {
          accountId: "acct-1",
          railId: "mock-rail",
          windowStartMs: T0 + i * 60_000,
          windowEndMs: T0 + (i + 1) * 60_000,
          settlements: [],
        },
        railKeys.privateKeyPem,
        railKeys.publicKeyPem,
        pq,
      ) as unknown as Rec,
  );
  const manifest = signHybridManifest(
    {
      description: "window run terms",
      amount: "1",
      currency: "USD",
      acceptanceCriteriaHash: "a".repeat(64),
      cancelCondition: "none",
      expiresAtMs: 1_900_000_000_000,
    },
    classic,
    pq,
  ) as unknown as Rec;
  const body = checkpoints[3]!;
  const inclusion = {
    ...(new MemoryTransparencyService(h.k.issuer).registerHybrid((body.checkpoint as Rec).coseHex as string, pq) as unknown as Rec),
    checkpoint: body,
  };
  const countersigned = counterSignHybrid(receipts[2]!.receipt as never, h.k.holderSigner, h.holderPqSigner) as unknown as Rec;
  const built = createHybridPolicy(audits.policy);
  if (!built.ok) throw new Error(built.code);
  return {
    policy: audits.policy,
    presentation,
    noHolderPq,
    anchor,
    classicAnchor: anchor.checkpoint as Rec,
    checkpoints,
    receipts,
    classicReceipt: receipts[0]!.receipt as Rec,
    counterStripped: { ...receipts[2]!, receipt: withoutKey(countersigned, "counterPqCoseHex") },
    payee: pairPolicy("payee", h.k.holder.publicKeyPem, h.holderPq.publicKeyPem),
    classicExtract: holderInput.extract as Rec,
    railExtracts,
    manifest,
    classicManifest: manifest.receipt as Rec,
    inclusion,
    issuer: h.k.issuer,
    issuerPem: h.k.issuer.publicKeyPem,
    classicSigner: classic,
    pqSigner: pq,
    rail: pairPolicy("rail", railKeys.publicKeyPem, h.issuerPq.publicKeyPem),
    effect: pairPolicy("effect", railKeys.publicKeyPem, h.issuerPq.publicKeyPem),
    manifestPair: pairPolicy("manifest", h.k.issuer.publicKeyPem, h.issuerPq.publicKeyPem),
    witness: pairPolicy("witness", h.k.issuer.publicKeyPem, h.issuerPq.publicKeyPem),
  };
}

type Fix = ReturnType<typeof makeFixtures>;
let cache: Fix | undefined;
function fx(): Fix {
  cache ??= makeFixtures();
  return cache;
}

function chained(f: Fix, count: number): Rec[] {
  const out: Rec[] = [];
  let prev: string | null = null;
  for (let i = 0; i < count; i += 1) {
    const start = T0 + i * SPAN;
    const signed = signHybridCheckpoint(
      buildCheckpointClaims(i + 1, [], start, start + SPAN, prev),
      f.classicSigner,
      f.pqSigner,
    ) as unknown as Rec;
    out.push(signed);
    prev = checkpointHash(signed.checkpoint as SignedCheckpoint);
  }
  return out;
}

/** One post-quantum finding, and a classic audit that would otherwise stay unconditional. */
function onePqFinding(): WindowsReport {
  const example = buildWorkedExample();
  if (example.pq.skipped || example.issuerMlDsa87 === null) throw new Error("pq-unsupported-runtime");
  const body = example.extract.body;
  return run(
    {
      windows: [
        {
          receipts: [example.pq.receipt, example.receipt],
          checkpoints: [example.pq.checkpoint],
          extract: example.extract,
        },
      ],
      trust: {
        publicKeyPem: example.rail.publicKeyPem,
        accountId: body.accountId,
        railId: body.railId,
        windowStartMs: body.windowStartMs,
        windowEndMs: body.windowEndMs,
      },
    },
    hybridPolicyConfig(example),
  );
}

type Column = "decision" | "erasure" | "extract" | "holder";
type MatrixRow = "a" | "bound" | "anchor" | "receipt" | "counter" | "holder" | "checkpoint" | "extract" | "inclusion" | "manifest";

function cell(row: MatrixRow, column: Column): { input: Rec; records: Rec } {
  const f = fx();
  const input: Rec = { presentationAudience: AUD };
  const records: Rec = {};
  const receipts: unknown[] = [];
  let checkpoints: unknown[] = [f.checkpoints[0]];
  let extract = true;
  if (column === "decision") input.profile = DECISION_PROFILE;
  if (column === "erasure") input.erasureRecords = [{}];
  if (column === "extract" && row !== "extract") extract = false;
  if (column === "holder") {
    records.holder = true;
    if (row !== "holder") receipts.push(f.presentation);
  }
  switch (row) {
    case "a":
      input.erasurePolicy = {};
      break;
    case "bound":
      checkpoints = new Array(257).fill(f.checkpoints[0]);
      break;
    case "anchor":
      input.anchorCheckpoint = f.classicAnchor;
      break;
    case "receipt":
      receipts.unshift(f.classicReceipt);
      break;
    case "counter":
      records.payee = f.payee;
      receipts.unshift(f.counterStripped);
      break;
    case "holder":
      records.holder = true;
      receipts.unshift(f.noHolderPq);
      break;
    case "checkpoint":
      checkpoints = [f.checkpoints[0]!.checkpoint];
      break;
    case "extract":
      if (column === "decision") records.effect = f.effect;
      else records.rail = f.rail;
      break;
    case "inclusion":
      input.inclusionReceipts = [{ checkpoint: f.classicAnchor }];
      break;
    case "manifest":
      records.manifest = f.manifestPair;
      input.manifest = f.classicManifest;
      break;
  }
  input.windows = [extract ? win(receipts, checkpoints, f.classicExtract) : win(receipts, checkpoints)];
  return { input, records };
}

const F: Record<Exclude<MatrixRow, "bound">, Row> = {
  a: malformed("erasurePolicy", "erasure-policy-not-input"),
  anchor: legacy("anchor"),
  receipt: legacy("receipts[0]", 0),
  counter: ["pq-signature-missing", "receipts[0].counter", "legacy-object", 0],
  holder: ["pq-signature-missing", "receipts[0].holder", "pq-absent", 0],
  checkpoint: legacy("checkpoints[0]", 0),
  extract: legacy("extract", 0),
  inclusion: legacy("inclusionReceipts[0].checkpoint"),
  manifest: legacy("manifest"),
};

const MATRIX: Record<MatrixRow, Record<Column, Row[] | "walk" | Walked | null>> = {
  a: { decision: [F.a], erasure: [F.a], extract: [F.a], holder: [F.a] },
  bound: { decision: null, erasure: null, extract: null, holder: null },
  anchor: {
    decision: walked(2, [F.anchor], 1, [DECISION_TOTAL]),
    erasure: "walk",
    extract: "walk",
    holder: walked(2, [F.anchor], 1, [COVERAGE_N0]),
  },
  receipt: {
    decision: walked(2, [legacy("receipts[0]", 0)], 2, [legacy("receipts[0]"), DECISION_TOTAL]),
    erasure: "walk",
    extract: "walk",
    holder: walked(2, [F.receipt], 2, [legacy("receipts[0]"), COVERAGE_N0]),
  },
  counter: {
    decision: walked(
      3,
      [["pq-suite-mismatch", "receipts[0]", "content-type", 0], F.counter],
      3,
      [["pq-suite-mismatch", "receipts[0]", "content-type"], local(F.counter), DECISION_TOTAL],
    ),
    erasure: "walk",
    extract: "walk",
    holder: walked(4, [F.counter], 4, [local(F.counter), CHAIN_PQ3, COVERAGE_PQ3, COVERAGE_N0]),
  },
  holder: {
    decision: walked(
      2,
      [["pq-suite-mismatch", "receipts[0]", "protected-label", 0]],
      2,
      [["pq-suite-mismatch", "receipts[0]", "protected-label"], DECISION_TOTAL],
    ),
    erasure: walked(2, [F.holder, ERASURE_SHAPE], 1, [local(F.holder)]),
    extract: walked(2, [F.holder, NO_EXTRACT], 1, [local(F.holder)]),
    holder: walked(1, [F.holder], 1, [local(F.holder)]),
  },
  checkpoint: {
    decision: walked(1, [F.checkpoint], 1, [local(F.checkpoint)]),
    erasure: "walk",
    extract: "walk",
    holder: walked(2, [F.checkpoint], 2, [local(F.checkpoint), COVERAGE_N0]),
  },
  extract: {
    decision: walked(3, [legacy("extract", 0), NO_EXTRACT], 2, [legacy("extract"), DECISION_TOTAL]),
    erasure: "walk",
    extract: "walk",
    holder: walked(4, [F.extract, NO_EXTRACT], 3, [local(F.extract), UNSETTLED, COVERAGE_N0]),
  },
  inclusion: {
    decision: walked(2, [F.inclusion], 1, [DECISION_TOTAL]),
    erasure: "walk",
    extract: "walk",
    holder: walked(2, [F.inclusion], 1, [COVERAGE_N0]),
  },
  manifest: {
    decision: walked(2, [F.manifest], 1, [DECISION_TOTAL]),
    erasure: "walk",
    extract: "walk",
    holder: walked(2, [F.manifest], 1, [COVERAGE_N0]),
  },
};

function hasRow(report: WindowsReport, expected: Row): boolean {
  return report.findings.some((finding) => {
    if (finding.code !== expected[0] || finding.id !== expected[1] || finding.detail !== expected[2]) return false;
    return expected.length === 4 ? finding.window === expected[3] : finding.window === undefined;
  });
}

/** A former erasure or extract cell whose deferral is gone: the walk, and the finding that replaces it. */
function assertWalked(report: WindowsReport, row: Exclude<MatrixRow, "bound" | "a">, column: "erasure" | "extract"): void {
  assert.ok(report.windows.length > 0, `the walk ran: ${JSON.stringify(rows(report.findings))}`);
  assert.equal(report.ok, false);
  assert.equal(
    report.findings.some((finding) => finding.detail === "windows-erasure-deferred" || finding.detail === "windows-extract-deferred"),
    false,
  );
  assert.equal(hasRow(report, F[row]), true, JSON.stringify(rows(report.findings)));
  if (column === "erasure") {
    const erasure = report.findings.filter((finding) => finding.code === "erasure-record-invalid" && finding.id === "erasureRecords");
    assert.equal(erasure.length, 1, JSON.stringify(rows(report.findings)));
    assert.equal(Object.hasOwn(erasure[0]!, "window"), false);
  }
  if (column === "extract" || row === "extract") {
    const tile = report.findings.filter((finding) => finding.code === "extract-scope-mismatch" && finding.id === "windows");
    assert.equal(tile.length, 1, JSON.stringify(rows(report.findings)));
    assert.equal(tile[0]!.detail, "window 0 has no accepted extract");
    assert.equal(Object.hasOwn(tile[0]!, "window"), false);
  }
}

describe("hybrid windows: the public entry", () => {
  it("exports the windows audit and the window bound, and keeps the internal entry off the package", async () => {
    const audit = await import("@cedulon/audit");
    for (const name of ["prepareHybridWindowsRun", "prepareHybridWindowsLayer", "registerWindowsPrecheck"]) {
      assert.equal(Object.hasOwn(audit, name), false, name);
    }
    assert.equal(typeof audit.auditWindowsHybrid, "function");
    assert.equal(audit.AUDIT_MAX_WINDOWS, 256);
    assert.equal(Object.keys(audit).length, 43);
  });

  it("refuses more than 256 windows before a window is verified, and the classic audit has no window bound", () => {
    if (!requirePositiveRuntime()) return;
    const policy = fx().policy;
    const many = Array.from({ length: 257 }, () => win([], []));
    const { calls: used } = counted(() =>
      assert.throws(() => run({ windows: many }, policy), { message: "audit-too-large: windows 257 > 256; split the window" }),
    );
    assert.deepEqual(used, ZERO);
    const classic = Array.from({ length: 257 }, (_, i) => ({ receipts: [], checkpoints: [], extract: plainExtract(i) }));
    assert.doesNotThrow(() => auditWindows({ windows: classic } as unknown as WindowsInput));
    assert.equal(AUDIT_MAX_WINDOWS, 256);
  });

  it("reads each window's lists before the window count: 257 windows with one malformed list give not-array, and nothing is verified", () => {
    if (!requirePositiveRuntime()) return;
    const policy = fx().policy;
    for (const at of [0, 256]) {
      for (const key of ["receipts", "checkpoints"] as const) {
        const many: unknown[] = Array.from({ length: 257 }, () => win([], []));
        many[at] = key === "receipts" ? { receipts: "x", checkpoints: [] } : { receipts: [], checkpoints: "x" };
        const { value: report, calls: used } = counted(() => run({ windows: many }, policy));
        assertReport(report, [malformed(`windows[${at}].${key}`, "not-array")]);
        assert.deepEqual(used, ZERO);
      }
    }
  });
});

describe("hybrid windows: a run that walks", () => {
  it("audits three chained windows and returns a window report for each", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const cps = chained(f, 3);
    const report = run({
      windows: [0, 1, 2].map((i) => win([], [cps[i]], spanExtract(i))),
    }, f.policy);
    assert.equal(report.windows.length, 3);
    assert.deepEqual(rows(report.findings), []);
    assert.deepEqual(report.windows.map((window) => rows(window.findings)), [[], [], []]);
    assert.equal(report.ok, true);
    for (const window of report.windows) assert.equal(window.findings.some((finding) => finding.id === "anchor"), false);
  });

  it("does not anchor the next window on a checkpoint the previous window refused", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const cps = chained(f, 2);
    const refused = refusedAt(f);
    const report = run({
      windows: [win([], [cps[0], refused], spanExtract(0)), win([], [cps[1]], spanExtract(1))],
    }, f.policy);
    assert.equal(report.windows[0]!.findings.some((finding) => finding.id === "checkpoints[1]" && finding.detail === "legacy-object"), true);
    assert.deepEqual(report.windows[1]!.findings.filter((finding) => finding.id === "anchor"), []);
  });

  it("walks the next window with no anchor when the previous window accepted none", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const cps = chained(f, 2);
    const report = run({
      windows: [win([], [refusedAt(f)], spanExtract(0)), win([], [cps[1]], spanExtract(1))],
    }, f.policy);
    assert.deepEqual(report.windows[1]!.findings.filter((finding) => finding.id === "anchor"), []);
  });

  it("verifies an accepted manifest once", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const { calls: used } = counted(() =>
      run({ windows: [win([], [f.checkpoints[0]], plainExtract(0))], manifest: f.manifest }, f.policy, { manifest: f.manifestPair }),
    );
    assert.equal(used.manifest, 1);
  });

  it("gives a classic manifest one legacy-object, id manifest, with no window", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run(
      { windows: [win([], [f.checkpoints[0]], plainExtract(0))], manifest: f.classicManifest },
      f.policy,
      { manifest: f.manifestPair },
    );
    const hits = report.findings.filter((finding) => finding.id === "manifest");
    assert.deepEqual(rows(hits), [legacy("manifest")]);
    assert.equal(hits[0]!.window, undefined);
    assert.equal(report.windows.some((window) => window.findings.some((finding) => finding.id === "manifest")), false);
  });

  it("keeps a classic inclusion body in the window whose checkpoint matches it, and strips it from the others", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const matched = f.checkpoints[2]!;
    const classicBody = matched.checkpoint as Rec;
    const envelope = new MemoryTransparencyService(f.issuer).registerHybrid(classicBody.coseHex as string, f.pqSigner);
    const report = run(
      {
        windows: [
          win([], [f.checkpoints[0]], plainExtract(0)),
          win([], [f.checkpoints[1]], plainExtract(1)),
          win([], [matched], plainExtract(2)),
        ],
        inclusionReceipts: [{ ...envelope, checkpoint: classicBody }],
        witnessTrust: { publicKeyPem: f.issuerPem },
      },
      f.policy,
      { witness: f.witness },
    );
    assert.equal(report.findings.some((finding) => finding.id === "inclusionReceipts[0].checkpoint"), false);
    assert.equal(report.windows[0]!.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
    assert.equal(report.windows[0]!.warnings.some((warning) => warning.code === "witness-entry-unattributable"), true);
    assert.equal(report.windows[2]!.findings.some((finding) => finding.code === "checkpoint-withheld"), false);
  });

  it("gives one run finding for a classic inclusion body that matches no accepted checkpoint", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const stray = signCheckpoint(buildCheckpointClaims(8, [], T0, T0 + SPAN, null), f.classicSigner);
    const report = run(
      { windows: [win([], [f.checkpoints[0]], plainExtract(0))], inclusionReceipts: [{ checkpoint: stray }] },
      f.policy,
    );
    const hits = report.findings.filter((finding) => finding.id === "inclusionReceipts[0].checkpoint");
    assert.deepEqual(rows(hits), [legacy("inclusionReceipts[0].checkpoint")]);
    assert.equal(report.windows.some((window) => window.findings.some((finding) => finding.id === "inclusionReceipts[0].checkpoint")), false);
  });

  it("states a witness refusal before a wrapper-body refusal", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const body = f.checkpoints[3]!;
    const envelope = new MemoryTransparencyService(f.issuer).registerHybrid(
      (body.checkpoint as Rec).coseHex as string,
      f.pqSigner,
    ) as unknown as Rec;
    const wrapperRefused = { ...envelope, checkpoint: withoutKey(body, "pqCoseHex") };
    const witnessRefused = withoutKey({ ...envelope, checkpoint: body }, "witnessPqCoseHex");
    const report = run(
      { windows: [win([], [f.checkpoints[0]])], inclusionReceipts: [wrapperRefused, witnessRefused] },
      f.policy,
      { witness: f.witness },
    );
    const listed = rows(report.findings);
    const witness = listed.findIndex((row) => row[1] === "inclusionReceipts[1]");
    const wrapper = listed.findIndex((row) => row[1] === "inclusionReceipts[0].checkpoint");
    assert.ok(witness >= 0 && wrapper > witness, JSON.stringify(listed));
    assert.equal(report.windows.length, 1);
    assert.equal(
      report.findings.some((finding) => finding.code === "extract-scope-mismatch" && finding.detail === "window 0 has no accepted extract"),
      true,
    );
    assert.equal(report.findings.some((finding) => finding.detail === "windows-extract-deferred"), false);
  });

  it("goes on to tiling when no window was presented and an inclusion body was", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run({ windows: [], inclusionReceipts: [f.inclusion] }, f.policy);
    assert.equal(report.findings.some((finding) => finding.detail === "hybrid-evidence-empty"), false);
    assert.equal(report.findings.some((finding) => finding.detail === "no windows were presented"), true);
    assert.deepEqual(report.windows, []);
  });
});

function refusedAt(f: Fix): SignedCheckpoint {
  return signCheckpoint(buildCheckpointClaims(9, [], T0, T0 + SPAN, null), f.classicSigner);
}

describe("hybrid windows: the report", () => {
  it("leaves the guarantee conditional for one post-quantum finding and no other conditionality reason", () => {
    if (!requirePositiveRuntime()) return;
    const report = onePqFinding();
    assert.equal(report.ok, false);
    assert.equal(report.guarantee, "conditional");
    assert.equal(report.windows[0]!.guarantee, "conditional");
    assert.deepEqual(
      report.windows[0]!.warnings.map((warning) => warning.code),
      ["counterparty-unbound"],
    );
    assert.deepEqual(report.warnings, []);
  });

  it("leaves the classic run's guarantee to reportGuarantee when a custom profile names a pq-* code", () => {
    if (!requirePositiveRuntime()) return;
    const example = buildWorkedExample();
    const body = example.extract.body;
    const profile = {
      ...SPEND_PROFILE,
      bind: () => ({ ok: false as const, detail: "custom bind", code: "pq-signature-missing" }),
    };
    const report = auditWindows({
      windows: [{ receipts: [example.receipt], checkpoints: [example.checkpoint], extract: example.extract }],
      issuerTrust: { publicKeyPem: example.issuerEd25519.publicKeyPem },
      trust: {
        publicKeyPem: example.rail.publicKeyPem,
        accountId: body.accountId,
        railId: body.railId,
        windowStartMs: body.windowStartMs,
        windowEndMs: body.windowEndMs,
      },
      profile,
    } as unknown as WindowsInput);
    assert.deepEqual(
      report.windows[0]!.findings.map((finding) => finding.code),
      ["pq-signature-missing"],
    );
    assert.equal(report.ok, false);
    assert.equal(report.windows[0]!.guarantee, "unconditional");
    assert.equal(report.guarantee, "unconditional");
  });

  it("copies a window finding onto the run with that window's index", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run({ windows: [win([f.classicReceipt], [f.checkpoints[0]], plainExtract(0))] }, f.policy);
    const copy = report.findings.find((finding) => finding.id === "receipts[0]" && finding.window === 0);
    assert.ok(copy);
    assert.equal(copy.code, "pq-signature-missing");
    assert.equal(copy.detail, "legacy-object");
  });

  it("counts one post-quantum finding once in the summary and in formatWindows", () => {
    if (!requirePositiveRuntime()) return;
    const report = onePqFinding();
    assert.equal(report.summary, "audit: 1 finding(s) → FAIL");
    assert.equal(report.windows[0]!.counts.receipts.submitted, 2);
    assert.match(formatWindows(report), /result\tfail findings=1$/m);
  });

  it("counts a copied finding again after the report is rebuilt as JSON", () => {
    if (!requirePositiveRuntime()) return;
    const report = onePqFinding();
    const rebuilt = JSON.parse(JSON.stringify(report)) as WindowsReport;
    assert.match(formatWindows(rebuilt), /result\tfail findings=2$/m);
  });

  it("counts an unregistered copy in a classic report, and two classic runs stringify equal", () => {
    const finding = { code: "pq-signature-missing" as const, id: "extract", detail: "legacy-object" };
    const windowReport = { ok: false, guarantee: "conditional" as const, summary: "s", findings: [finding], warnings: [] };
    const hand = {
      ok: false,
      guarantee: "conditional" as const,
      summary: "s",
      windows: [windowReport],
      findings: [{ ...finding, window: 0 }],
      warnings: [],
      resolved: 0,
    } as unknown as WindowsReport;
    assert.match(formatWindows(hand), /result\tfail findings=2$/m);
    assert.match(formatWindows({ ...hand, findings: [] }), /result\tfail findings=1$/m);
    const input = { windows: [0, 1].map((i) => ({ receipts: [], checkpoints: [], extract: plainExtract(i) })) } as unknown as WindowsInput;
    const first = auditWindows(input);
    const second = auditWindows(input);
    assert.equal(JSON.stringify(first), JSON.stringify(second));
    assert.equal(formatWindows(first), formatWindows(second));
    const sum = first.findings.length + first.windows.reduce((n, window) => n + window.findings.length, 0);
    const line = formatWindows(first).split("\n")[1] ?? "";
    assert.equal(line.endsWith(`findings=${sum}`), true);
  });
});

describe("hybrid windows: an extract whose body cannot be read", () => {
  const unreadable: Array<[string, () => unknown]> = [
    ["body absent", () => withoutKey(plainExtract(2), "body")],
    ["body null", () => ({ ...plainExtract(2), body: null })],
    ["the extract 5", () => 5],
  ];
  for (const [name, make] of unreadable) {
    for (const withRail of [false, true]) {
      it(`refuses ${name} in the last window as windows[2].extract / extract-body-not-object${withRail ? " under records.rail" : ""}`, () => {
        if (!requirePositiveRuntime()) return;
        const f = fx();
        const windows = [win([], [f.checkpoints[0]], plainExtract(0)), win([], [f.checkpoints[1]], plainExtract(1)), win([], [], make())];
        const { value, calls: used } = counted(() =>
          run({ anchorCheckpoint: f.anchor, windows }, f.policy, withRail ? { rail: f.rail } : {}),
        );
        assertReport(value, [malformed("windows[2].extract", "extract-body-not-object")]);
        assert.deepEqual(used, ZERO);
        assert.equal(value.findings.some((finding) => finding.id === "input"), false);
      });
    }
  }

  it("counts body: {} as rows absent, and the rail pair then refuses the extract with window 2", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([], [f.checkpoints[0]], f.railExtracts[0]), win([], [], f.railExtracts[1]), win([], [], { body: {} })];
    const report = run({ windows }, f.policy, { rail: f.rail });
    assert.equal(report.windows.length, 3);
    assert.equal(hasRow(report, legacy("extract", 2)), true, JSON.stringify(rows(report.findings)));
    assert.equal(
      report.findings.some((finding) => finding.code === "extract-scope-mismatch" && finding.detail === "window 2 has no accepted extract"),
      true,
    );
    assert.equal(report.findings.some((finding) => finding.detail === "windows-extract-deferred"), false);
    assert.equal(report.findings.some((finding) => finding.id === "input"), false);
  });
});

describe("hybrid windows: the deferral table, through the public entry", () => {
  for (const row of Object.keys(MATRIX) as MatrixRow[]) {
    for (const column of ["decision", "erasure", "extract", "holder"] as Column[]) {
      const expected = MATRIX[row][column];
      const title = row === "holder" && column === "decision" ? "holder × decision (holder not reached: the issuer pair refuses)" : `${row} × ${column}`;
      it(title, () => {
        if (!requirePositiveRuntime()) return;
        const { input, records } = cell(row, column);
        if (expected === null) {
          assert.throws(() => run(input, fx().policy, records), {
            message: "audit-too-large: checkpoints 257 > 256; split the window",
          });
          return;
        }
        const { value: report, calls } = counted(() => run(input, fx().policy, records));
        if (expected === "walk") {
          assertWalked(report, row as Exclude<MatrixRow, "bound" | "a">, column as "erasure" | "extract");
          return;
        }
        if (Array.isArray(expected)) {
          assertReport(report, expected);
          return;
        }
        assertWalkedReport(report, expected);
        if (row === "holder" && column === "decision") {
          assert.equal(calls.holder, 0);
          assert.equal(report.findings.some((finding) => finding.id.endsWith(".holder")), false);
        }
      });
    }
  }

  it("walks a decision run that also has erasure records and a missing extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run({
      profile: DECISION_PROFILE,
      erasureRecords: [{}],
      anchorCheckpoint: f.classicAnchor,
      windows: [win([], [f.checkpoints[0]])],
    }, f.policy);
    assertWalkedReport(report, {
      summary: findingsLine(4),
      findings: [F.anchor, NO_EXTRACT, ERASURE_SHAPE],
      windows: [{ summary: findingsLine(1), findings: [DECISION_TOTAL] }],
    });
  });

  it("walks a holder run that also has erasure records and a missing extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run(
      {
        presentationAudience: AUD,
        erasureRecords: [{}],
        anchorCheckpoint: f.classicAnchor,
        windows: [win([f.presentation], [f.checkpoints[0]])],
      },
      f.policy,
      { holder: true },
    );
    assertWalkedReport(report, {
      summary: findingsLine(5),
      findings: [F.anchor, NO_EXTRACT, ERASURE_SHAPE],
      windows: [{ summary: findingsLine(2), findings: [UNSETTLED, COVERAGE_N0] }],
    });
  });

  it("walks a wrong holder audience beside an erasure record, and the erasure finding has no window", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run(
      {
        presentationAudience: "another-audience",
        erasureRecords: [{}],
        windows: [win([f.presentation], [f.checkpoints[0]], f.classicExtract)],
      },
      f.policy,
      { holder: true },
    );
    assertWalkedReport(report, walked(
      2,
      [["pq-suite-mismatch", "receipts[0].holder", "kbt-aud", 0], ERASURE_SHAPE],
      1,
      [["pq-suite-mismatch", "receipts[0].holder", "kbt-aud"]],
    ));
    const erasure = report.findings.filter((finding) => finding.code === "erasure-record-invalid" && finding.id === "erasureRecords");
    assert.equal(erasure.length, 1);
    assert.equal(erasure[0]!.detail, "erasure-shape");
    assert.equal(Object.hasOwn(erasure[0]!, "window"), false);
  });

  it("walks a missing holder PQ half beside a refused extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const report = run(
      { presentationAudience: AUD, windows: [win([f.noHolderPq], [f.checkpoints[0]], f.classicExtract)] },
      f.policy,
      { holder: true, rail: f.rail },
    );
    assertWalkedReport(report, walked(
      3,
      [F.holder, F.extract, NO_EXTRACT],
      2,
      [local(F.holder), local(F.extract)],
    ));
    const tile = report.findings.filter((finding) => finding.code === "extract-scope-mismatch" && finding.id === "windows");
    assert.equal(tile.length, 1);
    assert.equal(tile[0]!.detail, "window 0 has no accepted extract");
    assert.equal(Object.hasOwn(tile[0]!, "window"), false);
    const holder = report.findings.find((finding) => finding.id === "receipts[0].holder");
    const extract = report.findings.find((finding) => finding.id === "extract");
    assert.equal(holder?.detail, "pq-absent");
    assert.equal(holder?.window, 0);
    assert.equal(extract?.detail, "legacy-object");
    assert.equal(extract?.window, 0);
  });
});
