/**
 * The run pre-checks and the hybrid verdicts of the hybrid audit over
 * windows: phases (a) and (b) of "The run, step by step" in
 * `spec/notes/design-hybrid-records-and-vectors.md`. A refusal of (a) or a
 * bound ends the run. Decision and holder no longer end it: the public
 * report is the walk. The entry point is internal and taken from its source
 * module. The package entry exports `auditWindowsHybrid` and `AUDIT_MAX_WINDOWS`.
 *
 * Verifier calls are counted by a load hook on the built packages, so the
 * hook is registered before any package loads. Every key is made inside a
 * test, after the runtime guard.
 */
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridWindowsPrecheckCalls: Calls }).__hybridWindowsPrecheckCalls = calls;

/** Built file, the first line of the function, and the counter name. */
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
        `${needle}\n    { const c = globalThis.__hybridWindowsPrecheckCalls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }`,
      );
    }
    return { ...loaded, source };
  },
});

const hybridSource = await import("../packages/audit/src/hybrid-audit.ts");
// The entry module holds the classic bounds and registers the run's phases with its source module.
await import("../packages/audit/src/index.ts");
const auditPublic = await import("@cedulon/audit");
const { DECISION_PROFILE } = await import("../packages/audit/src/profiles/decision.ts");
const { HYBRID_AUDIT_HEX_BUDGET } = hybridSource;
const { createHybridPolicy } = await import("@cedulon/cose");
const { MemoryTransparencyService, buildCheckpointClaims, signHybridCheckpoint } = await import("@cedulon/checkpoint");
const { signHybridManifest } = await import("@cedulon/manifest");
const { counterSignHybrid, signHybridReceipt } = await import("@cedulon/receipts");
const { generateExtractKeys, signHybridRailExtract } = await import("@cedulon/x402-adapter");
const { holderAudits, pairPolicy } = await import("./helpers/blinded-holder.ts");
const { apiHolder } = await import("./helpers/hybrid-holder-api.ts");
const { AUD } = await import("./helpers/blinded-present.ts");
const { receiptClaims, requirePositiveRuntime } = await import("./pq-fixtures.ts");

type Rec = Record<string, unknown>;
type Row = [string, string, string] | [string, string, string, number];
type WindowsReport = { ok: boolean; guarantee: string; summary: string; windows: unknown[]; findings: Rec[]; warnings: unknown[]; resolved: number };
type Precheck = { ended: true; report: WindowsReport } | { ended: false; layer: Rec & { windows: Rec[]; findings: Rec[]; deferrals: Rec[] } };

const T0 = 1_700_000_000_000;

function counted<T>(fn: () => T): { value: T; calls: Calls } {
  const before = { ...calls };
  const value = fn();
  const out: Calls = {};
  for (const [, , name] of COUNTED) out[name] = (calls[name] ?? 0) - (before[name] ?? 0);
  return { value, calls: out };
}

const ZERO: Calls = Object.fromEntries(COUNTED.map(([, , name]) => [name, 0]));

/** Read from the module namespace at call time, so that each test fails on its own where the name is missing. */
function precheck(input: unknown, policy: unknown = fx().policy, records: unknown = {}): Precheck {
  const run = (hybridSource as unknown as { prepareHybridWindowsRun: (i: unknown, p: unknown, r: unknown) => Precheck })
    .prepareHybridWindowsRun;
  return run(input, policy, records);
}

function auditHybrid(input: unknown, policy: unknown, records: unknown): { findings: Rec[] } {
  return (hybridSource.auditHybrid as unknown as (i: unknown, p: unknown, r: unknown) => { findings: Rec[] })(
    input,
    policy,
    records,
  );
}

function rows(findings: Rec[]): Row[] {
  return findings.map((f) =>
    f.window === undefined
      ? [f.code as string, f.id as string, f.detail as string]
      : [f.code as string, f.id as string, f.detail as string, f.window as number],
  );
}

function ended(result: Precheck): WindowsReport {
  assert.equal(result.ended, true, "the run ends before the classic walk");
  return (result as { report: WindowsReport }).report;
}

function goesOn(result: Precheck): Extract<Precheck, { ended: false }>["layer"] {
  assert.equal(result.ended, false, `the run goes on: ${JSON.stringify(result.ended ? rows(result.report.findings) : [])}`);
  return (result as { layer: Extract<Precheck, { ended: false }>["layer"] }).layer;
}

/** A run report of (a), or of the deferrals: no window report, no warning, each finding once. */
function assertEnded(result: Precheck, expected: Row[]): WindowsReport {
  const report = ended(result);
  assert.deepEqual(rows(report.findings), expected);
  assert.equal(report.ok, false);
  assert.deepEqual(report.windows, []);
  assert.deepEqual(report.warnings, []);
  assert.equal(report.resolved, 0);
  assert.equal(report.guarantee, "conditional");
  assert.equal(report.summary, `audit: ${expected.length} finding(s) → FAIL`);
  return report;
}

const malformed = (id: string, detail: string): Row => ["presented-object-malformed", id, detail];
const legacy = (id: string, window?: number): Row =>
  window === undefined ? ["pq-signature-missing", id, "legacy-object"] : ["pq-signature-missing", id, "legacy-object", window];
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
type PublicWindow = { ok: boolean; summary: string; findings: Rec[] };
type PublicReport = {
  ok: boolean;
  guarantee: string;
  summary: string;
  resolved: number;
  warnings: unknown[];
  findings: Rec[];
  windows: PublicWindow[];
};

function walked(summaryFindings: number, findings: Row[], windowSummary: number, windowFindings: Row[]): Walked {
  return {
    summary: findingsLine(summaryFindings),
    findings,
    windows: [{ summary: findingsLine(windowSummary), findings: windowFindings }],
  };
}

/** The public package's profile. The source object is a different value, and the public entry accepts only its own. */
function forPublic(input: Rec): Rec {
  return input.profile === undefined ? input : { ...input, profile: auditPublic.DECISION_PROFILE };
}

function publicRun(input: Rec, policy: unknown, records: unknown): PublicReport {
  return auditPublic.auditWindowsHybrid(forPublic(input) as never, policy as never, records as never) as PublicReport;
}

/** The completed public report: ordered findings, the window copy of each, and the classic findings. */
function assertWalkedReport(report: PublicReport, expected: Walked): void {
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
    for (const finding of window.findings) assert.equal(String(finding.detail).endsWith("-deferred"), false);
  });
  for (const finding of report.findings) {
    assert.equal(String(finding.detail).endsWith("-deferred"), false);
    if (typeof finding.window !== "number") continue;
    const onWindow = report.windows[finding.window]?.findings.find(
      (item: Rec) => item.code === finding.code && item.id === finding.id && item.detail === finding.detail,
    );
    assert.ok(onWindow, JSON.stringify(rows(report.windows[finding.window]?.findings ?? [])));
    assert.notEqual(onWindow, finding);
  }
}

/** One window; the extract member is present only when given, `undefined` included. */
function win(receipts: unknown[], checkpoints: unknown[], ...extract: unknown[]): Rec {
  return extract.length === 0 ? { receipts, checkpoints } : { receipts, checkpoints, extract: extract[0] };
}

/** A classic rail extract, taken as presented when the run has no rail pair. */
function plainExtract(i: number, settlements: unknown[] = []): Rec {
  return {
    body: { accountId: "acct-1", railId: "mock-rail", windowStartMs: T0 + i * 1_000, windowEndMs: T0 + (i + 1) * 1_000, settlements },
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
    ...(new MemoryTransparencyService(h.k.issuer).registerHybrid(
      (body.checkpoint as Rec).coseHex as string,
      pq,
    ) as unknown as Rec),
    checkpoint: body,
  };
  // The payee countersigns with the holder's keys; its PQ half is then removed.
  const countersigned = counterSignHybrid(receipts[2]!.receipt as never, h.k.holderSigner, h.holderPqSigner) as unknown as Rec;
  const built = createHybridPolicy(audits.policy);
  if (!built.ok) throw new Error(built.code);
  return {
    policy: audits.policy,
    builtPolicy: built.policy,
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
    rail: pairPolicy("rail", railKeys.publicKeyPem, h.issuerPq.publicKeyPem),
    effect: pairPolicy("effect", railKeys.publicKeyPem, h.issuerPq.publicKeyPem),
    manifestPair: pairPolicy("manifest", h.k.issuer.publicKeyPem, h.issuerPq.publicKeyPem),
    witness: pairPolicy("witness", h.k.issuer.publicKeyPem, h.issuerPq.publicKeyPem),
  };
}

let cache: ReturnType<typeof makeFixtures> | undefined;
function fx(): ReturnType<typeof makeFixtures> {
  cache ??= makeFixtures();
  return cache;
}

/** Distinct objects and arrays reached through own data properties, the root included, as the data walk counts them. */
function distinctObjects(root: unknown): number {
  const seen = new Set<object>();
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value === null || typeof value !== "object" || seen.has(value)) continue;
    seen.add(value);
    for (const key of Reflect.ownKeys(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc !== undefined && "value" in desc) stack.push(desc.value);
    }
  }
  return seen.size;
}

describe("hybrid run over windows: the internal entry point", () => {
  it("exports the windows audit and the window bound, and keeps the internal entry off the package", () => {
    for (const name of ["prepareHybridWindowsRun", "prepareHybridWindowsLayer", "registerWindowsPrecheck"]) {
      assert.equal(Object.hasOwn(auditPublic, name), false, name);
    }
    assert.equal(typeof auditPublic.auditWindowsHybrid, "function");
    assert.equal(auditPublic.AUDIT_MAX_WINDOWS, 256);
  });

  it("refuses windows that are not an own array as windows / not-array", () => {
    if (!requirePositiveRuntime()) return;
    const input = { anchorCheckpoint: fx().anchor };
    const { value, calls: used } = counted(() => precheck(input));
    assertEnded(value, [malformed("windows", "not-array")]);
    assert.deepEqual(used, ZERO);
  });

  it("refuses a window whose receipts are not an own array, by the window's index", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [win([], [fx().checkpoints[0]], plainExtract(0)), { checkpoints: [], extract: plainExtract(1) }];
    assertEnded(precheck({ windows }), [malformed("windows[1].receipts", "not-array")]);
  });
});

describe("hybrid run over windows: bounds before any verification", () => {
  const windowsOf = (count: number): Rec[] =>
    Array.from({ length: count }, (_, i) => win([], i === 0 ? [fx().checkpoints[0]] : [], plainExtract(i)));

  it("passes 256 windows", () => {
    if (!requirePositiveRuntime()) return;
    // Built before counting, so the fixture work of a first run is not counted.
    const windows = windowsOf(256);
    const { value, calls: used } = counted(() => precheck({ windows }));
    assert.equal(goesOn(value).windows.length, 256);
    assert.equal(used.pqVerify, 1);
  });

  it("throws audit-too-large for 257 windows, with every verifier counter at 0", () => {
    if (!requirePositiveRuntime()) return;
    const input = { windows: windowsOf(257) };
    const { calls: used } = counted(() =>
      assert.throws(() => precheck(input), { message: "audit-too-large: windows 257 > 256; split the window" }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("passes a run of exactly 4,000,000 distinct objects spread over its windows", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [0, 1, 2, 3].map((i) => ({ ...win([], i === 0 ? [fx().checkpoints[0]] : [], plainExtract(i)), pad: [] as Rec[] }));
    const input = { windows };
    const fixed = distinctObjects(input);
    for (let i = fixed; i < 4_000_000; i += 1) windows[i % 4]!.pad.push({});
    assert.equal(distinctObjects(input), 4_000_000);
    const { value, calls: used } = counted(() => precheck(input));
    goesOn(value);
    assert.equal(used.pqVerify, 1);
  });

  it("throws audit-too-large for one object more, though no window holds as many, with every verifier counter at 0", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [0, 1, 2, 3].map((i) => ({ ...win([], i === 0 ? [fx().checkpoints[0]] : [], plainExtract(i)), pad: [] as Rec[] }));
    const input = { windows };
    const fixed = distinctObjects(input);
    for (let i = fixed; i < 4_000_001; i += 1) windows[i % 4]!.pad.push({});
    assert.equal(distinctObjects(input), 4_000_001);
    for (const window of windows) assert.ok(distinctObjects(window) < 4_000_000);
    const { calls: used } = counted(() =>
      assert.throws(() => precheck(input), {
        message: "audit-too-large: hybrid-objects 4000001 > 4000000; split the window",
      }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("throws for the last window's receipts over their bound before the first window is verified", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [
      win([f.receipts[0]], [f.checkpoints[0]], plainExtract(0)),
      win([f.receipts[1]], [f.checkpoints[1]], plainExtract(1)),
      win(new Array(4_097).fill(f.classicReceipt), [], plainExtract(2)),
    ];
    const { calls: used } = counted(() =>
      assert.throws(() => precheck({ anchorCheckpoint: f.anchor, windows }), {
        message: "audit-too-large: receipts 4097 > 4096; split the window",
      }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("throws for the last window's extract rows over their bound before the first window is verified", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const rowsOver = new Array(4_097).fill({ ref: "r", amount: "1", currency: "USD", timestampMs: T0 });
    const windows = [
      win([], [f.checkpoints[0]], plainExtract(0)),
      win([], [f.checkpoints[1]], plainExtract(1)),
      win([], [], plainExtract(2, rowsOver)),
    ];
    const { calls: used } = counted(() =>
      assert.throws(() => precheck({ windows }), { message: "audit-too-large: settlements 4097 > 4096; split the window" }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("throws for the run's inclusion receipts over their bound, counted once for the run", () => {
    if (!requirePositiveRuntime()) return;
    const input = { windows: windowsOf(2), inclusionReceipts: new Array(4_097).fill({}) };
    const { calls: used } = counted(() =>
      assert.throws(() => precheck(input), { message: "audit-too-large: inclusions 4097 > 4096; split the window" }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("throws for the run's erasure records over their bound", () => {
    if (!requirePositiveRuntime()) return;
    const input = { windows: windowsOf(2), erasureRecords: new Array(257).fill({}) };
    const { calls: used } = counted(() =>
      assert.throws(() => precheck(input), { message: "audit-too-large: erasureRecords 257 > 256; split the window" }),
    );
    assert.deepEqual(used, ZERO);
  });
});

describe("hybrid run over windows: an extract whose body cannot be read", () => {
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
          precheck({ anchorCheckpoint: f.anchor, windows }, f.policy, withRail ? { rail: f.rail } : {}),
        );
        assertEnded(value, [malformed("windows[2].extract", "extract-body-not-object")]);
        assert.deepEqual(used, ZERO);
      });
    }
  }

  it("counts body: {} as rows absent, and the rail pair then refuses the extract with window 2", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([], [f.checkpoints[0]], f.railExtracts[0]), win([], [], f.railExtracts[1]), win([], [], { body: {} })];
    const result = precheck({ windows }, f.policy, { rail: f.rail });
    const layer = goesOn(result);
    assert.deepEqual(layer.deferrals, []);
    assert.equal(layer.windows[2]!.extract, undefined);
    assert.equal(
      rows(layer.windows[2]!.findings as Rec[]).some((row) => row[0] === "pq-signature-missing" && row[1] === "extract" && row[2] === "legacy-object"),
      true,
      JSON.stringify(rows(layer.windows[2]!.findings as Rec[])),
    );
    assert.equal(layer.findings.some((finding) => finding.id === "input"), false);
  });

  const falsy: Array<[string, unknown]> = [
    ["null", null],
    ["false", false],
    ["0", 0],
    ['""', ""],
  ];
  const combinations: Array<[string, (f: ReturnType<typeof fx>) => Rec]> = [
    ["without a pair", () => ({})],
    ["with the rail pair", (f) => ({ rail: f.rail })],
    ["under strict without a pair", () => ({ strict: true })],
    ["under strict with the rail pair", (f) => ({ rail: f.rail, strict: true })],
  ];
  for (const [name, value] of falsy) {
    for (const [combination, records] of combinations) {
      it(`refuses the extract ${name} ${combination} as extract-body-not-object, with counters at 0 and no deferral`, () => {
        if (!requirePositiveRuntime()) return;
        const f = fx();
        const windows = [win([], [f.checkpoints[0]], f.railExtracts[0]), win([], [f.checkpoints[1]], value)];
        // Erasure records are presented, so a deferral would apply after (b).
        const input = { windows, erasureRecords: [{}] };
        const { value: result, calls: used } = counted(() => precheck(input, f.policy, records(f)));
        assertEnded(result, [malformed("windows[1].extract", "extract-body-not-object")]);
        assert.deepEqual(used, ZERO);
      });
    }
  }

  it("takes an absent extract member as a missing extract: no refusal, and the run goes on", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([], [f.checkpoints[0]], plainExtract(0)), win([], [f.checkpoints[1]])];
    const layer = goesOn(precheck({ windows }));
    assert.deepEqual(layer.deferrals, []);
    assert.equal(layer.windows[1]!.extract, undefined);
    assert.deepEqual(layer.windows[1]!.findings, []);
  });

  it("takes an own extract member whose value is undefined as a missing extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([], [f.checkpoints[0]], plainExtract(0)), win([], [f.checkpoints[1]], undefined)];
    const layer = goesOn(precheck({ windows }));
    assert.deepEqual(layer.deferrals, []);
    assert.equal(layer.windows[1]!.extract, undefined);
    assert.deepEqual(layer.windows[1]!.findings, []);
  });
});

describe("auditHybrid keeps the A4 order for a falsy extract (regression)", () => {
  const falsy: Array<[string, unknown]> = [
    ["null", null],
    ["false", false],
    ["0", 0],
    ['""', ""],
  ];
  for (const [name, value] of falsy) {
    it(`gives wrapper-type for the extract ${name} with the rail pair`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { receipts: [], checkpoints: [f.checkpoints[0]], extract: value };
      const report = auditHybrid(input, f.policy, { rail: f.rail });
      assert.deepEqual(rows(report.findings)[0], ["pq-suite-mismatch", "extract", "wrapper-type"]);
    });

    it(`gives records.rail / strict-unpaired for the extract ${name} under strict without the pair`, () => {
      if (!requirePositiveRuntime()) return;
      const f = fx();
      const input = { receipts: [], checkpoints: [f.checkpoints[0]], extract: value };
      const report = auditHybrid(input, f.policy, { strict: true });
      assert.deepEqual(rows(report.findings), [malformed("records.rail", "strict-unpaired")]);
    });
  }
});

describe("hybrid run over windows: the hex budget over the run", () => {
  const extractHex = (extracts: Rec[]): number => extracts.reduce((sum, x) => sum + (x.pqCoseHex as string).length, 0);
  const atBudget = (extra: number): Rec => {
    const f = fx();
    const pad = { coseHex: "0".repeat(HYBRID_AUDIT_HEX_BUDGET - extractHex(f.railExtracts) + extra) };
    return { windows: f.railExtracts.map((extract, i) => win(i === 0 ? [pad] : [], [], extract)) };
  };

  it("passes a run exactly at the budget whose windows' extracts are each other's neighbours", () => {
    if (!requirePositiveRuntime()) return;
    const layer = goesOn(precheck(atBudget(0), fx().policy, { rail: fx().rail }));
    assert.equal(layer.windows.every((window) => window.extract !== undefined), true);
  });

  it("throws audit-too-large for one hex character more", () => {
    if (!requirePositiveRuntime()) return;
    const input = atBudget(1);
    const { calls: used } = counted(() =>
      assert.throws(() => precheck(input, fx().policy, { rail: fx().rail }), {
        message: `audit-too-large: hybrid-hex ${HYBRID_AUDIT_HEX_BUDGET + 1} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
      }),
    );
    assert.deepEqual(used, ZERO);
  });

  it("charges a receipt object the caller presents in one window once", () => {
    if (!requirePositiveRuntime()) return;
    const pad = { coseHex: "0".repeat(HYBRID_AUDIT_HEX_BUDGET / 2 + 1) };
    goesOn(precheck({ windows: [win([pad], [], plainExtract(0)), win([], [], plainExtract(1))] }));
  });

  it("charges a receipt object the caller presents in two windows twice", () => {
    if (!requirePositiveRuntime()) return;
    const pad = { coseHex: "0".repeat(HYBRID_AUDIT_HEX_BUDGET / 2 + 1) };
    assert.throws(() => precheck({ windows: [win([pad], [], plainExtract(0)), win([pad], [], plainExtract(1))] }), {
      message: `audit-too-large: hybrid-hex ${HYBRID_AUDIT_HEX_BUDGET + 2} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
    });
  });
});

describe("hybrid run over windows: strict and empty evidence over the run", () => {
  it("refuses an unpaired extract in the last window as records.rail / strict-unpaired, with every counter at 0", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([f.receipts[0]], [f.checkpoints[0]]), win([], [f.checkpoints[1]]), win([], [], plainExtract(2))];
    const { value, calls: used } = counted(() => precheck({ anchorCheckpoint: f.anchor, windows }, f.policy, { strict: true }));
    assertEnded(value, [malformed("records.rail", "strict-unpaired")]);
    assert.deepEqual(used, ZERO);
  });

  it("passes strict with the rail pair over the same run", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([f.receipts[0]], [f.checkpoints[0]]), win([], [f.checkpoints[1]]), win([], [], f.railExtracts[2])];
    const layer = goesOn(precheck({ anchorCheckpoint: f.anchor, windows }, f.policy, { strict: true, rail: f.rail }));
    assert.deepEqual(layer.deferrals, []);
    assert.equal(layer.windows[0]!.extract, undefined);
    assert.equal(layer.windows[1]!.extract, undefined);
    assert.ok(layer.windows[2]!.extract !== undefined);
  });

  it("passes a run whose only evidence is in window 2", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [win([], [], plainExtract(0)), win([], [], plainExtract(1)), win([], [fx().checkpoints[0]], plainExtract(2))];
    goesOn(precheck({ windows }));
  });

  it("refuses a run with no evidence once, as hybrid-evidence-empty / input", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [win([], [], plainExtract(0)), win([], [], plainExtract(1)), win([], [], plainExtract(2))];
    const input = { windows, manifest: fx().manifest };
    const { value, calls: used } = counted(() => precheck(input));
    assertEnded(value, [malformed("input", "hybrid-evidence-empty")]);
    assert.deepEqual(used, ZERO);
  });

  it("refuses an empty run under strict after the strict check", () => {
    if (!requirePositiveRuntime()) return;
    const windows = [win([], [], plainExtract(0))];
    assertEnded(precheck({ windows }, fx().policy, { strict: true }), [malformed("records.rail", "strict-unpaired")]);
    assertEnded(precheck({ windows: [win([], [])] }, fx().policy, { strict: true }), [
      malformed("input", "hybrid-evidence-empty"),
    ]);
  });

  it("passes zero windows whose only evidence is an attached inclusion body", () => {
    if (!requirePositiveRuntime()) return;
    const input = { windows: [], inclusionReceipts: [{ checkpoint: fx().checkpoints[0] }] };
    const { value, calls: used } = counted(() => precheck(input));
    const layer = goesOn(value);
    assert.deepEqual(layer.windows, []);
    assert.deepEqual(layer.findings, []);
    assert.equal(used.pqVerify, 1);
  });

  it("refuses zero windows with an empty inclusion list as hybrid-evidence-empty", () => {
    if (!requirePositiveRuntime()) return;
    assertEnded(precheck({ windows: [], inclusionReceipts: [] }), [malformed("input", "hybrid-evidence-empty")]);
  });

  it("passes zero windows with an anchor", () => {
    if (!requirePositiveRuntime()) return;
    goesOn(precheck({ windows: [], anchorCheckpoint: fx().anchor }));
  });
});

describe("hybrid run over windows: erasurePolicy and the presence of erasure records", () => {
  const base = (): Rec => ({ windows: [win([], [fx().checkpoints[0]], plainExtract(0))] });

  it("refuses an own erasurePolicy as erasure-policy-not-input, with every counter at 0", () => {
    if (!requirePositiveRuntime()) return;
    const { value, calls: used } = counted(() => precheck({ ...base(), erasurePolicy: { mode: "hybrid" } }));
    assertEnded(value, [malformed("erasurePolicy", "erasure-policy-not-input")]);
    assert.deepEqual(used, ZERO);
  });

  it("refuses a HybridPolicy as erasurePolicy as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    assertEnded(precheck({ ...base(), erasurePolicy: fx().builtPolicy }), [malformed("input", "not-data")]);
  });

  const presented: Array<[string, () => unknown]> = [
    ["a single record", () => ({})],
    ["null", () => null],
    ["[{}]", () => [{}]],
  ];
  for (const [name, value] of presented) {
    it(`goes on when erasure records are ${name}: the review is the walk's, not a deferral`, () => {
      if (!requirePositiveRuntime()) return;
      const layer = goesOn(precheck({ ...base(), erasureRecords: value() }));
      assert.deepEqual(layer.deferrals, []);
    });
  }

  it("does not defer [] as erasure records", () => {
    if (!requirePositiveRuntime()) return;
    goesOn(precheck({ ...base(), erasureRecords: [] }));
  });

  it("does not defer erasure records left off", () => {
    if (!requirePositiveRuntime()) return;
    goesOn(precheck(base()));
  });
});

describe("hybrid run over windows: each object verified once in the run", () => {
  it("verifies the anchor, each receipt, checkpoint and extract, the witness envelope, its body and the manifest once", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      anchorCheckpoint: f.anchor,
      windows: [0, 1, 2].map((i) => win([f.receipts[i]], [f.checkpoints[i]], f.railExtracts[i])),
      inclusionReceipts: [f.inclusion],
      manifest: f.manifest,
    };
    const { value, calls: used } = counted(() =>
      precheck(input, f.policy, { rail: f.rail, witness: f.witness, manifest: f.manifestPair }),
    );
    const layer = goesOn(value);
    assert.deepEqual(layer.findings, []);
    assert.deepEqual(
      layer.windows.map((window) => window.findings),
      [[], [], []],
    );
    // ML-DSA through the COSE layer: anchor 1, receipts 3, checkpoints 3, the
    // attached body 1, the witness envelope 1, the manifest 1. The rail
    // verifier checks its own PQ half: one call per extract, though each is
    // also a neighbour.
    assert.deepEqual(used, { ...ZERO, pqVerify: 10, rail: 3, witness: 1, manifest: 1 });
  });

  it("verifies one receipt object in two windows once and gives each window its finding", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const windows = [win([f.receipts[0]], [f.checkpoints[0]], plainExtract(0)), win([f.receipts[0]], [f.checkpoints[1]], plainExtract(1))];
    const { value, calls: used } = counted(() => precheck({ windows }));
    goesOn(value);
    assert.equal(used.pqVerify, 3);
    const legacyRun = goesOn(
      precheck({ windows: [win([f.classicReceipt], [f.checkpoints[0]], plainExtract(0)), win([f.classicReceipt], [], plainExtract(1))] }),
    );
    assert.deepEqual(
      legacyRun.windows.map((window) => rows(window.findings as Rec[])),
      [[legacy("receipts[0]")], [legacy("receipts[0]")]],
    );
  });
});

type Column = "decision" | "erasure" | "extract" | "holder";
type MatrixRow = "a" | "bound" | "anchor" | "receipt" | "counter" | "holder" | "checkpoint" | "extract" | "inclusion" | "manifest";

/** The input of one cell: the base run, the column's deferred feature, and the row's A4 finding. */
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
      checkpoints = [(f.checkpoints[0]!.checkpoint as Rec)];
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
  // A countersignature without its PQ half reads as a classic one.
  counter: ["pq-signature-missing", "receipts[0].counter", "legacy-object", 0],
  holder: ["pq-signature-missing", "receipts[0].holder", "pq-absent", 0],
  checkpoint: legacy("checkpoints[0]", 0),
  extract: legacy("extract", 0),
  inclusion: legacy("inclusionReceipts[0].checkpoint"),
  manifest: legacy("manifest"),
};

/**
 * A refusal of (a), a thrown bound, a run that goes on, or the public walk.
 * Erasure records, a missing extract, the decision profile and a holder
 * presentation are not deferrals.
 */
const MATRIX: Record<MatrixRow, Record<Column, Row[] | "on" | Walked | null>> = {
  a: { decision: [F.a], erasure: [F.a], extract: [F.a], holder: [F.a] },
  bound: { decision: null, erasure: null, extract: null, holder: null },
  anchor: {
    decision: walked(2, [F.anchor], 1, [DECISION_TOTAL]),
    erasure: "on",
    extract: "on",
    holder: walked(2, [F.anchor], 1, [COVERAGE_N0]),
  },
  receipt: {
    decision: walked(2, [legacy("receipts[0]", 0)], 2, [legacy("receipts[0]"), DECISION_TOTAL]),
    erasure: "on",
    extract: "on",
    holder: walked(2, [F.receipt], 2, [legacy("receipts[0]"), COVERAGE_N0]),
  },
  counter: {
    // Under the decision profile the spend receipt is refused by its content
    // type, and its countersignature is still judged, as in A4.
    decision: walked(
      3,
      [["pq-suite-mismatch", "receipts[0]", "content-type", 0], F.counter],
      3,
      [["pq-suite-mismatch", "receipts[0]", "content-type"], local(F.counter), DECISION_TOTAL],
    ),
    erasure: "on",
    extract: "on",
    holder: walked(4, [F.counter], 4, [local(F.counter), CHAIN_PQ3, COVERAGE_PQ3, COVERAGE_N0]),
  },
  // The decision cell cannot be reached: under the decision profile the issuer
  // pair refuses a spend holder presentation, so the holder is never verified.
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
    erasure: "on",
    extract: "on",
    holder: walked(2, [F.checkpoint], 2, [local(F.checkpoint), COVERAGE_N0]),
  },
  extract: {
    decision: walked(3, [legacy("extract", 0), NO_EXTRACT], 2, [legacy("extract"), DECISION_TOTAL]),
    erasure: "on",
    extract: "on",
    holder: walked(4, [F.extract, NO_EXTRACT], 3, [local(F.extract), UNSETTLED, COVERAGE_N0]),
  },
  inclusion: {
    decision: walked(2, [F.inclusion], 1, [DECISION_TOTAL]),
    erasure: "on",
    extract: "on",
    holder: walked(2, [F.inclusion], 1, [COVERAGE_N0]),
  },
  manifest: {
    decision: walked(2, [F.manifest], 1, [DECISION_TOTAL]),
    erasure: "on",
    extract: "on",
    holder: walked(2, [F.manifest], 1, [COVERAGE_N0]),
  },
};

function layerRows(layer: { findings: Rec[]; windows: Rec[] }): Row[] {
  return [...rows(layer.findings), ...layer.windows.flatMap((window) => rows((window.findings as Rec[]) ?? []))];
}

/** A former erasure or extract cell: phases (a) and (b) finish, and no removed deferral remains. */
function assertContinues(result: Precheck, row: Exclude<MatrixRow, "bound" | "a">, column: "erasure" | "extract"): void {
  const layer = goesOn(result);
  assert.deepEqual(layer.deferrals, []);
  const expected = F[row];
  const listed = layerRows(layer);
  assert.equal(
    listed.some((item) => item[0] === expected[0] && item[1] === expected[1] && item[2] === expected[2]),
    true,
    JSON.stringify(listed),
  );
  if (column === "extract" || row === "extract") assert.equal(layer.windows[0]!.extract, undefined);
}

describe("hybrid run over windows: the deferral table, every cell", () => {
  for (const row of Object.keys(MATRIX) as MatrixRow[]) {
    for (const column of ["decision", "erasure", "extract", "holder"] as Column[]) {
      const expected = MATRIX[row][column];
      const title = row === "holder" && column === "decision" ? "holder × decision (holder not reached: the issuer pair refuses)" : `${row} × ${column}`;
      it(title, () => {
        if (!requirePositiveRuntime()) return;
        const { input, records } = cell(row, column);
        if (expected === null) {
          assert.throws(() => precheck(input, fx().policy, records), {
            message: "audit-too-large: checkpoints 257 > 256; split the window",
          });
          return;
        }
        const result = precheck(input, fx().policy, records);
        if (expected === "on") {
          assertContinues(result, row as Exclude<MatrixRow, "bound" | "a">, column as "erasure" | "extract");
          return;
        }
        if (Array.isArray(expected)) {
          assertEnded(result, expected);
          return;
        }
        const layer = goesOn(result);
        assert.deepEqual(layer.deferrals, []);
        const { value: report, calls } = counted(() => publicRun(input, fx().policy, records));
        assertWalkedReport(report, expected);
        if (row === "holder" && column === "decision") {
          assert.equal(calls.holder, 0);
          assert.equal(report.findings.some((finding) => String(finding.id).endsWith(".holder")), false);
        }
      });
    }
  }

  it("goes on with no deferral when the base run has none of the four features", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    goesOn(precheck({ presentationAudience: AUD, windows: [win([], [f.checkpoints[0]], f.classicExtract)] }));
  });

  it("walks a decision run that also has erasure records and a missing extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      profile: DECISION_PROFILE,
      erasureRecords: [{}],
      anchorCheckpoint: f.classicAnchor,
      windows: [win([], [f.checkpoints[0]])],
    };
    const layer = goesOn(precheck(input));
    assert.deepEqual(layer.deferrals, []);
    assert.deepEqual(rows(layer.findings), [F.anchor]);
    assertWalkedReport(publicRun(input, f.policy, {}), {
      summary: findingsLine(4),
      findings: [F.anchor, NO_EXTRACT, ERASURE_SHAPE],
      windows: [{ summary: findingsLine(1), findings: [DECISION_TOTAL] }],
    });
  });

  it("walks a holder run that also has erasure records and a missing extract", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      presentationAudience: AUD,
      erasureRecords: [{}],
      anchorCheckpoint: f.classicAnchor,
      windows: [win([f.presentation], [f.checkpoints[0]])],
    };
    const layer = goesOn(precheck(input, f.policy, { holder: true }));
    assert.deepEqual(layer.deferrals, []);
    assert.deepEqual(rows(layer.findings), [F.anchor]);
    assertWalkedReport(publicRun(input, f.policy, { holder: true }), {
      summary: findingsLine(5),
      findings: [F.anchor, NO_EXTRACT, ERASURE_SHAPE],
      windows: [{ summary: findingsLine(2), findings: [UNSETTLED, COVERAGE_N0] }],
    });
  });
});

describe("hybrid run over windows: a holder presentation", () => {
  it("keeps the holder finding of a wrong audience and reviews the erasure records", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      presentationAudience: "another-audience",
      erasureRecords: [{}],
      windows: [win([f.presentation], [f.checkpoints[0]], f.classicExtract)],
    };
    const layer = goesOn(precheck(input, f.policy, { holder: true }));
    assert.deepEqual(layer.deferrals, []);
    assert.deepEqual(rows(layer.windows[0]!.findings as Rec[]), [["pq-suite-mismatch", "receipts[0].holder", "kbt-aud"]]);
    assertWalkedReport(publicRun(input, f.policy, { holder: true }), walked(
      2,
      [["pq-suite-mismatch", "receipts[0].holder", "kbt-aud", 0], ERASURE_SHAPE],
      1,
      [["pq-suite-mismatch", "receipts[0].holder", "kbt-aud"]],
    ));
  });

  it("keeps a missing holder PQ half and a refused extract, and the run walks", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = { presentationAudience: AUD, windows: [win([f.noHolderPq], [f.checkpoints[0]], f.classicExtract)] };
    const layer = goesOn(precheck(input, f.policy, { holder: true, rail: f.rail }));
    assert.deepEqual(layer.deferrals, []);
    assertWalkedReport(publicRun(input, f.policy, { holder: true, rail: f.rail }), walked(
      3,
      [F.holder, F.extract, NO_EXTRACT],
      2,
      [local(F.holder), local(F.extract)],
    ));
  });

  it("verifies a holder presentation the issuer accepted in a later window, and the run walks", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const input = {
      presentationAudience: AUD,
      windows: [win([f.receipts[0]], [f.checkpoints[0]], f.classicExtract), win([f.receipts[1], f.presentation], [], f.classicExtract)],
    };
    const { value, calls: used } = counted(() => precheck(input, f.policy, { holder: true }));
    const layer = goesOn(value);
    assert.deepEqual(layer.deferrals, []);
    assert.equal(used.holder, 1);
    assert.equal(layerRows(layer).some((item) => String(item[1]).endsWith(".holder")), false);
    assertWalkedReport(publicRun(input, f.policy, { holder: true }), {
      summary: findingsLine(8),
      findings: [["extract-scope-mismatch", "windows", "window 1 starts at 1700000000000, not at the previous window's end 1700000010000"]],
      windows: [
        {
          summary: findingsLine(2),
          findings: [
            ["extract-scope-mismatch", "nextExtract", "following rail extract starts at 1700000000000, not at the expected window start 1700000010000"],
            ["window-coverage", "pq00000000000001", "receipt nonce=pq00000000000001 ts=1700000000001 is in no checkpoint window"],
          ],
        },
        {
          summary: findingsLine(5),
          findings: [
            ["window-coverage", "anchor", "an anchor needs an attested checkpoint to precede"],
            ["extract-scope-mismatch", "previousExtract", "preceding rail extract ends at 1700000010000, not at the expected window end 1700000000000"],
            ["receipt-chain-break", "pq00000000000002", "receipt chain could not place nonce=pq00000000000002; issuer order is the prevReceiptHash links, not presentation order"],
            ["window-coverage", "pq00000000000002", "receipt nonce=pq00000000000002 ts=1700000000002 is in no checkpoint window"],
            COVERAGE_N0,
          ],
        },
      ],
    });
  });

  it("does not verify a presentation its issuer pair refused when no other one was accepted, and the run walks", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const refused = withoutKey(f.presentation, "pqCoseHex");
    const input = { presentationAudience: AUD, windows: [win([refused], [f.checkpoints[0]], f.classicExtract)] };
    const { value, calls: used } = counted(() => precheck(input, f.policy, { holder: true }));
    const layer = goesOn(value);
    assert.deepEqual(layer.deferrals, []);
    assert.deepEqual(rows(layer.windows[0]!.findings as Rec[]), [["pq-signature-missing", "receipts[0]", "pq-absent"]]);
    assert.equal(used.holder, 0);
    const { value: report, calls: walkedCalls } = counted(() => publicRun(input, f.policy, { holder: true }));
    assert.equal(walkedCalls.holder, 0);
    assertWalkedReport(report, walked(1, [["pq-signature-missing", "receipts[0]", "pq-absent", 0]], 1, [["pq-signature-missing", "receipts[0]", "pq-absent"]]));
  });

  it("verifies the accepted presentation beside one its issuer pair refused, and the run walks", () => {
    if (!requirePositiveRuntime()) return;
    const f = fx();
    const refused = withoutKey(f.presentation, "pqCoseHex");
    const input = { presentationAudience: AUD, windows: [win([refused, f.presentation], [f.checkpoints[0]], f.classicExtract)] };
    const { value, calls: used } = counted(() => precheck(input, f.policy, { holder: true }));
    goesOn(value);
    assert.equal(used.holder, 1);
    const { value: report, calls: walkedCalls } = counted(() => publicRun(input, f.policy, { holder: true }));
    assert.equal(walkedCalls.holder, 1);
    assert.equal(report.findings.some((finding) => String(finding.id).endsWith(".holder")), false);
    assertWalkedReport(report, walked(
      2,
      [["pq-signature-missing", "receipts[0]", "pq-absent", 0]],
      2,
      [["pq-signature-missing", "receipts[0]", "pq-absent"], COVERAGE_N0],
    ));
  });
});
