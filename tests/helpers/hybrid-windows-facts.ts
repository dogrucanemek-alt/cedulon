/**
 * Measures the facts that the design of `auditWindowsHybrid` ("Hybrid audit
 * over windows" in `spec/notes/design-hybrid-records-and-vectors.md`) depends
 * on, on the current build:
 *
 * 1. `run-order`: the order in which `runWindows` reads the extracts, walks
 *    the windows, hands each window its neighbours and its anchor, and
 *    gathers the time anchors;
 * 2. `hex-budget`: what one shared `HybridRun` charges when the same run
 *    member (anchor, manifest, inclusion receipt, neighbour extract) reaches
 *    two layer calls, beside the verifier calls those layer calls make;
 * 3. `manifest-findings`: the findings of one classic manifest under
 *    `records.manifest` given to three layer calls of one run;
 * 4. `missing-extract`: a refused extract leaves the layer's classic input
 *    without an extract, and a run whose third window has no extract gives
 *    the safety-net report of `auditWindows`;
 * 5. `format-windows-count`: the `result` line `formatWindows` prints for a
 *    run whose one window finding is also copied into the run's findings;
 * 6. `extract-precheck`: an extract whose `body` cannot be read, through the
 *    layer without bounds and through `auditHybrid` with its real bounds;
 * 7. `erasure-presence`: which `erasureRecords` values `auditWindows` reviews
 *    under a `HybridPolicy`, over a run with no window;
 * 8. `zero-window-evidence`: the empty-evidence decision of the layer for an
 *    input whose only evidence is an attached inclusion body;
 * 9. `data-objects-bound`: `auditHybrid` with exactly `DATA_OBJECTS_MAX`
 *    distinct objects and with one more, beside the verifier calls.
 *
 * Run after `npm run build:packages`:
 *
 *   node --experimental-strip-types tests/helpers/hybrid-windows-facts.ts
 *
 * It prints one JSON line per fact. Verifier calls are counted by a load hook
 * on the built packages, as `count-receipt-hash.ts` counts `receiptHash`.
 * Every key is made when the script runs, never when a module loads.
 */
import { registerHooks } from "node:module";

type Calls = Record<string, number>;
const calls: Calls = {};
(globalThis as unknown as { __hybridWindowsFactsCalls: Calls }).__hybridWindowsFactsCalls = calls;

/** Built file, the first line of the function, and the counter name. */
const COUNTED: ReadonlyArray<readonly [string, string, string]> = [
  ["/packages/manifest/dist/index.js", "export function verifyHybridManifest(evidence, manifestPolicy) {", "verifyHybridManifest"],
  ["/packages/x402-adapter/dist/hybrid-rail.js", "export function verifyHybridRailExtract(extract, railPolicy) {", "verifyHybridRailExtract"],
  [
    "/packages/checkpoint/dist/transparency.js",
    "export function verifyHybridInclusionEnvelope(receipt, witnessPolicy) {",
    "verifyHybridInclusionEnvelope",
  ],
  ["/packages/cose/dist/pq-cose.js", "function pqVerify(opened, pqKey) {", "pqVerify"],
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
      if (!source.includes(needle)) throw new Error(`hybrid-windows-facts: ${name} not found in ${url}`);
      source = source.replace(
        needle,
        `${needle}\n    { const c = globalThis.__hybridWindowsFactsCalls; c[${JSON.stringify(name)}] = (c[${JSON.stringify(name)}] ?? 0) + 1; }`,
      );
    }
    return { ...loaded, source };
  },
});

const snapshot = (): Calls => ({ ...calls });
const since = (before: Calls): Calls => {
  const out: Calls = {};
  for (const [, , name] of COUNTED) out[name] = (calls[name] ?? 0) - (before[name] ?? 0);
  return out;
};
const print = (fact: string, value: Record<string, unknown>): void => {
  console.log(JSON.stringify({ fact, ...value }));
};

const windowsModule = await import("../../packages/audit/src/windows.ts");
const hybrid = await import("../../packages/audit/src/hybrid-audit.ts");
const entry = await import("../../packages/audit/src/index.ts");
const cose = await import("@cedulon/cose");
const checkpointPkg = await import("@cedulon/checkpoint");
const manifestPkg = await import("@cedulon/manifest");
const receiptsPkg = await import("@cedulon/receipts");
const railPkg = await import("@cedulon/x402-adapter");
const corpus = await import("./pq-audit-corpus.ts");
const holderHelpers = await import("./blinded-holder.ts");
const fixtures = await import("../pq-fixtures.ts");

// ---------------------------------------------------------------- 1. run order
{
  type Deps = Parameters<typeof windowsModule.runWindows>[1];
  type Input = Parameters<typeof windowsModule.runWindows>[0];
  const log: string[] = [];
  const names = new Map<unknown, string>();
  const name = (value: unknown): string => (value === undefined ? "none" : (names.get(value) ?? "unnamed"));
  const anchor = { epoch: "anchor" };
  names.set(anchor, "anchorCheckpoint");
  const windows = [0, 1, 2].map((i) => {
    const body = { windowStartMs: i * 10, windowEndMs: (i + 1) * 10, settlements: [] };
    const extract = Object.defineProperty({}, "body", {
      enumerable: true,
      get() {
        log.push(`read windows[${i}].extract.body`);
        return body;
      },
    });
    names.set(extract, `windows[${i}].extract`);
    return { receipts: [], checkpoints: [], extract };
  });
  let walked = 0;
  const deps = {
    auditDetailed: (windowInput: Record<string, unknown>) => {
      const i = walked;
      walked += 1;
      log.push(
        `walk window ${i}: anchorCheckpoint=${name(windowInput.anchorCheckpoint)} previousExtract=${name(windowInput.previousExtract)} nextExtract=${name(windowInput.nextExtract)}`,
      );
      const attested = { epoch: i };
      names.set(attested, `lastAttestedCheckpoint of window ${i}`);
      log.push(`window ${i} returns lastAttestedCheckpoint of window ${i}`);
      return {
        report: { ok: true, findings: [], warnings: [], guarantee: "unconditional", summary: "" },
        carried: [],
        deferredRows: [],
        matched: [],
        clashReceipts: [],
        lastAttestedCheckpoint: attested,
      };
    },
    guarantee: () => "unconditional",
    summary: () => "",
    defaultProfile: { words: {}, codes: { rowWithoutRecord: "settlement-without-receipt" } },
    nonceClashes: () => {
      log.push("cross-window nonce clashes");
      return [];
    },
    refClashes: () => {
      log.push("cross-window ref clashes");
      return [];
    },
    issuerPinUsable: () => false,
    timeAnchors: () => {
      log.push("time anchors of the run");
      return { findings: [], warnings: [], blockTimesMs: [] };
    },
  } as unknown as Deps;
  windowsModule.runWindows(
    {
      anchorCheckpoint: anchor,
      trust: { publicKeyPem: "rail-key", windowStartMs: 0, windowEndMs: 30 },
      windows,
    } as unknown as Input,
    deps,
  );
  print("run-order", { steps: log });
}

// -------------------------------------------------------------- shared fixtures
const keys = corpus.roles();
const opened = corpus.openedWindow(keys);
const built = cose.createHybridPolicy(keys.policy);
if (!built.ok) throw new Error(`hybrid-windows-facts: policy ${built.code}`);
const policy = built.policy;
const railEd = railPkg.generateExtractKeys();
const railPq = fixtures.mlDsa87Pair();
const railPair = holderHelpers.pairPolicy("rail", railEd.publicKeyPem, railPq.publicKeyPem);
const hybridExtract = (i: number) =>
  railPkg.signHybridRailExtract(
    {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: opened.start + i * 60_000,
      windowEndMs: opened.end + i * 60_000,
      settlements: i === 0 ? [opened.settlement] : [],
    },
    railEd.privateKeyPem,
    railEd.publicKeyPem,
    cose.pemPqSigner(railPq.privateKeyPem, railPq.publicKeyPem),
  );
const issuerEd = fixtures.ed25519Pair();
const issuerPq = fixtures.mlDsa87Pair();
const manifestPair = holderHelpers.pairPolicy("manifest", issuerEd.publicKeyPem, issuerPq.publicKeyPem);
const manifest = manifestPkg.signHybridManifest(
  {
    description: "records audit terms",
    amount: "1",
    currency: "USD",
    acceptanceCriteriaHash: "a".repeat(64),
    cancelCondition: "none",
    expiresAtMs: 1_900_000_000_000,
  },
  cose.pemSigner(issuerEd.privateKeyPem, issuerEd.publicKeyPem),
  cose.pemPqSigner(issuerPq.privateKeyPem, issuerPq.publicKeyPem),
);
const witnessEd = fixtures.ed25519Pair();
const witnessPq = fixtures.mlDsa87Pair();
const witnessPair = holderHelpers.pairPolicy("witness", witnessEd.publicKeyPem, witnessPq.publicKeyPem);
const inclusion = {
  ...new checkpointPkg.MemoryTransparencyService(witnessEd).registerHybrid(
    opened.checkpoint.checkpoint.coseHex,
    cose.pemPqSigner(witnessPq.privateKeyPem, witnessPq.publicKeyPem),
  ),
  checkpoint: opened.checkpoint,
};
const noBounds = (): void => {};
const recordsOf = (value: Record<string, unknown>) => {
  const read = hybrid.readHybridRecordOptions(value);
  if (!read.ok) throw new Error(`hybrid-windows-facts: records ${read.finding.detail}`);
  return read.pairs;
};
const findingsOf = (layer: ReturnType<typeof hybrid.prepareHybridLayer>) =>
  layer.ok ? layer.findings.map((f) => [f.code, f.id, f.detail]) : [["refused", layer.finding.id, layer.finding.detail]];

// ---------------------------------------------------------------- 2. hex budget
{
  const records = recordsOf({ manifest: manifestPair, witness: witnessPair, rail: railPair });
  const e0 = hybridExtract(0);
  const e1 = hybridExtract(1);
  const inclusions = [inclusion];
  const window0 = {
    receipts: [opened.receipt],
    checkpoints: [opened.checkpoint],
    anchorCheckpoint: opened.anchor,
    inclusionReceipts: inclusions,
    manifest,
    extract: e0,
    nextExtract: e1,
  };
  // Window 1 presents no receipt, checkpoint or anchor of its own: everything
  // it charges is a run member or a neighbour extract that window 0 charged.
  const window1 = { receipts: [], checkpoints: [], inclusionReceipts: inclusions, manifest, extract: e1, previousExtract: e0 };
  const run = hybrid.createHybridRun({ emptyEvidence: "report" });
  const rows: Array<Record<string, unknown>> = [];
  let carried: Record<string, unknown> | undefined;
  for (const [index, windowInput] of [window0, window1].entries()) {
    const before = snapshot();
    const chargedBefore = run.hex.charged;
    const layer = hybrid.prepareHybridLayer(windowInput, policy, noBounds, records, run, carried);
    rows.push({
      window: index,
      charged: run.hex.charged - chargedBefore,
      verifierCalls: since(before),
      findings: findingsOf(layer),
    });
    if (layer.ok) {
      const kept = layer.classic.checkpoints as unknown as Array<Record<string, unknown>>;
      carried = kept.length === 1 ? kept[0] : undefined;
    }
  }
  // The same window 1 input in a run of its own: what it charges with no earlier call.
  const alone = hybrid.createHybridRun({ emptyEvidence: "report" });
  hybrid.prepareHybridLayer(window1, policy, noBounds, records, alone, carried);
  const memberHex = {
    manifest: manifest.pqCoseHex.length + manifest.receipt.coseHex.length,
    inclusionEnvelope: (inclusion.coseHex as string).length + (inclusion.witnessPqCoseHex as string).length,
    inclusionBody: opened.checkpoint.pqCoseHex.length + opened.checkpoint.checkpoint.coseHex.length,
    extract0PqHalf: e0.pqCoseHex.length,
    extract1PqHalf: e1.pqCoseHex.length,
  };
  print("hex-budget", {
    calls: rows,
    window1InFreshRun: alone.hex.charged,
    memberHex,
    window1MembersSum:
      memberHex.manifest + memberHex.inclusionEnvelope + memberHex.inclusionBody + memberHex.extract0PqHalf + memberHex.extract1PqHalf,
    runTotal: run.hex.charged,
    budget: hybrid.HYBRID_AUDIT_HEX_BUDGET,
  });
}

// --------------------------------------------------------- 3. manifest findings
{
  const records = recordsOf({ manifest: manifestPair });
  const classicManifest = manifest.receipt;
  const run = hybrid.createHybridRun({ emptyEvidence: "report" });
  const before = snapshot();
  const perWindow = [0, 1, 2].map((window) => {
    const layer = hybrid.prepareHybridLayer(
      { receipts: [], checkpoints: [], manifest: classicManifest },
      policy,
      noBounds,
      records,
      run,
    );
    return { window, findings: findingsOf(layer), classicHasManifest: layer.ok && Object.hasOwn(layer.classic, "manifest") };
  });
  print("manifest-findings", {
    perWindow,
    manifestFindings: perWindow.reduce((n, row) => n + row.findings.filter((f) => f[1] === "manifest").length, 0),
    verifierCalls: since(before),
  });
}

// ---------------------------------------------------------- 4. missing extract
{
  // The layer's part: a classic extract in window 2 under `records.rail`.
  const issuer = receiptsPkg.generateReceiptKeys();
  const rail = railPkg.generateExtractKeys();
  const H = 3_600_000;
  const S = 1_700_000_000_000;
  const classicExtract = (i: number) =>
    railPkg.signRailExtract(
      { accountId: "acct", railId: "rail", windowStartMs: S + i * H, windowEndMs: S + (i + 1) * H, settlements: [] },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
  const run = hybrid.createHybridRun({ emptyEvidence: "report" });
  const layer = hybrid.prepareHybridLayer(
    { receipts: [], checkpoints: [], extract: classicExtract(2) },
    policy,
    noBounds,
    recordsOf({ rail: railPair }),
    run,
  );
  // The classic run's part: what `auditWindows` gives when window 2 arrives as the layer leaves it.
  const cps: Array<ReturnType<typeof checkpointPkg.signCheckpoint>> = [];
  for (let i = 0; i < 3; i += 1) {
    const prev = i === 0 ? null : checkpointPkg.checkpointHash(cps[i - 1]!);
    cps.push(
      checkpointPkg.signCheckpoint(
        checkpointPkg.buildCheckpointClaims(i + 1, [], S + i * H, S + (i + 1) * H, prev),
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      ),
    );
  }
  const pins = {
    trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: S, windowEndMs: S + 3 * H },
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
  };
  const window = (i: number, withExtract: boolean) =>
    withExtract ? { receipts: [], checkpoints: [cps[i]!], extract: classicExtract(i) } : { receipts: [], checkpoints: [cps[i]!] };
  const auditWindows = entry.auditWindows as unknown as (input: unknown) => {
    ok: boolean;
    windows: unknown[];
    findings: Array<{ code: string; id: string; detail: string; window?: number }>;
  };
  const shape = (report: ReturnType<typeof auditWindows>) => ({
    ok: report.ok,
    windowReports: report.windows.length,
    findings: report.findings.map((f) => [f.code, f.id, f.window ?? null, f.detail]),
  });
  print("missing-extract", {
    layerFindings: findingsOf(layer),
    layerClassicHasExtract: layer.ok && Object.hasOwn(layer.classic, "extract"),
    threeWindowsWithExtracts: shape(auditWindows({ ...pins, windows: [window(0, true), window(1, true), window(2, true)] })),
    thirdWindowWithoutExtract: shape(auditWindows({ ...pins, windows: [window(0, true), window(1, true), window(2, false)] })),
    middleWindowWithoutExtract: shape(auditWindows({ ...pins, windows: [window(0, true), window(1, false), window(2, true)] })),
  });
}

// ------------------------------------------------------ 5. format windows count
{
  // One window finding, kept in the window report and copied into the run's
  // findings with `window: 0`. The summary line is the input's own.
  const finding = { code: "pq-signature-missing", id: "extract", detail: "legacy-object" };
  const windowReport = { ok: false, guarantee: "conditional", summary: "s", findings: [finding], warnings: [] };
  const run = (findings: unknown[]) =>
    ({ ok: false, guarantee: "conditional", summary: "s", windows: [windowReport], findings, warnings: [], resolved: 0 }) as unknown as Parameters<
      typeof entry.formatWindows
    >[0];
  const resultLine = (report: Parameters<typeof entry.formatWindows>[0]) => entry.formatWindows(report).split("\n")[1] ?? "";
  print("format-windows-count", {
    windowFindingAndRunCopy: resultLine(run([{ ...finding, window: 0 }])),
    windowFindingOnly: resultLine(run([])),
  });
}

// ---------------------------------------------------------- 6. extract pre-check
{
  const records = { rail: railPair };
  const signed = railPkg.signRailExtract(
    { accountId: "acct-1", railId: "mock-rail", windowStartMs: opened.start, windowEndMs: opened.end, settlements: [] },
    railEd.privateKeyPem,
    railEd.publicKeyPem,
  ) as unknown as Record<string, unknown>;
  const withoutBody = Object.fromEntries(Object.entries(signed).filter(([key]) => key !== "body"));
  const auditHybrid = hybrid.auditHybrid as unknown as (
    input: unknown,
    policyConfig: unknown,
    options: unknown,
  ) => { ok: boolean; findings: Array<{ code: string; id: string; detail: string }> };
  const throughAuditHybrid = (extract: unknown) => {
    const before = snapshot();
    const report = auditHybrid({ receipts: [], checkpoints: [opened.checkpoint], extract }, keys.policy, records);
    return {
      ok: report.ok,
      findings: report.findings.map((f) => [f.code, f.id, f.detail.length > 60 ? `${f.detail.slice(0, 60)}...` : f.detail]),
      verifierCalls: since(before),
    };
  };
  const layer = hybrid.prepareHybridLayer(
    { receipts: [], checkpoints: [opened.checkpoint], extract: withoutBody },
    policy,
    noBounds,
    recordsOf(records),
    hybrid.createHybridRun({ emptyEvidence: "report" }),
  );
  print("extract-precheck", {
    layerNoBoundsBodyAbsent: findingsOf(layer),
    auditHybridBodyAbsent: throughAuditHybrid(withoutBody),
    auditHybridBodyNull: throughAuditHybrid({ ...withoutBody, body: null }),
    auditHybridExtractPrimitive: throughAuditHybrid(5),
    auditHybridBodyWithoutRows: throughAuditHybrid({ ...withoutBody, body: {} }),
  });
}

// ---------------------------------------------------------- 7. erasure presence
{
  const auditWindows = entry.auditWindows as unknown as (input: unknown) => {
    findings: Array<{ code: string; id: string; window?: number }>;
  };
  const shapeOf = (extra: Record<string, unknown>) =>
    auditWindows({ windows: [], erasurePolicy: policy, ...extra }).findings.map((f) => [f.code, f.id, f.window ?? null]);
  print("erasure-presence", {
    fieldOff: shapeOf({}),
    emptyList: shapeOf({ erasureRecords: [] }),
    nullValue: shapeOf({ erasureRecords: null }),
    singleObject: shapeOf({ erasureRecords: {} }),
    oneElementList: shapeOf({ erasureRecords: [{}] }),
  });
}

// ------------------------------------------------------ 8. zero-window evidence
{
  const records = recordsOf({ witness: witnessPair });
  const layerOf = (inclusionReceipts: unknown[]) => {
    const layer = hybrid.prepareHybridLayer(
      { receipts: [], checkpoints: [], inclusionReceipts },
      policy,
      noBounds,
      records,
      hybrid.createHybridRun(),
    );
    return { ok: layer.ok, empty: layer.ok ? layer.empty : null, findings: findingsOf(layer) };
  };
  print("zero-window-evidence", { attachedBodyOnly: layerOf([inclusion]), nothing: layerOf([]) });
}

// -------------------------------------------------------- 9. data objects bound
{
  // `DATA_OBJECTS_MAX` (`hybrid-audit.ts:428`) is not exported. The walk counts
  // distinct objects and arrays reached through own data properties, the root
  // included; this count follows the same rule.
  const DATA_OBJECTS_MAX = 4_000_000;
  const distinctObjects = (root: unknown): number => {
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
  };
  const pad: object[] = [];
  const input = { receipts: [], checkpoints: [opened.checkpoint], pad };
  const fixed = distinctObjects(input);
  for (let i = fixed; i < DATA_OBJECTS_MAX; i += 1) pad.push({});
  const auditHybrid = hybrid.auditHybrid as unknown as (
    value: unknown,
    policyConfig: unknown,
    options: unknown,
  ) => { ok: boolean; findings: Array<{ code: string; id: string }> };
  const attempt = () => {
    const objects = distinctObjects(input);
    const before = snapshot();
    try {
      const report = auditHybrid(input, keys.policy, {});
      return { objects, outcome: "report", ok: report.ok, findings: report.findings.map((f) => [f.code, f.id]), verifierCalls: since(before) };
    } catch (err) {
      return { objects, outcome: "thrown", message: (err as Error).message, verifierCalls: since(before) };
    }
  };
  const atBound = attempt();
  pad.push({});
  const overBound = attempt();
  print("data-objects-bound", { max: DATA_OBJECTS_MAX, atBound, overBound });
}
