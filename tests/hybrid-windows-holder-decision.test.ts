/**
 * The holder verdict of one windows run, and the decision profile over
 * windows. Verifier calls are counted by a load hook on the built packages,
 * registered before any package loads. Every key is made inside a test,
 * after the runtime guard.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";

type Rec = Record<string, unknown>;
type Finding = { code: string; id: string; detail?: string; window?: number };
type WindowReport = { ok: boolean; summary: string; findings: Finding[]; warnings: unknown[] };
type WindowsReport = {
  ok: boolean;
  summary: string;
  windows: WindowReport[];
  findings: Finding[];
  warnings: unknown[];
  guarantee: string;
  resolved: number;
};
type Calls = { holder: number; effect: number; rail: number; auds: string[] };

const bucket: { holder: number; effect: number; rail: number; auds: string[] } = {
  holder: 0,
  effect: 0,
  rail: 0,
  auds: [],
};
(globalThis as unknown as { __windowsHolderDecision: typeof bucket }).__windowsHolderDecision = bucket;

const COUNTED: ReadonlyArray<readonly [string, string, "holder" | "effect" | "rail"]> = [
  ["/packages/receipts/dist/blinded.js", "export function verifyHybridHolderPresentation(evidence, policy, aud) {", "holder"],
  ["/packages/effect-extract/dist/hybrid-effect.js", "export function verifyHybridEffectExtract(extract, effectPolicy) {", "effect"],
  ["/packages/x402-adapter/dist/hybrid-rail.js", "export function verifyHybridRailExtract(extract, railPolicy) {", "rail"],
];

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context);
    const path = url.replaceAll("\\", "/");
    const target = COUNTED.find(([file]) => path.includes(file));
    if (target === undefined) return loaded;
    const raw = loaded.source;
    let source = typeof raw === "string" ? raw : raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : undefined;
    if (source === undefined) return loaded;
    const [, needle, name] = target;
    if (!source.includes(needle)) throw new Error(`count hook: ${name} not found in ${url}`);
    const record =
      name === "holder"
        ? `{ const h = globalThis.__windowsHolderDecision; h.holder += 1; h.auds.push(aud); }`
        : `{ const h = globalThis.__windowsHolderDecision; h.${name} += 1; }`;
    source = source.replace(needle, `${needle}\n    ${record}`);
    return { ...loaded, source };
  },
});

const auditPublic = await import("@cedulon/audit");
const checkpointPkg = await import("@cedulon/checkpoint");
const corePkg = await import("@cedulon/core");
const cosePkg = await import("@cedulon/cose");
const effectPkg = await import("@cedulon/effect-extract");
const hybridSource = await import("../packages/audit/src/hybrid-audit.ts");
const holderApi = await import("./helpers/hybrid-holder-api.ts");
const blindedHolder = await import("./helpers/blinded-holder.ts");
const blindedPresent = await import("./helpers/blinded-present.ts");
const pqFixtures = await import("./pq-fixtures.ts");

const { DECISION_PROFILE, auditHybrid, auditWindows, auditWindowsHybrid, formatWindows } = auditPublic;
const { buildCheckpointClaims, checkpointHash, signCheckpoint, signHybridCheckpoint, totalsFromDecisionRecords } = checkpointPkg;
const { signDecisionRecord } = corePkg;
const { CTY_DECISION_RECORD, createHybridPolicy, hexToBytes, pemPqSigner, pemSigner, signPqCoseSign1 } = cosePkg;
const { signEffectExtract, signHybridEffectExtract } = effectPkg;
const { HYBRID_AUDIT_HEX_BUDGET } = hybridSource;
const { apiHolder } = holderApi;
const { holderAudits, pairPolicy } = blindedHolder;
const { AUD } = blindedPresent;
const { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } = pqFixtures;

type DecisionRecordClaims = import("@cedulon/core").DecisionRecordClaims;
type SignedDecisionRecord = import("@cedulon/core").SignedDecisionRecord;
type HybridPolicy = import("@cedulon/cose").HybridPolicy;
type HybridPolicyConfig = import("@cedulon/cose").HybridPolicyConfig;
type EffectRow = import("@cedulon/effect-extract").EffectRow;
type HybridWindowsInput = import("@cedulon/audit").HybridWindowsInput;
type HybridPolicyConfigIn = import("@cedulon/cose").HybridPolicyConfig;
type HybridRecordOptions = import("@cedulon/audit").HybridRecordOptions;

function counted<T>(fn: () => T): { value: T; calls: Calls } {
  const holder = bucket.holder;
  const effect = bucket.effect;
  const rail = bucket.rail;
  const auds = bucket.auds.length;
  const value = fn();
  return {
    value,
    calls: {
      holder: bucket.holder - holder,
      effect: bucket.effect - effect,
      rail: bucket.rail - rail,
      auds: bucket.auds.slice(auds),
    },
  };
}

function run(input: unknown, policy: unknown, records: unknown = {}): WindowsReport {
  return auditWindowsHybrid(
    input as HybridWindowsInput,
    policy as HybridPolicyConfigIn,
    records as HybridRecordOptions,
  ) as unknown as WindowsReport;
}

function win(receipts: unknown[], checkpoints: unknown[], extract?: unknown): Rec {
  return extract === undefined ? { receipts, checkpoints } : { receipts, checkpoints, extract };
}

function deferred(report: WindowsReport): Finding[] {
  const all = [...report.findings, ...report.windows.flatMap((window) => window.findings)];
  return all.filter((finding) => typeof finding.detail === "string" && finding.detail.endsWith("-deferred"));
}

/** A finished run: one report per window, and none of the removed deferrals. */
function assertCompleted(report: WindowsReport, windows: number): void {
  assert.equal(report.windows.length, windows, JSON.stringify(report.findings));
  assert.deepEqual(deferred(report), []);
  for (const window of report.windows) {
    assert.equal(typeof window.summary, "string");
    assert.ok(Array.isArray(window.findings));
  }
}

function findingAt(report: WindowsReport, code: string, id: string, detail: string, window: number): Finding | undefined {
  return report.findings.find(
    (finding) => finding.code === code && finding.id === id && finding.detail === detail && finding.window === window,
  );
}

const T0 = 1_700_000_000_000;

function makeHolder() {
  const h = apiHolder();
  const audits = holderAudits(h);
  const holderInput = audits.hybrid(h.holderPqCoseHex) as unknown as Rec;
  const presentation = (holderInput.receipts as Rec[])[0]!;
  const noHolderPq = ((audits.hybrid() as unknown as Rec).receipts as Rec[])[0]!;
  const classic = h.k.issuerSigner;
  const pq = h.issuerPqSigner;
  const checkpoints = [1, 2].map((epoch) =>
    signHybridCheckpoint(
      buildCheckpointClaims(epoch, [], T0 + epoch * 60_000, T0 + (epoch + 1) * 60_000, null),
      classic,
      pq,
    ) as unknown as Rec,
  );
  const railKeys = h.k.issuer;
  return { policy: audits.policy, presentation, noHolderPq, checkpoints, h, railKeys };
}

let holderCache: ReturnType<typeof makeHolder> | undefined;
function holderFx(): ReturnType<typeof makeHolder> {
  holderCache ??= makeHolder();
  return holderCache;
}

/** Hex the budget adds for one presentation: the wrapper, the classic COSE, and the holder half. */
function chargedHex(evidence: Rec): number {
  let n = 0;
  const add = (value: unknown) => {
    if (typeof value === "string") n += value.length;
  };
  add(evidence.coseHex);
  add(evidence.pqCoseHex);
  const receipt = evidence.receipt;
  if (receipt !== null && typeof receipt === "object") {
    const inner = receipt as Rec;
    add(inner.coseHex);
    add(inner.holderPqCoseHex);
    add(inner.counterCoseHex);
    add(inner.counterPqCoseHex);
  }
  add(evidence.holderPqCoseHex);
  add(evidence.counterCoseHex);
  add(evidence.counterPqCoseHex);
  return n;
}

function holderRun(presentation: unknown, audience: string | undefined, records: Rec = { holder: true }): { report: WindowsReport; calls: Calls } {
  const f = holderFx();
  const input: Rec = {
    windows: [
      win([], [f.checkpoints[0]], plainRail(0)),
      win([presentation], [f.checkpoints[1]], plainRail(1)),
    ],
  };
  if (audience !== undefined) input.presentationAudience = audience;
  const { value, calls } = counted(() => run(input, f.policy, records));
  return { report: value, calls };
}

function plainRail(i: number): Rec {
  return {
    body: {
      accountId: "acct-1",
      railId: "mock-rail",
      windowStartMs: T0 + i * 60_000,
      windowEndMs: T0 + (i + 1) * 60_000,
      settlements: [],
    },
    signature: "00",
  };
}

const SENTENCE = "audit: 1 effect without decision record → FAIL";
const H = createHash("sha256").update("cedulon/windows-decision").digest("hex");
const SPAN = 3_600_000;

type Pem = { publicKeyPem: string; privateKeyPem: string };
type SignerPair = { ed: Pem; pq: Pem };

function signerPair(): SignerPair {
  return { ed: ed25519Pair(), pq: mlDsa87Pair() };
}

function pinOf(pair: SignerPair) {
  return { ed25519Spki: pair.ed.publicKeyPem, mlDsa87Spki: pair.pq.publicKeyPem };
}

function policyOf(issuerId: string, pair: SignerPair): HybridPolicy {
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId,
    receiptPairs: [pinOf(pair)],
    checkpointPairs: [pinOf(pair)],
  });
  if (!created.ok) throw new Error(created.code);
  return created.policy;
}

function classicOctetsHash(record: SignedDecisionRecord): string {
  return createHash("sha256").update(Buffer.from(record.coseHex, "hex")).digest("hex");
}

function sealDecision(recordClaims: DecisionRecordClaims, ed: SignerPair, pq: SignerPair): Rec {
  const receipt = signDecisionRecord(recordClaims, pemSigner(ed.ed.privateKeyPem, ed.ed.publicKeyPem));
  const pqCose = signPqCoseSign1(hexToBytes(receipt.coseHex), pemPqSigner(pq.pq.privateKeyPem, pq.pq.publicKeyPem), CTY_DECISION_RECORD);
  return { hybrid: 1, receipt, pqCoseHex: Buffer.from(pqCose).toString("hex") };
}

function decisionClaims(over: Partial<DecisionRecordClaims>): DecisionRecordClaims {
  return {
    decider: "decider-1",
    subject: "subject-1",
    requestHash: H,
    policyHash: H,
    inputsHash: null,
    decision: "allow",
    reasonCode: "ok",
    ref: "ref-1",
    effectHash: H,
    timestampMs: T0 + Math.floor(SPAN / 2),
    nonce: "wd-allow".padEnd(16, "-"),
    prevRecordHash: null,
    effectClass: "ig-dm-reply",
    ...over,
  };
}

function effectExtract(pair: SignerPair, start: number, ref: string): Rec {
  const row: EffectRow = { ref, effectHash: H, effectClass: "ig-dm-reply", timestampMs: start + Math.floor(SPAN / 2) };
  return signHybridEffectExtract(
    { deciderId: "decider-1", channelId: "ig-dm", windowStartMs: start, windowEndMs: start + SPAN, effects: [row] },
    pair.ed.privateKeyPem,
    pair.ed.publicKeyPem,
    pemPqSigner(pair.pq.privateKeyPem, pair.pq.publicKeyPem),
  ) as unknown as Rec;
}

type DecisionFixture = {
  config: HybridPolicyConfig;
  decider: SignerPair;
  checkpointSigner: SignerPair;
  effect: SignerPair;
  effectPair: HybridPolicy;
  otherPair: HybridPolicy;
};

let decisionCache: DecisionFixture | undefined;
function decisionFx(): DecisionFixture {
  if (decisionCache !== undefined) return decisionCache;
  const decider = signerPair();
  const checkpointSigner = signerPair();
  const effect = signerPair();
  const other = signerPair();
  decisionCache = {
    config: {
      mode: "hybrid",
      issuerId: "decider-1",
      receiptPairs: [pinOf(decider)],
      checkpointPairs: [pinOf(checkpointSigner)],
    },
    decider,
    checkpointSigner,
    effect,
    effectPair: policyOf("channel", effect),
    otherPair: policyOf("other-channel", other),
  };
  return decisionCache;
}

function decisionWindow(f: DecisionFixture, index: number, prev: string | null, ref: string): Rec {
  const start = T0 + index * SPAN;
  const record = sealDecision(
    decisionClaims({
      ref,
      nonce: `wd-${ref}`.padEnd(16, "-"),
      timestampMs: start + Math.floor(SPAN / 2),
      prevRecordHash: null,
    }),
    f.decider,
    f.decider,
  );
  const checkpoint = signHybridCheckpoint(
    buildCheckpointClaims(
      index + 1,
      [record.receipt as SignedDecisionRecord],
      start,
      start + SPAN,
      prev,
      totalsFromDecisionRecords,
      classicOctetsHash,
    ),
    pemSigner(f.checkpointSigner.ed.privateKeyPem, f.checkpointSigner.ed.publicKeyPem),
    pemPqSigner(f.checkpointSigner.pq.privateKeyPem, f.checkpointSigner.pq.publicKeyPem),
  ) as unknown as Rec;
  return { record, checkpoint, extract: effectExtract(f.effect, start, ref) };
}

describe("the holder verdict of a windows run", () => {
  it("accepts a holder presentation in window 1 and passes presentationAudience as aud", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const { report, calls } = holderRun(f.presentation, AUD);
    assertCompleted(report, 2);
    assert.equal(
      report.findings.some((finding) => finding.id.endsWith(".holder")),
      false,
      JSON.stringify(report.findings),
    );
    assert.deepEqual(calls.auds, [AUD]);
    assert.equal(calls.holder, 1);
  });

  it("accepts the same presentation under strict when the rail pair is present", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const rail = pairPolicy("rail-windows", f.h.k.issuer.publicKeyPem, f.h.issuerPq.publicKeyPem);
    const { report, calls } = holderRun(f.presentation, AUD, { strict: true, rail });
    assertCompleted(report, 2);
    assert.equal(report.findings.some((finding) => finding.detail === "strict-unpaired"), false);
    assert.equal(report.findings.some((finding) => finding.id.endsWith(".holder")), false);
    assert.deepEqual(calls.auds, [AUD]);
  });

  it("refuses a presentation without holderPqCoseHex as pq-absent on receipts[0].holder in window 1", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const { report, calls } = holderRun(f.noHolderPq, AUD);
    assertCompleted(report, 2);
    const copy = findingAt(report, "pq-signature-missing", "receipts[0].holder", "pq-absent", 1);
    assert.ok(copy, JSON.stringify(report.findings));
    assert.ok(
      report.windows[1]!.findings.some(
        (finding) => finding.code === "pq-signature-missing" && finding.id === "receipts[0].holder" && finding.detail === "pq-absent",
      ),
    );
    assert.equal(calls.holder, 1);
    assert.deepEqual(calls.auds, [AUD]);
  });

  it("refuses a presentation when presentationAudience is absent as kbt-aud and passes an empty audience", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const { report, calls } = holderRun(f.presentation, undefined);
    assertCompleted(report, 2);
    assert.ok(findingAt(report, "pq-suite-mismatch", "receipts[0].holder", "kbt-aud", 1), JSON.stringify(report.findings));
    assert.deepEqual(calls.auds, [""]);
  });

  it("refuses a presentation when presentationAudience differs as kbt-aud and passes that audience", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const { report, calls } = holderRun(f.presentation, "another-audience");
    assertCompleted(report, 2);
    assert.ok(findingAt(report, "pq-suite-mismatch", "receipts[0].holder", "kbt-aud", 1), JSON.stringify(report.findings));
    assert.deepEqual(calls.auds, ["another-audience"]);
  });

  it("verifies one refused presentation in two windows once and reports the refusal in each window", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const input = {
      presentationAudience: AUD,
      windows: [
        win([f.noHolderPq], [f.checkpoints[0]], plainRail(0)),
        win([f.noHolderPq], [f.checkpoints[1]], plainRail(1)),
      ],
    };
    const { value: report, calls } = counted(() => run(input, f.policy, { holder: true }));
    assertCompleted(report, 2);
    assert.equal(calls.holder, 1);
    assert.deepEqual(calls.auds, [AUD]);
    assert.ok(findingAt(report, "pq-signature-missing", "receipts[0].holder", "pq-absent", 0));
    assert.ok(findingAt(report, "pq-signature-missing", "receipts[0].holder", "pq-absent", 1));
  });

  it("verifies one accepted presentation in two windows once and reports no holder finding", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const input = {
      presentationAudience: AUD,
      windows: [
        win([f.presentation], [f.checkpoints[0]], plainRail(0)),
        win([f.presentation], [f.checkpoints[1]], plainRail(1)),
      ],
    };
    const { value: report, calls } = counted(() => run(input, f.policy, { holder: true }));
    assertCompleted(report, 2);
    assert.equal(calls.holder, 1);
    assert.deepEqual(calls.auds, [AUD]);
    assert.equal(
      report.findings.some((finding) => finding.id.endsWith(".holder")),
      false,
      JSON.stringify(report.findings),
    );
    // The object is still submitted, and counted, in each window.
    const submitted = report.windows.map(
      (w) => (w as unknown as { counts: { receipts: { submitted: number } } }).counts.receipts.submitted,
    );
    assert.deepEqual(submitted, [1, 1]);
  });

  it("charges one presentation object once per window, including a refused holder", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const charge = chargedHex(f.noHolderPq);
    const room = HYBRID_AUDIT_HEX_BUDGET - charge;
    const padLen = room % 2 === 0 ? room - 1 : room;
    const pad = { coseHex: "0".repeat(padLen) };
    const one = { presentationAudience: AUD, windows: [win([f.noHolderPq, pad], [])] };
    assert.doesNotThrow(() => run(one, f.policy, { holder: true }));
    const two = {
      presentationAudience: AUD,
      windows: [win([f.noHolderPq, pad], []), win([f.noHolderPq], [])],
    };
    const pqLen = (f.noHolderPq.pqCoseHex as string).length;
    assert.throws(() => run(two, f.policy, { holder: true }), {
      message: `audit-too-large: hybrid-hex ${charge + padLen + pqLen} > ${HYBRID_AUDIT_HEX_BUDGET}; split the window`,
    });
  });

  it("verifies the same presentation again when a later run names another audience", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const first = holderRun(f.presentation, AUD);
    assertCompleted(first.report, 2);
    assert.equal(first.calls.holder, 1);
    assert.equal(first.report.findings.some((finding) => finding.id.endsWith(".holder")), false);
    const second = holderRun(f.presentation, "later-audience");
    assertCompleted(second.report, 2);
    assert.equal(second.calls.holder, 1);
    assert.deepEqual(second.calls.auds, ["later-audience"]);
    assert.ok(findingAt(second.report, "pq-suite-mismatch", "receipts[0].holder", "kbt-aud", 1), JSON.stringify(second.report.findings));
  });

  it("verifies every accepted presentation in auditHybrid, including one object presented twice", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const { calls } = counted(() =>
      auditHybrid(
        {
          receipts: [f.presentation, f.presentation],
          checkpoints: [f.checkpoints[0]],
          presentationAudience: AUD,
        } as never,
        f.policy as never,
        { holder: true },
      ),
    );
    assert.equal(calls.holder, 2);
    assert.deepEqual(calls.auds, [AUD, AUD]);
  });

  it("reports a spend holder presentation under the decision profile as an issuer refusal and does not call the holder verifier", () => {
    if (!requirePositiveRuntime()) return;
    const f = holderFx();
    const input = {
      profile: DECISION_PROFILE,
      presentationAudience: AUD,
      windows: [win([f.presentation], [f.checkpoints[0]], plainRail(0))],
    };
    const { value: report, calls } = counted(() => run(input, f.policy, { holder: true }));
    assertCompleted(report, 1);
    assert.equal(calls.holder, 0);
    assert.ok(findingAt(report, "pq-suite-mismatch", "receipts[0]", "protected-label", 0), JSON.stringify(report.findings));
    assert.equal(report.findings.some((finding) => finding.id.endsWith(".holder")), false);
  });
});

describe("the decision profile over windows", () => {
  it("audits decision records in two windows under records.effect and strict", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const first = decisionWindow(f, 0, null, "ref-1");
    const signed = first.checkpoint as Rec;
    const prev = checkpointHash((signed.checkpoint ?? signed) as never);
    const second = decisionWindow(f, 1, prev, "ref-2");
    const input = {
      profile: DECISION_PROFILE,
      trust: {
        publicKeyPem: f.effect.ed.publicKeyPem,
        accountId: "decider-1",
        railId: "ig-dm",
        windowStartMs: T0,
        windowEndMs: T0 + 2 * SPAN,
      },
      windows: [
        win([first.record], [first.checkpoint], first.extract),
        win([second.record], [second.checkpoint], second.extract),
      ],
    };
    const { value: report, calls } = counted(() => run(input, f.config, { effect: f.effectPair, strict: true }));
    assertCompleted(report, 2);
    assert.equal(calls.effect, 2);
    assert.equal(calls.rail, 0);
    assert.equal(
      report.findings.some((finding) => finding.id.startsWith("receipts[") && (finding.detail === "legacy-object" || finding.detail === "content-type")),
      false,
      JSON.stringify(report.findings),
    );
    assert.equal(report.ok, true, JSON.stringify(report.findings));
    assert.equal(report.summary, "audit: balanced");
  });

  it("refuses a spread copy of DECISION_PROFILE as input / not-data", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const report = run({ windows: [win([], [], plainRail(0))], profile: { ...DECISION_PROFILE } }, f.config, { effect: f.effectPair });
    assert.deepEqual(report.findings, [{ code: "presented-object-malformed", id: "input", detail: "not-data" }]);
    assert.deepEqual(report.windows, []);
  });

  it("refuses a plain copy of DECISION_PROFILE as profile / hybrid-profile", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const plain = JSON.parse(JSON.stringify(DECISION_PROFILE)) as Rec;
    const report = run({ windows: [win([], [], plainRail(0))], profile: plain }, f.config, { effect: f.effectPair });
    assert.deepEqual(report.findings, [{ code: "presented-object-malformed", id: "profile", detail: "hybrid-profile" }]);
    assert.deepEqual(report.windows, []);
  });

  it("refuses strict with only a rail pair as records.effect / strict-unpaired", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const { value: report, calls } = counted(() =>
      run({ profile: DECISION_PROFILE, windows: [win([], [], effectExtract(f.effect, T0, "ref-1"))] }, f.config, {
        strict: true,
        rail: f.effectPair,
      }),
    );
    assert.deepEqual(report.findings, [{ code: "presented-object-malformed", id: "records.effect", detail: "strict-unpaired" }]);
    assert.deepEqual(report.windows, []);
    assert.equal(calls.effect, 0);
    assert.equal(calls.rail, 0);
  });

  it("reports a classic decision record as legacy-object in window 1, on the window and on the run", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const classic = signDecisionRecord(
      decisionClaims({
        ref: "ref-classic",
        nonce: "wd-classic".padEnd(16, "-"),
        timestampMs: T0 + SPAN + Math.floor(SPAN / 2),
      }),
      pemSigner(f.decider.ed.privateKeyPem, f.decider.ed.publicKeyPem),
    );
    const first = decisionWindow(f, 0, null, "ref-1");
    const input = {
      profile: DECISION_PROFILE,
      trust: {
        publicKeyPem: f.effect.ed.publicKeyPem,
        accountId: "decider-1",
        railId: "ig-dm",
        windowStartMs: T0,
        windowEndMs: T0 + SPAN,
      },
      windows: [win([first.record], [first.checkpoint], first.extract), win([classic], [first.checkpoint], effectExtract(f.effect, T0 + SPAN, "ref-classic"))],
    };
    const report = run(input, f.config, { effect: f.effectPair });
    assertCompleted(report, 2);
    const copy = findingAt(report, "pq-signature-missing", "receipts[0]", "legacy-object", 1);
    assert.ok(copy, JSON.stringify(report.findings));
    const onWindow = report.windows[1]!.findings.find(
      (finding) => finding.code === "pq-signature-missing" && finding.id === "receipts[0]" && finding.detail === "legacy-object",
    );
    assert.ok(onWindow);
    assert.notEqual(copy, onWindow);
  });

  it("uses the decision words for an unmatched effect beside a hybrid finding, in the window, the run and formatWindows", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const classicCheckpoint = signCheckpoint(
      buildCheckpointClaims(1, [], T0, T0 + SPAN, null),
      f.checkpointSigner.ed.privateKeyPem,
      f.checkpointSigner.ed.publicKeyPem,
    );
    const input = {
      profile: DECISION_PROFILE,
      erasureRecords: [{}],
      trust: {
        publicKeyPem: f.effect.ed.publicKeyPem,
        accountId: "decider-1",
        railId: "ig-dm",
        windowStartMs: T0,
        windowEndMs: T0 + SPAN,
      },
      windows: [win([], [classicCheckpoint], effectExtract(f.effect, T0, "ref-unmatched"))],
    };
    const report = run(input, f.config, { effect: f.effectPair });
    assertCompleted(report, 1);
    assert.ok(
      report.windows[0]!.findings.some((finding) => finding.code.startsWith("pq-")),
      JSON.stringify(report.windows[0]!.findings),
    );
    assert.ok(report.findings.some((finding) => finding.code === "erasure-record-invalid" && finding.id === "erasureRecords" && finding.window === undefined));
    assert.equal(report.windows[0]!.summary, SENTENCE);
    assert.equal(report.summary, SENTENCE);
    assert.equal(formatWindows(report as never).split("\n")[0], `summary\t${SENTENCE}`);
  });

  it("refuses an effect extract under the wrong effect pair as issuer-key-mismatch / kid in both windows when the rail pair would verify it", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const signedByEffect = [0, 1].map((index) => effectExtract(f.effect, T0 + index * SPAN, `ref-${index}`));
    const checkpoints = [0, 1].map((index) =>
      signHybridCheckpoint(
        buildCheckpointClaims(index + 1, [], T0 + index * SPAN, T0 + (index + 1) * SPAN, null),
        pemSigner(f.checkpointSigner.ed.privateKeyPem, f.checkpointSigner.ed.publicKeyPem),
        pemPqSigner(f.checkpointSigner.pq.privateKeyPem, f.checkpointSigner.pq.publicKeyPem),
      ),
    );
    const input = {
      profile: DECISION_PROFILE,
      windows: [win([], [checkpoints[0]], signedByEffect[0]), win([], [checkpoints[1]], signedByEffect[1])],
    };
    const { value: report, calls } = counted(() => run(input, f.config, { effect: f.otherPair, rail: f.effectPair }));
    assertCompleted(report, 2);
    assert.equal(calls.effect, 2);
    assert.equal(calls.rail, 0);
    assert.ok(findingAt(report, "issuer-key-mismatch", "extract", "kid", 0), JSON.stringify(report.findings));
    assert.ok(findingAt(report, "issuer-key-mismatch", "extract", "kid", 1), JSON.stringify(report.findings));
  });

  it("keeps the classic auditWindows run summary in the spend words when erasure findings are appended", () => {
    if (!requirePositiveRuntime()) return;
    const f = decisionFx();
    const created = createHybridPolicy(f.config);
    if (!created.ok) throw new Error(created.code);
    const extract = signEffectExtract(
      {
        deciderId: "decider-1",
        channelId: "ig-dm",
        windowStartMs: T0,
        windowEndMs: T0 + SPAN,
        effects: [{ ref: "ref-classic", effectHash: H, effectClass: "ig-dm-reply", timestampMs: T0 + Math.floor(SPAN / 2) }],
      },
      f.effect.ed.privateKeyPem,
      f.effect.ed.publicKeyPem,
    );
    const report = auditWindows({
      profile: DECISION_PROFILE,
      erasureRecords: [{}],
      erasurePolicy: created.policy,
      trust: {
        publicKeyPem: f.effect.ed.publicKeyPem,
        accountId: "decider-1",
        railId: "ig-dm",
        windowStartMs: T0,
        windowEndMs: T0 + SPAN,
      },
      windows: [{ receipts: [], checkpoints: [], extract }],
    } as never) as unknown as WindowsReport;
    assert.equal(report.windows.length, 1);
    assert.equal(report.windows[0]!.summary, SENTENCE);
    assert.match(report.summary, /^audit: \d+ finding\(s\) → FAIL$/);
    assert.equal(report.summary.includes("effect without"), false);
    assert.equal(formatWindows(report as never).split("\n")[0], `summary\t${report.summary}`);
  });
});
