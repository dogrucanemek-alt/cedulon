/**
 * The SLH-DSA decision of the hybrid audit and its findings: phase (b) of
 * "The audit" in `spec/notes/design-slh-dsa-checkpoint.md`, steps 1 to 5,
 * the findings table and their order, with the binding decisions 2, 3 and 4.
 * The checks that hold for one input run at every entry: `audit(input,
 * policy)` and `auditHybrid`, which share one layer, and
 * `auditWindowsHybrid`. The checks across windows run over three chained
 * windows.
 *
 * SLH-DSA object verifications are counted by the runtime accounting of the
 * built `@cedulon/cose`. Every key is made inside a test, after the runtime
 * guard, and each SLH-DSA signature is made once.
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, it } from "node:test";
import { audit, auditHybrid, auditWindowsHybrid } from "@cedulon/audit";
import {
  MemoryTransparencyService,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpointSlh,
  signHybridCheckpoint,
  type HybridCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import * as cose from "@cedulon/cose";
import {
  CTY_CHECKPOINT,
  createHybridPolicy,
  hexToBytes,
  pemSlhSigner,
  signPqCoseSign1,
  verifyPqHalf,
  type HybridPolicy,
  type HybridVerifyResult,
} from "@cedulon/cose";
import { slhRuntimeAccounting } from "../packages/cose/dist/slh-probe.js";
import { ENTRIES, data, fx, type AuditApi, type Entry, type Rec, type Report } from "./helpers/slh-audit-input.ts";
import { roles, signers } from "./helpers/pq-audit-corpus.ts";
import { requirePositiveRuntime } from "./pq-fixtures.ts";

type Row = [string, string, string];
type WindowRow = [string, string, string, number | undefined];
type WindowsReport = Report & { guarantee: string; windows: Rec[] };

const thisTree: AuditApi = { audit, auditHybrid, auditWindowsHybrid };

type Reading =
  | { ok: false; code: string; detail: string }
  | {
      ok: true;
      slhCoseHex: string;
      pairDigest: string | undefined;
      bind(classicCoseBytes?: Uint8Array): HybridVerifyResult;
      verify(): HybridVerifyResult;
    };

/** Taken from the namespace, so that a build without it fails these tests only. */
function readCheckpointSlh(slh: unknown, policy: HybridPolicy): Reading {
  const read = (cose as unknown as Record<string, unknown>).readCheckpointSlh;
  assert.equal(typeof read, "function", "readCheckpointSlh is exported");
  return (read as (slh: unknown, policy: HybridPolicy) => Reading)(slh, policy);
}

function slhPair(): { publicKeyPem: string; privateKeyPem: string } {
  const generate = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  const pair = generate("slh-dsa-sha2-256s");
  return {
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

/** The same object with the last octet of its signature changed: S9 refuses it. */
function badSignature(object: Rec): Rec {
  const hex = object.slhCoseHex as string;
  return { slh: 1, slhCoseHex: `${hex.slice(0, -1)}${hex.endsWith("0") ? "1" : "0"}` };
}

const T0 = 1_700_000_000_000;
const SPAN = 5_000;

function makeFixture() {
  const pinned = slhPair();
  const unpinned = slhPair();
  const sign = pemSlhSigner(pinned.privateKeyPem, pinned.publicKeyPem);
  const signUnpinned = pemSlhSigner(unpinned.privateKeyPem, unpinned.publicKeyPem);
  const slhConfig = (required: boolean): Rec =>
    required ? { pins: [{ slhDsaSpki: pinned.publicKeyPem }], required: true } : { pins: [{ slhDsaSpki: pinned.publicKeyPem }] };

  // One input: the window of `tests/helpers/slh-audit-input.ts`, which passes.
  const single = fx();
  const checkpoint = single.evidence.checkpoint as unknown as HybridCheckpoint;
  const anchor = single.evidence.anchor as unknown as HybridCheckpoint;
  const one = {
    plain: single.plain,
    optional: { ...single.plain, checkpointSlh: slhConfig(false) } as Rec,
    required: { ...single.plain, checkpointSlh: slhConfig(true) } as Rec,
    object: signCheckpointSlh(checkpoint, sign) as unknown as Rec,
    other: signCheckpointSlh(checkpoint, sign) as unknown as Rec,
    unpinned: signCheckpointSlh(checkpoint, signUnpinned) as unknown as Rec,
    anchorObject: signCheckpointSlh(anchor, sign) as unknown as Rec,
  };

  // Three chained windows, each with one checkpoint and its object.
  const keys = roles();
  const issuer = signers(keys.checkpointEd, keys.checkpointPq);
  const chain: HybridCheckpoint[] = [];
  let prev: string | null = null;
  for (let i = 0; i < 3; i += 1) {
    const start = T0 + i * SPAN;
    const signed = signHybridCheckpoint(buildCheckpointClaims(i + 1, [], start, start + SPAN, prev), issuer.classic, issuer.pq);
    chain.push(signed);
    prev = checkpointHash(signed.checkpoint);
  }
  // A checkpoint whose ML-DSA-87 half and SLH-DSA object verify, and whose
  // Ed25519 signature does not: the classic walk refuses it.
  const good = chain[0]!.checkpoint;
  const tamperedHex = `${good.coseHex.slice(0, -1)}${good.coseHex.endsWith("0") ? "1" : "0"}`;
  const tampered: HybridCheckpoint = {
    hybrid: 1,
    checkpoint: { ...good, coseHex: tamperedHex },
    pqCoseHex: Buffer.from(signPqCoseSign1(hexToBytes(tamperedHex), issuer.pq, CTY_CHECKPOINT)).toString("hex"),
  };
  const afterTampered = signHybridCheckpoint(
    buildCheckpointClaims(2, [], T0 + SPAN, T0 + 2 * SPAN, checkpointHash(tampered.checkpoint)),
    issuer.classic,
    issuer.pq,
  );
  const witness = new MemoryTransparencyService(keys.checkpointEd);
  const inclusion = (body: unknown): Rec => ({
    ...(witness.registerHybrid(chain[0]!.checkpoint.coseHex, issuer.pq) as unknown as Rec),
    checkpoint: body,
  });
  const run = {
    plain: keys.policy as unknown as Rec,
    optional: { ...keys.policy, checkpointSlh: slhConfig(false) } as Rec,
    required: { ...keys.policy, checkpointSlh: slhConfig(true) } as Rec,
    chain,
    objects: chain.map((c) => signCheckpointSlh(c, sign) as unknown as Rec),
    tampered,
    tamperedObject: signCheckpointSlh(tampered, sign) as unknown as Rec,
    afterTampered,
    wrapperInclusion: inclusion(chain[0]),
    classicInclusion: inclusion(chain[0]!.checkpoint),
  };
  return { one, run };
}

let fixture: ReturnType<typeof makeFixture> | undefined;
function f(): ReturnType<typeof makeFixture> {
  fixture ??= makeFixture();
  return fixture;
}

function rows(report: Report): Row[] {
  return report.findings.map((x) => [x.code as string, x.id as string, x.detail as string]);
}

function windowRows(report: Report): WindowRow[] {
  return report.findings.map((x) => [x.code as string, x.id as string, x.detail as string, x.window as number | undefined]);
}

const SLH_IDS = /^(checkpointSlh\[\d+\]|anchorCheckpointSlh)$/;

/** The findings on the SLH-DSA objects themselves, in report order. */
function objectRows(report: Report): Row[] {
  return rows(report).filter((row) => SLH_IDS.test(row[1]));
}

/** The report's findings other than those with the given ids. */
function otherFindings(report: Report, ids: readonly string[]): Rec[] {
  return report.findings.filter((x) => !ids.includes(x.id as string));
}

const absent = (id: string): Row => ["pq-signature-missing", id, "slh-absent"];
const refusedObject = (id: string, detail: string, code = "pq-suite-mismatch"): Row => [code, id, detail];

function counted<T>(run: () => T): { value: T; verifies: number } {
  const before = slhRuntimeAccounting().objectVerifyCalls;
  const value = run();
  return { value, verifies: slhRuntimeAccounting().objectVerifyCalls - before };
}

/** One input of an entry, with `checkpointSlh` and `anchorCheckpointSlh` as given (undefined leaves a member out). */
function inputOf(entry: Entry, list: unknown[] | undefined, anchorObject?: unknown, checkpoints?: unknown[]): Rec {
  return entry.input(
    {
      ...(list !== undefined ? { checkpointSlh: data(list) } : {}),
      ...(anchorObject !== undefined ? { anchorCheckpointSlh: data(anchorObject) } : {}),
    },
    checkpoints,
  );
}

function runEntry(entry: Entry, input: Rec, policy: Rec): Report {
  return entry.run(thisTree, input, policy);
}

/** The ids of the input's own lists, the same at every entry: a window's findings also carry `window: 0`. */
function inputIds(entry: Entry): { object: (j: number) => string; checkpoint: string } {
  void entry;
  return { object: (j) => `checkpointSlh[${j}]`, checkpoint: "checkpoints[0]" };
}

/** The classic half of the input's first checkpoint, as the audit receives it by reference. */
function firstInner(entry: Entry, input: Rec): Rec {
  const holder = entry.name === "auditWindowsHybrid" ? ((input.windows as Rec[])[0] as Rec) : input;
  return ((holder.checkpoints as Rec[])[0] as Rec).checkpoint as Rec;
}

describe("the SLH-DSA reading of @cedulon/cose that the audit uses", () => {
  it("verifyPqHalf carries the classic octets its one read of coseHex verified, and a refusal carries none", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const built = createHybridPolicy(run.plain as never);
    assert.ok(built.ok);
    const accepted = verifyPqHalf(run.chain[0], built.policy, "checkpoint", CTY_CHECKPOINT);
    assert.ok(accepted.ok);
    assert.ok("classicOctets" in accepted, "the success carries classicOctets");
    assert.deepEqual(Buffer.from(accepted.classicOctets), Buffer.from(hexToBytes(run.chain[0]!.checkpoint.coseHex)));
    const refused = verifyPqHalf({ ...run.chain[0], pqCoseHex: run.chain[1]!.pqCoseHex }, built.policy, "checkpoint", CTY_CHECKPOINT);
    assert.equal(refused.ok, false);
    assert.equal("classicOctets" in refused, false);
  });

  it("readCheckpointSlh names the digest of the classic octets: bound to them it verifies, bound to none it is slh-pair-digest, bound to another checkpoint it is slh-payload", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const built = createHybridPolicy(run.optional as never);
    assert.ok(built.ok);
    const reading = readCheckpointSlh(run.objects[0], built.policy);
    assert.ok(reading.ok);
    assert.equal(reading.slhCoseHex, run.objects[0]!.slhCoseHex);
    assert.equal(typeof reading.pairDigest, "string");
    assert.deepEqual(reading.bind(), { ok: false, code: "pq-suite-mismatch", detail: "slh-pair-digest" });
    // Another checkpoint's octets: its payload differs, which S5 names first.
    assert.deepEqual(reading.bind(hexToBytes(run.chain[1]!.checkpoint.coseHex)), {
      ok: false,
      code: "pq-suite-mismatch",
      detail: "slh-payload",
    });
    assert.deepEqual(reading.bind(hexToBytes(run.chain[0]!.checkpoint.coseHex)), { ok: true });
    assert.deepEqual(reading.verify(), { ok: true });
    assert.deepEqual(readCheckpointSlh(null, built.policy), { ok: false, code: "pq-suite-mismatch", detail: "slh-members" });
  });
});

for (const entry of ENTRIES) {
  describe(`${entry.name}: the SLH-DSA decision for one input`, () => {
    const ids = inputIds(entry);

    it("not required: a failing object is named by its index, its checkpoint stays, and the report is ok: false and conditional; a valid object changes nothing", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const base = runEntry(entry, inputOf(entry, undefined), one.plain);
      assert.equal(base.ok, true);
      assert.deepEqual(runEntry(entry, inputOf(entry, [one.object], one.anchorObject), one.optional), base);
      for (const [object, row] of [
        [badSignature(one.object), refusedObject(ids.object(0), "slh-verify", "pq-signature-bad")],
        [one.unpinned, refusedObject(ids.object(0), "slh-kid", "issuer-key-mismatch")],
        [one.anchorObject, refusedObject(ids.object(0), "slh-pair-digest")],
      ] as const) {
        const report = runEntry(entry, inputOf(entry, [object]), one.optional) as WindowsReport;
        assert.deepEqual(objectRows(report), [row], row[2]);
        assert.equal(report.ok, false, row[2]);
        assert.equal(report.guarantee, "conditional", row[2]);
        assert.deepEqual(otherFindings(report, [ids.object(0)]), base.findings, row[2]);
      }
    });

    it("required: a checkpoint without an accepted object is slh-absent and is not handed to the classic audit, as a checkpoint without its PQ half; with its object it is accepted", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const base = runEntry(entry, inputOf(entry, undefined), one.plain);
      assert.deepEqual(runEntry(entry, inputOf(entry, [one.object], one.anchorObject), one.required), base);
      const stripped = runEntry(entry, inputOf(entry, undefined, undefined, [fx().evidence.checkpoint.checkpoint]), one.plain);
      for (const list of [undefined, [badSignature(one.object)]]) {
        const report = runEntry(entry, inputOf(entry, list, one.anchorObject), one.required);
        const expected = list === undefined ? [absent(ids.checkpoint)] : [refusedObject(ids.object(0), "slh-verify", "pq-signature-bad"), absent(ids.checkpoint)];
        assert.deepEqual(
          rows(report).filter((row) => SLH_IDS.test(row[1]) || row[2] === "slh-absent"),
          expected,
        );
        assert.deepEqual(otherFindings(report, [ids.checkpoint, ids.object(0)]), otherFindings(stripped, [ids.checkpoint]));
      }
    });

    it("required: the anchor without an accepted object is slh-absent on anchor and is not used, as an anchor without its PQ half; a failing anchor object is named anchorCheckpointSlh", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const input = (anchorObject?: unknown): Rec => inputOf(entry, [one.object], anchorObject);
      const stripped = input();
      stripped.anchorCheckpoint = fx().evidence.anchor.checkpoint;
      const strippedReport = runEntry(entry, stripped, one.plain);
      for (const anchorObject of [undefined, badSignature(one.anchorObject)]) {
        const report = runEntry(entry, input(anchorObject), one.required);
        const expected = anchorObject === undefined ? [absent("anchor")] : [refusedObject("anchorCheckpointSlh", "slh-verify", "pq-signature-bad"), absent("anchor")];
        assert.deepEqual(
          rows(report).filter((row) => row[1] === "anchor" || row[1] === "anchorCheckpointSlh"),
          expected,
        );
        assert.deepEqual(otherFindings(report, ["anchor", "anchorCheckpointSlh"]), otherFindings(strippedReport, ["anchor"]));
      }
      // Not required, the failing anchor object is reported and the anchor stays.
      const optional = runEntry(entry, input(badSignature(one.anchorObject)), one.optional);
      assert.deepEqual(objectRows(optional), [refusedObject("anchorCheckpointSlh", "slh-verify", "pq-signature-bad")]);
      assert.deepEqual(otherFindings(optional, ["anchorCheckpointSlh"]), runEntry(entry, inputOf(entry, undefined), one.plain).findings);
    });

    it("refuses an element or an anchor object that is not an object by its name at S1, without reading the rest", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const report = runEntry(entry, inputOf(entry, [null, 7, "x", one.object], null), one.optional);
      assert.deepEqual(objectRows(report), [
        refusedObject(ids.object(0), "slh-members"),
        refusedObject(ids.object(1), "slh-members"),
        refusedObject(ids.object(2), "slh-members"),
        refusedObject("anchorCheckpointSlh", "slh-members"),
      ].sort((a, b) => (entry.name === "auditWindowsHybrid" ? Number(a[1] !== "anchorCheckpointSlh") - Number(b[1] !== "anchorCheckpointSlh") : 0)));
    });

    it("two different objects for one checkpoint are each slh-duplicate and neither is verified; the same object twice is one object, verified once", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const duplicate = counted(() => runEntry(entry, inputOf(entry, [one.object, one.other]), one.optional));
      assert.deepEqual(objectRows(duplicate.value), [
        refusedObject(ids.object(0), "slh-duplicate"),
        refusedObject(ids.object(1), "slh-duplicate"),
      ]);
      assert.equal(duplicate.verifies, 0);
      const repeated = counted(() => runEntry(entry, inputOf(entry, [one.object, { ...one.object }]), one.optional));
      assert.deepEqual(repeated.value, runEntry(entry, inputOf(entry, undefined), one.plain));
      assert.equal(repeated.verifies, 1);
    });

    it("the same failing object twice is one object, verified once, and each index where it appears has its finding", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const bad = badSignature(one.object);
      const repeated = counted(() => runEntry(entry, inputOf(entry, [bad, { ...bad }]), one.optional));
      assert.deepEqual(objectRows(repeated.value), [
        refusedObject(ids.object(0), "slh-verify", "pq-signature-bad"),
        refusedObject(ids.object(1), "slh-verify", "pq-signature-bad"),
      ]);
      assert.equal(repeated.verifies, 1);
    });

    it("reversing the list gives the same verdict for each object", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const list = [one.anchorObject, one.object, badSignature(one.object), { slh: 2, slhCoseHex: "00" }, one.object];
      const forward = objectRows(runEntry(entry, inputOf(entry, list), one.optional));
      const backward = objectRows(runEntry(entry, inputOf(entry, [...list].reverse()), one.optional));
      const byObject = (found: Row[], index: (j: number) => number): Array<[number, string, string]> =>
        found.map(([code, id, detail]) => [index(Number(/\d+/.exec(id)![0])), code, detail] as [number, string, string]).sort((a, b) => a[0] - b[0]);
      assert.deepEqual(byObject(backward, (j) => list.length - 1 - j), byObject(forward, (j) => j));
      assert.deepEqual(forward, [
        refusedObject(ids.object(0), "slh-pair-digest"),
        refusedObject(ids.object(1), "slh-duplicate"),
        refusedObject(ids.object(2), "slh-duplicate"),
        refusedObject(ids.object(3), "slh-version"),
        refusedObject(ids.object(4), "slh-duplicate"),
      ]);
    });

    it("builds its index from the classic octets the PQ half verified: a coseHex changed afterwards does not change which checkpoint an object names", () => {
      if (!requirePositiveRuntime()) return;
      const { one } = f();
      const input = inputOf(entry, [one.object, one.anchorObject]);
      const inner = firstInner(entry, input);
      const verifiedHex = inner.coseHex as string;
      const anchorHex = fx().evidence.anchor.checkpoint.coseHex;
      // The audit's own bookkeeping after the PQ half accepted the checkpoint
      // is the only place a test can run code between the two; it changes
      // the presented coseHex there, once.
      const set = Map.prototype.set;
      let swapped = 0;
      Map.prototype.set = function (this: Map<unknown, unknown>, key: unknown, value: unknown) {
        if (swapped === 0 && Array.isArray(value) && value.length === 1 && value[0] === verifiedHex) {
          swapped += 1;
          inner.coseHex = anchorHex;
        }
        return set.call(this, key, value) as Map<unknown, unknown>;
      };
      let report: Report;
      try {
        report = runEntry(entry, input, one.optional);
      } finally {
        Map.prototype.set = set;
      }
      assert.equal(swapped, 1);
      assert.deepEqual(objectRows(report), [refusedObject(ids.object(1), "slh-pair-digest")]);
    });
  });
}

describe("auditWindowsHybrid: the SLH-DSA decision over three windows", () => {
  /** Three chained windows; window k presents `lists[k]` as its `checkpointSlh` and `checkpoints[k]` as its checkpoints. */
  function windows(lists: Array<unknown[] | undefined>, checkpoints?: unknown[][], extra: Rec = {}): Rec {
    const { run } = f();
    return {
      windows: run.chain.map((c, k) => ({
        receipts: [],
        checkpoints: checkpoints?.[k] ?? [c],
        ...(lists[k] !== undefined ? { checkpointSlh: lists[k] } : {}),
      })),
      ...extra,
    };
  }
  const runWindows = (input: Rec, policy: Rec): WindowsReport => auditWindowsHybrid(input as never, policy as never, {}) as unknown as WindowsReport;
  const slhRows = (report: Report): WindowRow[] =>
    windowRows(report).filter((row) => SLH_IDS.test(row[1]) || row[2] === "slh-absent");

  it("not required: window 1's failing object is one finding checkpointSlh[0] in window 1, and its checkpoint stays: window 2 anchors on it", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const valid = runWindows(windows(run.objects.map((o) => [o])), run.optional);
    assert.deepEqual(valid, runWindows(windows([]), run.plain));
    const failing = runWindows(windows([[run.objects[0]], [badSignature(run.objects[1]!)], [run.objects[2]]]), run.optional);
    assert.deepEqual(slhRows(failing), [["pq-signature-bad", "checkpointSlh[0]", "slh-verify", 1]]);
    assert.equal(failing.ok, false);
    assert.equal(failing.guarantee, "conditional");
    assert.deepEqual(failing.windows[2], valid.windows[2]);
    assert.deepEqual(failing.windows[0], valid.windows[0]);
  });

  it("required: window 1's failing object also gives slh-absent on checkpoints[0] in window 1, and window 2 does not anchor on that checkpoint", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const valid = runWindows(windows(run.objects.map((o) => [o])), run.required);
    const failing = runWindows(windows([[run.objects[0]], [badSignature(run.objects[1]!)], [run.objects[2]]]), run.required);
    assert.deepEqual(slhRows(failing), [
      ["pq-signature-bad", "checkpointSlh[0]", "slh-verify", 1],
      ["pq-signature-missing", "checkpoints[0]", "slh-absent", 1],
    ]);
    // Window 2 is as if window 1's checkpoint had no PQ half, not as if it were accepted.
    const stripped = runWindows(
      windows([[run.objects[0]], [], [run.objects[2]]], [[run.chain[0]], [run.chain[1]!.checkpoint], [run.chain[2]]]),
      run.required,
    );
    assert.deepEqual(failing.windows[2], stripped.windows[2]);
    assert.notDeepEqual(failing.windows[2], valid.windows[2]);
  });

  it("matches each object against its own window's checkpoints only: window 0's object presented in window 1 is slh-pair-digest", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const report = runWindows(windows([[run.objects[0]], [run.objects[0]], [run.objects[2]]]), run.optional);
    assert.deepEqual(slhRows(report), [["pq-suite-mismatch", "checkpointSlh[0]", "slh-pair-digest", 1]]);
  });

  it("verifies each object once per run: the same checkpoint and object in two windows are verified once", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const twice = counted(() =>
      runWindows(windows([[run.objects[0]], [run.objects[0], run.objects[1]], [run.objects[2]]], [[run.chain[0]], [run.chain[0], run.chain[1]], [run.chain[2]]]), run.optional),
    );
    assert.deepEqual(slhRows(twice.value), []);
    assert.equal(twice.verifies, 3);
  });

  it("the anchor's object is judged against the anchor alone, and its findings follow the anchor's own", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const input = windows([[run.objects[0]], [run.objects[1]], [run.objects[2]]], [[], [run.chain[1]], [run.chain[2]]], {
      anchorCheckpoint: run.chain[0],
      anchorCheckpointSlh: run.objects[1],
    });
    const report = runWindows(input, run.required);
    assert.deepEqual(slhRows(report), [
      ["pq-suite-mismatch", "anchorCheckpointSlh", "slh-pair-digest", undefined],
      ["pq-signature-missing", "anchor", "slh-absent", undefined],
      ["pq-suite-mismatch", "checkpointSlh[0]", "slh-pair-digest", 0],
    ]);
    const accepted = runWindows({ ...input, anchorCheckpointSlh: run.objects[0] }, run.required);
    assert.deepEqual(slhRows(accepted), [["pq-suite-mismatch", "checkpointSlh[0]", "slh-pair-digest", 0]]);
  });

  it("required: an inclusion body is used only when its checkpoint was accepted with its object, else slh-absent on inclusionReceipts[i].checkpoint", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const inclusionReceipts = [run.wrapperInclusion, run.classicInclusion];
    const lists = (first: unknown[] | undefined) => [first, [run.objects[1]], [run.objects[2]]];
    const withObject = runWindows(windows(lists([run.objects[0]]), undefined, { inclusionReceipts }), run.required);
    assert.deepEqual(slhRows(withObject), []);
    assert.deepEqual(withObject, runWindows(windows([], undefined, { inclusionReceipts }), run.plain));
    const without = runWindows(windows(lists(undefined), undefined, { inclusionReceipts }), run.required);
    assert.deepEqual(slhRows(without), [
      ["pq-signature-missing", "inclusionReceipts[0].checkpoint", "slh-absent", undefined],
      ["pq-signature-missing", "inclusionReceipts[1].checkpoint", "slh-absent", undefined],
      ["pq-signature-missing", "checkpoints[0]", "slh-absent", 0],
    ]);
    // auditHybrid applies the same rule to its inclusion bodies.
    const single = (list?: unknown[]): Rec => ({
      receipts: [],
      checkpoints: [run.chain[0]],
      ...(list !== undefined ? { checkpointSlh: list } : {}),
      inclusionReceipts,
    });
    assert.deepEqual(rows(auditHybrid(single([run.objects[0]]) as never, run.required as never, {}) as unknown as Report).filter((r) => r[2] === "slh-absent"), []);
    assert.deepEqual(
      rows(auditHybrid(single() as never, run.required as never, {}) as unknown as Report).filter((r) => r[2] === "slh-absent"),
      [absent("checkpoints[0]"), absent("inclusionReceipts[0].checkpoint"), absent("inclusionReceipts[1].checkpoint")],
    );
  });

  it("a checkpoint the classic walk refuses is not accepted by its valid object: the classic refusal stays and the next window does not anchor on it; without its object it is slh-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { run } = f();
    const two = (first: unknown[], list?: unknown[]): Rec => ({
      windows: [
        { receipts: [], checkpoints: first, ...(list !== undefined ? { checkpointSlh: list } : {}) },
        { receipts: [], checkpoints: [run.afterTampered] },
      ],
    });
    const refused = runWindows(two([run.tampered], [run.tamperedObject]), run.optional);
    assert.deepEqual(slhRows(refused), []);
    const classicOnly = runWindows(two([run.tampered]), run.plain);
    assert.deepEqual(refused, classicOnly);
    assert.equal(refused.ok, false);
    assert.deepEqual(refused.windows[1], runWindows(two([]), run.optional).windows[1]);
    const required = runWindows(two([run.tampered]), run.required);
    assert.deepEqual(slhRows(required), [
      ["pq-signature-missing", "checkpoints[0]", "slh-absent", 0],
      ["pq-signature-missing", "checkpoints[0]", "slh-absent", 1],
    ]);
  });
});
