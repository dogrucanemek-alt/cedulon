/**
 * One range built twice: once under the SHA-256 profile for `auditHybrid`,
 * once under the SHA-512 profile for `auditHybridSha512`. The same keys, times,
 * nonces and refs go into both, so the two reports may differ only in the hash
 * values they name. `normalized` replaces those with labels.
 *
 * Two differences are expected and are taken out by name:
 * - the SHA-256 decision walk has no start value, so the first record after an
 *   anchor is `receipt-chain-break` at 0 there (`withoutStartBreak`);
 * - the SHA-512 run reads the totals from the signed bytes, so a detail lists
 *   them in the order of the encoding.
 */
import { buildCheckpointClaims, checkpointHash, signHybridCheckpoint, totalsFromDecisionRecords } from "@cedulon/checkpoint";
import { decisionRecordHash, signHybridDecisionRecord } from "@cedulon/core";
import { generateEffectExtractKeys, signEffectExtract } from "@cedulon/effect-extract";
import { DECISION_PROFILE } from "../../packages/audit/src/profiles/decision.ts";
import { sha256Hex, sha512Fixture, sha512Hex, type Rec } from "./hybrid-audit-sha512.ts";

export const T0 = 1_700_000_000_000;
export const HOUR = 3_600_000;

type Fixture = Awaited<ReturnType<typeof sha512Fixture>>;
// Test evidence is read by both runs as unknown input.
type Any = any;

export type World = {
  readonly name: "sha256" | "sha512";
  hash(label: string): string;
  record(nonce: string, over?: Rec, prev?: Any): Any;
  recordHash(record: Any): string;
  checkpointHash(checkpoint: Any): string;
  checkpoint(epoch: number, records: Any[], startMs: number, endMs: number, prev: Any, over?: Rec): Any;
  extract(rows: Rec[], over?: Rec, keys?: Any): Any;
  row(record: Any, over?: Rec): Rec;
  readonly trust: Rec;
  readonly keys: Any;
  readonly otherKeys: Any;
  readonly otherPem: string;
  label(value: string, name: string): string;
  normalized(report: unknown): unknown;
};

const extractKeys = generateEffectExtractKeys();
const otherExtractKeys = generateEffectExtractKeys();

export async function world(name: "sha256" | "sha512", f: Fixture): Promise<World> {
  const wide = name === "sha512";
  const core512 = (await import("@cedulon/core/decision-record-sha512")) as Any;
  const checkpoint512 = (await import("@cedulon/checkpoint/checkpoint-sha512")) as Any;
  const effect512 = (await import("@cedulon/effect-extract/effect-sha512")) as Any;
  const labels = new Map<string, string>();
  const label = (value: string, as: string): string => {
    labels.set(value, `<${as}>`);
    return value;
  };
  const w: World = {
    name,
    hash: (text) => label(wide ? sha512Hex(text) : sha256Hex(text), `hash ${text}`),
    record(nonce, over = {}, prev = null) {
      const claims = {
        decider: "decider-1",
        subject: "subject-1",
        requestHash: w.hash("request"),
        policyHash: w.hash("policy"),
        inputsHash: null,
        decision: "allow",
        reasonCode: "ok",
        ref: `ref-${nonce}`,
        effectHash: w.hash(`effect ${nonce}`),
        timestampMs: T0 + HOUR / 2,
        nonce: nonce.padEnd(16, "-"),
        prevRecordHash: prev === null ? null : typeof prev === "string" ? prev : w.recordHash(prev),
        effectClass: "payment",
        ...over,
      } as Any;
      const record = wide
        ? core512.signHybridDecisionRecordSha512(claims, f.receipt.ed, f.receipt.pq)
        : signHybridDecisionRecord(claims, f.receipt.ed, f.receipt.pq);
      label(w.recordHash(record), `record ${nonce}`);
      return record;
    },
    recordHash: (record) => (wide ? core512.decisionRecordHashSha512(record.receipt) : decisionRecordHash(record.receipt)),
    checkpointHash: (checkpoint) =>
      wide ? checkpoint512.checkpointHashSha512(checkpoint.checkpoint) : checkpointHash(checkpoint.checkpoint),
    checkpoint(epoch, records, startMs, endMs, prev, over = {}) {
      const built = buildCheckpointClaims(
        epoch,
        records.map((item) => item.receipt),
        startMs,
        endMs,
        prev === null ? null : typeof prev === "string" ? prev : w.checkpointHash(prev),
        totalsFromDecisionRecords as Any,
        (record: Any) => w.recordHash({ receipt: record }),
      );
      const claims = { ...built, ...over } as Any;
      const checkpoint = wide
        ? checkpoint512.signHybridCheckpointSha512(claims, f.checkpoint.ed, f.checkpoint.pq)
        : signHybridCheckpoint(claims, f.checkpoint.ed, f.checkpoint.pq);
      label(w.checkpointHash(checkpoint), `checkpoint ${epoch} ${Object.keys(over).join(" ")}`);
      return checkpoint;
    },
    extract(rows, over = {}, keys = extractKeys) {
      const body = { deciderId: "decider-1", channelId: "pay", windowStartMs: T0, windowEndMs: T0 + HOUR, effects: rows, ...over } as Any;
      return wide
        ? effect512.signEffectExtractSha512(body, keys.privateKeyPem, keys.publicKeyPem)
        : signEffectExtract(body, keys.privateKeyPem, keys.publicKeyPem);
    },
    row: (record, over = {}) => ({
      ref: record.receipt.claims.ref,
      effectHash: record.receipt.claims.effectHash,
      effectClass: record.receipt.claims.effectClass,
      timestampMs: record.receipt.claims.timestampMs + 1,
      ...over,
    }),
    trust: { publicKeyPem: extractKeys.publicKeyPem, accountId: "decider-1", railId: "pay", windowStartMs: T0, windowEndMs: T0 + HOUR },
    keys: extractKeys,
    otherKeys: otherExtractKeys,
    otherPem: f.otherReceipt.edPem,
    label,
    normalized(report) {
      let text = JSON.stringify(report);
      for (const [value, as] of labels) text = text.replaceAll(value, as);
      text = text
        .replaceAll("128-character lowercase hex SHA-512", "<hash form>")
        .replaceAll("64-character lowercase hex SHA-256", "<hash form>")
        .replace(/\{\\"deny\\":(\\"\d+\\"),\\"allow\\":(\\"\d+\\"),/g, '{\\"allow\\":$2,\\"deny\\":$1,');
      return JSON.parse(text);
    },
  };
  return w;
}

/** A range's input. `prevRecordHash` is a member of the SHA-512 run alone: `auditHybrid` takes the start from the anchor. */
export type Built = { input: Rec; prevRecordHash?: string | null };

const base = (receipts: Any[], checkpoints: Any[], more: Rec = {}): Rec => ({
  receipts,
  checkpoints,
  profile: DECISION_PROFILE,
  ...more,
});

/** One window, two records, one row for each. */
function oneWindow(w: World, more: { over?: Rec; count?: Rec } = {}) {
  const a = w.record("a");
  const b = w.record("b", { timestampMs: T0 + HOUR / 2 + 1_000, ...more.over }, a);
  const cp = w.checkpoint(1, [a, b], T0, T0 + HOUR, null, more.count);
  return { a, b, cp, rows: [w.row(a), w.row(b)] };
}

/** A window before, presented as the anchor, and the window after it. */
function afterAnchor(w: World, anchorOver: Rec = {}, more: { epoch?: number; startMs?: number; endMs?: number; link?: string | null } = {}) {
  const before = w.record("before", { timestampMs: T0 - 5_000 });
  const anchor = w.checkpoint(more.epoch ?? 1, [before], more.startMs ?? T0 - HOUR, more.endMs ?? T0, null, anchorOver);
  const a = w.record("a", {}, before);
  const cp = w.checkpoint(2, [a], T0, T0 + HOUR, more.link === undefined ? anchor : more.link);
  return { before, anchor, a, cp, start: w.recordHash(before) };
}

const swapKey = (wrapped: Any, inner: "receipt" | "checkpoint", pem: string): Any => ({
  ...wrapped,
  [inner]: { ...wrapped[inner], publicKeyPem: pem },
});

export const SCENARIOS: ReadonlyArray<readonly [string, (w: World) => Built]> = [
  ["two records and two rows", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["no extract", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp]) };
  }],
  ["an extract without trust", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows) }) };
  }],
  ["the window after an anchor", (w) => {
    const r = afterAnchor(w);
    return { input: base([r.a], [r.cp], { anchorCheckpoint: r.anchor, extract: w.extract([w.row(r.a)]), trust: w.trust }), prevRecordHash: r.start };
  }],
  ["an anchor of another epoch", (w) => {
    const r = afterAnchor(w, {}, { epoch: 7 });
    return { input: base([r.a], [r.cp], { anchorCheckpoint: r.anchor, extract: w.extract([w.row(r.a)]), trust: w.trust }), prevRecordHash: r.start };
  }],
  ["an anchor that ends early", (w) => {
    const r = afterAnchor(w, {}, { endMs: T0 - 1 });
    return { input: base([r.a], [r.cp], { anchorCheckpoint: r.anchor, extract: w.extract([w.row(r.a)]), trust: w.trust }), prevRecordHash: r.start };
  }],
  ["a checkpoint that does not link to the anchor", (w) => {
    const r = afterAnchor(w, {}, { link: w.hash("another checkpoint") });
    return { input: base([r.a], [r.cp], { anchorCheckpoint: r.anchor, extract: w.extract([w.row(r.a)]), trust: w.trust }), prevRecordHash: r.start };
  }],
  ["a refused record before a sound one", (w) => {
    const r = oneWindow(w);
    return { input: base([{ ...r.a, pqCoseHex: "00" }, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["every record refused", (w) => {
    const r = oneWindow(w);
    return { input: base([{ ...r.a, pqCoseHex: "00" }, { ...r.b, pqCoseHex: "00" }], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["a refused checkpoint", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [{ ...r.cp, pqCoseHex: "00" }], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["a refused anchor", (w) => {
    const r = afterAnchor(w);
    const input = base([r.a], [r.cp], { anchorCheckpoint: { ...r.anchor, pqCoseHex: "00" }, extract: w.extract([w.row(r.a)]), trust: w.trust });
    return { input, prevRecordHash: null };
  }],
  ["another carried key on a record", (w) => {
    const r = oneWindow(w);
    return { input: base([swapKey(r.a, "receipt", w.otherPem), r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["another carried key on a checkpoint", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [swapKey(r.cp, "checkpoint", w.otherPem)], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["another carried key on the anchor", (w) => {
    const r = afterAnchor(w);
    const input = base([r.a], [r.cp], { anchorCheckpoint: swapKey(r.anchor, "checkpoint", w.otherPem), extract: w.extract([w.row(r.a)]), trust: w.trust });
    return { input, prevRecordHash: r.start };
  }],
  ["a record left out", (w) => {
    const r = oneWindow(w);
    return { input: base([r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["records in the other order", (w) => {
    const r = oneWindow(w);
    return { input: base([r.b, r.a], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["one record twice", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["one checkpoint twice", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp, r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["a wrong count", (w) => {
    const r = oneWindow(w, { count: { receiptCount: 3 } });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["wrong totals", (w) => {
    const r = oneWindow(w, { count: { totals: { allow: "9", deny: "0", defer: "0" } } });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["withheld totals", (w) => {
    const r = oneWindow(w, { count: { totals: null } });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["a wrong head", (w) => {
    const r = oneWindow(w, { count: { chainHeadHash: w.hash("another head") } });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["two checkpoints of one epoch", (w) => {
    const r = oneWindow(w);
    const other = w.checkpoint(1, [r.a, r.b], T0, T0 + HOUR, null, { receiptCount: 5 });
    return { input: base([r.a, r.b], [r.cp, other], { extract: w.extract(r.rows), trust: w.trust }) };
  }],
  ["a window skipped between two", (w) => {
    const a = w.record("a");
    const c = w.record("c", { timestampMs: T0 + 2.5 * HOUR }, a);
    const cp1 = w.checkpoint(1, [a], T0, T0 + HOUR, null);
    const cp3 = w.checkpoint(3, [c], T0 + 2 * HOUR, T0 + 3 * HOUR, cp1);
    const windowEndMs = T0 + 3 * HOUR;
    return { input: base([a, c], [cp1, cp3], { extract: w.extract([w.row(a), w.row(c)], { windowEndMs }), trust: { ...w.trust, windowEndMs } }) };
  }],
  ["times withheld in the second of two windows", (w) => {
    const a = w.record("a");
    const b = w.record("b", { timestampMs: T0 + 1.5 * HOUR }, a);
    const cp1 = w.checkpoint(1, [a], T0, T0 + HOUR, null, { timingAudience: "public" });
    const cp2 = w.checkpoint(2, [b], T0 + HOUR, T0 + 2 * HOUR, cp1, { timingAudience: "auditor" });
    const windowEndMs = T0 + 2 * HOUR;
    return {
      input: base([a, b], [cp1, cp2], { extract: w.extract([w.row(a), w.row(b)], { windowEndMs }), trust: { ...w.trust, windowEndMs }, verifierRole: "public" }),
    };
  }],
  ["retention, count and identifier rules", (w) => {
    const r = oneWindow(w, { count: { retentionUntilMs: T0 + HOUR + 1, countAudience: "auditor", identifierScope: "global" } });
    return {
      input: base([r.a, r.b], [r.cp], {
        extract: w.extract(r.rows), trust: w.trust, disputePeriodMs: 10 * HOUR, verifierRole: "public",
        requireRetention: true, requireCountAudience: true, requireIdentifierScope: true,
      }),
    };
  }],
  ["retention unstated and required", (w) => {
    const r = oneWindow(w);
    return {
      input: base([r.a, r.b], [r.cp], {
        extract: w.extract(r.rows), trust: w.trust, requireRetention: true, requireCountAudience: true, requireIdentifierScope: true,
      }),
    };
  }],
  ["a changed extract body", (w) => {
    const r = oneWindow(w);
    const extract = w.extract(r.rows);
    return { input: base([r.a, r.b], [r.cp], { extract: { ...extract, body: { ...extract.body, deciderId: "decider-2" } }, trust: w.trust }) };
  }],
  ["a changed extract body without trust", (w) => {
    const r = oneWindow(w);
    const extract = w.extract(r.rows);
    return { input: base([r.a, r.b], [r.cp], { extract: { ...extract, body: { ...extract.body, deciderId: "decider-2" } } }) };
  }],
  ["an extract body with no encoding", (w) => {
    const r = oneWindow(w);
    const extract = w.extract(r.rows);
    return { input: base([r.a, r.b], [r.cp], { extract: { ...extract, body: { ...extract.body, windowEndMs: Number.POSITIVE_INFINITY } }, trust: w.trust }) };
  }],
  ["an extract signed by another key", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows, {}, w.otherKeys), trust: w.trust }) };
  }],
  ["an extract of another decider", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows, { deciderId: "decider-2" }), trust: w.trust }) };
  }],
  ["a row of another hash", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract([r.rows[0]!, { ...r.rows[1]!, effectHash: w.hash("another effect") }]), trust: w.trust }) };
  }],
  ["a row of another class", (w) => {
    const r = oneWindow(w);
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract([r.rows[0]!, { ...r.rows[1]!, effectClass: "message" }]), trust: w.trust }) };
  }],
  ["one row twice, one unknown, one missing", (w) => {
    const r = oneWindow(w);
    const rows = [r.rows[0]!, r.rows[0]!, { ref: "ref-unknown", effectHash: w.hash("unknown"), effectClass: "payment", timestampMs: T0 + HOUR / 2 + 9_000 }];
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(rows), trust: w.trust }) };
  }],
  ["a deny with a row, a defer without", (w) => {
    const a = w.record("a", { decision: "deny", effectHash: null, reasonCode: "no" });
    const b = w.record("b", { decision: "defer", effectHash: null, reasonCode: "later", timestampMs: T0 + HOUR / 2 + 1_000 }, a);
    const cp = w.checkpoint(1, [a, b], T0, T0 + HOUR, null);
    const row = { ref: "ref-a", effectHash: w.hash("effect a"), effectClass: "payment", timestampMs: T0 + HOUR / 2 + 500 };
    return { input: base([a, b], [cp], { extract: w.extract([row]), trust: w.trust }) };
  }],
  ["a row that falls in the next extract", (w) => {
    const a = w.record("a", { timestampMs: T0 + HOUR - 10 });
    const cp = w.checkpoint(1, [a], T0, T0 + HOUR, null);
    const next = w.extract([w.row(a, { timestampMs: T0 + HOUR + 5 })], { windowStartMs: T0 + HOUR, windowEndMs: T0 + 2 * HOUR });
    return { input: base([a], [cp], { extract: w.extract([]), nextExtract: next, trust: w.trust }) };
  }],
  ["a next extract of another channel", (w) => {
    const a = w.record("a", { timestampMs: T0 + HOUR - 10 });
    const cp = w.checkpoint(1, [a], T0, T0 + HOUR, null);
    const next = w.extract([w.row(a, { timestampMs: T0 + HOUR + 5 })], { channelId: "mail", windowStartMs: T0 + HOUR, windowEndMs: T0 + 2 * HOUR });
    return { input: base([a], [cp], { extract: w.extract([]), nextExtract: next, trust: w.trust }) };
  }],
  ["a previous extract of another channel", (w) => {
    const r = oneWindow(w);
    const row = { ref: "ref-early", effectHash: w.hash("early"), effectClass: "payment", timestampMs: T0 - 5 };
    const previous = w.extract([row], { channelId: "mail", windowStartMs: T0 - HOUR, windowEndMs: T0 });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), previousExtract: previous, trust: w.trust }) };
  }],
  ["a row that the previous extract already held", (w) => {
    const r = oneWindow(w);
    const previous = w.extract([{ ...r.rows[0]!, timestampMs: T0 - 5 }], { windowStartMs: T0 - HOUR, windowEndMs: T0 });
    return { input: base([r.a, r.b], [r.cp], { extract: w.extract(r.rows), previousExtract: previous, trust: w.trust }) };
  }],
];

/** The SHA-256 report of a range after an anchor, without the break its walk reports for want of a start. */
export function withoutStartBreak(report: Any): Any {
  const { ok: _ok, summary: _summary, ...rest } = report;
  const at = report.findings.findIndex(
    (item: Any) => item.code === "receipt-chain-break" && item.detail === "decision record chain broken-link at 0",
  );
  return { ...rest, findings: report.findings.filter((_: unknown, i: number) => i !== at), dropped: at >= 0 };
}

export async function parityReports(
  build: (w: World) => Built,
  f: Fixture,
  auditHybrid: (input: Any, policy: Any, records: Any) => unknown,
  auditHybridSha512: (input: Any, policy: Any, records: Any) => unknown,
): Promise<{ sha256: Any; sha512: Any; started: boolean }> {
  const w256 = await world("sha256", f);
  const w512 = await world("sha512", f);
  const b256 = build(w256);
  const b512 = build(w512);
  const start = b512.prevRecordHash === undefined ? {} : { prevRecordHash: b512.prevRecordHash };
  return {
    started: typeof b512.prevRecordHash === "string",
    sha256: w256.normalized(auditHybrid(b256.input, f.config, {})),
    sha512: w512.normalized(auditHybridSha512({ ...b512.input, ...start }, f.config, { identity: "sha512" })),
  };
}
