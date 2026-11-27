#!/usr/bin/env node
/**
 * One source for the draft tables that name ok, the guarantee, and the
 * finding codes. The cases are the unsigned-member matrix (c5-c7) plus the
 * claim values and the checkpoint diagnostic cells the c7 readings measured.
 * Rows are joined only where those results are identical, and only across
 * members that were measured for the same values.
 *
 * The text between the markers in the two drafts must equal these tables.
 */

import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

import { audit, type AuditInput, type AuditReport, type Finding } from "@cedulon/audit";
import {
  CHECKPOINT_CLAIM,
  MemoryTransparencyService,
  buildCheckpointClaims,
  checkpointHash,
  signCheckpoint,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";
import {
  CTY_CHECKPOINT,
  asMap,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  hexToBytes,
  signCoseSign1,
} from "@cedulon/cose";
import { generateManifestKeys, manifestHash, signManifest } from "@cedulon/manifest";
import { counterSign, generateReceiptKeys, receiptHash, signReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";

import { TEST_HASH } from "../tests/hash-fixtures.ts";

export const MARKERS = {
  unsigned: ["<!-- cedulon:generated-unsigned-surfaces -->", "<!-- /cedulon:generated-unsigned-surfaces -->"],
  claims: ["<!-- cedulon:generated-claims-rows -->", "<!-- /cedulon:generated-claims-rows -->"],
  diagnostic: ["<!-- cedulon:generated-diagnostic-cells -->", "<!-- /cedulon:generated-diagnostic-cells -->"],
} as const;

/** Interior of a marker pair, LF, without the blank lines that frame it. */
export function betweenMarkers(text: string, start: string, end: string): string {
  const normalized = text.replace(/\r\n/g, "\n");
  const i = normalized.indexOf(start);
  const j = normalized.indexOf(end, i + start.length);
  if (i < 0 || j < 0) {
    throw new Error(`markers not found: ${start}`);
  }
  let body = normalized.slice(i + start.length, j);
  body = body.replace(/^\n+/, "").replace(/\n+$/, "");
  return body;
}

const H = 3_600_000;
const S0 = 1_700_000_000_000;
const PINS = ["usable", "none", "unreadable"] as const;
type PinState = (typeof PINS)[number];
type PinKind = "issuer" | "publisher" | "payee" | "rail" | "witness";
type Slot = "receipts" | "checkpoints" | "anchor" | "manifest" | "extract" | "witness" | "witness-body";
const SHAPES = ["absent", "null", "number", "empty", "garbage"] as const;
type Shape = (typeof SHAPES)[number];

type Cell = {
  object: string;
  member: string;
  pin: string;
  value: string;
  ok: boolean;
  guarantee: string;
  findings: string;
  warnings: string;
};

function named(report: AuditReport): { ok: boolean; guarantee: string; findings: string; warnings: string } {
  return {
    ok: report.ok,
    guarantee: report.guarantee,
    findings: formatList(report.findings),
    warnings: formatList(report.warnings),
  };
}

function showId(id: string | undefined): id is string {
  return (
    id === "anchor" ||
    id === "manifest" ||
    (typeof id === "string" && (id.startsWith("epoch-") || id.startsWith("checkpoint-chain-")))
  );
}

/** One entry per code. Shown ids are anchor, manifest, or epoch. A finding with no such id stays as the bare code. */
function formatList(items: Finding[]): string {
  const shown = new Map<string, Set<string>>();
  const hidden = new Set<string>();
  for (const item of items) {
    if (showId(item.id)) {
      let set = shown.get(item.code);
      if (!set) {
        set = new Set();
        shown.set(item.code, set);
      }
      set.add(item.id);
    } else hidden.add(item.code);
  }
  const codes = new Set<string>([...shown.keys(), ...hidden]);
  const parts: string[] = [];
  for (const code of [...codes].sort()) {
    if (hidden.has(code)) parts.push(`\`${code}\``);
    const ids = [...(shown.get(code) ?? [])].sort();
    if (ids.length > 0) parts.push(`\`${code}\` (${ids.join(", ")})`);
  }
  return parts.length === 0 ? "-" : parts.join(", ");
}

function run(input: AuditInput): { ok: boolean; guarantee: string; findings: string; warnings: string } {
  return named(audit(input));
}

function omitKey(object: Record<string, unknown>, key: string): Record<string, unknown> {
  const copy = { ...object };
  delete copy[key];
  return copy;
}

function applyShape(
  object: Record<string, unknown>,
  key: string,
  shape: Shape | "differs",
  differs: unknown,
): Record<string, unknown> {
  if (shape === "differs") return { ...object, [key]: differs };
  if (shape === "absent") return omitKey(object, key);
  if (shape === "null") return { ...object, [key]: null };
  if (shape === "number") return { ...object, [key]: 5 };
  if (shape === "empty") return { ...object, [key]: "" };
  return { ...object, [key]: "garbage" };
}

function pinKind(slot: Slot, key: string): PinKind {
  if (slot === "manifest") return "publisher";
  if (slot === "extract") return "rail";
  if (slot === "witness" || slot === "witness-body") return "witness";
  if (key === "payeePublicKeyPem") return "payee";
  return "issuer";
}

function applyPin(input: AuditInput, kind: PinKind, state: PinState): AuditInput {
  if (state === "usable") return input;
  if (kind === "issuer") {
    if (state === "none") {
      const { issuerTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, issuerTrust: { publicKeyPem: "garbage" } };
  }
  if (kind === "publisher") {
    if (state === "none") {
      const { manifestTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, manifestTrust: { publicKeyPem: "garbage" } };
  }
  if (kind === "payee") {
    if (state === "none") {
      const { payeeTrust: _drop, ...rest } = input;
      return rest;
    }
    return { ...input, payeeTrust: { "payee-1": "garbage" } };
  }
  if (kind === "rail") {
    if (state === "none") return { ...input, trust: undefined };
    const trust = input.trust;
    if (!trust) return input;
    return { ...input, trust: { ...trust, publicKeyPem: "garbage" } };
  }
  if (state === "none") {
    const { witnessTrust: _drop, ...rest } = input;
    return rest;
  }
  return { ...input, witnessTrust: { publicKeyPem: "garbage" } };
}

function hostOf(input: AuditInput, slot: Slot): Record<string, unknown> {
  if (slot === "receipts") return input.receipts[0] as unknown as Record<string, unknown>;
  if (slot === "checkpoints") return input.checkpoints[0] as unknown as Record<string, unknown>;
  if (slot === "anchor") return input.anchorCheckpoint as unknown as Record<string, unknown>;
  if (slot === "manifest") return input.manifest as unknown as Record<string, unknown>;
  if (slot === "extract") return input.extract as unknown as Record<string, unknown>;
  if (slot === "witness") return input.inclusionReceipts![0] as unknown as Record<string, unknown>;
  return (input.inclusionReceipts![0] as unknown as { checkpoint: Record<string, unknown> }).checkpoint;
}

function place(input: AuditInput, slot: Slot, value: Record<string, unknown>): AuditInput {
  if (slot === "receipts") return { ...input, receipts: [value as never] };
  if (slot === "checkpoints") return { ...input, checkpoints: [value as never] };
  if (slot === "anchor") return { ...input, anchorCheckpoint: value as never };
  if (slot === "manifest") return { ...input, manifest: value as never };
  if (slot === "extract") return { ...input, extract: value as never };
  if (slot === "witness") return { ...input, inclusionReceipts: [value as never] };
  const rec = input.inclusionReceipts![0] as unknown as Record<string, unknown>;
  return { ...input, inclusionReceipts: [{ ...rec, checkpoint: value } as never] };
}

type Surface = {
  object: string;
  member: string;
  input: AuditInput;
  slot: Slot;
  key: string;
  differsLabel: string;
  differs: unknown;
  extras?: Array<{ label: string; edit: (host: Record<string, unknown>) => Record<string, unknown> }>;
};

function unsignedCells(): Cell[] {
  const issuer = generateReceiptKeys();
  const other = generateReceiptKeys();
  const rail = generateExtractKeys();
  const payee = generateReceiptKeys();
  const publisher = generateManifestKeys();

  function spend(nonce: string, ref: string, timestampMs: number, prev: string | null) {
    return signReceipt(
      {
        payer: "payer",
        payee: "payee-1",
        amount: "1",
        currency: "USD",
        policyHash: TEST_HASH,
        manifestHash: null,
        noManifest: true,
        x402PaymentRef: ref,
        timestampMs,
        nonce: nonce.padEnd(16, "-"),
        prevReceiptHash: prev,
        outcome: "settled",
      },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
  }

  function checkpointOf(
    epoch: number,
    receipts: ReturnType<typeof spend>[],
    start: number,
    end: number,
    prev: string | null,
  ) {
    return signCheckpoint(buildCheckpointClaims(epoch, receipts, start, end, prev), issuer.privateKeyPem, issuer.publicKeyPem);
  }

  function extractOf(start: number, end: number, ref: string, timestampMs: number) {
    return signRailExtract(
      {
        accountId: "acct",
        railId: "rail",
        windowStartMs: start,
        windowEndMs: end,
        settlements: [{ ref, amount: "1", currency: "USD", timestampMs }],
      },
      rail.privateKeyPem,
      rail.publicKeyPem,
    );
  }

  const trust = {
    publicKeyPem: rail.publicKeyPem,
    accountId: "acct",
    railId: "rail",
    windowStartMs: S0,
    windowEndMs: S0 + H,
  };
  const r1 = spend("n1", "ref-1", S0 + 600_000, null);
  const cp = checkpointOf(0, [r1], S0, S0 + H, null);
  const ex = extractOf(S0, S0 + H, "ref-1", S0 + 600_000);
  const base: AuditInput = {
    receipts: [r1],
    checkpoints: [cp],
    extract: ex,
    trust,
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
  };
  const r0 = spend("a0", "ref-0", S0 - H + 1_000, null);
  const cp0 = checkpointOf(0, [r0], S0 - H, S0, null);
  const rA = spend("a1", "ref-1", S0 + 600_000, receiptHash(r0));
  const cpFollow = signCheckpoint(
    buildCheckpointClaims(1, [rA], S0, S0 + H, checkpointHash(cp0)),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const anchored: AuditInput = {
    receipts: [rA],
    checkpoints: [cpFollow],
    extract: extractOf(S0, S0 + H, "ref-1", S0 + 600_000),
    trust,
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    anchorCheckpoint: cp0,
  };
  const cs = counterSign(r1, payee.privateKeyPem, payee.publicKeyPem);
  const countersigned: AuditInput = {
    receipts: [cs],
    checkpoints: [checkpointOf(0, [cs], S0, S0 + H, null)],
    extract: ex,
    trust,
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    payeeTrust: { "payee-1": payee.publicKeyPem },
  };
  const delivered = createHash("sha256").update("goods").digest("hex");
  const manifest = signManifest(
    {
      description: "d",
      amount: "1",
      currency: "USD",
      acceptanceCriteriaHash: delivered,
      cancelCondition: "none",
      expiresAtMs: S0 + 600_000,
    },
    publisher.privateKeyPem,
    publisher.publicKeyPem,
  );
  const rm = signReceipt(
    {
      payer: "payer",
      payee: "payee-1",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: manifestHash(manifest),
      noManifest: false,
      x402PaymentRef: "ref-1",
      timestampMs: S0 + 600_000,
      nonce: "n1".padEnd(16, "-"),
      prevReceiptHash: null,
      outcome: "settled",
    },
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const manifested: AuditInput = {
    receipts: [rm],
    checkpoints: [checkpointOf(0, [rm], S0, S0 + H, null)],
    extract: ex,
    trust,
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
    manifest,
    manifestTrust: { publicKeyPem: publisher.publicKeyPem },
  };
  const log = new MemoryTransparencyService(issuer);
  const inc = { ...log.register(cp.coseHex), checkpoint: cp };
  const witnessed: AuditInput = {
    ...base,
    inclusionReceipts: [inc],
    witnessTrust: { publicKeyPem: issuer.publicKeyPem },
  };

  const rows: Surface[] = [
    { object: "Spend Receipt", member: "publicKeyPem", input: base, slot: "receipts", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Spend Receipt", member: "signature", input: base, slot: "receipts", key: "signature", differsLabel: "other text", differs: "AAAA" },
    { object: "Epoch checkpoint", member: "publicKeyPem", input: base, slot: "checkpoints", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Epoch checkpoint", member: "claims", input: base, slot: "checkpoints", key: "claims", differsLabel: "receiptCount plus one", differs: { ...cp.claims, receiptCount: cp.claims.receiptCount + 1 } },
    { object: "Anchor", member: "publicKeyPem", input: anchored, slot: "anchor", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Anchor", member: "claims", input: anchored, slot: "anchor", key: "claims", differsLabel: "receiptCount plus one", differs: { ...cp0.claims, receiptCount: cp0.claims.receiptCount + 1 } },
    { object: "Countersignature", member: "payeePublicKeyPem", input: countersigned, slot: "receipts", key: "payeePublicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Trade Manifest", member: "publicKeyPem", input: manifested, slot: "manifest", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Trade Manifest", member: "body", input: manifested, slot: "manifest", key: "body", differsLabel: "amount 2", differs: { ...manifest.body, amount: "2" } },
    { object: "Trade Manifest", member: "signature", input: manifested, slot: "manifest", key: "signature", differsLabel: "other text", differs: "AAAA" },
    {
      object: "Trade Manifest",
      member: "coseHex",
      input: manifested,
      slot: "manifest",
      key: "coseHex",
      differsLabel: "other text",
      differs: "ab",
      extras: [
        {
          label: "signed by another key",
          edit: (host) => {
            const foreign = signManifest(manifest.body, other.privateKeyPem, publisher.publicKeyPem);
            return { ...host, coseHex: foreign.coseHex, signature: foreign.signature };
          },
        },
      ],
    },
    { object: "Rail Extract", member: "publicKeyPem", input: base, slot: "extract", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Rail Extract", member: "signature", input: base, slot: "extract", key: "signature", differsLabel: "other text", differs: "AAAA" },
    { object: "Witness receipt", member: "issuerPublicKeyPem", input: witnessed, slot: "witness", key: "issuerPublicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Witness receipt", member: "statementHash", input: witnessed, slot: "witness", key: "statementHash", differsLabel: "another hash", differs: "ab".repeat(32) },
    { object: "Witness receipt", member: "index", input: witnessed, slot: "witness", key: "index", differsLabel: "plus one", differs: inc.index + 1 },
    { object: "Witness receipt", member: "treeHead", input: witnessed, slot: "witness", key: "treeHead", differsLabel: "another hash", differs: "cd".repeat(32) },
    { object: "Witness receipt", member: "alg", input: witnessed, slot: "witness", key: "alg", differsLabel: "other text", differs: "other" },
    { object: "Witness receipt", member: "treeSize", input: witnessed, slot: "witness", key: "treeSize", differsLabel: "plus three", differs: (inc.treeSize ?? 1) + 3 },
    { object: "Witness receipt", member: "leafHash", input: witnessed, slot: "witness", key: "leafHash", differsLabel: "another hash", differs: "ef".repeat(32) },
    { object: "Witness body", member: "publicKeyPem", input: witnessed, slot: "witness-body", key: "publicKeyPem", differsLabel: "another key", differs: other.publicKeyPem },
    { object: "Witness body", member: "claims", input: witnessed, slot: "witness-body", key: "claims", differsLabel: "receiptCount plus one", differs: { ...cp.claims, receiptCount: cp.claims.receiptCount + 1 } },
  ];

  const cells: Cell[] = [];
  for (const row of rows) {
    const kind = pinKind(row.slot, row.key);
    for (const pin of PINS) {
      const pinned = applyPin(row.input, kind, pin);
      const host = hostOf(pinned, row.slot);
      for (const shape of ["differs" as const, ...SHAPES, "untouched" as const]) {
        const label = shape === "untouched" ? "untouched" : shape === "differs" ? row.differsLabel : shape;
        const next = shape === "untouched" ? host : applyShape(host, row.key, shape, row.differs);
        const got = run(place(pinned, row.slot, next));
        cells.push({
          object: row.object,
          member: row.member,
          pin: `${kind} ${pin}`,
          value: label,
          ...got,
        });
      }
      for (const extra of row.extras ?? []) {
        const got = run(place(pinned, row.slot, extra.edit(host)));
        cells.push({
          object: row.object,
          member: row.member,
          pin: `${kind} ${pin}`,
          value: extra.label,
          ...got,
        });
      }
    }
  }
  return cells;
}

function claimsCells(): Cell[] {
  const issuer = generateReceiptKeys();
  const rail = generateExtractKeys();
  const t = S0 + 600_000;
  const receipt = signReceipt(
    {
      payer: "payer",
      payee: "payee-1",
      amount: "1",
      currency: "USD",
      policyHash: TEST_HASH,
      manifestHash: null,
      noManifest: true,
      x402PaymentRef: "ref-1",
      timestampMs: t,
      nonce: "n1".padEnd(16, "-"),
      prevReceiptHash: null,
      outcome: "settled",
    },
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const cp = signCheckpoint(
    buildCheckpointClaims(0, [receipt], S0, S0 + H, null),
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
  const extract = signRailExtract(
    {
      accountId: "acct",
      railId: "rail",
      windowStartMs: S0,
      windowEndMs: S0 + H,
      settlements: [{ ref: "ref-1", amount: "1", currency: "USD", timestampMs: t }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
  const base: AuditInput = {
    receipts: [receipt],
    checkpoints: [cp],
    extract,
    trust: {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct",
      railId: "rail",
      windowStartMs: S0,
      windowEndMs: S0 + H,
    },
    issuerTrust: { publicKeyPem: issuer.publicKeyPem },
  };
  const claims = receipt.claims as unknown as Record<string, unknown>;
  const drop = (key: string) => (c: Record<string, unknown>) => omitKey(c, key);
  const field: Array<{ member: string; value: string; edit: (c: Record<string, unknown>) => Record<string, unknown> }> = [
    { member: "amount", value: "2", edit: (c) => ({ ...c, amount: "2" }) },
    { member: "amount", value: "number", edit: (c) => ({ ...c, amount: 1 }) },
    { member: "amount", value: "leading zero", edit: (c) => ({ ...c, amount: "01" }) },
    { member: "amount", value: "empty", edit: (c) => ({ ...c, amount: "" }) },
    { member: "amount", value: "null", edit: (c) => ({ ...c, amount: null }) },
    { member: "amount", value: "other text", edit: (c) => ({ ...c, amount: "x" }) },
    { member: "amount", value: "absent", edit: drop("amount") },
    { member: "currency", value: "EUR", edit: (c) => ({ ...c, currency: "EUR" }) },
    { member: "currency", value: "usd", edit: (c) => ({ ...c, currency: "usd" }) },
    { member: "currency", value: "null", edit: (c) => ({ ...c, currency: null }) },
    { member: "currency", value: "absent", edit: drop("currency") },
    { member: "payer", value: "other", edit: (c) => ({ ...c, payer: "other" }) },
    { member: "payer", value: "null", edit: (c) => ({ ...c, payer: null }) },
    { member: "payer", value: "absent", edit: drop("payer") },
    { member: "payee", value: "other", edit: (c) => ({ ...c, payee: "other" }) },
    { member: "payee", value: "absent", edit: drop("payee") },
    { member: "nonce", value: "other", edit: (c) => ({ ...c, nonce: "zz".padEnd(16, "-") }) },
    { member: "nonce", value: "short", edit: (c) => ({ ...c, nonce: "z" }) },
    { member: "nonce", value: "absent", edit: drop("nonce") },
    { member: "timestampMs", value: "inside the window", edit: (c) => ({ ...c, timestampMs: t + 1 }) },
    { member: "timestampMs", value: "string", edit: (c) => ({ ...c, timestampMs: String(t) }) },
    { member: "timestampMs", value: "null", edit: (c) => ({ ...c, timestampMs: null }) },
    { member: "timestampMs", value: "absent", edit: drop("timestampMs") },
    { member: "policyHash", value: "another hash", edit: (c) => ({ ...c, policyHash: "ab".repeat(32) }) },
    { member: "policyHash", value: "uppercase", edit: (c) => ({ ...c, policyHash: String(c.policyHash).toUpperCase() }) },
    { member: "policyHash", value: "abcd", edit: (c) => ({ ...c, policyHash: "abcd" }) },
    { member: "policyHash", value: "null", edit: (c) => ({ ...c, policyHash: null }) },
    { member: "policyHash", value: "absent", edit: drop("policyHash") },
    { member: "manifestHash", value: "hash and noManifest stays true", edit: (c) => ({ ...c, manifestHash: "cd".repeat(32) }) },
    { member: "manifestHash", value: "hash and noManifest false", edit: (c) => ({ ...c, manifestHash: "cd".repeat(32), noManifest: false }) },
    { member: "manifestHash", value: "other text", edit: (c) => ({ ...c, manifestHash: "x" }) },
    { member: "manifestHash", value: "absent", edit: drop("manifestHash") },
    { member: "noManifest", value: "false", edit: (c) => ({ ...c, noManifest: false }) },
    { member: "noManifest", value: "text", edit: (c) => ({ ...c, noManifest: "true" }) },
    { member: "noManifest", value: "absent", edit: drop("noManifest") },
    { member: "extra", value: "added", edit: (c) => ({ ...c, extra: 1 }) },
    { member: "x402PaymentRef", value: "other ref", edit: (c) => ({ ...c, x402PaymentRef: "ref-other" }) },
    { member: "x402PaymentRef", value: "null", edit: (c) => ({ ...c, x402PaymentRef: null }) },
    { member: "x402PaymentRef", value: "empty", edit: (c) => ({ ...c, x402PaymentRef: "" }) },
    { member: "x402PaymentRef", value: "number", edit: (c) => ({ ...c, x402PaymentRef: 5 }) },
    { member: "x402PaymentRef", value: "absent", edit: drop("x402PaymentRef") },
    { member: "outcome", value: "aborted", edit: (c) => ({ ...c, outcome: "aborted" }) },
    { member: "outcome", value: "other text", edit: (c) => ({ ...c, outcome: "weird" }) },
    { member: "outcome", value: "null", edit: (c) => ({ ...c, outcome: null }) },
    { member: "outcome", value: "absent", edit: drop("outcome") },
    { member: "prevReceiptHash", value: "another hash", edit: (c) => ({ ...c, prevReceiptHash: "ef".repeat(32) }) },
    { member: "prevReceiptHash", value: "other text", edit: (c) => ({ ...c, prevReceiptHash: "x" }) },
    { member: "prevReceiptHash", value: "uppercase", edit: (c) => ({ ...c, prevReceiptHash: "EF".repeat(32) }) },
    { member: "prevReceiptHash", value: "absent", edit: drop("prevReceiptHash") },
  ];
  const wholes: Array<{ value: string; claims: unknown | undefined }> = [
    { value: "absent", claims: undefined },
    { value: "null", claims: null },
    { value: "number", claims: 5 },
    { value: "empty", claims: "" },
    { value: "text", claims: "garbage" },
    { value: "true", claims: true },
    { value: "array", claims: [] },
    { value: "empty object", claims: {} },
  ];

  const cells: Cell[] = [];
  for (const pin of PINS) {
    const pinned = applyPin(base, "issuer", pin);
    const host = hostOf(pinned, "receipts");
    for (const item of field) {
      const next = { ...host, claims: item.edit({ ...claims }) };
      const got = run(place(pinned, "receipts", next));
      cells.push({ object: "Spend Receipt", member: item.member, pin: `issuer ${pin}`, value: item.value, ...got });
    }
    for (const item of wholes) {
      const next = item.claims === undefined ? omitKey(host, "claims") : { ...host, claims: item.claims };
      const got = run(place(pinned, "receipts", next));
      cells.push({ object: "Spend Receipt", member: "claims", pin: `issuer ${pin}`, value: item.value, ...got });
    }
  }
  return cells;
}

function flipSignature(coseHex: string): string {
  const msg = decodeCoseSign1(hexToBytes(coseHex));
  const signature = Uint8Array.from(msg.signature);
  signature[0] ^= 0xff;
  return Buffer.from(encodeCoseSign1({ ...msg, signature })).toString("hex");
}

function resignHash(cp: SignedCheckpoint, label: number, value: string, key: "chainHeadHash" | "prevCheckpointHash", privateKeyPem: string): SignedCheckpoint {
  const msg = decodeCoseSign1(hexToBytes(cp.coseHex));
  const dm = asMap(decodeCbor(msg.payload));
  const payload = encodeCbor(cborMap(dm.$map.map(([k, v]) => (k === label ? [label, value] : [k, v]))));
  const coseHex = Buffer.from(signCoseSign1(payload, privateKeyPem, CTY_CHECKPOINT)).toString("hex");
  return { ...cp, claims: { ...cp.claims, [key]: value }, coseHex };
}

function diagnosticCells(): Cell[] {
  const cells: Cell[] = [];
  const push = (object: string, member: string, pin: string, value: string, input: AuditInput) => {
    cells.push({ object, member, pin, value, ...run(input) });
  };

  // Anchor cells the checkpoint-02 reading disputed: empty epoch-0 anchor,
  // following checkpoint whose prevCheckpointHash is null, no extract.
  {
    const k = generateReceiptKeys();
    const hash = "a".repeat(64);
    const t0 = S0;
    const amounts = ["1", "2"];
    const receipts = [];
    let prev: string | null = null;
    for (let i = 0; i < amounts.length; i++) {
      const signed = signReceipt(
        {
          payer: "p",
          payee: "q",
          amount: amounts[i]!,
          currency: "USD",
          policyHash: hash,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: `x402-n${i}`,
          timestampMs: t0 + i,
          nonce: `n${i}`.padEnd(16, "-"),
          prevReceiptHash: prev,
          outcome: "settled",
        },
        k.privateKeyPem,
        k.publicKeyPem,
      );
      receipts.push(signed);
      prev = receiptHash(signed);
    }
    const c1 = signCheckpoint(buildCheckpointClaims(1, receipts, t0, t0 + 10, null), k.privateKeyPem, k.publicKeyPem);
    const c0 = signCheckpoint(buildCheckpointClaims(0, [], t0 - 10, t0, null), k.privateKeyPem, k.publicKeyPem);
    const settlements = receipts.map((r) => ({
      ref: r.claims.x402PaymentRef,
      amount: r.claims.amount,
      currency: r.claims.currency,
      timestampMs: r.claims.timestampMs,
    }));
    const base: AuditInput = { receipts, checkpoints: [c1], settlements: settlements as never };
    const pins: Record<PinState, AuditInput> = {
      usable: { ...base, issuerTrust: { publicKeyPem: k.publicKeyPem } },
      none: base,
      unreadable: { ...base, issuerTrust: { publicKeyPem: "garbage" } },
    };
    const anchors: Array<{ member: string; value: string; anchor: Record<string, unknown> | undefined }> = [
      { member: "anchor", value: "absent", anchor: undefined },
      { member: "anchor", value: "sound", anchor: c0 as unknown as Record<string, unknown> },
      { member: "chainHeadHash", value: "presented ZZ", anchor: { ...c0, claims: { ...c0.claims, chainHeadHash: "ZZ" } } },
      {
        member: "prevCheckpointHash",
        value: "presented uppercase",
        anchor: { ...c0, claims: { ...c0.claims, prevCheckpointHash: hash.toUpperCase() } },
      },
      { member: "coseHex", value: "presented uppercase", anchor: { ...c0, coseHex: c0.coseHex.toUpperCase() } },
      {
        member: "chainHeadHash",
        value: "signed uppercase",
        anchor: resignHash(c0, CHECKPOINT_CLAIM.chainHeadHash, hash.toUpperCase(), "chainHeadHash", k.privateKeyPem) as unknown as Record<string, unknown>,
      },
      {
        member: "prevCheckpointHash",
        value: "signed uppercase",
        anchor: resignHash(c0, CHECKPOINT_CLAIM.prevCheckpointHash, hash.toUpperCase(), "prevCheckpointHash", k.privateKeyPem) as unknown as Record<string, unknown>,
      },
      { member: "claims", value: "number", anchor: { ...c0, claims: 5 } },
      { member: "anchor", value: "empty object", anchor: {} },
    ];
    for (const pin of PINS) {
      for (const item of anchors) {
        const input = item.anchor === undefined ? pins[pin] : { ...pins[pin], anchorCheckpoint: item.anchor as never };
        push("Anchor", item.member, `issuer ${pin}`, item.value, input);
      }
    }
  }

  // Signed hash grammar the core-06 reading disputed, with the controls that
  // show whether the checkpoint still supplies its window.
  {
    const issuer = generateReceiptKeys();
    const rail = generateExtractKeys();
    const t = S0 + 600_000;
    const spend = (nonce: string, ref: string, prev: string | null) =>
      signReceipt(
        {
          payer: "payer",
          payee: "payee-1",
          amount: "1",
          currency: "USD",
          policyHash: TEST_HASH,
          manifestHash: null,
          noManifest: true,
          x402PaymentRef: ref,
          timestampMs: t,
          nonce: nonce.padEnd(16, "-"),
          prevReceiptHash: prev,
          outcome: "settled",
        },
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
    const r1 = spend("n1", "ref-1", null);
    const r2 = spend("n2", "ref-2", receiptHash(r1));
    const extractFor = (rows: ReturnType<typeof spend>[]) =>
      signRailExtract(
        {
          accountId: "acct",
          railId: "rail",
          windowStartMs: S0,
          windowEndMs: S0 + H,
          settlements: rows.map((r) => ({
            ref: r.claims.x402PaymentRef as string,
            amount: "1",
            currency: "USD",
            timestampMs: t,
          })),
        },
        rail.privateKeyPem,
        rail.publicKeyPem,
      );
    const trust = {
      publicKeyPem: rail.publicKeyPem,
      accountId: "acct",
      railId: "rail",
      windowStartMs: S0,
      windowEndMs: S0 + H,
    };
    const cp = signCheckpoint(buildCheckpointClaims(0, [r1], S0, S0 + H, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const head = cp.claims.chainHeadHash;
    if (typeof head !== "string") throw new Error("checkpoint chainHeadHash was not text");
    const cpUp = resignHash(cp, CHECKPOINT_CLAIM.chainHeadHash, head.toUpperCase(), "chainHeadHash", issuer.privateKeyPem);
    const cpPrev = resignHash(cp, CHECKPOINT_CLAIM.prevCheckpointHash, "abcd", "prevCheckpointHash", issuer.privateKeyPem);
    const cpBoth = signCheckpoint(
      buildCheckpointClaims(0, [r1, r2], S0, S0 + H, null),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const foreign = generateReceiptKeys();
    const cpForeign = signCheckpoint(cp.claims, foreign.privateKeyPem, foreign.publicKeyPem);
    const cpFlip = { ...cp, coseHex: flipSignature(cp.coseHex) };
    const cpHex = { ...cp, coseHex: cp.coseHex.toUpperCase() };
    const cpPresentedHead = { ...cp, claims: { ...cp.claims, chainHeadHash: "ZZ" } };
    const cpPresentedPrev = {
      ...cp,
      claims: { ...cp.claims, prevCheckpointHash: "ab".repeat(32).toUpperCase() },
    };
    const one = (checkpoints: SignedCheckpoint[]) =>
      ({
        receipts: [r1],
        checkpoints,
        extract: extractFor([r1]),
        trust,
      }) as AuditInput;
    const two = (checkpoints: SignedCheckpoint[]) =>
      ({
        receipts: [r1, r2],
        checkpoints,
        extract: extractFor([r1, r2]),
        trust,
      }) as AuditInput;
    const cases: Array<{ member: string; value: string; input: AuditInput }> = [
      { member: "checkpoint", value: "one receipt, absent", input: one([]) },
      { member: "chainHeadHash", value: "one receipt, signed uppercase", input: one([cpUp]) },
      { member: "chainHeadHash", value: "one receipt, presented ZZ", input: one([cpPresentedHead]) },
      { member: "prevCheckpointHash", value: "one receipt, signed abcd", input: one([cpPrev]) },
      { member: "prevCheckpointHash", value: "one receipt, presented uppercase", input: one([cpPresentedPrev]) },
      { member: "chainHeadHash", value: "two receipts, signed uppercase", input: two([cpUp]) },
      { member: "checkpoint", value: "two presented, sound over one", input: two([cp]) },
      { member: "checkpoint", value: "two receipts, sound", input: two([cpBoth]) },
      { member: "coseHex", value: "one receipt, flipped signature", input: one([cpFlip]) },
      { member: "coseHex", value: "one receipt, uppercase", input: one([cpHex]) },
      { member: "checkpoint", value: "one receipt, signed by another key", input: one([cpForeign]) },
    ];
    for (const pin of PINS) {
      for (const item of cases) {
        const held: AuditInput = { ...item.input, issuerTrust: { publicKeyPem: issuer.publicKeyPem } };
        push("Epoch checkpoint", item.member, `issuer ${pin}`, item.value, applyPin(held, "issuer", pin));
      }
    }
  }
  return cells;
}

function signature(cell: Cell): string {
  return `${cell.ok}|${cell.guarantee}|${cell.findings}|${cell.warnings}`;
}

function pinLabel(pins: string[]): string {
  const ordered = PINS.flatMap((state) => {
    const hit = pins.find((pin) => pin.endsWith(` ${state}`));
    return hit ? [hit] : [];
  });
  const kinds = new Set(ordered.map((pin) => pin.slice(0, pin.lastIndexOf(" "))));
  if (kinds.size === 1) {
    const kind = [...kinds][0]!;
    const states = PINS.filter((state) => ordered.includes(`${kind} ${state}`));
    if (states.length === ordered.length) return `${kind} ${states.join(", ")}`;
  }
  return ordered.join(", ");
}

function joinValues(values: string[]): string {
  const joiner = values.some((value) => value.includes(",") || value.includes(";")) ? "; " : ", ";
  return values.join(joiner);
}

/**
 * Join cells only where ok, the guarantee, and both code lists match, and the
 * measured values match. The text table keeps four short columns so xml2rfc
 * --text stays inside 72 characters. Member, pin, value, and the code lists
 * follow as a definition list, one entry per row.
 */
export function renderTable(cells: Cell[]): string {
  type Group = {
    object: string;
    member: string;
    pins: string[];
    values: string[];
    ok: boolean;
    guarantee: string;
    findings: string;
    warnings: string;
  };
  const byMember = new Map<string, Group>();
  for (const cell of cells) {
    const key = `${cell.object}\t${cell.member}\t${signature(cell)}`;
    let group = byMember.get(key);
    if (!group) {
      group = {
        object: cell.object,
        member: cell.member,
        pins: [],
        values: [],
        ok: cell.ok,
        guarantee: cell.guarantee,
        findings: cell.findings,
        warnings: cell.warnings,
      };
      byMember.set(key, group);
    }
    if (!group.pins.includes(cell.pin)) group.pins.push(cell.pin);
    if (!group.values.includes(cell.value)) group.values.push(cell.value);
  }

  type Merged = {
    object: string;
    members: string[];
    pinText: string;
    values: string[];
    ok: boolean;
    guarantee: string;
    findings: string;
    warnings: string;
  };
  const merged = new Map<string, Merged>();
  for (const group of byMember.values()) {
    const pinText = pinLabel(group.pins);
    const valueText = group.values.join(", ");
    const key = `${group.object}\t${pinText}\t${valueText}\t${group.ok}|${group.guarantee}|${group.findings}|${group.warnings}`;
    let row = merged.get(key);
    if (!row) {
      row = {
        object: group.object,
        members: [],
        pinText,
        values: group.values,
        ok: group.ok,
        guarantee: group.guarantee,
        findings: group.findings,
        warnings: group.warnings,
      };
      merged.set(key, row);
    }
    if (!row.members.includes(group.member)) row.members.push(group.member);
  }

  const lines = ["| # | Object | ok | guarantee |", "|---|---|---|---|"];
  const notes: string[] = [];
  let n = 0;
  for (const row of merged.values()) {
    n += 1;
    const memberText = row.members.map((member) => `\`${member}\``).join(", ");
    lines.push(`| ${n} | ${row.object} | ${row.ok} | ${row.guarantee} |`);
    notes.push(
      [
        String(n),
        `: Member: ${memberText}. Pin: ${row.pinText}. Value: ${joinValues(row.values)}.`,
        `: Findings: ${row.findings}.`,
        `: Warnings: ${row.warnings}.`,
      ].join("\n"),
    );
  }
  return `${lines.join("\n")}\n\n${notes.join("\n\n")}`;
}

let cache: { unsigned: string; claims: string; diagnostic: string } | null = null;

function tables(): { unsigned: string; claims: string; diagnostic: string } {
  if (!cache) {
    cache = {
      unsigned: renderTable(unsignedCells()),
      claims: renderTable(claimsCells()),
      diagnostic: renderTable(diagnosticCells()),
    };
  }
  return cache;
}

export function unsignedSurfacesTable(): string {
  return tables().unsigned;
}

export function claimsRowsTable(): string {
  return tables().claims;
}

export function diagnosticCellsTable(): string {
  return tables().diagnostic;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  process.stdout.write(`===== unsigned-surfaces =====\n${unsignedSurfacesTable()}\n===== claims-rows =====\n${claimsRowsTable()}\n===== diagnostic-cells =====\n${diagnosticCellsTable()}\n`);
}
