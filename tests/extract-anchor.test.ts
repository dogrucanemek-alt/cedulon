import { TEST_HASH } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIT_MAX_CHECKPOINTS, audit, auditWindows } from "@cedulon/audit";
import {
  anchoredExtractOctets,
  verifyCheckpointTimeAnchor,
  verifyExtractTimeAnchor,
  type TimeAnchorResult,
} from "@cedulon/checkpoint";
import { toSpkiDer } from "@cedulon/cose";
import { canonical } from "@cedulon/core";
import { generateReceiptKeys, signReceipt, type SignedReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract, type SignedRailExtract } from "@cedulon/x402-adapter";

const MAGIC = Buffer.from(
  "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294",
  "hex",
);
const BITCOIN = "0588960d73d71901";
const EASY_BITS = 0x1f00ffff;
const HEIGHT = 50;
const SUFFIX = Buffer.from([0x11, 0x22, 0x33, 0x44]);
const NOW = 1_700_000_000_000;
const WINDOW_END = NOW + 3_600_000;
const NEXT_END = WINDOW_END + 1_000;
const CLOSING = WINDOW_END - 1;

function varuint(n: number): Buffer {
  if (n === 0) return Buffer.from([0]);
  const out: number[] = [];
  let x = n;
  while (x > 0) {
    let b = x & 0x7f;
    x = Math.floor(x / 128);
    if (x > 0) b |= 0x80;
    out.push(b);
  }
  return Buffer.from(out);
}

function bitcoinAtt(height: number): Buffer {
  const payload = varuint(height);
  return Buffer.concat([Buffer.from([0x00]), Buffer.from(BITCOIN, "hex"), varuint(payload.length), payload]);
}

function commitProof(digest: Buffer): { proof: Buffer; merkle: Buffer } {
  const merkle = createHash("sha256").update(Buffer.concat([digest, SUFFIX])).digest();
  const body = Buffer.concat([
    Buffer.from([0xf0]),
    varuint(SUFFIX.length),
    SUFFIX,
    Buffer.from([0x08]),
    bitcoinAtt(HEIGHT),
  ]);
  return {
    proof: Buffer.concat([MAGIC, Buffer.from([0x01, 0x08]), digest, body]),
    merkle,
  };
}

function meetsTarget(header: Buffer): boolean {
  const bits = header.readUInt32LE(72);
  const size = bits >>> 24;
  const word = bits & 0x007fffff;
  const negative = word !== 0 && (bits & 0x00800000) !== 0;
  const overflow = word !== 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
  const target = size <= 3 ? BigInt(word >>> (8 * (3 - size))) : BigInt(word) << (8n * BigInt(size - 3));
  if (negative || overflow || target === 0n) return false;
  const hash = createHash("sha256").update(createHash("sha256").update(header).digest()).digest();
  return BigInt(`0x${Buffer.from(hash).reverse().toString("hex")}`) <= target;
}

function headerFor(merkle: Buffer, timeSec: number): Buffer {
  const header = Buffer.alloc(80);
  header.writeInt32LE(1, 0);
  merkle.copy(header, 36);
  header.writeUInt32LE(timeSec >>> 0, 68);
  header.writeUInt32LE(EASY_BITS >>> 0, 72);
  for (let nonce = 0; nonce < 0x200000; nonce += 1) {
    header.writeUInt32LE(nonce >>> 0, 76);
    if (meetsTarget(header)) return Buffer.from(header);
  }
  throw new Error(`no nonce met target for time ${timeSec}`);
}

function proofOver(octets: Uint8Array, timeSec: number) {
  const made = commitProof(createHash("sha256").update(octets).digest());
  return { proof: made.proof, header: headerFor(made.merkle, timeSec) };
}

function secs(ms: number): number {
  return Math.ceil(ms / 1000);
}

const rail = generateExtractKeys();
const issuer = generateReceiptKeys();

function extractFor(
  accountId: string,
  railId: string,
  windowStartMs: number,
  windowEndMs: number,
  ref: string,
  timestampMs: number,
): SignedRailExtract {
  return signRailExtract(
    {
      accountId,
      railId,
      windowStartMs,
      windowEndMs,
      settlements: ref === "" ? [] : [{ ref, amount: "1", currency: "USD", timestampMs }],
    },
    rail.privateKeyPem,
    rail.publicKeyPem,
  );
}

const mainExtract = extractFor("acct", "rail", NOW, WINDOW_END, "", 0);
const nextExtract = extractFor("acct", "rail", WINDOW_END, NEXT_END, "ref-late", WINDOW_END);
const otherExtract = extractFor("acct-other", "rail", NOW, WINDOW_END, "someone", NOW + 10);

function anchorOf(extract: SignedRailExtract, timeSec = secs(extract.body.windowEndMs)) {
  const octets = anchoredExtractOctets(extract);
  assert.ok(octets, "anchored octets");
  const made = proofOver(octets, timeSec);
  return {
    otsProofHex: made.proof.toString("hex"),
    pinnedBitcoinHeaders: { [HEIGHT]: made.header.toString("hex") } as Record<number, string>,
    allowTestNetworkDifficulty: true as const,
    proof: made.proof,
    header: made.header,
  };
}

function verifyOver(
  extract: SignedRailExtract,
  proof: Uint8Array,
  headers: Record<number, string>,
): TimeAnchorResult {
  return verifyExtractTimeAnchor(extract, proof, {
    pinnedBitcoinHeaders: headers,
    allowTestNetworkDifficulty: true,
  });
}

function receipt(ref: string, timestampMs: number, nonce: string): SignedReceipt {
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
      prevReceiptHash: null,
      outcome: "settled",
    },
    issuer.privateKeyPem,
    issuer.publicKeyPem,
  );
}

function boundaryInput() {
  const signed = receipt("ref-late", CLOSING, "n-late");
  return {
    signed,
    input: {
      receipts: [signed],
      checkpoints: [],
      extract: mainExtract,
      nextExtract,
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: WINDOW_END,
      },
    },
  };
}

function spanOf(extract: SignedRailExtract): string {
  return `${extract.body.windowStartMs}..${extract.body.windowEndMs}`;
}

function idNames(id: string, extract: SignedRailExtract): boolean {
  return id.includes(extract.body.accountId) && id.includes(extract.body.railId) && id.includes(spanOf(extract));
}

function namesExtract(id: string, detail: string, extract: SignedRailExtract): boolean {
  const span = spanOf(extract);
  return (
    idNames(id, extract) &&
    detail.includes(`account ${extract.body.accountId}`) &&
    detail.includes(`rail ${extract.body.railId}`) &&
    detail.includes(`window ${span}`)
  );
}

describe("extract time anchor octets", () => {
  it("hashes the RFC 8785 encoding of body, signature and SPKI, not the body alone", () => {
    const octets = anchoredExtractOctets(mainExtract);
    assert.ok(octets);
    const der = toSpkiDer(mainExtract.publicKeyPem);
    assert.ok(der);
    const expected = Buffer.from(
      canonical({
        body: mainExtract.body,
        signature: mainExtract.signature,
        spki: der.toString("base64"),
      }),
      "utf8",
    );
    assert.equal(Buffer.from(octets).equals(expected), true);
    const bodyOnly = Buffer.from(canonical(mainExtract.body), "utf8");
    assert.equal(Buffer.from(octets).equals(bodyOnly), false);
    assert.equal(Buffer.from(octets).toString("utf8").includes("BEGIN PUBLIC KEY"), false);
  });
});

describe("verifyExtractTimeAnchor", () => {
  const anchored = anchorOf(mainExtract);

  it("accepts a proof over the anchored octets and a pinned test-network header", () => {
    const result = verifyOver(mainExtract, anchored.proof, anchored.pinnedBitcoinHeaders);
    assert.equal(result.status, "anchored");
    assert.equal(result.height, HEIGHT);
    assert.equal(result.blockHeaderTime, secs(mainExtract.body.windowEndMs));
    assert.equal(typeof result.blockHash, "string");
    assert.deepEqual(result.findings, []);
    assert.deepEqual(
      result.warnings.map((warning) => warning.code),
      ["time-anchor-test-network"],
    );
  });

  it("refuses a proof over the body octets alone", () => {
    const body = Buffer.from(canonical(mainExtract.body), "utf8");
    const made = proofOver(body, secs(mainExtract.body.windowEndMs));
    const result = verifyOver(mainExtract, made.proof, { [HEIGHT]: made.header.toString("hex") });
    assert.equal(result.status, "failure");
    assert.equal(result.code, "time-anchor-digest-mismatch");
    assert.equal(result.severity, "fail");
    assert.equal(
      result.findings.some((finding) => finding.code === "time-anchor-before-window-end"),
      false,
    );
  });

  it("refuses a proof made for another extract", () => {
    const foreign = anchorOf(otherExtract);
    const result = verifyOver(mainExtract, foreign.proof, foreign.pinnedBitcoinHeaders);
    assert.equal(result.code, "time-anchor-digest-mismatch");
    assert.equal(result.severity, "fail");
  });

  it("refuses an unpinned header, a block before the window end, and a block later than the lag", () => {
    const unpinned = verifyOver(mainExtract, anchored.proof, {});
    assert.equal(unpinned.code, "time-anchor-header-unpinned");
    assert.equal(unpinned.severity, "warn");
    assert.equal(unpinned.height, HEIGHT);

    const earlySec = secs(mainExtract.body.windowEndMs) - 3 * 3600;
    const early = proofOver(anchoredExtractOctets(mainExtract)!, earlySec);
    const tooSoon = verifyOver(mainExtract, anchored.proof, { [HEIGHT]: early.header.toString("hex") });
    assert.equal(tooSoon.code, "time-anchor-before-window-end");
    assert.equal(tooSoon.severity, "fail");
    assert.equal(tooSoon.blockHeaderTime, earlySec);
    assert.equal(
      tooSoon.detail?.includes(`extract window end ${mainExtract.body.windowEndMs}`),
      true,
    );

    const lateSec = secs(mainExtract.body.windowEndMs) + 25 * 3600;
    const lateHeader = proofOver(anchoredExtractOctets(mainExtract)!, lateSec).header;
    const late = verifyOver(mainExtract, anchored.proof, { [HEIGHT]: lateHeader.toString("hex") });
    assert.equal(late.status, "anchored");
    assert.equal(late.warnings.some((warning) => warning.code === "time-anchor-late"), true);
    assert.equal(
      late.warnings.some((warning) => warning.detail.includes(`extract window end ${mainExtract.body.windowEndMs}`)),
      true,
    );
  });
});

describe("audit extract anchors", () => {
  it("leaves an audit unchanged when neither new option is passed", () => {
    const { input } = boundaryInput();
    const plain = audit(input);
    const absent = audit({ ...input, extractAnchors: undefined, requireExtractAnchor: undefined });
    assert.equal(JSON.stringify(plain), JSON.stringify(absent));
    assert.equal(JSON.stringify(plain).includes("time-anchor"), false);
    assert.equal(
      plain.warnings.some((warning) => warning.code === "boundary-deferred"),
      false,
    );
  });

  it("with requireExtractAnchor, one anchor leaves the other extract as time-anchor-missing", () => {
    const { input, signed } = boundaryInput();
    const one = audit({
      ...input,
      requireExtractAnchor: true,
      extractAnchors: anchorOf(mainExtract),
    });
    const missing = one.warnings.filter((warning) => warning.code === "time-anchor-missing");
    assert.equal(missing.length, 1);
    assert.equal(namesExtract(missing[0]!.id, missing[0]!.detail, nextExtract), true);
    assert.equal(namesExtract(missing[0]!.id, missing[0]!.detail, mainExtract), false);
    assert.equal(one.warnings.some((warning) => warning.code === "time-anchor-test-network"), true);
    assert.equal(one.findings.some((finding) => finding.code === "time-anchor-digest-mismatch"), false);
    assert.equal(one.warnings.some((warning) => warning.code === "boundary-deferred" && warning.id === signed.claims.nonce), false);
    assert.equal(one.findings.some((finding) => finding.code === "receipt-without-settlement"), false);

    const both = audit({
      ...input,
      requireExtractAnchor: true,
      extractAnchors: [anchorOf(nextExtract), anchorOf(mainExtract)],
    });
    assert.equal(both.warnings.filter((warning) => warning.code === "time-anchor-missing").length, 0);
    assert.equal(both.warnings.filter((warning) => warning.code === "time-anchor-test-network").length, 2);
    assert.equal(both.findings.some((finding) => finding.code.startsWith("time-anchor")), false);
    assert.equal(
      both.warnings
        .filter((warning) => warning.code === "time-anchor-test-network")
        .every((warning) => idNames(warning.id, mainExtract) || idNames(warning.id, nextExtract)),
      true,
    );
  });

  it("a neighbour extract used for a boundary decision follows the same rules", () => {
    const { input, signed } = boundaryInput();
    const closed = audit(input);
    assert.equal(closed.warnings.some((warning) => warning.code === "boundary-deferred" && warning.id === signed.claims.nonce), false);
    assert.equal(closed.findings.some((finding) => finding.code === "receipt-without-settlement"), false);

    const body = Buffer.from(canonical(nextExtract.body), "utf8");
    const bodyMade = proofOver(body, secs(nextExtract.body.windowEndMs));
    const bodyOnly = audit({
      ...input,
      requireExtractAnchor: true,
      extractAnchors: [
        anchorOf(mainExtract),
        {
          otsProofHex: bodyMade.proof.toString("hex"),
          pinnedBitcoinHeaders: { [HEIGHT]: bodyMade.header.toString("hex") },
          allowTestNetworkDifficulty: true,
        },
      ],
    });
    assert.equal(bodyOnly.findings.some((finding) => finding.code === "time-anchor-digest-mismatch"), true);
    const missing = bodyOnly.warnings.filter((warning) => warning.code === "time-anchor-missing");
    assert.equal(missing.length, 1);
    assert.equal(namesExtract(missing[0]!.id, missing[0]!.detail, nextExtract), true);
    assert.equal(bodyOnly.warnings.some((warning) => warning.code === "boundary-deferred"), false);

    const foreign = audit({
      ...input,
      extractAnchors: anchorOf(otherExtract),
    });
    assert.equal(foreign.ok, false);
    assert.equal(foreign.findings.some((finding) => finding.code === "time-anchor-digest-mismatch"), true);
    assert.equal(foreign.findings.some((finding) => finding.code === "time-anchor-before-window-end"), false);

    const earlySec = secs(nextExtract.body.windowEndMs) - 3 * 3600;
    const early = anchorOf(nextExtract, earlySec);
    const callerEnd = earlySec * 1000;
    assert.ok(callerEnd < nextExtract.body.windowEndMs - 2 * 60 * 60 * 1000);
    const tooSoon = audit({
      ...input,
      extractAnchors: { ...early, endMs: callerEnd },
    });
    assert.equal(tooSoon.ok, false);
    const earlyFinding = tooSoon.findings.find((finding) => finding.code === "time-anchor-before-window-end");
    assert.ok(earlyFinding);
    assert.equal(idNames(earlyFinding.id, nextExtract), true);
    assert.equal(earlyFinding.detail.includes(`extract window end ${nextExtract.body.windowEndMs}`), true);
    assert.equal(earlyFinding.detail.includes(`extract window end ${callerEnd}`), false);
    assert.equal(earlyFinding.detail.includes(`extract window end ${mainExtract.body.windowEndMs}`), false);
    const mismatch = tooSoon.findings.find((finding) => finding.code === "time-anchor-endms-mismatch");
    assert.ok(mismatch);
    assert.equal(namesExtract(mismatch.id, mismatch.detail, nextExtract), true);

    const lateSec = secs(nextExtract.body.windowEndMs) + 25 * 3600;
    const late = audit({
      ...input,
      extractAnchors: anchorOf(nextExtract, lateSec),
    });
    const lateWarning = late.warnings.find((warning) => warning.code === "time-anchor-late");
    assert.ok(lateWarning);
    assert.equal(idNames(lateWarning.id, nextExtract), true);
    assert.equal(late.warnings.some((warning) => warning.code === "boundary-deferred"), false);

    const unpinned = audit({
      ...input,
      extractAnchors: { ...anchorOf(nextExtract), pinnedBitcoinHeaders: {} },
    });
    const unpinnedWarning = unpinned.warnings.find((warning) => warning.code === "time-anchor-header-unpinned");
    assert.ok(unpinnedWarning);
    assert.equal(idNames(unpinnedWarning.id, nextExtract), true);
  });

  it("uses the same hex grammar and the same 256-item bound", () => {
    const upper = audit({ receipts: [], checkpoints: [], extractAnchors: { otsProofHex: "AA" } });
    const odd = audit({ receipts: [], checkpoints: [], extractAnchors: { otsProofHex: "abc" } });
    assert.equal(upper.findings.some((finding) => finding.id === "time-anchor" && finding.detail === "hex-not-lowercase"), true);
    assert.equal(odd.findings.some((finding) => finding.id === "time-anchor" && finding.detail === "hex-odd"), true);
    const extractAnchors = new Array(AUDIT_MAX_CHECKPOINTS + 1).fill({});
    const message = `audit-too-large: extractAnchors ${AUDIT_MAX_CHECKPOINTS + 1} > ${AUDIT_MAX_CHECKPOINTS}; split the window`;
    assert.throws(
      () => audit({ receipts: [], checkpoints: [], extractAnchors }),
      (err: unknown) => err instanceof Error && (err as { code?: string }).code === "audit-too-large" && err.message === message,
    );
    assert.throws(
      () => auditWindows({ windows: [], extractAnchors }),
      (err: unknown) => err instanceof Error && (err as { code?: string }).code === "audit-too-large" && err.message === message,
    );
  });

  it("many windows with one proof each stay linear in the extract coverage pass", async () => {
    // The work counter sits inside each extract coverage step (one per proof that
    // binds, one per window in the closing pass). A loop that walks every window
    // for every proof grows with their product and breaks the bound below.
    const n = 24;
    const step = 60_000;
    const extracts = Array.from({ length: n }, (_, i) => extractFor("acct", "rail", NOW + i * step, NOW + (i + 1) * step, "", 0));
    const input = {
      trust: { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: NOW, windowEndMs: NOW + n * step },
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      windows: extracts.map((extract) => ({ receipts: [], checkpoints: [], extract })),
      requireExtractAnchor: true,
    };
    const mod = (await import("@cedulon/audit")) as {
      timeAnchorCheckpointScanCount: () => number;
      timeAnchorVerificationCount: () => number;
    };
    const work0 = mod.timeAnchorCheckpointScanCount();
    const verified0 = mod.timeAnchorVerificationCount();
    const all = auditWindows({ ...input, extractAnchors: [...extracts].reverse().map((extract) => anchorOf(extract)) });
    const work = mod.timeAnchorCheckpointScanCount() - work0;
    assert.equal(mod.timeAnchorVerificationCount() - verified0, n);
    const missing = all.windows.flatMap((w) => w.warnings.filter((x) => x.code === "time-anchor-missing"));
    assert.equal(missing.length, 0, JSON.stringify(missing));
    assert.ok(work <= 3 * n, `work ${work} for ${n} windows and ${n} proofs`);

    // Without the first window's proof, exactly that window is missing.
    const some = auditWindows({ ...input, extractAnchors: extracts.slice(1).map((extract) => anchorOf(extract)) });
    const gaps = some.windows.flatMap((w) => w.warnings.filter((x) => x.code === "time-anchor-missing"));
    assert.equal(gaps.length, 1);
    assert.equal(namesExtract(gaps[0]!.id, gaps[0]!.detail, extracts[0]!), true);
  });

  it("a window run anchors each window's extract, including the neighbour used at the boundary", () => {
    const signed = receipt("ref-late", CLOSING, "n-late");
    const windows = {
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: NEXT_END,
      },
      issuerTrust: { publicKeyPem: issuer.publicKeyPem },
      windows: [
        { receipts: [signed], checkpoints: [], extract: mainExtract },
        { receipts: [], checkpoints: [], extract: nextExtract },
      ],
    };
    const plain = auditWindows(windows);
    const absent = auditWindows({ ...windows, extractAnchors: undefined, requireExtractAnchor: undefined });
    assert.equal(JSON.stringify(plain), JSON.stringify(absent));
    assert.equal(JSON.stringify(plain).includes("time-anchor"), false);
    assert.equal(
      plain.windows[0]?.warnings.some((warning) => warning.code === "boundary-deferred" && warning.id === signed.claims.nonce),
      false,
    );

    const one = auditWindows({
      ...windows,
      requireExtractAnchor: true,
      extractAnchors: anchorOf(mainExtract),
    });
    const missing = one.windows.flatMap((window) => window.warnings.filter((warning) => warning.code === "time-anchor-missing"));
    assert.equal(missing.length, 1);
    assert.equal(namesExtract(missing[0]!.id, missing[0]!.detail, nextExtract), true);
    assert.equal(namesExtract(missing[0]!.id, missing[0]!.detail, mainExtract), false);
    assert.equal(
      one.windows[0]?.warnings.some((warning) => warning.code === "boundary-deferred"),
      false,
    );
    const runFindings = [...one.findings, ...one.windows.flatMap((window) => window.findings)];
    assert.equal(runFindings.some((finding) => finding.code === "time-anchor-digest-mismatch"), false);
  });
});

describe("one signature, one anchor", () => {
  it("padded base64 and unpadded base64url of the same signature share one proof", () => {
    const standard = mainExtract.signature;
    const unpadded = Buffer.from(standard, "base64").toString("base64url").replace(/=+$/, "");
    assert.notEqual(unpadded, standard);
    const presented = { ...mainExtract, signature: unpadded };
    const left = anchoredExtractOctets(mainExtract);
    const right = anchoredExtractOctets(presented);
    assert.ok(left && right);
    assert.equal(Buffer.from(left).equals(Buffer.from(right)), true);
    const proof = anchorOf(mainExtract);
    const options = {
      pinnedBitcoinHeaders: proof.pinnedBitcoinHeaders,
      allowTestNetworkDifficulty: true as const,
    };
    assert.equal(verifyExtractTimeAnchor(mainExtract, proof.proof, options).status, "anchored");
    assert.equal(verifyExtractTimeAnchor(presented, proof.proof, options).status, "anchored");
  });
});

describe("only I-JSON is anchored", () => {
  const proof = anchorOf(mainExtract);

  it("refuses bigint, a sparse array, a non-plain object, and inherited or non-enumerable properties", () => {
    const withBigint = { ...mainExtract.body, tag: 1n };
    const asText = { ...mainExtract.body, tag: "1" };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: withBigint }), null);
    const textOctets = anchoredExtractOctets({ ...mainExtract, body: asText });
    assert.ok(textOctets);
    assert.equal(
      anchoredExtractOctets({ ...mainExtract, body: withBigint }) === null ||
        !Buffer.from(anchoredExtractOctets({ ...mainExtract, body: withBigint }) ?? []).equals(Buffer.from(textOctets)),
      true,
    );

    const sparseSettlements: unknown[] = [mainExtract.body.settlements[0]];
    sparseSettlements.length = 3;
    sparseSettlements[2] = mainExtract.body.settlements[0];
    const sparse = { ...mainExtract.body, settlements: sparseSettlements };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: sparse }), null);

    const dated = { ...mainExtract.body, when: new Date(0) };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: dated }), null);

    const inherited = Object.create({ windowEndMs: 9_999_999_999_999 });
    for (const [key, value] of Object.entries(mainExtract.body)) {
      if (key !== "windowEndMs") inherited[key] = value;
    }
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: inherited }), null);
    const inheritedResult = verifyExtractTimeAnchor({ ...mainExtract, body: inherited }, proof.proof, {
      pinnedBitcoinHeaders: proof.pinnedBitcoinHeaders,
      allowTestNetworkDifficulty: true,
    });
    assert.equal(inheritedResult.status, "failure");
    assert.equal(inheritedResult.code === "time-anchor-before-window-end", false);

    const hidden = { ...mainExtract.body };
    Object.defineProperty(hidden, "windowEndMs", { value: 1, enumerable: false, writable: true, configurable: true });
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: hidden }), null);

    const named = { ...mainExtract.body, "\uFDD0": "x" };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: named }), null);
    const valued = { ...mainExtract.body, note: "\uFDD0" };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: valued }), null);
    const other = { ...mainExtract.body, note: "\uFFFF" };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: other }), null);
    const surrogate = { ...mainExtract.body, note: "\uD800" };
    assert.equal(anchoredExtractOctets({ ...mainExtract, body: surrogate }), null);
  });

  it("accepts only a SubjectPublicKeyInfo and returns a result for malformed input", () => {
    assert.equal(anchoredExtractOctets({ ...mainExtract, publicKeyPem: rail.privateKeyPem }), null);
    const refused = verifyExtractTimeAnchor(
      { ...mainExtract, publicKeyPem: rail.privateKeyPem },
      proof.proof,
      { pinnedBitcoinHeaders: proof.pinnedBitcoinHeaders, allowTestNetworkDifficulty: true },
    );
    assert.equal(refused.status, "failure");
    assert.equal(typeof refused.code, "string");

    const malformed = verifyExtractTimeAnchor(null as never, proof.proof);
    assert.equal(malformed.status, "failure");
    assert.equal(typeof malformed.code, "string");

    const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pkcs1 = publicKey.export({ type: "pkcs1", format: "pem" }).toString();
    const labelled = `BEGIN PUBLIC KEY is text outside the armour\n${pkcs1}`;
    assert.equal(anchoredExtractOctets({ ...mainExtract, publicKeyPem: labelled }), null);

    const beginSpki =
      "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEABEGINEHbSqW+YCGV9adAI9XwJfzpL6MYoYIIRculxX5F5LVj/ogv85Ij+tNqJMh+ICmKeaKCYF19S3vY/aJOBYWFHXFmlJKZoysPuGkWCMDOk5640OoC8ngZU8RIvxmvZ/9Ngu7Jn8yblB5C+usK3Xz/voqFjG2TgIysydndvwFd2osK3UMtJSFZm296fMhhj8c+ZXu/m/L2zPg/AHw8n4n5B3wFAgzowpeTby1FOTcDabnx5kzlo1LQvFRo9KoDmY7aSryNbZM/EdBXyUvCqG9ea4oFd5CmS4M1ijUnIuhjsswx3vqYxxVd8X8FdfwkFmOT+Kvf5tfe8EWacPUYKwIDAQAB";
    assert.equal(beginSpki.includes("BEGIN"), true);
    assert.equal(beginSpki.includes("BEGIN PUBLIC KEY"), false);
    const pem = `-----BEGIN PUBLIC KEY-----\n${beginSpki.match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----\n`;
    const asDer = anchoredExtractOctets({ ...mainExtract, publicKeyPem: beginSpki });
    const asPem = anchoredExtractOctets({ ...mainExtract, publicKeyPem: pem });
    assert.ok(asDer);
    assert.ok(asPem);
    assert.equal(Buffer.from(asDer).equals(Buffer.from(asPem)), true);
  });

  it("returns time-anchor-header-malformed for a numeric pinned header", () => {
    const made = anchorOf(mainExtract);
    let thrown: unknown;
    let result: TimeAnchorResult | undefined;
    try {
      result = verifyExtractTimeAnchor(mainExtract, made.proof, {
        pinnedBitcoinHeaders: { [HEIGHT]: 1 as unknown as string },
        allowTestNetworkDifficulty: true,
      });
    } catch (err) {
      thrown = err;
    }
    assert.equal(thrown, undefined);
    assert.equal(result?.status, "failure");
    assert.equal(result?.code, "time-anchor-header-malformed");
  });

  it("uses the hashed windowEndMs when a later read returns a different value", () => {
    const made = anchorOf(mainExtract);
    const realEnd = mainExtract.body.windowEndMs;
    let reads = 0;
    const body = { ...mainExtract.body };
    Object.defineProperty(body, "windowEndMs", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return reads === 1 ? realEnd : realEnd + 86_400_000;
      },
    });
    const result = verifyExtractTimeAnchor(
      { ...mainExtract, body },
      made.proof,
      { pinnedBitcoinHeaders: made.pinnedBitcoinHeaders, allowTestNetworkDifficulty: true },
    );
    assert.ok(reads >= 1);
    assert.equal(result.status, "anchored");
    assert.equal(result.code, undefined);
    assert.notEqual(result.code, "time-anchor-before-window-end");
  });
});

describe("a proof that does not verify does not cover", () => {
  it("a truncated proof keeps its code, does not cover, and leaves the guarantee conditional", () => {
    const { input } = boundaryInput();
    const made = anchorOf(mainExtract);
    const truncated = made.proof.subarray(0, made.proof.length - 1);
    const report = audit({
      ...input,
      requireExtractAnchor: true,
      extractAnchors: {
        otsProofHex: Buffer.from(truncated).toString("hex"),
        pinnedBitcoinHeaders: made.pinnedBitcoinHeaders,
        allowTestNetworkDifficulty: true,
      },
    });
    assert.equal(report.ok, false);
    assert.equal(report.findings.some((finding) => finding.code === "time-anchor-truncated"), true);
    const missing = report.warnings.filter((warning) => warning.code === "time-anchor-missing");
    assert.equal(missing.some((warning) => namesExtract(warning.id, warning.detail, mainExtract)), true);
    assert.equal(missing.some((warning) => warning.detail.includes("no valid OpenTimestamps proof was established")), true);
    assert.equal(missing.some((warning) => warning.detail.includes("no OpenTimestamps proof was supplied")), false);
    assert.equal(report.guarantee, "conditional");
  });
});

describe("no behaviour change without the options", () => {
  it("does not read absent extract options, and checkpoint options wait for the Bitcoin step", () => {
    const { input } = boundaryInput();
    const plain = audit(input);
    const guarded = new Proxy(input, {
      get(target, prop, receiver) {
        if (prop === "extractAnchors" || prop === "requireExtractAnchor") {
          throw new Error(`read ${String(prop)}`);
        }
        return Reflect.get(target, prop, receiver);
      },
    });
    const report = audit(guarded as typeof input);
    assert.equal(JSON.stringify(report.findings), JSON.stringify(plain.findings));
    assert.equal(JSON.stringify(report.warnings), JSON.stringify(plain.warnings));
    assert.equal(report.guarantee, plain.guarantee);

    const described = new Proxy(input, {
      get(target, prop, receiver) {
        if (prop === "extractAnchors" || prop === "requireExtractAnchor") {
          throw new Error(`read ${String(prop)}`);
        }
        return Reflect.get(target, prop, receiver);
      },
      getOwnPropertyDescriptor(target, prop) {
        if (prop === "extractAnchors" || prop === "requireExtractAnchor") {
          throw new Error(`descriptor ${String(prop)}`);
        }
        return Reflect.getOwnPropertyDescriptor(target, prop);
      },
    });
    const describedReport = audit(described as typeof input);
    assert.equal(JSON.stringify(describedReport.findings), JSON.stringify(plain.findings));
    assert.equal(describedReport.findings.some((finding) => finding.code === "presented-object-malformed"), false);

    let optionReads = 0;
    const foreign = Buffer.from("not-the-checkpoint");
    const mismatch = proofOver(foreign, secs(mainExtract.body.windowEndMs));
    const checked = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: Buffer.from("different-subject"),
      otsProofBytes: mismatch.proof,
      get pinnedBitcoinHeaders() {
        optionReads += 1;
        throw new Error("pinnedBitcoinHeaders");
      },
      get endMs() {
        optionReads += 1;
        throw new Error("endMs");
      },
      get maxLagMs() {
        optionReads += 1;
        throw new Error("maxLagMs");
      },
      get blockTimeToleranceMs() {
        optionReads += 1;
        throw new Error("blockTimeToleranceMs");
      },
      get allowTestNetworkDifficulty() {
        optionReads += 1;
        throw new Error("allowTestNetworkDifficulty");
      },
    } as Parameters<typeof verifyCheckpointTimeAnchor>[0]);
    assert.equal(checked.code, "time-anchor-digest-mismatch");
    assert.equal(optionReads, 0);
  });
});

describe("empty window run", () => {
  it("requireExtractAnchor on no windows does not put a warn into findings", () => {
    const report = auditWindows({ windows: [], requireExtractAnchor: true });
    assert.equal(report.findings.some((finding) => finding.code === "time-anchor-missing"), false);
    assert.equal(report.findings.some((finding) => finding.code === "extract-scope-mismatch"), true);
    assert.equal(report.warnings.some((warning) => warning.code === "time-anchor-missing"), false);
  });

  it("requireTimeAnchor on no windows does not put a warn into findings", () => {
    const report = auditWindows({ windows: [], requireTimeAnchor: true });
    assert.equal(report.findings.some((finding) => finding.severity === "warn"), false);
    assert.equal(report.warnings.some((warning) => warning.code === "time-anchor-missing"), true);
  });
});

describe("cross proofs", () => {
  it("an extract proof and a checkpoint proof do not verify for each other", () => {
    const { input } = boundaryInput();
    const extractProof = anchorOf(mainExtract);
    const checkpointOctets = Buffer.from("checkpoint-cose-bytes");
    const overCheckpoint = proofOver(checkpointOctets, secs(mainExtract.body.windowEndMs));
    const asExtract = verifyExtractTimeAnchor(mainExtract, overCheckpoint.proof, {
      pinnedBitcoinHeaders: { [HEIGHT]: overCheckpoint.header.toString("hex") },
      allowTestNetworkDifficulty: true,
    });
    assert.equal(asExtract.code, "time-anchor-digest-mismatch");
    const asCheckpoint = verifyCheckpointTimeAnchor({
      checkpointCoseBytes: checkpointOctets,
      otsProofBytes: extractProof.proof,
      pinnedBitcoinHeaders: extractProof.pinnedBitcoinHeaders,
      allowTestNetworkDifficulty: true,
      endMs: mainExtract.body.windowEndMs,
    });
    assert.equal(asCheckpoint.code, "time-anchor-digest-mismatch");
    const auditCross = audit({
      ...input,
      extractAnchors: {
        otsProofHex: overCheckpoint.proof.toString("hex"),
        pinnedBitcoinHeaders: { [HEIGHT]: overCheckpoint.header.toString("hex") },
        allowTestNetworkDifficulty: true,
      },
    });
    assert.equal(auditCross.findings.some((finding) => finding.code === "time-anchor-digest-mismatch"), true);
  });

  it("does not throw when an extract-anchor option getter throws", () => {
    const anchor = anchorOf(mainExtract);
    const options = new Proxy(
      {
        pinnedBitcoinHeaders: anchor.pinnedBitcoinHeaders,
        allowTestNetworkDifficulty: true,
      },
      {
        get(target, prop, receiver) {
          if (prop === "pinnedBitcoinHeaders") throw new Error("header-get");
          return Reflect.get(target, prop, receiver);
        },
      },
    );
    let threw = false;
    let result: TimeAnchorResult | undefined;
    try {
      result = verifyExtractTimeAnchor(mainExtract, anchor.proof, options);
    } catch {
      threw = true;
    }
    assert.equal(threw, false);
    assert.equal(result?.status, "failure");
    assert.equal(result?.code, "time-anchor-malformed");
  });

  it("binds an extract anchor to the first body read", () => {
    const first = extractFor("acct", "rail", NOW, WINDOW_END, "", 0);
    const anchor = anchorOf(first);
    const realEnd = first.body.windowEndMs;
    const body = { ...first.body };
    let reads = 0;
    Object.defineProperty(body, "windowEndMs", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return realEnd;
      },
    });
    const input = {
      receipts: [] as SignedReceipt[],
      checkpoints: [],
      extract: { ...first, body },
      trust: {
        publicKeyPem: rail.publicKeyPem,
        accountId: "acct",
        railId: "rail",
        windowStartMs: NOW,
        windowEndMs: WINDOW_END,
      },
    };
    audit(input);
    const beforeAnchor = reads;
    reads = 0;
    Object.defineProperty(body, "windowEndMs", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return reads <= beforeAnchor + 1 ? realEnd : realEnd + 5_000;
      },
    });
    const report = audit({
      ...input,
      extractAnchors: {
        otsProofHex: anchor.otsProofHex,
        pinnedBitcoinHeaders: anchor.pinnedBitcoinHeaders,
        allowTestNetworkDifficulty: true,
        endMs: WINDOW_END,
      },
    });
    assert.ok(reads > beforeAnchor);
    assert.equal(report.findings.some((finding) => finding.code === "time-anchor-digest-mismatch"), false);
    assert.equal(report.findings.some((finding) => finding.code === "time-anchor-endms-mismatch"), false);
  });
});

describe("extract anchor documentation", () => {
  it("the spec note states the anchored octets and what the anchor does not show", () => {
    const root = join(dirname(fileURLToPath(import.meta.url)), "..");
    const note = readFileSync(join(root, "spec", "notes", "extract-anchor.md"), "utf8");
    assert.equal(note.includes("core-08 Section 10.3"), true);
    assert.equal(note.includes("OpenTimestamps"), true);
    assert.equal(note.includes("RFC 8785"), true);
    assert.equal(note.includes('"spki"'), true);
    assert.equal(note.includes("does not show when the rail signed"), true);
    assert.equal(note.includes("rows are complete"), true);
    assert.equal(note.includes("requireExtractAnchor"), true);
    assert.equal(note.includes("windowEndMs"), true);
    assert.equal(note.includes("standard padded base64"), true);
    assert.equal(note.includes("SubjectPublicKeyInfo"), true);
    assert.equal(note.includes('id: "time-anchor"'), true);
    assert.equal(note.includes("does not cover"), true);
    const status = readFileSync(new URL("../docs/STATUS.md", import.meta.url), "utf8");
    const findingObject = readFileSync(new URL("../docs/FINDING_OBJECT.md", import.meta.url), "utf8");
    assert.equal(status.includes('id: "time-anchor"'), true);
    assert.equal(findingObject.includes('id: "time-anchor"'), true);
    assert.equal(findingObject.includes("0.21.0 is a published release"), true);
    assert.equal(findingObject.includes("93 codes"), true);
  });

  it("refuses an oversized proof on the caller's length before copying it", () => {
    const root = join(dirname(fileURLToPath(import.meta.url)), "..");
    const src = readFileSync(join(root, "packages", "checkpoint", "src", "time-anchor.ts"), "utf8");
    const fn = src.slice(src.indexOf("export function verifyExtractTimeAnchor"));
    const bound = fn.indexOf("proof.length > OTS_MAX_PROOF_BYTES");
    const copy = fn.indexOf("Buffer.from(proof)");
    assert.ok(bound !== -1 && copy !== -1 && bound < copy);
  });
});
