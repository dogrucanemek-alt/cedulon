import { TEST_HASH } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { AUDIT_MAX_CHECKPOINTS, audit, auditWindows } from "@cedulon/audit";
import {
  anchoredExtractOctets,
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
