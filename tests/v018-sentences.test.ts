import { execFileSync, spawnSync } from "node:child_process";
import { strict as assert } from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

/**
 * Sentences in the two drafts that say what 0.18.0 did, run against the
 * git tag v0.18.0. The archive is built with the toolchain already in
 * this tree. Nothing is installed and nothing is written into a reading
 * scratch directory.
 */
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function v018TagPresent(): boolean {
  try {
    execFileSync("git", ["-C", repo, "rev-parse", "--verify", "--quiet", "v0.18.0^{commit}"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
}

const haveTag = v018TagPresent();
const MISSING_V018_TAG =
  "missing git tag v0.18.0; git archive v0.18.0 cannot build the 0.18.0 sentences. Fetch that tag before npm run test:pre-release (actions/checkout fetch-depth: 0, or fetch-tags with enough history to contain v0.18.0).";
const NINE = [
  "cose",
  "core",
  "receipts",
  "manifest",
  "checkpoint",
  "x402-adapter",
  "effect-extract",
  "audit",
  "base-extract",
];

type Bag = { ok: boolean; guarantee: string; findings: string[]; warnings: string[] };

let root = "";
let out: Record<string, Bag | string> = {};

function removeArchive(dir: string): void {
  const nm = path.join(dir, "src", "node_modules");
  if (fs.existsSync(nm)) {
    for (const name of fs.readdirSync(nm)) {
      const entry = path.join(nm, name);
      const st = fs.lstatSync(entry);
      if (st.isSymbolicLink()) {
        fs.rmSync(entry, { force: true });
        continue;
      }
      if (name === "@cedulon" && st.isDirectory()) {
        for (const pkg of fs.readdirSync(entry)) {
          const link = path.join(entry, pkg);
          if (fs.lstatSync(link).isSymbolicLink()) fs.rmSync(link, { force: true });
        }
      }
    }
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

after(() => {
  if (root !== "") removeArchive(root);
});

function has(bag: Bag | string, code: string): boolean {
  if (typeof bag === "string") return false;
  return bag.findings.includes(code) || bag.warnings.includes(code);
}

function bag(key: string): Bag {
  const value = out[key];
  assert.equal(typeof value, "object", `${key} did not return a report: ${JSON.stringify(value)}`);
  return value as Bag;
}

before(async () => {
  if (!haveTag) return;
  root = fs.mkdtempSync(path.join(os.tmpdir(), "cedulon-v018-"));
  const src = path.join(root, "src");
  fs.mkdirSync(src);
  // git -C resolves -o against the repository, so the archive is taken on
  // stdout and written here. tar then sees only relative names: GNU tar,
  // first on PATH under Git Bash, reads an argument of `C:\...` as a host.
  const archive = fs.openSync(path.join(root, "src.tar"), "w");
  try {
    const archived = spawnSync("git", ["-C", repo, "archive", "--format=tar", "v0.18.0"], {
      stdio: ["ignore", archive, "pipe"],
    });
    if (archived.status !== 0) {
      const detail = archived.stderr ? archived.stderr.toString() : archived.error?.message ?? "no archive";
      throw new Error(`git archive v0.18.0 failed: ${detail}`);
    }
  } finally {
    fs.closeSync(archive);
  }
  execFileSync("tar", ["-xf", "src.tar", "-C", "src"], { cwd: root, stdio: "pipe" });

  const archNm = path.join(src, "node_modules");
  fs.mkdirSync(archNm);
  const workNm = path.join(repo, "node_modules");
  for (const name of fs.readdirSync(workNm)) {
    if (name === "@cedulon") continue;
    const from = path.join(workNm, name);
    let src = from;
    try {
      src = fs.realpathSync(from);
    } catch {
      continue;
    }
    try {
      fs.symlinkSync(src, path.join(archNm, name), "junction");
    } catch {
      continue;
    }
  }
  const scope = path.join(archNm, "@cedulon");
  fs.mkdirSync(scope);
  for (const name of NINE) {
    fs.symlinkSync(path.join(src, "packages", name), path.join(scope, name), "junction");
  }

  const tsc = path.join(repo, "node_modules", "typescript", "lib", "tsc.js");
  for (const name of ["cose", "core", "receipts", "manifest", "checkpoint", "x402-adapter", "effect-extract", "audit"]) {
    execFileSync(process.execPath, [tsc, "-p", path.join(src, "packages", name, "tsconfig.build.json")], {
      stdio: "pipe",
    });
  }

  const runner = path.join(src, "run-sentences.mjs");
  fs.writeFileSync(runner, runnerSource(), "utf8");
  const stdout = execFileSync(process.execPath, [runner], { cwd: src, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  out = JSON.parse(stdout);
}, { timeout: 180_000 });

describe("v0.18.0 sentences", () => {
  if (!haveTag) {
    it("requires the v0.18.0 tag", () => {
      assert.fail(MISSING_V018_TAG);
    });
    return;
  }

  it("the tag's nine workspace packages are version 0.18.0", () => {
    for (const name of NINE) {
      const pkg = JSON.parse(fs.readFileSync(path.join(root, "src", "packages", name, "package.json"), "utf8")) as { version: string };
      assert.equal(pkg.version, "0.18.0", name);
    }
  });

  it("core-06: 0.18.0 accepted some coseHex transport spellings and could return unconditional", () => {
    const upper = bag("upper");
    const junk = bag("junk");
    assert.equal(upper.ok, true);
    assert.equal(upper.guarantee, "unconditional");
    assert.equal(upper.findings.includes("hex-not-lowercase"), false);
    assert.equal(junk.ok, true);
    assert.equal(junk.guarantee, "unconditional");
    assert.equal(junk.findings.includes("hex-not-hex"), false);
  });

  it("core-06: a hash claim outside the grammar was already malformed-policy-hash", () => {
    assert.equal(bag("hashClaim").findings.includes("malformed-policy-hash"), true);
  });

  it("core-06: 0.18.0 named a non-finite number 'non-finite number'", () => {
    assert.equal(out.nonFinite, "non-finite number");
  });

  it("core-06 and checkpoint-02: 0.18.0 used a valid-looking pinless anchor", () => {
    assert.equal(bag("pinlessAnchor").findings.includes("receipt-chain-break"), false);
  });

  it("core-06 and checkpoint-02: 0.18.0 derived checkpoint-withheld from a witness body with no issuer pin", () => {
    assert.equal(bag("witnessNoPin").findings.includes("checkpoint-withheld"), true);
  });

  it("core-06 and checkpoint-02: 0.18.0 warned witness-inclusion-not-exercised only for a non-empty list", () => {
    assert.equal(has(bag("emptyList"), "witness-inclusion-not-exercised"), false);
    assert.equal(has(bag("nonEmptyList"), "witness-inclusion-not-exercised"), true);
  });

  it("checkpoint-02: an empty-epoch anchor yields receipt-chain-break on 0.18.0", () => {
    assert.equal(bag("emptyEpoch").findings.includes("receipt-chain-break"), true);
  });

  it("checkpoint-02: 0.18.0 gave step 6 the attested set, empty under an unreadable pin", () => {
    assert.equal(has(bag("step6Empty"), "checkpoint-not-anchored"), false);
    assert.equal(has(bag("step6Match"), "witness-entry-unattributable"), true);
  });

  it("checkpoint-02: 0.18.0 put a presented checkpoint into the pinless set, so a broken one is the chain break", () => {
    const broken = bag("brokenFirst");
    assert.equal(
      broken.findings.includes("checkpoint-total-mismatch") || broken.findings.includes("checkpoint-head-mismatch"),
      true,
      JSON.stringify(broken),
    );
  });

  it("checkpoint-02: a grammar-illegal anchor head yielded receipt-chain-break and checkpoint-head-mismatch when the next window held a receipt", () => {
    const held = bag("anchorHead");
    assert.equal(held.findings.includes("malformed-chain-head-hash"), true);
    assert.equal(held.findings.includes("receipt-chain-break"), true);
    assert.equal(held.findings.includes("checkpoint-head-mismatch"), true);
    const empty = bag("anchorHeadEmpty");
    assert.equal(empty.findings.includes("malformed-chain-head-hash"), true);
    assert.equal(empty.findings.includes("receipt-chain-break"), false);
    assert.equal(empty.findings.includes("checkpoint-head-mismatch"), false);
  });

  it("checkpoint-02: a top-level chainHeadHash outside the grammar was checkpoint-head-mismatch, and a top-level prevCheckpointHash outside the grammar was checkpoint-total-mismatch", () => {
    const head = bag("topHead");
    assert.equal(head.findings.includes("malformed-chain-head-hash"), true);
    assert.equal(head.findings.includes("checkpoint-head-mismatch"), true);
    const prev = bag("topPrev");
    assert.equal(prev.findings.includes("malformed-prev-checkpoint-hash"), true);
    assert.equal(prev.findings.includes("checkpoint-total-mismatch"), true);
  });
});

function runnerSource(): string {
  return `import { audit } from "@cedulon/audit";
import * as cp from "@cedulon/checkpoint";
import * as cose from "@cedulon/cose";
import { canonical } from "@cedulon/core";
import { generateReceiptKeys, receiptHash, signReceipt } from "@cedulon/receipts";
import { generateExtractKeys, signRailExtract } from "@cedulon/x402-adapter";

const H = "a".repeat(64);
const T0 = 1700000000000;
function chain(k, amounts, opt = {}) {
  const t0 = opt.t0 ?? T0;
  const tag = opt.tag ?? "n";
  const outcome = opt.outcome ?? "settled";
  let prev = opt.prev ?? null;
  const out = [];
  amounts.forEach((amount, i) => {
    const s = signReceipt(
      { payer: "p", payee: "q", amount, currency: "USD", policyHash: H, manifestHash: null, noManifest: true, x402PaymentRef: "x402-" + tag + i, timestampMs: t0 + i, nonce: (tag + i).padEnd(16, "-"), prevReceiptHash: prev, outcome },
      k.privateKeyPem,
      k.publicKeyPem,
    );
    out.push(s);
    prev = receiptHash(s);
  });
  return out;
}
const setts = (rs) => rs.map((r) => ({ ref: r.claims.x402PaymentRef, amount: r.claims.amount, currency: r.claims.currency, timestampMs: r.claims.timestampMs }));
const mkCp = (k, receipts, epoch = 1, prev = null, start = T0, end = T0 + 10) => cp.signCheckpoint(cp.buildCheckpointClaims(epoch, receipts, start, end, prev), k.privateKeyPem, k.publicKeyPem);
function rawCp(k, claims) {
  const bytes = cose.signCoseSign1(cp.checkpointToCbor(claims), k.privateKeyPem, cose.CTY_CHECKPOINT);
  return { claims, publicKeyPem: k.publicKeyPem, encoding: "cose", coseHex: Buffer.from(bytes).toString("hex") };
}
function codes(r) {
  return { ok: r.ok, guarantee: r.guarantee, findings: r.findings.map((f) => f.code), warnings: r.warnings.map((f) => f.code) };
}

const k = generateReceiptKeys();
const rail = generateExtractKeys();
const one = chain(k, ["1"], { tag: "u" });
const cOne = mkCp(k, one, 1);
const extract = signRailExtract(
  { accountId: "acct", railId: "rail", windowStartMs: T0, windowEndMs: T0 + 10, settlements: setts(one) },
  rail.privateKeyPem,
  rail.publicKeyPem,
);
const trust = { publicKeyPem: rail.publicKeyPem, accountId: "acct", railId: "rail", windowStartMs: T0, windowEndMs: T0 + 10 };
const pin = { issuerTrust: { publicKeyPem: k.publicKeyPem } };
const full = { receipts: one, checkpoints: [cOne], settlements: setts(one), extract, trust, ...pin };
const result = {};
result.upper = codes(audit({ ...full, receipts: [{ ...one[0], coseHex: one[0].coseHex.toUpperCase() }] }));
result.junk = codes(audit({ ...full, receipts: [{ ...one[0], coseHex: one[0].coseHex + "zz" }] }));
result.hashClaim = codes(audit({ ...full, receipts: [{ ...one[0], claims: { ...one[0].claims, policyHash: "abcd" } }] }));
try { canonical(NaN); result.nonFinite = "no-throw"; } catch (e) { result.nonFinite = e.message; }

const receipts = chain(k, ["1", "2"]);
const c1 = mkCp(k, receipts, 1);
const r2 = chain(k, ["5"], { t0: T0 + 10, prev: receiptHash(receipts[1]), tag: "m" });
const c2 = mkCp(k, r2, 2, cp.checkpointHash(c1), T0 + 10, T0 + 20);
result.pinlessAnchor = codes(audit({ receipts: r2, checkpoints: [c2], settlements: setts(r2), anchorCheckpoint: c1 }));

const wk = cose.fixtureEd25519Pems();
const log = new cp.MemoryTransparencyService(wk);
const ra = cp.anchorCheckpoint(log, c1);
const rb = cp.anchorCheckpoint(log, c2);
const pinW = { witnessTrust: { publicKeyPem: wk.publicKeyPem } };
result.witnessNoPin = codes(audit({ receipts: r2, checkpoints: [c2], settlements: setts(r2), anchorCheckpoint: c1, ...pinW, inclusionReceipts: [ra, rb] }));
result.emptyList = codes(audit({ receipts, checkpoints: [c1], settlements: setts(receipts), ...pinW, inclusionReceipts: [] }));
result.nonEmptyList = codes(audit({ receipts, checkpoints: [c1], settlements: setts(receipts), ...pinW, inclusionReceipts: [ra] }));

const empty = mkCp(k, [], 1);
const cont = chain(k, ["5"], { t0: T0 + 10, prev: receiptHash(receipts[1]), tag: "e" });
const cNext = mkCp(k, cont, 2, cp.checkpointHash(empty), T0 + 10, T0 + 20);
result.emptyEpoch = codes(audit({ receipts: cont, checkpoints: [cNext], settlements: setts(cont), anchorCheckpoint: empty, ...pin }));

const garbage = { issuerTrust: { publicKeyPem: "garbage" } };
result.step6Empty = codes(audit({ receipts, checkpoints: [c1], settlements: setts(receipts), ...garbage, ...pinW, inclusionReceipts: [] }));
result.step6Match = codes(audit({ receipts, checkpoints: [c1], settlements: setts(receipts), ...garbage, ...pinW, inclusionReceipts: [ra] }));

const broken = { ...c1, claims: { ...c1.claims, receiptCount: c1.claims.receiptCount + 1 } };
const genesis = mkCp(k, [], 2, null, T0 + 10, T0 + 20);
result.brokenFirst = codes(audit({ receipts, checkpoints: [broken, genesis], settlements: setts(receipts) }));

const a = rawCp(k, { ...c1.claims, chainHeadHash: c1.claims.chainHeadHash.toUpperCase() });
const cHeld = mkCp(k, r2, 2, cp.checkpointHash(a), T0 + 10, T0 + 20);
const cEmpty = mkCp(k, [], 2, cp.checkpointHash(a), T0 + 10, T0 + 20);
result.anchorHead = codes(audit({ receipts: r2, checkpoints: [cHeld], settlements: setts(r2), anchorCheckpoint: a, ...pin }));
result.anchorHeadEmpty = codes(audit({ receipts: [], checkpoints: [cEmpty], settlements: [], anchorCheckpoint: a, ...pin }));
const headUp = rawCp(k, { ...c1.claims, chainHeadHash: c1.claims.chainHeadHash.toUpperCase() });
result.topHead = codes(audit({ receipts, checkpoints: [headUp], settlements: setts(receipts), ...pin }));
const prevUp = rawCp(k, { ...c2.claims, prevCheckpointHash: c2.claims.prevCheckpointHash.toUpperCase() });
result.topPrev = codes(audit({ receipts: [...receipts, ...r2], checkpoints: [c1, prevUp], settlements: setts([...receipts, ...r2]), ...pin }));
console.log(JSON.stringify(result));
`;
}
