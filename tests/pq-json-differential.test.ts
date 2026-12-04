/**
 * One presented JSON text, two readers. Go is built here with the local
 * toolchain and compared with verifyHybridReceipt / verifyHybridCheckpoint.
 * The assertion is accept or refuse, not the refusal string.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import { verifyHybridCheckpoint } from "@cedulon/checkpoint";
import { signHybridReceipt, verifyHybridReceipt } from "@cedulon/receipts";
import { PQ_V1, ed25519Pair, mlDsa87Pair, readJson, receiptClaims, type PinFile } from "./pq-fixtures.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const goDir = join(root, "tools", "pq-interop");
const buildDir = join(root, "build");
const casePath = join(buildDir, "pq-a4-case.json");
const SEED = 20261204;

const TAGS = [
  "case-",
  "repeat-name",
  "num-dot",
  "num-exp",
  "num-negzero",
  "num-large",
  "surrogate-lone",
  "surrogate-reversed",
  "type-signed",
  "type-unsigned",
  "delete-wrapper",
  "add-wrapper",
  "nested-evidence",
  "whitespace",
  "reorder",
];

const RECEIPT_CLAIMS = [
  "payer",
  "payee",
  "amount",
  "currency",
  "policyHash",
  "manifestHash",
  "noManifest",
  "x402PaymentRef",
  "timestampMs",
  "nonce",
  "prevReceiptHash",
  "outcome",
];

const CHECKPOINT_CLAIMS = [
  "epoch",
  "startMs",
  "endMs",
  "receiptCount",
  "chainHeadHash",
  "totals",
  "prevCheckpointHash",
];

type Role = "receipt" | "checkpoint";

type J =
  | { t: "null" }
  | { t: "bool"; v: boolean }
  | { t: "num"; raw: string }
  | { t: "str"; v: string }
  | { t: "arr"; v: J[] }
  | { t: "obj"; fields: Array<{ key: string; value: J }> };

type Doc = {
  name: string;
  value: unknown;
  raw?: string;
  pins: string;
  role: Role;
};

type DiffCase = {
  name: string;
  text: string;
  pins: string;
  role: Role;
  expect?: boolean;
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function fromValue(v: unknown): J {
  if (v === null) return { t: "null" };
  if (typeof v === "boolean") return { t: "bool", v };
  if (typeof v === "number") {
    if (Object.is(v, -0)) return { t: "num", raw: "-0" };
    return { t: "num", raw: JSON.stringify(v) };
  }
  if (typeof v === "string") return { t: "str", v };
  if (Array.isArray(v)) return { t: "arr", v: v.map(fromValue) };
  if (typeof v === "object") {
    return {
      t: "obj",
      fields: Object.entries(v).map(([key, value]) => ({ key, value: fromValue(value) })),
    };
  }
  throw new Error("json value");
}

function clone(j: J): J {
  switch (j.t) {
    case "null":
      return { t: "null" };
    case "bool":
      return { t: "bool", v: j.v };
    case "num":
      return { t: "num", raw: j.raw };
    case "str":
      return { t: "str", v: j.v };
    case "arr":
      return { t: "arr", v: j.v.map(clone) };
    case "obj":
      return { t: "obj", fields: j.fields.map((f) => ({ key: f.key, value: clone(f.value) })) };
  }
}

function emit(j: J, gap = ""): string {
  const colon = `:${gap}`;
  const comma = `,${gap}`;
  switch (j.t) {
    case "null":
      return "null";
    case "bool":
      return j.v ? "true" : "false";
    case "num":
      return j.raw;
    case "str":
      return JSON.stringify(j.v);
    case "arr":
      return `[${j.v.map((item) => emit(item, gap)).join(comma)}]`;
    case "obj":
      return `{${j.fields.map((f) => `${JSON.stringify(f.key)}${colon}${emit(f.value, gap)}`).join(comma)}}`;
  }
}

function child(j: J, key: string): J {
  if (j.t !== "obj") throw new Error(key);
  const found = j.fields.find((f) => f.key === key);
  if (found === undefined) throw new Error(key);
  return found.value;
}

function walk(j: J, keys: string[]): J {
  let cur = j;
  for (const key of keys) cur = child(cur, key);
  return cur;
}

function parentOf(j: J, keys: string[]): J {
  return walk(j, keys.slice(0, -1));
}

function setAt(j: J, keys: string[], value: J): void {
  const parent = parentOf(j, keys);
  const key = keys[keys.length - 1]!;
  if (parent.t !== "obj") throw new Error(key);
  const found = parent.fields.find((f) => f.key === key);
  if (found === undefined) throw new Error(key);
  found.value = value;
}

function appendAt(j: J, keys: string[], key: string, value: J): void {
  const parent = keys.length === 0 ? j : walk(j, keys);
  if (parent.t !== "obj") throw new Error(key);
  parent.fields.push({ key, value });
}

function renameAt(j: J, keys: string[], from: string, to: string): void {
  const parent = keys.length === 0 ? j : walk(j, keys);
  if (parent.t !== "obj") throw new Error(from);
  const found = parent.fields.find((f) => f.key === from);
  if (found === undefined) throw new Error(from);
  found.key = to;
}

function deleteAt(j: J, keys: string[]): void {
  const parent = parentOf(j, keys);
  const key = keys[keys.length - 1]!;
  if (parent.t !== "obj") throw new Error(key);
  parent.fields = parent.fields.filter((f) => f.key !== key);
}

function reverseAll(j: J): J {
  if (j.t === "arr") return { t: "arr", v: j.v.map(reverseAll) };
  if (j.t !== "obj") return clone(j);
  return { t: "obj", fields: [...j.fields].reverse().map((f) => ({ key: f.key, value: reverseAll(f.value) })) };
}

function obj(): J {
  return { t: "obj", fields: [] };
}

function num(raw: string): J {
  return { t: "num", raw };
}

function str(v: string): J {
  return { t: "str", v };
}

function pemBody(pem: string): string {
  const lines = pem.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (!lines[0]?.startsWith("-----BEGIN ") || !lines[lines.length - 1]?.startsWith("-----END ")) {
    throw new Error("pem");
  }
  return lines.slice(1, -1).join("");
}

describe("presented JSON agrees", () => {
  it("Go and TypeScript give the same answer on each mutation", { timeout: 600_000 }, (t) => {
    const looked = spawnSync("go", ["version"], { encoding: "utf8" });
    if (looked.error && (looked.error as NodeJS.ErrnoException).code === "ENOENT") {
      t.skip("Go is not installed");
      return;
    }
    assert.equal(looked.status, 0, looked.stderr || looked.error?.message);

    mkdirSync(join(buildDir, "go-cache"), { recursive: true });
    mkdirSync(join(buildDir, "go-mod"), { recursive: true });
    mkdirSync(join(buildDir, "go-tmp"), { recursive: true });
    const bin = join(buildDir, process.platform === "win32" ? "pq-interop-a4.exe" : "pq-interop-a4");
    const goEnv = {
      ...process.env,
      GOTOOLCHAIN: "local",
      GOPROXY: "off",
      GOSUMDB: "off",
      GOCACHE: join(buildDir, "go-cache"),
      GOMODCACHE: join(buildDir, "go-mod"),
      GOTMPDIR: join(buildDir, "go-tmp"),
      TEMP: join(buildDir, "go-tmp"),
      TMP: join(buildDir, "go-tmp"),
      TMPDIR: join(buildDir, "go-tmp"),
    };
    const built = spawnSync("go", ["build", "-o", bin, "."], {
      cwd: goDir,
      env: goEnv,
      encoding: "utf8",
    });
    assert.equal(built.status, 0, built.stderr || built.stdout);

    const goPins = join(PQ_V1, "go-pins.json");
    const nodePins = join(PQ_V1, "node-pins.json");
    const docs: Doc[] = [
      { name: "go-hybrid", value: readJson("go-hybrid-receipt.json"), raw: readFileSync(join(PQ_V1, "go-hybrid-receipt.json"), "utf8"), pins: goPins, role: "receipt" },
      { name: "node-hybrid", value: readJson("node-hybrid-receipt.json"), raw: readFileSync(join(PQ_V1, "node-hybrid-receipt.json"), "utf8"), pins: nodePins, role: "receipt" },
      { name: "crit", value: readJson("crit-content-type.json"), raw: readFileSync(join(PQ_V1, "crit-content-type.json"), "utf8"), pins: goPins, role: "receipt" },
      { name: "one-point-zero", value: readJson("hybrid-one-point-zero.json"), raw: readFileSync(join(PQ_V1, "hybrid-one-point-zero.json"), "utf8"), pins: goPins, role: "receipt" },
      { name: "go-vector", value: (readJson("go-vector.json") as { evidence: unknown }).evidence, pins: goPins, role: "receipt" },
    ];
    const checkpoint = structuredClone((readJson("neg-checkpoint-claims.json") as { evidence: { checkpoint: { claims: { receiptCount: number } } } }).evidence);
    checkpoint.checkpoint.claims.receiptCount = 0;
    docs.push({ name: "checkpoint", value: checkpoint, pins: goPins, role: "checkpoint" });

    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const fffdPins = join(buildDir, "pq-a4-fffd-pins.json");
    writeFileSync(fffdPins, `${JSON.stringify({ ed25519SpkiPem: ed.publicKeyPem, mlDsa87SpkiPem: pq.publicKeyPem })}\n`);
    const fffd = signHybridReceipt(
      receiptClaims({ payer: "\uFFFD" }),
      pemSigner(ed.privateKeyPem, ed.publicKeyPem),
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    docs.push({ name: "fffd", value: fffd, pins: fffdPins, role: "receipt" });

    const cases: DiffCase[] = [];
    const add = (name: string, tree: J, doc: Doc, expect?: boolean, gap = ""): void => {
      const text = gap === "" ? emit(tree) : `\n${emit(tree, gap)}\n`;
      cases.push({ name: `${name}-${doc.name}`, text, pins: doc.pins, role: doc.role, expect });
    };

    for (const doc of docs) {
      const base = fromValue(doc.value);
      const roleKey = doc.role;
      const claims = doc.role === "receipt" ? RECEIPT_CLAIMS : CHECKPOINT_CLAIMS;
      add("identity", base, doc, true);
      if (doc.raw !== undefined) {
        cases.push({ name: `identity-raw-${doc.name}`, text: doc.raw, pins: doc.pins, role: doc.role, expect: true });
      }

      const encoding = clone(base);
      appendAt(encoding, [roleKey], "Encoding", str("json"));
      add("case-Encoding-extra", encoding, doc, true);

      const pemObj = clone(base);
      setAt(pemObj, [roleKey, "publicKeyPem"], obj());
      add("type-unsigned-publicKeyPem", pemObj, doc, true);

      const pemLone = clone(base);
      setAt(pemLone, [roleKey, "publicKeyPem"], str("\uD800"));
      add("surrogate-lone-publicKeyPem", pemLone, doc, true);

      for (const key of ["encoding", "coseHex", "signature", "publicKeyPem"]) {
        if (doc.role === "checkpoint" && key === "signature") continue;
        const renamed = clone(base);
        const flipped = key[0]!.toUpperCase() + key.slice(1);
        renameAt(renamed, [roleKey], key, flipped);
        const keep = key === "publicKeyPem";
        add(`case-${key}-rename`, renamed, doc, keep ? true : false);
      }
      for (const key of ["hybrid", "pqCoseHex", roleKey]) {
        const renamed = clone(base);
        renameAt(renamed, [], key, key[0]!.toUpperCase() + key.slice(1));
        add(`case-${key}-rename`, renamed, doc, false);
      }

      const encKeep = clone(base);
      appendAt(encKeep, [roleKey], "encoding", str("cose"));
      add("repeat-name-encoding-cose", encKeep, doc, true);
      const encDrop = clone(base);
      appendAt(encDrop, [roleKey], "encoding", str("json"));
      add("repeat-name-encoding-json", encDrop, doc, false);

      if (doc.role === "receipt") {
        const amount = walk(base, [roleKey, "claims", "amount"]);
        if (amount.t === "str") {
          const same = clone(base);
          appendAt(same, [roleKey, "claims"], "amount", str(amount.v));
          add("repeat-name-amount-same", same, doc, true);
          const other = clone(base);
          appendAt(other, [roleKey, "claims"], "amount", str("999"));
          add("repeat-name-amount-other", other, doc, false);
        }
      }

      const hybridLast = clone(base);
      setAt(hybridLast, ["hybrid"], num("2"));
      appendAt(hybridLast, [], "hybrid", num("1"));
      add("repeat-name-hybrid-last-1", hybridLast, doc, true);
      const hybridFirst = clone(base);
      appendAt(hybridFirst, [], "hybrid", num("2"));
      add("repeat-name-hybrid-last-2", hybridFirst, doc, false);

      const stamp = doc.role === "receipt" ? walk(base, [roleKey, "claims", "timestampMs"]) : undefined;
      if (stamp?.t === "num" && /^-?\d+$/.test(stamp.raw)) {
        const dotted = clone(base);
        setAt(dotted, [roleKey, "claims", "timestampMs"], num(`${stamp.raw}.0`));
        add("num-dot-timestampMs", dotted, doc, true);
        const exp = clone(base);
        setAt(exp, [roleKey, "claims", "timestampMs"], num(`${stamp.raw}e0`));
        add("num-exp-timestampMs", exp, doc, true);
      }
      if (doc.role === "receipt") {
        for (const [name, raw, expect] of [
          ["num-negzero-timestampMs", "-0", false],
          ["num-large-timestampMs", "1e309", false],
          ["num-large-timestampMs-400", "1e400", false],
          ["num-large-timestampMs-tiny", "1e-400", false],
        ] as const) {
          const tree = clone(base);
          setAt(tree, [roleKey, "claims", "timestampMs"], num(raw));
          add(name, tree, doc, expect);
        }
      }
      if (doc.role === "checkpoint") {
        for (const [name, raw, expect] of [
          ["num-negzero-receiptCount", "-0", true],
          ["num-dot-receiptCount", "0.0", true],
          ["num-exp-receiptCount", "0e0", true],
          ["num-large-receiptCount-tiny", "1e-400", true],
          ["num-large-receiptCount", "1e309", false],
          ["num-negzero-epoch", "-0", false],
        ] as const) {
          const tree = clone(base);
          const field = name.includes("epoch") ? "epoch" : "receiptCount";
          setAt(tree, [roleKey, "claims", field], num(raw));
          add(name, tree, doc, expect);
        }
        const sig = clone(base);
        appendAt(sig, [roleKey], "signature", obj());
        add("type-unsigned-signature", sig, doc, true);
      }

      for (const [name, raw, expect] of [
        ["num-dot-hybrid", "1.0", true],
        ["num-exp-hybrid", "1e0", true],
        ["num-negzero-hybrid", "-0", false],
        ["num-large-hybrid", "1e309", false],
      ] as const) {
        const tree = clone(base);
        setAt(tree, ["hybrid"], num(raw));
        add(name, tree, doc, expect);
      }

      if (doc.role === "receipt") {
        const lone = clone(base);
        setAt(lone, [roleKey, "claims", "payer"], str("\uD800"));
        add("surrogate-lone-payer", lone, doc, false);
        const reversed = clone(base);
        setAt(reversed, [roleKey, "claims", "payer"], str("\uDC00\uD800"));
        add("surrogate-reversed-payer", reversed, doc, false);
      }

      const wrong: J[] = [obj(), { t: "arr", v: [] }, { t: "null" }, num("1"), str("x"), { t: "bool", v: false }];
      for (const key of claims) {
        const original = walk(base, [roleKey, "claims", key]);
        for (const value of wrong) {
          if (emit(original) === emit(value)) continue;
          const tree = clone(base);
          setAt(tree, [roleKey, "claims", key], value);
          add(`type-signed-${key}-${value.t}`, tree, doc);
          break;
        }
      }
      for (const key of ["signature", "encoding", "coseHex"]) {
        if (doc.role === "checkpoint" && key === "signature") continue;
        const tree = clone(base);
        setAt(tree, [roleKey, key], obj());
        add(`type-unsigned-${key}`, tree, doc, false);
      }

      for (const key of ["hybrid", roleKey, "pqCoseHex"]) {
        const tree = clone(base);
        deleteAt(tree, [key]);
        add(`delete-wrapper-${key}`, tree, doc, false);
      }
      const extra = clone(base);
      appendAt(extra, [], "extra", { t: "bool", v: true });
      add("add-wrapper-extra", extra, doc, false);
      const nested = clone(base);
      appendAt(nested, [], "evidence", obj());
      add("nested-evidence", nested, doc, false);
      add("whitespace", base, doc, true, " ");
      add("reorder", reverseAll(base), doc, true);
    }

    const outer = fromValue(readJson("neg-outer-evidence.json"));
    deleteAt(outer, ["hybrid"]);
    cases.push({
      name: "delete-wrapper-outer-hybrid",
      text: emit(outer),
      pins: goPins,
      role: "receipt",
      expect: false,
    });

    const rand = mulberry32(SEED);
    const receipts = docs.filter((doc) => doc.role === "receipt");
    const seedWrong: J[] = [obj(), { t: "arr", v: [] }, { t: "null" }, num("0"), str("nope"), { t: "bool", v: true }];
    for (let i = 0; i < 200; i += 1) {
      const doc = receipts[Math.floor(rand() * receipts.length)]!;
      const key = RECEIPT_CLAIMS[Math.floor(rand() * RECEIPT_CLAIMS.length)]!;
      const value = seedWrong[Math.floor(rand() * seedWrong.length)]!;
      const tree = fromValue(doc.value);
      setAt(tree, ["receipt", "claims", key], value);
      cases.push({
        name: `seed-${i}-type-signed-${key}`,
        text: emit(tree),
        pins: doc.pins,
        role: "receipt",
      });
    }

    const goPinsJson = JSON.parse(readFileSync(goPins, "utf8")) as PinFile;
    const barePath = join(buildDir, "pq-a4-spki-bare.json");
    const leadPath = join(buildDir, "pq-a4-spki-lead.json");
    writeFileSync(
      barePath,
      `${JSON.stringify({ ed25519SpkiPem: pemBody(goPinsJson.ed25519SpkiPem), mlDsa87SpkiPem: pemBody(goPinsJson.mlDsa87SpkiPem) })}\n`,
    );
    writeFileSync(
      leadPath,
      `${JSON.stringify({ ed25519SpkiPem: `# test\n${goPinsJson.ed25519SpkiPem}`, mlDsa87SpkiPem: goPinsJson.mlDsa87SpkiPem })}\n`,
    );
    const goRaw = readFileSync(join(PQ_V1, "go-hybrid-receipt.json"), "utf8");
    cases.push({ name: "spki-bare-base64", text: goRaw, pins: barePath, role: "receipt", expect: true });
    cases.push({ name: "spki-leading-text", text: goRaw, pins: leadPath, role: "receipt", expect: false });

    console.log(`pq json differential mutations: ${cases.length}`);
    assert.ok(cases.length >= 500, `mutations ${cases.length}`);
    for (const tag of TAGS) {
      assert.equal(cases.some((item) => item.name.includes(tag)), true, tag);
    }

    const policies = new Map<string, HybridPolicy | null>();
    const policyFor = (pinsPath: string): HybridPolicy | null => {
      const cached = policies.get(pinsPath);
      if (cached !== undefined) return cached;
      let pins: PinFile;
      try {
        pins = JSON.parse(readFileSync(pinsPath, "utf8")) as PinFile;
      } catch {
        policies.set(pinsPath, null);
        return null;
      }
      const created = createHybridPolicy({
        mode: "hybrid",
        issuerId: "pq-json",
        receiptPairs: [{ ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem }],
        checkpointPairs: [{ ed25519Spki: pins.ed25519SpkiPem, mlDsa87Spki: pins.mlDsa87SpkiPem }],
      });
      const policy = created.ok ? created.policy : null;
      policies.set(pinsPath, policy);
      return policy;
    };

    const bad: string[] = [];
    for (const item of cases) {
      let ts = false;
      try {
        const policy = policyFor(item.pins);
        if (policy !== null) {
          const evidence = JSON.parse(item.text) as unknown;
          const result = item.role === "checkpoint" ? verifyHybridCheckpoint(evidence, policy) : verifyHybridReceipt(evidence, policy);
          ts = result.ok;
        }
      } catch {
        ts = false;
      }
      writeFileSync(casePath, item.text);
      const ran = spawnSync(bin, ["verify", "-receipt", casePath, "-pins", item.pins, "-role", item.role], {
        encoding: "utf8",
        env: goEnv,
        timeout: 30_000,
      });
      const go = ran.status === 0;
      const goErr = (ran.stderr || ran.stdout || ran.error?.message || "").trim();
      if (go !== ts || (item.expect !== undefined && go !== item.expect)) {
        const line = `${item.name}: go=${go} ts=${ts}${item.expect === undefined ? "" : ` expect=${item.expect}`} goErr=${goErr}`;
        bad.push(line);
        console.error(line);
      }
    }
    assert.equal(bad.length, 0, bad.slice(0, 30).join("\n"));
  });
});
