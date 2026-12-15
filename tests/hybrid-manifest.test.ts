import { createHash } from "node:crypto";
import { strict as assert } from "node:assert";
import { describe, it } from "node:test";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

import {
  CBOR_MAX_BYTES,
  CTY_MANIFEST,
  HybridPolicy,
  cborMap,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  encodeCbor,
  hexToBytes,
  isCborMap,
  mapGet,
  pemPqSigner,
  pemSigner,
  signCoseSign1,
  signPqCoseSign1,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import * as manifestPackage from "@cedulon/manifest";
import {
  generateManifestKeys,
  manifestHash,
  signManifest,
  verifyManifest,
  type HybridManifest,
  type TradeManifestBody,
} from "@cedulon/manifest";
import { signHybridReceipt } from "@cedulon/receipts";
import { mlDsa87Pair, receiptClaims, requirePositiveRuntime } from "./pq-fixtures.ts";

// Read through the namespace so that each case below fails on its own where
// the package does not export these names.
const { signHybridManifest, verifyHybridManifest } = manifestPackage;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const BODY: TradeManifestBody = {
  description: "hybrid manifest terms",
  amount: "125",
  currency: "USD",
  acceptanceCriteriaHash: createHash("sha256").update("hybrid manifest acceptance").digest("hex"),
  cancelCondition: "none",
  expiresAtMs: 1_900_000_000_000,
};

type KeyPair = { publicKeyPem: string; privateKeyPem: string };
type Issuer = { ed: KeyPair; pq: KeyPair; signer: Signer; pqSigner: PqSigner };

function issuer(): Issuer {
  const ed = generateManifestKeys();
  const pq = mlDsa87Pair();
  return {
    ed,
    pq,
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
  };
}

function pin(ed: KeyPair, pq: KeyPair) {
  return { ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem };
}

function policyOf(
  receiptPairs: Array<ReturnType<typeof pin>>,
  checkpointPairs: Array<ReturnType<typeof pin>> = receiptPairs,
): HybridPolicy {
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "manifest-issuer", receiptPairs, checkpointPairs });
  assert.equal(created.ok, true, created.ok ? "" : `${created.code}: ${created.detail}`);
  return (created as { ok: true; policy: HybridPolicy }).policy;
}

function refusal(code: string, detail: string) {
  return { ok: false, code, detail };
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

let shared: { honest: Issuer; policy: HybridPolicy; signed: HybridManifest } | undefined;

/** One issuer, its policy and one signed hybrid manifest, made once for the file. */
function fixture(): { honest: Issuer; policy: HybridPolicy; signed: HybridManifest } {
  if (shared === undefined) {
    const honest = issuer();
    const policy = policyOf([pin(honest.ed, honest.pq)]);
    shared = { honest, policy, signed: signHybridManifest(BODY, honest.signer, honest.pqSigner) };
  }
  return shared;
}

/** A deep copy as plain JSON data: each case changes its own copy. */
function copyOf<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

describe("hybrid manifest: accepted under its pair, the classic manifest refused", () => {
  it("verifyHybridManifest accepts a manifest from signHybridManifest under its pair", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    assert.deepEqual(verifyHybridManifest(signed, policy), { ok: true });
  });

  it("verifyHybridManifest refuses the classic SignedManifest of the same pair as pq-signature-missing / legacy-object", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const classic = signManifest(BODY, honest.ed.privateKeyPem, honest.ed.publicKeyPem);
    assert.equal(verifyManifest(classic, honest.ed.publicKeyPem), true);
    assert.deepEqual(verifyHybridManifest(classic, policy), refusal("pq-signature-missing", "legacy-object"));
  });

  it("a wrapper with pqCoseHex removed is pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const stripped: Record<string, unknown> = copyOf(signed);
    delete stripped.pqCoseHex;
    assert.deepEqual(verifyHybridManifest(stripped, policy), refusal("pq-signature-missing", "pq-absent"));
  });

  it("a wrapper with pqCoseHex as the empty string is pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), pqCoseHex: "" }, policy),
      refusal("pq-signature-missing", "pq-absent"),
    );
  });
});

describe("hybrid manifest: the HybridAuditInput type", () => {
  // TypeScript names files with forward slashes on every platform; join() gives backslashes on Windows.
  const probeFile = join(root, "tests", "hybrid-manifest-type-probe.ts").replaceAll("\\", "/");
  const probeLines = [
    'import type { HybridAuditInput } from "@cedulon/audit";',
    'import { signHybridManifest, signManifest, type HybridManifest } from "@cedulon/manifest";',
    "declare const fromSigner: ReturnType<typeof signHybridManifest>;",
    "declare const classic: ReturnType<typeof signManifest>;",
    "export const named: HybridManifest = fromSigner;",
    "export const withHybrid: HybridAuditInput = { receipts: [], checkpoints: [], manifest: fromSigner };",
    "export const withClassic: HybridAuditInput = { receipts: [], checkpoints: [], manifest: classic };",
  ];
  const hybridLine = probeLines.findIndex((line) => line.startsWith("export const withHybrid"));
  let found: Array<{ code: number; line: number }> | undefined;

  /** The diagnostics `tsc` gives on the probe, compiled with the repository's tsconfig.json. */
  function diagnostics(): Array<{ code: number; line: number }> {
    if (found !== undefined) return found;
    const config = ts.readConfigFile(join(root, "tsconfig.json"), ts.sys.readFile);
    const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, root);
    const source = probeLines.join("\n");
    const host = ts.createCompilerHost(parsed.options);
    const readSource = host.getSourceFile.bind(host);
    host.getSourceFile = (name, language, onError, create) =>
      name === probeFile ? ts.createSourceFile(name, source, language) : readSource(name, language, onError, create);
    const fileExists = host.fileExists.bind(host);
    host.fileExists = (name) => name === probeFile || fileExists(name);
    const program = ts.createProgram([probeFile], parsed.options, host);
    const file = program.getSourceFile(probeFile);
    assert.ok(file);
    found = ts.getPreEmitDiagnostics(program, file).map((d) => ({
      code: d.code,
      line: d.file !== undefined && d.start !== undefined ? d.file.getLineAndCharacterOfPosition(d.start).line : -1,
    }));
    return found;
  }

  it("a HybridManifest from signHybridManifest does not compile as the manifest of HybridAuditInput (TS2739)", () => {
    const onLine = diagnostics().filter((d) => d.line === hybridLine);
    assert.deepEqual(onLine.map((d) => d.code), [2739]);
  });

  it("a SignedManifest compiles as the manifest of HybridAuditInput, and the probe has no other error", () => {
    const elsewhere = diagnostics().filter((d) => d.line !== hybridLine);
    assert.deepEqual(elsewhere, []);
  });
});

describe("hybrid manifest: the full pair decides", () => {
  it("a PQ half by another ML-DSA-87 key is issuer-key-mismatch / kid, beside its own pair accepted", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const other = issuer();
    const signed = signHybridManifest(BODY, honest.signer, other.pqSigner);
    assert.deepEqual(verifyHybridManifest(signed, policyOf([pin(honest.ed, other.pq)])), { ok: true });
    assert.deepEqual(verifyHybridManifest(signed, policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("a mixed pair is refused: each half is pinned, but in two different pairs", () => {
    if (!requirePositiveRuntime()) return;
    const a = issuer();
    const b = issuer();
    const mixed = signHybridManifest(BODY, a.signer, b.pqSigner);
    const twoPairs = policyOf([pin(a.ed, a.pq), pin(b.ed, b.pq)]);
    assert.deepEqual(verifyHybridManifest(mixed, twoPairs), refusal("issuer-key-mismatch", "kid"));
  });

  it("a classic half by another Ed25519 key is issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const other = issuer();
    const signed = signHybridManifest(BODY, other.signer, honest.pqSigner);
    assert.deepEqual(verifyHybridManifest(signed, policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("only the receipt role pins a manifest issuer: the pair pinned as a checkpoint pair alone is refused", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, signed } = fixture();
    const other = issuer();
    const checkpointOnly = policyOf([pin(other.ed, other.pq)], [pin(honest.ed, honest.pq)]);
    assert.deepEqual(verifyHybridManifest(signed, checkpointOnly), refusal("issuer-key-mismatch", "kid"));
  });
});

describe("hybrid manifest: trust comes from the caller, not the input", () => {
  it("a HybridPolicy carried on the wrapper is refused by name, beside the same manifest without it", () => {
    if (!requirePositiveRuntime()) return;
    const { policy } = fixture();
    const attacker = issuer();
    const forged = signHybridManifest(BODY, attacker.signer, attacker.pqSigner);
    const carried = policyOf([pin(attacker.ed, attacker.pq)]);
    assert.deepEqual(verifyHybridManifest(forged, policy), refusal("issuer-key-mismatch", "kid"));
    assert.deepEqual(
      verifyHybridManifest({ ...forged, policy: carried }, policy),
      refusal("pq-suite-mismatch", "wrapper-members"),
    );
  });

  it("a pair carried inside the classic manifest is refused by name", () => {
    if (!requirePositiveRuntime()) return;
    const { policy } = fixture();
    const attacker = issuer();
    const forged = signHybridManifest(BODY, attacker.signer, attacker.pqSigner);
    const withPair = { ...forged, receipt: { ...forged.receipt, receiptPairs: [pin(attacker.ed, attacker.pq)] } };
    assert.deepEqual(verifyHybridManifest(withPair, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("the carried publicKeyPem is not the trust decision: rewritten, the honest manifest is still accepted", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const attacker = issuer();
    const rewritten = { ...signed, receipt: { ...signed.receipt, publicKeyPem: attacker.ed.publicKeyPem } };
    assert.deepEqual(verifyHybridManifest(rewritten, policy), { ok: true });
  });

  it("a forged manifest that carries the honest publicKeyPem is still issuer-key-mismatch / kid", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const attacker = issuer();
    const forged = signHybridManifest(BODY, attacker.signer, attacker.pqSigner);
    const disguised = { ...forged, receipt: { ...forged.receipt, publicKeyPem: honest.ed.publicKeyPem } };
    assert.deepEqual(verifyHybridManifest(disguised, policy), refusal("issuer-key-mismatch", "kid"));
  });

  it("a policy not built by createHybridPolicy is hybrid-policy-invalid before the evidence is read", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    let traps = 0;
    const counted = new Proxy(copyOf(signed), {
      ownKeys(target) {
        traps += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, key) {
        traps += 1;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
      get(target, key, receiver) {
        traps += 1;
        return Reflect.get(target, key, receiver);
      },
      has(target, key) {
        traps += 1;
        return Reflect.has(target, key);
      },
    });
    const forms: unknown[] = [{}, JSON.parse(JSON.stringify(policy)), Object.create(HybridPolicy.prototype), undefined];
    for (const form of forms) {
      assert.deepEqual(
        verifyHybridManifest(counted, form as HybridPolicy),
        refusal("hybrid-policy-invalid", "policy"),
      );
    }
    assert.equal(traps, 0);
  });
});

describe("hybrid manifest: plain data, each member read once", () => {
  it("a proxied manifest is read once per member, with no get trap, and accepted like the plain one", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const reads: string[] = [];
    const counted = <T extends object>(target: T, name: string): T =>
      new Proxy(target, {
        ownKeys(t) {
          reads.push(`${name}:ownKeys`);
          return Reflect.ownKeys(t);
        },
        getOwnPropertyDescriptor(t, key) {
          reads.push(`${name}:descriptor:${String(key)}`);
          return Reflect.getOwnPropertyDescriptor(t, key);
        },
        get(t, key, receiver) {
          reads.push(`${name}:get:${String(key)}`);
          return Reflect.get(t, key, receiver);
        },
        has(t, key) {
          reads.push(`${name}:has:${String(key)}`);
          return Reflect.has(t, key);
        },
      });
    const plain = copyOf(signed);
    const evidence = counted({ ...plain, receipt: counted(plain.receipt, "receipt") }, "wrapper");
    assert.deepEqual(verifyHybridManifest(evidence, policy), { ok: true });
    assert.deepEqual(reads, [
      "wrapper:ownKeys",
      "wrapper:descriptor:hybrid",
      "wrapper:descriptor:receipt",
      "wrapper:descriptor:pqCoseHex",
      "receipt:ownKeys",
      "receipt:descriptor:body",
      "receipt:descriptor:signature",
      "receipt:descriptor:publicKeyPem",
      "receipt:descriptor:encoding",
      "receipt:descriptor:coseHex",
    ]);
  });

  it("a getter on the wrapper's pqCoseHex is never called and is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    let calls = 0;
    const pq = signed.pqCoseHex;
    const evidence = { hybrid: 1, receipt: copyOf(signed.receipt) };
    Object.defineProperty(evidence, "pqCoseHex", {
      enumerable: true,
      get() {
        calls += 1;
        return pq;
      },
    });
    assert.deepEqual(verifyHybridManifest(evidence, policy), refusal("pq-suite-mismatch", "wrapper-members"));
    assert.equal(calls, 0);
  });

  it("a getter on the classic manifest's coseHex is never called and is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    let calls = 0;
    const inner: Record<string, unknown> = copyOf(signed.receipt);
    const classicHex = inner.coseHex;
    delete inner.coseHex;
    Object.defineProperty(inner, "coseHex", {
      enumerable: true,
      get() {
        calls += 1;
        return classicHex;
      },
    });
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), receipt: inner }, policy),
      refusal("pq-suite-mismatch", "wrapper-members"),
    );
    assert.equal(calls, 0);
  });

  it("a non-enumerable own pqCoseHex is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const evidence = { hybrid: 1, receipt: copyOf(signed.receipt) };
    Object.defineProperty(evidence, "pqCoseHex", { enumerable: false, value: signed.pqCoseHex });
    assert.deepEqual(verifyHybridManifest(evidence, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("a symbol key on the wrapper or on the classic manifest is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const marker = Symbol("extra");
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), [marker]: 1 }, policy),
      refusal("pq-suite-mismatch", "wrapper-members"),
    );
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), receipt: { ...copyOf(signed.receipt), [marker]: 1 } }, policy),
      refusal("pq-suite-mismatch", "wrapper-members"),
    );
  });

  it("a pqCoseHex held on the prototype is not the PQ half: pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const evidence = Object.assign(Object.create({ pqCoseHex: signed.pqCoseHex }) as object, {
      hybrid: 1,
      receipt: copyOf(signed.receipt),
    });
    assert.deepEqual(verifyHybridManifest(evidence, policy), refusal("pq-signature-missing", "pq-absent"));
  });

  it("a pqCoseHex on Object.prototype is not the PQ half of a stripped wrapper", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const stripped = { hybrid: 1, receipt: copyOf(signed.receipt) };
    Object.defineProperty(Object.prototype, "pqCoseHex", { configurable: true, value: signed.pqCoseHex });
    try {
      assert.deepEqual(verifyHybridManifest(stripped, policy), refusal("pq-signature-missing", "pq-absent"));
    } finally {
      delete (Object.prototype as Record<string, unknown>).pqCoseHex;
    }
  });

  it("a proxy whose ownKeys trap throws is wrapper-members, not a thrown error", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const hostile = new Proxy(copyOf(signed), {
      ownKeys() {
        throw new Error("ownKeys trap");
      },
    });
    assert.deepEqual(verifyHybridManifest(hostile, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("a proxy whose getOwnPropertyDescriptor trap throws is wrapper-members, not a thrown error", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const hostile = new Proxy(copyOf(signed), {
      getOwnPropertyDescriptor() {
        throw new Error("descriptor trap");
      },
    });
    assert.deepEqual(verifyHybridManifest(hostile, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("a proxied classic manifest whose ownKeys trap throws is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const inner = new Proxy(copyOf(signed.receipt), {
      ownKeys() {
        throw new Error("ownKeys trap");
      },
    });
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), receipt: inner }, policy),
      refusal("pq-suite-mismatch", "wrapper-members"),
    );
  });

  it("a proxy that lists a member it does not hold is wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    const { pqCoseHex: _dropped, ...rest } = copyOf(signed);
    const lying = new Proxy(rest, {
      ownKeys(target) {
        return [...Reflect.ownKeys(target), "pqCoseHex"];
      },
    });
    assert.deepEqual(verifyHybridManifest(lying, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("a pqCoseHex answered only by a get trap is not the PQ half: pq-signature-missing / pq-absent", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    let gets = 0;
    const { pqCoseHex, ...rest } = copyOf(signed);
    const virtual = new Proxy(rest, {
      get(target, key, receiver) {
        gets += 1;
        return key === "pqCoseHex" ? pqCoseHex : Reflect.get(target, key, receiver);
      },
    });
    assert.deepEqual(verifyHybridManifest(virtual, policy), refusal("pq-signature-missing", "pq-absent"));
    assert.equal(gets, 0);
  });

  it("a value that is not an object is pq-suite-mismatch / wrapper-type", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    for (const value of [null, undefined, "manifest", 1, [copyOf(signed)]]) {
      assert.deepEqual(verifyHybridManifest(value, policy), refusal("pq-suite-mismatch", "wrapper-type"));
    }
  });
});

describe("hybrid manifest: content type and payload", () => {
  it("the halves of a hybrid receipt of the same pair, in the manifest form, are pq-suite-mismatch / content-type", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy, signed } = fixture();
    const receipt = signHybridReceipt(receiptClaims(), honest.signer, honest.pqSigner);
    const halves = {
      hybrid: 1,
      receipt: { ...copyOf(signed.receipt), coseHex: receipt.receipt.coseHex, signature: receipt.receipt.signature },
      pqCoseHex: receipt.pqCoseHex,
    };
    assert.deepEqual(verifyHybridManifest(halves, policy), refusal("pq-suite-mismatch", "content-type"));
  });

  it("a hybrid receipt as it is signed is not the manifest form: pq-suite-mismatch / wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const receipt = signHybridReceipt(receiptClaims(), honest.signer, honest.pqSigner);
    assert.deepEqual(verifyHybridManifest(receipt, policy), refusal("pq-suite-mismatch", "wrapper-members"));
  });

  it("a payload that is not a manifest claim set is pq-suite-mismatch / claims, as verifyManifest refuses it", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy, signed } = fixture();
    const cose = signCoseSign1(encodeCbor(cborMap([[1, "not a manifest"]])), honest.signer, CTY_MANIFEST);
    const pq = signPqCoseSign1(cose, honest.pqSigner, CTY_MANIFEST);
    const msg = decodeCoseSign1(cose);
    const receipt = {
      ...copyOf(signed.receipt),
      coseHex: hex(cose),
      signature: Buffer.from(msg.signature).toString("base64"),
    };
    assert.equal(verifyManifest(receipt, honest.ed.publicKeyPem), false);
    assert.deepEqual(
      verifyHybridManifest({ hybrid: 1, receipt, pqCoseHex: hex(pq) }, policy),
      refusal("pq-suite-mismatch", "claims"),
    );
  });

  it("the unsigned body is not an acceptance condition: rewritten, the manifest is accepted, as by verifyManifest", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy, signed } = fixture();
    const rewritten = { ...signed, receipt: { ...signed.receipt, body: { ...signed.receipt.body, amount: "99" } } };
    assert.equal(verifyManifest(rewritten.receipt, honest.ed.publicKeyPem), true);
    assert.deepEqual(verifyHybridManifest(rewritten, policy), { ok: true });
  });
});

describe("hybrid manifest: the per-envelope cap", () => {
  // The cap of each envelope is twice the CBOR byte bound, in hex digits.
  const overCap = "z".repeat(2 * CBOR_MAX_BYTES + 1);

  it("a pqCoseHex over the per-envelope cap is refused on its length, before it is scanned", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), pqCoseHex: overCap }, policy),
      refusal("pq-signature-bad", "pq-hex-too-long"),
    );
  });

  it("a classic coseHex over the per-envelope cap is refused on its length, before it is scanned", () => {
    if (!requirePositiveRuntime()) return;
    const { policy, signed } = fixture();
    assert.deepEqual(
      verifyHybridManifest({ ...copyOf(signed), receipt: { ...copyOf(signed.receipt), coseHex: overCap } }, policy),
      refusal("pq-suite-mismatch", "classic-hex-too-long"),
    );
  });
});

describe("hybrid manifest: the classic half and its octets", () => {
  it("the classic half is the manifest signManifest returns for the same body and Ed25519 key", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, signed } = fixture();
    const classic = signManifest(BODY, honest.ed.privateKeyPem, honest.ed.publicKeyPem);
    assert.deepEqual(signed.receipt, classic);
    assert.equal(manifestHash(signed.receipt), manifestHash(classic));
  });

  it("manifestHash of the classic half is SHA-256 of the classic COSE octets, not of the PQ half", () => {
    if (!requirePositiveRuntime()) return;
    const { signed } = fixture();
    const classicOctets = hexToBytes(signed.receipt.coseHex);
    assert.equal(manifestHash(signed.receipt), createHash("sha256").update(classicOctets).digest("hex"));
    assert.notEqual(
      manifestHash(signed.receipt),
      createHash("sha256").update(hexToBytes(signed.pqCoseHex)).digest("hex"),
    );
  });

  it("the PQ half's pair digest is SHA-384 of the classic COSE octets", () => {
    if (!requirePositiveRuntime()) return;
    const { signed } = fixture();
    const header = decodeCbor(decodeCoseSign1(hexToBytes(signed.pqCoseHex)).protectedHeader);
    assert.ok(isCborMap(header));
    const pair = mapGet(header, "cedulon-pair");
    assert.ok(Array.isArray(pair) && pair.length === 3);
    const digest = createHash("sha384").update(hexToBytes(signed.receipt.coseHex)).digest();
    assert.equal(hex(pair[2] as Uint8Array), digest.toString("hex"));
  });

  it("both halves carry the manifest content type", () => {
    if (!requirePositiveRuntime()) return;
    const { signed } = fixture();
    for (const coseHex of [signed.receipt.coseHex, signed.pqCoseHex]) {
      const header = decodeCbor(decodeCoseSign1(hexToBytes(coseHex)).protectedHeader);
      assert.ok(isCborMap(header));
      assert.equal(mapGet(header, 3), CTY_MANIFEST);
    }
  });
});

describe("hybrid manifest: the signer", () => {
  it("refuses the bodies signManifest refuses, with the same error", () => {
    if (!requirePositiveRuntime()) return;
    const { honest } = fixture();
    const bad: TradeManifestBody[] = [
      { ...BODY, amount: "01" },
      { ...BODY, acceptanceCriteriaHash: "ABC" },
      { ...BODY, expiresAtMs: -1 },
      { ...BODY, description: 7 as unknown as string },
    ];
    for (const body of bad) {
      let classicError = "";
      try {
        signManifest(body, honest.ed.privateKeyPem, honest.ed.publicKeyPem);
      } catch (err) {
        classicError = (err as Error).message;
      }
      assert.notEqual(classicError, "");
      assert.throws(() => signHybridManifest(body, honest.signer, honest.pqSigner), { message: classicError });
    }
  });

  it("reads each body member once", () => {
    if (!requirePositiveRuntime()) return;
    const { honest, policy } = fixture();
    const calls: string[] = [];
    const body = { ...BODY } as Record<string, unknown>;
    for (const name of Object.keys(BODY)) {
      const value = body[name];
      Object.defineProperty(body, name, {
        enumerable: true,
        get() {
          calls.push(name);
          return value;
        },
      });
    }
    const signed = signHybridManifest(body as TradeManifestBody, honest.signer, honest.pqSigner);
    assert.deepEqual(calls, Object.keys(BODY));
    assert.deepEqual(verifyHybridManifest(signed, policy), { ok: true });
  });

  it("a PQ signer that returns a bad signature is pq-signer-failed, and nothing is returned", () => {
    if (!requirePositiveRuntime()) return;
    const { honest } = fixture();
    const broken: PqSigner = {
      alg: -50,
      publicKeyPem: honest.pqSigner.publicKeyPem,
      sign: () => new Uint8Array(4627),
    };
    assert.throws(() => signHybridManifest(BODY, honest.signer, broken), { message: "pq-signer-failed" });
  });
});
