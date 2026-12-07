import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, verify } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  COSE_ALG_ML_DSA_87,
  CTY_CHECKPOINT,
  CTY_DECISION,
  CTY_INCLUSION,
  CTY_MANIFEST,
  CTY_RECEIPT,
  coseDecodeRefusal,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  decodeProtectedHeader,
  hexToBytes,
  isCborMap,
  kidFromPublicKeyPem,
  mapGet,
  pemPqSigner,
  pemSigner,
  pqProbeStatus,
  pqRuntimeAccounting,
  sigStructure,
  signCoseSign1,
  signPqCoseSign1,
  verifyCoseSign1,
  type HybridPolicy,
  type PqSigner,
} from "@cedulon/cose";
import { ambiguousRoleKid } from "../packages/cose/dist/pq-policy.js";
import { parseMlDsa87Private, parsePublicSpki } from "../packages/cose/dist/pq-spki.js";
import {
  PQ_PROBE_MESSAGE_HEX,
  PQ_PROBE_SIGNATURE_HEX,
  PQ_PROBE_SPKI_DER_HEX,
} from "../packages/cose/dist/pq-probe-vector.js";
import {
  PQ_RUNTIME,
  PQ_V1,
  ed25519Pair,
  goPins,
  mlDsa87Pair,
  pemOf,
  readJson,
  receiptClaims,
  requirePositiveRuntime,
} from "./pq-fixtures.ts";
import { buildCheckpointClaims, signHybridCheckpoint } from "@cedulon/checkpoint";
import { verifyReceipt, verifyHybridReceipt, signHybridReceipt, type SpendReceiptClaims } from "@cedulon/receipts";

function pairOf(ed: string, pq: string) {
  return { ed25519Spki: ed, mlDsa87Spki: pq };
}

function policy(ed: string, pq: string) {
  const pin = pairOf(ed, pq);
  return createHybridPolicy({
    mode: "hybrid",
    issuerId: "issuer-a",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
}

function refusal(value: unknown): { code: string; detail: string } {
  assert.equal(typeof value, "object");
  assert.ok(value !== null);
  const result = value as { ok: boolean; code?: string; detail?: string };
  assert.equal(result.ok, false);
  assert.equal(typeof result.code, "string");
  assert.equal(typeof result.detail, "string");
  return { code: result.code!, detail: result.detail! };
}

describe("hybrid policy", () => {
  it("refuses mode before pins, including pq-only", () => {
    const badPins = { receiptPairs: "no", checkpointPairs: [] };
    for (const mode of ["pq-only", "classic", "PQ", undefined]) {
      const result = refusal(createHybridPolicy({ mode, issuerId: "", ...badPins } as never));
      assert.equal(result.code, "hybrid-policy-invalid");
      assert.equal(result.detail, "mode");
    }
    assert.deepEqual(refusal(createHybridPolicy(null as never)), {
      code: "hybrid-policy-invalid",
      detail: "config-type",
    });
  });

  it("refuses a bad issuer id and an extra config member", () => {
    const pins = goPins();
    const base = {
      mode: "hybrid" as const,
      receiptPairs: [pairOf(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
      checkpointPairs: [pairOf(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem)],
    };
    assert.equal(refusal(createHybridPolicy({ ...base } as never)).detail, "issuer-id");
    assert.equal(refusal(createHybridPolicy({ ...base, issuerId: "" })).detail, "issuer-id");
    assert.equal(refusal(createHybridPolicy({ ...base, issuerId: "bad\nid" })).detail, "issuer-id");
    assert.equal(refusal(createHybridPolicy({ ...base, issuerId: "a".repeat(257) })).detail, "issuer-id");
    assert.equal(
      refusal(createHybridPolicy({ ...base, issuerId: "ok", extra: true } as never)).detail,
      "config-shape",
    );
  });

  it("refuses pin shape before the runtime probe and before import", () => {
    const pins = goPins();
    const pin = pairOf(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem);
    const before = pqRuntimeAccounting();
    const cases: Array<[unknown, string]> = [
      [{ mode: "hybrid", issuerId: "ok" }, "pair-missing"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: "x", checkpointPairs: [pin] }, "pair-type"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: [], checkpointPairs: [pin] }, "pair-empty"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: [pin, pin], checkpointPairs: "x" }, "pair-type"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: [{ ...pin, extra: 1 }], checkpointPairs: [pin] }, "pair-entry"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: [{ ed25519Spki: pin.ed25519Spki }], checkpointPairs: [pin] }, "pair-entry"],
      [{ mode: "hybrid", issuerId: "ok", receiptPairs: [{ ed25519Spki: 1, mlDsa87Spki: pin.mlDsa87Spki }], checkpointPairs: [pin] }, "spki-encoding"],
    ];
    for (const [config, detail] of cases) {
      const result = refusal(createHybridPolicy(config as never));
      assert.equal(result.code, "hybrid-pin-invalid", detail);
      assert.equal(result.detail, detail);
    }
    const sparse: unknown[] = [];
    sparse[1] = pin;
    assert.equal(
      refusal(createHybridPolicy({ mode: "hybrid", issuerId: "ok", receiptPairs: sparse, checkpointPairs: [pin] } as never)).detail,
      "pair-entry",
    );
    const tooMany = Array.from({ length: 33 }, () => ({ nope: true }));
    assert.equal(
      refusal(createHybridPolicy({ mode: "hybrid", issuerId: "ok", receiptPairs: tooMany, checkpointPairs: [pin] } as never)).detail,
      "pair-count",
    );
    const after = pqRuntimeAccounting();
    assert.equal(after.verifyProbeAttempts, before.verifyProbeAttempts);
    assert.equal(after.pinKeyImports, before.pinKeyImports);
    assert.equal(after.verifyProbeCryptoCalls, before.verifyProbeCryptoCalls);
  });

  it("bounds a public pin before decode and rejects a non-canonical envelope", () => {
    const pins = goPins();
    const pin = pairOf(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem);
    const before = pqRuntimeAccounting();
    const tooLong = "A".repeat(4097);
    assert.equal(
      refusal(createHybridPolicy({
        mode: "hybrid",
        issuerId: "ok",
        receiptPairs: [pairOf(tooLong, pin.mlDsa87Spki)],
        checkpointPairs: [pin],
      })).detail,
      "spki-bound",
    );
    assert.equal(
      refusal(createHybridPolicy({
        mode: "hybrid",
        issuerId: "ok",
        receiptPairs: [pairOf("not a pem", pin.mlDsa87Spki)],
        checkpointPairs: [pin],
      })).detail,
      "spki-encoding",
    );
    const trap = Buffer.alloc(2614, 0);
    trap.set(Buffer.from("0609608648016503040313", "hex"), 80);
    assert.equal(
      refusal(createHybridPolicy({
        mode: "hybrid",
        issuerId: "ok",
        receiptPairs: [pairOf(pin.ed25519Spki, trap.toString("base64"))],
        checkpointPairs: [pin],
      })).detail,
      "spki-der",
    );
    assert.equal(
      refusal(createHybridPolicy({
        mode: "hybrid",
        issuerId: "ok",
        receiptPairs: [pairOf(pin.ed25519Spki, pin.ed25519Spki)],
        checkpointPairs: [pin],
      })).detail,
      "spki-der",
    );
    const after = pqRuntimeAccounting();
    assert.equal(after.pinKeyImports, before.pinKeyImports);
    assert.equal(after.verifyProbeAttempts, before.verifyProbeAttempts);
  });

  it("refuses different DERs that share a kid across roles", () => {
    const edA = Buffer.from("ed-receipt");
    const edB = Buffer.from("ed-checkpoint");
    const pqA = Buffer.from("pq-receipt");
    const pqB = Buffer.from("pq-checkpoint");
    const shared = Buffer.from("0011223344556677", "hex");
    const receipt = [{ edDer: edA, pqDer: pqA, edKid: shared, pqKid: Buffer.from("8899aabbccddeeff", "hex") }];
    const checkpoint = [{ edDer: edB, pqDer: pqB, edKid: shared, pqKid: Buffer.from("ffeeddccbbaa9988", "hex") }];
    // Each role alone is one DER per kid. The standalone verifier selects a
    // pair by role, and the audit checks Ed25519 against both roles' keys.
    // Those two answers diverge when the shared kid is left in the policy.
    assert.equal(ambiguousRoleKid(receipt), false);
    assert.equal(ambiguousRoleKid(checkpoint), false);
    assert.equal(ambiguousRoleKid(receipt, checkpoint), true);
    const repeated = [{ edDer: edA, pqDer: pqA, edKid: shared, pqKid: Buffer.from("8899aabbccddeeff", "hex") }];
    assert.equal(ambiguousRoleKid(repeated, repeated), false);
    assert.equal(ambiguousRoleKid([
      { edDer: edA, pqDer: pqA, edKid: Buffer.from("1111111111111111", "hex"), pqKid: shared },
      { edDer: edB, pqDer: pqB, edKid: Buffer.from("2222222222222222", "hex"), pqKid: shared },
    ]), true);
  });

  it("names a kid collision on the synthetic seam and allows the same DER to repeat", () => {
    const edA = Buffer.from("ed-a");
    const edB = Buffer.from("ed-b");
    const pqA = Buffer.from("pq-a");
    const kid = Buffer.from("0011223344556677", "hex");
    const other = Buffer.from("8899aabbccddeeff", "hex");
    assert.equal(ambiguousRoleKid([
      { edDer: edA, pqDer: pqA, edKid: kid, pqKid: kid },
      { edDer: edB, pqDer: pqA, edKid: kid, pqKid: other },
    ]), true);
    assert.equal(ambiguousRoleKid([
      { edDer: edA, pqDer: pqA, edKid: kid, pqKid: kid },
      { edDer: edA, pqDer: Buffer.from("pq-b"), edKid: kid, pqKid: other },
    ]), false);
    const pins = goPins();
    const pin = pairOf(pins.ed25519SpkiPem, pins.mlDsa87SpkiPem);
    const before = pqRuntimeAccounting();
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "rotation",
      receiptPairs: Array.from({ length: 32 }, () => pin),
      checkpointPairs: [pin],
    });
    if (requirePositiveRuntime()) {
      assert.equal(created.ok, true);
      assert.equal(pqRuntimeAccounting().pinKeyImports - before.pinKeyImports, 2);
    } else {
      assert.equal(created.ok, false);
      if (!created.ok) {
        assert.equal(created.code, "pq-unsupported-runtime");
      }
      assert.equal(pqRuntimeAccounting().pinKeyImports, before.pinKeyImports);
    }
  });

  it("accepts canonical base64 SPKI and a random ML-DSA envelope Node can import", () => {
    const pins = goPins();
    const edB64 = pins.ed25519SpkiPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const pqB64 = pins.mlDsa87SpkiPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "b64",
      receiptPairs: [pairOf(edB64, pqB64)],
      checkpointPairs: [pairOf(edB64, pqB64)],
    });
    if (!requirePositiveRuntime()) {
      const result = refusal(created);
      assert.equal(result.code, "pq-unsupported-runtime");
      assert.equal(result.detail, "runtime");
      return;
    }
    assert.equal(created.ok, true);
    const prefix = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
    const der = Buffer.concat([prefix, Buffer.alloc(2592, 7)]);
    assert.equal(der.length, 2614);
    const random = createHybridPolicy({
      mode: "hybrid",
      issuerId: "random-envelope",
      receiptPairs: [pairOf(pins.ed25519SpkiPem, pemOf(der, "PUBLIC KEY"))],
      checkpointPairs: [pairOf(pins.ed25519SpkiPem, pemOf(der, "PUBLIC KEY"))],
    });
    // Node 24.22 createPublicKey accepts any 2592-byte ML-DSA-87 payload.
    assert.equal(random.ok, true);
  });

  it("does not treat a plain object as a prepared policy", () => {
    const before = pqRuntimeAccounting();
    const result = verifyHybridReceipt({ hybrid: 1 }, { issuerId: "plain" } as HybridPolicy);
    assert.deepEqual(result, { ok: false, code: "hybrid-policy-invalid", detail: "policy" });
    assert.equal(pqRuntimeAccounting().verifyProbeAttempts, before.verifyProbeAttempts);
  });
});

describe("PQ signer boundary", () => {
  it("refuses the wrong private type before the signing probe", () => {
    const before = pqRuntimeAccounting();
    const ed448 = generateKeyPairSync("ed448");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    for (const keys of [ed448, rsa]) {
      const message = throws(() => pemPqSigner(
        keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
        keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
      ));
      assert.equal(message, "cose-key-type");
    }
    const ed = ed25519Pair();
    assert.equal(throws(() => pemPqSigner(ed.privateKeyPem, ed.publicKeyPem)), "cose-key-type");
    const after = pqRuntimeAccounting();
    assert.equal(after.signProbeAttempts, before.signProbeAttempts);
    assert.equal(after.privateKeyImports, before.privateKeyImports);
    assert.equal(after.signProbeCryptoCalls, before.signProbeCryptoCalls);
  });

  it("refuses a misdeclared algorithm and a public key that is not ML-DSA-87", () => {
    const before = pqRuntimeAccounting();
    const badAlg = { alg: -49, publicKeyPem: "unused", sign: () => new Uint8Array(4627) } as unknown as PqSigner;
    assert.equal(throws(() => signPq(new Uint8Array([0xa0]), badAlg)), "cose-key-type");
    const badPem = {
      alg: -50 as const,
      publicKeyPem: "not-a-key",
      sign: () => new Uint8Array(4627),
    };
    assert.equal(throws(() => signPq(new Uint8Array([0xa0]), badPem)), "cose-key-type");
    assert.equal(pqRuntimeAccounting().signProbeAttempts, before.signProbeAttempts);
  });

  it("checks a PEM pair against the derived SPKI and a custom signer", () => {
    if (!requirePositiveRuntime()) {
      const pins = goPins();
      const prefix = Buffer.from("3034020100300b060960864801650304031304228020", "hex");
      const pem = pemOf(Buffer.concat([prefix, Buffer.alloc(32, 3)]), "PRIVATE KEY");
      const before = pqRuntimeAccounting();
      assert.equal(throws(() => pemPqSigner(pem, pins.mlDsa87SpkiPem)), "pq-unsupported-runtime");
      assert.equal(pqRuntimeAccounting().privateKeyImports, before.privateKeyImports);
      return;
    }
    const a = mlDsa87Pair();
    const b = mlDsa87Pair();
    const before = pqRuntimeAccounting();
    assert.equal(throws(() => pemPqSigner(a.privateKeyPem, b.publicKeyPem)), "cose-key-mismatch");
    assert.equal(pqRuntimeAccounting().privateKeyImports, before.privateKeyImports + 1);
    const ed = ed25519Pair();
    assert.equal(throws(() => pemSigner(a.privateKeyPem, a.publicKeyPem)), "cose-key-type");
    const claims = receiptClaims();
    const classic = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const throwing: PqSigner = {
      alg: -50,
      publicKeyPem: a.publicKeyPem,
      sign() {
        throw new Error("signer-down");
      },
    };
    let published: unknown = null;
    assert.equal(throws(() => {
      published = signHybrid(claims, classic, throwing);
    }), "pq-signer-failed");
    assert.equal(published, null);
    const short: PqSigner = {
      alg: -50,
      publicKeyPem: a.publicKeyPem,
      sign: () => new Uint8Array(8),
    };
    assert.equal(throws(() => signHybrid(claims, classic, short)), "pq-signer-failed");
    const forged: PqSigner = {
      alg: -50,
      publicKeyPem: a.publicKeyPem,
      sign: () => new Uint8Array(4627),
    };
    assert.equal(throws(() => signHybrid(claims, classic, forged)), "pq-signer-failed");
  });
});

function throws(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    return err instanceof Error ? err.message : "throw";
  }
  assert.fail("expected a throw");
}

function signPq(bytes: Uint8Array, signer: PqSigner): Uint8Array {
  return signPqCoseSign1(bytes, signer, CTY_RECEIPT);
}

function signHybrid(claims: SpendReceiptClaims, classic: ReturnType<typeof pemSigner>, pq: PqSigner) {
  return signHybridReceipt(claims, classic, pq);
}

describe("classic verifier stays Ed25519", () => {
  it("rejects ML-DSA-87 and still verifies the Go receipt's classic half", () => {
    const pins = goPins();
    const hybrid = readJson("go-hybrid-receipt.json") as {
      receipt: { coseHex: string; publicKeyPem: string };
      pqCoseHex: string;
    };
    const pq = hexToBytes(hybrid.pqCoseHex);
    const classic = hexToBytes(hybrid.receipt.coseHex);
    assert.equal(coseDecodeRefusal(pq), null);
    assert.equal(verifyCoseSign1(pq, pins.mlDsa87SpkiPem, CTY_RECEIPT), false);
    assert.equal(verifyCoseSign1(classic, hybrid.receipt.publicKeyPem, CTY_RECEIPT), true);
    assert.equal(verifyReceipt(hybrid.receipt as never), true);
    const header = decodeCbor(decodeCoseSign1(classic).protectedHeader);
    assert.ok(isCborMap(header));
    assert.equal(mapGet(header, "cedulon-pair"), undefined);
    assert.equal(COSE_ALG_ML_DSA_87, -50);
    if (!requirePositiveRuntime()) {
      return;
    }
    const receiptKey = createPublicKey(pins.mlDsa87SpkiPem);
    assert.equal(receiptKey.asymmetricKeyType, "ml-dsa-87");
    const opened = decodeCoseSign1(pq);
    assert.equal(decodeProtectedHeader(opened.protectedHeader).contentType, CTY_RECEIPT);
    assert.equal(
      verify(null, Buffer.from(sigStructure(opened.protectedHeader, opened.payload)), receiptKey, Buffer.from(opened.signature)),
      true,
    );
    const ed = ed25519Pair();
    const ml = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const pqSigner = pemPqSigner(ml.privateKeyPem, ml.publicKeyPem);
    const payload = Uint8Array.from([0xa0]);
    for (const contentType of [CTY_RECEIPT, CTY_CHECKPOINT, CTY_MANIFEST, CTY_DECISION, CTY_INCLUSION]) {
      const classicBytes = signCoseSign1(payload, classicSigner, contentType);
      const pqBytes = signPqCoseSign1(classicBytes, pqSigner, contentType);
      const msg = decodeCoseSign1(pqBytes);
      const protectedHeader = decodeProtectedHeader(msg.protectedHeader);
      assert.equal(protectedHeader.alg, COSE_ALG_ML_DSA_87);
      assert.equal(protectedHeader.contentType, contentType);
      assert.equal(coseDecodeRefusal(pqBytes), null);
      assert.equal(
        verify(null, Buffer.from(sigStructure(msg.protectedHeader, msg.payload)), createPublicKey(ml.publicKeyPem), Buffer.from(msg.signature)),
        true,
        contentType,
      );
      assert.equal(verifyCoseSign1(pqBytes, ml.publicKeyPem, contentType), false, contentType);
    }
  });

  it("embeds the Go probe and rebuilds its Sig_structure from the receipt", () => {
    const probe = readJson("probe.json") as { messageHex: string; signatureHex: string; spkiDerHex: string };
    assert.equal(PQ_PROBE_MESSAGE_HEX, probe.messageHex);
    assert.equal(PQ_PROBE_SIGNATURE_HEX, probe.signatureHex);
    assert.equal(PQ_PROBE_SPKI_DER_HEX, probe.spkiDerHex);
    assert.equal(Buffer.from(probe.signatureHex, "hex").length, 4627);
    const hybrid = readJson("go-hybrid-receipt.json") as { pqCoseHex: string };
    const msg = decodeCoseSign1(hexToBytes(hybrid.pqCoseHex));
    assert.equal(Buffer.from(sigStructure(msg.protectedHeader, msg.payload)).toString("hex"), probe.messageHex);
    const sums = readFileSync(join(PQ_V1, "SHA256SUMS"), "utf8").replace(/\r\n/g, "\n");
    for (const line of sums.split("\n")) {
      if (line === "") continue;
      const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
      assert.ok(match, line);
      const digest = createHash("sha256").update(readFileSync(join(PQ_V1, match![2]!))).digest("hex");
      assert.equal(digest, match![1], match![2]);
    }
    const names = new Set(readdirSync(PQ_V1));
    for (const line of sums.split("\n")) {
      if (line === "") continue;
      names.delete(line.slice(66));
    }
    names.delete("SHA256SUMS");
    assert.deepEqual([...names], []);
  });
});

describe("PEM line endings", () => {
  it("accepts CRLF PUBLIC KEY and PRIVATE KEY text with the same DER", () => {
    const ed = ed25519Pair();
    const pins = goPins();
    for (const [text, kind] of [
      [ed.publicKeyPem, "ed25519"],
      [pins.mlDsa87SpkiPem, "ml-dsa-87"],
    ] as const) {
      const lf = parsePublicSpki(text, kind);
      const crlf = parsePublicSpki(text.replace(/\n/g, "\r\n"), kind);
      assert.equal(lf.ok, true, kind);
      assert.equal(crlf.ok, true, kind);
      if (lf.ok && crlf.ok) {
        assert.equal(lf.der.equals(crlf.der), true, kind);
      }
    }
    if (!requirePositiveRuntime()) {
      return;
    }
    const pq = mlDsa87Pair();
    const privateLf = parseMlDsa87Private(pq.privateKeyPem);
    const privateCrlf = parseMlDsa87Private(pq.privateKeyPem.replace(/\n/g, "\r\n"));
    assert.ok(privateLf);
    assert.ok(privateCrlf);
    assert.equal(privateLf!.equals(privateCrlf!), true);
    const signer = pemPqSigner(pq.privateKeyPem.replace(/\n/g, "\r\n"), pq.publicKeyPem.replace(/\n/g, "\r\n"));
    assert.equal(signer.alg, -50);
  });
});

describe("PQ signing buffer", () => {
  it("verifies the returned COSE from the original header and payload", () => {
    if (!requirePositiveRuntime()) {
      return;
    }
    const ed = ed25519Pair();
    const pq = mlDsa87Pair();
    const classicSigner = pemSigner(ed.privateKeyPem, ed.publicKeyPem);
    const real = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
    const classic = signCoseSign1(Uint8Array.from([0xa0]), classicSigner, CTY_RECEIPT);
    const evil: PqSigner = {
      alg: -50,
      publicKeyPem: real.publicKeyPem,
      sign(bytes) {
        bytes[0] ^= 0xff;
        return real.sign(bytes);
      },
    };
    assert.equal(throws(() => signPqCoseSign1(classic, evil, CTY_RECEIPT)), "pq-signer-failed");
    let published: unknown = null;
    assert.equal(throws(() => {
      published = signHybrid(receiptClaims(), classicSigner, evil);
    }), "pq-signer-failed");
    assert.equal(published, null);
    let checkpoint: unknown = null;
    assert.equal(throws(() => {
      checkpoint = signHybridCheckpoint(buildCheckpointClaims(1, [], 1, 2, null), classicSigner, evil);
    }), "pq-signer-failed");
    assert.equal(checkpoint, null);
  });
});

describe("probe cache", () => {
  it("keeps classic import lazy and caches each probe, including a fault", () => {
    for (const [mode, fault, check] of [
      ["import", undefined, (out: { status: { verify: string; sign: string } }) => {
        assert.deepEqual(out.status, { verify: "untried", sign: "untried" });
      }],
      ["classic", undefined, (out: { ok: boolean; status: { verify: string; sign: string } }) => {
        assert.equal(out.ok, true);
        assert.deepEqual(out.status, { verify: "untried", sign: "untried" });
      }],
      ["fault-verify", "verify", (out: FaultOut) => {
        assert.equal(out.first.code, "pq-unsupported-runtime");
        assert.equal(out.second.code, "pq-unsupported-runtime");
        assert.equal(out.accounting.verifyProbeAttempts, 1);
        assert.equal(out.accounting.verifyProbeCryptoCalls, 0);
        assert.equal(out.accounting.pinKeyImports, 0);
      }],
      ["fault-sign", "sign", (out: SignOut) => {
        assert.equal(out.first, "pq-unsupported-runtime");
        assert.equal(out.second, "pq-unsupported-runtime");
        assert.equal(out.accounting.signProbeAttempts, 1);
        assert.equal(out.accounting.signProbeCryptoCalls, 0);
        assert.equal(out.accounting.privateKeyImports, 0);
      }],
      ["cache-verify", undefined, (out: FaultOut) => {
        assert.equal(out.accounting.verifyProbeAttempts, 1);
        if (PQ_RUNTIME) {
          assert.equal(out.first.ok, true);
          assert.equal(out.second.ok, true);
          assert.equal(out.accounting.verifyProbeCryptoCalls, 1);
        } else {
          assert.equal(out.first.code, "pq-unsupported-runtime");
          assert.equal(out.second.code, "pq-unsupported-runtime");
        }
      }],
      ["cache-sign", undefined, (out: SignOut & { live?: boolean }) => {
        assert.equal(out.accounting.signProbeAttempts, 1);
        if (PQ_RUNTIME) {
          assert.equal(out.first, "");
          assert.equal(out.accounting.privateKeyImports, 2);
          assert.equal(out.accounting.signProbeCryptoCalls, 1);
        } else {
          assert.equal(out.first, "pq-unsupported-runtime");
          assert.equal(out.second, "pq-unsupported-runtime");
          assert.equal(out.accounting.privateKeyImports, 0);
        }
      }],
    ] as const) {
      const out = runChild(mode, fault);
      check(out as never);
    }
    assert.equal(pqProbeStatus().verify === "untried" || pqProbeStatus().verify === "ok" || pqProbeStatus().verify === "unsupported", true);
  });

  it("does not let CEDULON_PQ_PROBE_FAULT change a verdict", () => {
    const env = { ...process.env, CEDULON_PQ_PROBE_FAULT: "both" };
    const res = spawnSync(
      process.execPath,
      ["--experimental-strip-types", fileURLToPath(new URL("./pq-probe-child.ts", import.meta.url)), "cache-verify"],
      { env, encoding: "utf8", cwd: fileURLToPath(new URL("..", import.meta.url)) },
    );
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const out = JSON.parse(res.stdout) as FaultOut;
    if (PQ_RUNTIME) {
      assert.equal(out.first.ok, true);
      assert.equal(out.second.ok, true);
      assert.equal(out.accounting.verifyProbeCryptoCalls, 1);
    } else {
      assert.equal(out.first.code, "pq-unsupported-runtime");
    }
  });
});

type FaultOut = {
  first: { ok: boolean; code?: string };
  second: { ok: boolean; code?: string };
  accounting: ReturnType<typeof pqRuntimeAccounting>;
};

type SignOut = {
  first: string;
  second: string;
  accounting: ReturnType<typeof pqRuntimeAccounting>;
};

function runChild(mode: string, fault?: string): unknown {
  const env = { ...process.env };
  delete env.CEDULON_PQ_PROBE_FAULT;
  const args = ["--experimental-strip-types", fileURLToPath(new URL("./pq-probe-child.ts", import.meta.url)), mode];
  if (fault !== undefined) {
    args.push(fault);
  }
  const res = spawnSync(
    process.execPath,
    args,
    { env, encoding: "utf8", cwd: fileURLToPath(new URL("..", import.meta.url)) },
  );
  assert.equal(res.status, 0, res.stderr || res.stdout);
  return JSON.parse(res.stdout);
}
