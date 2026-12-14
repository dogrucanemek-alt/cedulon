import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AEAD_AES_256_GCM,
  CipherSuite,
  KDF_HKDF_SHA384,
  KEM_MLKEM1024_P384,
  OpenError,
  type AEAD,
  type AEADFactory,
  type KDF,
  type KDFFactory,
} from "hpke";
import {
  AEAD_TAG_LENGTH,
  EK_LENGTH,
  HPKE_AEAD_AES_256_GCM,
  HPKE_KDF_HKDF_SHA384,
  HPKE_KEM_MLKEM1024_P384,
  KEM_PRIVATE_KEY_LENGTH,
  KEM_PUBLIC_KEY_LENGTH,
} from "@cedulon/disclosure-hpke";
import { hpkeSuite } from "../packages/disclosure-hpke/dist/suite.js";
import { hex, requirePositiveHpkeRuntime, toHex } from "./helpers/disclosure-hpke.ts";

type Encryption = { sequenceNumber: number; pt: string; aad: string; nonce: string; ct: string };
type Exported = { exporterContext: string; L: number; exportedValue: string };
type Vector = {
  source: string;
  mode: number;
  kemId: number;
  kdfId: number;
  aeadId: number;
  info: string;
  ikmE: string;
  ikmR: string;
  pkRm: string;
  skRm: string;
  enc: string;
  sharedSecret: string;
  key: string;
  baseNonce: string;
  exporterSecret: string;
  encryptions: Encryption[];
  exports: Exported[];
};

const here = dirname(fileURLToPath(import.meta.url));
/** draft-ietf-hpke-pq-05, Appendix A.6, transcribed field by field. */
const V = JSON.parse(readFileSync(join(here, "fixtures", "hpke-pq-05-a6.json"), "utf8")) as Vector;

function suite(): CipherSuite {
  return new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM);
}

type Log = { expand: Array<{ prk: string; out: string }>; open: Array<{ key: string; nonce: string }> };

/**
 * The same suite with test-only KDF and AEAD wrappers that record what the
 * library's key schedule hands them: each Expand's prk and output, and the
 * key and nonce of each AEAD Open. The real methods do the work.
 */
function recordingSuite(log: Log): CipherSuite {
  const kdf: KDFFactory = () => {
    const real = KDF_HKDF_SHA384();
    return {
      ...real,
      async Expand(this: KDF, prk: Uint8Array, info: Uint8Array, length: number) {
        const out = await real.Expand.call(this, prk, info, length);
        log.expand.push({ prk: toHex(prk), out: toHex(out) });
        return out;
      },
    };
  };
  const aead: AEADFactory = () => {
    const real = AEAD_AES_256_GCM();
    return {
      ...real,
      async Open(this: AEAD, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array) {
        log.open.push({ key: toHex(key), nonce: toHex(nonce) });
        return real.Open.call(this, key, nonce, aad, ct);
      },
    };
  };
  return new CipherSuite(KEM_MLKEM1024_P384, kdf, aead);
}

describe("draft-ietf-hpke-pq-05 A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM)", () => {
  it("is the suite the package uses: Base mode, KEM 0x0051, KDF 0x0002, AEAD 0x0002", () => {
    assert.equal(V.mode, 0);
    assert.equal(V.kemId, HPKE_KEM_MLKEM1024_P384);
    assert.equal(V.kdfId, HPKE_KDF_HKDF_SHA384);
    assert.equal(V.aeadId, HPKE_AEAD_AES_256_GCM);
  });

  it("builds the package suite with Npk 1665, Nsk 32, Nenc 1665 and Nt 16", () => {
    const built = hpkeSuite();
    assert.deepEqual([built.KEM.id, built.KDF.id, built.AEAD.id], [0x0051, 0x0002, 0x0002]);
    assert.deepEqual([built.KEM.Npk, built.KEM.Nsk, built.KEM.Nenc, built.AEAD.Nt], [KEM_PUBLIC_KEY_LENGTH, KEM_PRIVATE_KEY_LENGTH, EK_LENGTH, AEAD_TAG_LENGTH]);
    assert.deepEqual([KEM_PUBLIC_KEY_LENGTH, KEM_PRIVATE_KEY_LENGTH, EK_LENGTH, AEAD_TAG_LENGTH], [1665, 32, 1665, 16]);
  });

  it("DeriveKeyPair(ikmR, extractable) gives pkRm", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    assert.equal(toHex(await s.SerializePublicKey(pair.publicKey)), V.pkRm);
  });

  it("DeriveKeyPair(ikmR, extractable) gives skRm", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    assert.equal(toHex(await s.SerializePrivateKey(pair.privateKey)), V.skRm);
  });

  it("a key pair derived without extractable refuses to serialize its private key", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR));
    await assert.rejects(s.SerializePrivateKey(pair.privateKey), TypeError);
  });

  it("Decap of enc gives shared_secret", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const pair = await suite().DeriveKeyPair(hex(V.ikmR), true);
    const kem = KEM_MLKEM1024_P384();
    assert.equal(toHex(await kem.Decap(hex(V.enc), pair.privateKey, pair.publicKey)), V.sharedSecret);
  });

  it("opens all ten encryptions in order in one SetupRecipient context", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const context = await s.SetupRecipient(pair, hex(V.enc), { info: hex(V.info) });
    assert.equal(V.encryptions.length, 10);
    for (const [index, encryption] of V.encryptions.entries()) {
      assert.equal(encryption.sequenceNumber, index);
      assert.equal(toHex(await context.Open(hex(encryption.ct), hex(encryption.aad))), encryption.pt, `sequence ${index}`);
    }
  });

  it("opens the first encryption alone with single-shot Open (sequence number 0)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const first = V.encryptions[0]!;
    const opened = await s.Open(pair, hex(V.enc), hex(first.ct), { aad: hex(first.aad), info: hex(V.info) });
    assert.equal(toHex(opened), first.pt);
  });

  it("fails to open the second encryption alone: single-shot Open uses sequence number 0", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const second = V.encryptions[1]!;
    await assert.rejects(s.Open(pair, hex(V.enc), hex(second.ct), { aad: hex(second.aad), info: hex(V.info) }), OpenError);
  });

  it("gives the five exported values", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const s = suite();
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const context = await s.SetupRecipient(pair, hex(V.enc), { info: hex(V.info) });
    assert.equal(V.exports.length, 5);
    for (const exported of V.exports) {
      assert.equal(toHex(await context.Export(hex(exported.exporterContext), exported.L)), exported.exportedValue);
    }
  });

  it("derives the vector's key, base_nonce and exporter_secret in the key schedule (KDF wrapper)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const log: Log = { expand: [], open: [] };
    const s = recordingSuite(log);
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    log.expand.length = 0;
    await s.SetupRecipient(pair, hex(V.enc), { info: hex(V.info) });
    const outputs = log.expand.map((entry) => entry.out);
    assert.equal(outputs.includes(V.key), true, "key");
    assert.equal(outputs.includes(V.baseNonce), true, "base_nonce");
    assert.equal(outputs.includes(V.exporterSecret), true, "exporter_secret");
  });

  it("opens each encryption with the vector's key and nonce (AEAD wrapper)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const log: Log = { expand: [], open: [] };
    const s = recordingSuite(log);
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const context = await s.SetupRecipient(pair, hex(V.enc), { info: hex(V.info) });
    for (const encryption of V.encryptions) await context.Open(hex(encryption.ct), hex(encryption.aad));
    assert.deepEqual(
      log.open,
      V.encryptions.map((encryption) => ({ key: V.key, nonce: encryption.nonce })),
    );
    assert.equal(log.open[0]!.nonce, V.baseNonce);
  });

  it("expands each exported value from the vector's exporter_secret (KDF wrapper)", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const log: Log = { expand: [], open: [] };
    const s = recordingSuite(log);
    const pair = await s.DeriveKeyPair(hex(V.ikmR), true);
    const context = await s.SetupRecipient(pair, hex(V.enc), { info: hex(V.info) });
    log.expand.length = 0;
    for (const exported of V.exports) await context.Export(hex(exported.exporterContext), exported.L);
    assert.equal(log.expand.length, V.exports.length);
    assert.deepEqual(
      log.expand.map((entry) => entry.prk),
      V.exports.map(() => V.exporterSecret),
    );
    assert.deepEqual(
      log.expand.map((entry) => entry.out),
      V.exports.map((exported) => exported.exportedValue),
    );
  });
});
