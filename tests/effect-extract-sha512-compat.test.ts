/**
 * Compatibility pins for the SHA-512 Ed25519 effect extract. EX1 and EX2
 * are 0.25.0 results and are green on the base by design. The package-root
 * load without the SHA-512 condition is the same: a consumer that never
 * enables the condition still loads the package. A3 keeps its 0.25.0
 * results on its own inputs.
 */
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { canonical } from "@cedulon/core";
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  effectExtractEncodeRefusal,
  effectExtractShapeRefusal,
  generateEffectExtractKeys,
  signEffectExtract,
  signHybridEffectExtract,
  verifyEffectExtract,
  verifyHybridEffectExtract,
  type EffectExtractClaims,
  type SignedEffectExtract,
} from "@cedulon/effect-extract";
import * as effectExtract from "@cedulon/effect-extract";
import { oneRowExtractBody } from "./fixtures/sha512-sizes.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const H64 = createHash("sha256").update("cedulon/effect-extract-sha512-compat").digest("hex");
const NOW = 1_700_000_000_000;
const END = NOW + 3_600_000;

function classicBody(over: Partial<EffectExtractClaims> = {}): EffectExtractClaims {
  return {
    deciderId: "decider-1",
    channelId: "ig-dm",
    windowStartMs: NOW,
    windowEndMs: END,
    effects: [
      {
        ref: "ref-1",
        effectHash: H64,
        effectClass: "ig-dm-reply",
        timestampMs: NOW + 1_000,
      },
    ],
    ...over,
  };
}

function body128(): EffectExtractClaims {
  return oneRowExtractBody() as EffectExtractClaims;
}

function independentSignature(body: EffectExtractClaims, privateKeyPem: string, publicKeyPem: string): SignedEffectExtract {
  const payload = Buffer.from(canonical(body), "utf8");
  const signature = Buffer.from(pemSigner(privateKeyPem, publicKeyPem).sign(payload)).toString("base64");
  return { body, signature, publicKeyPem };
}

function policyOf(ed: string, pq: string): HybridPolicy {
  const pin = { ed25519Spki: ed, mlDsa87Spki: pq };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "effect-extract-sha512-compat",
    receiptPairs: [pin],
    checkpointPairs: [pin],
  });
  if (!created.ok) throw new Error(`${created.code}/${created.detail}`);
  return created.policy;
}

describe("SHA-512 effect extract: compatibility pins", () => {
  it("EX1: the classic shape function gives malformed-effect-hash for a 128-hex row", () => {
    assert.equal(effectExtractShapeRefusal(body128()), "malformed-effect-hash");
  });

  it("EX1: the classic encode function gives malformed-effect-hash for a 128-hex row", () => {
    const keys = generateEffectExtractKeys();
    const signed = independentSignature(body128(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(effectExtractEncodeRefusal(signed), "malformed-effect-hash");
  });

  it("EX2: the classic signer throws malformed-effect-hash for a 128-hex row", () => {
    const keys = generateEffectExtractKeys();
    assert.throws(
      () => signEffectExtract(body128(), keys.privateKeyPem, keys.publicKeyPem),
      /malformed-effect-hash/,
    );
  });

  it("EX2: the classic verifier refuses a 128-hex body that carries an independent Ed25519 signature", () => {
    const keys = generateEffectExtractKeys();
    const signed = independentSignature(body128(), keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed, keys.publicKeyPem), false);
  });

  it("the classic 64-hex shape, signing and verification are unchanged", () => {
    const keys = generateEffectExtractKeys();
    const body = classicBody();
    assert.equal(effectExtractShapeRefusal(body), null);
    const signed = signEffectExtract(body, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed, keys.publicKeyPem), true);
    assert.equal(effectExtractEncodeRefusal(signed), null);
  });

  it("the classic empty-row shape, signing and verification are unchanged", () => {
    const keys = generateEffectExtractKeys();
    const body = classicBody({ effects: [] });
    assert.equal(effectExtractShapeRefusal(body), null);
    const signed = signEffectExtract(body, keys.privateKeyPem, keys.publicKeyPem);
    assert.equal(verifyEffectExtract(signed, keys.publicKeyPem), true);
  });

  it("the four SHA-512 names are not exports of the @cedulon/effect-extract package root", () => {
    const names = [
      "effectExtractShapeRefusalSha512",
      "effectExtractEncodeRefusalSha512",
      "signEffectExtractSha512",
      "verifyEffectExtractSha512",
    ];
    for (const name of names) {
      assert.equal(name in effectExtract, false, name);
    }
  });

  it("a consumer without the SHA-512 condition still loads @cedulon/effect-extract", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/effect-extract');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
  });

  it("without the SHA-512 condition the temporary effect-sha512 entry is not reachable", () => {
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", "await import('@cedulon/effect-extract/effect-sha512');"],
      { cwd: root, encoding: "utf8" },
    );
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ERR_PACKAGE_PATH_NOT_EXPORTED/, result.stderr);
  });

  it("A3: a classic 64-hex hybrid extract still signs and verifies", () => {
    if (!requirePositiveRuntime()) return;
    const keys = generateEffectExtractKeys();
    const pq = mlDsa87Pair();
    const hybrid = signHybridEffectExtract(
      classicBody(),
      keys.privateKeyPem,
      keys.publicKeyPem,
      pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    );
    const result = verifyHybridEffectExtract(hybrid, policyOf(keys.publicKeyPem, pq.publicKeyPem));
    assert.equal(result.ok, true);
  });

  it("A3: a 128-hex hybrid body is still refused as malformed-effect-hash", () => {
    if (!requirePositiveRuntime()) return;
    const keys = generateEffectExtractKeys();
    const pq = mlDsa87Pair();
    assert.throws(
      () =>
        signHybridEffectExtract(
          body128(),
          keys.privateKeyPem,
          keys.publicKeyPem,
          pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
        ),
      /malformed-effect-hash/,
    );
    const signed = independentSignature(body128(), keys.privateKeyPem, keys.publicKeyPem);
    const result = verifyHybridEffectExtract(
      { ...signed, pqCoseHex: "00" },
      policyOf(keys.publicKeyPem, pq.publicKeyPem),
    );
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.equal(result.code, "pq-suite-mismatch");
      assert.equal(result.detail, "malformed-effect-hash");
    }
  });
});
