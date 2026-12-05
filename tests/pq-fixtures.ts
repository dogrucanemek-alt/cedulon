import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import {
  COSE_ALG_ED25519,
  COSE_ALG_ML_DSA_87,
  CTY_RECEIPT,
  cborMap,
  decodeCoseSign1,
  encodeCbor,
  encodeCoseSign1,
  kidFromPublicKeyPem,
  sigStructure,
  type CborVal,
  type PqSigner,
} from "@cedulon/cose";
import { TEST_HASH } from "./hash-fixtures.ts";
import type { SpendReceiptClaims } from "@cedulon/receipts";

const here = dirname(fileURLToPath(import.meta.url));

export const PQ_V1 = join(here, "..", "interop", "pq", "v1");

export function nodeAtLeast(major: number, minor: number): boolean {
  const [maj, min] = process.versions.node.split(".").map((part) => Number(part));
  return maj! > major || (maj === major && min! >= minor);
}

/** Node 24.6 is the first release this profile treats as an ML-DSA runtime. */
export const PQ_RUNTIME = nodeAtLeast(24, 6);

/**
 * Positive ML-DSA work runs only on a runtime that has the algorithm.
 * CEDULON_REQUIRE_PQ turns a missing positive branch into a failure so the
 * Node 24 job cannot pass by taking the refusal branch. There is no skip.
 */
export function requirePositiveRuntime(): boolean {
  if (PQ_RUNTIME) {
    return true;
  }
  if (process.env.CEDULON_REQUIRE_PQ === "1") {
    assert.fail(`PQ positive tests did not run on Node ${process.versions.node}`);
  }
  return false;
}

export function readJson(name: string): unknown {
  return JSON.parse(readFileSync(join(PQ_V1, name), "utf8"));
}

export type PinFile = { ed25519SpkiPem: string; mlDsa87SpkiPem: string };

export function goPins(): PinFile {
  return readJson("go-pins.json") as PinFile;
}

let claimN = 0;

export function receiptClaims(over: Partial<SpendReceiptClaims> = {}): SpendReceiptClaims {
  claimN += 1;
  return {
    payer: "payer-node",
    payee: "payee-node",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: `rail-node-${claimN}`,
    timestampMs: 1_700_000_000_000 + claimN,
    nonce: `pq${String(claimN).padStart(14, "0")}`,
    prevReceiptHash: null,
    outcome: "settled",
    ...over,
  };
}

export function ed25519Pair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function mlDsa87Pair(): { publicKeyPem: string; privateKeyPem: string } {
  const generate = generateKeyPairSync as unknown as (
    type: "ml-dsa-87",
  ) => { publicKey: KeyObject; privateKey: KeyObject };
  const { publicKey, privateKey } = generate("ml-dsa-87");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function pemOf(der: Buffer, label: string): string {
  const body = der.toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${body.join("\n")}\n-----END ${label}-----\n`;
}

export function sha384(bytes: Uint8Array): Buffer {
  return createHash("sha384").update(bytes).digest();
}

/** A PQ COSE_Sign1 with a caller-chosen protected header, signed for real. */
export function signedPq(opts: {
  payload: Uint8Array;
  pq: PqSigner;
  classicBytes: Uint8Array;
  contentType?: string;
  alg?: number;
  pair?: CborVal;
  kid?: Uint8Array;
  digest?: Uint8Array;
  crit?: CborVal;
  extra?: Array<[CborVal, CborVal]>;
  signature?: Uint8Array;
  unprotected?: CborVal;
}): Uint8Array {
  const digest = opts.digest ?? sha384(opts.classicBytes);
  const entries: Array<[CborVal, CborVal]> = [
    [1, opts.alg ?? COSE_ALG_ML_DSA_87],
    [3, opts.contentType ?? CTY_RECEIPT],
    [4, opts.kid ?? kidFromPublicKeyPem(opts.pq.publicKeyPem)],
  ];
  if (opts.crit !== undefined) {
    entries.push([2, opts.crit]);
  }
  entries.push(["cedulon-pair", opts.pair ?? [1, [COSE_ALG_ED25519, COSE_ALG_ML_DSA_87], new Uint8Array(digest)]]);
  for (const extra of opts.extra ?? []) {
    entries.push(extra);
  }
  const protectedHeader = encodeCbor(cborMap(entries));
  const signature =
    opts.signature ??
    opts.pq.sign(sigStructure(protectedHeader, opts.payload));
  if (opts.unprotected !== undefined) {
    return encodeCbor([protectedHeader, opts.unprotected, opts.payload, signature]);
  }
  return encodeCoseSign1({
    protectedHeader,
    unprotected: {},
    payload: opts.payload,
    signature,
  });
}

export function replaceSignature(cose: Uint8Array, signature: Uint8Array): Uint8Array {
  const msg = decodeCoseSign1(cose);
  return encodeCoseSign1({
    protectedHeader: msg.protectedHeader,
    unprotected: {},
    payload: msg.payload,
    signature,
  });
}
