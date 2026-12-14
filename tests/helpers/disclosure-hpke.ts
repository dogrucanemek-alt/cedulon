/**
 * Shared inputs for the @cedulon/disclosure-hpke tests: the runtime gate,
 * fixed header values, recipients, and a builder for sealed objects whose
 * headers a test chooses.
 */
import assert from "node:assert/strict";
import { cborMap, encodeCbor, type CborVal } from "@cedulon/cose";
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA384, KEM_MLKEM1024_P384 } from "hpke";
import { nodeAtLeast } from "../pq-fixtures.ts";
import type { OpenEncrypt0Options, SealEncrypt0Input } from "@cedulon/disclosure-hpke";

/**
 * Node 24.7 is the first release whose Web Crypto runs MLKEM1024-P384 with
 * hpke 1.1.10: 24.6.0 refuses the suite with NotSupportedError, 24.7.0 runs
 * it through ML-KEM-1024 and ECDH P-384, 24.22 natively.
 */
export const HPKE_RUNTIME = nodeAtLeast(24, 7);

/**
 * Positive HPKE work runs only on a runtime that has the suite. As with
 * requirePositiveRuntime, CEDULON_REQUIRE_PQ turns a missing positive branch
 * into a failure, so the Node 24 job cannot pass by taking the refusal branch.
 */
export function requirePositiveHpkeRuntime(): boolean {
  if (HPKE_RUNTIME) return true;
  if (process.env.CEDULON_REQUIRE_PQ === "1") {
    assert.fail(`HPKE positive tests did not run on Node ${process.versions.node}`);
  }
  return false;
}

export function hex(text: string): Uint8Array {
  return Uint8Array.from(Buffer.from(text, "hex"));
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function run(start: number): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, i) => start + i);
}

/** A recipient thumbprint in the record's text form (64 lowercase hex). */
export const KID = "0f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff";
export const OTHER_KID = "1f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff";
/** kemStatementHash 00..1f, receiptHash 20..3f, disclosureRecordHash 40..5f. */
export const STATEMENT_HASH = run(0x00);
export const RECEIPT_HASH = run(0x20);
export const RECORD_HASH = run(0x40);

export const ALG = -65601;
export const EK_LABEL = -4;
export const STATEMENT_LABEL = -71001;
export const RECEIPT_LABEL = -71002;

let referenceSuite: CipherSuite | undefined;

/** The suite built straight from hpke, independent of the package's own object. */
export function rawSuite(): CipherSuite {
  referenceSuite ??= new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM);
  return referenceSuite;
}

export type Recipient = { publicKey: Uint8Array; privateKey: Uint8Array };

const recipients = new Map<string, Promise<Recipient>>();

/** A recipient key pair as octets, generated once per name and process. */
export function recipient(name = "recipient"): Promise<Recipient> {
  let pending = recipients.get(name);
  if (pending === undefined) {
    pending = (async () => {
      const suite = rawSuite();
      const pair = await suite.GenerateKeyPair(true);
      return {
        publicKey: await suite.SerializePublicKey(pair.publicKey),
        privateKey: await suite.SerializePrivateKey(pair.privateKey),
      };
    })();
    recipients.set(name, pending);
  }
  return pending;
}

/** Protected header entries of a valid object, in a form a test can edit. */
export function validProtectedEntries(): Array<[CborVal, CborVal]> {
  return [
    [1, ALG],
    [4, new Uint8Array(Buffer.from(KID, "utf8"))],
    [STATEMENT_LABEL, STATEMENT_HASH],
    [RECEIPT_LABEL, RECEIPT_HASH],
  ];
}

export function protectedBytes(entries: Array<[CborVal, CborVal]> = validProtectedEntries()): Uint8Array {
  return new Uint8Array(encodeCbor(cborMap(entries)));
}

/** RFC 9052 Enc_structure for COSE_Encrypt0, written here without the package. */
export function encStructure(protectedHeader: Uint8Array, externalAad: Uint8Array): Uint8Array {
  return new Uint8Array(encodeCbor(["Encrypt0", protectedHeader, externalAad]));
}

export type SealedParts = { ek: Uint8Array; ciphertext: Uint8Array };

/**
 * `ek` and ciphertext for a chosen protected header bstr. On a runtime with
 * the suite they are a real HPKE Base-mode seal (empty info, Enc_structure as
 * aad), so an object refused for a header fault would open without that
 * check. Elsewhere they are placeholders of the right lengths, enough for a
 * refusal that comes before opening.
 */
export async function sealParts(
  protectedHeader: Uint8Array,
  options: { plaintext?: Uint8Array; externalAad?: Uint8Array } = {},
): Promise<SealedParts> {
  const plaintext = options.plaintext ?? new Uint8Array(1024);
  if (!HPKE_RUNTIME) {
    return { ek: new Uint8Array(1665).fill(0x11), ciphertext: new Uint8Array(plaintext.length + 16).fill(0x22) };
  }
  const suite = rawSuite();
  const key = await suite.DeserializePublicKey((await recipient()).publicKey);
  const sealed = await suite.Seal(key, plaintext, {
    aad: encStructure(protectedHeader, options.externalAad ?? RECORD_HASH),
    info: new Uint8Array(0),
  });
  return { ek: sealed.encapsulatedSecret, ciphertext: sealed.ciphertext };
}

/** The three parts of a COSE_Encrypt0, each as the test wants it. */
export function assemble(protectedHeader: CborVal, unprotected: CborVal, ciphertext: CborVal): Uint8Array {
  return new Uint8Array(encodeCbor([protectedHeader, unprotected, ciphertext]));
}

/** A sealed object with the given protected entries and `{-4: ek}` unprotected. */
export async function craft(entries: Array<[CborVal, CborVal]> = validProtectedEntries()): Promise<Uint8Array> {
  const header = protectedBytes(entries);
  const parts = await sealParts(header);
  return assemble(header, cborMap([[EK_LABEL, parts.ek]]), parts.ciphertext);
}

export async function sealInput(overrides: Partial<SealEncrypt0Input> = {}): Promise<SealEncrypt0Input> {
  return {
    plaintext: new Uint8Array(1024),
    recipientPublicKey: HPKE_RUNTIME ? (await recipient()).publicKey : new Uint8Array(1665),
    kid: KID,
    kemStatementHash: STATEMENT_HASH,
    receiptHash: RECEIPT_HASH,
    externalAad: RECORD_HASH,
    ...overrides,
  };
}

export async function openOptions(overrides: Partial<OpenEncrypt0Options> = {}): Promise<OpenEncrypt0Options> {
  return {
    recipientPrivateKey: HPKE_RUNTIME ? (await recipient()).privateKey : new Uint8Array(32),
    kid: KID,
    kemStatementHash: STATEMENT_HASH,
    receiptHash: RECEIPT_HASH,
    externalAad: RECORD_HASH,
    ...overrides,
  };
}

/** A refusal's code, or "ok". */
export function outcome(result: { ok: true } | { ok: false; code: string }): string {
  return result.ok ? "ok" : result.code;
}
