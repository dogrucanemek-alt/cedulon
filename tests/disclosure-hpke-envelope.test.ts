import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decode as decodeCborX } from "cbor-x";
import { cborMap, encodeCbor, type CborVal } from "@cedulon/cose";
import {
  COSE_ALG_HPKE_MLKEM1024_P384,
  COSE_HDR_EK,
  LABEL_KEM_STATEMENT_HASH,
  LABEL_RECEIPT_HASH,
  openEncrypt0,
  sealEncrypt0,
  type OpenEncrypt0Options,
  type SealEncrypt0Input,
  type SealEncrypt0Result,
} from "@cedulon/disclosure-hpke";
import { encrypt0EncStructure, encrypt0ProtectedHeader } from "../packages/disclosure-hpke/dist/encrypt0.js";
import {
  ALG,
  EK_LABEL,
  HPKE_RUNTIME,
  KID,
  OTHER_KID,
  RECEIPT_HASH,
  RECEIPT_LABEL,
  RECORD_HASH,
  STATEMENT_HASH,
  STATEMENT_LABEL,
  assemble,
  craft,
  encStructure,
  hex,
  openOptions,
  outcome,
  protectedBytes,
  rawSuite,
  recipient,
  requirePositiveHpkeRuntime,
  sealInput,
  sealParts,
  toHex,
  validProtectedEntries,
} from "./helpers/disclosure-hpke.ts";

type Entries = Array<[CborVal, CborVal]>;

/** The valid protected entries with one label replaced, removed (value undefined) or added. */
function withEntry(label: CborVal, value: CborVal | undefined): Entries {
  const entries = validProtectedEntries().filter(([key]) => key !== label);
  if (value !== undefined) entries.push([label, value]);
  return entries;
}

function kidBytes(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "utf8"));
}

/** An object whose protected header bstr is exactly `header` (sealed over it where the runtime can). */
async function withProtectedBytes(header: Uint8Array): Promise<Uint8Array> {
  const parts = await sealParts(header);
  return assemble(header, cborMap([[EK_LABEL, parts.ek]]), parts.ciphertext);
}

/** An object with the valid protected header and the unprotected map `build(ek)`. */
async function withUnprotected(build: (ek: Uint8Array) => CborVal, entries: Entries = validProtectedEntries()): Promise<Uint8Array> {
  const header = protectedBytes(entries);
  const parts = await sealParts(header);
  return assemble(header, build(parts.ek), parts.ciphertext);
}

async function open(bytes: Uint8Array, overrides: Partial<OpenEncrypt0Options> = {}) {
  return openEncrypt0(bytes, await openOptions(overrides));
}

async function expectRefusal(bytes: Uint8Array, code: string, detail?: RegExp, overrides: Partial<OpenEncrypt0Options> = {}) {
  const result = await open(bytes, overrides);
  assert.equal(outcome(result), code, result.ok ? "opened" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

async function expectOpens(bytes: Uint8Array, overrides: Partial<OpenEncrypt0Options> = {}) {
  const result = await open(bytes, overrides);
  assert.equal(outcome(result), "ok", result.ok ? "" : result.detail);
}

// Fixed inputs: kid is the UTF-8 of KID (64 octets), kemStatementHash 00..1f,
// receiptHash 20..3f, external_aad (the disclosure record hash) 40..5f.
const KID_UTF8_HEX =
  "30663165326433633462356136393738383739366135623463336432653166303030313132323333343435353636373738383939616162626363646465656666";
const GOLDEN_PROTECTED_HEX = [
  "a4", // map of four entries, keys in bytewise order of their encodings
  "01", "3a00010040", // 1 (alg): -65601
  "04", "5840", KID_UTF8_HEX, // 4 (kid): bstr of 64 octets
  "3a00011558", "5820", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", // -71001 kemStatementHash
  "3a00011559", "5820", "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", // -71002 receiptHash
].join("");
const GOLDEN_ENC_STRUCTURE_HEX = [
  "83", // array of three
  "68", "456e637279707430", // tstr "Encrypt0"
  "5898", GOLDEN_PROTECTED_HEX, // bstr of the 152-octet protected header
  "5820", "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f", // external_aad
].join("");

describe("disclosure-hpke byte contract", () => {
  it("writes the golden protected header", () => {
    const header = encrypt0ProtectedHeader(kidBytes(KID), STATEMENT_HASH, RECEIPT_HASH);
    assert.equal(header.length, 152);
    assert.equal(toHex(header), GOLDEN_PROTECTED_HEX);
  });

  it("the golden protected header reads as {1: -65601, 4: kid, -71001, -71002} in an independent decoder", () => {
    const foreign = decodeCborX(Buffer.from(hex(GOLDEN_PROTECTED_HEX))) as Map<number, unknown> | Record<number, unknown>;
    const get = (label: number) => (foreign instanceof Map ? foreign.get(label) : (foreign as Record<number, unknown>)[label]);
    assert.equal(get(1), -65601);
    assert.equal(toHex(get(4) as Uint8Array), KID_UTF8_HEX);
    assert.equal(toHex(get(-71001) as Uint8Array), toHex(STATEMENT_HASH));
    assert.equal(toHex(get(-71002) as Uint8Array), toHex(RECEIPT_HASH));
  });

  it("writes the golden Enc_structure", () => {
    const structure = encrypt0EncStructure(hex(GOLDEN_PROTECTED_HEX), RECORD_HASH);
    assert.equal(structure.length, 198);
    assert.equal(toHex(structure), GOLDEN_ENC_STRUCTURE_HEX);
  });

  it("names the suite's alg and labels", () => {
    assert.equal(COSE_ALG_HPKE_MLKEM1024_P384, -65601);
    assert.equal(COSE_HDR_EK, -4);
    assert.equal(LABEL_KEM_STATEMENT_HASH, -71001);
    assert.equal(LABEL_RECEIPT_HASH, -71002);
  });

  it("seals an untagged array of the golden protected header, {-4: ek} and the embedded ciphertext", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const sealed = await sealEncrypt0(await sealInput());
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const outer = decodeCborX(Buffer.from(sealed.encrypt0)) as unknown[];
    assert.equal(Array.isArray(outer), true);
    assert.equal(outer.length, 3);
    assert.equal(toHex(outer[0] as Uint8Array), GOLDEN_PROTECTED_HEX);
    const unprotected = outer[1] as Map<number, unknown> | Record<number, unknown>;
    const keys = unprotected instanceof Map ? [...unprotected.keys()] : Object.keys(unprotected).map(Number);
    assert.deepEqual(keys, [-4]);
    const ek = unprotected instanceof Map ? unprotected.get(-4) : (unprotected as Record<number, unknown>)[-4];
    assert.equal((ek as Uint8Array).length, 1665);
    assert.equal((outer[2] as Uint8Array).length, 1024 + 16);
  });

  it("seals in Base mode with empty info and the golden Enc_structure as aad", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const plaintext = new Uint8Array(1024).fill(0x5a);
    const sealed = await sealEncrypt0(await sealInput({ plaintext }));
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const [, unprotected, ciphertext] = decodeCborX(Buffer.from(sealed.encrypt0)) as [Uint8Array, Map<number, Uint8Array>, Uint8Array];
    const ek = unprotected instanceof Map ? unprotected.get(-4)! : (unprotected as unknown as Record<number, Uint8Array>)[-4]!;
    const suite = rawSuite();
    const key = await suite.DeserializePrivateKey((await recipient()).privateKey);
    const opened = await suite.Open(key, ek, ciphertext, { aad: hex(GOLDEN_ENC_STRUCTURE_HEX), info: new Uint8Array(0) });
    assert.equal(toHex(opened), toHex(plaintext));
  });

  it("opens what it sealed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const plaintext = Uint8Array.from({ length: 2048 }, (_, i) => i % 251);
    const sealed = await sealEncrypt0(await sealInput({ plaintext }));
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const opened = await open(sealed.encrypt0);
    assert.equal(outcome(opened), "ok");
    if (opened.ok) assert.equal(toHex(opened.plaintext), toHex(plaintext));
  });

  it("seals, or returns pq-unsupported-runtime where the runtime lacks the suite, without throwing", async () => {
    const sealed = await sealEncrypt0(await sealInput());
    assert.equal(outcome(sealed), HPKE_RUNTIME ? "ok" : "pq-unsupported-runtime");
  });

  it("opens a well-formed object, or returns pq-unsupported-runtime where the runtime lacks the suite, without throwing", async () => {
    const opened = await open(await craft());
    assert.equal(outcome(opened), HPKE_RUNTIME ? "ok" : "pq-unsupported-runtime");
  });
});

describe("disclosure-hpke alg", () => {
  it("accepts -65601", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft(withEntry(1, ALG)));
  });

  it("refuses -65600 as disclosure-alg", async () => {
    await expectRefusal(await craft(withEntry(1, -65600)), "disclosure-alg");
  });

  it("refuses the classical HPKE-0 (35) as disclosure-alg", async () => {
    await expectRefusal(await craft(withEntry(1, 35)), "disclosure-alg");
  });
});

describe("disclosure-hpke kid", () => {
  it("accepts the expected recipient", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft(withEntry(4, kidBytes(KID))));
  });

  it("refuses an absent kid as disclosure-kid", async () => {
    await expectRefusal(await craft(withEntry(4, undefined)), "disclosure-kid", /absent/);
  });

  it("refuses another recipient's kid as disclosure-kid", async () => {
    await expectRefusal(await craft(withEntry(4, kidBytes(OTHER_KID))), "disclosure-kid", /not the expected/);
  });

  it("refuses a kid that is not a bstr as disclosure-kid", async () => {
    await expectRefusal(await craft(withEntry(4, KID)), "disclosure-kid", /not a bstr/);
  });

  it("refuses an empty kid with an absent kemStatementHash as disclosure-kid", async () => {
    const entries = withEntry(4, new Uint8Array(0)).filter(([key]) => key !== STATEMENT_LABEL);
    await expectRefusal(await craft(entries), "disclosure-kid", /empty/);
  });

  it("refuses a kid that is not UTF-8 with an extra label as disclosure-kid", async () => {
    const entries = withEntry(4, Uint8Array.of(0x30, 0xff, 0x31));
    entries.push([3, "application/cbor"]);
    await expectRefusal(await craft(entries), "disclosure-kid", /UTF-8/);
  });

  it("refuses a kid holding an encoded surrogate (ED A0 80) as disclosure-kid", async () => {
    await expectRefusal(await craft(withEntry(4, Uint8Array.of(0xed, 0xa0, 0x80))), "disclosure-kid", /UTF-8/);
  });

  it("refuses a kid found only in the unprotected header as disclosure-kid", async () => {
    const bytes = await withUnprotected((ek) => cborMap([[4, kidBytes(KID)], [EK_LABEL, ek]]), withEntry(4, undefined));
    await expectRefusal(bytes, "disclosure-kid", /absent/);
  });

  it("refuses a zero-length protected header (an empty map) as disclosure-kid", async () => {
    await expectRefusal(await withProtectedBytes(new Uint8Array(0)), "disclosure-kid", /absent/);
  });
});

describe("disclosure-hpke kemStatementHash", () => {
  it("accepts the expected statement hash", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft(withEntry(STATEMENT_LABEL, STATEMENT_HASH)));
  });

  it("refuses an absent kemStatementHash as disclosure-statement-hash", async () => {
    await expectRefusal(await craft(withEntry(STATEMENT_LABEL, undefined)), "disclosure-statement-hash", /absent/);
  });

  it("refuses a different kemStatementHash as disclosure-statement-hash", async () => {
    await expectRefusal(await craft(withEntry(STATEMENT_LABEL, RECEIPT_HASH)), "disclosure-statement-hash", /not the expected/);
  });

  it("refuses a 31-octet kemStatementHash as disclosure-statement-hash", async () => {
    await expectRefusal(await craft(withEntry(STATEMENT_LABEL, STATEMENT_HASH.subarray(0, 31))), "disclosure-statement-hash", /31 octets, not 32/);
  });

  it("refuses a kemStatementHash that is text as disclosure-statement-hash", async () => {
    await expectRefusal(await craft(withEntry(STATEMENT_LABEL, toHex(STATEMENT_HASH))), "disclosure-statement-hash", /not a bstr/);
  });
});

describe("disclosure-hpke receiptHash", () => {
  it("accepts the expected receipt hash", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft(withEntry(RECEIPT_LABEL, RECEIPT_HASH)));
  });

  it("refuses an absent receiptHash as disclosure-receipt-set", async () => {
    await expectRefusal(await craft(withEntry(RECEIPT_LABEL, undefined)), "disclosure-receipt-set", /absent/);
  });

  it("refuses a different receiptHash as disclosure-receipt-set", async () => {
    await expectRefusal(await craft(withEntry(RECEIPT_LABEL, STATEMENT_HASH)), "disclosure-receipt-set", /not the expected/);
  });

  it("refuses a 33-octet receiptHash as disclosure-receipt-set", async () => {
    await expectRefusal(await craft(withEntry(RECEIPT_LABEL, Uint8Array.of(...RECEIPT_HASH, 0x40))), "disclosure-receipt-set", /33 octets, not 32/);
  });

  it("refuses a receiptHash that is text as disclosure-receipt-set", async () => {
    await expectRefusal(await craft(withEntry(RECEIPT_LABEL, toHex(RECEIPT_HASH))), "disclosure-receipt-set", /not a bstr/);
  });
});

describe("disclosure-hpke ek", () => {
  it("accepts a 1665-octet ek", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await withUnprotected((ek) => cborMap([[EK_LABEL, ek]])));
  });

  it("refuses an absent ek as disclosure-ek", async () => {
    await expectRefusal(await withUnprotected(() => cborMap([])), "disclosure-ek", /absent/);
  });

  it("refuses a 1664-octet ek as disclosure-ek", async () => {
    await expectRefusal(await withUnprotected((ek) => cborMap([[EK_LABEL, ek.subarray(0, 1664)]])), "disclosure-ek", /1664 octets/);
  });

  it("refuses a 1666-octet ek as disclosure-ek", async () => {
    const longer = (ek: Uint8Array) => Uint8Array.from([...ek, 0]);
    await expectRefusal(await withUnprotected((ek) => cborMap([[EK_LABEL, longer(ek)]])), "disclosure-ek", /1666 octets/);
  });

  it("refuses an ek that is not a bstr as disclosure-ek", async () => {
    await expectRefusal(await withUnprotected((ek) => cborMap([[EK_LABEL, toHex(ek)]])), "disclosure-ek", /not a bstr/);
  });

  it("refuses an ek found only in the protected header as disclosure-ek", async () => {
    const header = protectedBytes([...validProtectedEntries(), [EK_LABEL, new Uint8Array(1665)]]);
    const parts = await sealParts(header);
    await expectRefusal(assemble(header, cborMap([]), parts.ciphertext), "disclosure-ek", /absent/);
  });
});

describe("disclosure-hpke other header faults", () => {
  it("accepts exactly {1, 4, -71001, -71002} protected and {-4} unprotected", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft());
  });

  it("refuses an extra protected label as disclosure-header", async () => {
    await expectRefusal(await craft(withEntry(3, "application/cbor")), "disclosure-header", /label 3 is not allowed in the protected/);
  });

  it("refuses an extra unprotected label as disclosure-header", async () => {
    const bytes = await withUnprotected((ek) => cborMap([[EK_LABEL, ek], [5, new Uint8Array(12)]]));
    await expectRefusal(bytes, "disclosure-header", /label 5 is not allowed in the unprotected/);
  });

  it("refuses a protected psk_id (-5) as disclosure-header (Base mode only)", async () => {
    await expectRefusal(await craft(withEntry(-5, new Uint8Array(8))), "disclosure-header", /label -5 is not allowed in the protected/);
  });

  it("refuses a psk_id (-5) as disclosure-header", async () => {
    const bytes = await withUnprotected((ek) => cborMap([[EK_LABEL, ek], [-5, new Uint8Array(8)]]));
    await expectRefusal(bytes, "disclosure-header", /label -5/);
  });

  it("refuses an alg of the wrong type as disclosure-header", async () => {
    await expectRefusal(await craft(withEntry(1, "HPKE-MLKEM1024-P384")), "disclosure-header", /not an integer/);
  });

  it("refuses an absent alg as disclosure-header", async () => {
    await expectRefusal(await craft(withEntry(1, undefined)), "disclosure-header", /alg \(1\) is absent/);
  });

  it("refuses an alg in the wrong bucket as disclosure-header", async () => {
    const bytes = await withUnprotected((ek) => cborMap([[1, ALG], [EK_LABEL, ek]]), withEntry(1, undefined));
    await expectRefusal(bytes, "disclosure-header", /label 1 belongs in the protected/);
  });

  it("refuses an alg repeated in both buckets as disclosure-header", async () => {
    const bytes = await withUnprotected((ek) => cborMap([[1, ALG], [EK_LABEL, ek]]));
    await expectRefusal(bytes, "disclosure-header", /label 1 belongs in the protected/);
  });

  it("refuses an ek repeated in the protected header as disclosure-header", async () => {
    await expectRefusal(await craft([...validProtectedEntries(), [EK_LABEL, new Uint8Array(1665)]]), "disclosure-header", /label -4/);
  });

  it("refuses a label repeated inside the protected map as disclosure-encoding", async () => {
    // Two alg entries: the reader refuses a map that names one key twice.
    const header = hex(GOLDEN_PROTECTED_HEX.replace(/^a4/, "a5").replace("013a00010040", "013a00010040013a00010040"));
    await expectRefusal(await withProtectedBytes(header), "disclosure-encoding", /cbor-duplicate-key/);
  });
});

describe("disclosure-hpke refusal order", () => {
  it("accepts an object with neither fault", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft());
  });

  it("names an absent kid before an extra label", async () => {
    const entries = withEntry(4, undefined);
    entries.push([3, "application/cbor"]);
    await expectRefusal(await craft(entries), "disclosure-kid");
  });

  it("names an absent ek before a wrong alg", async () => {
    const bytes = await withUnprotected(() => cborMap([]), withEntry(1, -65600));
    await expectRefusal(bytes, "disclosure-ek");
  });

  it("names an extra label before a wrong alg", async () => {
    const entries = withEntry(1, -65600);
    entries.push([3, "application/cbor"]);
    await expectRefusal(await craft(entries), "disclosure-header");
  });

  it("names a wrong alg before a different kid", async () => {
    const entries = withEntry(1, -65600).filter(([key]) => key !== 4);
    entries.push([4, kidBytes(OTHER_KID)]);
    await expectRefusal(await craft(entries), "disclosure-alg");
  });

  it("names a different kid before opening with the wrong external_aad", async () => {
    await expectRefusal(await craft(withEntry(4, kidBytes(OTHER_KID))), "disclosure-kid", undefined, { externalAad: STATEMENT_HASH });
  });
});

describe("disclosure-hpke outer structure", () => {
  it("accepts the untagged array of three", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft());
  });

  it("refuses a tagged COSE_Encrypt0 as disclosure-encoding", async () => {
    const bytes = await craft();
    await expectRefusal(Uint8Array.from([0xd0, ...bytes]), "disclosure-encoding", /tag/);
  });

  it("refuses a nil (detached) ciphertext as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    await expectRefusal(assemble(header, cborMap([[EK_LABEL, parts.ek]]), null), "disclosure-encoding", /nil/);
  });

  it("refuses a ciphertext that is text as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    await expectRefusal(assemble(header, cborMap([[EK_LABEL, parts.ek]]), toHex(parts.ciphertext)), "disclosure-encoding", /not a bstr/);
  });

  it("refuses an array of two as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    const bytes = new Uint8Array(encodeCbor([header, cborMap([[EK_LABEL, parts.ek]])]));
    await expectRefusal(bytes, "disclosure-encoding", /array of three/);
  });

  it("refuses an array of four as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    const bytes = new Uint8Array(encodeCbor([header, cborMap([[EK_LABEL, parts.ek]]), parts.ciphertext, cborMap([])]));
    await expectRefusal(bytes, "disclosure-encoding", /array of three/);
  });

  it("refuses a map instead of the array as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    const bytes = new Uint8Array(encodeCbor(cborMap([[0, header], [1, cborMap([[EK_LABEL, parts.ek]])], [2, parts.ciphertext]])));
    await expectRefusal(bytes, "disclosure-encoding", /array of three/);
  });

  it("refuses a protected header that is a map, not a bstr, as disclosure-encoding", async () => {
    const parts = await sealParts(protectedBytes());
    const bytes = assemble(cborMap(validProtectedEntries()), cborMap([[EK_LABEL, parts.ek]]), parts.ciphertext);
    await expectRefusal(bytes, "disclosure-encoding", /protected header is not a bstr/);
  });

  it("refuses an unprotected header that is not a map as disclosure-encoding", async () => {
    const header = protectedBytes();
    const parts = await sealParts(header);
    await expectRefusal(assemble(header, [parts.ek], parts.ciphertext), "disclosure-encoding", /unprotected header is not a map/);
  });

  it("refuses a non-deterministic outer array head as disclosure-encoding", async () => {
    const bytes = await craft();
    assert.equal(bytes[0], 0x83);
    await expectRefusal(Uint8Array.from([0x98, 0x03, ...bytes.subarray(1)]), "disclosure-encoding", /sealed object.*cbor-non-deterministic/);
  });

  it("refuses octets after the object as disclosure-encoding", async () => {
    const bytes = await craft();
    await expectRefusal(Uint8Array.from([...bytes, 0x00]), "disclosure-encoding", /cbor-trailing/);
  });

  it("refuses sealed octets whose buffer is detached as disclosure-encoding", async () => {
    const bytes = await craft();
    structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
    await expectRefusal(bytes, "disclosure-encoding", /detached/);
  });

  it("refuses sealed octets that are not a Uint8Array as disclosure-encoding", async () => {
    const bytes = await craft();
    await expectRefusal(toHex(bytes) as unknown as Uint8Array, "disclosure-encoding", /not a Uint8Array/);
  });
});

describe("disclosure-hpke protected header encoding", () => {
  it("accepts the deterministic protected map", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await withProtectedBytes(hex(GOLDEN_PROTECTED_HEX)));
  });

  it("refuses a non-minimal integer in a deterministic outer structure as disclosure-encoding", async () => {
    // Label 1 written in two octets (18 01) instead of one.
    const header = hex(GOLDEN_PROTECTED_HEX.replace(/^a401/, "a41801"));
    await expectRefusal(await withProtectedBytes(header), "disclosure-encoding", /protected header.*cbor-non-deterministic/);
  });

  it("refuses unsorted keys in a deterministic outer structure as disclosure-encoding", async () => {
    // kid (04) before alg (01).
    const alg = "013a00010040";
    const kid = `045840${KID_UTF8_HEX}`;
    const header = hex(GOLDEN_PROTECTED_HEX.replace(alg + kid, kid + alg));
    await expectRefusal(await withProtectedBytes(header), "disclosure-encoding", /protected header.*cbor-non-deterministic/);
  });

  it("refuses an indefinite-length map in a deterministic outer structure as disclosure-encoding", async () => {
    const header = hex(`bf${GOLDEN_PROTECTED_HEX.slice(2)}ff`);
    await expectRefusal(await withProtectedBytes(header), "disclosure-encoding", /protected header.*cbor-indefinite/);
  });

  it("refuses a protected header that is not a map as disclosure-encoding", async () => {
    const header = new Uint8Array(encodeCbor([1, ALG]));
    await expectRefusal(await withProtectedBytes(header), "disclosure-encoding", /protected header is not a map/);
  });
});

describe("disclosure-hpke open", () => {
  it("opens with the record hash it was sealed under", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft());
  });

  it("refuses the wrong external_aad as disclosure-open-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectRefusal(await craft(), "disclosure-open-failed", /OpenError/, { externalAad: STATEMENT_HASH });
  });

  it("refuses another recipient's private key as disclosure-open-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const other = await recipient("other");
    await expectRefusal(await craft(), "disclosure-open-failed", /OpenError/, { recipientPrivateKey: other.privateKey });
  });

  it("refuses one changed ciphertext octet as disclosure-open-failed", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const bytes = await craft();
    bytes[bytes.length - 1] ^= 0x01;
    await expectRefusal(bytes, "disclosure-open-failed", /OpenError/);
  });

  it("refuses an empty expected kid as disclosure-kid", async () => {
    await expectRefusal(await craft(), "disclosure-kid", /kid is empty/, { kid: "" });
  });

  it("refuses an expected kemStatementHash that is not 32 octets as disclosure-statement-hash", async () => {
    await expectRefusal(await craft(), "disclosure-statement-hash", /kemStatementHash is 31 octets/, { kemStatementHash: STATEMENT_HASH.subarray(0, 31) });
  });

  it("refuses an expected receiptHash that is not 32 octets as disclosure-receipt-set", async () => {
    await expectRefusal(await craft(), "disclosure-receipt-set", /receiptHash is 33 octets/, { receiptHash: new Uint8Array(33) });
  });

  it("refuses a recipientPrivateKey that is not 32 octets as disclosure-open-failed", async () => {
    await expectRefusal(await craft(), "disclosure-open-failed", /recipientPrivateKey is 31 octets/, { recipientPrivateKey: new Uint8Array(31) });
  });

  it("refuses an externalAad that is not 32 octets as disclosure-open-failed", async () => {
    await expectRefusal(await craft(), "disclosure-open-failed", /externalAad is 31 octets/, { externalAad: RECORD_HASH.subarray(0, 31) });
  });
});

describe("disclosure-hpke seal inputs", () => {
  async function sealCode(overrides: Partial<SealEncrypt0Input>): Promise<string> {
    return outcome(await sealEncrypt0(await sealInput(overrides)));
  }

  it("seals a 1665-octet recipient public key", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    assert.equal(await sealCode({}), "ok");
  });

  it("refuses a 1664-octet recipient public key as kem-key-length", async () => {
    const sealed = await sealEncrypt0(await sealInput({ recipientPublicKey: new Uint8Array(1664) }));
    assert.equal(outcome(sealed), "kem-key-length");
    if (!sealed.ok) assert.match(sealed.detail, /recipientPublicKey is 1664 octets, not 1665/);
  });

  it("refuses 1665 octets that are not an MLKEM1024-P384 public key as kem-key-length", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    assert.equal(await sealCode({ recipientPublicKey: new Uint8Array(1665).fill(0xff) }), "kem-key-length");
  });

  it("refuses a seal input without a kid as disclosure-kid", async () => {
    const { kid: _kid, ...rest } = await sealInput();
    const sealed = await sealEncrypt0(rest as SealEncrypt0Input);
    assert.equal(outcome(sealed), "disclosure-kid");
    if (!sealed.ok) assert.match(sealed.detail, /kid is absent/);
  });

  it("refuses an empty kid as disclosure-kid", async () => {
    assert.equal(await sealCode({ kid: "" }), "disclosure-kid");
  });

  it("refuses a kid with a lone surrogate as disclosure-kid", async () => {
    assert.equal(await sealCode({ kid: `${KID}\uD800` }), "disclosure-kid");
  });

  it("seals and opens a kid that makes the protected header exactly the reader's 16384-octet bstr bound", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    // 86 octets of header around the kid, a 3-octet bstr head, 16295 octets of kid.
    const kid = "a".repeat(16295);
    const sealed = await sealEncrypt0(await sealInput({ kid }));
    assert.equal(outcome(sealed), "ok");
    if (sealed.ok) assert.equal(outcome(await open(sealed.encrypt0, { kid })), "ok");
  });

  it("refuses a kid one octet longer than that bound as disclosure-kid", async () => {
    const sealed = await sealEncrypt0(await sealInput({ kid: "a".repeat(16296) }));
    assert.equal(outcome(sealed), "disclosure-kid");
    if (!sealed.ok) assert.match(sealed.detail, /16385 octets/);
  });

  it("refuses a kid longer than 16384 code units as disclosure-kid before encoding it", async () => {
    const sealed = await sealEncrypt0(await sealInput({ kid: "a".repeat(16385) }));
    assert.equal(outcome(sealed), "disclosure-kid");
    if (!sealed.ok) assert.match(sealed.detail, /longer than 16384/);
  });

  it("refuses a kid that is not a string as disclosure-kid", async () => {
    assert.equal(await sealCode({ kid: kidBytes(KID) as unknown as string }), "disclosure-kid");
  });

  it("refuses a 33-octet kemStatementHash as disclosure-statement-hash", async () => {
    assert.equal(await sealCode({ kemStatementHash: new Uint8Array(33) }), "disclosure-statement-hash");
  });

  it("refuses a 31-octet receiptHash as disclosure-receipt-set", async () => {
    assert.equal(await sealCode({ receiptHash: new Uint8Array(31) }), "disclosure-receipt-set");
  });

  it("refuses an externalAad that is hex text as disclosure-encoding", async () => {
    assert.equal(await sealCode({ externalAad: toHex(RECORD_HASH) as unknown as Uint8Array }), "disclosure-encoding");
  });

  it("refuses a plaintext that is not a Uint8Array as disclosure-encoding", async () => {
    assert.equal(await sealCode({ plaintext: [0, 1, 2] as unknown as Uint8Array }), "disclosure-encoding");
  });

  it("refuses a plaintext whose buffer is detached as disclosure-encoding", async () => {
    const plaintext = new Uint8Array(1024);
    structuredClone(plaintext.buffer, { transfer: [plaintext.buffer] });
    assert.equal(await sealCode({ plaintext }), "disclosure-encoding");
  });
});

describe("disclosure-hpke caller input is read once, as plain data", () => {
  it("seals plain options", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    assert.equal(outcome(await sealEncrypt0(await sealInput())), "ok");
  });

  it("refuses a getter on the seal input without calling it", async () => {
    const input = await sealInput();
    let reads = 0;
    const trapped = { ...input } as Partial<SealEncrypt0Input>;
    delete trapped.kid;
    Object.defineProperty(trapped, "kid", {
      enumerable: true,
      get() {
        reads += 1;
        return KID;
      },
    });
    const result = await sealEncrypt0(trapped as SealEncrypt0Input);
    assert.equal(outcome(result), "disclosure-kid");
    if (!result.ok) assert.match(result.detail, /accessor/);
    assert.equal(reads, 0);
  });

  it("refuses a Proxy seal input without running a trap", async () => {
    const input = await sealInput();
    let traps = 0;
    const handler: ProxyHandler<SealEncrypt0Input> = {};
    for (const name of ["get", "getOwnPropertyDescriptor", "ownKeys", "has", "getPrototypeOf"] as const) {
      (handler as Record<string, unknown>)[name] = (...args: unknown[]) => {
        traps += 1;
        return (Reflect[name] as (...a: unknown[]) => unknown)(...args);
      };
    }
    const result = await sealEncrypt0(new Proxy(input, handler));
    assert.equal(outcome(result), "disclosure-encoding");
    assert.equal(traps, 0);
  });

  it("refuses a symbol key on the seal input", async () => {
    const input = { ...(await sealInput()), [Symbol("extra")]: 1 };
    const result = await sealEncrypt0(input);
    assert.equal(outcome(result), "disclosure-encoding");
    if (!result.ok) assert.match(result.detail, /symbol key/);
  });

  it("refuses an unknown field on the seal input", async () => {
    const input = { ...(await sealInput()), info: new Uint8Array(1) };
    const result = await sealEncrypt0(input as SealEncrypt0Input);
    assert.equal(outcome(result), "disclosure-encoding");
    if (!result.ok) assert.match(result.detail, /no field "info"/);
  });

  it("refuses a non-enumerable field on the seal input", async () => {
    const input = await sealInput();
    const hidden = { ...input } as Partial<SealEncrypt0Input>;
    delete hidden.receiptHash;
    Object.defineProperty(hidden, "receiptHash", { value: RECEIPT_HASH, enumerable: false });
    const result = await sealEncrypt0(hidden as SealEncrypt0Input);
    assert.equal(outcome(result), "disclosure-receipt-set");
    if (!result.ok) assert.match(result.detail, /not enumerable/);
  });

  it("refuses a field inherited from Object.prototype without calling its getter", async () => {
    const { kid: _kid, ...rest } = await sealInput();
    let reads = 0;
    Object.defineProperty(Object.prototype, "kid", {
      configurable: true,
      enumerable: false,
      get() {
        reads += 1;
        return KID;
      },
    });
    let result: SealEncrypt0Result;
    try {
      result = await sealEncrypt0(rest as SealEncrypt0Input);
    } finally {
      delete (Object.prototype as Record<string, unknown>).kid;
    }
    assert.equal(outcome(result), "disclosure-kid");
    if (!result.ok) assert.match(result.detail, /inherited/);
    assert.equal(reads, 0);
  });

  it("refuses a seal input with a class prototype", async () => {
    class Input {}
    const input = Object.assign(new Input(), await sealInput());
    assert.equal(outcome(await sealEncrypt0(input as SealEncrypt0Input)), "disclosure-encoding");
  });

  it("seals a seal input with a null prototype", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const input = Object.assign(Object.create(null) as object, await sealInput());
    assert.equal(outcome(await sealEncrypt0(input as SealEncrypt0Input)), "ok");
  });

  it("refuses a seal input that is not an object as disclosure-encoding", async () => {
    for (const input of [null, undefined, 1, "kid"]) {
      const result = await sealEncrypt0(input as unknown as SealEncrypt0Input);
      assert.equal(outcome(result), "disclosure-encoding", String(input));
      if (!result.ok) assert.match(result.detail, /not an object/);
    }
  });

  it("does not call a Uint8Array's own length, iterator, subarray, slice or species", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    let calls = 0;
    const watched = (source: Uint8Array): Uint8Array => {
      const view = Uint8Array.from(source);
      const count = () => {
        calls += 1;
      };
      Object.defineProperty(view, "length", { get: () => (count(), 0) });
      Object.defineProperty(view, "byteLength", { get: () => (count(), 0) });
      Object.defineProperty(view, Symbol.iterator, { value: () => (count(), [][Symbol.iterator]()) });
      Object.defineProperty(view, "subarray", { value: () => (count(), new Uint8Array(0)) });
      Object.defineProperty(view, "slice", { value: () => (count(), new Uint8Array(0)) });
      const species = {};
      Object.defineProperty(species, Symbol.species, { get: () => (count(), Uint8Array) });
      Object.defineProperty(view, "constructor", { value: species });
      return view;
    };
    const plaintext = watched(new Uint8Array(1024).fill(0x33));
    const sealed = await sealEncrypt0(await sealInput({ plaintext, kemStatementHash: watched(STATEMENT_HASH) }));
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const opened = await openEncrypt0(watched(sealed.encrypt0), await openOptions({ receiptHash: watched(RECEIPT_HASH) }));
    assert.equal(outcome(opened), "ok");
    if (opened.ok) assert.equal(toHex(opened.plaintext), "33".repeat(1024));
    assert.equal(calls, 0);
  });

  it("seals from Buffer views into a shared pool", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const plaintext = Buffer.from(new Uint8Array(1024).fill(0x44));
    const externalAad = Buffer.from(RECORD_HASH);
    const sealed = await sealEncrypt0(await sealInput({ plaintext, externalAad }));
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const opened = await open(sealed.encrypt0);
    if (opened.ok) assert.equal(toHex(opened.plaintext), "44".repeat(1024));
    assert.equal(outcome(opened), "ok");
  });

  it("copies every seal input before the first await", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const input = await sealInput({
      plaintext: new Uint8Array(1024).fill(0x55),
      kemStatementHash: Uint8Array.from(STATEMENT_HASH),
      receiptHash: Uint8Array.from(RECEIPT_HASH),
      externalAad: Uint8Array.from(RECORD_HASH),
      recipientPublicKey: Uint8Array.from((await recipient()).publicKey),
    });
    const pending = sealEncrypt0(input);
    input.plaintext.fill(0x66);
    input.kemStatementHash.fill(0);
    input.receiptHash.fill(0);
    input.externalAad.fill(0);
    input.recipientPublicKey.fill(0);
    input.kid = OTHER_KID;
    const sealed = await pending;
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const opened = await open(sealed.encrypt0);
    assert.equal(outcome(opened), "ok");
    if (opened.ok) assert.equal(toHex(opened.plaintext), "55".repeat(1024));
  });

  it("opens plain options", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    await expectOpens(await craft());
  });

  it("refuses open options that are not an object as disclosure-encoding", async () => {
    const bytes = await craft();
    for (const options of [null, undefined, 1, "kid"]) {
      const result = await openEncrypt0(bytes, options as unknown as OpenEncrypt0Options);
      assert.equal(outcome(result), "disclosure-encoding", String(options));
      if (!result.ok) assert.match(result.detail, /not an object/);
    }
  });

  it("refuses a getter on the open options without calling it", async () => {
    const options = await openOptions();
    let reads = 0;
    const trapped = { ...options } as Partial<OpenEncrypt0Options>;
    delete trapped.externalAad;
    Object.defineProperty(trapped, "externalAad", {
      enumerable: true,
      get() {
        reads += 1;
        return RECORD_HASH;
      },
    });
    const result = await openEncrypt0(await craft(), trapped as OpenEncrypt0Options);
    assert.equal(outcome(result), "disclosure-open-failed");
    if (!result.ok) assert.match(result.detail, /accessor/);
    assert.equal(reads, 0);
  });

  it("refuses Proxy open options without running a trap", async () => {
    const options = await openOptions();
    let traps = 0;
    const handler: ProxyHandler<OpenEncrypt0Options> = {};
    for (const name of ["get", "getOwnPropertyDescriptor", "ownKeys", "has", "getPrototypeOf"] as const) {
      (handler as Record<string, unknown>)[name] = (...args: unknown[]) => {
        traps += 1;
        return (Reflect[name] as (...a: unknown[]) => unknown)(...args);
      };
    }
    const result = await openEncrypt0(await craft(), new Proxy(options, handler));
    assert.equal(outcome(result), "disclosure-encoding");
    assert.equal(traps, 0);
  });

  it("refuses a Proxy around the sealed octets without running a trap", async () => {
    const bytes = await craft();
    let traps = 0;
    const handler: ProxyHandler<Uint8Array> = {
      get(target, key) {
        traps += 1;
        const value = Reflect.get(target, key, target) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    };
    const result = await openEncrypt0(new Proxy(bytes, handler), await openOptions());
    assert.equal(outcome(result), "disclosure-encoding");
    assert.equal(traps, 0);
  });

  it("copies the sealed octets and every option before the first await", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const bytes = await craft();
    const options = await openOptions({
      recipientPrivateKey: Uint8Array.from((await recipient()).privateKey),
      kemStatementHash: Uint8Array.from(STATEMENT_HASH),
      receiptHash: Uint8Array.from(RECEIPT_HASH),
      externalAad: Uint8Array.from(RECORD_HASH),
    });
    const pending = openEncrypt0(bytes, options);
    bytes.fill(0);
    options.recipientPrivateKey.fill(0);
    options.kemStatementHash.fill(0);
    options.receiptHash.fill(0);
    options.externalAad.fill(0);
    options.kid = OTHER_KID;
    assert.equal(outcome(await pending), "ok");
  });
});
