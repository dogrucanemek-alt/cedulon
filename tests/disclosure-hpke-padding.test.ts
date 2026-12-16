import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { cborMap, decodeCbor, encodeCbor, isCborMap, mapGet, type CborVal } from "@cedulon/cose";
import {
  PAD_BLOCK,
  PAD_MAX,
  SEALED_PLAINTEXT_MAX,
  decodeSealedPlaintext,
  encodeSealedPlaintext,
  openEncrypt0,
  sealEncrypt0,
  type SealedPresentation,
} from "@cedulon/disclosure-hpke";
import { sealedPadLength } from "../packages/disclosure-hpke/dist/plaintext.js";
import {
  EK_LABEL,
  assemble,
  openOptions,
  outcome,
  protectedBytes,
  requirePositiveHpkeRuntime,
  sealInput,
  sealParts,
  toHex,
} from "./helpers/disclosure-hpke.ts";

const PRESENTATION = -71011;
const PAD = -71012;

/** CBOR head octets for a length, written out here rather than taken from the package. */
function head(n: number): number {
  return n < 24 ? 1 : n < 256 ? 2 : n < 65536 ? 3 : 5;
}

/**
 * A presentation of `p` octets and a PQ half of `q` octets. With both at
 * 256 octets or more, the map before the pad is 18 + p + q octets: map head
 * 1, key 5, array head 1, two bstr heads of 3, key 5.
 */
function parts(p: number, q = 300): SealedPresentation {
  return {
    presentation: Uint8Array.from({ length: p }, (_, i) => (i * 7 + 1) & 0xff),
    pqHalf: Uint8Array.from({ length: q }, (_, i) => (i * 13 + 5) & 0xff),
  };
}

/** The sealed plaintext map written directly, with a chosen pad and extra entries. */
function writeMap(value: SealedPresentation, pad: Uint8Array, extra: Array<[CborVal, CborVal]> = []): Uint8Array {
  return new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation, value.pqHalf]], [PAD, pad], ...extra])));
}

function encoded(value: SealedPresentation): Uint8Array {
  const result = encodeSealedPlaintext(value);
  assert.equal(outcome(result), "ok", result.ok ? "" : result.detail);
  return result.ok ? result.plaintext : new Uint8Array(0);
}

/** The length of the pad bstr inside an encoded plaintext, read back with the core decoder. */
function padOf(plaintext: Uint8Array): number {
  const map = decodeCbor(plaintext);
  assert.equal(isCborMap(map), true);
  const pad = isCborMap(map) ? mapGet(map, PAD) : undefined;
  assert.equal(pad instanceof Uint8Array, true);
  return (pad as Uint8Array).length;
}

/** A COSE_Sign1 with `payload`, or with a null payload when `payload` is null. */
function coseSign1(payload: Uint8Array | null): Uint8Array {
  const protectedHeader = new Uint8Array(encodeCbor(cborMap([[1, -50]])));
  return new Uint8Array(encodeCbor([protectedHeader, cborMap([]), payload, new Uint8Array([1, 2, 3, 4])]));
}

/** A presentation whose `kcwt` holds `issuedPayload` as the issued SD-CWT payload. */
function presentationAround(issuedPayload: Uint8Array): Uint8Array {
  const issuedProtected = new Uint8Array(encodeCbor(cborMap([[1, -19]])));
  const kcwt = [issuedProtected, cborMap([]), issuedPayload, new Uint8Array([9])];
  const protectedHeader = new Uint8Array(encodeCbor(cborMap([[1, -19], [13, kcwt]])));
  const kbtPayload = new Uint8Array(encodeCbor(cborMap([[3, "aud"]])));
  return new Uint8Array(encodeCbor([protectedHeader, cborMap([]), kbtPayload, new Uint8Array([7])]));
}

/** Octets of the sealed map before the pad, for a three-element presentation array. */
function unpaddedTriple(p: number, q: number, h: number): number {
  return 1 + 5 + 1 + head(p) + p + head(q) + q + head(h) + h + 5;
}

function writeTriple(presentation: Uint8Array, pqHalf: Uint8Array, holder: Uint8Array, pad: Uint8Array): Uint8Array {
  return new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [presentation, pqHalf, holder]], [PAD, pad]])));
}

function expectDecodeRefusal(bytes: Uint8Array, code: string, detail?: RegExp) {
  const result = decodeSealedPlaintext(bytes);
  assert.equal(outcome(result), code, result.ok ? "decoded" : result.detail);
  if (detail !== undefined && !result.ok) assert.match(result.detail, detail);
}

describe("disclosure-hpke smallest pad", () => {
  it("is the smallest pad for every remainder, and at most 1279 octets", () => {
    let largest = 0;
    for (let unpadded = 4096; unpadded < 4096 + PAD_BLOCK; unpadded += 1) {
      let smallest = 0;
      while ((unpadded + head(smallest) + smallest) % PAD_BLOCK !== 0) smallest += 1;
      assert.equal(sealedPadLength(unpadded), smallest, `unpadded ${unpadded}`);
      largest = Math.max(largest, smallest);
    }
    assert.equal(largest, 1279);
    assert.equal(PAD_MAX, 1279);
  });

  it("pads a remainder of 1 with an empty pad to exactly 1024 octets", () => {
    const value = parts(705);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 1024);
    assert.equal(padOf(plaintext), 0);
  });

  it("pads a remainder of 25 with 1046 octets to exactly 2048", () => {
    const value = parts(681);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 2048);
    assert.equal(padOf(plaintext), 1046);
  });

  it("pads a remainder of 258 with 1279 octets to exactly 2048", () => {
    const value = parts(448);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 2048);
    assert.equal(padOf(plaintext), 1279);
  });

  it("pads a remainder of 24 with 23 octets (one-octet pad head)", () => {
    const value = parts(682);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 1024);
    assert.equal(padOf(plaintext), 23);
  });

  it("pads a remainder of 26 with 24 octets (two-octet pad head)", () => {
    const value = parts(680);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 1024);
    assert.equal(padOf(plaintext), 24);
  });

  it("pads a remainder of 257 with 255 octets (two-octet pad head)", () => {
    const value = parts(449);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 1024);
    assert.equal(padOf(plaintext), 255);
  });

  it("pads a remainder of 259 with 256 octets (three-octet pad head)", () => {
    const value = parts(447);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 1024);
    assert.equal(padOf(plaintext), 256);
  });

  it("pads a map already on a block boundary with a whole block (1021 octets)", () => {
    const value = parts(706);
    const plaintext = encoded(value);
    assert.equal(plaintext.length, 2048);
    assert.equal(padOf(plaintext), 1021);
  });

  it("writes the map {-71011: [presentation, pqHalf], -71012: zero pad} in deterministic order", () => {
    const value = parts(705);
    const plaintext = encoded(value);
    assert.equal(toHex(plaintext), toHex(writeMap(value, new Uint8Array(0))));
    assert.equal(toHex(plaintext.subarray(0, 7)), "a23a0001156282");
  });
});

describe("disclosure-hpke sealed plaintext decoder", () => {
  it("decodes what the encoder wrote", () => {
    const value = parts(681);
    const result = decodeSealedPlaintext(encoded(value));
    assert.equal(outcome(result), "ok");
    if (!result.ok) return;
    assert.equal(toHex(result.presentation), toHex(value.presentation));
    assert.equal(toHex(result.pqHalf), toHex(value.pqHalf));
  });

  it("refuses a pad one octet longer as disclosure-padding", () => {
    expectDecodeRefusal(writeMap(parts(681), new Uint8Array(1047)), "disclosure-padding", /not a multiple of 1024/);
  });

  it("refuses a pad one octet shorter as disclosure-padding", () => {
    expectDecodeRefusal(writeMap(parts(681), new Uint8Array(1045)), "disclosure-padding", /not a multiple of 1024/);
  });

  it("refuses an all-zero pad one block longer than the smallest as disclosure-padding", () => {
    // The smallest pad here is 1046 octets (2048 in total); 2070 also ends on a block boundary.
    const bytes = writeMap(parts(681), new Uint8Array(1046 + 1024));
    assert.equal(bytes.length, 3072);
    expectDecodeRefusal(bytes, "disclosure-padding", /smallest pad/);
  });

  it("refuses one non-zero pad octet as disclosure-padding", () => {
    const pad = new Uint8Array(1046);
    pad[700] = 1;
    expectDecodeRefusal(writeMap(parts(681), pad), "disclosure-padding", /pad octet 700 is not zero/);
  });

  it("refuses a missing pad key as disclosure-padding", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation, value.pqHalf]]])));
    expectDecodeRefusal(bytes, "disclosure-padding", /-71012 \(pad\) is missing/);
  });

  it("refuses a missing presentation key as disclosure-padding", () => {
    expectDecodeRefusal(new Uint8Array(encodeCbor(cborMap([[PAD, new Uint8Array(1017)]]))), "disclosure-padding", /-71011 \(presentation\) is missing/);
  });

  it("refuses an extra key as disclosure-padding, with the total and the pad otherwise right", () => {
    // The extra entry is exactly 1024 octets (key 5, bstr head 3, 1016 octets),
    // so the total stays a multiple of 1024 and the pad stays the smallest.
    const value = parts(681);
    const bytes = writeMap(value, new Uint8Array(1046), [[-71013, new Uint8Array(1016)]]);
    assert.equal(bytes.length, 2048 + 1024);
    expectDecodeRefusal(bytes, "disclosure-padding", /key -71013 is not one of/);
  });

  it("refuses a presentation without its PQ half as pq-signature-missing", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation]], [PAD, new Uint8Array(1046)]])));
    expectDecodeRefusal(bytes, "pq-signature-missing");
  });

  it("refuses an empty PQ half as pq-signature-missing", () => {
    expectDecodeRefusal(writeMap({ presentation: parts(681).presentation, pqHalf: new Uint8Array(0) }, new Uint8Array(1046)), "pq-signature-missing");
  });

  it("refuses unsorted keys as disclosure-encoding", () => {
    const value = parts(705);
    const sorted = writeMap(value, new Uint8Array(0));
    // Move the pad entry (key 3a00011563, empty bstr 40) in front of the presentation entry.
    const padEntry = Uint8Array.from([0x3a, 0x00, 0x01, 0x15, 0x63, 0x40]);
    const unsorted = Uint8Array.from([0xa2, ...padEntry, ...sorted.subarray(1, sorted.length - padEntry.length)]);
    assert.equal(unsorted.length, 1024);
    expectDecodeRefusal(unsorted, "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("refuses a non-minimal head as disclosure-encoding", () => {
    const sorted = writeMap(parts(704), new Uint8Array(0));
    const longer = Uint8Array.from([0xb8, 0x02, ...sorted.subarray(1)]);
    assert.equal(longer.length, 1024);
    expectDecodeRefusal(longer, "disclosure-encoding", /cbor-non-deterministic/);
  });

  it("refuses a presentation value that is not an array as disclosure-encoding", () => {
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, parts(681).presentation], [PAD, new Uint8Array(1046)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /not the array/);
  });

  it("refuses an empty presentation array as disclosure-encoding", () => {
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, []], [PAD, new Uint8Array(1013)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /has 0 elements/);
  });

  it("refuses a presentation array of four as disclosure-encoding", () => {
    const p = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [p.presentation, p.pqHalf, p.pqHalf, p.pqHalf]], [PAD, new Uint8Array(0)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /has 4 elements, not 2 or 3/);
  });

  it("accepts a compact triple and restores the issuer half's payload from the presentation", () => {
    const issuedPayload = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
    const full = coseSign1(issuedPayload);
    const detached = coseSign1(null);
    const presentation = presentationAround(issuedPayload);
    const holder = Uint8Array.from({ length: 40 }, (_, i) => i + 1);
    const pad = new Uint8Array(sealedPadLength(unpaddedTriple(presentation.length, detached.length, holder.length)));
    const decoded = decodeSealedPlaintext(writeTriple(presentation, detached, holder, pad));
    assert.equal(outcome(decoded), "ok", decoded.ok ? "" : `${decoded.code}: ${decoded.detail}`);
    if (!decoded.ok) return;
    assert.equal(toHex(decoded.pqHalf), toHex(full));
    assert.equal(toHex(decoded.holderPqHalf ?? new Uint8Array()), toHex(holder));
    assert.equal(toHex(decoded.presentation), toHex(presentation));
  });

  it("refuses a three-element array whose issuer half still carries its payload as disclosure-encoding", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation, value.pqHalf, value.pqHalf]], [PAD, new Uint8Array(1046)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /not a detached COSE_Sign1/);
  });

  it("refuses a presentation that is not a bstr as disclosure-encoding", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [toHex(value.presentation), value.pqHalf]], [PAD, new Uint8Array(1046)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /presentation is not a bstr/);
  });

  it("refuses a PQ half that is not a bstr as disclosure-encoding", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation, toHex(value.pqHalf)]], [PAD, new Uint8Array(1046)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /ML-DSA-87 half is not a bstr/);
  });

  it("refuses a pad that is not a bstr as disclosure-encoding", () => {
    const value = parts(681);
    const bytes = new Uint8Array(encodeCbor(cborMap([[PRESENTATION, [value.presentation, value.pqHalf]], [PAD, "0".repeat(1046)]])));
    expectDecodeRefusal(bytes, "disclosure-encoding", /pad is not a bstr/);
  });

  it("refuses a plaintext that is not a map as disclosure-encoding", () => {
    expectDecodeRefusal(new Uint8Array(encodeCbor([new Uint8Array(1019)])), "disclosure-encoding", /not a map/);
  });

  it("refuses a sealed plaintext whose buffer is detached as disclosure-encoding", () => {
    const bytes = encoded(parts(705));
    structuredClone(bytes.buffer, { transfer: [bytes.buffer] });
    expectDecodeRefusal(bytes, "disclosure-encoding", /detached/);
  });

  it("refuses octets that are not a Uint8Array as disclosure-encoding", () => {
    expectDecodeRefusal(toHex(encoded(parts(705))) as unknown as Uint8Array, "disclosure-encoding", /not a Uint8Array/);
  });
});

describe("disclosure-hpke sealed plaintext encoder", () => {
  it("encodes a presentation with its PQ half", () => {
    assert.equal(outcome(encodeSealedPlaintext(parts(705))), "ok");
  });

  it("refuses a presentation without its PQ half as pq-signature-missing", () => {
    const result = encodeSealedPlaintext({ presentation: parts(705).presentation } as SealedPresentation);
    assert.equal(outcome(result), "pq-signature-missing");
  });

  it("decodes a compact triple without calling a pqHalf setter on Object.prototype", () => {
    const issuedPayload = Uint8Array.from([9, 8, 7, 6, 5, 4, 3, 2]);
    const full = coseSign1(issuedPayload);
    const presentation = presentationAround(issuedPayload);
    const holder = Uint8Array.from({ length: 24 }, (_, i) => 200 - i);
    const encoded = encodeSealedPlaintext({ presentation, pqHalf: full, holderPqHalf: holder });
    assert.equal(outcome(encoded), "ok", encoded.ok ? "" : `${encoded.code}: ${encoded.detail}`);
    if (!encoded.ok) return;
    let reads = 0;
    const previous = Object.getOwnPropertyDescriptor(Object.prototype, "pqHalf");
    Object.defineProperty(Object.prototype, "pqHalf", {
      configurable: true,
      enumerable: true,
      set() {
        reads += 1;
      },
      get() {
        reads += 1;
        return new Uint8Array([9]);
      },
    });
    try {
      const decoded = decodeSealedPlaintext(encoded.plaintext);
      assert.equal(reads, 0);
      assert.equal(outcome(decoded), "ok", decoded.ok ? "" : decoded.detail);
      if (!decoded.ok) return;
      assert.equal(toHex(decoded.pqHalf), toHex(full));
    } finally {
      if (previous === undefined) delete (Object.prototype as { pqHalf?: unknown }).pqHalf;
      else Object.defineProperty(Object.prototype, "pqHalf", previous);
    }
  });

  it("encodes a holder half as a compact triple and decodes the issuer half unchanged", () => {
    const issuedPayload = Uint8Array.from([9, 8, 7, 6, 5, 4, 3, 2]);
    const full = coseSign1(issuedPayload);
    const presentation = presentationAround(issuedPayload);
    const holder = Uint8Array.from({ length: 24 }, (_, i) => 200 - i);
    const encoded = encodeSealedPlaintext({ presentation, pqHalf: full, holderPqHalf: holder });
    assert.equal(outcome(encoded), "ok", encoded.ok ? "" : `${encoded.code}: ${encoded.detail}`);
    if (!encoded.ok) return;
    const decoded = decodeSealedPlaintext(encoded.plaintext);
    assert.equal(outcome(decoded), "ok", decoded.ok ? "" : decoded.detail);
    if (!decoded.ok) return;
    assert.equal(toHex(decoded.pqHalf), toHex(full));
    assert.equal(toHex(decoded.holderPqHalf ?? new Uint8Array()), toHex(holder));
    assert.equal(encoded.plaintext.length % 1024, 0);
  });

  it("refuses an empty holder half as pq-signature-missing", () => {
    const encoded = encodeSealedPlaintext({ ...parts(705), holderPqHalf: new Uint8Array(0) });
    assert.equal(outcome(encoded), "pq-signature-missing");
  });

  it("leaves a holderPqHalf only on the prototype out of the two-element plaintext and does not call it", () => {
    const value = parts(705);
    let reads = 0;
    const previous = Object.getOwnPropertyDescriptor(Object.prototype, "holderPqHalf");
    Object.defineProperty(Object.prototype, "holderPqHalf", {
      configurable: true,
      enumerable: true,
      get() {
        reads += 1;
        return new Uint8Array([1, 2, 3, 4]);
      },
    });
    try {
      const encoded = encodeSealedPlaintext(value);
      assert.equal(reads, 0);
      assert.equal(outcome(encoded), "ok", encoded.ok ? "" : encoded.detail);
      if (encoded.ok) assert.equal(toHex(encoded.plaintext.subarray(0, 7)), "a23a0001156282");
    } finally {
      if (previous === undefined) delete (Object.prototype as { holderPqHalf?: unknown }).holderPqHalf;
      else Object.defineProperty(Object.prototype, "holderPqHalf", previous);
    }
  });

  it("refuses a holderPqHalf getter as disclosure-encoding and does not call it", () => {
    let reads = 0;
    const value = parts(705) as SealedPresentation & { holderPqHalf?: Uint8Array };
    Object.defineProperty(value, "holderPqHalf", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return new Uint8Array([1, 2, 3, 4]);
      },
    });
    const encoded = encodeSealedPlaintext(value);
    assert.equal(reads, 0);
    assert.equal(outcome(encoded), "disclosure-encoding");
    if (!encoded.ok) assert.match(encoded.detail, /accessor/);
  });

  it("refuses an empty PQ half as pq-signature-missing", () => {
    assert.equal(outcome(encodeSealedPlaintext({ presentation: parts(705).presentation, pqHalf: new Uint8Array(0) })), "pq-signature-missing");
  });

  it("refuses a PQ half that is hex text as disclosure-encoding", () => {
    const value = { presentation: parts(705).presentation, pqHalf: toHex(parts(705).pqHalf) as unknown as Uint8Array };
    assert.equal(outcome(encodeSealedPlaintext(value)), "disclosure-encoding");
  });

  it("refuses a presentation that is not a Uint8Array as disclosure-encoding", () => {
    const value = { presentation: [1, 2, 3] as unknown as Uint8Array, pqHalf: parts(705).pqHalf };
    assert.equal(outcome(encodeSealedPlaintext(value)), "disclosure-encoding");
  });

  it("refuses a presentation whose buffer is detached as disclosure-encoding", () => {
    const value = parts(705);
    structuredClone(value.presentation.buffer, { transfer: [value.presentation.buffer] });
    const result = encodeSealedPlaintext(value);
    assert.equal(outcome(result), "disclosure-encoding");
    if (!result.ok) assert.match(result.detail, /detached/);
  });

  it("refuses a getter on the PQ half without calling it", () => {
    const value = parts(705);
    let reads = 0;
    const trapped = { presentation: value.presentation } as Partial<SealedPresentation>;
    Object.defineProperty(trapped, "pqHalf", {
      enumerable: true,
      get() {
        reads += 1;
        return value.pqHalf;
      },
    });
    const result = encodeSealedPlaintext(trapped as SealedPresentation);
    assert.equal(outcome(result), "disclosure-encoding");
    if (!result.ok) assert.match(result.detail, /accessor/);
    assert.equal(reads, 0);
  });

  it("refuses a Proxy without running a trap", () => {
    let traps = 0;
    const handler: ProxyHandler<SealedPresentation> = {
      get(target, key) {
        traps += 1;
        return Reflect.get(target, key) as unknown;
      },
      ownKeys(target) {
        traps += 1;
        return Reflect.ownKeys(target);
      },
      getOwnPropertyDescriptor(target, key) {
        traps += 1;
        return Reflect.getOwnPropertyDescriptor(target, key);
      },
    };
    assert.equal(outcome(encodeSealedPlaintext(new Proxy(parts(705), handler))), "disclosure-encoding");
    assert.equal(traps, 0);
  });

  it("refuses an unknown field as disclosure-encoding", () => {
    const value = { ...parts(705), pad: new Uint8Array(0) };
    assert.equal(outcome(encodeSealedPlaintext(value as SealedPresentation)), "disclosure-encoding");
  });

  it("encodes an input with a null prototype", () => {
    const value = Object.assign(Object.create(null) as object, parts(705));
    assert.equal(outcome(encodeSealedPlaintext(value as SealedPresentation)), "ok");
  });

  it("refuses an input that is not an object as disclosure-encoding", () => {
    for (const value of [null, undefined, 1, "presentation"]) {
      const result = encodeSealedPlaintext(value as unknown as SealedPresentation);
      assert.equal(outcome(result), "disclosure-encoding", String(value));
      if (!result.ok) assert.match(result.detail, /not an object/);
    }
  });

  it("returns a plaintext that does not share memory with the presentation", () => {
    const value = parts(705);
    const result = encodeSealedPlaintext(value);
    value.presentation.fill(0);
    value.pqHalf.fill(0);
    assert.equal(outcome(result), "ok");
    if (!result.ok) return;
    const decoded = decodeSealedPlaintext(result.plaintext);
    assert.equal(outcome(decoded), "ok");
    if (decoded.ok) assert.equal(toHex(decoded.presentation), toHex(parts(705).presentation));
  });
});

describe("disclosure-hpke size bound", () => {
  // 18 + p + q octets before the pad, with q = 4627; a remainder of 1 makes the pad empty.
  const at = (total: number) => parts(total - 1 - 18 - 4627, 4627);

  it("encodes a padded plaintext of exactly 14336 octets", () => {
    assert.equal(SEALED_PLAINTEXT_MAX, 14336);
    assert.equal(encoded(at(14336)).length, 14336);
  });

  it("refuses a padded plaintext of 15360 octets in the encoder as disclosure-too-large", () => {
    const result = encodeSealedPlaintext(at(15360));
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /15360 octets/);
  });

  it("refuses a padded plaintext of 16384 octets in the encoder as disclosure-too-large", () => {
    const result = encodeSealedPlaintext(at(16384));
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /16384 octets/);
  });

  it("decodes a padded plaintext of exactly 14336 octets", () => {
    assert.equal(outcome(decodeSealedPlaintext(writeMap(at(14336), new Uint8Array(0)))), "ok");
  });

  it("refuses a padded plaintext of 14337 octets in the decoder as disclosure-too-large", () => {
    expectDecodeRefusal(new Uint8Array(14337), "disclosure-too-large", /14337 octets/);
  });

  it("refuses a new label before it reads a presentation array, as disclosure-padding", () => {
    const issuedPayload = Uint8Array.from([1, 2, 3, 4]);
    const detached = coseSign1(null);
    const presentation = presentationAround(issuedPayload);
    const holder = new Uint8Array(8);
    const pad = new Uint8Array(sealedPadLength(unpaddedTriple(presentation.length, detached.length, holder.length)));
    const bytes = new Uint8Array(
      encodeCbor(cborMap([[PRESENTATION, [presentation, detached, holder]], [PAD, pad], [-71013, new Uint8Array(0)]])),
    );
    assert.ok(bytes.length <= SEALED_PLAINTEXT_MAX);
    expectDecodeRefusal(bytes, "disclosure-padding", /key -71013 is not one of/);
  });

  it("refuses a padded plaintext of 15360 octets in the decoder as disclosure-too-large", () => {
    const bytes = writeMap(at(15360), new Uint8Array(0));
    assert.equal(bytes.length, 15360);
    expectDecodeRefusal(bytes, "disclosure-too-large");
  });

  it("refuses a padded plaintext of 16384 octets in the decoder as disclosure-too-large", () => {
    const bytes = writeMap(at(16384), new Uint8Array(0));
    assert.equal(bytes.length, 16384);
    expectDecodeRefusal(bytes, "disclosure-too-large");
  });

  it("seals and opens a padded plaintext of exactly 14336 octets", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    const plaintext = encoded(at(14336));
    const sealed = await sealEncrypt0(await sealInput({ plaintext }));
    assert.equal(outcome(sealed), "ok");
    if (!sealed.ok) return;
    const opened = await openEncrypt0(sealed.encrypt0, await openOptions());
    assert.equal(outcome(opened), "ok");
    if (opened.ok) assert.equal(toHex(opened.plaintext), toHex(plaintext));
  });

  it("refuses to seal 15360 octets as disclosure-too-large", async () => {
    assert.equal(outcome(await sealEncrypt0(await sealInput({ plaintext: new Uint8Array(15360) }))), "disclosure-too-large");
  });

  it("refuses to seal 16384 octets as disclosure-too-large", async () => {
    assert.equal(outcome(await sealEncrypt0(await sealInput({ plaintext: new Uint8Array(16384) }))), "disclosure-too-large");
  });

  async function sealedOf(length: number): Promise<Uint8Array> {
    const header = protectedBytes();
    const sealed = await sealParts(header, { plaintext: new Uint8Array(length) });
    return assemble(header, cborMap([[EK_LABEL, sealed.ek]]), sealed.ciphertext);
  }

  it("opens an object whose ciphertext carries 14336 octets", async () => {
    if (!requirePositiveHpkeRuntime()) return;
    assert.equal(outcome(await openEncrypt0(await sealedOf(14336), await openOptions())), "ok");
  });

  it("refuses an object whose ciphertext carries 15360 octets as disclosure-too-large", async () => {
    const result = await openEncrypt0(await sealedOf(15360), await openOptions());
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /ciphertext is 15376 octets/);
  });

  it("refuses an object whose ciphertext carries 16384 octets as disclosure-too-large", async () => {
    const result = await openEncrypt0(await sealedOf(16384), await openOptions());
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /cbor-too-large/);
  });

  it("refuses an object whose ciphertext is 14353 octets as disclosure-too-large", async () => {
    const bytes = assemble(protectedBytes(), cborMap([[EK_LABEL, new Uint8Array(1665)]]), new Uint8Array(14353));
    const result = await openEncrypt0(bytes, await openOptions());
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /ciphertext is 14353 octets/);
  });

  it("refuses a 9-octet item carrying 2^53 as disclosure-encoding, not disclosure-too-large", async () => {
    const result = await openEncrypt0(Uint8Array.of(0x1b, 0x00, 0x20, 0, 0, 0, 0, 0, 0), await openOptions());
    assert.equal(outcome(result), "disclosure-encoding");
    if (!result.ok) assert.match(result.detail, /cbor-too-large: more than 4096 elements or an integer beyond 2\^53/);
  });

  it("refuses an array of 4097 elements as disclosure-encoding, not disclosure-too-large", async () => {
    const bytes = new Uint8Array(3 + 4097);
    bytes.set([0x99, 0x10, 0x01]);
    const result = await openEncrypt0(bytes, await openOptions());
    assert.equal(outcome(result), "disclosure-encoding");
  });

  it("refuses sealed octets over the reader's 65536 before decoding them as disclosure-too-large", async () => {
    const result = await openEncrypt0(new Uint8Array(65537), await openOptions());
    assert.equal(outcome(result), "disclosure-too-large");
    if (!result.ok) assert.match(result.detail, /65537 octets/);
  });
});
