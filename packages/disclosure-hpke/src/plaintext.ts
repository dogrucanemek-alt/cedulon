/**
 * The sealed plaintext of one receipt: the deterministic CBOR map
 *
 *   { -71011: [presentation, pqHalf], -71012: pad }
 *
 * `presentation` is the SD-CWT presentation octets, `pqHalf` the octets of
 * its ML-DSA-87 COSE half, and `pad` a bstr of zero octets, the smallest one
 * that makes the whole map a multiple of 1024 octets. A padded plaintext is
 * at most 14336 octets.
 */
import { decodeCbor, encodeCbor, cborMap, isCborMap, mapGet, namedDecodeRefusal, type CborVal } from "@cedulon/cose";

import { copyView, readOptions, readView, viewOf } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import { LABEL_PAD, LABEL_PRESENTATION, PAD_BLOCK, SEALED_PLAINTEXT_MAX } from "./suite.ts";

export type SealedPresentation = {
  /** The SD-CWT presentation octets of one receipt. */
  presentation: Uint8Array;
  /** The octets of the presentation's ML-DSA-87 COSE half. */
  pqHalf: Uint8Array;
};

export type EncodeSealedPlaintextResult = { ok: true; plaintext: Uint8Array } | DisclosureRefusal;
export type DecodeSealedPlaintextResult = { ok: true; presentation: Uint8Array; pqHalf: Uint8Array } | DisclosureRefusal;

const PRESENTATION_FIELDS = ["presentation", "pqHalf"] as const;

/** Octets of a CBOR head for an argument `n` (major types 2 to 5). */
function headLength(n: number): number {
  if (n < 24) return 1;
  if (n < 0x100) return 2;
  if (n < 0x10000) return 3;
  if (n < 0x100000000) return 5;
  return 9;
}

// The map head (two entries), each key (-71011 and -71012 are five octets
// each: 0x3a and four argument octets), and the head of the two-element array.
const MAP_HEAD = 1;
const KEY_LENGTH = 5;
const ARRAY_HEAD = 1;

/** Octets of the sealed plaintext map without the pad bstr (neither its head nor its content). */
function unpaddedLength(presentationLength: number, pqHalfLength: number): number {
  return (
    MAP_HEAD +
    KEY_LENGTH +
    ARRAY_HEAD +
    headLength(presentationLength) +
    presentationLength +
    headLength(pqHalfLength) +
    pqHalfLength +
    KEY_LENGTH
  );
}

/**
 * The smallest pad length that brings `unpadded` octets plus the pad bstr
 * (head and content) to a multiple of 1024. The pad's head grows by one
 * octet at 24 and at 256 octets, so a remainder of 25 or 258 octets cannot be
 * met in the same block and takes the next one: the result is at most 1279.
 * The encoder writes this length and the decoder refuses any other.
 */
export function sealedPadLength(unpadded: number): number {
  const missing = (PAD_BLOCK - (unpadded % PAD_BLOCK)) % PAD_BLOCK;
  // Room for the pad bstr in this block, else in the next one. Only rooms of
  // 0, 25 and 258 octets fit no bstr (no length n has a head plus n octets
  // equal to them), and each of those fits one block later.
  for (const room of [missing, missing + PAD_BLOCK]) {
    for (const head of [1, 2, 3]) {
      const pad = room - head;
      if (pad >= 0 && headLength(pad) === head) return pad;
    }
  }
  throw new RangeError(`no pad for ${unpadded} octets: not a non-negative integer`);
}

/** The padded length of a plaintext whose map is `unpadded` octets before the pad. */
function paddedLength(unpadded: number): number {
  const pad = sealedPadLength(unpadded);
  return unpadded + headLength(pad) + pad;
}

/**
 * Encode one receipt's presentation and its PQ half as the padded sealed
 * plaintext. The size is computed from the two lengths before anything is
 * copied; over 14336 octets is `disclosure-too-large`.
 */
export function encodeSealedPlaintext(presentation: SealedPresentation): EncodeSealedPlaintextResult {
  const read = readOptions(presentation, PRESENTATION_FIELDS, "sealed presentation");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const presentationRead = readView(read.fields.presentation, "presentation");
  if (!presentationRead.ok) return refuse("disclosure-encoding", presentationRead.detail);
  if (read.fields.pqHalf.kind === "absent") return refuse("pq-signature-missing", "pqHalf is absent: a presentation is sealed with its ML-DSA-87 half");
  const pqRead = readView(read.fields.pqHalf, "pqHalf");
  if (!pqRead.ok) return refuse("disclosure-encoding", pqRead.detail);
  if (pqRead.length === 0) return refuse("pq-signature-missing", "pqHalf is empty: a presentation is sealed with its ML-DSA-87 half");

  const unpadded = unpaddedLength(presentationRead.length, pqRead.length);
  const total = paddedLength(unpadded);
  if (total > SEALED_PLAINTEXT_MAX) {
    return refuse("disclosure-too-large", `the padded plaintext would be ${total} octets; at most ${SEALED_PLAINTEXT_MAX}`);
  }
  const presentationOctets = copyView(presentationRead.view);
  const pqHalf = copyView(pqRead.view);
  if (presentationOctets === null || pqHalf === null) return refuse("disclosure-encoding", "a presentation part cannot be read (detached buffer)");
  const plaintext = encodeCbor(
    cborMap([
      [LABEL_PRESENTATION, [presentationOctets, pqHalf]],
      [LABEL_PAD, new Uint8Array(sealedPadLength(unpadded))],
    ]),
  );
  return { ok: true, plaintext: new Uint8Array(plaintext) };
}

function keyText(key: CborVal): string {
  return typeof key === "number" ? String(key) : typeof key === "string" ? `text ${JSON.stringify(key.slice(0, 32))}` : "a non-integer key";
}

/**
 * Decode one padded sealed plaintext. The pad is recomputed with
 * `sealedPadLength` from the two lengths found: any other pad length, a
 * non-zero pad octet, a total that is not a multiple of 1024, or a missing or
 * extra key is `disclosure-padding`.
 */
export function decodeSealedPlaintext(bytes: Uint8Array): DecodeSealedPlaintextResult {
  const view = viewOf(bytes, "the sealed plaintext");
  if (!view.ok) return refuse("disclosure-encoding", view.detail);
  if (view.length > SEALED_PLAINTEXT_MAX) {
    return refuse("disclosure-too-large", `the sealed plaintext is ${view.length} octets; at most ${SEALED_PLAINTEXT_MAX}`);
  }
  const octets = copyView(view.view);
  if (octets === null) return refuse("disclosure-encoding", "the sealed plaintext cannot be read (detached buffer)");

  let value: CborVal;
  try {
    value = decodeCbor(octets);
  } catch (err) {
    const reason = namedDecodeRefusal(err) ?? "unreadable";
    return refuse("disclosure-encoding", `the sealed plaintext is not deterministic CBOR (${reason})`);
  }
  if (!isCborMap(value)) return refuse("disclosure-encoding", "the sealed plaintext is not a map");
  for (const [key] of value.$map) {
    if (key !== LABEL_PRESENTATION && key !== LABEL_PAD) {
      return refuse("disclosure-padding", `key ${keyText(key)} is not one of ${LABEL_PRESENTATION} and ${LABEL_PAD}`);
    }
  }
  const pair = mapGet(value, LABEL_PRESENTATION);
  if (pair === undefined) return refuse("disclosure-padding", `key ${LABEL_PRESENTATION} (presentation) is missing`);
  const pad = mapGet(value, LABEL_PAD);
  if (pad === undefined) return refuse("disclosure-padding", `key ${LABEL_PAD} (pad) is missing`);

  if (!Array.isArray(pair)) return refuse("disclosure-encoding", `the value of ${LABEL_PRESENTATION} is not the array [presentation, pqHalf]`);
  if (pair.length === 0 || pair.length > 2) {
    return refuse("disclosure-encoding", `the value of ${LABEL_PRESENTATION} has ${pair.length} elements, not 2`);
  }
  const [presentation, pqHalf] = pair;
  if (!(presentation instanceof Uint8Array)) return refuse("disclosure-encoding", "the presentation is not a bstr");
  if (pqHalf === undefined) return refuse("pq-signature-missing", "the presentation has no ML-DSA-87 half");
  if (!(pqHalf instanceof Uint8Array)) return refuse("disclosure-encoding", "the ML-DSA-87 half is not a bstr");
  if (pqHalf.length === 0) return refuse("pq-signature-missing", "the ML-DSA-87 half is empty");
  if (!(pad instanceof Uint8Array)) return refuse("disclosure-encoding", "the pad is not a bstr");

  if (octets.length % PAD_BLOCK !== 0) {
    return refuse("disclosure-padding", `the sealed plaintext is ${octets.length} octets, not a multiple of ${PAD_BLOCK}`);
  }
  const expected = sealedPadLength(unpaddedLength(presentation.length, pqHalf.length));
  if (pad.length !== expected) {
    return refuse("disclosure-padding", `the pad is ${pad.length} octets; the smallest pad for this presentation is ${expected}`);
  }
  for (let i = 0; i < pad.length; i += 1) {
    if (pad[i] !== 0) return refuse("disclosure-padding", `pad octet ${i} is not zero`);
  }
  return { ok: true, presentation, pqHalf };
}
