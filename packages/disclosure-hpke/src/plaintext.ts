/**
 * The sealed plaintext of one receipt: the deterministic CBOR map
 *
 *   { -71011: [presentation, pqHalf], -71012: pad }
 *
 * `presentation` is the SD-CWT presentation octets and `pqHalf` the octets of
 * its issuer ML-DSA-87 COSE half. A hybrid holder presentation uses three
 * elements instead, `[presentation, detachedIssuerHalf, holderPqHalf]`: the
 * issuer half's payload is the CBOR simple `null`, and the opener restores
 * that payload from the issued SD-CWT inside the presentation's `kcwt`
 * before verifying. The two-element map is unchanged. `pad` is a bstr of
 * zero octets, the smallest one that makes the whole map a multiple of 1024
 * octets. A padded plaintext is at most 14336 octets.
 */
import {
  COSE_HDR_KCWT,
  cborMap,
  decodeCbor,
  decodeCoseSign1,
  decodeCoseSign1AllowingUnprotected,
  encodeCbor,
  isCborMap,
  mapGet,
  namedDecodeRefusal,
  type CborVal,
} from "@cedulon/cose";

import { copyView, readOptions, readView, viewOf, type FieldRead } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import { LABEL_PAD, LABEL_PRESENTATION, PAD_BLOCK, SEALED_PLAINTEXT_MAX } from "./suite.ts";

/** Claim -71101 (`pq-cnf`): the holder's ML-DSA-87 key on an issued blinded receipt. */
const HOLDER_PQ_CLAIM = -71101;

export type SealedPresentation = {
  /** The SD-CWT presentation octets of one receipt. */
  presentation: Uint8Array;
  /** The octets of the presentation's issuer ML-DSA-87 COSE half. */
  pqHalf: Uint8Array;
  /**
   * The holder's ML-DSA-87 COSE half. Present, the plaintext is the compact
   * triple and `pqHalf` is stored with a null payload. Absent, the plaintext
   * is the two-element map.
   */
  holderPqHalf?: Uint8Array;
};

export type EncodeSealedPlaintextResult = { ok: true; plaintext: Uint8Array } | DisclosureRefusal;
export type DecodeSealedPlaintextResult =
  | { ok: true; presentation: Uint8Array; pqHalf: Uint8Array; holderPqHalf?: Uint8Array }
  | DisclosureRefusal;

const PRESENTATION_FIELDS = ["presentation", "pqHalf", "holderPqHalf"] as const;

/** Octets of a CBOR head for an argument `n` (major types 2 to 5). */
function headLength(n: number): number {
  if (n < 24) return 1;
  if (n < 0x100) return 2;
  if (n < 0x10000) return 3;
  if (n < 0x100000000) return 5;
  return 9;
}

// The map head (two entries), each key (-71011 and -71012 are five octets
// each: 0x3a and four argument octets), and the head of the array.
const MAP_HEAD = 1;
const KEY_LENGTH = 5;
const ARRAY_HEAD = 1;

/**
 * Octets of the sealed plaintext map without the pad bstr. With two arguments
 * the array is `[presentation, pqHalf]`. A third argument adds the holder
 * half's head and content; the two-argument result does not change.
 */
function unpaddedLength(presentationLength: number, pqHalfLength: number, holderLength?: number): number {
  const two =
    MAP_HEAD +
    KEY_LENGTH +
    ARRAY_HEAD +
    headLength(presentationLength) +
    presentationLength +
    headLength(pqHalfLength) +
    pqHalfLength +
    KEY_LENGTH;
  if (holderLength === undefined) return two;
  return two + headLength(holderLength) + holderLength;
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

function tooLarge(total: number): DisclosureRefusal {
  return refuse("disclosure-too-large", `the padded plaintext would be ${total} octets; at most ${SEALED_PLAINTEXT_MAX}`);
}

/**
 * The issuer ML-DSA-87 half with its payload replaced by the CBOR simple
 * `null`. The protected header and the signature stay the octets that were
 * signed; only the stored payload changes.
 */
function detachIssuerHalf(pqHalf: Uint8Array): { ok: true; detached: Uint8Array } | DisclosureRefusal {
  let parts: CborVal;
  try {
    parts = decodeCbor(pqHalf);
  } catch {
    return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a COSE_Sign1");
  }
  if (!Array.isArray(parts) || parts.length !== 4) return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a COSE_Sign1");
  const protectedHeader = parts[0];
  const unprotected = parts[1];
  const payload = parts[2];
  const signature = parts[3];
  if (!(protectedHeader instanceof Uint8Array) || !isCborMap(unprotected) || unprotected.$map.length !== 0) {
    return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a COSE_Sign1");
  }
  if (!(payload instanceof Uint8Array) || payload.length === 0 || !(signature instanceof Uint8Array) || signature.length === 0) {
    return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a COSE_Sign1");
  }
  return { ok: true, detached: new Uint8Array(encodeCbor([protectedHeader, cborMap([]), null, signature])) };
}

/** A holder half that was presented, or none when the field was not. An accessor or a hidden field is refused. */
function presentedHolder(read: FieldRead): { ok: true; view: Uint8Array | undefined } | DisclosureRefusal {
  if (read.kind === "absent" || read.kind === "inherited") return { ok: true, view: undefined };
  if (read.kind === "value" && read.value === undefined) return { ok: true, view: undefined };
  const view = readView(read, "holderPqHalf");
  if (!view.ok) return refuse("disclosure-encoding", view.detail);
  if (view.length === 0) return refuse("pq-signature-missing", "holderPqHalf is empty: a hybrid holder presentation is sealed with its ML-DSA-87 half");
  return { ok: true, view: view.view };
}

/**
 * Encode one receipt's presentation and its issuer PQ half as the padded
 * sealed plaintext. With `holderPqHalf`, the issuer half is stored detached
 * and the holder half is the third array element. The size is computed from
 * the stored lengths before the map is written; over 14336 octets is
 * `disclosure-too-large`. Without `holderPqHalf` the map is the two-element
 * map.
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
  const holder = presentedHolder(read.fields.holderPqHalf);
  if (!holder.ok) return holder;

  if (holder.view === undefined) {
    const unpadded = unpaddedLength(presentationRead.length, pqRead.length);
    const total = paddedLength(unpadded);
    if (total > SEALED_PLAINTEXT_MAX) return tooLarge(total);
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

  const pqHalf = copyView(pqRead.view);
  if (pqHalf === null) return refuse("disclosure-encoding", "a presentation part cannot be read (detached buffer)");
  const detached = detachIssuerHalf(pqHalf);
  if (!detached.ok) return detached;
  const unpadded = unpaddedLength(presentationRead.length, detached.detached.length, holder.view.length);
  const total = paddedLength(unpadded);
  if (total > SEALED_PLAINTEXT_MAX) return tooLarge(total);
  const presentationOctets = copyView(presentationRead.view);
  const holderOctets = copyView(holder.view);
  if (presentationOctets === null || holderOctets === null) return refuse("disclosure-encoding", "a presentation part cannot be read (detached buffer)");
  const plaintext = encodeCbor(
    cborMap([
      [LABEL_PRESENTATION, [presentationOctets, detached.detached, holderOctets]],
      [LABEL_PAD, new Uint8Array(sealedPadLength(unpadded))],
    ]),
  );
  return { ok: true, plaintext: new Uint8Array(plaintext) };
}

function keyText(key: CborVal): string {
  return typeof key === "number" ? String(key) : typeof key === "string" ? `text ${JSON.stringify(key.slice(0, 32))}` : "a non-integer key";
}

/** The issued SD-CWT payload carried in a presentation's `kcwt`, or null when the presentation has none. */
function issuedPayloadFromPresentation(presentation: Uint8Array): Uint8Array | null {
  try {
    const msg = decodeCoseSign1AllowingUnprotected(presentation);
    const header = decodeCbor(msg.protectedHeader);
    if (!isCborMap(header)) return null;
    const kcwt = mapGet(header, COSE_HDR_KCWT);
    if (!Array.isArray(kcwt) || kcwt.length !== 4) return null;
    const payload = kcwt[2];
    return payload instanceof Uint8Array ? payload : null;
  } catch {
    return null;
  }
}

function payloadNamesHolder(payload: Uint8Array): boolean {
  try {
    const claims = decodeCbor(payload);
    return isCborMap(claims) && mapGet(claims, HOLDER_PQ_CLAIM) !== undefined;
  } catch {
    return false;
  }
}

/** True when the issued blinded receipt's payload names claim -71101. A receipt that does not decode does not. */
export function issuedNamesHolderPq(issued: Uint8Array): boolean {
  try {
    return payloadNamesHolder(decodeCoseSign1(issued).payload);
  } catch {
    return false;
  }
}

/** True when the presentation's issued payload, inside `kcwt`, names claim -71101. */
export function presentationNamesHolderPq(presentation: Uint8Array): boolean {
  const payload = issuedPayloadFromPresentation(presentation);
  return payload !== null && payloadNamesHolder(payload);
}

/**
 * The issuer half with the payload the presentation's `kcwt` holds, in place
 * of the stored `null`. The result is the COSE_Sign1 that was sealed.
 */
function rebuildIssuerHalf(presentation: Uint8Array, detached: CborVal): Uint8Array | null {
  if (!Array.isArray(detached) || detached.length !== 4) return null;
  const protectedHeader = detached[0];
  const unprotected = detached[1];
  const payload = detached[2];
  const signature = detached[3];
  if (!(protectedHeader instanceof Uint8Array) || !isCborMap(unprotected) || unprotected.$map.length !== 0) return null;
  if (payload !== null || !(signature instanceof Uint8Array) || signature.length === 0) return null;
  const issued = issuedPayloadFromPresentation(presentation);
  if (issued === null) return null;
  return new Uint8Array(encodeCbor([protectedHeader, cborMap([]), issued, signature]));
}

function padFault(octets: Uint8Array, pad: CborVal, expected: number): DisclosureRefusal | null {
  if (!(pad instanceof Uint8Array)) return refuse("disclosure-encoding", "the pad is not a bstr");
  if (octets.length % PAD_BLOCK !== 0) {
    return refuse("disclosure-padding", `the sealed plaintext is ${octets.length} octets, not a multiple of ${PAD_BLOCK}`);
  }
  if (pad.length !== expected) {
    return refuse("disclosure-padding", `the pad is ${pad.length} octets; the smallest pad for this presentation is ${expected}`);
  }
  for (let i = 0; i < pad.length; i += 1) {
    if (pad[i] !== 0) return refuse("disclosure-padding", `pad octet ${i} is not zero`);
  }
  return null;
}

/**
 * Decode one padded sealed plaintext. The pad is recomputed with
 * `sealedPadLength` from the stored lengths: any other pad length, a
 * non-zero pad octet, a total that is not a multiple of 1024, or a missing or
 * extra key is `disclosure-padding`. A three-element array is the compact
 * holder form; the returned `pqHalf` is the issuer half with its payload
 * restored. Any other array length is `disclosure-encoding`.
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
  if (pair.length === 3) return decodeCompact(pair, pad, octets);
  if (pair.length === 0 || pair.length > 2) {
    return refuse("disclosure-encoding", `the value of ${LABEL_PRESENTATION} has ${pair.length} elements, not 2 or 3`);
  }
  const [presentation, pqHalf] = pair;
  if (!(presentation instanceof Uint8Array)) return refuse("disclosure-encoding", "the presentation is not a bstr");
  if (pqHalf === undefined) return refuse("pq-signature-missing", "the presentation has no ML-DSA-87 half");
  if (!(pqHalf instanceof Uint8Array)) return refuse("disclosure-encoding", "the ML-DSA-87 half is not a bstr");
  if (pqHalf.length === 0) return refuse("pq-signature-missing", "the ML-DSA-87 half is empty");
  const fault = padFault(octets, pad, sealedPadLength(unpaddedLength(presentation.length, pqHalf.length)));
  if (fault !== null) return fault;
  return { ok: true, presentation, pqHalf };
}

function decodeCompact(pair: CborVal[], pad: CborVal, octets: Uint8Array): DecodeSealedPlaintextResult {
  const presentation = pair[0];
  const detached = pair[1];
  const holder = pair[2];
  if (!(presentation instanceof Uint8Array)) return refuse("disclosure-encoding", "the presentation is not a bstr");
  if (!(detached instanceof Uint8Array)) return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a detached COSE_Sign1");
  let parsed: CborVal;
  try {
    parsed = decodeCbor(detached);
  } catch {
    return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a detached COSE_Sign1");
  }
  const pqHalf = rebuildIssuerHalf(presentation, parsed);
  if (pqHalf === null) return refuse("disclosure-encoding", "the issuer ML-DSA-87 half is not a detached COSE_Sign1");
  if (!(holder instanceof Uint8Array)) return refuse("disclosure-encoding", "the holder ML-DSA-87 half is not a bstr");
  if (holder.length === 0) return refuse("pq-signature-missing", "the holder ML-DSA-87 half is empty");
  const fault = padFault(octets, pad, sealedPadLength(unpaddedLength(presentation.length, detached.length, holder.length)));
  if (fault !== null) return fault;
  const result = Object.create(null) as { ok: true; presentation: Uint8Array; pqHalf: Uint8Array; holderPqHalf: Uint8Array };
  defineData(result, "ok", true);
  defineData(result, "presentation", presentation);
  defineData(result, "pqHalf", pqHalf);
  defineData(result, "holderPqHalf", holder);
  return result;
}

function defineData(target: object, name: string, value: unknown): void {
  Object.defineProperty(target, name, { value, enumerable: true, writable: false, configurable: false });
}
