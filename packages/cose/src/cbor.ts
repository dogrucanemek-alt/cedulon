/** Deterministic CBOR (RFC 8949 §4.2.1) for Cedulon claim types. Zero deps. */

export type CborVal =
  | null
  | boolean
  | number
  | string
  | Uint8Array
  | CborVal[]
  | CborMap
  | CborSimple;

export type CborMap = { readonly $map: Array<[CborVal, CborVal]> };

/** CBOR simple value 32..255 (RFC 8949). simple(59) is SD-CWT `redacted_claim_keys`. */
export type CborSimple = { readonly $simple: number };

export function cborSimple(value: number): CborSimple {
  if (!Number.isInteger(value) || value < 32 || value > 255) {
    throw new Error("cbor-unsupported");
  }
  return { $simple: value };
}

export function isCborSimple(value: CborVal): value is CborSimple {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    !ArrayBuffer.isView(value) &&
    "$simple" in value &&
    !("$map" in value)
  );
}

export function cborMap(entries: Array<[CborVal, CborVal]>): CborMap {
  return { $map: entries };
}

export function isCborMap(value: CborVal): value is CborMap {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !ArrayBuffer.isView(value) && "$map" in value;
}

const MT_UINT = 0;
const MT_NINT = 1;
const MT_BSTR = 2;
const MT_TSTR = 3;
const MT_ARRAY = 4;
const MT_MAP = 5;

// fatal: ill-formed UTF-8 must not become U+FFFD, or those octets and the
// encoding of U+FFFD would be one string while a receipt hash still names
// the original octets. ignoreBOM: a leading EF BB BF is U+FEFF, and dropping
// it would make the decoded text a different value than the bytes.
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Ill-formed UTF-8 throws. A leading EF BB BF stays U+FEFF; it is not stripped. */
export function decodeUtf8Fatal(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes);
}

export function encodeCbor(value: CborVal): Uint8Array {
  return Buffer.concat(encodeParts(value));
}

function encodeParts(value: CborVal): Buffer[] {
  if (value === null) {
    return [Buffer.from([0xf6])];
  }
  if (typeof value === "boolean") {
    return [Buffer.from([value ? 0xf5 : 0xf4])];
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new Error("cbor-non-integer");
    }
    return [encodeInt(value)];
  }
  if (typeof value === "string") {
    // A lone surrogate is not a Unicode scalar value. Encoding it would
    // replace it with U+FFFD, so the bytes would decode to different text
    // than the text that was offered for signing.
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(value)) {
      throw new Error("cbor-invalid-text");
    }
    const utf8 = Buffer.from(value, "utf8");
    return [head(MT_TSTR, utf8.length), utf8];
  }
  if (value instanceof Uint8Array) {
    const bytes = Buffer.from(value);
    return [head(MT_BSTR, bytes.length), bytes];
  }
  if (isCborMap(value)) {
    const entries = value.$map.map(([k, v]) => {
      const key = Buffer.concat(encodeParts(k));
      const val = Buffer.concat(encodeParts(v));
      return { key, val };
    });
    entries.sort((a, b) => compareEncodedKeys(a.key, b.key));
    // Two entries with the same encoded key are one key written twice.
    // Emitting that map would put a receipt hash on bytes this decoder
    // refuses to read back.
    for (let i = 1; i < entries.length; i += 1) {
      if (entries[i].key.equals(entries[i - 1].key)) {
        throw new Error("cbor-duplicate-key");
      }
    }
    const parts: Buffer[] = [head(MT_MAP, entries.length)];
    for (const e of entries) {
      parts.push(e.key, e.val);
    }
    return parts;
  }
  if (isCborSimple(value)) {
    // The factory's range, checked again here: a hand-built { $simple } outside
    // 32..255 would encode to bytes this module's decoder refuses.
    const simple = value.$simple;
    if (!Number.isInteger(simple) || simple < 32 || simple > 255) throw new Error("cbor-unsupported");
    return [Buffer.from([0xf8, simple])];
  }
  const parts: Buffer[] = [head(MT_ARRAY, value.length)];
  for (const item of value) {
    parts.push(...encodeParts(item));
  }
  return parts;
}

/** RFC 8949 §4.2.1: bytewise lexicographic order of encoded keys. */
export function compareEncodedKeys(a: Buffer, b: Buffer): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

function encodeInt(n: number): Buffer {
  if (n >= 0) {
    return head(MT_UINT, n);
  }
  return head(MT_NINT, -1 - n);
}

function head(major: number, n: number): Buffer {
  const hi = major << 5;
  if (n < 24) {
    return Buffer.from([hi | n]);
  }
  if (n < 256) {
    return Buffer.from([hi | 24, n]);
  }
  if (n < 65536) {
    const b = Buffer.alloc(3);
    b[0] = hi | 25;
    b.writeUInt16BE(n, 1);
    return b;
  }
  if (n <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = hi | 26;
    b.writeUInt32BE(n, 1);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = hi | 27;
  b.writeBigUInt64BE(BigInt(n), 1);
  return b;
}

/** One signed object. The largest fixture COSE in this tree is a few hundred bytes. */
export const CBOR_MAX_BYTES = 65_536;
/** COSE_Sign1 is an array of four, header and claims are maps: depth 4 in honest use. */
export const CBOR_MAX_DEPTH = 16;
/** Arrays and maps. A receipt claim map has 12 keys. */
export const CBOR_MAX_ELEMENTS = 4_096;
/** Text and byte strings inside one value. */
export const CBOR_MAX_STRING = 16_384;

type Reader = { bytes: Buffer; offset: number; maxString: number };

function remaining(r: Reader): number {
  return r.bytes.length - r.offset;
}

export function decodeCbor(bytes: Uint8Array): CborVal {
  return decodeCborWithStringBound(bytes, CBOR_MAX_STRING);
}

/**
 * `decodeCbor` with another bound for each text and byte string; every other
 * bound and rule is the same. Only the SLH-DSA checkpoint object's outer
 * array uses it, for its 29,792-octet signature.
 */
export function decodeCborWithStringBound(bytes: Uint8Array, maxString: number): CborVal {
  return decodeCborItem(bytes, maxString);
}

/**
 * Decode a SHA-512 checkpoint payload. A repeated key inside the map at
 * label -70113 is `checkpoint-transition-invalid`. Every other refusal
 * keeps the name `decodeCbor` throws. Not exported from the package root.
 */
export function decodeCborSha512CheckpointPayload(bytes: Uint8Array): CborVal {
  return decodeCborItem(bytes, CBOR_MAX_STRING, {
    classifyTransitionDuplicate: true,
    insideTransition: false,
  });
}

type DecodeWalk = {
  classifyTransitionDuplicate: boolean;
  insideTransition: boolean;
};

function decodeCborItem(bytes: Uint8Array, maxString: number, walk?: DecodeWalk): CborVal {
  if (bytes.length > CBOR_MAX_BYTES) {
    throw new Error("cbor-too-large");
  }
  const r: Reader = { bytes: Buffer.from(bytes), offset: 0, maxString };
  const value = readVal(r, 0, walk);
  if (r.offset !== r.bytes.length) {
    throw new Error("cbor-trailing");
  }
  // One value has one encoding (RFC 8949 §4.2.1). A longer head or a map
  // whose keys are out of bytewise order is a second spelling, and
  // receiptHash is SHA-256 of these octets, so the second spelling is a
  // second identity.
  const again = encodeCbor(value);
  if (again.length !== r.bytes.length) {
    throw new Error("cbor-non-deterministic");
  }
  for (let i = 0; i < again.length; i += 1) {
    if (again[i] !== r.bytes[i]) {
      throw new Error("cbor-non-deterministic");
    }
  }
  return value;
}

function readVal(r: Reader, depth: number, walk?: DecodeWalk): CborVal {
  if (depth > CBOR_MAX_DEPTH) {
    throw new Error("cbor-too-deep");
  }
  const ib = r.bytes[r.offset];
  if (ib === undefined) {
    throw new Error("cbor-eof");
  }
  r.offset += 1;
  const major = ib >> 5;
  const ai = ib & 31;
  if (ib === 0xf4) return false;
  if (ib === 0xf5) return true;
  if (ib === 0xf6) return null;
  // simple values 32..255 (one extra byte). Floats, tags, and the short form
  // of simple 0..31 stay refused: a float's payload must not be read as a length.
  if (major === 7 && ai === 24) {
    if (remaining(r) < 1) throw new Error("cbor-eof");
    const simple = r.bytes[r.offset]!;
    r.offset += 1;
    if (simple < 32) throw new Error("cbor-non-deterministic");
    return cborSimple(simple);
  }
  if (major > MT_MAP) {
    throw new Error("cbor-unsupported");
  }
  const n = readLength(r, ai);
  if (major === MT_UINT) return n;
  // -1 - MAX_SAFE_INTEGER is not a safe integer, so a negative that wide
  // cannot round-trip through the encoder. Refuse it before the subtraction.
  if (major === MT_NINT) {
    if (n >= Number.MAX_SAFE_INTEGER) {
      throw new Error("cbor-too-large");
    }
    return -1 - n;
  }
  if (major === MT_BSTR || major === MT_TSTR) {
    if (n > r.maxString) {
      throw new Error("cbor-too-large");
    }
    if (n > remaining(r)) {
      throw new Error("cbor-eof");
    }
    const slice = r.bytes.subarray(r.offset, r.offset + n);
    r.offset += n;
    if (major === MT_BSTR) {
      return new Uint8Array(slice);
    }
    try {
      return utf8Decoder.decode(slice);
    } catch {
      throw new Error("cbor-invalid-text");
    }
  }
  if (major === MT_ARRAY) {
    if (n > CBOR_MAX_ELEMENTS) {
      throw new Error("cbor-too-large");
    }
    if (n > remaining(r)) {
      throw new Error("cbor-eof");
    }
    const arr: CborVal[] = [];
    const childWalk =
      walk === undefined
        ? undefined
        : { classifyTransitionDuplicate: walk.classifyTransitionDuplicate, insideTransition: walk.insideTransition };
    for (let i = 0; i < n; i += 1) {
      arr.push(readVal(r, depth + 1, childWalk));
    }
    return arr;
  }
  if (n > CBOR_MAX_ELEMENTS) {
    throw new Error("cbor-too-large");
  }
  if (n * 2 > remaining(r)) {
    throw new Error("cbor-eof");
  }
  const entries: Array<[CborVal, CborVal]> = [];
  const seen = new Set<string>();
  const payloadMap = walk?.classifyTransitionDuplicate === true && depth === 0;
  const thisIsTransition = walk?.insideTransition === true;
  for (let i = 0; i < n; i += 1) {
    const keyWalk =
      walk === undefined
        ? undefined
        : { classifyTransitionDuplicate: walk.classifyTransitionDuplicate, insideTransition: walk.insideTransition };
    const key = readVal(r, depth + 1, keyWalk);
    const valueWalk =
      walk === undefined
        ? undefined
        : {
            classifyTransitionDuplicate: walk.classifyTransitionDuplicate,
            insideTransition: walk.insideTransition || (payloadMap && key === -70113),
          };
    const val = readVal(r, depth + 1, valueWalk);
    const id = Buffer.from(encodeCbor(key)).toString("hex");
    if (seen.has(id)) {
      throw new Error(thisIsTransition ? "checkpoint-transition-invalid" : "cbor-duplicate-key");
    }
    seen.add(id);
    entries.push([key, val]);
  }
  return cborMap(entries);
}

function readLength(r: Reader, ai: number): number {
  if (ai < 24) return ai;
  if (ai === 24) {
    if (remaining(r) < 1) throw new Error("cbor-eof");
    const v = r.bytes[r.offset];
    if (v === undefined) throw new Error("cbor-eof");
    r.offset += 1;
    return v;
  }
  if (ai === 25) {
    if (remaining(r) < 2) throw new Error("cbor-eof");
    const v = r.bytes.readUInt16BE(r.offset);
    r.offset += 2;
    return v;
  }
  if (ai === 26) {
    if (remaining(r) < 4) throw new Error("cbor-eof");
    const v = r.bytes.readUInt32BE(r.offset);
    r.offset += 4;
    return v;
  }
  if (ai === 27) {
    if (remaining(r) < 8) throw new Error("cbor-eof");
    const v = r.bytes.readBigUInt64BE(r.offset);
    r.offset += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("cbor-too-large");
    }
    return Number(v);
  }
  throw new Error("cbor-indefinite");
}

export function mapGet(map: CborMap, key: number | string): CborVal | undefined {
  for (const [k, v] of map.$map) {
    if (k === key) return v;
  }
  return undefined;
}

export function mapGetSimple(map: CborMap, simple: number): CborVal | undefined {
  for (const [k, v] of map.$map) {
    if (isCborSimple(k) && k.$simple === simple) return v;
  }
  return undefined;
}

export function asMap(value: CborVal): CborMap {
  if (!isCborMap(value)) {
    throw new Error("cbor-not-map");
  }
  return value;
}

export function asArray(value: CborVal): CborVal[] {
  if (!Array.isArray(value)) {
    throw new Error("cbor-not-array");
  }
  return value;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error("hex-odd");
  }
  if (hex !== hex.toLowerCase()) {
    throw new Error("hex-not-lowercase");
  }
  // Buffer.from(..., "hex") drops characters that are not hex digits, so
  // "01zz" and "01" would be the same bytes and the same receipt hash.
  if (!/^[0-9a-f]*$/.test(hex)) {
    throw new Error("hex-not-hex");
  }
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

/**
 * The refusals MUST-T4-18 and MUST-T4-19 require to stay named. A decoder
 * bound that surfaces as "signature failed" has kept the bound and lost the
 * name, and an operator can no longer tell a limit from a forgery.
 */
export const NAMED_DECODE_REFUSALS: ReadonlySet<string> = new Set([
  "cbor-too-large",
  "cbor-too-deep",
  // An item shorter than its declared length, and octets after the one
  // item, are shape refusals, not signature verdicts.
  "cbor-eof",
  "cbor-trailing",
  "cbor-duplicate-key",
  // Two writings of one value are two identities. receiptHash is SHA-256 of
  // the transport octets, so a second spelling mints a second hash.
  "cbor-non-deterministic",
  // Ill-formed text replaced with U+FFFD would be a second writing of a
  // well-formed string, while the receipt hash still names the octets.
  "cbor-invalid-text",
  // A non-empty unprotected header is a shape refusal of the profile, not a
  // signature verdict; without this entry the decoder named it and the
  // public name path returned null, which is the "kept the bound, lost the
  // name" failure the path exists to prevent.
  "cose-sign1-unprotected",
  // The protected header is not the map the profile requires.
  "cose-protected-header",
  // A tag, a float or a simple value: outside the item types the profile
  // decodes, refused before its payload is read.
  "cbor-unsupported",
  // An indefinite length, or a reserved additional-information value.
  "cbor-indefinite",
  // Not the array of four a COSE_Sign1 is, or a payload that is not a map.
  "cbor-not-array",
  "cbor-not-map",
  "cose-sign1-length",
  "cose-sign1-types",
  // The hex the object travels as. Buffer.from(..., "hex") would read each
  // of these as the bytes of a second spelling of the same object.
  "hex-odd",
  "hex-not-lowercase",
  "hex-not-hex",
]);

export function namedDecodeRefusal(err: unknown): string | null {
  const msg = err instanceof Error ? err.message : "";
  return NAMED_DECODE_REFUSALS.has(msg) ? msg : null;
}
