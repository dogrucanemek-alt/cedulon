/**
 * COSE_Encrypt0 in the HPKE Integrated Encryption mode of
 * draft-ietf-cose-hpke-27 Section 3.2, profiled for one sealed receipt:
 *
 *   [ protected: bstr .cbor {1: -65601, 4: kid, -71001: kemStatementHash, -71002: receiptHash},
 *     unprotected: {-4: ek},
 *     ciphertext: bstr ]
 *
 * HPKE Base mode, empty `info`, no `psk_id`, the ciphertext carried in the
 * structure (never detached, never nil), untagged. The HPKE `aad` is the
 * RFC 9052 Enc_structure with context "Encrypt0" and the caller's
 * `external_aad` (the disclosure record hash).
 */
import {
  CBOR_MAX_BYTES,
  CBOR_MAX_STRING,
  COSE_HDR_ALG,
  COSE_HDR_KID,
  cborMap,
  decodeCbor,
  encodeCbor,
  isCborMap,
  isCborSimple,
  mapGet,
  namedDecodeRefusal,
  type CborMap,
  type CborVal,
} from "@cedulon/cose";
import { isUtf8 } from "node:buffer";
import { NotSupportedError, type CipherSuite } from "hpke";

import { copyView, readFixedBytes, readOptions, readText, readView, sameOctets, viewOf } from "./input.ts";
import { refuse, type DisclosureRefusal } from "./refusal.ts";
import {
  AEAD_TAG_LENGTH,
  COSE_ALG_HPKE_MLKEM1024_P384,
  COSE_HDR_EK,
  EK_LENGTH,
  ENC_STRUCTURE_CONTEXT,
  HASH_LENGTH,
  KEM_PRIVATE_KEY_LENGTH,
  KEM_PUBLIC_KEY_LENGTH,
  LABEL_KEM_STATEMENT_HASH,
  LABEL_RECEIPT_HASH,
  SEALED_PLAINTEXT_MAX,
  hpkeSuite,
} from "./suite.ts";

export type SealEncrypt0Input = {
  /** The padded sealed plaintext of one receipt (`encodeSealedPlaintext`), at most 14336 octets. */
  plaintext: Uint8Array;
  /** The recipient's 1665-octet MLKEM1024-P384 public key, as its KEM key statement carries it. */
  recipientPublicKey: Uint8Array;
  /** The `recipient` string of the disclosure record; the header carries its UTF-8 octets. */
  kid: string;
  /** SHA-256 of the recipient's KEM key statement, 32 octets. */
  kemStatementHash: Uint8Array;
  /** The hash of the one receipt sealed inside, 32 octets. */
  receiptHash: Uint8Array;
  /** `external_aad`: the disclosure record hash, 32 octets. */
  externalAad: Uint8Array;
};

export type OpenEncrypt0Options = {
  /** The recipient's 32-octet MLKEM1024-P384 private key (the serialized seed). */
  recipientPrivateKey: Uint8Array;
  /** The `kid` the object must carry: the disclosure record's `recipient`. */
  kid: string;
  /** The `kemStatementHash` the object must carry, 32 octets. */
  kemStatementHash: Uint8Array;
  /** The `receiptHash` the object must carry, 32 octets. */
  receiptHash: Uint8Array;
  /** `external_aad`: the disclosure record hash, 32 octets. */
  externalAad: Uint8Array;
};

export type SealEncrypt0Result = { ok: true; encrypt0: Uint8Array } | DisclosureRefusal;
export type OpenEncrypt0Result = { ok: true; plaintext: Uint8Array } | DisclosureRefusal;

const SEAL_FIELDS = ["plaintext", "recipientPublicKey", "kid", "kemStatementHash", "receiptHash", "externalAad"] as const;
const OPEN_FIELDS = ["recipientPrivateKey", "kid", "kemStatementHash", "receiptHash", "externalAad"] as const;
const PROTECTED_LABELS: ReadonlySet<CborVal> = new Set<CborVal>([COSE_HDR_ALG, COSE_HDR_KID, LABEL_KEM_STATEMENT_HASH, LABEL_RECEIPT_HASH]);
const UNPROTECTED_LABELS: ReadonlySet<CborVal> = new Set<CborVal>([COSE_HDR_EK]);
const CIPHERTEXT_MAX = SEALED_PLAINTEXT_MAX + AEAD_TAG_LENGTH;
const EMPTY_INFO = new Uint8Array(0);

/** The protected header bstr content. The deterministic encoding orders it 1, 4, -71001, -71002. */
export function encrypt0ProtectedHeader(kid: Uint8Array, kemStatementHash: Uint8Array, receiptHash: Uint8Array): Uint8Array {
  return new Uint8Array(
    encodeCbor(
      cborMap([
        [COSE_HDR_ALG, COSE_ALG_HPKE_MLKEM1024_P384],
        [COSE_HDR_KID, kid],
        [LABEL_KEM_STATEMENT_HASH, kemStatementHash],
        [LABEL_RECEIPT_HASH, receiptHash],
      ]),
    ),
  );
}

/** RFC 9052 Section 5.3: Enc_structure = ["Encrypt0", protected, external_aad], the HPKE `aad`. */
export function encrypt0EncStructure(protectedHeader: Uint8Array, externalAad: Uint8Array): Uint8Array {
  return new Uint8Array(encodeCbor([ENC_STRUCTURE_CONTEXT, protectedHeader, externalAad]));
}

function errorName(err: unknown): string {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

function unsupported(err: unknown): DisclosureRefusal {
  return refuse(
    "pq-unsupported-runtime",
    `this runtime (Node ${process.versions.node}) does not run MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM: ${errorName(err)}`,
  );
}

function suiteOrRefusal(): { ok: true; suite: CipherSuite } | DisclosureRefusal {
  try {
    return { ok: true, suite: hpkeSuite() };
  } catch (err) {
    return unsupported(err);
  }
}

/**
 * Seal one plaintext to the recipient. Every input is read and copied before
 * the first `await`, so a caller that changes its arrays while the promise
 * is pending does not change what is sealed.
 */
export async function sealEncrypt0(input: SealEncrypt0Input): Promise<SealEncrypt0Result> {
  const read = readOptions(input, SEAL_FIELDS, "sealEncrypt0 input");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const fields = read.fields;
  const kid = readText(fields.kid, "kid", CBOR_MAX_STRING);
  if (!kid.ok) return refuse("disclosure-kid", kid.detail);
  const statementHash = readFixedBytes(fields.kemStatementHash, "kemStatementHash", HASH_LENGTH);
  if (!statementHash.ok) return refuse("disclosure-statement-hash", statementHash.detail);
  const receiptHash = readFixedBytes(fields.receiptHash, "receiptHash", HASH_LENGTH);
  if (!receiptHash.ok) return refuse("disclosure-receipt-set", receiptHash.detail);
  const publicKey = readFixedBytes(fields.recipientPublicKey, "recipientPublicKey", KEM_PUBLIC_KEY_LENGTH);
  if (!publicKey.ok) return refuse("kem-key-length", publicKey.detail);
  const externalAad = readFixedBytes(fields.externalAad, "externalAad", HASH_LENGTH);
  if (!externalAad.ok) return refuse("disclosure-encoding", externalAad.detail);
  const plaintextRead = readView(fields.plaintext, "plaintext");
  if (!plaintextRead.ok) return refuse("disclosure-encoding", plaintextRead.detail);
  if (plaintextRead.length > SEALED_PLAINTEXT_MAX) {
    return refuse("disclosure-too-large", `plaintext is ${plaintextRead.length} octets; a padded plaintext is at most ${SEALED_PLAINTEXT_MAX}`);
  }
  const plaintext = copyView(plaintextRead.view);
  if (plaintext === null) return refuse("disclosure-encoding", "plaintext cannot be read (detached buffer)");

  const protectedHeader = encrypt0ProtectedHeader(kid.octets, statementHash.value, receiptHash.value);
  if (protectedHeader.length > CBOR_MAX_STRING) {
    // The opener reads the protected header as one bstr of the outer array.
    return refuse("disclosure-kid", `kid makes the protected header ${protectedHeader.length} octets; the reader reads at most ${CBOR_MAX_STRING} per bstr`);
  }
  const aad = encrypt0EncStructure(protectedHeader, externalAad.value);

  const built = suiteOrRefusal();
  if (!built.ok) return built;
  const suite = built.suite;
  let recipientKey;
  try {
    recipientKey = await suite.DeserializePublicKey(publicKey.value);
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("kem-key-length", `recipientPublicKey is not an MLKEM1024-P384 public key: ${errorName(err)}`);
  }
  let sealed: { encapsulatedSecret: Uint8Array; ciphertext: Uint8Array };
  try {
    sealed = await suite.Seal(recipientKey, plaintext, { aad, info: EMPTY_INFO });
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("kem-key-length", `HPKE could not seal to recipientPublicKey: ${errorName(err)}`);
  }
  const encrypt0 = encodeCbor([protectedHeader, cborMap([[COSE_HDR_EK, sealed.encapsulatedSecret]]), sealed.ciphertext]);
  return { ok: true, encrypt0: new Uint8Array(encrypt0) };
}

/**
 * The declared length of the first byte or text string longer than `max`
 * octets, found by walking the item heads of `bytes` in order; null when there
 * is none or the heads cannot be walked (an indefinite length, a reserved
 * value, a truncated head). This is the package's own measurement of an octet
 * length, taken when the reader refused the object as `cbor-too-large`.
 */
export function oversizedString(bytes: Uint8Array, max: number): number | null {
  let offset = 0;
  let pending = 1;
  while (pending > 0) {
    if (offset >= bytes.length) return null;
    pending -= 1;
    const initial = bytes[offset]!;
    offset += 1;
    const major = initial >> 5;
    const info = initial & 0x1f;
    let argument = info;
    if (info >= 24) {
      if (info > 27) return null;
      const size = 1 << (info - 24);
      if (offset + size > bytes.length) return null;
      argument = 0;
      for (let i = 0; i < size; i += 1) argument = argument * 256 + bytes[offset + i]!;
      offset += size;
    }
    if (major === 2 || major === 3) {
      if (argument > max) return argument;
      offset += argument;
    } else if (major === 4) {
      pending += argument;
    } else if (major === 5) {
      pending += 2 * argument;
    } else if (major === 6) {
      pending += 1;
    }
  }
  return null;
}

export type ParsedEncrypt0 = {
  ok: true;
  protectedHeader: Uint8Array;
  kid: Uint8Array;
  kemStatementHash: Uint8Array;
  receiptHash: Uint8Array;
  ek: Uint8Array;
  ciphertext: Uint8Array;
};

function labelText(label: CborVal): string {
  if (typeof label === "number") return String(label);
  if (typeof label === "string") return `text ${JSON.stringify(label.slice(0, 32))}`;
  if (typeof label === "boolean" || label === null) return String(label);
  if (label instanceof Uint8Array) return "a bstr";
  if (Array.isArray(label)) return "an array";
  if (isCborSimple(label)) return `simple(${label.$simple})`;
  return "a map";
}

/**
 * The checks of one sealed object, in the order of the decision note
 * (section 10): the outer structure and its deterministic encoding; the
 * protected header bstr decoded on its own; an absent or malformed `kid`,
 * `kemStatementHash`, `receiptHash` or `ek` under its own name; any other
 * header fault; then `alg`. The values are compared by the caller, then the
 * object is opened.
 */
export function parseEncrypt0(bytes: Uint8Array): ParsedEncrypt0 | DisclosureRefusal {
  let outer: CborVal;
  try {
    outer = decodeCbor(bytes);
  } catch (err) {
    const reason = namedDecodeRefusal(err) ?? "unreadable";
    if (reason === "cbor-too-large") {
      // The reader gives this one name to three bounds: an octet length, more
      // than 4096 elements, an integer beyond 2^53. Only the first is a size.
      const over = oversizedString(bytes, CBOR_MAX_STRING);
      if (over !== null) {
        return refuse(
          "disclosure-too-large",
          `the sealed object holds a ${over}-octet string; the @cedulon/cose reader reads at most ${CBOR_MAX_STRING} per string (cbor-too-large)`,
        );
      }
      return refuse(
        "disclosure-encoding",
        "the sealed object is not CBOR the profile reads (cbor-too-large: more than 4096 elements or an integer beyond 2^53, not an octet length)",
      );
    }
    const tagged = reason === "cbor-unsupported" ? ": a tag or a float; the profile's COSE_Encrypt0 is untagged" : "";
    return refuse("disclosure-encoding", `the sealed object is not deterministic CBOR the profile reads (${reason}${tagged})`);
  }
  if (!Array.isArray(outer) || outer.length !== 3) {
    return refuse("disclosure-encoding", "a COSE_Encrypt0 is an untagged array of three: protected, unprotected, ciphertext");
  }
  const [protectedBstr, unprotected, ciphertext] = outer;
  if (!(protectedBstr instanceof Uint8Array)) return refuse("disclosure-encoding", "the protected header is not a bstr");
  if (!isCborMap(unprotected)) return refuse("disclosure-encoding", "the unprotected header is not a map");
  if (ciphertext === null) return refuse("disclosure-encoding", "the ciphertext is nil: detached content is outside the profile");
  if (!(ciphertext instanceof Uint8Array)) return refuse("disclosure-encoding", "the ciphertext is not a bstr");
  if (ciphertext.length > CIPHERTEXT_MAX) {
    return refuse(
      "disclosure-too-large",
      `the ciphertext is ${ciphertext.length} octets; its plaintext would exceed ${SEALED_PLAINTEXT_MAX} octets`,
    );
  }

  // RFC 9052 Section 3: a zero-length protected bstr is an empty header map.
  let header: CborMap;
  if (protectedBstr.length === 0) {
    header = cborMap([]);
  } else {
    let decoded: CborVal;
    try {
      decoded = decodeCbor(protectedBstr);
    } catch (err) {
      const reason = namedDecodeRefusal(err) ?? "unreadable";
      return refuse("disclosure-encoding", `the protected header is not deterministic CBOR (${reason})`);
    }
    if (!isCborMap(decoded)) return refuse("disclosure-encoding", "the protected header is not a map");
    header = decoded;
  }

  const kid = mapGet(header, COSE_HDR_KID);
  if (kid === undefined) return refuse("disclosure-kid", "kid (4) is absent from the protected header");
  if (!(kid instanceof Uint8Array)) return refuse("disclosure-kid", "kid (4) is not a bstr");
  // The kid is the recipient's thumbprint as UTF-8 text: empty or ill-formed
  // UTF-8 is a malformed kid, named in this first step (section 10).
  if (kid.length === 0) return refuse("disclosure-kid", "kid (4) is empty");
  if (!isUtf8(kid)) return refuse("disclosure-kid", "kid (4) is not well-formed UTF-8");
  const statementHash = mapGet(header, LABEL_KEM_STATEMENT_HASH);
  if (statementHash === undefined) {
    return refuse("disclosure-statement-hash", "kemStatementHash (-71001) is absent from the protected header");
  }
  if (!(statementHash instanceof Uint8Array)) return refuse("disclosure-statement-hash", "kemStatementHash (-71001) is not a bstr");
  if (statementHash.length !== HASH_LENGTH) {
    return refuse("disclosure-statement-hash", `kemStatementHash (-71001) is ${statementHash.length} octets, not ${HASH_LENGTH}`);
  }
  const receiptHash = mapGet(header, LABEL_RECEIPT_HASH);
  if (receiptHash === undefined) return refuse("disclosure-receipt-set", "receiptHash (-71002) is absent from the protected header");
  if (!(receiptHash instanceof Uint8Array)) return refuse("disclosure-receipt-set", "receiptHash (-71002) is not a bstr");
  if (receiptHash.length !== HASH_LENGTH) {
    return refuse("disclosure-receipt-set", `receiptHash (-71002) is ${receiptHash.length} octets, not ${HASH_LENGTH}`);
  }
  const ek = mapGet(unprotected, COSE_HDR_EK);
  if (ek === undefined) return refuse("disclosure-ek", "ek (-4) is absent from the unprotected header");
  if (!(ek instanceof Uint8Array)) return refuse("disclosure-ek", "ek (-4) is not a bstr");
  if (ek.length !== EK_LENGTH) return refuse("disclosure-ek", `ek (-4) is ${ek.length} octets, not ${EK_LENGTH}`);

  for (const [label] of header.$map) {
    if (!PROTECTED_LABELS.has(label)) {
      return refuse("disclosure-header", `label ${labelText(label)} is not allowed in the protected header`);
    }
  }
  for (const [label] of unprotected.$map) {
    if (!UNPROTECTED_LABELS.has(label)) {
      const where = PROTECTED_LABELS.has(label) ? "belongs in the protected header" : "is not allowed in the unprotected header";
      return refuse("disclosure-header", `label ${labelText(label)} ${where}`);
    }
  }
  const alg = mapGet(header, COSE_HDR_ALG);
  if (alg === undefined) return refuse("disclosure-header", "alg (1) is absent from the protected header");
  if (typeof alg !== "number") return refuse("disclosure-header", "alg (1) is not an integer");
  if (alg !== COSE_ALG_HPKE_MLKEM1024_P384) {
    return refuse("disclosure-alg", `alg is ${alg}; the only suite is ${COSE_ALG_HPKE_MLKEM1024_P384} (MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM)`);
  }
  return { ok: true, protectedHeader: protectedBstr, kid, kemStatementHash: statementHash, receiptHash, ek, ciphertext };
}

/**
 * Open one sealed object. The options are read and copied first, then the
 * object, all before the first `await`. Refusals of the object follow the
 * order of `parseEncrypt0`, then the values are compared against the
 * expected ones (`kid`, `kemStatementHash`, `receiptHash`), then HPKE opens.
 */
export async function openEncrypt0(bytes: Uint8Array, options: OpenEncrypt0Options): Promise<OpenEncrypt0Result> {
  const read = readOptions(options, OPEN_FIELDS, "openEncrypt0 options");
  if (!read.ok) return refuse("disclosure-encoding", read.detail);
  const fields = read.fields;
  const kid = readText(fields.kid, "kid", CBOR_MAX_STRING);
  if (!kid.ok) return refuse("disclosure-kid", kid.detail);
  const statementHash = readFixedBytes(fields.kemStatementHash, "kemStatementHash", HASH_LENGTH);
  if (!statementHash.ok) return refuse("disclosure-statement-hash", statementHash.detail);
  const receiptHash = readFixedBytes(fields.receiptHash, "receiptHash", HASH_LENGTH);
  if (!receiptHash.ok) return refuse("disclosure-receipt-set", receiptHash.detail);
  const externalAad = readFixedBytes(fields.externalAad, "externalAad", HASH_LENGTH);
  if (!externalAad.ok) return refuse("disclosure-open-failed", externalAad.detail);
  const privateKey = readFixedBytes(fields.recipientPrivateKey, "recipientPrivateKey", KEM_PRIVATE_KEY_LENGTH);
  if (!privateKey.ok) return refuse("disclosure-open-failed", privateKey.detail);

  const view = viewOf(bytes, "the sealed object");
  if (!view.ok) return refuse("disclosure-encoding", view.detail);
  if (view.length > CBOR_MAX_BYTES) {
    return refuse("disclosure-too-large", `the sealed object is ${view.length} octets; the @cedulon/cose reader reads at most ${CBOR_MAX_BYTES}`);
  }
  const object = copyView(view.view);
  if (object === null) return refuse("disclosure-encoding", "the sealed object cannot be read (detached buffer)");

  const parsed = parseEncrypt0(object);
  if (!parsed.ok) return parsed;
  if (!sameOctets(parsed.kid, kid.octets)) return refuse("disclosure-kid", "kid is not the expected recipient");
  if (!sameOctets(parsed.kemStatementHash, statementHash.value)) {
    return refuse("disclosure-statement-hash", "kemStatementHash is not the expected KEM key statement hash");
  }
  if (!sameOctets(parsed.receiptHash, receiptHash.value)) return refuse("disclosure-receipt-set", "receiptHash is not the expected receipt");
  const aad = encrypt0EncStructure(parsed.protectedHeader, externalAad.value);

  const built = suiteOrRefusal();
  if (!built.ok) return built;
  const suite = built.suite;
  let recipientKey;
  try {
    recipientKey = await suite.DeserializePrivateKey(privateKey.value, false);
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("disclosure-open-failed", `recipientPrivateKey is not an MLKEM1024-P384 private key: ${errorName(err)}`);
  }
  try {
    const plaintext = await suite.Open(recipientKey, parsed.ek, parsed.ciphertext, { aad, info: EMPTY_INFO });
    return { ok: true, plaintext: new Uint8Array(plaintext) };
  } catch (err) {
    if (err instanceof NotSupportedError) return unsupported(err);
    return refuse("disclosure-open-failed", `HPKE open failed: ${errorName(err)}`);
  }
}
