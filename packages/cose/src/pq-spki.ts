import { createHash } from "node:crypto";

/** Text bound for a public pin, checked before any base64 decode. */
export const SPKI_TEXT_MAX = 4096;
/** Text bound for an ML-DSA-87 seed or SLH-DSA PKCS#8 PEM, checked before import. */
export const PRIVATE_TEXT_MAX = 512;

const ED25519_SPKI_LEN = 44;
const ML_DSA_87_SPKI_LEN = 2614;
const ML_DSA_87_PKCS8_LEN = 54;
/** SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s: an 18-octet envelope and the 64-octet key. */
const SLH_DSA_SPKI_LEN = 82;

const ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ML_DSA_87_PREFIX = Buffer.from("30820a32300b060960864801650304031303820a2100", "hex");
const ML_DSA_87_PKCS8_PREFIX = Buffer.from("3034020100300b060960864801650304031304228020", "hex");

/** The SLH-DSA parameter sets a checkpoint key may use, by their Node key type names. */
export type SlhDsaKind = "slh-dsa-sha2-256s" | "slh-dsa-shake-256s";
export const SLH_DSA_KINDS: readonly SlhDsaKind[] = ["slh-dsa-sha2-256s", "slh-dsa-shake-256s"];

/** The envelope before the key, with the NIST object identifier of each parameter set. */
const SLH_DSA_PREFIX: Readonly<Record<SlhDsaKind, Buffer>> = {
  "slh-dsa-sha2-256s": Buffer.from("3050300b0609608648016503040318034100", "hex"),
  "slh-dsa-shake-256s": Buffer.from("3050300b060960864801650304031e034100", "hex"),
};

/** COSE algorithm values of draft-dogru-cose-slh-dsa-256s-00, both private use. */
export const COSE_ALG_SLH_DSA_SHA2_256S = -65537;
export const COSE_ALG_SLH_DSA_SHAKE_256S = -65538;

/** The parameter set a COSE `alg` names, or undefined for any other value. */
export function slhDsaKindOfAlg(alg: unknown): SlhDsaKind | undefined {
  if (alg === COSE_ALG_SLH_DSA_SHA2_256S) return "slh-dsa-sha2-256s";
  if (alg === COSE_ALG_SLH_DSA_SHAKE_256S) return "slh-dsa-shake-256s";
  return undefined;
}

/** The COSE `alg` of a parameter set. */
export function slhDsaAlgOfKind(kind: SlhDsaKind): -65537 | -65538 {
  return kind === "slh-dsa-sha2-256s" ? COSE_ALG_SLH_DSA_SHA2_256S : COSE_ALG_SLH_DSA_SHAKE_256S;
}

/** PKCS#8 of either set: the envelope before the 128-octet private key (SK.seed, SK.prf, PK.seed, PK.root). */
const SLH_DSA_PKCS8_LEN = 150;
const SLH_DSA_PKCS8_PREFIX: Readonly<Record<SlhDsaKind, Buffer>> = {
  "slh-dsa-sha2-256s": Buffer.from("308193020100300b0609608648016503040318048180", "hex"),
  "slh-dsa-shake-256s": Buffer.from("308193020100300b060960864801650304031e048180", "hex"),
};

export type SpkiKind = "ed25519" | "ml-dsa-87" | SlhDsaKind;
export type SpkiFailure = "spki-bound" | "spki-encoding" | "spki-der";

/**
 * Bounded PUBLIC KEY PEM or canonical padded base64. The DER must be the
 * whole canonical envelope: the right length, the algorithm OID in place,
 * absent parameters, and zero unused bits. An OID that merely occurs inside
 * the key bytes does not pass.
 */
export function parsePublicSpki(
  text: string,
  kind: SpkiKind,
): { ok: true; der: Buffer } | { ok: false; detail: SpkiFailure } {
  if (typeof text !== "string" || text.length === 0) {
    return { ok: false, detail: "spki-encoding" };
  }
  if (text.length > SPKI_TEXT_MAX) {
    return { ok: false, detail: "spki-bound" };
  }
  const der = text.startsWith("-----BEGIN ") ? pemDer(text, "PUBLIC KEY") : canonicalBase64(text);
  if (der === null) {
    return { ok: false, detail: "spki-encoding" };
  }
  if (!canonicalSpki(der, kind)) {
    return { ok: false, detail: "spki-der" };
  }
  return { ok: true, der };
}

/** Standard PRIVATE KEY PKCS#8 carrying the 32-byte ML-DSA-87 seed. */
export function parseMlDsa87Private(text: string): Buffer | null {
  if (typeof text !== "string" || text.length === 0 || text.length > PRIVATE_TEXT_MAX) {
    return null;
  }
  const der = pemDer(text, "PRIVATE KEY");
  if (der === null || der.length !== ML_DSA_87_PKCS8_LEN) {
    return null;
  }
  if (!der.subarray(0, ML_DSA_87_PKCS8_PREFIX.length).equals(ML_DSA_87_PKCS8_PREFIX)) {
    return null;
  }
  return der;
}

/**
 * Standard PRIVATE KEY PKCS#8 of one SLH-DSA parameter set: the text bounded
 * before any decode, then 150 octets with the set's object identifier in
 * place. Gives the DER and the set it names.
 */
export function parseSlhDsaPrivate(text: string): { der: Buffer; kind: SlhDsaKind } | null {
  if (typeof text !== "string" || text.length === 0 || text.length > PRIVATE_TEXT_MAX) {
    return null;
  }
  const der = pemDer(text, "PRIVATE KEY");
  if (der === null || der.length !== SLH_DSA_PKCS8_LEN) {
    return null;
  }
  for (const kind of SLH_DSA_KINDS) {
    const prefix = SLH_DSA_PKCS8_PREFIX[kind];
    if (der.subarray(0, prefix.length).equals(prefix)) {
      return { der, kind };
    }
  }
  return null;
}

export function kidFromDer(der: Uint8Array): Buffer {
  return createHash("sha256").update(der).digest().subarray(0, 8);
}

function canonicalSpki(der: Buffer, kind: SpkiKind): boolean {
  if (kind === "ed25519") {
    return der.length === ED25519_SPKI_LEN && der.subarray(0, ED25519_PREFIX.length).equals(ED25519_PREFIX);
  }
  if (kind === "slh-dsa-sha2-256s" || kind === "slh-dsa-shake-256s") {
    const prefix = SLH_DSA_PREFIX[kind];
    return der.length === SLH_DSA_SPKI_LEN && der.subarray(0, prefix.length).equals(prefix);
  }
  return der.length === ML_DSA_87_SPKI_LEN && der.subarray(0, ML_DSA_87_PREFIX.length).equals(ML_DSA_87_PREFIX);
}

/**
 * The canonical SPKI of either SLH-DSA parameter set, with the set its
 * object identifier names. The text rules are those of `parsePublicSpki`.
 */
export function parseSlhDsaSpki(
  text: string,
): { ok: true; der: Buffer; kind: SlhDsaKind } | { ok: false; detail: SpkiFailure } {
  let failure: SpkiFailure = "spki-der";
  for (const kind of SLH_DSA_KINDS) {
    const parsed = parsePublicSpki(text, kind);
    if (parsed.ok) {
      return { ok: true, der: parsed.der, kind };
    }
    failure = parsed.detail;
  }
  return { ok: false, detail: failure };
}

function canonicalBase64(text: string): Buffer | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) {
    return null;
  }
  const der = Buffer.from(text, "base64");
  if (der.toString("base64") !== text) {
    return null;
  }
  return der;
}

function pemDer(text: string, label: string): Buffer | null {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  if (lines.length < 3) {
    return null;
  }
  if (lines[0] !== `-----BEGIN ${label}-----` || lines[lines.length - 1] !== `-----END ${label}-----`) {
    return null;
  }
  const body = lines.slice(1, -1);
  if (body.length === 0 || body.some((line) => line.length === 0)) {
    return null;
  }
  if (body.length > 1) {
    for (let i = 0; i < body.length - 1; i += 1) {
      if (body[i]!.length !== 64) {
        return null;
      }
    }
    if (body[body.length - 1]!.length > 64) {
      return null;
    }
  }
  return canonicalBase64(body.join(""));
}
