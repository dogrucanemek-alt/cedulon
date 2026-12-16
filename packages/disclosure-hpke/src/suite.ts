/**
 * The one HPKE suite of a sealed disclosure: KEM MLKEM1024-P384 (0x0051),
 * KDF HKDF-SHA384 (0x0002), AEAD AES-256-GCM (0x0002), the suite of
 * draft-ietf-hpke-pq-05 Appendix A.6. No other suite is accepted anywhere in
 * this package: the sealer writes only this `alg`, and the opener refuses
 * every other value.
 */
import { AEAD_AES_256_GCM, CipherSuite, KDF_HKDF_SHA384, KEM_MLKEM1024_P384 } from "hpke";

/** HPKE KEM identifier of MLKEM1024-P384 (draft-ietf-hpke-pq-05). */
export const HPKE_KEM_MLKEM1024_P384 = 0x0051;
/** HPKE KDF identifier of HKDF-SHA384. */
export const HPKE_KDF_HKDF_SHA384 = 0x0002;
/** HPKE AEAD identifier of AES-256-GCM. */
export const HPKE_AEAD_AES_256_GCM = 0x0002;

/**
 * COSE `alg` of "HPKE MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM", HPKE
 * Integrated Encryption. A private-use value (RFC 9053 reserves values below
 * -65536): draft-ietf-cose-hpke-27 registers only classical suites. It is
 * replaced by the registered value once one exists.
 */
export const COSE_ALG_HPKE_MLKEM1024_P384 = -65601;

/**
 * COSE header parameter `ek`, the HPKE encapsulated key. draft-ietf-cose-hpke-27
 * lists it as TBD11 (assumed -4); this value follows revision 27 and changes
 * with the registration.
 */
export const COSE_HDR_EK = -4;

// Private-use labels below -65536, Cedulon block -71000 (decision note,
// section 8). They are not registered and change if they ever are.

/** COSE_Encrypt0 protected header: SHA-256 of the KEM key statement, 32-octet bstr. */
export const LABEL_KEM_STATEMENT_HASH = -71001;
/** COSE_Encrypt0 protected header: the hash of the one receipt sealed inside, 32-octet bstr. */
export const LABEL_RECEIPT_HASH = -71002;
/** Sealed plaintext map: `[presentation, pqHalf]`, or the compact `[presentation, detachedIssuerHalf, holderPqHalf]`. */
export const LABEL_PRESENTATION = -71011;
/** Sealed plaintext map: the pad, a bstr of zero octets. */
export const LABEL_PAD = -71012;
/** KEM key statement payload. */
export const LABEL_STATEMENT_THUMBPRINT = -71021;
export const LABEL_STATEMENT_KEM_SUITE = -71022;
export const LABEL_STATEMENT_KEM_PUBLIC_KEY = -71023;
export const LABEL_STATEMENT_DISPUTE_ID = -71024;
export const LABEL_STATEMENT_OPENING_HASH = -71025;
export const LABEL_STATEMENT_NOT_AFTER_MS = -71026;
export const LABEL_STATEMENT_DESTROY_BY_MS = -71027;
/** KEM key status payload. */
export const LABEL_STATUS_KEM_KEY_HASH = -71031;
export const LABEL_STATUS_STATUS = -71032;
export const LABEL_STATUS_CHECKED_AT_MS = -71033;
/** Proof-of-possession answer payload. */
export const LABEL_POP_CHALLENGE = -71041;
export const LABEL_POP_STATEMENT_HASH = -71042;
export const LABEL_POP_OPENING_HASH = -71043;
export const LABEL_POP_MAC = -71044;

/** Content types of the signed objects of this package (decision note, sections 2, 4 and 8). */
export const CTY_KEM_KEY = "application/cedulon-kem-key";
export const CTY_KEM_KEY_STATUS = "application/cedulon-kem-key-status";
export const CTY_KEM_KEY_POP = "application/cedulon-kem-key-pop";
/** Content type of the hybrid COSE_Sign1 that carries one sealed COSE_Encrypt0 (decision note, section 2). */
export const CTY_SEALED_DISCLOSURE = "application/cedulon-sealed-disclosure";
/** KEM key status `status` values. */
export const KEM_STATUS_VALID = 0;
export const KEM_STATUS_REVOKED = 1;
/** Status window defaults: now - 300000 <= `checkedAtMs` <= now + 60000. A caller may pass shorter ones. */
export const KEM_STATUS_MAX_AGE_MS = 300_000;
export const KEM_STATUS_SKEW_MS = 60_000;
/** Proof of possession (decision note, section 8). */
export const POP_CHALLENGE_LENGTH = 32;
/** A challenge is accepted only while now < `expiresAt` = the time the sender recorded it + this. */
export const POP_CHALLENGE_LIFETIME_MS = 300_000;
export const POP_MAC_LENGTH = 48;
/** HKDF-SHA384 `info` of the confirmation key (salt empty, 48 octets). */
export const POP_CONFIRMATION_INFO = "cedulon kem key confirmation";
/** First element of the MAC input array. */
export const POP_MAC_CONTEXT = "cedulon kem key confirmation v1";

/** Npk of MLKEM1024-P384. */
export const KEM_PUBLIC_KEY_LENGTH = 1665;
/** Nsk of MLKEM1024-P384: the private key is a 32-octet seed. */
export const KEM_PRIVATE_KEY_LENGTH = 32;
/** Nenc of MLKEM1024-P384: the length of `ek`. */
export const EK_LENGTH = 1665;
/** Nt of AES-256-GCM: a ciphertext is this much longer than its plaintext. */
export const AEAD_TAG_LENGTH = 16;
/** `kemStatementHash`, `receiptHash` and `external_aad` (the disclosure record hash) are SHA-256 octets. */
export const HASH_LENGTH = 32;
/** A sealed plaintext is a whole number of these blocks. */
export const PAD_BLOCK = 1024;
/** The largest pad the smallest-pad rule can need (a remainder of 258 octets). */
export const PAD_MAX = 1279;
/** The largest padded plaintext (decision note, section 9). */
export const SEALED_PLAINTEXT_MAX = 14336;
/** Enc_structure context of COSE_Encrypt0 (RFC 9052 Section 5.3). */
export const ENC_STRUCTURE_CONTEXT = "Encrypt0";

let suite: CipherSuite | undefined;

/**
 * The suite object, built on first use: building it asks the runtime which
 * Web Crypto algorithms it has, and importing the package should not.
 */
export function hpkeSuite(): CipherSuite {
  suite ??= new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM);
  return suite;
}
