import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import {
  kidFromDer,
  parseMlDsa87Private,
  parsePublicSpki,
  parseSlhDsaPrivate,
  slhDsaAlgOfKind,
} from "./pq-spki.ts";

/**
 * Process-local signing. The first implementation is a PEM pair; a KMS
 * adapter would satisfy the same shape without teaching every caller a
 * new key type. The state file still stores PEM — encryption is a later
 * step, not this one.
 */
export type Signer = {
  readonly publicKeyPem: string;
  sign(payload: Uint8Array): Uint8Array;
};

export function pemSigner(privateKeyPem: string, publicKeyPem: string): Signer {
  // The header always says Ed25519; crypto.sign follows the private key's own type.
  if (createPrivateKey(privateKeyPem).asymmetricKeyType !== "ed25519") {
    throw new Error("cose-key-type");
  }
  return {
    publicKeyPem,
    sign(payload: Uint8Array): Uint8Array {
      return new Uint8Array(sign(null, Buffer.from(payload), privateKeyPem));
    },
  };
}

export function asSigner(key: string | Signer, publicKeyPem?: string): Signer {
  if (typeof key !== "string") {
    return key;
  }
  if (typeof publicKeyPem !== "string") {
    throw new Error("signer-public-key");
  }
  return pemSigner(key, publicKeyPem);
}

/** ML-DSA-87 signer. `alg` is the COSE identifier, not a hint. */
export type PqSigner = {
  readonly alg: -50;
  readonly publicKeyPem: string;
  sign(bytes: Uint8Array): Uint8Array;
};

const ML_DSA_87_SIG_LEN = 4627;
const SIGN_PROBE_MESSAGE = Buffer.from("cedulon-pq-sign-probe-v1");

type ProbeResult = "untried" | "ok" | "unsupported";
let signProbe: ProbeResult = "untried";

export type PqProbeFault = "verify" | "sign" | "both";

let probeFault: PqProbeFault | undefined;

/**
 * Test injection, read on the first probe attempt and then cached with it.
 * Production code does not call this. The probe does not read the environment.
 */
export function setPqProbeFaultForTests(fault: PqProbeFault | undefined): void {
  probeFault = fault;
}

export function pqProbeFault(): PqProbeFault | undefined {
  return probeFault;
}

export const pqSignAccounting = {
  attempts: 0,
  cryptoCalls: 0,
  privateImports: 0,
};

export function signProbeStatus(): ProbeResult {
  return signProbe;
}

/**
 * One signing attempt per process, including a failure. Verification and
 * classic callers never reach this. A test fault refuses closed and does not
 * generate a key.
 */
export function ensureSignProbe(): boolean {
  if (signProbe === "untried") {
    pqSignAccounting.attempts += 1;
    signProbe = runSignProbe() ? "ok" : "unsupported";
  }
  return signProbe === "ok";
}

function runSignProbe(): boolean {
  const fault = pqProbeFault();
  if (fault === "sign" || fault === "both") {
    return false;
  }
  try {
    pqSignAccounting.cryptoCalls += 1;
    const { publicKey, privateKey } = generateMlDsa87();
    const signature = sign(null, SIGN_PROBE_MESSAGE, privateKey);
    if (signature.length !== ML_DSA_87_SIG_LEN) {
      return false;
    }
    return verify(null, SIGN_PROBE_MESSAGE, publicKey, signature);
  } catch {
    return false;
  }
}

function generateMlDsa87(): { publicKey: KeyObject; privateKey: KeyObject } {
  const generate = generateKeyPairSync as unknown as (
    type: "ml-dsa-87",
  ) => { publicKey: KeyObject; privateKey: KeyObject };
  return generate("ml-dsa-87");
}

/**
 * The private PEM is bounded and checked as an ML-DSA-87 seed PKCS#8 before
 * any probe or native import. The derived SPKI must be the supplied public
 * key. A wrong type stays `cose-key-type` on a runtime that cannot sign.
 */
export function pemPqSigner(privateKeyPem: string, publicKeyPem: string): PqSigner {
  const privateDer = parseMlDsa87Private(privateKeyPem);
  const publicParsed = parsePublicSpki(publicKeyPem, "ml-dsa-87");
  if (privateDer === null || !publicParsed.ok) {
    throw new Error("cose-key-type");
  }
  if (!ensureSignProbe()) {
    throw new Error("pq-unsupported-runtime");
  }
  pqSignAccounting.privateImports += 1;
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: privateDer, format: "der", type: "pkcs8" });
  } catch {
    throw new Error("cose-key-type");
  }
  if ((key.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
    throw new Error("cose-key-type");
  }
  const derived = createPublicKey(key).export({ type: "spki", format: "der" });
  if (!Buffer.from(derived).equals(publicParsed.der)) {
    throw new Error("cose-key-mismatch");
  }
  const kid = kidFromDer(publicParsed.der);
  if (kid.length !== 8) {
    throw new Error("cose-key-type");
  }
  return {
    alg: -50,
    publicKeyPem,
    sign(bytes: Uint8Array): Uint8Array {
      return new Uint8Array(sign(null, Buffer.from(bytes), key));
    },
  };
}

/**
 * SLH-DSA-SHA2-256s (-65537) or SLH-DSA-SHAKE-256s (-65538) signer for the
 * checkpoint's third signature. `alg` is the COSE identifier, not a hint. The
 * signature is pure SLH-DSA with the empty context, 29,792 octets.
 */
export type SlhSigner = {
  readonly alg: -65537 | -65538;
  readonly publicKeyPem: string;
  sign(bytes: Uint8Array): Uint8Array;
};

/**
 * The private PEM is bounded (512 characters) and checked as the 150-octet
 * PKCS#8 of one SLH-DSA parameter set before any import. The public key must
 * be the canonical SPKI of the same set, the imported key must be that set,
 * and its SPKI must be the supplied public key. `alg` is the set's value.
 */
export function pemSlhSigner(privateKeyPem: string, publicKeyPem: string): SlhSigner {
  const privateParsed = parseSlhDsaPrivate(privateKeyPem);
  if (privateParsed === null) {
    throw new Error("cose-key-type");
  }
  const publicParsed = parsePublicSpki(publicKeyPem, privateParsed.kind);
  if (!publicParsed.ok) {
    throw new Error("cose-key-type");
  }
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: privateParsed.der, format: "der", type: "pkcs8" });
  } catch {
    throw new Error("cose-key-type");
  }
  if ((key.asymmetricKeyType as string | undefined) !== privateParsed.kind) {
    throw new Error("cose-key-type");
  }
  const derived = createPublicKey(key).export({ type: "spki", format: "der" });
  if (!Buffer.from(derived).equals(publicParsed.der)) {
    throw new Error("cose-key-mismatch");
  }
  return {
    alg: slhDsaAlgOfKind(privateParsed.kind),
    publicKeyPem,
    sign(bytes: Uint8Array): Uint8Array {
      return new Uint8Array(sign(null, Buffer.from(bytes), key));
    },
  };
}
