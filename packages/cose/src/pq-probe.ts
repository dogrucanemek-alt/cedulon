import { createPublicKey, verify } from "node:crypto";
import {
  PQ_PROBE_MESSAGE_HEX,
  PQ_PROBE_SIGNATURE_HEX,
  PQ_PROBE_SPKI_DER_HEX,
} from "./pq-probe-vector.ts";
import { pqProbeFault, pqSignAccounting, signProbeStatus } from "./signer.ts";

export const ML_DSA_87_SIG_LEN = 4627;
export const ED25519_SIG_LEN = 64;

type ProbeResult = "untried" | "ok" | "unsupported";

let verifyProbe: ProbeResult = "untried";

const verifyAccounting = {
  attempts: 0,
  cryptoCalls: 0,
  pinImports: 0,
  classicEvidence: 0,
  pqEvidence: 0,
};

/** Cached verification attempt. Does not generate a key. */
export function ensureVerifyProbe(): boolean {
  if (verifyProbe === "untried") {
    verifyAccounting.attempts += 1;
    verifyProbe = runVerifyProbe() ? "ok" : "unsupported";
  }
  return verifyProbe === "ok";
}

function runVerifyProbe(): boolean {
  const fault = pqProbeFault();
  if (fault === "verify" || fault === "both") {
    return false;
  }
  try {
    verifyAccounting.cryptoCalls += 1;
    const spki = Buffer.from(PQ_PROBE_SPKI_DER_HEX, "hex");
    const message = Buffer.from(PQ_PROBE_MESSAGE_HEX, "hex");
    const signature = Buffer.from(PQ_PROBE_SIGNATURE_HEX, "hex");
    if (signature.length !== ML_DSA_87_SIG_LEN) {
      return false;
    }
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    if ((key.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
      return false;
    }
    return verify(null, message, key, signature);
  } catch {
    return false;
  }
}

export function notePinImport(): void {
  verifyAccounting.pinImports += 1;
}

export function noteClassicEvidenceVerify(): void {
  verifyAccounting.classicEvidence += 1;
}

export function notePqEvidenceVerify(): void {
  verifyAccounting.pqEvidence += 1;
}

/** Process-local view. Reading it does not run a probe. */
export function pqProbeStatus(): { verify: ProbeResult; sign: ProbeResult } {
  return { verify: verifyProbe, sign: signProbeStatus() };
}

export function pqRuntimeAccounting(): {
  verifyProbeAttempts: number;
  signProbeAttempts: number;
  verifyProbeCryptoCalls: number;
  signProbeCryptoCalls: number;
  pinKeyImports: number;
  privateKeyImports: number;
  classicEvidenceVerifyCalls: number;
  pqEvidenceVerifyCalls: number;
} {
  return {
    verifyProbeAttempts: verifyAccounting.attempts,
    signProbeAttempts: pqSignAccounting.attempts,
    verifyProbeCryptoCalls: verifyAccounting.cryptoCalls,
    signProbeCryptoCalls: pqSignAccounting.cryptoCalls,
    pinKeyImports: verifyAccounting.pinImports,
    privateKeyImports: pqSignAccounting.privateImports,
    classicEvidenceVerifyCalls: verifyAccounting.classicEvidence,
    pqEvidenceVerifyCalls: verifyAccounting.pqEvidence,
  };
}
