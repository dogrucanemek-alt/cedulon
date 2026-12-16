import { createPublicKey, verify } from "node:crypto";
import type { SlhDsaKind } from "./pq-spki.ts";
import {
  SLH_PROBE_SHA2_MESSAGE_HEX,
  SLH_PROBE_SHA2_SIGNATURE_HEX,
  SLH_PROBE_SHA2_SPKI_DER_HEX,
  SLH_PROBE_SHAKE_MESSAGE_HEX,
  SLH_PROBE_SHAKE_SIGNATURE_HEX,
  SLH_PROBE_SHAKE_SPKI_DER_HEX,
} from "./slh-probe-vector.ts";

/** Signature length of SLH-DSA-SHA2-256s and of SLH-DSA-SHAKE-256s (FIPS 205). */
export const SLH_DSA_SIG_LEN = 29792;

type ProbeResult = "untried" | "ok" | "unsupported";

const VECTORS: Readonly<Record<SlhDsaKind, { spki: string; message: string; signature: string }>> = {
  "slh-dsa-sha2-256s": {
    spki: SLH_PROBE_SHA2_SPKI_DER_HEX,
    message: SLH_PROBE_SHA2_MESSAGE_HEX,
    signature: SLH_PROBE_SHA2_SIGNATURE_HEX,
  },
  "slh-dsa-shake-256s": {
    spki: SLH_PROBE_SHAKE_SPKI_DER_HEX,
    message: SLH_PROBE_SHAKE_MESSAGE_HEX,
    signature: SLH_PROBE_SHAKE_SIGNATURE_HEX,
  },
};

const probes: Record<SlhDsaKind, ProbeResult> = {
  "slh-dsa-sha2-256s": "untried",
  "slh-dsa-shake-256s": "untried",
};

const attempts: Record<SlhDsaKind, number> = {
  "slh-dsa-sha2-256s": 0,
  "slh-dsa-shake-256s": 0,
};

let objectVerifyCalls = 0;

export type SlhProbeFault = SlhDsaKind | "both";

let probeFault: SlhProbeFault | undefined;

/**
 * Test injection, read on the first probe attempt of each parameter set and
 * then cached with it. Production code does not call this. The probe does not
 * read the environment.
 */
export function setSlhProbeFaultForTests(fault: SlhProbeFault | undefined): void {
  probeFault = fault;
}

/**
 * Cached verification attempt for one parameter set, over a fixed vector. It
 * does not generate a key and does not sign: SLH-DSA signing takes most of a
 * second.
 */
export function ensureSlhVerifyProbe(kind: SlhDsaKind): boolean {
  if (probes[kind] === "untried") {
    attempts[kind] += 1;
    probes[kind] = runSlhVerifyProbe(kind) ? "ok" : "unsupported";
  }
  return probes[kind] === "ok";
}

function runSlhVerifyProbe(kind: SlhDsaKind): boolean {
  if (probeFault === kind || probeFault === "both") {
    return false;
  }
  try {
    const vector = VECTORS[kind];
    const signature = Buffer.from(vector.signature, "hex");
    if (signature.length !== SLH_DSA_SIG_LEN) {
      return false;
    }
    const key = createPublicKey({ key: Buffer.from(vector.spki, "hex"), format: "der", type: "spki" });
    if ((key.asymmetricKeyType as string | undefined) !== kind) {
      return false;
    }
    return verify(null, Buffer.from(vector.message, "hex"), key, signature);
  } catch {
    return false;
  }
}

/** One SLH-DSA signature verification of a presented object. */
export function noteSlhObjectVerify(): void {
  objectVerifyCalls += 1;
}

/** Process-local counts. Reading them does not run a probe. */
export function slhRuntimeAccounting(): { probeAttempts: Record<SlhDsaKind, number>; objectVerifyCalls: number } {
  return { probeAttempts: { ...attempts }, objectVerifyCalls };
}
