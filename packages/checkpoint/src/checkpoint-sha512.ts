/**
 * SHA-512 checkpoint and its chain. Internal to this part: exported
 * from this module, not from the package index. The claim rules live in
 * `@cedulon/cose`'s checkpoint SHA-512 operation; this module calls
 * that operation and does not re-implement the rules.
 */
import { createHash } from "node:crypto";
import {
  createHybridPolicy,
  policyHasCheckpointSlh,
  verifyCheckpointSlh,
  type HybridEnvelopeClassicResult,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import {
  signHybridCheckpointSha512 as signHalvesSha512,
  verifyHybridCheckpointSha512 as verifyHalvesSha512,
  type CheckpointClaimsSha512,
  type CheckpointTransitionSha512,
} from "@cedulon/cose/checkpoint-sha512";
import type { ChainBreak, SignedCheckpoint } from "./checkpoint.ts";
import { strictHexBytes } from "./transparency.ts";

export type { CheckpointClaimsSha512, CheckpointTransitionSha512 };

export type SignedCheckpointSha512 = {
  claims: CheckpointClaimsSha512;
  publicKeyPem: string;
  encoding: "cose";
  coseHex: string;
};

export type HybridCheckpointSha512 = {
  hybrid: 1;
  checkpoint: SignedCheckpointSha512;
  pqCoseHex: string;
};

function sha512Hex(data: Buffer): string {
  return createHash("sha512").update(data).digest("hex");
}

function isPlainRecord(value: unknown): value is object {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function defineClaim(target: object, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/**
 * Own enumerable data members, without calling a getter. A getter, a
 * symbol key or a non-enumerable member throws. Transition faults use
 * `checkpoint-transition-invalid`; any other copy fault uses `claims`.
 */
function snapshotClaims(claims: CheckpointClaimsSha512): CheckpointClaimsSha512 {
  const out: Record<string, unknown> = Object.create(null);
  let keys: Array<string | symbol>;
  try {
    keys = Reflect.ownKeys(claims);
  } catch {
    throw new Error("claims");
  }
  for (const key of keys) {
    if (typeof key !== "string") throw new Error("claims");
    let desc: PropertyDescriptor | undefined;
    try {
      desc = Reflect.getOwnPropertyDescriptor(claims, key);
    } catch {
      throw new Error(key === "transition" ? "checkpoint-transition-invalid" : "claims");
    }
    if (desc === undefined || !("value" in desc) || desc.enumerable !== true) {
      throw new Error(key === "transition" ? "checkpoint-transition-invalid" : "claims");
    }
    defineClaim(out, key, desc.value);
  }
  try {
    if (out.totals !== null && isPlainRecord(out.totals)) {
      const totals: Record<string, unknown> = Object.create(null);
      for (const key of Reflect.ownKeys(out.totals)) {
        if (typeof key !== "string") throw new Error("claims");
        const desc = Reflect.getOwnPropertyDescriptor(out.totals, key);
        if (desc === undefined || !("value" in desc) || desc.enumerable !== true) throw new Error("claims");
        defineClaim(totals, key, desc.value);
      }
      defineClaim(out, "totals", totals);
    }
  } catch {
    throw new Error("claims");
  }
  try {
    if (Object.hasOwn(out, "transition") && isPlainRecord(out.transition)) {
      const transition: Record<string, unknown> = Object.create(null);
      for (const key of Reflect.ownKeys(out.transition)) {
        if (typeof key !== "string") throw new Error("checkpoint-transition-invalid");
        const desc = Reflect.getOwnPropertyDescriptor(out.transition, key);
        if (desc === undefined || !("value" in desc) || desc.enumerable !== true) {
          throw new Error("checkpoint-transition-invalid");
        }
        defineClaim(transition, key, desc.value);
      }
      defineClaim(out, "transition", transition);
    }
  } catch {
    throw new Error("checkpoint-transition-invalid");
  }
  return out as CheckpointClaimsSha512;
}

/**
 * SHA-512 of the classic COSE Sign1 bytes (`coseHex`), 128 lowercase hex.
 * The hex is read with the strict lowercase form of `checkpointHash`.
 * A checkpoint of either profile is accepted: the hash is of the classic
 * bytes, not of the claim widths.
 */
export function checkpointHashSha512(signed: SignedCheckpoint): string {
  const bytes = strictHexBytes(signed.coseHex);
  if (!bytes) {
    throw new Error("cose-hex");
  }
  return sha512Hex(bytes);
}

/**
 * Sign the classic SHA-512 checkpoint, then the ML-DSA-87 half with
 * pair version 2. The claim rules run inside the COSE operation. The
 * result is returned only after both halves verify under a policy this
 * call builds from the two signers. A failure throws and publishes nothing.
 *
 * This snapshot stops at the first copy fault. A non-transition fault that
 * appears before a `transition` fault is therefore `claims`. The cose
 * signer continues the walk and gives a `transition` fault priority, so
 * the same multi-fault input is `checkpoint-transition-invalid` there.
 * A Proxy trap that throws while a member is copied, with no earlier
 * fault, is `claims`, or `checkpoint-transition-invalid` when it throws
 * while the `transition` member is copied.
 */
export function signHybridCheckpointSha512(
  claims: CheckpointClaimsSha512,
  classicSigner: Signer,
  pqSigner: PqSigner,
): HybridCheckpointSha512 {
  const terms = snapshotClaims(claims);
  const edPem = classicSigner.publicKeyPem;
  const pqPem = pqSigner.publicKeyPem;
  const classicHalf: Signer = { publicKeyPem: edPem, sign: (bytes) => classicSigner.sign(bytes) };
  const pqHalfSigner: PqSigner = { alg: pqSigner.alg, publicKeyPem: pqPem, sign: (bytes) => pqSigner.sign(bytes) };
  const halves = signHalvesSha512(terms, classicHalf, pqHalfSigner);
  const hybrid: HybridCheckpointSha512 = {
    hybrid: 1,
    checkpoint: {
      claims: halves.claims,
      publicKeyPem: halves.publicKeyPem,
      encoding: "cose",
      coseHex: Buffer.from(halves.classicBytes).toString("hex"),
    },
    pqCoseHex: Buffer.from(halves.pqBytes).toString("hex"),
  };
  const pair = { ed25519Spki: edPem, mlDsa87Spki: pqPem };
  const created = createHybridPolicy({
    mode: "hybrid",
    issuerId: "signing-self-check",
    receiptPairs: [pair],
    checkpointPairs: [pair],
  });
  if (!created.ok) throw new Error(created.code);
  if (!verifyHybridCheckpointSha512(hybrid, created.policy).ok) throw new Error("pq-signer-failed");
  return hybrid;
}

/**
 * Both halves of a SHA-512 hybrid checkpoint under the checkpoint pairs of
 * `policy`. A hybrid refusal is the result. Under a policy without
 * `checkpointSlh` the third argument is not read. Under a policy with
 * `checkpointSlh`, `verifyCheckpointSlh` checks the object against the
 * classic octets the version 2 path verified: `coseHex` is read once, by
 * those steps. An absent object is `slh-absent` when the policy requires
 * the signature. A present object that fails is refused whether or not
 * the signature is required.
 */
export function verifyHybridCheckpointSha512(
  evidence: unknown,
  policy: HybridPolicy,
  slh?: unknown,
): HybridVerifyResult {
  const verified = verifyHybridCheckpointSha512WithClassic(evidence, policy);
  if (!verified.ok) {
    return verified;
  }
  if (!policyHasCheckpointSlh(policy)) {
    return { ok: true };
  }
  return verifyCheckpointSlh(verified.classicOctets, slh, policy);
}

/**
 * The version 2 checkpoint halves under the checkpoint pairs of `policy`.
 * On success it returns the pair that verified and the classic octets that
 * path read. The SLH-DSA check stays on `verifyHybridCheckpointSha512`.
 */
export function verifyHybridCheckpointSha512WithClassic(
  evidence: unknown,
  policy: HybridPolicy,
): HybridEnvelopeClassicResult {
  return verifyHalvesSha512(evidence, policy);
}

/**
 * Walk classic halves with SHA-512 links. `verify` is required: the
 * default classic verify of `findCheckpointChainBreak` does not apply to a
 * hybrid checkpoint. Signature first, then the link. `expectedFirstPrev`
 * is the expected `prevCheckpointHash` of the first checkpoint. The walk
 * never reads `pqCoseHex`. It returns the first break and stops there.
 */
export function findCheckpointChainBreakSha512(
  chain: SignedCheckpoint[],
  verify: (cp: SignedCheckpoint) => boolean,
  expectedFirstPrev: string | null = null,
): ChainBreak | null {
  for (let i = 0; i < chain.length; i += 1) {
    if (!verify(chain[i])) {
      return { index: i, reason: "bad-signature" };
    }
    const expectedPrev = i === 0 ? expectedFirstPrev : checkpointHashSha512(chain[i - 1]);
    if (chain[i].claims.prevCheckpointHash !== expectedPrev) {
      return { index: i, reason: "broken-link" };
    }
  }
  return null;
}
