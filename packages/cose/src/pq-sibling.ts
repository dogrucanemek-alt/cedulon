import {
  HYBRID_HEX_MAX,
  verifyHybridEnvelope,
  verifyHybridEnvelopeWithPair,
  type HybridVerifyResult,
} from "./pq-cose.ts";
import { HybridPolicy } from "./pq-policy.ts";

/**
 * Sibling forms: a 0.23.0 object whose signature sits at a fixed member gains
 * the ML-DSA-87 half as one more member beside it, and keeps every member
 * 0.23.0 reads. The payee countersignature (`@cedulon/receipts`) and the
 * witness envelope (`@cedulon/checkpoint`) both open their presented object
 * here, so the two verifiers share one reading and one set of refusals.
 */

type Refusal = Exclude<HybridVerifyResult, { ok: true }>;

/** How a sibling form names its members. */
export type HybridSiblingForm = {
  /** Every member the verifier reads, each once; the two halves among them. */
  readonly members: readonly string[];
  /** The member holding the classic COSE_Sign1 hex. */
  readonly classicMember: string;
  /** The member holding the ML-DSA-87 COSE_Sign1 hex beside it. */
  readonly pqMember: string;
  /** The verifier's own policy argument name, refused when the input carries it. */
  readonly policyMember: string;
  /** Hex members bounded to the per-envelope cap before any scan, besides the two halves. */
  readonly boundedMembers?: readonly string[];
};

export type HybridSiblingResult =
  | { ok: true; members: Record<string, unknown>; classicPem: string }
  | Refusal;

/**
 * Member names that would carry trust in the presented input: a policy, the
 * policy's pair lists, or a pin's keys. The pair is the caller's argument, so
 * an own member of any of these names is refused, whatever it holds.
 */
const TRUST_MEMBERS: readonly string[] = ["policy", "receiptPairs", "checkpointPairs", "ed25519Spki", "mlDsa87Spki"];

function refusal(code: Refusal["code"], detail: string): Refusal {
  return { ok: false, code, detail };
}

/**
 * Opens a presented sibling form under the caller's `policy`, `receipt` role,
 * and returns its members and the Ed25519 key of the pinned pair that
 * verified both halves, for the record's own 0.23.0 classic check.
 *
 * Refusals, in this order:
 * - an invalid policy (`hybrid-policy-invalid`) and a runtime without
 *   ML-DSA-87 (`pq-unsupported-runtime`), before any member is read;
 * - not a plain object: `pq-suite-mismatch` / `wrapper-type`;
 * - an accessor, a symbol key, or a non-enumerable member anywhere on the
 *   object, a named member found only on its prototype chain, a reflection
 *   trap that throws, and trust carried in the input (an own member named
 *   `policy`, the form's `policyMember`, `receiptPairs`, `checkpointPairs`,
 *   `ed25519Spki`, or `mlDsa87Spki`, or a `HybridPolicy` under any name):
 *   `pq-suite-mismatch` / `wrapper-members`;
 * - a bounded member over the per-envelope cap: `pq-suite-mismatch` /
 *   `classic-hex-too-long`;
 * - without its classic member: `pq-suite-mismatch` / `classic-hex-absent`;
 * - without its PQ member, exactly the 0.23.0 classic form:
 *   `pq-signature-missing` / `legacy-object`; the PQ member as the empty
 *   string: `pq-signature-missing` / `pq-absent`; not a string:
 *   `pq-signature-bad` / `pq-hex-type`;
 * - then the shared hybrid path: one pinned pair must hold both kids, the PQ
 *   half must be bound to the exact classic octets, and both signatures must
 *   verify.
 *
 * Each member is read once through its own descriptor into a null-prototype
 * copy; no getter and no `get` trap runs. Members not named are not copied.
 */
export function openHybridSibling(
  value: unknown,
  form: HybridSiblingForm,
  policy: HybridPolicy,
  contentType: string,
): HybridSiblingResult {
  const probe = verifyHybridEnvelope(undefined, policy, "receipt", contentType, () => null);
  if (!probe.ok && (probe.code === "hybrid-policy-invalid" || probe.code === "pq-unsupported-runtime")) {
    return probe;
  }
  const read = readMembers(value, form);
  if (!read.ok) return read;
  const { members } = read;
  for (const name of form.boundedMembers ?? []) {
    const hex = members[name];
    if (typeof hex === "string" && hex.length > HYBRID_HEX_MAX) {
      return refusal("pq-suite-mismatch", "classic-hex-too-long");
    }
  }
  const classicHex = members[form.classicMember];
  if (typeof classicHex !== "string" || classicHex.length === 0) {
    return refusal("pq-suite-mismatch", "classic-hex-absent");
  }
  if (!Object.hasOwn(members, form.pqMember)) {
    return refusal("pq-signature-missing", "legacy-object");
  }
  const pqHex = members[form.pqMember];
  if (pqHex === "") {
    return refusal("pq-signature-missing", "pq-absent");
  }
  if (typeof pqHex !== "string") {
    return refusal("pq-signature-bad", "pq-hex-type");
  }
  const verified = verifyHybridEnvelopeWithPair(
    { hybrid: 1, receipt: { coseHex: classicHex }, pqCoseHex: pqHex },
    policy,
    "receipt",
    contentType,
    () => null,
  );
  if (!verified.ok) return verified;
  return { ok: true, members, classicPem: verified.pair.edKey.export({ type: "spki", format: "pem" }).toString() };
}

function readMembers(
  value: unknown,
  form: HybridSiblingForm,
): { ok: true; members: Record<string, unknown> } | Refusal {
  if (value === null || typeof value !== "object") {
    return refusal("pq-suite-mismatch", "wrapper-type");
  }
  try {
    if (Array.isArray(value)) {
      return refusal("pq-suite-mismatch", "wrapper-type");
    }
    const members: Record<string, unknown> = Object.create(null);
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key === "symbol") {
        return refusal("pq-suite-mismatch", "wrapper-members");
      }
      const desc = Reflect.getOwnPropertyDescriptor(value, key);
      if (desc === undefined || !("value" in desc) || desc.enumerable !== true) {
        return refusal("pq-suite-mismatch", "wrapper-members");
      }
      if (TRUST_MEMBERS.includes(key) || key === form.policyMember || desc.value instanceof HybridPolicy) {
        return refusal("pq-suite-mismatch", "wrapper-members");
      }
      if (form.members.includes(key)) members[key] = desc.value;
    }
    for (const name of form.members) {
      if (!Object.hasOwn(members, name) && name in value) {
        return refusal("pq-suite-mismatch", "wrapper-members");
      }
    }
    return { ok: true, members };
  } catch {
    return refusal("pq-suite-mismatch", "wrapper-members");
  }
}
