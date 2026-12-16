import type { HybridVerifyFailure } from "./pq-cose.ts";

/**
 * Every detail that starts with `slh-` and that the SLH-DSA paths return,
 * with the code it is returned with: the object's steps S1 to S9
 * (`verifyCheckpointSlh`, `readCheckpointSlh`), the audit's own refusals of
 * the objects, the policy's `checkpointSlh` (`createHybridPolicy`), and the
 * signer. `slh-signer-failed` has no code: the signer throws it as the message
 * of an Error, and no result carries it.
 *
 * This is the only list. Each path returns a detail with the code it gives
 * here (`slhRefusal` in this package, the audit's own findings), names it as
 * a value of `SlhDetail`, and builds no `slh-` text.
 */
export const SLH_DETAILS = Object.freeze({
  // S1: the object's shape.
  "slh-members": "pq-suite-mismatch",
  "slh-version": "pq-suite-mismatch",
  "slh-absent": "pq-signature-missing",
  "slh-hex-type": "pq-signature-bad",
  // S2 and S3: the hex text, as `readHex` names it.
  "slh-hex-too-long": "pq-signature-bad",
  "slh-hex-odd": "pq-signature-bad",
  "slh-hex-not-lowercase": "pq-signature-bad",
  "slh-hex-not-hex": "pq-signature-bad",
  // S4: each name the COSE decoder returns for the object's octets.
  "slh-cbor-too-large": "pq-signature-bad",
  "slh-cbor-too-deep": "pq-signature-bad",
  "slh-cbor-eof": "pq-signature-bad",
  "slh-cbor-trailing": "pq-signature-bad",
  "slh-cbor-duplicate-key": "pq-signature-bad",
  "slh-cbor-non-deterministic": "pq-signature-bad",
  "slh-cbor-invalid-text": "pq-signature-bad",
  "slh-cbor-unsupported": "pq-signature-bad",
  "slh-cbor-indefinite": "pq-signature-bad",
  "slh-cbor-not-array": "pq-signature-bad",
  "slh-cose-sign1-length": "pq-signature-bad",
  "slh-cose-sign1-types": "pq-signature-bad",
  "slh-cose-sign1-unprotected": "pq-signature-bad",
  "slh-cose-protected-header": "pq-signature-bad",
  // S5: the profile and the binding.
  "slh-protected-label": "pq-suite-mismatch",
  "slh-pair-missing": "pq-suite-mismatch",
  "slh-alg": "pq-suite-mismatch",
  "slh-content-type": "pq-suite-mismatch",
  "slh-payload": "pq-suite-mismatch",
  "slh-pair-value": "pq-suite-mismatch",
  "slh-pair-digest": "pq-suite-mismatch",
  // S6 to S9: the key and the signature.
  "slh-kid": "issuer-key-mismatch",
  "slh-key-alg": "pq-suite-mismatch",
  "slh-signature-length": "pq-signature-bad",
  "slh-verify": "pq-signature-bad",
  // The audit: different objects for one checkpoint.
  "slh-duplicate": "pq-suite-mismatch",
  // The policy's `checkpointSlh`.
  "slh-config": "hybrid-policy-invalid",
  "slh-required": "hybrid-policy-invalid",
  "slh-pin-count": "hybrid-pin-invalid",
  "slh-pin-members": "hybrid-pin-invalid",
  "slh-spki": "hybrid-pin-invalid",
  "slh-kid-ambiguous": "hybrid-pin-invalid",
  "slh-runtime": "pq-unsupported-runtime",
  "slh-spki-type": "hybrid-pin-invalid",
  // The signer, thrown.
  "slh-signer-failed": null,
} as const satisfies Readonly<Record<string, HybridVerifyFailure["code"] | null>>);

/** A detail of `SLH_DETAILS`. */
export type SlhDetail = keyof typeof SLH_DETAILS;

/** A detail that a result carries: every detail of `SLH_DETAILS` with a code. */
export type SlhResultDetail = { [D in SlhDetail]: (typeof SLH_DETAILS)[D] extends null ? never : D }[SlhDetail];

/** A detail that is thrown, not returned. */
export type SlhThrownDetail = Exclude<SlhDetail, SlhResultDetail>;

/** The code `SLH_DETAILS` gives a result detail. */
export type SlhCode<D extends SlhResultDetail> = NonNullable<(typeof SLH_DETAILS)[D]>;

/** The refusal `{ ok: false, code, detail }` for `detail`, with the code `SLH_DETAILS` gives it. */
export function slhRefusal<D extends SlhResultDetail>(detail: D): { ok: false; code: SlhCode<D>; detail: D } {
  return { ok: false, code: SLH_DETAILS[detail] as SlhCode<D>, detail };
}

/** Each result detail by its name after the `slh-` prefix. */
const BY_NAME: ReadonlyMap<string, SlhResultDetail> = new Map(
  (Object.keys(SLH_DETAILS) as SlhDetail[])
    .filter((detail): detail is SlhResultDetail => SLH_DETAILS[detail] !== null)
    .map((detail) => [detail.slice(detail.indexOf("-") + 1), detail]),
);

/**
 * The result detail of `SLH_DETAILS` that is `slh-` followed by `name`, for the
 * names that `readHex` and the COSE decoder return (S2 to S4); undefined for
 * a name the list lacks. It looks the detail up and builds no text, so the
 * result is always a listed detail.
 */
export function slhDetailNamed(name: string): SlhResultDetail | undefined {
  return BY_NAME.get(name);
}
