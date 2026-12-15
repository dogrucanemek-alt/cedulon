import { anchoredExtractOctets } from "@cedulon/checkpoint";
import {
  bytesToHex,
  CTY_EFFECT_EXTRACT,
  pemSigner,
  signPqExtractSign1,
  verifyHybridExtractEnvelope,
  type HybridExtractClassic,
  type HybridExtractMembers,
  type HybridPolicy,
  type HybridVerifyResult,
  type PqSigner,
} from "@cedulon/cose";
import { canonical, jcsEncodeRefusal } from "@cedulon/core";
import { effectExtractShapeRefusal, type EffectExtractClaims, type SignedEffectExtract } from "./effect.ts";

/**
 * The 0.23.0 effect extract with one more member. `signature` stays the raw
 * Ed25519 signature over the RFC 8785 octets of `body`, so a 0.23.0 auditor
 * and the time anchor read the classic extract unchanged. `pqCoseHex` is an
 * ML-DSA-87 COSE_Sign1 with content type `CTY_EFFECT_EXTRACT` over the same
 * octets, whose pair digest is SHA-384 of `anchoredExtractOctets`.
 */
export type HybridEffectExtract = SignedEffectExtract & { pqCoseHex: string };

/**
 * Signs `body` as `signEffectExtract` does and adds the ML-DSA-87 half. The
 * shape rule refuses the same bodies by the same names. The body is encoded
 * once: the anchored octets are formed from the signed text.
 */
export function signHybridEffectExtract(
  body: EffectExtractClaims,
  privateKeyPem: string,
  publicKeyPem: string,
  pqSigner: PqSigner,
): HybridEffectExtract {
  const shape = effectExtractShapeRefusal(body);
  if (shape !== null) {
    throw new Error(shape);
  }
  const text = canonical(body);
  const payload = Buffer.from(text, "utf8");
  const signature = Buffer.from(pemSigner(privateKeyPem, publicKeyPem).sign(payload)).toString("base64");
  const anchored = anchoredExtractOctets({ body: JSON.parse(text) as unknown, signature, publicKeyPem });
  if (anchored === null) {
    throw new Error("anchored-octets");
  }
  const pqCoseHex = bytesToHex(signPqExtractSign1(payload, anchored, pqSigner, CTY_EFFECT_EXTRACT));
  return { body, signature, publicKeyPem, pqCoseHex };
}

/**
 * Both halves of a hybrid effect extract under the channel's pair, the `receipt`
 * role of `effectPolicy`. The result is the hybrid layer's code and detail; it
 * does not throw. The extract with `pqCoseHex` removed, the 0.23.0 form, and
 * the extract without `signature` are `pq-signature-missing` /
 * `legacy-object`; an empty `pqCoseHex` is `pq-absent`. A body the 0.23.0
 * shape rule refuses is `pq-suite-mismatch` with the rule's name. The PQ
 * payload must be the RFC 8785 octets of the body, and the carried key the
 * pair's Ed25519 key.
 */
export function verifyHybridEffectExtract(extract: unknown, effectPolicy: HybridPolicy): HybridVerifyResult {
  return verifyHybridExtractEnvelope(extract, effectPolicy, CTY_EFFECT_EXTRACT, effectClassic);
}

function effectClassic(members: HybridExtractMembers): HybridExtractClassic {
  const refusal = effectExtractShapeRefusal(members.body) ?? jcsEncodeRefusal(members.body);
  if (refusal !== null) {
    return { ok: false, code: "pq-suite-mismatch", detail: refusal };
  }
  const anchoredOctets = anchoredExtractOctets(members);
  if (anchoredOctets === null) {
    return { ok: false, code: "pq-suite-mismatch", detail: "anchored-octets" };
  }
  return { ok: true, payload: Buffer.from(canonical(members.body), "utf8"), anchoredOctets };
}
