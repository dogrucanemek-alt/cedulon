import { anchoredExtractOctets } from "@cedulon/checkpoint";
import {
  bytesToHex,
  CTY_RAIL_EXTRACT,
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
import { railExtractShapeRefusal, type RailExtractBody, type SignedRailExtract } from "./rail.ts";

/**
 * The 0.23.0 rail extract with one more member. `signature` stays the raw
 * Ed25519 signature over the RFC 8785 octets of `body`, so a 0.23.0 auditor
 * and the time anchor read the classic extract unchanged. `pqCoseHex` is an
 * ML-DSA-87 COSE_Sign1 with content type `CTY_RAIL_EXTRACT` over the same
 * octets, whose pair digest is SHA-384 of `anchoredExtractOctets`.
 */
export type HybridRailExtract = SignedRailExtract & { pqCoseHex: string };

/**
 * Signs `body` as `signRailExtract` does and adds the ML-DSA-87 half. The
 * shape rule refuses the same bodies by the same names. The body is encoded
 * once: the anchored octets are formed from the signed text.
 */
export function signHybridRailExtract(
  body: RailExtractBody,
  privateKeyPem: string,
  publicKeyPem: string,
  pqSigner: PqSigner,
): HybridRailExtract {
  const shape = railExtractShapeRefusal(body);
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
  const pqCoseHex = bytesToHex(signPqExtractSign1(payload, anchored, pqSigner, CTY_RAIL_EXTRACT));
  return { body, signature, publicKeyPem, pqCoseHex };
}

/**
 * Both halves of a hybrid rail extract under the rail's pair, the `receipt`
 * role of `railPolicy`. The result is the hybrid layer's code and detail; it
 * does not throw. The extract with `pqCoseHex` removed, the 0.23.0 form, and
 * the extract without `signature` are `pq-signature-missing` /
 * `legacy-object`; an empty `pqCoseHex` is `pq-absent`. A body the 0.23.0
 * shape rule refuses is `pq-suite-mismatch` with the rule's name. The PQ
 * payload must be the RFC 8785 octets of the body, and the carried key the
 * pair's Ed25519 key.
 */
export function verifyHybridRailExtract(extract: unknown, railPolicy: HybridPolicy): HybridVerifyResult {
  return verifyHybridExtractEnvelope(extract, railPolicy, CTY_RAIL_EXTRACT, railClassic);
}

function railClassic(members: HybridExtractMembers): HybridExtractClassic {
  const refusal = railExtractShapeRefusal(members.body) ?? jcsEncodeRefusal(members.body);
  if (refusal !== null) {
    return { ok: false, code: "pq-suite-mismatch", detail: refusal };
  }
  const anchoredOctets = anchoredExtractOctets(members);
  if (anchoredOctets === null) {
    return { ok: false, code: "pq-suite-mismatch", detail: "anchored-octets" };
  }
  return { ok: true, payload: Buffer.from(canonical(members.body), "utf8"), anchoredOctets };
}
