import { railExtractShapeRefusal, type SignedRailExtract } from "@cedulon/x402-adapter";

/**
 * A presented extract is taken as the caller shaped it and refused when it is
 * not the shape a signed extract has, before anything is reconciled. Coercing
 * a missing member into an empty string would let a document with no declared
 * account read as one that declared "", and the audit would name that.
 *
 * `pqCoseHex`, when the caller presents it as an own enumerable string, is
 * kept. An accessor is not called. A classic extract, which has no such
 * member, is returned with the same three fields as before.
 */
export function asExtract(value: unknown): (SignedRailExtract & { pqCoseHex?: string }) | undefined {
  if (value === undefined) {
    return undefined;
  }
  // null is a presented value, not an absent one. Reading it as "no extract"
  // would run the in-process audit for a caller who asked for something else
  // and could not tell the two answers apart.
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("extract: expected an object { body, signature, publicKeyPem }");
  }
  const v = value as Record<string, unknown>;
  if (typeof v.signature !== "string" || typeof v.publicKeyPem !== "string") {
    throw new Error("extract: signature and publicKeyPem must be strings");
  }
  if (typeof v.body !== "object" || v.body === null || Array.isArray(v.body)) {
    throw new Error("extract: body must be an object");
  }
  const b = v.body as Record<string, unknown>;
  if (typeof b.accountId !== "string" || typeof b.railId !== "string") {
    throw new Error("extract: body.accountId and body.railId must be strings");
  }
  if (typeof b.windowStartMs !== "number" || typeof b.windowEndMs !== "number") {
    throw new Error("extract: body.windowStartMs and body.windowEndMs must be numbers");
  }
  if (!Array.isArray(b.settlements)) {
    throw new Error("extract: body.settlements must be an array");
  }
  for (const row of b.settlements) {
    const r = row as Record<string, unknown> | null;
    if (
      r === null ||
      typeof r !== "object" ||
      typeof r.ref !== "string" ||
      typeof r.amount !== "string" ||
      typeof r.currency !== "string" ||
      typeof r.timestampMs !== "number"
    ) {
      throw new Error("extract: each settlement must be { ref: string, amount: string, currency: string, timestampMs: number }");
    }
  }
  if (b.clockSkewMs !== undefined && typeof b.clockSkewMs !== "number") {
    throw new Error("extract: body.clockSkewMs must be a number when present");
  }
  // The rule the library applies before it signs or verifies an extract:
  // safe-integer window and timestamps, the amount grammar on every row, a
  // non-negative clock skew. A body the library would refuse to sign is
  // refused here by the same name, before the audit is asked anything.
  const shape = railExtractShapeRefusal(v.body);
  if (shape !== null) {
    throw new Error(`extract: ${shape}`);
  }
  if (b.accountId.length === 0 || b.railId.length === 0) {
    throw new Error("extract: body.accountId and body.railId must be non-empty");
  }
  if (v.signature.length === 0) {
    throw new Error("extract: signature must be non-empty");
  }
  if (!v.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----")) {
    throw new Error("extract: publicKeyPem must be an SPKI PEM public key");
  }
  const presented: SignedRailExtract & { pqCoseHex?: string } = {
    body: v.body as SignedRailExtract["body"],
    signature: v.signature,
    publicKeyPem: v.publicKeyPem,
  };
  if (Object.hasOwn(v, "pqCoseHex")) {
    const desc = Object.getOwnPropertyDescriptor(v, "pqCoseHex");
    if (desc === undefined || desc.enumerable !== true || !("value" in desc) || typeof desc.value !== "string") {
      throw new Error("extract: pqCoseHex must be an own enumerable string");
    }
    Object.defineProperty(presented, "pqCoseHex", {
      value: desc.value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return presented;
}
