/**
 * SHA-512 Ed25519 effect extract. Internal to this part: exported from
 * this module, not from the package index. The shape checks follow
 * `effectExtractShapeRefusal` in the same order, with the SHA-512 hash
 * grammar in place of the 64-hex check. The body, its `effects` array
 * and each row are copied once from own data members before those
 * checks, so the check, the signature and the result read the same copy.
 */
import { verify } from "node:crypto";
import { pemSigner, sameSpkiKey } from "@cedulon/cose";
import { canonical, jcsEncodeRefusal } from "@cedulon/core";
import { hashClaimRefusalSha512 } from "@cedulon/core/decision-record-sha512";
import type { EffectExtractClaims, SignedEffectExtract } from "./effect.ts";

const BODY_FIELDS = ["deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"] as const;
const ROW_FIELDS = ["ref", "effectHash", "effectClass", "timestampMs", "actor"] as const;
const COPY_FAILED = "malformed-extract-members";

function unknownField(rec: Record<string, unknown>, allowed: readonly string[]): string | null {
  for (const key of Object.keys(rec)) {
    if (!allowed.includes(key)) {
      return `unknown-effect-field-${key}`;
    }
  }
  return null;
}

function isArrayValue(value: unknown): boolean {
  return Array.isArray(value);
}

function isPlainObject(value: unknown): value is object {
  return value !== null && typeof value === "object" && !isArrayValue(value);
}

function isArrayIndex(key: string): boolean {
  return /^(0|[1-9][0-9]*)$/.test(key) && Number(key) < 0xffffffff;
}

/**
 * Own enumerable data members with string keys, one `ownKeys` walk and one
 * descriptor read each. Null for a symbol key, an accessor, a non-enumerable
 * member, or a trap that throws. A getter is not called.
 */
function copyOwnEnumerableData(value: object): Record<string, unknown> | null {
  try {
    const out: Record<string, unknown> = Object.create(null);
    for (const key of Reflect.ownKeys(value)) {
      if (typeof key !== "string") return null;
      const desc = Reflect.getOwnPropertyDescriptor(value, key);
      if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
      Object.defineProperty(out, key, {
        value: desc.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * The `effects` array copied from its own members. The built-in `length` is
 * the one non-enumerable member allowed. Each valid index is an enumerable
 * data member; a plain-object row is copied the same way as the body. Any
 * other own member, including an own `map`, is refused.
 */
function copyEffectsArray(effects: unknown[]): unknown[] | null {
  try {
    const lengthDesc = Reflect.getOwnPropertyDescriptor(effects, "length");
    if (lengthDesc === undefined || !("value" in lengthDesc)) return null;
    const length = lengthDesc.value;
    if (typeof length !== "number" || !Number.isSafeInteger(length) || length < 0) return null;
    const copied: unknown[] = [];
    copied.length = length;
    for (const key of Reflect.ownKeys(effects)) {
      if (typeof key !== "string") return null;
      if (key === "length") {
        continue;
      }
      if (!isArrayIndex(key) || Number(key) >= length) return null;
      const desc = Reflect.getOwnPropertyDescriptor(effects, key);
      if (desc === undefined || !("value" in desc) || desc.enumerable !== true) return null;
      const row = desc.value;
      if (isPlainObject(row)) {
        const rowCopy = copyOwnEnumerableData(row);
        if (rowCopy === null) return null;
        copied[Number(key)] = rowCopy;
      } else {
        copied[Number(key)] = row;
      }
    }
    return copied;
  } catch {
    return null;
  }
}

type BodyCopy = { ok: true; body: Record<string, unknown> } | { ok: false; refusal: string };

/**
 * One copy of the extract body. A value that is not an object is
 * `missing-extract-body`. A copy failure at the body, the `effects` array
 * or a row is `malformed-extract-members`.
 */
function copyExtractBody(body: unknown): BodyCopy {
  try {
    if (body === null || typeof body !== "object") {
      return { ok: false, refusal: "missing-extract-body" };
    }
    if (isArrayValue(body)) {
      return { ok: false, refusal: "missing-extract-body" };
    }
  } catch {
    return { ok: false, refusal: COPY_FAILED };
  }
  const copied = copyOwnEnumerableData(body);
  if (copied === null) return { ok: false, refusal: COPY_FAILED };
  try {
    if (isArrayValue(copied.effects)) {
      const effectsCopy = copyEffectsArray(copied.effects as unknown[]);
      if (effectsCopy === null) return { ok: false, refusal: COPY_FAILED };
      Object.defineProperty(copied, "effects", {
        value: effectsCopy,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  } catch {
    return { ok: false, refusal: COPY_FAILED };
  }
  return { ok: true, body: copied };
}

function envelopeMember(signed: object, key: string): unknown {
  const desc = Reflect.getOwnPropertyDescriptor(signed, key);
  if (desc === undefined || !("value" in desc)) return undefined;
  return desc.value;
}

type EnvelopeCopy = { body: unknown; signature: unknown; publicKeyPem: unknown };

function copyEnvelope(signed: unknown): EnvelopeCopy | null {
  try {
    if (signed === null || typeof signed !== "object" || isArrayValue(signed)) return null;
    return {
      body: envelopeMember(signed, "body"),
      signature: envelopeMember(signed, "signature"),
      publicKeyPem: envelopeMember(signed, "publicKeyPem"),
    };
  } catch {
    return null;
  }
}

/**
 * Why this copied extract body is not the SHA-512 effect-extract shape, by
 * name, or null when it is. Unknown fields are refused, as they are for the
 * 64-hex shape. A row's `effectHash` is 128 lowercase hex and is not
 * nullable.
 */
function extractShapeRefusalOnCopy(rec: Record<string, unknown>): string | null {
  const extra = unknownField(rec, BODY_FIELDS);
  if (extra) return extra;
  for (const field of BODY_FIELDS) {
    if (!(field in rec)) {
      return `missing-extract-${field}`;
    }
  }
  if (typeof rec.deciderId !== "string" || rec.deciderId === "") {
    return "missing-extract-deciderId";
  }
  if (typeof rec.channelId !== "string" || rec.channelId === "") {
    return "missing-extract-channelId";
  }
  if (typeof rec.windowStartMs !== "number" || !Number.isSafeInteger(rec.windowStartMs)) {
    return "malformed-extract-windowStartMs";
  }
  if (typeof rec.windowEndMs !== "number" || !Number.isSafeInteger(rec.windowEndMs)) {
    return "malformed-extract-windowEndMs";
  }
  if ((rec.windowEndMs as number) <= (rec.windowStartMs as number)) {
    return "malformed-extract-window";
  }
  try {
    if (!isArrayValue(rec.effects)) {
      return "missing-extract-effects";
    }
  } catch {
    return COPY_FAILED;
  }
  for (const row of rec.effects as unknown[]) {
    try {
      if (row === null || typeof row !== "object" || isArrayValue(row)) {
        return "renamed-effect-ref";
      }
    } catch {
      return COPY_FAILED;
    }
    const s = row as Record<string, unknown>;
    const rowExtra = unknownField(s, ROW_FIELDS);
    if (rowExtra) return rowExtra;
    for (const field of ["ref", "effectHash", "effectClass", "timestampMs"] as const) {
      if (!(field in s)) {
        return `renamed-effect-${field}`;
      }
    }
    if (typeof s.ref !== "string" || s.ref === "") {
      return "empty-effect-ref";
    }
    const hash = hashClaimRefusalSha512("effectHash", s.effectHash);
    if (hash) {
      return hash;
    }
    if (typeof s.effectClass !== "string" || s.effectClass === "") {
      return "renamed-effect-effectClass";
    }
    if (typeof s.timestampMs !== "number" || !Number.isSafeInteger(s.timestampMs)) {
      return "malformed-effect-timestampMs";
    }
    if ("actor" in s && typeof s.actor !== "string") {
      return "malformed-effect-actor";
    }
    if (
      s.timestampMs < (rec.windowStartMs as number) ||
      s.timestampMs >= (rec.windowEndMs as number)
    ) {
      return "effect-outside-window";
    }
  }
  return null;
}

/**
 * Why this extract body is not the SHA-512 effect-extract shape, by name,
 * or null when it is. The body is copied once, then the shape checks run
 * on that copy in the same order as before.
 */
export function effectExtractShapeRefusalSha512(body: unknown): string | null {
  const copied = copyExtractBody(body);
  if (!copied.ok) return copied.refusal;
  return extractShapeRefusalOnCopy(copied.body);
}

export function signEffectExtractSha512(
  body: EffectExtractClaims,
  privateKeyPem: string,
  publicKeyPem: string,
): SignedEffectExtract {
  const copied = copyExtractBody(body);
  if (!copied.ok) {
    throw new Error(copied.refusal);
  }
  const shape = extractShapeRefusalOnCopy(copied.body);
  if (shape !== null) {
    throw new Error(shape);
  }
  const claims = copied.body as unknown as EffectExtractClaims;
  const payload = Buffer.from(canonical(claims), "utf8");
  const signature = Buffer.from(pemSigner(privateKeyPem, publicKeyPem).sign(payload)).toString(
    "base64",
  );
  return { body: claims, signature, publicKeyPem };
}

export function verifyEffectExtractSha512(
  signed: SignedEffectExtract,
  expectedSignerKeyPem?: string,
): boolean {
  const envelope = copyEnvelope(signed);
  if (envelope === null) return false;
  const copied = copyExtractBody(envelope.body);
  if (!copied.ok) return false;
  if (extractShapeRefusalOnCopy(copied.body) !== null) {
    return false;
  }
  if (
    expectedSignerKeyPem !== undefined &&
    (typeof envelope.publicKeyPem !== "string" || !sameSpkiKey(envelope.publicKeyPem, expectedSignerKeyPem))
  ) {
    return false;
  }
  try {
    const payload = Buffer.from(canonical(copied.body), "utf8");
    return verify(
      null,
      payload,
      envelope.publicKeyPem as string,
      Buffer.from(envelope.signature as string, "base64"),
    );
  } catch {
    return false;
  }
}

export function effectExtractEncodeRefusalSha512(signed: SignedEffectExtract): string | null {
  const envelope = copyEnvelope(signed);
  const body = envelope === null ? undefined : envelope.body;
  const copied = copyExtractBody(body);
  if (!copied.ok) return copied.refusal;
  return extractShapeRefusalOnCopy(copied.body) ?? jcsEncodeRefusal(copied.body);
}
