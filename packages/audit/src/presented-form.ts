import { createPublicKey } from "node:crypto";

import { checkpointFromCbor } from "@cedulon/checkpoint";
import { canonical, decisionRecordFromCbor } from "@cedulon/core";
import {
  CBOR_MAX_BYTES,
  COSE_ALG_ML_DSA_87,
  COSE_HDR_ALG,
  coseDecodeRefusal,
  coseDecodeRefusalHex,
  decodeCbor,
  decodeCoseSign1,
  hexToBytes,
  isCborMap,
  mapGet,
} from "@cedulon/cose";
import { manifestFromCbor } from "@cedulon/manifest";
import { claimsFromCbor } from "@cedulon/receipts";

/** Each hybrid envelope, before a hex scan or a CBOR decode. Same cap as `@cedulon/cose`. */
const HYBRID_HEX_MAX = 2 * CBOR_MAX_BYTES;

export type PresentedFormProblem = { object: string; member: string | null; problem: string };

const PADDED_B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const LOWER_HEX = /^(?:[0-9a-f]{2})+$/;

type ObjectKind = "spend" | "decision" | "checkpoint" | "manifest" | "extract";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Enumerable own data only. Inherited members are not part of the presented object. */
function ownRecord(value: Record<string, unknown>): Record<string, unknown> {
  const own: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(value)) own[key] = value[key];
  return own;
}

/**
 * Only what JSON can carry. canonical() writes a BigInt as the string of its
 * digits, so a claim set holding 1n would compare equal to one holding "1".
 */
function isJsonValue(value: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (Array.isArray(value)) return value.every((v) => isJsonValue(v, depth + 1));
  if (isPlainObject(value)) return Object.values(value).every((v) => isJsonValue(v, depth + 1));
  return false;
}

function isSpkiPem(value: unknown): boolean {
  if (typeof value !== "string" || !value.startsWith("-----BEGIN PUBLIC KEY-----")) {
    return false;
  }
  try {
    createPublicKey(value);
    return true;
  } catch {
    return false;
  }
}

function isPaddedBase64(value: unknown): boolean {
  return typeof value === "string" && value.length > 0 && PADDED_B64.test(value);
}

function tableFor(kind: ObjectKind, encoding: unknown): { required: string[]; allowed: Set<string> } {
  if (kind === "spend") {
    const required = ["claims", "signature", "publicKeyPem", "encoding"];
    // coseHex is always listed; it is required only when encoding is cose.
    // A spend receipt whose encoding is not cose is reported once, as
    // bad-encoding, not again through missing or present octets.
    const allowed = new Set([...required, "counterCoseHex", "payeePublicKeyPem", "coseHex"]);
    if (encoding === "cose") required.push("coseHex");
    return { required, allowed };
  }
  if (kind === "decision") {
    const required = ["claims", "publicKeyPem", "encoding", "coseHex"];
    return { required, allowed: new Set(required) };
  }
  if (kind === "checkpoint") {
    const required = ["claims", "publicKeyPem", "encoding", "coseHex"];
    return { required, allowed: new Set(required) };
  }
  if (kind === "manifest") {
    const required = ["body", "signature", "publicKeyPem", "encoding", "coseHex"];
    return { required, allowed: new Set(required) };
  }
  const required = ["body", "signature", "publicKeyPem"];
  return { required, allowed: new Set(required) };
}

function encodingOk(_kind: ObjectKind, encoding: unknown): boolean {
  return encoding === "cose";
}

function claimsMember(kind: ObjectKind): "claims" | "body" {
  return kind === "manifest" || kind === "extract" ? "body" : "claims";
}

function decodeClaims(kind: ObjectKind, payload: Uint8Array): unknown {
  if (kind === "spend") return claimsFromCbor(payload);
  if (kind === "decision") return decisionRecordFromCbor(payload);
  if (kind === "checkpoint") return checkpointFromCbor(payload);
  return manifestFromCbor(payload);
}

function checkSignedObject(
  obj: Record<string, unknown>,
  objectName: string,
  kind: ObjectKind,
  problems: PresentedFormProblem[],
  skipHex: ReadonlySet<string> = new Set(),
): void {
  const { required, allowed } = tableFor(kind, obj.encoding);
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      problems.push({ object: objectName, member: key, problem: "unlisted-member" });
    }
  }
  for (const key of required) {
    if (!(key in obj)) {
      problems.push({ object: objectName, member: key, problem: "missing-member" });
    }
  }

  const payloadName = claimsMember(kind);
  const payloadOk = isPlainObject(obj[payloadName]) && isJsonValue(obj[payloadName]);
  if (payloadName in obj && !payloadOk) {
    problems.push({ object: objectName, member: payloadName, problem: "wrong-type" });
  }
  if ("signature" in obj && allowed.has("signature") && !isPaddedBase64(obj.signature)) {
    problems.push({ object: objectName, member: "signature", problem: "not-padded-base64" });
  }
  if ("publicKeyPem" in obj && allowed.has("publicKeyPem") && !isSpkiPem(obj.publicKeyPem)) {
    problems.push({ object: objectName, member: "publicKeyPem", problem: "not-spki-pem" });
  }
  if ("payeePublicKeyPem" in obj && allowed.has("payeePublicKeyPem") && !isSpkiPem(obj.payeePublicKeyPem)) {
    problems.push({ object: objectName, member: "payeePublicKeyPem", problem: "not-spki-pem" });
  }
  if ("encoding" in obj && allowed.has("encoding") && !encodingOk(kind, obj.encoding)) {
    problems.push({ object: objectName, member: "encoding", problem: "bad-encoding" });
  }

  let coseReady = false;
  for (const hexName of ["coseHex", "counterCoseHex"] as const) {
    if (skipHex.has(hexName)) continue;
    if (!(hexName in obj) || !allowed.has(hexName)) continue;
    const hex = obj[hexName];
    if (typeof hex !== "string" || !LOWER_HEX.test(hex)) {
      problems.push({ object: objectName, member: hexName, problem: "not-lowercase-hex" });
      continue;
    }
    const refusal = coseDecodeRefusalHex(hex);
    if (refusal !== null) {
      problems.push({ object: objectName, member: hexName, problem: refusal });
      continue;
    }
    if (hexName === "coseHex") coseReady = true;
  }

  if (coseReady && typeof obj.coseHex === "string") {
    try {
      const msg = decodeCoseSign1(hexToBytes(obj.coseHex));
      if (payloadOk) {
        let decoded: unknown;
        try {
          decoded = decodeClaims(kind, msg.payload);
        } catch {
          problems.push({ object: objectName, member: payloadName, problem: "claims-mismatch" });
          decoded = undefined;
        }
        if (decoded !== undefined && canonical(decoded) !== canonical(obj[payloadName])) {
          problems.push({ object: objectName, member: payloadName, problem: "claims-mismatch" });
        }
      }
      const carriesSignatureAndCose = kind === "spend" || kind === "manifest";
      if (carriesSignatureAndCose && isPaddedBase64(obj.signature)) {
        const expected = Buffer.from(msg.signature).toString("base64");
        if (obj.signature !== expected) {
          problems.push({ object: objectName, member: "signature", problem: "signature-mismatch" });
        }
      }
    } catch {
      problems.push({ object: objectName, member: payloadName, problem: "claims-mismatch" });
    }
  }
}

function checkArray(
  value: unknown,
  collection: "receipts" | "checkpoints",
  itemKind: ObjectKind,
  problems: PresentedFormProblem[],
): void {
  if (value === undefined) {
    problems.push({ object: "input", member: collection, problem: "missing-member" });
    return;
  }
  if (!Array.isArray(value)) {
    problems.push({ object: collection, member: null, problem: "wrong-type" });
    return;
  }
  for (let i = 0; i < value.length; i += 1) {
    const name = `${collection}[${i}]`;
    if (!isPlainObject(value[i])) {
      problems.push({ object: name, member: null, problem: "wrong-type" });
      continue;
    }
    checkSignedObject(value[i], name, itemKind, problems);
  }
}

function checkOptional(
  value: unknown,
  objectName: string,
  kind: ObjectKind,
  problems: PresentedFormProblem[],
): void {
  if (value === undefined) return;
  if (!isPlainObject(value)) {
    problems.push({ object: objectName, member: null, problem: "wrong-type" });
    return;
  }
  checkSignedObject(value, objectName, kind, problems);
}

/**
 * The presented form of core-05 {#presented-form}: members beside the signed
 * octets, and the decoder floor of MUST-T4-19. Form only; no key attribution.
 */
export function checkPresentedForm(input: unknown): PresentedFormProblem[] {
  const problems: PresentedFormProblem[] = [];
  try {
    if (!isPlainObject(input)) {
      return [{ object: "input", member: null, problem: "wrong-type" }];
    }
    const decision = isPlainObject(input.profile) && input.profile.id === "decision";
    checkArray(input.receipts, "receipts", decision ? "decision" : "spend", problems);
    checkArray(input.checkpoints, "checkpoints", "checkpoint", problems);
    checkOptional(input.anchorCheckpoint, "anchorCheckpoint", "checkpoint", problems);
    checkOptional(input.manifest, "manifest", "manifest", problems);
    checkOptional(input.extract, "extract", "extract", problems);
    checkOptional(input.previousExtract, "previousExtract", "extract", problems);
    checkOptional(input.nextExtract, "nextExtract", "extract", problems);
  } catch {
    problems.push({ object: "input", member: null, problem: "wrong-type" });
  }
  return problems;
}

type HybridRoleKey = "receipt" | "checkpoint";

function checkPqHex(hex: unknown, objectName: string, problems: PresentedFormProblem[]): void {
  if (typeof hex !== "string") {
    problems.push({ object: objectName, member: "pqCoseHex", problem: "wrong-type" });
    return;
  }
  if (hex.length > HYBRID_HEX_MAX) {
    problems.push({ object: objectName, member: "pqCoseHex", problem: "hex-too-long" });
    return;
  }
  if (!LOWER_HEX.test(hex)) {
    problems.push({ object: objectName, member: "pqCoseHex", problem: "not-lowercase-hex" });
    return;
  }
  try {
    const bytes = hexToBytes(hex);
    const refusal = coseDecodeRefusal(bytes);
    if (refusal !== null) {
      problems.push({ object: objectName, member: "pqCoseHex", problem: refusal });
      return;
    }
    const header = decodeCbor(decodeCoseSign1(bytes).protectedHeader);
    if (!isCborMap(header) || mapGet(header, COSE_HDR_ALG) !== COSE_ALG_ML_DSA_87) {
      problems.push({ object: objectName, member: "pqCoseHex", problem: "pq-alg" });
    }
    if (!isCborMap(header) || mapGet(header, "cedulon-pair") === undefined) {
      problems.push({ object: objectName, member: "pqCoseHex", problem: "pair-missing" });
    }
  } catch (err) {
    const name = err instanceof Error && err.message !== "" ? err.message : "hex-not-hex";
    problems.push({ object: objectName, member: "pqCoseHex", problem: name });
  }
}

function checkHybridWrapper(
  value: unknown,
  objectName: string,
  roleKey: HybridRoleKey,
  kind: ObjectKind,
  problems: PresentedFormProblem[],
): void {
  if (!isPlainObject(value)) {
    problems.push({ object: objectName, member: null, problem: "wrong-type" });
    return;
  }
  const own = ownRecord(value);
  const allowed = new Set(["hybrid", roleKey, "pqCoseHex"]);
  for (const key of Object.keys(own)) {
    if (!allowed.has(key)) {
      problems.push({ object: objectName, member: key, problem: "unlisted-member" });
    }
  }
  for (const key of ["hybrid", roleKey, "pqCoseHex"]) {
    if (!Object.hasOwn(own, key)) {
      problems.push({ object: objectName, member: key, problem: "missing-member" });
    }
  }
  if (Object.hasOwn(own, "hybrid") && own.hybrid !== 1) {
    problems.push({ object: objectName, member: "hybrid", problem: "bad-version" });
  }
  if (Object.hasOwn(own, roleKey)) {
    const nested = own[roleKey];
    if (!isPlainObject(nested)) {
      problems.push({ object: objectName, member: roleKey, problem: "wrong-type" });
    } else {
      const presented = ownRecord(nested);
      const skipHex = new Set<string>();
      if (typeof presented.coseHex === "string" && presented.coseHex.length > HYBRID_HEX_MAX) {
        problems.push({ object: objectName, member: "coseHex", problem: "hex-too-long" });
        skipHex.add("coseHex");
      }
      checkSignedObject(presented, objectName, kind, problems, skipHex);
    }
  }
  if (Object.hasOwn(own, "pqCoseHex")) {
    checkPqHex(own.pqCoseHex, objectName, problems);
  }
}

function checkHybridArray(
  value: unknown,
  collection: "receipts" | "checkpoints",
  roleKey: HybridRoleKey,
  kind: ObjectKind,
  problems: PresentedFormProblem[],
): void {
  if (value === undefined) {
    problems.push({ object: "input", member: collection, problem: "missing-member" });
    return;
  }
  if (!Array.isArray(value)) {
    problems.push({ object: collection, member: null, problem: "wrong-type" });
    return;
  }
  for (let i = 0; i < value.length; i += 1) {
    // A hole is this array's own missing index. An inherited index is not a member.
    if (!Object.hasOwn(value, String(i))) {
      problems.push({ object: `${collection}[${i}]`, member: null, problem: "wrong-type" });
      continue;
    }
    checkHybridWrapper(value[i], `${collection}[${i}]`, roleKey, kind, problems);
  }
}

/**
 * Presented form of a hybrid bundle. Wrapper members, the nested classic
 * form, and a bounded PQ hex/COSE read. No issuer pin and no capability probe,
 * so it runs on a runtime that cannot verify ML-DSA-87.
 * `checkPresentedForm` is unchanged and still walks only classic objects.
 */
export function checkHybridPresentedForm(input: unknown): PresentedFormProblem[] {
  const problems: PresentedFormProblem[] = [];
  try {
    if (!isPlainObject(input)) {
      return [{ object: "input", member: null, problem: "wrong-type" }];
    }
    const own = ownRecord(input);
    checkHybridArray(own.receipts, "receipts", "receipt", "spend", problems);
    checkHybridArray(own.checkpoints, "checkpoints", "checkpoint", "checkpoint", problems);
    if (Object.hasOwn(own, "anchorCheckpoint")) {
      checkHybridWrapper(own.anchorCheckpoint, "anchorCheckpoint", "checkpoint", "checkpoint", problems);
    }
    if (Object.hasOwn(own, "inclusionReceipts")) {
      if (!Array.isArray(own.inclusionReceipts)) {
        problems.push({ object: "inclusionReceipts", member: null, problem: "wrong-type" });
      } else {
        for (let i = 0; i < own.inclusionReceipts.length; i += 1) {
          if (!Object.hasOwn(own.inclusionReceipts, String(i))) {
            problems.push({ object: `inclusionReceipts[${i}]`, member: null, problem: "wrong-type" });
            continue;
          }
          const rec = own.inclusionReceipts[i];
          const name = `inclusionReceipts[${i}]`;
          if (!isPlainObject(rec)) {
            problems.push({ object: name, member: null, problem: "wrong-type" });
            continue;
          }
          const recOwn = ownRecord(rec);
          if (Object.hasOwn(recOwn, "checkpoint")) {
            checkHybridWrapper(recOwn.checkpoint, `${name}.checkpoint`, "checkpoint", "checkpoint", problems);
          }
        }
      }
    }
  } catch {
    problems.push({ object: "input", member: null, problem: "wrong-type" });
  }
  return problems;
}
