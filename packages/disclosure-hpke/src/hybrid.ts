/**
 * The signed objects of this package (the KEM key statement, the KEM key
 * status and the proof-of-possession answer) are hybrid COSE_Sign1 pairs of
 * `@cedulon/cose`: a classic Ed25519 COSE_Sign1 (`signCoseSign1`) and the
 * ML-DSA-87 half that signs the same payload and binds the classic octets
 * (`signPqCoseSign1`), verified by `verifyHybridEnvelope`. They travel in the
 * hybrid transport of 0.22.0's records,
 *
 *   { hybrid: 1, receipt: { coseHex }, pqCoseHex }
 *
 * with no unsigned copy of the claims beside them: every value a check reads
 * is taken from the verified payload.
 *
 * `verifyHybridEnvelope` returns only `{ ok: true }`, and a policy may pin one
 * Ed25519 key with more than one ML-DSA-87 key: one classic COSE_Sign1 then
 * verifies with either ML-DSA-87 half and has one hash. So an object is
 * verified under a policy that pins exactly one of the caller's pairs at a
 * time; the pair that verified is the one whose single-pair policy passed.
 */
import { createHash } from "node:crypto";
import {
  CBOR_MAX_BYTES,
  createHybridPolicy,
  decodeCbor,
  decodeCoseSign1,
  decodeProtectedHeader,
  HYBRID_PAIR_MAX,
  isCborMap,
  namedDecodeRefusal,
  signCoseSign1,
  signPqCoseSign1,
  toSpkiDer,
  verifyHybridEnvelope,
  type CborMap,
  type CborVal,
  type HybridPin,
  type HybridPolicy,
  type PqSigner,
  type Signer,
} from "@cedulon/cose";
import { keyThumbprint } from "@cedulon/receipts";

import { readList, readOptions, readValue } from "./input.ts";

/** The transport of a signed object of this package. */
export type HybridRecord = { hybrid: 1; receipt: { coseHex: string }; pqCoseHex: string };

/**
 * A signing identity: both keys of a pair, each as SHA-256 of its SPKI DER in
 * lowercase hex. `ed25519` is also the party's thumbprint (`keyThumbprint`).
 * Two identities are the same only when both keys are.
 */
export type SigningIdentity = { readonly ed25519: string; readonly mlDsa87: string };

/** One of the caller's pinned pairs, with the policy that pins it alone. */
export type PreparedPair = {
  readonly pin: HybridPin;
  readonly policy: HybridPolicy;
  /** `keyThumbprint` of the Ed25519 key: the record's `recipient` text form. */
  readonly thumbprint: string;
  readonly identity: SigningIdentity;
};

type Fault = { ok: false; detail: string };

/** Two hex digits per octet the `@cedulon/cose` reader reads; checked before a hex string is scanned. */
const HEX_MAX = 2 * CBOR_MAX_BYTES;
const LOWER_HEX = /^[0-9a-f]+$/;
const PIN_FIELDS = ["ed25519Spki", "mlDsa87Spki"] as const;
const RECORD_FIELDS = ["hybrid", "receipt", "pqCoseHex"] as const;
const BODY_FIELDS = ["coseHex"] as const;
const POLICY_ISSUER = "cedulon-disclosure-hpke";

export function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

export function sameIdentity(a: SigningIdentity, b: SigningIdentity): boolean {
  return a.ed25519 === b.ed25519 && a.mlDsa87 === b.mlDsa87;
}

export type PairRead = { ok: true; pair: PreparedPair } | { ok: false; runtime: boolean; detail: string };
export type PairsRead = { ok: true; pairs: PreparedPair[] } | { ok: false; runtime: boolean; detail: string };

/** One pin `{ ed25519Spki, mlDsa87Spki }`, read as plain data and prepared as a single-pair policy. */
export function preparePair(value: unknown, name: string): PairRead {
  const read = readOptions(value, PIN_FIELDS, name);
  if (!read.ok) return { ok: false, runtime: false, detail: read.detail };
  const ed = readValue(read.fields.ed25519Spki, `${name}.ed25519Spki`);
  if (!ed.ok) return { ok: false, runtime: false, detail: ed.detail };
  const pq = readValue(read.fields.mlDsa87Spki, `${name}.mlDsa87Spki`);
  if (!pq.ok) return { ok: false, runtime: false, detail: pq.detail };
  if (typeof ed.value !== "string" || typeof pq.value !== "string") {
    return { ok: false, runtime: false, detail: `${name} keys are not SPKI strings` };
  }
  const pin: HybridPin = Object.freeze({ ed25519Spki: ed.value, mlDsa87Spki: pq.value });
  const created = createHybridPolicy({ mode: "hybrid", issuerId: POLICY_ISSUER, receiptPairs: [pin], checkpointPairs: [pin] });
  if (!created.ok) {
    return { ok: false, runtime: created.code === "pq-unsupported-runtime", detail: `${name} is not a hybrid pin (${created.code}: ${created.detail})` };
  }
  const pqDer = toSpkiDer(pin.mlDsa87Spki);
  if (pqDer === null) return { ok: false, runtime: false, detail: `${name}.mlDsa87Spki is not an SPKI key` };
  const thumbprint = keyThumbprint(pin.ed25519Spki);
  const identity = Object.freeze({ ed25519: thumbprint, mlDsa87: createHash("sha256").update(pqDer).digest("hex") });
  return { ok: true, pair: Object.freeze({ pin, policy: created.policy, thumbprint, identity }) };
}

/** The caller's pinned pairs: a plain list of 1 to 32 pins, bounded before the first is read. */
export function preparePairs(value: unknown, name: string): PairsRead {
  const list = readList(value, name, HYBRID_PAIR_MAX);
  if (!list.ok) return { ok: false, runtime: false, detail: list.detail };
  if (list.items.length === 0) return { ok: false, runtime: false, detail: `${name} is empty: no pair is pinned` };
  const pairs: PreparedPair[] = [];
  for (let i = 0; i < list.items.length; i += 1) {
    const one = preparePair(list.items[i], `${name}[${i}]`);
    if (!one.ok) return one;
    pairs.push(one.pair);
  }
  return { ok: true, pairs };
}

export type RecordRead = { ok: true; coseHex: string; pqCoseHex: string | undefined } | Fault;

/**
 * The transport, read once as plain data. An absent, `undefined` or empty
 * `pqCoseHex` is returned as `undefined`: the caller names the missing
 * ML-DSA-87 half at the step its order gives it.
 */
export function readRecord(value: unknown, name: string): RecordRead {
  const read = readOptions(value, RECORD_FIELDS, name);
  if (!read.ok) return read;
  const hybrid = readValue(read.fields.hybrid, `${name}.hybrid`);
  if (!hybrid.ok) return hybrid;
  if (hybrid.value !== 1) return { ok: false, detail: `${name}.hybrid is not 1` };
  const body = readValue(read.fields.receipt, `${name}.receipt`);
  if (!body.ok) return body;
  const bodyRead = readOptions(body.value, BODY_FIELDS, `${name}.receipt`);
  if (!bodyRead.ok) return bodyRead;
  const cose = readValue(bodyRead.fields.coseHex, `${name}.receipt.coseHex`);
  if (!cose.ok) return cose;
  if (typeof cose.value !== "string") return { ok: false, detail: `${name}.receipt.coseHex is not a string` };
  if (read.fields.pqCoseHex.kind === "absent") return { ok: true, coseHex: cose.value, pqCoseHex: undefined };
  const pq = readValue(read.fields.pqCoseHex, `${name}.pqCoseHex`);
  if (!pq.ok) return pq;
  if (pq.value === undefined || pq.value === "") return { ok: true, coseHex: cose.value, pqCoseHex: undefined };
  if (typeof pq.value !== "string") return { ok: false, detail: `${name}.pqCoseHex is not a string` };
  return { ok: true, coseHex: cose.value, pqCoseHex: pq.value };
}

export type OpenedHalf = { bytes: Uint8Array; payload: Uint8Array };

/**
 * One half decoded on its own: lowercase hex of whole octets, bounded first;
 * a COSE_Sign1 whose outer structure and protected header are each
 * deterministic CBOR (the `@cedulon/cose` reader refuses a second encoding of
 * the same value); the expected content type.
 */
export function openHalf(hex: string, contentType: string, name: string): { ok: true; half: OpenedHalf } | Fault {
  if (hex.length > HEX_MAX) return { ok: false, detail: `${name} is ${hex.length} hex digits; at most ${HEX_MAX}` };
  if (hex.length % 2 !== 0 || !LOWER_HEX.test(hex)) return { ok: false, detail: `${name} is not lowercase hex of whole octets` };
  const bytes = new Uint8Array(Buffer.from(hex, "hex"));
  let payload: Uint8Array;
  let found: string;
  try {
    const msg = decodeCoseSign1(bytes);
    found = decodeProtectedHeader(msg.protectedHeader).contentType;
    payload = msg.payload;
  } catch (err) {
    return { ok: false, detail: `${name} is not a deterministic COSE_Sign1 (${namedDecodeRefusal(err) ?? "unreadable"})` };
  }
  if (found !== contentType) {
    return { ok: false, detail: `${name} has content type ${JSON.stringify(found.slice(0, 64))}, not ${contentType}` };
  }
  return { ok: true, half: { bytes, payload } };
}

export type VerifyRead = { ok: true; pair: PreparedPair } | { ok: false; runtime: boolean; detail: string };

/** Both halves verified under one pinned pair at a time, in the caller's order; the first pair that passes. */
export function verifyUnder(coseHex: string, pqCoseHex: string, pairs: readonly PreparedPair[], contentType: string): VerifyRead {
  const causes: string[] = [];
  for (let i = 0; i < pairs.length; i += 1) {
    const pair = pairs[i]!;
    const evidence = { hybrid: 1, receipt: { coseHex }, pqCoseHex };
    const result = verifyHybridEnvelope(evidence, pair.policy, "receipt", contentType, () => null);
    if (result.ok) return { ok: true, pair };
    if (result.code === "pq-unsupported-runtime") return { ok: false, runtime: true, detail: `this runtime does not verify ML-DSA-87 (${result.detail})` };
    causes.push(`pair ${i}: ${result.code} (${result.detail})`);
  }
  return { ok: false, runtime: false, detail: causes.join("; ") };
}

function labelText(label: CborVal): string {
  return typeof label === "number" ? String(label) : typeof label === "string" ? `text ${JSON.stringify(label.slice(0, 32))}` : "a non-integer label";
}

/** A verified payload: deterministic CBOR, a map with exactly these integer labels. */
export function readPayload(payload: Uint8Array, labels: readonly number[], name: string): { ok: true; map: CborMap } | Fault {
  let value: CborVal;
  try {
    value = decodeCbor(payload);
  } catch (err) {
    return { ok: false, detail: `the ${name} payload is not deterministic CBOR (${namedDecodeRefusal(err) ?? "unreadable"})` };
  }
  if (!isCborMap(value)) return { ok: false, detail: `the ${name} payload is not a map` };
  for (const [key] of value.$map) {
    if (typeof key !== "number" || !labels.includes(key)) {
      return { ok: false, detail: `the ${name} payload has label ${labelText(key)}, outside its ${labels.length} labels` };
    }
  }
  // The reader refuses a repeated key, so every label once means this count.
  if (value.$map.length !== labels.length) {
    return { ok: false, detail: `the ${name} payload has ${value.$map.length} of its ${labels.length} labels` };
  }
  return { ok: true, map: value };
}

export function isUint(value: CborVal | undefined): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function isBytes(value: CborVal | undefined, length: number): value is Uint8Array {
  return value instanceof Uint8Array && value.length === length;
}

export type SignRead = { ok: true; record: HybridRecord } | { ok: false; runtime: boolean; detail: string };

/** Sign a payload as a hybrid pair: the classic half, then the ML-DSA-87 half over its octets. */
export function signHybrid(payload: Uint8Array, signer: unknown, pqSigner: unknown, contentType: string): SignRead {
  try {
    const cose = signCoseSign1(payload, signer as Signer, contentType);
    const pq = signPqCoseSign1(cose, pqSigner as PqSigner, contentType);
    return { ok: true, record: { hybrid: 1, receipt: { coseHex: toHex(cose) }, pqCoseHex: toHex(pq) } };
  } catch (err) {
    const name = err instanceof Error ? err.message : "the signer failed";
    return { ok: false, runtime: name === "pq-unsupported-runtime", detail: `the signer could not sign (${name.slice(0, 80)})` };
  }
}
