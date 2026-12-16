import { createPublicKey, type KeyObject } from "node:crypto";
import { ownMembers } from "./plain-members.ts";
import { ensureVerifyProbe, notePinImport } from "./pq-probe.ts";
import { SLH_DSA_KINDS, kidFromDer, parsePublicSpki, parseSlhDsaSpki, type SlhDsaKind, type SpkiKind } from "./pq-spki.ts";
import { slhRefusal } from "./slh-details.ts";
import { ensureSlhVerifyProbe } from "./slh-probe.ts";

export const HYBRID_PAIR_MAX = 32;

export type HybridPin = {
  readonly ed25519Spki: string;
  readonly mlDsa87Spki: string;
};

/** One SLH-DSA-SHA2-256s or SLH-DSA-SHAKE-256s checkpoint key, as PEM or canonical padded base64 SPKI. */
export type HybridSlhPin = {
  readonly slhDsaSpki: string;
};

export type HybridPolicyConfig = {
  readonly mode: "hybrid";
  readonly issuerId: string;
  readonly receiptPairs: readonly HybridPin[];
  readonly checkpointPairs: readonly HybridPin[];
  /**
   * The keys of an optional third, SLH-DSA, signature on checkpoints, a role
   * of its own: an SLH-DSA key never verifies a pair half, and a pair key
   * never verifies an SLH-DSA signature. With `required`, a checkpoint
   * without a valid SLH-DSA signature is refused. A configuration without
   * this member reads and decides exactly as one before it existed.
   */
  readonly checkpointSlh?: {
    readonly pins: readonly HybridSlhPin[];
    readonly required?: true;
  };
};

export type HybridRefusal = {
  ok: false;
  code: "hybrid-policy-invalid" | "hybrid-pin-invalid" | "pq-unsupported-runtime";
  detail: string;
};

export type HybridRole = "receipt" | "checkpoint";

type DerPair = {
  edDer: Buffer;
  pqDer: Buffer;
  edKid: Buffer;
  pqKid: Buffer;
};

type Prepared = DerPair & {
  edKey: KeyObject;
  pqKey: KeyObject;
};

type SlhDer = {
  der: Buffer;
  kid: Buffer;
  kind: SlhDsaKind;
};

/** A pinned SLH-DSA checkpoint key and the parameter set its SPKI names. */
export type PinnedSlhKey = {
  readonly kind: SlhDsaKind;
  readonly key: KeyObject;
};

/** The SLH-DSA checkpoint role: whether the signature is required, and the keys by kid. */
type SlhRole = {
  readonly required: boolean;
  readonly keys: ReadonlyMap<string, PinnedSlhKey>;
};

function kidId(edKid: Uint8Array, pqKid: Uint8Array): string {
  return `${Buffer.from(edKid).toString("hex")}:${Buffer.from(pqKid).toString("hex")}`;
}

/**
 * Distinct DER keys that share a kid within one algorithm. Identical DER
 * bytes may repeat across rotation pairs. The seam takes caller-supplied
 * kids so a test can show the collision without an 8-byte SHA-256 preimage.
 * A second list is the other role: the policy checks each role, then both.
 */
export function ambiguousRoleKid(pairs: readonly DerPair[], across?: readonly DerPair[]): boolean {
  const ed = new Map<string, Buffer>();
  const pq = new Map<string, Buffer>();
  const all = across === undefined ? pairs : [...pairs, ...across];
  for (const pair of all) {
    const edHex = Buffer.from(pair.edKid).toString("hex");
    const pqHex = Buffer.from(pair.pqKid).toString("hex");
    const prevEd = ed.get(edHex);
    if (prevEd !== undefined && !prevEd.equals(pair.edDer)) {
      return true;
    }
    ed.set(edHex, Buffer.from(pair.edDer));
    const prevPq = pq.get(pqHex);
    if (prevPq !== undefined && !prevPq.equals(pair.pqDer)) {
      return true;
    }
    pq.set(pqHex, Buffer.from(pair.pqDer));
  }
  return false;
}

/**
 * Distinct SLH-DSA DER keys that share a kid. The same DER may repeat. The
 * seam takes caller-supplied kids, as `ambiguousRoleKid` does.
 */
export function ambiguousSlhKid(pins: readonly { der: Buffer; kid: Buffer }[]): boolean {
  const seen = new Map<string, Buffer>();
  for (const pin of pins) {
    const kidHex = Buffer.from(pin.kid).toString("hex");
    const prev = seen.get(kidHex);
    if (prev !== undefined && !prev.equals(pin.der)) {
      return true;
    }
    seen.set(kidHex, Buffer.from(pin.der));
  }
  return false;
}

const PINNED = new WeakMap<
  HybridPolicy,
  { receipt: Map<string, Prepared>; checkpoint: Map<string, Prepared>; slh: SlhRole | undefined }
>();

/** Only `createHybridPolicy` holds this. A call beside that function cannot pass it. */
const POLICY_BRAND = Symbol("cedulon.hybrid-policy");

export class HybridPolicy {
  readonly mode = "hybrid" as const;
  readonly issuerId: string;
  readonly #receipt: Map<string, Prepared>;
  readonly #checkpoint: Map<string, Prepared>;

  private constructor(
    brand: symbol,
    issuerId: string,
    receipt: Map<string, Prepared>,
    checkpoint: Map<string, Prepared>,
    slh?: SlhRole,
  ) {
    if (brand !== POLICY_BRAND) throw new Error("hybrid-policy-invalid");
    this.issuerId = issuerId;
    this.#receipt = receipt;
    this.#checkpoint = checkpoint;
    PINNED.set(this, { receipt, checkpoint, slh });
  }

  find(role: HybridRole, edKid: Uint8Array, pqKid: Uint8Array): { edKey: KeyObject; pqKey: KeyObject } | undefined {
    return pinnedPair(this, role, edKid, pqKid);
  }

  /**
   * The Ed25519 keys of the pinned pairs, each once, as SPKI PEM. Without a
   * role: every pinned pair, receipt pairs first; a hybrid audit pins the
   * classic audit to exactly these keys. With a role: that role's pairs only;
   * a record verifier reads the `receipt` role. A name that is not a role
   * gives no key.
   */
  classicIssuerKeys(role?: HybridRole): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    const indexes =
      role === undefined
        ? [this.#receipt, this.#checkpoint]
        : role === "receipt"
          ? [this.#receipt]
          : role === "checkpoint"
            ? [this.#checkpoint]
            : [];
    for (const index of indexes) {
      for (const prepared of index.values()) {
        const pem = prepared.edKey.export({ type: "spki", format: "pem" }).toString();
        if (seen.has(pem)) continue;
        seen.add(pem);
        out.push(pem);
      }
    }
    return out;
  }
}

/**
 * True when `createHybridPolicy` built this object. `private constructor` is
 * erased in JavaScript, so the brand above is what keeps a hand-built
 * instance out of `PINNED`. A call without that brand throws
 * `hybrid-policy-invalid` and does not pin.
 */
export function isPinnedPolicy(policy: HybridPolicy): boolean {
  return PINNED.has(policy);
}

/**
 * The pair registered in the constructor. Verifiers use this, not `find`,
 * so replacing `find` on the object does not change the pin.
 */
export function pinnedPair(
  policy: HybridPolicy,
  role: HybridRole,
  edKid: Uint8Array,
  pqKid: Uint8Array,
): { edKey: KeyObject; pqKey: KeyObject } | undefined {
  const pinned = PINNED.get(policy);
  if (pinned === undefined) return undefined;
  const index = role === "receipt" ? pinned.receipt : pinned.checkpoint;
  const found = index.get(kidId(edKid, pqKid));
  if (found === undefined) return undefined;
  return { edKey: found.edKey, pqKey: found.pqKey };
}

/**
 * The SLH-DSA checkpoint role registered in the constructor: undefined when
 * the configuration had no `checkpointSlh` or the policy is not pinned. The
 * policy object itself does not expose it.
 */
export function pinnedSlhRole(
  policy: HybridPolicy,
): { readonly required: boolean; key(kid: Uint8Array): PinnedSlhKey | undefined } | undefined {
  const slh = PINNED.get(policy)?.slh;
  if (slh === undefined) return undefined;
  return {
    required: slh.required,
    key(kid: Uint8Array): PinnedSlhKey | undefined {
      return slh.keys.get(Buffer.from(kid).toString("hex"));
    },
  };
}

/**
 * True when `policy` is a policy `createHybridPolicy` built from a
 * configuration with `checkpointSlh`, required or not. False for a policy
 * built without it, and for any value `createHybridPolicy` did not return:
 * another object, a copy, a Proxy over a policy, or a primitive. The answer
 * comes from what the constructor registered. No member of the value is
 * read, and no Proxy trap or getter runs.
 */
export function policyHasCheckpointSlh(policy: unknown): boolean {
  if (policy === null || typeof policy !== "object") return false;
  return PINNED.get(policy as HybridPolicy)?.slh !== undefined;
}

/**
 * True when `policy` is a policy `createHybridPolicy` built from a
 * configuration whose `checkpointSlh` has `required: true`. Read as
 * `policyHasCheckpointSlh` is: from what the constructor registered.
 */
export function policyRequiresCheckpointSlh(policy: unknown): boolean {
  if (policy === null || typeof policy !== "object") return false;
  return PINNED.get(policy as HybridPolicy)?.slh?.required === true;
}

export type HybridPolicyResult = { ok: true; policy: HybridPolicy } | HybridRefusal;

function refuse(code: HybridRefusal["code"], detail: string): HybridRefusal {
  return { ok: false, code, detail };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function wellFormed(value: string): boolean {
  return (value as unknown as { isWellFormed(): boolean }).isWellFormed();
}

/**
 * 1 to 256 UTF-16 code units, no unit below U+0020 and no U+007F, and no
 * lone surrogate: a surrogate is accepted only as half of a well-formed pair.
 */
function issuerOk(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 1 || value.length > 256 || !wellFormed(value)) {
    return false;
  }
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return false;
    }
  }
  return true;
}

/**
 * Snapshot the caller's pins, index them, and run the verification probe
 * only after every pin is a canonical SPKI. A bad pin on a runtime without
 * ML-DSA is `hybrid-pin-invalid`, not `pq-unsupported-runtime`.
 */
export function createHybridPolicy(config: HybridPolicyConfig): HybridPolicyResult {
  if (!isRecord(config)) {
    return refuse("hybrid-policy-invalid", "config-type");
  }
  if (!Object.hasOwn(config, "mode") || config.mode !== "hybrid") {
    return refuse("hybrid-policy-invalid", "mode");
  }
  // Read once: the value checked here is the value the policy keeps.
  const issuerId: unknown = Object.hasOwn(config, "issuerId") ? config.issuerId : undefined;
  if (!issuerOk(issuerId)) {
    return refuse("hybrid-policy-invalid", "issuer-id");
  }
  const allowed = new Set(["mode", "issuerId", "receiptPairs", "checkpointPairs", "checkpointSlh"]);
  const configKeys = Object.keys(config);
  for (const key of configKeys) {
    if (!allowed.has(key)) {
      return refuse("hybrid-policy-invalid", "config-shape");
    }
  }
  if (!Object.hasOwn(config, "receiptPairs") || !Object.hasOwn(config, "checkpointPairs")) {
    return refuse("hybrid-pin-invalid", "pair-missing");
  }
  const receipt = readRole(config.receiptPairs);
  if (!receipt.ok) {
    return receipt;
  }
  const checkpoint = readRole(config.checkpointPairs);
  if (!checkpoint.ok) {
    return checkpoint;
  }
  if (ambiguousRoleKid(receipt.pairs, checkpoint.pairs)) {
    return refuse("hybrid-pin-invalid", "kid-ambiguous");
  }
  // `checkpointSlh` is presented only as an own enumerable member, which the
  // key list above already holds. Without it nothing below reads, probes or
  // imports anything that a configuration before it did not.
  const slh = configKeys.includes("checkpointSlh") ? readSlhRole(config) : undefined;
  if (slh !== undefined && !slh.ok) {
    return slh;
  }
  if (!ensureVerifyProbe()) {
    return refuse("pq-unsupported-runtime", "runtime");
  }
  if (slh !== undefined) {
    for (const kind of SLH_DSA_KINDS) {
      if (slh.pins.some((pin) => pin.kind === kind) && !ensureSlhVerifyProbe(kind)) {
        return slhRefusal("slh-runtime");
      }
    }
  }
  const keys = new Map<string, KeyObject>();
  const receiptKeys = importRole(receipt.pairs, keys);
  if (!receiptKeys.ok) {
    return receiptKeys;
  }
  const checkpointKeys = importRole(checkpoint.pairs, keys);
  if (!checkpointKeys.ok) {
    return checkpointKeys;
  }
  let slhRole: SlhRole | undefined;
  if (slh !== undefined) {
    const slhKeys = importSlh(slh.pins, keys);
    if (!slhKeys.ok) {
      return slhKeys;
    }
    slhRole = { required: slh.required, keys: slhKeys.keys };
  }
  const Policy = HybridPolicy as unknown as new (
    brand: symbol,
    issuerId: string,
    receipt: Map<string, Prepared>,
    checkpoint: Map<string, Prepared>,
    slh?: SlhRole,
  ) => HybridPolicy;
  return {
    ok: true,
    policy: new Policy(POLICY_BRAND, issuerId.slice(), receiptKeys.pairs, checkpointKeys.pairs, slhRole),
  };
}

/**
 * `checkpointSlh`, read once from its own descriptor on the configuration:
 * a plain object with own data members `pins` and, optionally, `required`.
 * Then the pins: the count before any entry is read, each entry exactly one
 * own `slhDsaSpki`, each value the canonical SPKI of one SLH-DSA parameter
 * set, and no kid shared by two different keys.
 */
function readSlhRole(config: Record<string, unknown>): { ok: true; required: boolean; pins: SlhDer[] } | HybridRefusal {
  let desc: PropertyDescriptor | undefined;
  try {
    desc = Reflect.getOwnPropertyDescriptor(config, "checkpointSlh");
  } catch {
    return slhRefusal("slh-config");
  }
  if (desc === undefined || !Object.hasOwn(desc, "value")) {
    return slhRefusal("slh-config");
  }
  const members = ownMembers(desc.value, ["pins", "required"], true);
  if (members === null || !members.has("pins")) {
    return slhRefusal("slh-config");
  }
  if (members.has("required") && members.get("required") !== true) {
    return slhRefusal("slh-required");
  }
  const pins = readSlhPins(members.get("pins"));
  if (!pins.ok) {
    return pins;
  }
  return { ok: true, required: members.has("required"), pins: pins.pins };
}

function readSlhPins(value: unknown): { ok: true; pins: SlhDer[] } | HybridRefusal {
  let length: unknown;
  try {
    if (!Array.isArray(value)) {
      return slhRefusal("slh-config");
    }
    length = value.length;
  } catch {
    return slhRefusal("slh-config");
  }
  if (typeof length !== "number" || !Number.isInteger(length) || length < 1 || length > HYBRID_PAIR_MAX) {
    return slhRefusal("slh-pin-count");
  }
  const pins: SlhDer[] = [];
  for (let i = 0; i < length; i += 1) {
    let entry: PropertyDescriptor | undefined;
    try {
      entry = Reflect.getOwnPropertyDescriptor(value as unknown[], String(i));
    } catch {
      return slhRefusal("slh-pin-members");
    }
    if (entry === undefined || !Object.hasOwn(entry, "value")) {
      return slhRefusal("slh-pin-members");
    }
    const members = ownMembers(entry.value, ["slhDsaSpki"], false);
    if (members === null || !members.has("slhDsaSpki")) {
      return slhRefusal("slh-pin-members");
    }
    const spki = members.get("slhDsaSpki");
    if (typeof spki !== "string") {
      return slhRefusal("slh-spki");
    }
    const parsed = parseSlhDsaSpki(spki);
    if (!parsed.ok) {
      return slhRefusal("slh-spki");
    }
    pins.push({ der: parsed.der, kid: kidFromDer(parsed.der), kind: parsed.kind });
  }
  if (ambiguousSlhKid(pins)) {
    return slhRefusal("slh-kid-ambiguous");
  }
  return { ok: true, pins };
}

function importSlh(
  pins: readonly SlhDer[],
  cache: Map<string, KeyObject>,
): { ok: true; keys: Map<string, PinnedSlhKey> } | HybridRefusal {
  const index = new Map<string, PinnedSlhKey>();
  for (const pin of pins) {
    const key = importOnce(cache, pin.der, pin.kind);
    if (key === null) {
      return slhRefusal("slh-spki-type");
    }
    index.set(pin.kid.toString("hex"), { kind: pin.kind, key });
  }
  return { ok: true, keys: index };
}

function readRole(value: unknown): { ok: true; pairs: DerPair[] } | HybridRefusal {
  if (!Array.isArray(value)) {
    return refuse("hybrid-pin-invalid", "pair-type");
  }
  if (value.length === 0) {
    return refuse("hybrid-pin-invalid", "pair-empty");
  }
  if (value.length > HYBRID_PAIR_MAX) {
    return refuse("hybrid-pin-invalid", "pair-count");
  }
  const pairs: DerPair[] = [];
  for (let i = 0; i < value.length; i += 1) {
    if (!Object.hasOwn(value, String(i))) {
      return refuse("hybrid-pin-invalid", "pair-entry");
    }
    const parsed = readPin(value[i]);
    if (!parsed.ok) {
      return parsed;
    }
    pairs.push(parsed.pair);
  }
  if (ambiguousRoleKid(pairs)) {
    return refuse("hybrid-pin-invalid", "kid-ambiguous");
  }
  return { ok: true, pairs };
}

function readPin(value: unknown): { ok: true; pair: DerPair } | HybridRefusal {
  if (!isRecord(value)) {
    return refuse("hybrid-pin-invalid", "pair-entry");
  }
  const keys = Object.keys(value);
  if (keys.length !== 2 || !Object.hasOwn(value, "ed25519Spki") || !Object.hasOwn(value, "mlDsa87Spki")) {
    return refuse("hybrid-pin-invalid", "pair-entry");
  }
  const ed = readSpki(value.ed25519Spki, "ed25519");
  if (!ed.ok) {
    return ed;
  }
  const pq = readSpki(value.mlDsa87Spki, "ml-dsa-87");
  if (!pq.ok) {
    return pq;
  }
  return {
    ok: true,
    pair: {
      edDer: ed.der,
      pqDer: pq.der,
      edKid: kidFromDer(ed.der),
      pqKid: kidFromDer(pq.der),
    },
  };
}

function readSpki(value: unknown, kind: SpkiKind): { ok: true; der: Buffer } | HybridRefusal {
  if (typeof value !== "string") {
    return refuse("hybrid-pin-invalid", "spki-encoding");
  }
  const parsed = parsePublicSpki(value, kind);
  if (!parsed.ok) {
    return refuse("hybrid-pin-invalid", parsed.detail);
  }
  return { ok: true, der: parsed.der };
}

function importRole(
  pairs: readonly DerPair[],
  keys: Map<string, KeyObject>,
): { ok: true; pairs: Map<string, Prepared> } | HybridRefusal {
  const index = new Map<string, Prepared>();
  for (const pair of pairs) {
    const edKey = importOnce(keys, pair.edDer, "ed25519");
    if (edKey === null) {
      return refuse("hybrid-pin-invalid", "spki-type");
    }
    const pqKey = importOnce(keys, pair.pqDer, "ml-dsa-87");
    if (pqKey === null) {
      return refuse("hybrid-pin-invalid", "spki-type");
    }
    index.set(kidId(pair.edKid, pair.pqKid), { ...pair, edKey, pqKey });
  }
  return { ok: true, pairs: index };
}

function importOnce(cache: Map<string, KeyObject>, der: Buffer, expect: string): KeyObject | null {
  const id = der.toString("hex");
  const cached = cache.get(id);
  if (cached !== undefined) {
    return cached;
  }
  notePinImport();
  try {
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    if ((key.asymmetricKeyType as string | undefined) !== expect) {
      return null;
    }
    cache.set(id, key);
    return key;
  } catch {
    return null;
  }
}
