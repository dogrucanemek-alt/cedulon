/**
 * The shared `interop/pq/v2` base: the file format, the argument table that
 * turns a file's references into the verifier's arguments, the three
 * `expected` forms, and the reproducibility table. The `expected` script
 * (`tools/pq-interop/v2-expected.ts`) and the differential test both call
 * this module, so a verify function sees the same arguments in both.
 *
 * A vector file is one JSON object with four members: `record` (its
 * directory), `verify` (the reference function), `input` (`evidence`, the
 * presented objects, and `caller`, what the caller of that function
 * supplies) and `expected`. A file that breaks the format or the table fails
 * with a `VectorFileError`; it is never a verdict.
 */
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  cborMap,
  createHybridPolicy,
  decodeCbor,
  encodeCbor,
  isCborMap,
  mapGet,
  verifyHybridEnvelopeWithPair,
  type CborVal,
  type HybridPin,
  type HybridPolicy,
  type HybridPolicyConfig,
} from "@cedulon/cose";
import { CTY_SEALED_DISCLOSURE, openEncrypt0, openSealedDisclosure } from "@cedulon/disclosure-hpke";
import { verifyDisputeHybrid } from "@cedulon/audit";
import { verifyHybridCheckpoint, verifyHybridInclusionEnvelope } from "@cedulon/checkpoint";
import { verifyHybridDecisionRecord } from "@cedulon/core";
import { verifyHybridEffectExtract } from "@cedulon/effect-extract";
import { verifyHybridManifest } from "@cedulon/manifest";
import {
  verifyDisclosureRecord,
  verifyDisclosureRecordWithPair,
  verifyErasureRecord,
  verifyHybridCounterSignature,
  verifyHybridDisputeOpening,
  verifyHybridHolderPresentation,
  verifyHybridRecipientRetention,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeRoots,
  type HybridDisputeOpening,
  type HybridDisputeRoots,
  type HybridRecipientRetention,
} from "@cedulon/receipts";
import { verifyHybridRailExtract } from "@cedulon/x402-adapter";
import { readPresentedJson } from "../packages/cose/src/presented-json.ts";

const here = dirname(fileURLToPath(import.meta.url));

export const PQ_V2 = join(here, "..", "interop", "pq", "v2");
export const V2_PINS = join(PQ_V2, "pins");

/** Every v2 signer, in the order of `v2/PROVENANCE.md`. */
export const V2_SIGNERS = Object.freeze([
  "issuer",
  "payee",
  "arbiter",
  "recipient",
  "rail",
  "effect",
  "manifest",
  "decider",
  "witness",
  "holder",
  "other",
] as const);
export type V2Signer = (typeof V2_SIGNERS)[number];

export const V2_KEM_RECIPIENT_SEED = "cedulon-pq-v2 kem recipient seed";
export const V2_KEM_EPHEMERAL_SEED = "cedulon-pq-v2 kem ephemeral seed";

export function signerSeedLabel(signer: V2Signer, alg: "ed25519" | "ml-dsa-87"): string {
  return `cedulon-pq-v2 ${signer} ${alg} seed`;
}

/** Every seed label of "`v2` layout and generation": two per signer and the two KEM seeds. */
export const V2_SEED_LABELS: readonly string[] = Object.freeze([
  ...V2_SIGNERS.flatMap((s) => [signerSeedLabel(s, "ed25519"), signerSeedLabel(s, "ml-dsa-87")]),
  V2_KEM_RECIPIENT_SEED,
  V2_KEM_EPHEMERAL_SEED,
]);

/** SHA-256 of the label's UTF-8 octets: a seed reference's value. */
export function seedOf(label: string): Uint8Array {
  return new Uint8Array(createHash("sha256").update(label, "utf8").digest());
}

export type SlhSet = "slh-dsa-sha2-256s" | "slh-dsa-shake-256s";
export type SlhSeedPart = "sk.seed" | "sk.prf" | "pk.seed";

/** The three SLH-DSA seed parts, in the order of the 96-octet key generation seed. */
export const SLH_SEED_PARTS: readonly SlhSeedPart[] = Object.freeze(["sk.seed", "sk.prf", "pk.seed"]);

export function slhSeedLabel(signer: V2Signer, set: SlhSet, part: SlhSeedPart): string {
  return `cedulon-pq-v2 ${signer} ${set} ${part}`;
}

/**
 * An SLH-DSA key of the `checkpoint-slh` files: its pin name, signer,
 * parameter set and COSE `alg`. `pkRoot` is PK.root, the public root that key
 * generation computes from the seeds (`openssl genpkey -pkeyopt hexseed:`);
 * Node cannot compute it, so it is held here. It is public: the last 32
 * octets of the SPKI. `spkiSha256` is the SHA-256 of the SPKI DER, which
 * checks the derivation.
 */
export type V2SlhKey = {
  readonly name: string;
  readonly signer: V2Signer;
  readonly set: SlhSet;
  readonly alg: -65537 | -65538;
  readonly pkRoot: string;
  readonly spkiSha256: string;
};

export const V2_SLH_KEYS: readonly V2SlhKey[] = Object.freeze([
  Object.freeze({
    name: "issuer-slh-sha2",
    signer: "issuer",
    set: "slh-dsa-sha2-256s",
    alg: -65537,
    pkRoot: "2748b891814fafd7d4541fe8f0cc40df88773cf3c6b494ae38ab3a04ae4654fb",
    spkiSha256: "e994472c37ded329b44b7b3d92dfbfbaaf61d2bb81ad208d8772a22f4fd34c20",
  }),
  Object.freeze({
    name: "issuer-slh-shake",
    signer: "issuer",
    set: "slh-dsa-shake-256s",
    alg: -65538,
    pkRoot: "8d8e69c0350fb08df9ba4166a24b6e0822d69b50b7f18d6d7258d553ba0bd48e",
    spkiSha256: "bed9117cd9e2ee3a2ac2aa33469760b04cc031691820829fa74d7662cff1c490",
  }),
  Object.freeze({
    name: "other-slh-sha2",
    signer: "other",
    set: "slh-dsa-sha2-256s",
    alg: -65537,
    pkRoot: "211f6d0f0566d2152c4bc4bf16ca2dab1f1363ba0801c60b54c148ed3d96b1b5",
    spkiSha256: "2505be3bf1424257ab2bab0e82f98a4333f95099c042fbb666fbc32ab8a9f898",
  }),
] as const);

/** The SLH-DSA pin names, `pins/<name>.json`. */
export const V2_SLH_PINS: readonly string[] = Object.freeze(V2_SLH_KEYS.map((k) => k.name));

/** Why a file is not a usable vector. The test fails with it; it is never a verdict. */
export type VectorFault =
  | "json"
  | "member-missing"
  | "member-unknown"
  | "member-type"
  | "record-unknown"
  | "record-directory"
  | "verify-mismatch"
  | "caller-missing"
  | "caller-unknown"
  | "evidence-unknown"
  | "reference"
  | "pin-file"
  | "policy-refused"
  | "verifier-pending"
  | "reference-refused"
  | "reference-not-json"
  | "expected-mismatch";

export class VectorFileError extends Error {
  readonly file: string;
  readonly fault: VectorFault;
  /** The member the fault is about, as a dotted path (`input.caller.roots.payee`), or "" for the file. */
  readonly at: string;

  constructor(file: string, fault: VectorFault, at: string, detail: string) {
    super(`${file}: ${fault}${at === "" ? "" : ` at ${at}`}: ${detail}`);
    this.name = "VectorFileError";
    this.file = file;
    this.fault = fault;
    this.at = at;
  }
}

type Obj = Record<string, unknown>;

function isObject(v: unknown): v is Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** A null-prototype object with own data members: nothing inherited answers a read. */
function own<T extends object>(entries: Array<[string, unknown]>): T {
  const out = Object.create(null) as Obj;
  for (const [k, v] of entries) {
    Object.defineProperty(out, k, { value: v, enumerable: true, writable: false, configurable: false });
  }
  return Object.freeze(out) as T;
}

// ---------------------------------------------------------------------------
// The argument table.

/**
 * How a `caller` member becomes an argument. `policy`: `{ issuerId, pins }`,
 * built by `createHybridPolicy`; with `slh`, the reference may also name
 * `slhPins` (SLH-DSA pin names, the `checkpointSlh` pins) and `slhRequired`. `roots`: signer names, their Ed25519 PEMs.
 * `kemPins`: signer names, their `HybridPin`s. `seed`: a label, its SHA-256.
 * `value`: passed as parsed. `members`: an object whose own members are named.
 */
export type CallerField =
  | { readonly kind: "policy"; readonly optional?: true; readonly slh?: true }
  | { readonly kind: "roots" | "kemPins" | "seed" | "value"; readonly optional?: true }
  | { readonly kind: "members"; readonly optional?: true; readonly members: CallerSpec };
export type CallerSpec = Readonly<Record<string, CallerField>>;

export type ExpectedForm = "single" | "report" | "sealed";

/** The converted `caller`: policies built, roots and pins resolved, seeds hashed. */
export type Built = Readonly<Record<string, unknown>>;
export type Evidence = Readonly<Record<string, unknown>>;

export type ArgumentRow = {
  readonly record: string;
  readonly verify: string;
  readonly form: ExpectedForm;
  /** The `evidence` members the function reads. An absent one is passed as `undefined`. */
  readonly evidence: readonly string[];
  readonly caller: CallerSpec;
  /**
   * The call, with the arguments in the order of the design note's table; or
   * "pending" until the part that adds the verifier binds it. A file of a
   * pending record fails.
   */
  readonly call: ((e: Evidence, c: Built) => unknown) | "pending";
};

const policy = { kind: "policy" } as const;
const roots = { kind: "roots" } as const;
const value = { kind: "value" } as const;
const optionalPolicy = { kind: "policy", optional: true } as const;
const slhPolicy = { kind: "policy", slh: true } as const;
const disputeRoots = { kind: "members", members: { issuer: roots, payee: roots, arbiter: roots } } as const;
const hybridRoots = { kind: "members", members: { issuer: policy, payee: optionalPolicy, arbiter: optionalPolicy } } as const;

function rootsOf(c: Built): DisputeRoots {
  const r = c.roots as Built;
  return { issuerRootPem: r.issuer as string[], payeeRootPem: r.payee as string[], arbiterPem: r.arbiter as string[] };
}

/**
 * The hybrid roots of a dispute opening: `issuer`, and `payee` and `arbiter`
 * only when the file names them.
 */
function hybridRootsOf(c: Built): HybridDisputeRoots {
  const r = c.roots as Built;
  const out: Record<string, unknown> = {};
  for (const name of ["issuer", "payee", "arbiter"]) {
    if (Object.hasOwn(r, name)) Object.defineProperty(out, name, { value: r[name], enumerable: true, writable: true, configurable: true });
  }
  return out as HybridDisputeRoots;
}

/**
 * The input and the trust of a dispute chain: `retention` only when the file
 * has it, and `recipientPolicy` only when the file names it. The trust comes
 * from the caller only; nothing of it is read from the evidence.
 */
function disputeArguments(e: Evidence, c: Built): Parameters<typeof verifyDisputeHybrid> {
  const input = {
    opening: e.opening,
    disclosure: e.disclosure,
    ...(e.retention !== undefined ? { retention: e.retention } : {}),
    heldReceiptHashes: c.heldReceiptHashes,
  };
  const trust = {
    roots: hybridRootsOf(c),
    policy: c.policy,
    ...(Object.hasOwn(c, "recipientPolicy") ? { recipientPolicy: c.recipientPolicy } : {}),
  };
  return [input as Parameters<typeof verifyDisputeHybrid>[0], trust as Parameters<typeof verifyDisputeHybrid>[1]];
}

/** Per record type, the function and its arguments in order. All thirteen rows are bound. */
const ARGUMENT_ROWS: ArgumentRow[] = [
  {
    record: "erasure-record",
    verify: "verifyErasureRecord",
    form: "single",
    evidence: ["record"],
    caller: { issuerRoots: roots, policy },
    call: (e: Evidence, c: Built) => verifyErasureRecord(e.record, c.issuerRoots as string[], c.policy as HybridPolicy),
  },
  {
    record: "disclosure-record",
    verify: "verifyDisclosureRecord",
    form: "single",
    evidence: ["record", "opening"],
    caller: { policy, roots: disputeRoots, heldReceiptHashes: value },
    call: (e: Evidence, c: Built) =>
      verifyDisclosureRecord(
        e.record as DisclosureRecord,
        e.opening as DisputeOpening,
        c.policy as HybridPolicy,
        rootsOf(c),
        c.heldReceiptHashes as readonly string[],
      ),
  },
  {
    record: "dispute-opening",
    verify: "verifyHybridDisputeOpening",
    form: "single",
    evidence: ["opening"],
    caller: { roots: hybridRoots, heldReceiptHashes: value },
    call: (e: Evidence, c: Built) =>
      verifyHybridDisputeOpening(e.opening as HybridDisputeOpening, hybridRootsOf(c), c.heldReceiptHashes as readonly string[]),
  },
  {
    record: "recipient-retention",
    verify: "verifyHybridRecipientRetention",
    form: "single",
    evidence: ["statement", "disclosure"],
    caller: { recipientPolicy: policy },
    call: (e: Evidence, c: Built) =>
      verifyHybridRecipientRetention(e.statement as HybridRecipientRetention, e.disclosure as DisclosureRecord, c.recipientPolicy as HybridPolicy),
  },
  {
    record: "rail-extract",
    verify: "verifyHybridRailExtract",
    form: "single",
    evidence: ["extract"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridRailExtract(e.extract, c.policy as HybridPolicy),
  },
  {
    record: "effect-extract",
    verify: "verifyHybridEffectExtract",
    form: "single",
    evidence: ["extract"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridEffectExtract(e.extract, c.policy as HybridPolicy),
  },
  {
    record: "manifest",
    verify: "verifyHybridManifest",
    form: "single",
    evidence: ["manifest"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridManifest(e.manifest, c.policy as HybridPolicy),
  },
  {
    record: "decision-record",
    verify: "verifyHybridDecisionRecord",
    form: "single",
    evidence: ["record"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridDecisionRecord(e.record, c.policy as HybridPolicy),
  },
  {
    record: "inclusion",
    verify: "verifyHybridInclusionEnvelope",
    form: "single",
    evidence: ["receipt"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridInclusionEnvelope(e.receipt, c.policy as HybridPolicy),
  },
  {
    record: "countersign",
    verify: "verifyHybridCounterSignature",
    form: "single",
    evidence: ["receipt"],
    caller: { policy },
    call: (e: Evidence, c: Built) => verifyHybridCounterSignature(e.receipt, c.policy as HybridPolicy),
  },
  {
    record: "blinded-holder",
    verify: "verifyHybridHolderPresentation",
    form: "single",
    evidence: ["presentation"],
    caller: { policy, aud: value },
    call: (e: Evidence, c: Built) => verifyHybridHolderPresentation(e.presentation, c.policy as HybridPolicy, c.aud as string),
  },
  {
    record: "dispute",
    verify: "verifyDisputeHybrid",
    form: "report",
    evidence: ["opening", "disclosure", "retention"],
    caller: { heldReceiptHashes: value, roots: hybridRoots, policy, recipientPolicy: optionalPolicy },
    call: (e: Evidence, c: Built) => verifyDisputeHybrid(...disputeArguments(e, c)),
  },
  {
    record: "sealed",
    verify: "openSealedDisclosure",
    form: "sealed",
    evidence: ["record", "opening", "sealed"],
    caller: {
      recordPolicy: policy,
      receiptPolicy: policy,
      kemStatementHash: value,
      recipientSeed: { kind: "seed" },
      roots: disputeRoots,
      heldReceiptHashes: value,
    },
    // Two stages; see sealedExpected.
    call: (e: Evidence, c: Built) => sealedExpected(e, c),
  },
  {
    record: "checkpoint-slh",
    verify: "verifyHybridCheckpoint",
    form: "single",
    evidence: ["checkpoint", "slh"],
    caller: { policy: slhPolicy },
    // An absent object is the two-argument call.
    call: (e: Evidence, c: Built) =>
      e.slh === undefined
        ? verifyHybridCheckpoint(e.checkpoint, c.policy as HybridPolicy)
        : verifyHybridCheckpoint(e.checkpoint, c.policy as HybridPolicy, e.slh),
  },
];
export const V2_ARGUMENTS: readonly ArgumentRow[] = Object.freeze(ARGUMENT_ROWS.map((row) => Object.freeze(row)));

export function argumentRow(record: string): ArgumentRow | undefined {
  const found = V2_ARGUMENTS.filter((row) => row.record === record);
  return found.length === 1 ? found[0] : undefined;
}

// ---------------------------------------------------------------------------
// The file format.

export const VECTOR_MEMBERS = Object.freeze(["record", "verify", "input", "expected"] as const);

export type VectorFile = {
  readonly name: string;
  readonly row: ArgumentRow;
  readonly record: string;
  readonly verify: string;
  readonly evidence: Evidence;
  readonly caller: Readonly<Obj>;
  readonly expected: unknown;
};

function exactMembers(name: string, at: string, v: unknown, names: readonly string[], missing: VectorFault, unknown: VectorFault, optional: ReadonlySet<string> = new Set()): Obj {
  if (!isObject(v)) throw new VectorFileError(name, "member-type", at, "not a JSON object");
  for (const key of Object.keys(v)) {
    if (!names.includes(key)) throw new VectorFileError(name, unknown, at === "" ? key : `${at}.${key}`, "a member the format does not name");
  }
  for (const key of names) {
    if (!Object.hasOwn(v, key) && !optional.has(key)) throw new VectorFileError(name, missing, at === "" ? key : `${at}.${key}`, "a member the format names is absent");
  }
  return v;
}

function checkCaller(name: string, at: string, v: unknown, spec: CallerSpec): void {
  const optional = new Set(Object.keys(spec).filter((k) => spec[k]!.optional === true));
  const obj = exactMembers(name, at, v, Object.keys(spec), "caller-missing", "caller-unknown", optional);
  for (const [key, field] of Object.entries(spec)) {
    if (field.kind === "members" && Object.hasOwn(obj, key)) checkCaller(name, `${at}.${key}`, obj[key], field.members);
  }
}

/**
 * Read one vector file. `name` is its path under `v2` with `/` separators;
 * when it has a directory, that directory must be the file's `record`.
 */
export function readVectorFile(bytes: Uint8Array, name: string): VectorFile {
  let parsed: unknown;
  try {
    parsed = readPresentedJson(bytes);
  } catch (err) {
    throw new VectorFileError(name, "json", "", err instanceof Error ? err.message : String(err));
  }
  const top = exactMembers(name, "", parsed, VECTOR_MEMBERS, "member-missing", "member-unknown");
  if (typeof top.record !== "string") throw new VectorFileError(name, "member-type", "record", "not a string");
  if (typeof top.verify !== "string") throw new VectorFileError(name, "member-type", "verify", "not a string");
  const row = argumentRow(top.record);
  if (row === undefined) throw new VectorFileError(name, "record-unknown", "record", `${JSON.stringify(top.record)} has no row in the argument table`);
  const slash = name.lastIndexOf("/");
  if (slash !== -1 && name.slice(0, slash) !== row.record) {
    throw new VectorFileError(name, "record-directory", "record", `the file is not in the directory ${row.record}`);
  }
  if (top.verify !== row.verify) throw new VectorFileError(name, "verify-mismatch", "verify", `the table names ${row.verify} for ${row.record}`);
  const input = exactMembers(name, "input", top.input, ["evidence", "caller"], "member-missing", "member-unknown");
  const evidence = input.evidence;
  if (!isObject(evidence)) throw new VectorFileError(name, "member-type", "input.evidence", "not a JSON object");
  for (const key of Object.keys(evidence)) {
    if (!row.evidence.includes(key)) throw new VectorFileError(name, "evidence-unknown", `input.evidence.${key}`, `the table does not name it for ${row.record}`);
  }
  checkCaller(name, "input.caller", input.caller, row.caller);
  return Object.freeze({
    name,
    row,
    record: row.record,
    verify: row.verify,
    evidence: evidence as Evidence,
    caller: input.caller as Obj,
    expected: top.expected,
  });
}

// ---------------------------------------------------------------------------
// From references to arguments.

export type PinFile = { readonly ed25519SpkiPem: string; readonly mlDsa87SpkiPem: string };

/** A pin becomes a `HybridPin` by renaming its members, never by passing the file object. */
export function hybridPinOf(pin: PinFile): HybridPin {
  return own<HybridPin>([
    ["ed25519Spki", pin.ed25519SpkiPem],
    ["mlDsa87Spki", pin.mlDsa87SpkiPem],
  ]);
}

/** `pins/<signer>.json`, read with `readPresentedJson`: two strings, no other member. */
export function readPinFile(pinsDir: string, signer: string, file = `pins/${signer}.json`): PinFile {
  if (!(V2_SIGNERS as readonly string[]).includes(signer)) throw new VectorFileError(file, "reference", "", `${JSON.stringify(signer)} is not a v2 signer`);
  let parsed: unknown;
  try {
    parsed = readPresentedJson(readFileSync(join(pinsDir, `${signer}.json`)));
  } catch (err) {
    throw new VectorFileError(file, "pin-file", "", err instanceof Error ? err.message : String(err));
  }
  const obj = exactMembers(file, "", parsed, ["ed25519SpkiPem", "mlDsa87SpkiPem"], "pin-file", "pin-file");
  if (typeof obj.ed25519SpkiPem !== "string" || typeof obj.mlDsa87SpkiPem !== "string") {
    throw new VectorFileError(file, "pin-file", "", "both members must be strings");
  }
  return own<PinFile>([
    ["ed25519SpkiPem", obj.ed25519SpkiPem],
    ["mlDsa87SpkiPem", obj.mlDsa87SpkiPem],
  ]);
}

/** An SLH-DSA pin file: the SPKI PEM and the AKP COSE_Key of the same key, as lowercase hex. */
export type SlhPinFile = { readonly slhDsaSpkiPem: string; readonly akpCoseKeyHex: string };

const SLH_SPKI_PREFIX: Readonly<Record<SlhSet, string>> = Object.freeze({
  "slh-dsa-sha2-256s": "3050300b0609608648016503040318034100",
  "slh-dsa-shake-256s": "3050300b060960864801650304031e034100",
});
const SLH_PKCS8_PREFIX: Readonly<Record<SlhSet, string>> = Object.freeze({
  "slh-dsa-sha2-256s": "308193020100300b0609608648016503040318048180",
  "slh-dsa-shake-256s": "308193020100300b060960864801650304031e048180",
});
const SLH_PUBLIC_LEN = 64;
const COSE_KEY_KTY = 1;
const COSE_KEY_ALG = 3;
const COSE_KTY_AKP = 7;
const COSE_KEY_AKP_PUB = -1;

function slhKeyOf(name: string, file: string): V2SlhKey {
  const found = V2_SLH_KEYS.filter((k) => k.name === name);
  if (found.length !== 1) throw new VectorFileError(file, "reference", "", `${JSON.stringify(name)} is not a v2 SLH-DSA pin`);
  return found[0]!;
}

/** The DER of a PEM block: its base64 lines, nothing else. */
function pemDer(pem: string): Buffer | null {
  const found = /^-----BEGIN PUBLIC KEY-----\n((?:[A-Za-z0-9+/=]{1,64}\n)+)-----END PUBLIC KEY-----\n$/.exec(pem);
  return found === null ? null : Buffer.from(found[1]!.replace(/\n/g, ""), "base64");
}

/** The 64-octet `pub` of an AKP COSE_Key with exactly kty 7, the key's `alg`, and `pub`; null for any other value. */
export function akpPublicKey(hex: string, alg: number): Uint8Array | null {
  if (!/^(?:[0-9a-f]{2})+$/.test(hex)) return null;
  let key: CborVal;
  try {
    key = decodeCbor(Buffer.from(hex, "hex"));
  } catch {
    return null;
  }
  if (!isCborMap(key) || key.$map.length !== 3) return null;
  if (mapGet(key, COSE_KEY_KTY) !== COSE_KTY_AKP || mapGet(key, COSE_KEY_ALG) !== alg) return null;
  const pub = mapGet(key, COSE_KEY_AKP_PUB);
  return pub instanceof Uint8Array && pub.length === SLH_PUBLIC_LEN ? pub : null;
}

/**
 * `pins/<name>.json` of an SLH-DSA key, read with `readPresentedJson`: the
 * two strings, no other member. The SPKI is the key's parameter set, and the
 * AKP `pub` equals the SPKI's last 64 octets.
 */
export function readSlhPinFile(pinsDir: string, name: string, file = `pins/${name}.json`): SlhPinFile {
  const key = slhKeyOf(name, file);
  let parsed: unknown;
  try {
    parsed = readPresentedJson(readFileSync(join(pinsDir, `${name}.json`)));
  } catch (err) {
    throw new VectorFileError(file, "pin-file", "", err instanceof Error ? err.message : String(err));
  }
  const obj = exactMembers(file, "", parsed, ["akpCoseKeyHex", "slhDsaSpkiPem"], "pin-file", "pin-file");
  if (typeof obj.slhDsaSpkiPem !== "string" || typeof obj.akpCoseKeyHex !== "string") {
    throw new VectorFileError(file, "pin-file", "", "both members must be strings");
  }
  const der = pemDer(obj.slhDsaSpkiPem);
  const prefix = Buffer.from(SLH_SPKI_PREFIX[key.set], "hex");
  if (der === null || der.length !== prefix.length + SLH_PUBLIC_LEN || !der.subarray(0, prefix.length).equals(prefix)) {
    throw new VectorFileError(file, "pin-file", "slhDsaSpkiPem", `not the SPKI of an ${key.set} key`);
  }
  const pub = akpPublicKey(obj.akpCoseKeyHex, key.alg);
  if (pub === null) throw new VectorFileError(file, "pin-file", "akpCoseKeyHex", `not an AKP COSE_Key with alg ${key.alg} and a 64-octet pub`);
  if (!der.subarray(prefix.length).equals(pub)) throw new VectorFileError(file, "pin-file", "akpCoseKeyHex", "the AKP pub is not the SPKI's last 64 octets");
  return own<SlhPinFile>([
    ["slhDsaSpkiPem", obj.slhDsaSpkiPem],
    ["akpCoseKeyHex", obj.akpCoseKeyHex],
  ]);
}

/** The function that builds a policy reference; `createHybridPolicy` unless a test records its input. */
export type CreatePolicy = typeof createHybridPolicy;

/** Resolves a file's references against one pins directory; each pin file is read once per file. */
class Resolver {
  readonly #file: string;
  readonly #pinsDir: string;
  readonly #createPolicy: CreatePolicy;
  readonly #pins = new Map<string, PinFile>();
  readonly #slhPins = new Map<string, SlhPinFile>();

  constructor(file: string, pinsDir: string, createPolicy: CreatePolicy) {
    this.#file = file;
    this.#pinsDir = pinsDir;
    this.#createPolicy = createPolicy;
  }

  #pin(signer: string, at: string): PinFile {
    if (typeof signer !== "string" || !(V2_SIGNERS as readonly string[]).includes(signer)) {
      throw new VectorFileError(this.#file, "reference", at, `${JSON.stringify(signer)} is not a v2 signer`);
    }
    let pin = this.#pins.get(signer);
    if (pin === undefined) {
      pin = readPinFile(this.#pinsDir, signer);
      this.#pins.set(signer, pin);
    }
    return pin;
  }

  #names(v: unknown, at: string, min: number): string[] {
    if (!Array.isArray(v) || v.length < min) {
      throw new VectorFileError(this.#file, "reference", at, `a list of ${min === 0 ? "zero" : "one"} or more signer names`);
    }
    return v.map((name, i) => {
      this.#pin(name as string, `${at}[${i}]`);
      return name as string;
    });
  }

  #slhNames(v: unknown, at: string): string[] {
    if (!Array.isArray(v) || v.length < 1) throw new VectorFileError(this.#file, "reference", at, "a list of one or more SLH-DSA pin names");
    return v.map((name, i) => {
      if (typeof name !== "string" || !V2_SLH_PINS.includes(name)) {
        throw new VectorFileError(this.#file, "reference", `${at}[${i}]`, `${JSON.stringify(name)} is not a v2 SLH-DSA pin`);
      }
      if (!this.#slhPins.has(name)) this.#slhPins.set(name, readSlhPinFile(this.#pinsDir, name));
      return name;
    });
  }

  /**
   * `p(x)`: `{ issuerId, pins }` to the policy `createHybridPolicy` builds.
   * Where the field allows it, `slhPins` becomes `checkpointSlh.pins`, each
   * pin's SPKI PEM as `slhDsaSpki`, and `slhRequired`, passed as parsed,
   * `checkpointSlh.required`. Without `slhPins` the configuration has no
   * `checkpointSlh`.
   */
  policy(v: unknown, at: string, slh = false): HybridPolicy {
    const members = slh ? ["issuerId", "pins", "slhPins", "slhRequired"] : ["issuerId", "pins"];
    const ref = exactMembers(this.#file, at, v, members, "reference", "reference", new Set(slh ? ["slhPins", "slhRequired"] : []));
    if (typeof ref.issuerId !== "string") throw new VectorFileError(this.#file, "reference", `${at}.issuerId`, "not a string");
    const names = this.#names(ref.pins, `${at}.pins`, 1);
    if (Object.hasOwn(ref, "slhRequired") && !Object.hasOwn(ref, "slhPins")) {
      throw new VectorFileError(this.#file, "reference", `${at}.slhRequired`, "slhRequired without slhPins");
    }
    const config: Record<string, unknown> = {
      mode: "hybrid",
      issuerId: ref.issuerId,
      receiptPairs: names.map((n) => hybridPinOf(this.#pin(n, at))),
      checkpointPairs: names.map((n) => hybridPinOf(this.#pin(n, at))),
    };
    if (Object.hasOwn(ref, "slhPins")) {
      const slhNames = this.#slhNames(ref.slhPins, `${at}.slhPins`);
      const slhConfig: Record<string, unknown> = { pins: slhNames.map((n) => ({ slhDsaSpki: this.#slhPins.get(n)!.slhDsaSpkiPem })) };
      if (Object.hasOwn(ref, "slhRequired")) slhConfig.required = ref.slhRequired;
      config.checkpointSlh = slhConfig;
    }
    const created = this.#createPolicy(config as HybridPolicyConfig);
    if (!created.ok) throw new VectorFileError(this.#file, "policy-refused", at, `${created.code} / ${created.detail}`);
    return created.policy;
  }

  /** `r(x)`: signer names to their Ed25519 SPKI PEMs, in the listed order. */
  roots(v: unknown, at: string): string[] {
    return this.#names(v, at, 0).map((n) => this.#pin(n, at).ed25519SpkiPem);
  }

  /** `k(x)`: signer names to `HybridPin`s, for a `kemPins` list. */
  kemPins(v: unknown, at: string): HybridPin[] {
    return this.#names(v, at, 1).map((n) => hybridPinOf(this.#pin(n, at)));
  }

  /** `s(x)`: a seed label to the 32 octets of its SHA-256. */
  seed(v: unknown, at: string): Uint8Array {
    if (typeof v !== "string" || !V2_SEED_LABELS.includes(v)) throw new VectorFileError(this.#file, "reference", at, "not a seed label of v2");
    return seedOf(v);
  }

  build(v: Obj, spec: CallerSpec, at: string): Built {
    const entries: Array<[string, unknown]> = [];
    for (const [key, field] of Object.entries(spec)) {
      if (!Object.hasOwn(v, key)) continue;
      const item = v[key];
      const path = `${at}.${key}`;
      switch (field.kind) {
        case "policy":
          entries.push([key, this.policy(item, path, field.slh === true)]);
          break;
        case "roots":
          entries.push([key, this.roots(item, path)]);
          break;
        case "kemPins":
          entries.push([key, this.kemPins(item, path)]);
          break;
        case "seed":
          entries.push([key, this.seed(item, path)]);
          break;
        case "value":
          entries.push([key, item]);
          break;
        case "members":
          entries.push([key, this.build(item as Obj, field.members, path)]);
          break;
      }
    }
    return own<Built>(entries);
  }
}

/** The file's `caller` with every reference turned into its argument. Each reference is built once. */
export function buildCaller(file: VectorFile, pinsDir: string = V2_PINS, createPolicy: CreatePolicy = createHybridPolicy): Built {
  return new Resolver(file.name, pinsDir, createPolicy).build(file.caller as Obj, file.row.caller, "input.caller");
}

/** The file's `evidence`, with every member the table names; an absent one is `undefined`. */
function evidenceOf(file: VectorFile): Evidence {
  return own<Evidence>(file.row.evidence.map((k) => [k, Object.hasOwn(file.evidence, k) ? file.evidence[k] : undefined]));
}

// ---------------------------------------------------------------------------
// The three `expected` forms.

/** The single-record form: `{ verdict, code? }`, and `detail` only when the function returns one. */
export function singleForm(result: unknown): unknown {
  if (!isObject(result) || typeof result.ok !== "boolean") throw new Error("the verify function did not return { ok }");
  if (result.ok) return { verdict: "accepted" };
  const out: Obj = { verdict: "refused", code: result.code };
  if (Object.hasOwn(result, "detail")) out.detail = result.detail;
  return out;
}

type ReportLike = { ok: boolean; guarantee: string; refused?: string; findings: readonly { code: string }[]; warnings: readonly { code: string }[] };

/** The report form: `ok`, `guarantee`, `refused` when the report has it, and the finding and warning codes in report order. */
export function reportForm(report: ReportLike): unknown {
  const out: Obj = { ok: report.ok, guarantee: report.guarantee };
  if (Object.hasOwn(report, "refused")) out.refused = report.refused;
  out.findings = report.findings.map((f) => f.code);
  out.warnings = report.warnings.map((w) => w.code);
  return out;
}

function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

function octets32(v: unknown): Uint8Array | null {
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v) ? new Uint8Array(Buffer.from(v, "hex")) : null;
}

class StageRefusal extends Error {}

/** The record facts `openSealedDisclosure` takes, all from the verification: nothing is read from `e.record` again. */
function recordFacts(v: Extract<ReturnType<typeof verifyDisclosureRecordWithPair>, { ok: true }>): Parameters<typeof openSealedDisclosure>[0]["record"] {
  const rows = v.claims.claims.map((row) => own<{ receiptHash: string; claims: readonly string[] }>([
    ["receiptHash", row.receiptHash],
    ["claims", Object.freeze([...row.claims])],
  ]));
  return own([
    ["recipient", v.claims.recipient],
    ["disclosureRecordHash", createHash("sha256").update(v.coseBytes).digest("hex")],
    ["receiptHashes", Object.freeze([...v.claims.receiptHashes])],
    ["claims", Object.freeze(rows)],
    ["pair", own([["edKey", v.pair.edKey], ["pqKey", v.pair.pqKey]])],
  ]);
}

/**
 * The record facts of a sealed file: `verifyDisclosureRecordWithPair` on
 * `e.record`, `e.opening`, the record policy (the object passed as
 * `recordPolicy`), the roots and the held hashes, then the facts from its
 * result. A refusal there is a StageRefusal.
 */
export function sealedRecordFacts(e: Evidence, c: Built): Parameters<typeof openSealedDisclosure>[0]["record"] {
  const v = verifyDisclosureRecordWithPair(
    e.record as DisclosureRecord,
    e.opening as DisputeOpening,
    c.recordPolicy as HybridPolicy,
    rootsOf(c),
    c.heldReceiptHashes as readonly string[],
  );
  if (!v.ok) throw new StageRefusal(`verifyDisclosureRecordWithPair: ${v.code}`);
  return recordFacts(v);
}

/**
 * The sealed form, in two stages, with exported 0.23.0 functions only.
 * 1. `openSealedDisclosure` on the table's arguments: `opened` and its
 *    `receipts`, or `refused` and its `code`.
 * 2. For an opened file, each `e.sealed[i]` on its own: its verified payload,
 *    taken as the first stage of `openSealedDisclosure` takes it, opened by
 *    `openEncrypt0` with the record's `receiptHashes[i]`.
 * A refusal while building the facts or in stage 2 is a StageRefusal: the
 * file is wrong, not refused.
 */
async function sealedExpected(e: Evidence, c: Built): Promise<unknown> {
  const recordPolicy = c.recordPolicy as HybridPolicy;
  const f = sealedRecordFacts(e, c);
  const opened = await openSealedDisclosure({
    record: f,
    recordPolicy,
    receiptPolicy: c.receiptPolicy as HybridPolicy,
    kemStatementHash: c.kemStatementHash as string,
    recipientPrivateKey: new Uint8Array(c.recipientSeed as Uint8Array),
    sealed: e.sealed as readonly unknown[],
  });
  if (!opened.ok) return { verdict: "refused", code: opened.code };
  const sealed = e.sealed as readonly unknown[];
  const kemStatementHash = octets32(c.kemStatementHash);
  const externalAad = octets32(f.disclosureRecordHash);
  if (kemStatementHash === null || externalAad === null) throw new StageRefusal("kemStatementHash or disclosureRecordHash is not 32 octets of hex");
  if (sealed.length !== f.receiptHashes.length) throw new StageRefusal(`${sealed.length} sealed objects for ${f.receiptHashes.length} listed receipts`);
  const plaintexts: Obj[] = [];
  for (let i = 0; i < sealed.length; i += 1) {
    const kept: { payload: Uint8Array | null } = { payload: null };
    const envelope = verifyHybridEnvelopeWithPair(sealed[i], recordPolicy, "receipt", CTY_SEALED_DISCLOSURE, (payload) => {
      kept.payload = new Uint8Array(payload);
      return null;
    });
    if (!envelope.ok || kept.payload === null) throw new StageRefusal(`sealed[${i}]: the envelope does not verify`);
    const receiptHash = f.receiptHashes[i]!;
    const plain = await openEncrypt0(kept.payload, {
      recipientPrivateKey: new Uint8Array(c.recipientSeed as Uint8Array),
      kid: f.recipient,
      kemStatementHash,
      receiptHash: octets32(receiptHash)!,
      externalAad,
    });
    if (!plain.ok) throw new StageRefusal(`sealed[${i}]: openEncrypt0 ${plain.code}`);
    plaintexts.push({ receiptHash, plaintextHex: hexOf(plain.plaintext) });
  }
  return { verdict: "opened", receipts: opened.receipts, plaintexts };
}

/** A deep plain-data copy, or a VectorFileError for anything JSON cannot state. */
function jsonData(file: string, v: unknown, at: string): unknown {
  if (v === null || typeof v === "string" || typeof v === "boolean") return v;
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (Array.isArray(v)) return v.map((item, i) => jsonData(file, item, `${at}[${i}]`));
  const proto = v !== null && typeof v === "object" ? Object.getPrototypeOf(v) : undefined;
  if (proto === Object.prototype || proto === null) {
    const out: Obj = {};
    for (const key of Object.keys(v as Obj)) {
      Object.defineProperty(out, key, { value: jsonData(file, (v as Obj)[key], `${at}.${key}`), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }
  throw new VectorFileError(file, "reference-not-json", at, `a ${typeof v} JSON cannot state`);
}

/** The `expected` the reference gives for the file, through the function `verify` names. */
export async function referenceExpected(file: VectorFile, pinsDir: string = V2_PINS): Promise<unknown> {
  const row = file.row;
  if (row.call === "pending") throw new VectorFileError(file.name, "verifier-pending", "verify", `${row.verify} is not bound yet`);
  const c = buildCaller(file, pinsDir);
  const e = evidenceOf(file);
  let result: unknown;
  try {
    result = await row.call(e, c);
  } catch (err) {
    if (err instanceof StageRefusal) throw new VectorFileError(file.name, "reference-refused", "input", err.message);
    throw err;
  }
  const expected = row.form === "single" ? singleForm(result) : row.form === "report" ? reportForm(result as ReportLike) : result;
  return jsonData(file.name, expected, "expected");
}

/** Sorted-key JSON: the comparison of two `expected` values. */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v === "string" || typeof v === "boolean" || typeof v === "number") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (isObject(v)) {
    const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",")}}`;
  }
  throw new Error(`not JSON data: ${typeof v}`);
}

/** Fails when the file's committed `expected` differs from the reference result. */
export async function checkExpected(file: VectorFile, pinsDir: string = V2_PINS): Promise<void> {
  const reference = canonicalJson(await referenceExpected(file, pinsDir));
  const committed = canonicalJson(file.expected);
  if (reference !== committed) {
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `committed ${committed}, reference ${reference}`);
  }
}

/** What a Go run returned: its exit status and its two streams. */
export type GoRun = { readonly status: number | null; readonly stdout: string; readonly stderr: string };

/**
 * Fails when the Go result differs from the file's `expected`. A single-record
 * file's stdout is one JSON object holding the `verdict` and, for a refusal,
 * the `code`; the exit status is 0 for `accepted` and 1 for `refused`. A
 * sealed file's stdout holds `verdict` and `plaintexts`, or `verdict` and
 * `code`; the exit status is 0 for `opened` and 1 for `refused`. Receipts are
 * not on that stdout. A dispute chain's stdout is the whole report form:
 * `ok`, `guarantee`, `refused` only when the report has it, and the finding
 * and warning codes in report order; the exit status is 0 when `ok` is true
 * and 1 when it is false, a report with findings and no refusal included.
 * The Go detail is on stderr and is not compared here:
 * the check table of the Go generator holds it (`checks` in `v2Records`,
 * tools/pq-interop/runner/v2.go), as the design note states.
 */
export function checkGoResult(file: VectorFile, ran: GoRun): void {
  const mismatch = (detail: string): never => {
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `Go ${detail}${ran.stderr === "" ? "" : ` (${ran.stderr.trim()})`}`);
  };
  if (file.row.form === "sealed") {
    checkSealedGo(file, ran, mismatch);
    return;
  }
  if (file.row.form === "report") {
    checkReportGo(file, ran, mismatch);
    return;
  }
  if (file.row.form !== "single") mismatch(`has no check for the ${file.row.form} form`);
  const want = file.expected;
  if (!isObject(want) || (want.verdict !== "accepted" && want.verdict !== "refused")) mismatch("result cannot be compared: the file's expected has no verdict");
  const wanted = want as Obj;
  const stated: Obj = wanted.verdict === "accepted" ? { verdict: "accepted" } : { verdict: "refused", code: wanted.code };
  let got: unknown;
  try {
    got = JSON.parse(ran.stdout);
  } catch {
    mismatch(`printed no verdict: ${JSON.stringify(ran.stdout)}`);
  }
  if (!isObject(got) || !Object.keys(got).every((key) => key === "verdict" || key === "code")) mismatch(`printed ${JSON.stringify(ran.stdout)}`);
  if (canonicalJson(got) !== canonicalJson(stated)) mismatch(`gave ${canonicalJson(got)}, the file states ${canonicalJson(stated)}`);
  const status = stated.verdict === "accepted" ? 0 : 1;
  if (ran.status !== status) mismatch(`exited ${ran.status} for ${stated.verdict as string}, not ${status}`);
}

/**
 * The `checkpoint-slh` files whose result depends on the SLH-DSA signature
 * itself (step S9 of the SLH-DSA checkpoint design note). The Go standard
 * library has no SLH-DSA, so the Go runner checks every other step of these
 * files and exits with status 3 instead of a verdict.
 */
export const GO_SLH_UNCHECKED_FILES: readonly string[] = Object.freeze([
  "checkpoint-slh/neg-signature-sha2.json",
  "checkpoint-slh/neg-signature-shake.json",
  "checkpoint-slh/positive-sha2.json",
  "checkpoint-slh/positive-shake.json",
]);

/** The Go exit status for structure checked, SLH-DSA signature not checked. */
export const GO_SLH_UNCHECKED_STATUS = 3;

/**
 * `checkGoResult` with the one status a v2 file may give besides its
 * verdict: status 3 with nothing on stdout, for a file of
 * `GO_SLH_UNCHECKED_FILES` only. Returns "slh-unchecked" for that run and
 * "checked" for a run `checkGoResult` accepted. Status 3 for any other file,
 * or with anything on stdout, fails. Whether status 3 is acceptable at all is
 * `requireSlhFailure`'s decision.
 */
export function checkGoVectorRun(file: VectorFile, ran: GoRun): "checked" | "slh-unchecked" {
  if (ran.status !== GO_SLH_UNCHECKED_STATUS) {
    checkGoResult(file, ran);
    return "checked";
  }
  const detail = ran.stderr === "" ? "" : ` (${ran.stderr.trim()})`;
  if (!GO_SLH_UNCHECKED_FILES.includes(file.name)) {
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `Go exited 3, SLH-DSA signature not checked, for a file whose result does not depend on it${detail}`);
  }
  if (ran.stdout !== "") {
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `Go exited 3 and printed ${JSON.stringify(ran.stdout)}${detail}`);
  }
  return "slh-unchecked";
}

/**
 * The failure of a Go run whose files in `unchecked` exited with status 3,
 * or null. With CEDULON_REQUIRE_SLH=1 in `env`, status 3 fails, as a missing
 * Go fails under CEDULON_REQUIRE_PQ=1; without it, status 3 is accepted.
 */
export function requireSlhFailure(unchecked: readonly string[], env: NodeJS.ProcessEnv): string | null {
  if (env.CEDULON_REQUIRE_SLH !== "1" || unchecked.length === 0) return null;
  return `Go exited 3, structure checked and SLH-DSA signature not checked, for ${unchecked.join(", ")}; CEDULON_REQUIRE_SLH=1 requires the SLH-DSA signature check`;
}

/**
 * `checkGoVectorRun` for a file the SLH-DSA module (`tools/pq-interop-slh`,
 * the runner with the SLH-DSA verification) also ran: `slh` is its run, null
 * where the module is not built. The standard-library run `ran` is checked
 * by `checkGoVectorRun`, so it may still exit 3 on the four files of
 * `GO_SLH_UNCHECKED_FILES` only. The module's run must give the file's
 * `expected` through `checkGoResult`, so status 3 fails for every file; where
 * the standard-library run gave a verdict, the module's run must equal it in
 * status, stdout, and stderr. Returns "slh-unchecked" only without the
 * module.
 */
export function checkGoSlhRun(file: VectorFile, ran: GoRun, slh: GoRun | null): "checked" | "slh-unchecked" {
  const standard = checkGoVectorRun(file, ran);
  if (slh === null) return standard;
  const detail = slh.stderr === "" ? "" : ` (${slh.stderr.trim()})`;
  if (slh.status === GO_SLH_UNCHECKED_STATUS) {
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `the SLH-DSA module exited 3, SLH-DSA signature not checked${detail}`);
  }
  checkGoResult(file, slh);
  if (standard === "checked" && (slh.status !== ran.status || slh.stdout !== ran.stdout || slh.stderr !== ran.stderr)) {
    const shown = (run: GoRun) => JSON.stringify({ status: run.status, stdout: run.stdout, stderr: run.stderr });
    throw new VectorFileError(file.name, "expected-mismatch", "expected", `the SLH-DSA module gave ${shown(slh)}, the standard-library runner ${shown(ran)}`);
  }
  return "checked";
}

const REPORT_MEMBERS: readonly string[] = ["findings", "guarantee", "ok", "refused", "warnings"];

/** Go's dispute report, compared whole with the file's report form: every member, and `refused` present exactly when stated. */
function checkReportGo(file: VectorFile, ran: GoRun, mismatch: (detail: string) => never): void {
  const want = file.expected;
  if (!isObject(want) || typeof want.ok !== "boolean" || !Object.keys(want).every((key) => REPORT_MEMBERS.includes(key))) {
    mismatch("result cannot be compared: the file's expected is not a report");
  }
  let got: unknown;
  try {
    got = JSON.parse(ran.stdout);
  } catch {
    mismatch(`printed no report: ${JSON.stringify(ran.stdout)}`);
  }
  if (!isObject(got) || !Object.keys(got).every((key) => REPORT_MEMBERS.includes(key))) mismatch(`printed a member the form does not name: ${JSON.stringify(ran.stdout)}`);
  if (canonicalJson(got) !== canonicalJson(want)) mismatch(`gave ${canonicalJson(got)}, the file states ${canonicalJson(want)}`);
  const status = want.ok === true ? 0 : 1;
  if (ran.status !== status) mismatch(`exited ${ran.status} for a report whose ok is ${String(want.ok)}, not ${status}`);
}

/** Go's sealed result: verdict, code, and plaintexts. Receipts stay with the TypeScript reference. */
function checkSealedGo(file: VectorFile, ran: GoRun, mismatch: (detail: string) => never): void {
  const want = file.expected;
  if (!isObject(want) || (want.verdict !== "opened" && want.verdict !== "refused")) mismatch("result cannot be compared: the file's expected has no verdict");
  const wanted = want as Obj;
  const stated: Obj = wanted.verdict === "opened" ? { verdict: "opened", plaintexts: wanted.plaintexts } : { verdict: "refused", code: wanted.code };
  const allowed = wanted.verdict === "opened" ? ["plaintexts", "verdict"] : ["code", "verdict"];
  let got: unknown;
  try {
    got = JSON.parse(ran.stdout);
  } catch {
    mismatch(`printed no verdict: ${JSON.stringify(ran.stdout)}`);
  }
  if (!isObject(got) || !Object.keys(got).every((key) => allowed.includes(key))) mismatch(`printed a member the form does not name: ${JSON.stringify(ran.stdout)}`);
  if (canonicalJson(got) !== canonicalJson(stated)) mismatch(`gave ${canonicalJson(got)}, the file states ${canonicalJson(stated)}`);
  const status = stated.verdict === "opened" ? 0 : 1;
  if (ran.status !== status) mismatch(`exited ${ran.status} for ${stated.verdict as string}, not ${status}`);
}

// ---------------------------------------------------------------------------
// Writing files.

function goString(s: string): string {
  if (/\p{Cs}/u.test(s)) throw new Error("a lone surrogate has no UTF-8 form");
  return JSON.stringify(s).replace(/[<>&\u2028\u2029]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function goIndent(v: unknown, indent: string): string {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error(`only safe integers are written: ${v}`);
    return String(v);
  }
  if (typeof v === "string") return goString(v);
  const inner = `${indent}  `;
  if (Array.isArray(v)) {
    if (v.length === 0) return "[]";
    return `[\n${v.map((item) => inner + goIndent(item, inner)).join(",\n")}\n${indent}]`;
  }
  if (isObject(v)) {
    const keys = Object.keys(v).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    if (keys.length === 0) return "{}";
    return `{\n${keys.map((k) => `${inner}${goString(k)}: ${goIndent(v[k], inner)}`).join(",\n")}\n${indent}}`;
  }
  throw new Error(`not JSON data: ${typeof v}`);
}

/** The bytes the Go generator writes for a value: sorted keys, two-space indent, Go's escapes, LF, a final LF. */
export function formatVectorJson(v: unknown): string {
  return `${goIndent(v, "")}\n`;
}

// ---------------------------------------------------------------------------
// The tree.

/** Every file under dir, at any depth, by relative path with `/` separators, sorted by octets. */
export function listTree(dir: string): string[] {
  const out: string[] = [];
  const walk = (sub: string): void => {
    for (const entry of readdirSync(join(dir, sub), { withFileTypes: true })) {
      const rel = sub === "" ? entry.name : `${sub}/${entry.name}`;
      if (entry.isDirectory()) walk(rel);
      else if (entry.isFile()) out.push(rel);
      else throw new Error(`${rel} is neither a file nor a directory`);
    }
  };
  walk("");
  return out.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

export type V2Place = "checksums" | "provenance" | "pin" | "vector";

/** Where a path sits in the v2 layout, or null for a path the layout has no place for. */
export function v2Place(rel: string): V2Place | null {
  if (rel === "SHA256SUMS") return "checksums";
  if (rel === "PROVENANCE.md") return "provenance";
  const pin = /^pins\/([a-z0-9-]+)\.json$/.exec(rel);
  if (pin !== null) return (V2_SIGNERS as readonly string[]).includes(pin[1]!) || V2_SLH_PINS.includes(pin[1]!) ? "pin" : null;
  const vector = /^([a-z0-9-]+)\/[a-z0-9-]+\.json$/.exec(rel);
  if (vector !== null && vector[1] !== "pins") return "vector";
  return null;
}

/** Write each vector file's `expected` from the reference, with `<dir>/pins`. */
export async function writeExpected(dir: string): Promise<{ written: string[]; unchanged: string[] }> {
  const written: string[] = [];
  const unchanged: string[] = [];
  for (const rel of listTree(dir)) {
    const place = v2Place(rel);
    if (place === null) throw new Error(`${rel} has no place in the v2 layout`);
    if (place !== "vector") continue;
    const bytes = readFileSync(join(dir, rel));
    const file = readVectorFile(bytes, rel);
    const expected = await referenceExpected(file, join(dir, "pins"));
    const whole = readPresentedJson(bytes) as Obj;
    const text = formatVectorJson({ ...whole, expected });
    if (Buffer.from(text, "utf8").equals(bytes)) {
      unchanged.push(rel);
    } else {
      writeFileSync(join(dir, rel), text);
      written.push(rel);
    }
  }
  return { written, unchanged };
}

// ---------------------------------------------------------------------------
// Reproducibility.

export type ReproClass = "bytes" | "verdict" | "checksums";

/**
 * The Reproducibility table of the design note, by path under v2; the first
 * matching row decides. A part adds its files' class here. The fourteen
 * `checkpoint-slh` files are Node-signed and verdict only. The twelve sealed
 * files are bytes when the running Go patch is the one PROVENANCE records,
 * and verdict otherwise. The eight dispute chains are Go-signed and bytes.
 * `sealed/node-positive.json` and `dispute/node-positive.json` have no row.
 */
export const REPRODUCIBILITY: readonly { readonly pattern: RegExp; readonly class: ReproClass }[] = Object.freeze([
  // Its lines for byte-reproduced files are compared; it covers the committed bytes in every case.
  { pattern: /^SHA256SUMS$/, class: "checksums" },
  { pattern: /^PROVENANCE\.md$/, class: "bytes" },
  // Keys from seed labels.
  { pattern: /^pins\/[a-z]+\.json$/, class: "bytes" },
  // SLH-DSA keys from seed labels and their public root, written by the Node writer.
  { pattern: /^pins\/[a-z]+-slh-(?:sha2|shake)\.json$/, class: "bytes" },
  // A hedged Node signature: Go and TypeScript verdicts only.
  { pattern: /^(?!sealed\/|dispute\/)[a-z0-9-]+\/node-positive\.json$/, class: "verdict" },
  // Node-written with hedged SLH-DSA and ML-DSA-87 signatures: verdicts only.
  { pattern: /^checkpoint-slh\/[a-z0-9-]+\.json$/, class: "verdict" },
  // Sealed files. The patch gate may compare them by verdict; a missing file is still missing.
  { pattern: /^sealed\/(?!node-positive\.json$)[a-z0-9-]+\.json$/, class: "bytes" },
  // Dispute chains: Go-signed, SignDeterministic and Ed25519, with no Node-signed file.
  { pattern: /^dispute\/(?!node-positive\.json$)[a-z0-9-]+\.json$/, class: "bytes" },
  // Go-signed records: SignDeterministic and Ed25519.
  { pattern: /^(?!sealed\/|pins\/|dispute\/)[a-z0-9-]+\/[a-z0-9-]+\.json$/, class: "bytes" },
]);

/** The twelve sealed vector files, in path order. */
export const SEALED_VECTORS: readonly string[] = Object.freeze([
  "sealed/neg-aad.json",
  "sealed/neg-alg.json",
  "sealed/neg-ciphertext.json",
  "sealed/neg-detached.json",
  "sealed/neg-holder-changed.json",
  "sealed/neg-holder-missing.json",
  "sealed/neg-issuer-payload.json",
  "sealed/neg-kid.json",
  "sealed/neg-pq-absent.json",
  "sealed/neg-statement-hash.json",
  "sealed/positive-holder.json",
  "sealed/positive.json",
]);

/**
 * The dispute chain files, in path order, and the report the design note
 * states for each (`expected` in the report form). Two are accepted, five
 * refused, and one, claims-exceed.json, is not ok with a finding and no
 * refusal. Every file is Go-generated; none is Node-signed.
 */
export const DISPUTE_REPORTS: Readonly<Record<string, Readonly<{ ok: boolean; guarantee: string; refused?: string; findings: readonly string[]; warnings: readonly string[] }>>> =
  Object.freeze({
    "claims-exceed.json": { ok: false, guarantee: "unconditional", findings: ["recipient-claims-exceed-check"], warnings: [] },
    "neg-opening-hash.json": { ok: false, guarantee: "conditional", refused: "opening-unverified", findings: [], warnings: [] },
    "neg-opening-stripped.json": { ok: false, guarantee: "conditional", refused: "pq-signature-missing", findings: [], warnings: [] },
    "neg-recipient.json": { ok: false, guarantee: "conditional", refused: "recipient-not-party", findings: [], warnings: [] },
    "neg-retention-hash.json": { ok: false, guarantee: "conditional", refused: "retention-record-hash", findings: [], warnings: [] },
    "neg-retention-signer.json": { ok: false, guarantee: "conditional", refused: "retention-signature", findings: [], warnings: [] },
    "no-retention.json": { ok: true, guarantee: "conditional", findings: [], warnings: ["recipient-retention-unstated"] },
    "positive.json": { ok: true, guarantee: "unconditional", findings: [], warnings: [] },
  });

export const DISPUTE_VECTORS: readonly string[] = Object.freeze(Object.keys(DISPUTE_REPORTS).map((name) => `dispute/${name}`));

/** The `sealed-go:` token of a PROVENANCE.md, patch included, or null when the line is absent. */
export function sealedGoOf(text: string): string | null {
  const found = text.match(/sealed-go: (go1\.\d+\.\d+)/);
  return found === null ? null : found[1]!;
}

/** Bytes when both patches are present and equal; verdict for any other pair, including a missing token. */
export function sealedByteGate(recorded: string | null, running: string | null): "bytes" | "verdict" {
  return recorded !== null && running !== null && recorded === running ? "bytes" : "verdict";
}

/** Sealed paths the regeneration did not write. A verdict fallback does not excuse one. */
export function sealedRegenerationGaps(regenerated: ReadonlySet<string>): string[] {
  return SEALED_VECTORS.filter((rel) => !regenerated.has(rel));
}

/** The Go patch is not part of PROVENANCE.md's byte class. Every `go1.x.y` becomes `go1.PATCH`. */
export function normalizeProvenance(text: string): string {
  return text.replace(/\bgo1\.\d+\.\d+\b/g, "go1.PATCH");
}

export function reproClass(rel: string): ReproClass | null {
  const found = REPRODUCIBILITY.filter((row) => row.pattern.test(rel));
  return found.length === 0 ? null : found[0]!.class;
}

export type ReproDifference = {
  readonly path: string;
  readonly cause: "unclassified" | "missing-committed" | "missing-regenerated" | "bytes" | "verdict" | "checksums";
  readonly detail: string;
};

function sumLines(bytes: Buffer | undefined): Map<string, string> {
  const out = new Map<string, string>();
  if (bytes === undefined) return out;
  for (const line of bytes.toString("utf8").split("\n")) {
    if (line === "") continue;
    out.set(line.slice(66), line);
  }
  return out;
}

/** A SHA256SUMS line whose digest is the SHA-256 of these file bytes. */
function checksumLineMatches(line: string, file: Buffer): boolean {
  return line.length >= 66 && line.slice(64, 66) === "  " && line.slice(0, 64) === createHash("sha256").update(file).digest("hex");
}

/**
 * Compare a regenerated v2 tree with the committed one: every byte of a
 * byte-reproduced file, the verdict of a verdict-only file, and the
 * SHA256SUMS lines of the byte-reproduced files. Each tree's PROVENANCE.md
 * line is checked against that file's bytes before the normalised text of
 * the two files is compared. An empty list is a match.
 */
export async function compareRegenerated(committedDir: string, regeneratedDir: string, notes?: string[]): Promise<ReproDifference[]> {
  const committed = new Set(listTree(committedDir));
  const regenerated = new Set(listTree(regeneratedDir));
  const all = [...new Set([...committed, ...regenerated])].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const out: ReproDifference[] = [];
  const read = (dir: string, set: Set<string>, rel: string): Buffer | undefined => (set.has(rel) ? readFileSync(join(dir, rel)) : undefined);
  const recorded = sealedGoOf((read(committedDir, committed, "PROVENANCE.md") ?? Buffer.alloc(0)).toString("utf8"));
  const running = sealedGoOf((read(regeneratedDir, regenerated, "PROVENANCE.md") ?? Buffer.alloc(0)).toString("utf8"));
  const gate = sealedByteGate(recorded, running);
  let announced = false;
  const classOf = (rel: string): ReproClass | null => {
    const cls = reproClass(rel);
    if (cls === "bytes" && rel.startsWith("sealed/") && gate === "verdict") {
      if (!announced) {
        announced = true;
        const line = `sealed files: go version ${running ?? "unknown"} is not the recorded ${recorded ?? "unknown"}; comparing verdicts`;
        console.log(line);
        notes?.push(line);
      }
      return "verdict";
    }
    return cls;
  };
  for (const rel of all) {
    const cls = classOf(rel);
    const was = read(committedDir, committed, rel);
    const now = read(regeneratedDir, regenerated, rel);
    if (cls === null) {
      out.push({ path: rel, cause: "unclassified", detail: "the reproducibility table has no row for it" });
      continue;
    }
    if (was === undefined) {
      out.push({ path: rel, cause: "missing-committed", detail: "regenerated but not committed" });
      continue;
    }
    if (cls === "verdict") {
      if (now === undefined) {
        if (rel.startsWith("sealed/")) out.push({ path: rel, cause: "missing-regenerated", detail: "committed but not regenerated" });
        continue;
      }
      const before = canonicalJson(readVectorFile(was, rel).expected);
      const after = canonicalJson(await referenceExpected(readVectorFile(now, rel), join(regeneratedDir, "pins")));
      if (before !== after) out.push({ path: rel, cause: "verdict", detail: `committed ${before}, regenerated ${after}` });
      continue;
    }
    if (now === undefined) {
      out.push({ path: rel, cause: "missing-regenerated", detail: "committed but not regenerated" });
      continue;
    }
    if (cls === "bytes") {
      if (rel === "PROVENANCE.md") {
        if (normalizeProvenance(was.toString("utf8")) !== normalizeProvenance(now.toString("utf8"))) {
          out.push({ path: rel, cause: "bytes", detail: "the regenerated bytes differ" });
        }
      } else if (!was.equals(now)) out.push({ path: rel, cause: "bytes", detail: "the regenerated bytes differ" });
      continue;
    }
    const a = sumLines(was);
    const b = sumLines(now);
    const listed = [...new Set([...a.keys(), ...b.keys()])].filter((p) => classOf(p) === "bytes");
    for (const p of listed) {
      if (p === "PROVENANCE.md") {
        const left = read(committedDir, committed, p);
        const right = read(regeneratedDir, regenerated, p);
        const leftLine = a.get(p);
        const rightLine = b.get(p);
        if (leftLine === undefined || rightLine === undefined || left === undefined || right === undefined) {
          out.push({ path: rel, cause: "checksums", detail: `the line for ${p} differs` });
          continue;
        }
        if (!checksumLineMatches(leftLine, left) || !checksumLineMatches(rightLine, right)) {
          out.push({ path: rel, cause: "checksums", detail: `the line for ${p} differs` });
          continue;
        }
        const leftSum = createHash("sha256").update(normalizeProvenance(left.toString("utf8")), "utf8").digest("hex");
        const rightSum = createHash("sha256").update(normalizeProvenance(right.toString("utf8")), "utf8").digest("hex");
        if (leftSum !== rightSum) out.push({ path: rel, cause: "checksums", detail: `the line for ${p} differs` });
        continue;
      }
      if (a.get(p) !== b.get(p)) out.push({ path: rel, cause: "checksums", detail: `the line for ${p} differs` });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Keys from labels, for the tests that sign in memory and check the pins.

const ED25519_PKCS8_SEED = Buffer.from("302e020100300506032b657004220420", "hex");
// PKCS#8 with the seed-only ML-DSA-87 private key: [0] IMPLICIT OCTET STRING of 32 octets.
const ML_DSA_87_PKCS8_SEED = Buffer.from("3034020100300b060960864801650304031304228020", "hex");

export type SignerKeys = {
  readonly ed: { readonly publicKeyPem: string; readonly privateKeyPem: string };
  readonly ml: { readonly publicKeyPem: string; readonly privateKeyPem: string };
};

/** Both halves of a signer's pair, derived from its two labels as the Go generator derives them. */
export function signerKeys(signer: V2Signer): SignerKeys {
  const pair = (prefix: Buffer, label: string) => {
    const key = createPrivateKey({ key: Buffer.concat([prefix, seedOf(label)]), format: "der", type: "pkcs8" });
    return {
      publicKeyPem: createPublicKey(key).export({ type: "spki", format: "pem" }).toString(),
      privateKeyPem: key.export({ type: "pkcs8", format: "pem" }).toString(),
    };
  };
  return {
    ed: pair(ED25519_PKCS8_SEED, signerSeedLabel(signer, "ed25519")),
    ml: pair(ML_DSA_87_PKCS8_SEED, signerSeedLabel(signer, "ml-dsa-87")),
  };
}

export type SlhKeys = { readonly alg: -65537 | -65538; readonly publicKeyPem: string; readonly privateKeyPem: string };

/**
 * An SLH-DSA key of `V2_SLH_KEYS`: the 150-octet PKCS#8 holds SK.seed,
 * SK.prf and PK.seed, the SHA-256 of their three labels, then PK.root. Throws
 * when the SHA-256 of the resulting SPKI DER is not the key's. A wrong
 * PK.root would still import, but its signatures would not verify; the
 * writer's signer checks each signature under the pinned SPKI.
 */
export function slhKeys(name: string): SlhKeys {
  const k = slhKeyOf(name, `pins/${name}.json`);
  const der = Buffer.concat([
    Buffer.from(SLH_PKCS8_PREFIX[k.set], "hex"),
    ...SLH_SEED_PARTS.map((part) => seedOf(slhSeedLabel(k.signer, k.set, part))),
    Buffer.from(k.pkRoot, "hex"),
  ]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const spki = createPublicKey(key).export({ type: "spki", format: "der" });
  const digest = createHash("sha256").update(spki).digest("hex");
  if (digest !== k.spkiSha256) throw new Error(`${name}: the SPKI DER SHA-256 is ${digest}, not ${k.spkiSha256}`);
  return {
    alg: k.alg,
    publicKeyPem: createPublicKey(key).export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: key.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

/** The value of `pins/<name>.json` for an SLH-DSA key: its SPKI PEM and its AKP COSE_Key (kty 7, alg, pub) as hex. */
export function slhPinValue(name: string): SlhPinFile {
  const keys = slhKeys(name);
  const der = pemDer(keys.publicKeyPem)!;
  const akp = encodeCbor(
    cborMap([
      [COSE_KEY_KTY, COSE_KTY_AKP],
      [COSE_KEY_ALG, keys.alg],
      [COSE_KEY_AKP_PUB, new Uint8Array(der.subarray(der.length - SLH_PUBLIC_LEN))],
    ]),
  );
  return own<SlhPinFile>([
    ["akpCoseKeyHex", Buffer.from(akp).toString("hex")],
    ["slhDsaSpkiPem", keys.publicKeyPem],
  ]);
}

// ---------------------------------------------------------------------------
// The record directories and the files each one holds.

/**
 * A record file's stated result: "accepted", or the refusal code and, where
 * the reference returns one, its detail (the hybrid result shape of part A).
 */
export type StatedResult = "accepted" | readonly [code: string] | readonly [code: string, detail: string];

/** The `expected` member a stated result is. */
export function statedExpected(result: StatedResult): unknown {
  if (result === "accepted") return { verdict: "accepted" };
  return result.length === 1 ? { verdict: "refused", code: result[0] } : { verdict: "refused", code: result[0], detail: result[1] };
}

/**
 * The files of a record that part A made hybrid: the positive pair, then one
 * file per change of the design note's table, and the record's own files.
 * In a sibling form (countersign, inclusion, the two extracts) the absent
 * half is the member as the empty string, since the object without it is the
 * 0.23.0 classic form, so `neg-pq-absent.json` and `neg-pq-empty.json` state
 * the same input and the same result.
 */
function hybridRecordFiles(claims: StatedResult, own: Readonly<Record<string, StatedResult>> = {}): Readonly<Record<string, StatedResult>> {
  return Object.freeze<Record<string, StatedResult>>({
    "positive.json": "accepted",
    "node-positive.json": "accepted",
    "neg-pq-absent.json": ["pq-signature-missing", "pq-absent"],
    "neg-pq-empty.json": ["pq-signature-missing", "pq-absent"],
    "neg-legacy.json": ["pq-signature-missing", "legacy-object"],
    "neg-pq-signature.json": ["pq-signature-bad", "pq-verify"],
    "neg-content-type.json": ["pq-suite-mismatch", "content-type"],
    "neg-pair-digest.json": ["pq-suite-mismatch", "pair-digest"],
    "neg-unpinned-pair.json": ["issuer-key-mismatch", "kid"],
    "neg-mixed-pair.json": ["issuer-key-mismatch", "kid"],
    "neg-claims.json": claims,
    ...own,
  });
}

/**
 * Every file of each single-record directory, `checkpoint-slh` included, and
 * the result the design note states for it ("`v2` vectors: each states its own result"). The erasure
 * and disclosure results are the 0.23.0 ones, without a detail. A presented
 * `claims` member the signed payload lacks is accepted where the reference
 * compares named members only (the opening, the retention statement, and the
 * manifest, whose `body` is not an acceptance condition).
 */
export const RECORD_FILES: Readonly<Record<string, Readonly<Record<string, StatedResult>>>> = Object.freeze({
  "erasure-record": Object.freeze<Record<string, StatedResult>>({
    "positive.json": "accepted",
    "node-positive.json": "accepted",
    "neg-pq-absent.json": ["pq-signature-missing"],
    "neg-pq-empty.json": ["pq-signature-missing"],
    "neg-legacy.json": ["erasure-shape"],
    "neg-pq-signature.json": ["pq-signature-bad"],
    "neg-content-type.json": ["erasure-shape"],
    "neg-pair-digest.json": ["pq-suite-mismatch"],
    "neg-unpinned-pair.json": ["unpinned-signer"],
    "neg-mixed-pair.json": ["issuer-key-mismatch"],
    "neg-claims.json": ["erasure-shape"],
    "neg-unsorted.json": ["erasure-shape"],
  }),
  "disclosure-record": Object.freeze<Record<string, StatedResult>>({
    "positive.json": "accepted",
    "node-positive.json": "accepted",
    "neg-pq-absent.json": ["dispute-shape"],
    "neg-pq-empty.json": ["pq-signature-missing"],
    "neg-legacy.json": ["dispute-shape"],
    "neg-pq-signature.json": ["pq-signature-bad"],
    "neg-content-type.json": ["pq-suite-mismatch"],
    "neg-pair-digest.json": ["pq-suite-mismatch"],
    "neg-unpinned-pair.json": ["issuer-key-mismatch"],
    "neg-mixed-pair.json": ["issuer-key-mismatch"],
    "neg-claims.json": "accepted",
    "neg-no-opening.json": ["opening-unverified"],
    "neg-other-roots.json": ["opening-unverified"],
    "neg-unheld.json": ["opening-unverified"],
  }),
  "dispute-opening": hybridRecordFiles("accepted", {
    "neg-parties-unsorted.json": ["dispute-shape", ""],
    "neg-opener.json": ["opener-mismatch", ""],
  }),
  "recipient-retention": hybridRecordFiles("accepted"),
  "rail-extract": hybridRecordFiles(["pq-suite-mismatch", "payload"], {
    "neg-signature-removed.json": ["pq-signature-missing", "legacy-object"],
    "neg-payload.json": ["pq-suite-mismatch", "payload"],
  }),
  "effect-extract": hybridRecordFiles(["pq-suite-mismatch", "unknown-effect-field-unsigned"]),
  manifest: hybridRecordFiles("accepted"),
  "decision-record": hybridRecordFiles(["pq-suite-mismatch", "claims"]),
  inclusion: hybridRecordFiles("accepted"),
  countersign: hybridRecordFiles("accepted"),
  // The presented classic object alone has no receipt member: the presentation reader refuses it before the wrapper check.
  "blinded-holder": hybridRecordFiles(["pq-suite-mismatch", "disclosure-digest-mismatch"], {
    "neg-legacy.json": ["pq-suite-mismatch", "presented-object"],
    "neg-content-type.json": ["pq-suite-mismatch", "protected-label"],
    "neg-classic-holder.json": ["pq-signature-missing", "legacy-object"],
    "neg-holder-in-cnf.json": ["pq-signature-missing", "legacy-object"],
    "neg-holder-key.json": ["pq-suite-mismatch", "holder-key"],
    "neg-holder-absent.json": ["pq-signature-missing", "pq-absent"],
    "neg-holder-on-wrapper.json": ["pq-suite-mismatch", "wrapper-members"],
  }),
  // The SLH-DSA signature of a hybrid checkpoint (section 6 of the SLH-DSA
  // checkpoint design note). Node writes every file; none is Go-signed.
  "checkpoint-slh": Object.freeze<Record<string, StatedResult>>({
    "positive-sha2.json": "accepted",
    "positive-shake.json": "accepted",
    "absent.json": "accepted",
    "unconfigured.json": "accepted",
    "neg-required-absent.json": ["pq-signature-missing", "slh-absent"],
    "neg-signature-sha2.json": ["pq-signature-bad", "slh-verify"],
    "neg-signature-shake.json": ["pq-signature-bad", "slh-verify"],
    "neg-wrong-key.json": ["issuer-key-mismatch", "slh-kid"],
    "neg-key-alg.json": ["pq-suite-mismatch", "slh-key-alg"],
    "neg-pair-digest.json": ["pq-suite-mismatch", "slh-pair-digest"],
    "neg-pair-value.json": ["pq-suite-mismatch", "slh-pair-value"],
    "neg-payload.json": ["pq-suite-mismatch", "slh-payload"],
    "neg-signature-length.json": ["pq-signature-bad", "slh-signature-length"],
    "neg-members.json": ["pq-suite-mismatch", "slh-members"],
  }),
});

function byOctetOrder(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

/**
 * Every file of the record directories that RECORD_FILES does not name, and
 * of the dispute directory that DISPUTE_VECTORS does not name, and every file
 * either names that is absent, a whole missing directory included. The
 * dispute list is its own: it is not a row of RECORD_FILES or of the Node
 * signing table. The differential test asks this before it verifies any file.
 */
export function recordInventoryProblems(dir: string): string[] {
  const records = [...Object.keys(RECORD_FILES), "dispute"];
  const present = new Set(listTree(dir).filter((rel) => records.some((record) => rel.startsWith(`${record}/`))));
  const named = new Set([
    ...Object.entries(RECORD_FILES).flatMap(([record, files]) => Object.keys(files).map((name) => `${record}/${name}`)),
    ...DISPUTE_VECTORS,
  ]);
  const extra = [...present].filter((rel) => !named.has(rel)).map((rel) => `extra ${rel}`);
  const missing = [...named].filter((rel) => !present.has(rel)).map((rel) => `missing ${rel}`);
  return [...extra, ...missing].sort(byOctetOrder);
}

/**
 * Per record, who signs its `node-positive.json` and where its parts sit:
 * the `evidence` member that holds the record; whether its classic half is
 * the wrapper's `receipt` or the record itself (a sibling form); the member
 * of the classic half with the presented claims (`body` for the manifest and
 * the extracts), null where the record presents none; the member with the
 * signer's Ed25519 key, null where it carries none; and the members with the
 * hedged ML-DSA-87 halves. The Node signer and its test read this table.
 */
export type V2NodeRecord = {
  readonly signer: V2Signer;
  readonly evidence: string;
  readonly classic: "receipt" | "record";
  readonly claims: string | null;
  readonly keyMember: string | null;
  readonly pqMembers: readonly string[];
};

function nodeRecord(signer: V2Signer, evidence: string, classic: "receipt" | "record", claims: string | null, keyMember: string | null, pqMembers: readonly string[]): V2NodeRecord {
  return Object.freeze({ signer, evidence, classic, claims, keyMember, pqMembers: Object.freeze([...pqMembers]) });
}

const WRAPPER_PQ = ["pqCoseHex"];

export const V2_NODE_RECORDS: Readonly<Record<string, V2NodeRecord>> = Object.freeze({
  "erasure-record": nodeRecord("issuer", "record", "receipt", "claims", "publicKeyPem", WRAPPER_PQ),
  "disclosure-record": nodeRecord("issuer", "record", "receipt", "claims", "publicKeyPem", WRAPPER_PQ),
  "dispute-opening": nodeRecord("issuer", "opening", "receipt", "claims", "publicKeyPem", WRAPPER_PQ),
  "recipient-retention": nodeRecord("recipient", "statement", "receipt", "claims", "publicKeyPem", WRAPPER_PQ),
  "rail-extract": nodeRecord("rail", "extract", "record", "body", "publicKeyPem", ["pqCoseHex"]),
  "effect-extract": nodeRecord("effect", "extract", "record", "body", "publicKeyPem", ["pqCoseHex"]),
  manifest: nodeRecord("manifest", "manifest", "receipt", "body", "publicKeyPem", WRAPPER_PQ),
  "decision-record": nodeRecord("decider", "record", "receipt", "claims", "publicKeyPem", WRAPPER_PQ),
  inclusion: nodeRecord("witness", "receipt", "record", null, "issuerPublicKeyPem", ["witnessPqCoseHex"]),
  countersign: nodeRecord("payee", "receipt", "record", "claims", "payeePublicKeyPem", ["counterPqCoseHex"]),
  // The issuer's pair signs the credential; the holder's pair the KBT and the holder half.
  "blinded-holder": nodeRecord("issuer", "presentation", "receipt", null, null, ["pqCoseHex", "receipt.holderPqCoseHex"]),
});

/** The classic half of a record object, as V2_NODE_RECORDS places it. */
export function nodeClassicOf(row: V2NodeRecord, record: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
  return (row.classic === "receipt" ? record.receipt : record) as Readonly<Record<string, unknown>>;
}

/** A member of a record object by a dotted path, as `pqMembers` names it. */
export function memberAt(record: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((at, name) => (at !== null && typeof at === "object" ? (at as Record<string, unknown>)[name] : undefined), record);
}
