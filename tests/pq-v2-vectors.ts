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
import { createHybridPolicy, verifyHybridEnvelopeWithPair, type HybridPin, type HybridPolicy } from "@cedulon/cose";
import { CTY_SEALED_DISCLOSURE, openEncrypt0, openSealedDisclosure } from "@cedulon/disclosure-hpke";
import { verifyDisputeHybrid } from "@cedulon/audit";
import { verifyHybridInclusionEnvelope } from "@cedulon/checkpoint";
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
 * built by `createHybridPolicy`. `roots`: signer names, their Ed25519 PEMs.
 * `kemPins`: signer names, their `HybridPin`s. `seed`: a label, its SHA-256.
 * `value`: passed as parsed. `members`: an object whose own members are named.
 */
export type CallerField =
  | { readonly kind: "policy" | "roots" | "kemPins" | "seed" | "value"; readonly optional?: true }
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

/** The function that builds a policy reference; `createHybridPolicy` unless a test records its input. */
export type CreatePolicy = typeof createHybridPolicy;

/** Resolves a file's references against one pins directory; each pin file is read once per file. */
class Resolver {
  readonly #file: string;
  readonly #pinsDir: string;
  readonly #createPolicy: CreatePolicy;
  readonly #pins = new Map<string, PinFile>();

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

  /** `p(x)`: `{ issuerId, pins }` to the policy `createHybridPolicy` builds. */
  policy(v: unknown, at: string): HybridPolicy {
    const ref = exactMembers(this.#file, at, v, ["issuerId", "pins"], "reference", "reference");
    if (typeof ref.issuerId !== "string") throw new VectorFileError(this.#file, "reference", `${at}.issuerId`, "not a string");
    const names = this.#names(ref.pins, `${at}.pins`, 1);
    const created = this.#createPolicy({
      mode: "hybrid",
      issuerId: ref.issuerId,
      receiptPairs: names.map((n) => hybridPinOf(this.#pin(n, at))),
      checkpointPairs: names.map((n) => hybridPinOf(this.#pin(n, at))),
    });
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
          entries.push([key, this.policy(item, path)]);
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
 * tools/pq-interop/v2.go), as the design note states.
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
  const pin = /^pins\/([a-z]+)\.json$/.exec(rel);
  if (pin !== null) return (V2_SIGNERS as readonly string[]).includes(pin[1]!) ? "pin" : null;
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
 * matching row decides. A part adds its files' class here. The eight sealed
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
  // A hedged Node signature: Go and TypeScript verdicts only.
  { pattern: /^(?!sealed\/|dispute\/)[a-z0-9-]+\/node-positive\.json$/, class: "verdict" },
  // Sealed files. The patch gate may compare them by verdict; a missing file is still missing.
  { pattern: /^sealed\/(?!node-positive\.json$)[a-z0-9-]+\.json$/, class: "bytes" },
  // Dispute chains: Go-signed, SignDeterministic and Ed25519, with no Node-signed file.
  { pattern: /^dispute\/(?!node-positive\.json$)[a-z0-9-]+\.json$/, class: "bytes" },
  // Go-signed records: SignDeterministic and Ed25519.
  { pattern: /^(?!sealed\/|pins\/|dispute\/)[a-z0-9-]+\/[a-z0-9-]+\.json$/, class: "bytes" },
]);

/** The eight sealed vector files, in path order. */
export const SEALED_VECTORS: readonly string[] = Object.freeze([
  "sealed/neg-aad.json",
  "sealed/neg-alg.json",
  "sealed/neg-ciphertext.json",
  "sealed/neg-detached.json",
  "sealed/neg-kid.json",
  "sealed/neg-pq-absent.json",
  "sealed/neg-statement-hash.json",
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
 * Every file of each single-record directory and the result the design note
 * states for it ("`v2` vectors: each states its own result"). The erasure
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
