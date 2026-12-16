/**
 * The shared `interop/pq/v2` base: the vector file format, the argument
 * table, the references, the `expected` forms, the reproducibility check, the
 * pins, the `expected` script, and the committed erasure-record and
 * disclosure-record files. Most files here are built in memory and signed
 * with the v2 keys derived from their labels.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, it, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { createHybridPolicy, HybridPolicy, pemPqSigner, pemSigner, verifyHybridEnvelopeWithPair, type HybridPin, type HybridPolicyConfig } from "@cedulon/cose";
import { CTY_SEALED_DISCLOSURE, openEncrypt0, openSealedDisclosure } from "@cedulon/disclosure-hpke";
import {
  keyThumbprint,
  signDisclosureRecord,
  signDisputeOpening,
  signErasureRecord,
  verifyDisclosureRecord,
  verifyErasureRecord,
  disputeOpeningHash,
  type DisclosureRecord,
  type DisputeOpening,
  type ErasureRecord,
} from "@cedulon/receipts";
import { requirePositiveHpkeRuntime } from "./helpers/disclosure-hpke.ts";
import { tempDir } from "./helpers/temp-dir.ts";
import { PQ_RUNTIME, requirePositiveRuntime } from "./pq-fixtures.ts";
import {
  PQ_V2,
  RECORD_FILES,
  REPRODUCIBILITY,
  V2_ARGUMENTS,
  V2_NODE_RECORDS,
  V2_KEM_EPHEMERAL_SEED,
  V2_KEM_RECIPIENT_SEED,
  V2_PINS,
  V2_SEED_LABELS,
  V2_SIGNERS,
  VECTOR_MEMBERS,
  VectorFileError,
  SEALED_VECTORS,
  DISPUTE_REPORTS,
  DISPUTE_VECTORS,
  buildCaller,
  canonicalJson,
  checkExpected,
  compareRegenerated,
  formatVectorJson,
  hybridPinOf,
  listTree,
  memberAt,
  nodeClassicOf,
  readPinFile,
  readVectorFile,
  recordInventoryProblems,
  referenceExpected,
  reportForm,
  normalizeProvenance,
  reproClass,
  sealedByteGate,
  sealedGoOf,
  sealedRecordFacts,
  sealedRegenerationGaps,
  statedExpected,
  seedOf,
  signerKeys,
  writeExpected,
  type CallerSpec,
  type V2Signer,
  type VectorFault,
  type VectorFile,
} from "./pq-v2-vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const HASH_A = "a".repeat(64);
const HASH_B = "b".repeat(64);
/** SHA-256 of "cedulon-pq-v2 kem recipient seed". */
const RECIPIENT_SEED_HEX = "f409ab818405682facedaeb526bf2f2ccb7328177a650b62d4e0b396a51c8b83";

type Json = Record<string, unknown>;

function bytesOf(v: unknown): Buffer {
  return Buffer.from(JSON.stringify(v));
}

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

/** Throws a VectorFileError with this fault, at this member. */
function faultOf(run: () => unknown, fault: VectorFault, at?: string): void {
  assert.throws(run, (err: unknown) => {
    assert.ok(err instanceof VectorFileError, String(err));
    assert.equal(err.fault, fault, err.message);
    if (at !== undefined) assert.equal(err.at, at, err.message);
    return true;
  });
}

async function faultOfAsync(run: () => Promise<unknown>, fault: VectorFault, at?: string): Promise<void> {
  await assert.rejects(run, (err: unknown) => {
    assert.ok(err instanceof VectorFileError, String(err));
    assert.equal(err.fault, fault, err.message);
    if (at !== undefined) assert.equal(err.at, at, err.message);
    return true;
  });
}

const keyCache = new Map<V2Signer, ReturnType<typeof signerKeys>>();
function keysOf(signer: V2Signer): ReturnType<typeof signerKeys> {
  let k = keyCache.get(signer);
  if (k === undefined) {
    k = signerKeys(signer);
    keyCache.set(signer, k);
  }
  return k;
}

function signersOf(signer: V2Signer) {
  const k = keysOf(signer);
  return { signer: pemSigner(k.ed.privateKeyPem, k.ed.publicKeyPem), pqSigner: pemPqSigner(k.ml.privateKeyPem, k.ml.publicKeyPem) };
}

function erasureRecord(): ErasureRecord {
  const issuer = signersOf("issuer");
  return signErasureRecord(
    {
      receiptHashes: [HASH_A, HASH_B],
      claims: [
        { receiptHash: HASH_A, claims: ["payer"] },
        { receiptHash: HASH_B, claims: ["amount"] },
      ],
      erasedAtMs: 50,
      basis: "subject-request",
      signer: keyThumbprint(keysOf("issuer").ed.publicKeyPem),
    },
    issuer.signer,
    issuer.pqSigner,
  );
}

let erasureMade: ErasureRecord | undefined;
function erasureVector(expected: unknown = { verdict: "accepted" }, policyPins: V2Signer[] = ["issuer"], record?: ErasureRecord): Json {
  erasureMade ??= erasureRecord();
  return {
    record: "erasure-record",
    verify: "verifyErasureRecord",
    input: {
      evidence: { record: record ?? erasureMade },
      caller: { issuerRoots: ["issuer"], policy: { issuerId: "cedulon-pq-v2 issuer", pins: policyPins } },
    },
    expected,
  };
}

let disclosureMade: { record: DisclosureRecord; opening: DisputeOpening } | undefined;
function disclosureVector(expected: unknown = { verdict: "accepted" }): Json {
  if (disclosureMade === undefined) {
    const issuer = keysOf("issuer");
    const recipient = keysOf("recipient");
    const rows = [
      { receiptHash: HASH_A, claims: ["payee", "amount"] },
      { receiptHash: HASH_B, claims: ["amount"] },
    ];
    const opening = signDisputeOpening(
      {
        disputeId: "dispute-v2-001",
        receiptHashes: [HASH_A, HASH_B],
        opener: keyThumbprint(issuer.ed.publicKeyPem),
        parties: [keyThumbprint(recipient.ed.publicKeyPem)],
        claims: rows,
        checks: ["manifest-terms"],
      },
      issuer.ed.privateKeyPem,
      issuer.ed.publicKeyPem,
    );
    const s = signersOf("issuer");
    const record = signDisclosureRecord(
      {
        disputeId: "dispute-v2-001",
        recipient: keyThumbprint(recipient.ed.publicKeyPem),
        receiptHashes: [HASH_A, HASH_B],
        claims: rows,
        createdMs: 1_800_000_000_000,
        retentionUntilMs: 1_800_000_000_000 + 30 * 86_400_000,
        openingHash: disputeOpeningHash(opening),
      },
      s.signer,
      s.pqSigner,
    );
    disclosureMade = { record, opening };
  }
  return {
    record: "disclosure-record",
    verify: "verifyDisclosureRecord",
    input: {
      evidence: { record: disclosureMade.record, opening: disclosureMade.opening },
      caller: {
        policy: { issuerId: "cedulon-pq-v2 issuer", pins: ["issuer"] },
        roots: { issuer: ["issuer"], payee: ["recipient"], arbiter: [] },
        heldReceiptHashes: [HASH_A, HASH_B],
      },
    },
    expected,
  };
}

/** A caller with every member the spec names, optional ones included. Values only need the right shape. */
function fullCaller(spec: CallerSpec): Json {
  const out: Json = {};
  for (const [key, field] of Object.entries(spec)) {
    if (field.kind === "members") out[key] = fullCaller(field.members);
    else if (field.kind === "policy") out[key] = { issuerId: "shape", pins: ["issuer"] };
    else if (field.kind === "roots" || field.kind === "kemPins") out[key] = ["issuer"];
    else if (field.kind === "seed") out[key] = V2_KEM_RECIPIENT_SEED;
    else out[key] = [HASH_A];
  }
  return out;
}

/** Every named member's path under `caller`, with whether the table makes it optional. */
function callerPaths(spec: CallerSpec, prefix: string[] = []): Array<{ path: string[]; optional: boolean }> {
  const out: Array<{ path: string[]; optional: boolean }> = [];
  for (const [key, field] of Object.entries(spec)) {
    out.push({ path: [...prefix, key], optional: field.optional === true });
    if (field.kind === "members") out.push(...callerPaths(field.members, [...prefix, key]));
  }
  return out;
}

/** The path of every member the spec names as an object of named members. */
function nestedPaths(spec: CallerSpec, prefix: string[] = []): string[][] {
  const out: string[][] = [];
  for (const [key, field] of Object.entries(spec)) {
    if (field.kind === "members") out.push([...prefix, key], ...nestedPaths(field.members, [...prefix, key]));
  }
  return out;
}

/** A file of this record with a caller of the right shape and empty evidence. It signs nothing, so it needs no ML-DSA runtime. */
function shapeVector(record: string): Json {
  const row = V2_ARGUMENTS.find((r) => r.record === record)!;
  return { record, verify: row.verify, input: { evidence: {}, caller: fullCaller(row.caller) }, expected: { verdict: "accepted" } };
}

function at(obj: Json, path: string[]): Json {
  let cur = obj;
  for (const key of path) cur = cur[key] as Json;
  return cur;
}

describe("v2 vector file: four members", () => {
  it("reads a file with exactly record, verify, input and expected", () => {
    const file = readVectorFile(bytesOf(shapeVector("erasure-record")), "erasure-record/positive.json");
    assert.equal(file.record, "erasure-record");
    assert.equal(file.verify, "verifyErasureRecord");
    assert.deepEqual(file.expected, { verdict: "accepted" });
  });

  for (const member of VECTOR_MEMBERS) {
    it(`fails a file without ${member}`, () => {
      const v = shapeVector("erasure-record");
      delete v[member];
      faultOf(() => readVectorFile(bytesOf(v), "erasure-record/x.json"), "member-missing", member);
    });
  }

  it("fails a file with a member the format does not name", () => {
    faultOf(() => readVectorFile(bytesOf({ ...shapeVector("erasure-record"), note: "x" }), "erasure-record/x.json"), "member-unknown", "note");
  });

  it("fails a file that is not a JSON object, or not JSON", () => {
    faultOf(() => readVectorFile(bytesOf([shapeVector("erasure-record")]), "erasure-record/x.json"), "member-type", "");
    faultOf(() => readVectorFile(Buffer.from("{"), "erasure-record/x.json"), "json", "");
  });

  it("fails an input without evidence or without caller, or with another member", () => {
    for (const member of ["evidence", "caller"]) {
      const v = shapeVector("erasure-record");
      delete (v.input as Json)[member];
      faultOf(() => readVectorFile(bytesOf(v), "erasure-record/x.json"), "member-missing", `input.${member}`);
    }
    const v = shapeVector("erasure-record");
    (v.input as Json).policy = {};
    faultOf(() => readVectorFile(bytesOf(v), "erasure-record/x.json"), "member-unknown", "input.policy");
  });

  it("fails a record the table does not name, a verify other than the table's, and a file outside its record's directory", () => {
    faultOf(() => readVectorFile(bytesOf({ ...shapeVector("erasure-record"), record: "erasure" }), "erasure/x.json"), "record-unknown", "record");
    faultOf(() => readVectorFile(bytesOf({ ...shapeVector("erasure-record"), verify: "verifyDisclosureRecord" }), "erasure-record/x.json"), "verify-mismatch", "verify");
    faultOf(() => readVectorFile(bytesOf(shapeVector("erasure-record")), "disclosure-record/x.json"), "record-directory", "record");
  });
});

describe("v2 argument table", () => {
  it("names all fourteen record types with their verify functions; all fourteen are bound and none is pending", () => {
    assert.deepEqual(
      V2_ARGUMENTS.map((row) => [row.record, row.verify, row.form]),
      [
        ["erasure-record", "verifyErasureRecord", "single"],
        ["disclosure-record", "verifyDisclosureRecord", "single"],
        ["dispute-opening", "verifyHybridDisputeOpening", "single"],
        ["recipient-retention", "verifyHybridRecipientRetention", "single"],
        ["rail-extract", "verifyHybridRailExtract", "single"],
        ["effect-extract", "verifyHybridEffectExtract", "single"],
        ["manifest", "verifyHybridManifest", "single"],
        ["decision-record", "verifyHybridDecisionRecord", "single"],
        ["inclusion", "verifyHybridInclusionEnvelope", "single"],
        ["countersign", "verifyHybridCounterSignature", "single"],
        ["blinded-holder", "verifyHybridHolderPresentation", "single"],
        ["dispute", "verifyDisputeHybrid", "report"],
        ["sealed", "openSealedDisclosure", "sealed"],
        ["checkpoint-slh", "verifyHybridCheckpoint", "single"],
      ],
    );
    const bound = V2_ARGUMENTS.filter((row) => row.call !== "pending").map((row) => row.record);
    assert.equal(bound.length, 14);
    assert.deepEqual(bound, [
      "erasure-record",
      "disclosure-record",
      "dispute-opening",
      "recipient-retention",
      "rail-extract",
      "effect-extract",
      "manifest",
      "decision-record",
      "inclusion",
      "countersign",
      "blinded-holder",
      "dispute",
      "sealed",
      "checkpoint-slh",
    ]);
    assert.deepEqual(V2_ARGUMENTS.filter((row) => row.call === "pending").map((row) => row.record), []);
  });

  for (const row of V2_ARGUMENTS) {
    it(`${row.record}: a caller with each named member is read; a named member absent, or a member the table does not name, fails`, () => {
      const name = `${row.record}/shape.json`;
      readVectorFile(bytesOf(shapeVector(row.record)), name);
      for (const { path, optional } of callerPaths(row.caller)) {
        const v = shapeVector(row.record);
        delete at((v.input as Json).caller as Json, path.slice(0, -1))[path.at(-1)!];
        if (optional) readVectorFile(bytesOf(v), name);
        else faultOf(() => readVectorFile(bytesOf(v), name), "caller-missing", `input.caller.${path.join(".")}`);
      }
      for (const path of [[], ...nestedPaths(row.caller)]) {
        const v = shapeVector(row.record);
        at((v.input as Json).caller as Json, path).extra = [];
        faultOf(() => readVectorFile(bytesOf(v), name), "caller-unknown", `input.caller.${[...path, "extra"].join(".")}`);
      }
      const v = shapeVector(row.record);
      ((v.input as Json).evidence as Json).policy = {};
      faultOf(() => readVectorFile(bytesOf(v), name), "evidence-unknown", "input.evidence.policy");
    });
  }

  it("fails a file of a pending record when its reference result is asked for", async () => {
    const file = readVectorFile(bytesOf(shapeVector("dispute")), "dispute/shape.json");
    await faultOfAsync(() => referenceExpected({ ...file, row: { ...file.row, call: "pending" } }), "verifier-pending", "verify");
  });
});

describe("v2 references", () => {
  it("builds a policy reference with createHybridPolicy from the renamed pins, both pair lists in the listed order", () => {
    if (!requirePositiveRuntime()) return;
    const v = erasureVector({ verdict: "accepted" }, ["payee", "issuer"]);
    const inputs: HybridPolicyConfig[] = [];
    const built: unknown[] = [];
    const recording = (input: HybridPolicyConfig) => {
      inputs.push(input);
      const created = createHybridPolicy(input);
      if (created.ok) built.push(created.policy);
      return created;
    };
    const c = buildCaller(readVectorFile(bytesOf(v), "erasure-record/x.json"), V2_PINS, recording);
    const policy = c.policy as HybridPolicy;
    assert.ok(policy instanceof HybridPolicy);
    assert.equal(built.length, 1);
    assert.strictEqual(built[0], policy);
    assert.equal(policy.issuerId, "cedulon-pq-v2 issuer");
    const listed = [hybridPinOf(readPinFile(V2_PINS, "payee")), hybridPinOf(readPinFile(V2_PINS, "issuer"))].map((p) => ({ ...p }));
    assert.equal(inputs.length, 1);
    assert.equal(inputs[0]!.mode, "hybrid");
    assert.deepEqual(inputs[0]!.receiptPairs.map((p) => ({ ...p })), listed, "receiptPairs");
    assert.deepEqual(inputs[0]!.checkpointPairs.map((p) => ({ ...p })), listed, "checkpointPairs");
    assert.deepEqual(policy.classicIssuerKeys(), [readPinFile(V2_PINS, "payee").ed25519SpkiPem, readPinFile(V2_PINS, "issuer").ed25519SpkiPem]);
    const pin = readPinFile(V2_PINS, "issuer");
    assert.deepEqual({ ...hybridPinOf(pin) }, { ed25519Spki: pin.ed25519SpkiPem, mlDsa87Spki: pin.mlDsa87SpkiPem });
  });

  it("refuses the pin file object passed as the pairs without renaming (hybrid-pin-invalid / pair-entry)", () => {
    if (!requirePositiveRuntime()) return;
    const pin = readPinFile(V2_PINS, "issuer");
    const created = createHybridPolicy({ mode: "hybrid", issuerId: "pin-file", receiptPairs: [pin as never], checkpointPairs: [pin as never] });
    assert.equal(created.ok, false);
    if (created.ok) return;
    assert.equal(created.code, "hybrid-pin-invalid");
    assert.equal(created.detail, "pair-entry");
  });

  it("a JSON round trip of a built policy, passed to each bound verify function, is hybrid-policy-invalid", () => {
    if (!requirePositiveRuntime()) return;
    const erasure = readVectorFile(bytesOf(erasureVector()), "erasure-record/x.json");
    const ce = buildCaller(erasure);
    const erased = verifyErasureRecord(erasure.evidence.record, ce.issuerRoots as string[], JSON.parse(JSON.stringify(ce.policy)));
    assert.deepEqual(erased, { ok: false, code: "hybrid-policy-invalid" });
    assert.equal(verifyErasureRecord(erasure.evidence.record, ce.issuerRoots as string[], ce.policy as HybridPolicy).ok, true);
    const disclosure = readVectorFile(bytesOf(disclosureVector()), "disclosure-record/x.json");
    const cd = buildCaller(disclosure);
    const r = cd.roots as Record<string, string[]>;
    const roots = { issuerRootPem: r.issuer!, payeeRootPem: r.payee!, arbiterPem: r.arbiter! };
    const e = disclosure.evidence as { record: DisclosureRecord; opening: DisputeOpening };
    const held = cd.heldReceiptHashes as string[];
    assert.deepEqual(verifyDisclosureRecord(e.record, e.opening, JSON.parse(JSON.stringify(cd.policy)), roots, held), { ok: false, code: "hybrid-policy-invalid" });
    assert.equal(verifyDisclosureRecord(e.record, e.opening, cd.policy as HybridPolicy, roots, held).ok, true);
  });

  it("fails a policy createHybridPolicy refuses, with the file's name; it is never a verdict", async () => {
    if (!requirePositiveRuntime()) return;
    const v = erasureVector({ verdict: "refused", code: "hybrid-policy-invalid" });
    ((v.input as Json).caller as Json).policy = { issuerId: "", pins: ["issuer"] };
    const file = readVectorFile(bytesOf(v), "erasure-record/empty-issuer.json");
    await assert.rejects(() => referenceExpected(file), (err: unknown) => {
      assert.ok(err instanceof VectorFileError);
      assert.equal(err.fault, "policy-refused");
      assert.equal(err.file, "erasure-record/empty-issuer.json");
      assert.equal(err.at, "input.caller.policy");
      return true;
    });
  });

  it("fails a policy reference with another member, without pins, with an empty list, or with a name that is not a v2 signer", () => {
    const cases: Array<[unknown, string]> = [
      [{ issuerId: "x", pins: ["issuer"], mode: "hybrid" }, "input.caller.policy.mode"],
      [{ issuerId: "x" }, "input.caller.policy.pins"],
      [{ issuerId: 1, pins: ["issuer"] }, "input.caller.policy.issuerId"],
      [{ issuerId: "x", pins: [] }, "input.caller.policy.pins"],
      [{ issuerId: "x", pins: ["../v1/go-pins"] }, "input.caller.policy.pins[0]"],
    ];
    for (const [ref, path] of cases) {
      const v = shapeVector("erasure-record");
      ((v.input as Json).caller as Json).policy = ref;
      faultOf(() => buildCaller(readVectorFile(bytesOf(v), "erasure-record/x.json")), "reference", path);
    }
  });

  it("fails a pin file with another member, or a member that is not a string", (t) => {
    const dir = tempDir(t, "cedulon-v2-pins-");
    const pin = JSON.parse(readFileSync(join(V2_PINS, "issuer.json"), "utf8")) as Json;
    writeFileSync(join(dir, "issuer.json"), JSON.stringify({ ...pin, kid: "x" }));
    faultOf(() => readPinFile(dir, "issuer"), "pin-file");
    writeFileSync(join(dir, "issuer.json"), JSON.stringify({ ...pin, mlDsa87SpkiPem: 1 }));
    faultOf(() => readPinFile(dir, "issuer"), "pin-file");
    faultOf(() => readPinFile(dir, "payee"), "pin-file");
  });

  it("turns a KEM pin reference into HybridPins in the listed order, and fails an empty list or a name that is not a v2 signer", () => {
    // No row of the table has a kemPins member yet; a row with only that member drives the conversion.
    const file = readVectorFile(bytesOf(shapeVector("erasure-record")), "erasure-record/x.json");
    const withKemPins = (pins: unknown): VectorFile => ({ ...file, row: { ...file.row, caller: { kemPins: { kind: "kemPins" } } }, caller: { kemPins: pins } });
    const c = buildCaller(withKemPins(["recipient", "issuer"]));
    const listed = (["recipient", "issuer"] as const).map((s) => {
      const pin = readPinFile(V2_PINS, s);
      return { ed25519Spki: pin.ed25519SpkiPem, mlDsa87Spki: pin.mlDsa87SpkiPem };
    });
    assert.deepEqual((c.kemPins as HybridPin[]).map((p) => ({ ...p })), listed);
    faultOf(() => buildCaller(withKemPins([])), "reference", "input.caller.kemPins");
    faultOf(() => buildCaller(withKemPins("issuer")), "reference", "input.caller.kemPins");
    faultOf(() => buildCaller(withKemPins(["issuer", "../v1/go-pins"])), "reference", "input.caller.kemPins[1]");
  });

  it("turns a root reference into Ed25519 PEMs in order, and a seed label into its SHA-256", () => {
    const v = {
      record: "sealed",
      verify: "openSealedDisclosure",
      input: {
        evidence: {},
        caller: {
          ...fullCaller(V2_ARGUMENTS.find((r) => r.record === "sealed")!.caller),
          roots: { issuer: ["recipient", "issuer"], payee: [], arbiter: ["arbiter"] },
          recordPolicy: { issuerId: "x", pins: ["issuer"] },
          receiptPolicy: { issuerId: "x", pins: ["issuer"] },
        },
      },
      expected: {},
    };
    if (!requirePositiveRuntime()) return;
    const c = buildCaller(readVectorFile(bytesOf(v), "sealed/x.json"));
    const roots = c.roots as Record<string, string[]>;
    assert.deepEqual(roots.issuer, [readPinFile(V2_PINS, "recipient").ed25519SpkiPem, readPinFile(V2_PINS, "issuer").ed25519SpkiPem]);
    assert.deepEqual(roots.payee, []);
    assert.deepEqual([...(c.recipientSeed as Uint8Array)], [...seedOf(V2_KEM_RECIPIENT_SEED)]);
    assert.equal(Buffer.from(c.recipientSeed as Uint8Array).toString("hex"), RECIPIENT_SEED_HEX);
    assert.equal(V2_SEED_LABELS.length, 24);
    assert.ok(V2_SEED_LABELS.includes(V2_KEM_EPHEMERAL_SEED));
    const bad = clone(v);
    (bad.input.caller as Json).recipientSeed = "cedulon-pq-v2 kem other seed";
    faultOf(() => buildCaller(readVectorFile(bytesOf(bad), "sealed/x.json")), "reference", "input.caller.recipientSeed");
  });
});

describe("v2 expected: the single-record form", () => {
  it("accepts an erasure-record file whose committed expected equals the reference result", async () => {
    if (!requirePositiveRuntime()) return;
    const file = readVectorFile(bytesOf(erasureVector()), "erasure-record/positive.json");
    assert.deepEqual(await referenceExpected(file), { verdict: "accepted" });
    await checkExpected(file);
  });

  for (const [what, expected] of [
    ["a changed verdict", { verdict: "refused", code: "erasure-shape" }],
    ["an added code", { verdict: "accepted", code: "erasure-shape" }],
    ["an added detail", { verdict: "accepted", detail: "policy" }],
    ["an empty expected", {}],
  ] as const) {
    it(`fails an erasure-record file with ${what} in expected`, async () => {
      if (!requirePositiveRuntime()) return;
      const file = readVectorFile(bytesOf(erasureVector(expected)), "erasure-record/positive.json");
      await faultOfAsync(() => checkExpected(file), "expected-mismatch", "expected");
    });
  }

  it("states a refusal as { verdict, code } under another signer's pair, and fails it with another code", async () => {
    if (!requirePositiveRuntime()) return;
    const ref = await referenceExpected(readVectorFile(bytesOf(erasureVector({}, ["other"])), "erasure-record/neg-other-pair.json"));
    assert.deepEqual(ref, { verdict: "refused", code: "issuer-key-mismatch" });
    await checkExpected(readVectorFile(bytesOf(erasureVector(ref, ["other"])), "erasure-record/neg-other-pair.json"));
    await faultOfAsync(
      () => checkExpected(readVectorFile(bytesOf(erasureVector({ verdict: "refused", code: "erasure-shape" }, ["other"])), "erasure-record/neg-other-pair.json")),
      "expected-mismatch",
    );
  });

  it("accepts a disclosure-record file that carries the opening, the roots and the held receipt hashes", async () => {
    if (!requirePositiveRuntime()) return;
    const file = readVectorFile(bytesOf(disclosureVector()), "disclosure-record/positive.json");
    await checkExpected(file);
    const unheld = disclosureVector({ verdict: "accepted" });
    ((unheld.input as Json).caller as Json).heldReceiptHashes = [HASH_A];
    await faultOfAsync(() => checkExpected(readVectorFile(bytesOf(unheld), "disclosure-record/positive.json")), "expected-mismatch");
  });
});

describe("v2 expected: the report form", () => {
  it("states ok, guarantee, refused only when the report has it, and the finding and warning codes in report order", () => {
    const report = {
      ok: false,
      guarantee: "conditional",
      findings: [{ code: "b", detail: "x" }, { code: "a", detail: "y" }],
      warnings: [{ code: "w", detail: "z" }],
    };
    assert.deepEqual(reportForm(report), { ok: false, guarantee: "conditional", findings: ["b", "a"], warnings: ["w"] });
    assert.deepEqual(reportForm({ ...report, refused: "dispute-shape" }), {
      ok: false,
      guarantee: "conditional",
      refused: "dispute-shape",
      findings: ["b", "a"],
      warnings: ["w"],
    });
  });

  it("keeps a finding-only report not ok and without refused", () => {
    const report = { ok: false, guarantee: "unconditional", findings: [{ code: "recipient-claims-exceed-check", detail: "claim payer" }], warnings: [] };
    const form = reportForm(report) as Json;
    assert.deepEqual(form, { ok: false, guarantee: "unconditional", findings: ["recipient-claims-exceed-check"], warnings: [] });
    assert.equal(Object.hasOwn(form, "refused"), false);
  });
});

/**
 * A copy of the v2 tree at `from` for the reproducibility tests. Where ML-DSA is available it is the whole tree, so
 * compareRegenerated checks the verdict of every verdict-only file in it. Without ML-DSA the verdict-only files are
 * left out: their reference result needs a hybrid policy, which createHybridPolicy refuses there as
 * pq-unsupported-runtime, and compareRegenerated does not compare a verdict-only file the copy does not have.
 */
function reproCopy(t: TestContext, from: string): string {
  const dir = tempDir(t, "cedulon-v2-repro-");
  const whole = requirePositiveRuntime();
  const keep = (rel: string) => whole || reproClass(rel) !== "verdict";
  cpSync(from, dir, { recursive: true, filter: (src) => keep(relative(from, src).split(sep).join("/")) });
  assert.deepEqual(listTree(dir), whole ? listTree(from) : listTree(from).filter((rel) => reproClass(rel) !== "verdict"), "the copied files");
  return dir;
}

/** Rewrites only the PROVENANCE.md digest in SHA256SUMS. The file bytes stay. */
function flipProvenanceChecksum(dir: string): void {
  const sumsPath = join(dir, "SHA256SUMS");
  const sums = readFileSync(sumsPath, "utf8");
  const found = /^[0-9a-f]{64}(  PROVENANCE\.md)$/m.exec(sums);
  assert.ok(found, "PROVENANCE.md checksum line");
  const digest = found[0].slice(0, 64);
  const flipped = `${digest[0] === "0" ? "1" : "0"}${digest.slice(1)}`;
  writeFileSync(sumsPath, sums.replace(found[0], `${flipped}${found[1]}`));
}

describe("v2 reproducibility", () => {
  it("classifies every committed file, and leaves sealed/node-positive.json and dispute/node-positive.json unclassified", () => {
    for (const rel of listTree(PQ_V2)) assert.notEqual(reproClass(rel), null, rel);
    assert.equal(reproClass("pins/issuer.json"), "bytes");
    assert.equal(reproClass("erasure-record/positive.json"), "bytes");
    assert.equal(reproClass("erasure-record/node-positive.json"), "verdict");
    assert.equal(reproClass("sealed/positive.json"), "bytes");
    assert.equal(reproClass("sealed/node-positive.json"), null);
    for (const rel of DISPUTE_VECTORS) assert.equal(reproClass(rel), "bytes", rel);
    assert.equal(reproClass("dispute/node-positive.json"), null);
    assert.equal(reproClass("pins/issuer-slh-sha2.json"), "bytes");
    assert.equal(reproClass("checkpoint-slh/positive-sha2.json"), "verdict");
    assert.equal(REPRODUCIBILITY.length, 9);
    assert.equal(sealedByteGate("go1.27.0", "go1.27.0"), "bytes");
    assert.equal(sealedByteGate("go1.27.0", "go1.27.5"), "verdict");
    assert.equal(sealedByteGate("go1.27.0", null), "verdict");
    assert.equal(normalizeProvenance("sealed-go: go1.27.0\nOn go1.27.5 the bytes\n"), "sealed-go: go1.PATCH\nOn go1.PATCH the bytes\n");
  });

  it("matches a regenerated copy of the committed tree", async (t) => {
    const dir = reproCopy(t, PQ_V2);
    assert.deepEqual(await compareRegenerated(PQ_V2, dir), []);
  });

  it("refuses a PROVENANCE checksum line that is not the SHA-256 of that tree's file", async (t) => {
    const intact = reproCopy(t, PQ_V2);
    assert.deepEqual(await compareRegenerated(PQ_V2, intact), []);
    const regenerated = reproCopy(t, PQ_V2);
    flipProvenanceChecksum(regenerated);
    assert.equal(readFileSync(join(regenerated, "PROVENANCE.md")).equals(readFileSync(join(PQ_V2, "PROVENANCE.md"))), true);
    assert.deepEqual(
      (await compareRegenerated(PQ_V2, regenerated)).map((d) => [d.path, d.cause, d.detail]),
      [["SHA256SUMS", "checksums", "the line for PROVENANCE.md differs"]],
    );
    const committed = reproCopy(t, PQ_V2);
    flipProvenanceChecksum(committed);
    assert.equal(readFileSync(join(committed, "PROVENANCE.md")).equals(readFileSync(join(PQ_V2, "PROVENANCE.md"))), true);
    assert.deepEqual(
      (await compareRegenerated(committed, reproCopy(t, PQ_V2))).map((d) => [d.path, d.cause, d.detail]),
      [["SHA256SUMS", "checksums", "the line for PROVENANCE.md differs"]],
    );
  });

  it("copies the whole tree where ML-DSA is available, and leaves out only the verdict-only files where it is not", async (t) => {
    // A signed-verdict file of its own, so the case does not wait for a part to commit one; it is never signed or verified here.
    const tree = tempDir(t, "cedulon-v2-tree-");
    cpSync(V2_PINS, join(tree, "pins"), { recursive: true });
    mkdirSync(join(tree, "erasure-record"));
    writeFileSync(join(tree, "erasure-record", "node-positive.json"), "{}\n");
    writeFileSync(join(tree, "erasure-record", "positive.json"), "{}\n");
    const copied = listTree(reproCopy(t, tree));
    assert.ok(copied.includes("erasure-record/positive.json"));
    assert.equal(copied.includes("erasure-record/node-positive.json"), PQ_RUNTIME);
    if (!PQ_RUNTIME) assert.deepEqual(await compareRegenerated(tree, reproCopy(t, tree)), []);
  });

  it("fails regenerated bytes that differ from a byte-reproduced file", async (t) => {
    const dir = reproCopy(t, PQ_V2);
    // A pin no committed file names, so the change is a byte difference and not a refusal of the files that read it.
    const pin = join(dir, "pins", "arbiter.json");
    const raw = readFileSync(pin);
    raw[raw.length - 3] ^= 1;
    writeFileSync(pin, raw);
    assert.deepEqual(
      (await compareRegenerated(PQ_V2, dir)).map((d) => [d.path, d.cause]),
      [["pins/arbiter.json", "bytes"]],
    );
  });

  it("fails a file the regeneration did not write, and a file it wrote that is not committed", async (t) => {
    // Trees of their own with the pins only, so the record directories a part commits under v2 do not change the result.
    const pinsOnly = () => {
      const dir = tempDir(t, "cedulon-v2-repro-");
      cpSync(V2_PINS, join(dir, "pins"), { recursive: true });
      return dir;
    };
    const committed = pinsOnly();
    const extra = pinsOnly();
    mkdirSync(join(extra, "erasure-record"));
    writeFileSync(join(extra, "erasure-record", "extra.json"), "{}\n");
    assert.deepEqual(
      (await compareRegenerated(committed, extra)).map((d) => [d.path, d.cause]),
      [["erasure-record/extra.json", "missing-committed"]],
    );
    const withProvenance = pinsOnly();
    cpSync(join(PQ_V2, "PROVENANCE.md"), join(withProvenance, "PROVENANCE.md"));
    assert.deepEqual(
      (await compareRegenerated(withProvenance, pinsOnly())).map((d) => [d.path, d.cause]),
      [["PROVENANCE.md", "missing-regenerated"]],
    );
  });

  it("fails a file without a reproducibility class, and a sealed file whose bytes differ while the Go patch matches", async (t) => {
    const stray = reproCopy(t, PQ_V2);
    writeFileSync(join(stray, "stray.txt"), "x\n");
    assert.deepEqual(
      (await compareRegenerated(PQ_V2, stray)).map((d) => [d.path, d.cause]),
      [["stray.txt", "unclassified"]],
    );
    const flipped = reproCopy(t, PQ_V2);
    const positive = join(flipped, "sealed", "positive.json");
    const raw = readFileSync(positive);
    raw[raw.length - 3] ^= 1;
    writeFileSync(positive, raw);
    assert.deepEqual(
      (await compareRegenerated(PQ_V2, flipped)).map((d) => [d.path, d.cause]),
      [["sealed/positive.json", "bytes"]],
    );
  });

  it("compares sealed files by verdict when the Go patch differs, and still fails a missing sealed file", async (t) => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const dir = reproCopy(t, PQ_V2);
    const provenance = join(dir, "PROVENANCE.md");
    const text = readFileSync(provenance, "utf8").replaceAll("go1.27.0", "go1.27.5");
    writeFileSync(provenance, text);
    const sumsPath = join(dir, "SHA256SUMS");
    const sumsBefore = readFileSync(sumsPath, "utf8");
    const digest = createHash("sha256").update(readFileSync(provenance)).digest("hex");
    const sums = sumsBefore.replace(/^[0-9a-f]{64}(?=  PROVENANCE\.md$)/m, digest);
    assert.notEqual(sums, sumsBefore);
    writeFileSync(sumsPath, sums);
    assert.equal(sealedGoOf(text), "go1.27.5");
    assert.notEqual(sealedGoOf(text), sealedGoOf(readFileSync(join(PQ_V2, "PROVENANCE.md"), "utf8")));
    const notes: string[] = [];
    assert.deepEqual(await compareRegenerated(PQ_V2, dir, notes), []);
    assert.deepEqual(notes, ["sealed files: go version go1.27.5 is not the recorded go1.27.0; comparing verdicts"]);
    const doc = JSON.parse(readFileSync(join(dir, "sealed", "positive.json"), "utf8")) as Json;
    const first = (doc.input as Json).evidence as Json;
    const objects = first.sealed as Json[];
    const hex = objects[0]!.pqCoseHex as string;
    objects[0]!.pqCoseHex = `${hex.slice(0, -1)}${hex.endsWith("0") ? "1" : "0"}`;
    writeFileSync(join(dir, "sealed", "positive.json"), formatVectorJson(doc));
    assert.deepEqual(
      (await compareRegenerated(PQ_V2, dir)).map((d) => [d.path, d.cause]),
      [["sealed/positive.json", "verdict"]],
    );
    rmSync(join(dir, "sealed", "neg-kid.json"));
    assert.deepEqual(sealedRegenerationGaps(new Set(listTree(dir))), ["sealed/neg-kid.json"]);
    assert.ok((await compareRegenerated(PQ_V2, dir)).some((d) => d.path === "sealed/neg-kid.json" && d.cause === "missing-regenerated"));
  });

  it("compares a verdict-only file by its verdict: a new hedged signature matches, another verdict fails", async (t) => {
    if (!requirePositiveRuntime()) return;
    const committed = tempDir(t, "cedulon-v2-repro-");
    const regenerated = tempDir(t, "cedulon-v2-repro-");
    for (const dir of [committed, regenerated]) {
      cpSync(V2_PINS, join(dir, "pins"), { recursive: true });
      mkdirSync(join(dir, "erasure-record"));
    }
    const write = (dir: string, v: Json) => writeFileSync(join(dir, "erasure-record", "node-positive.json"), formatVectorJson(v));
    write(committed, erasureVector());
    const resigned = erasureRecord();
    write(regenerated, erasureVector({ verdict: "accepted" }, ["issuer"], resigned));
    assert.notDeepEqual(readFileSync(join(committed, "erasure-record", "node-positive.json")), readFileSync(join(regenerated, "erasure-record", "node-positive.json")));
    assert.deepEqual(await compareRegenerated(committed, regenerated), []);
    write(regenerated, erasureVector({ verdict: "accepted" }, ["other"], resigned));
    assert.deepEqual(
      (await compareRegenerated(committed, regenerated)).map((d) => [d.path, d.cause]),
      [["erasure-record/node-positive.json", "verdict"]],
    );
  });
});

describe("v2 pins", () => {
  it("the eleven signer seeds give eleven distinct pairs, each the pin file of its signer, beside the three SLH-DSA pins", () => {
    if (!requirePositiveRuntime()) return;
    assert.deepEqual(listTree(V2_PINS), [...V2_SIGNERS, "issuer-slh-sha2", "issuer-slh-shake", "other-slh-sha2"].map((s) => `${s}.json`).sort());
    const ed = new Set<string>();
    const ml = new Set<string>();
    for (const signer of V2_SIGNERS) {
      const pin = readPinFile(V2_PINS, signer);
      const keys = keysOf(signer);
      assert.equal(pin.ed25519SpkiPem, keys.ed.publicKeyPem, `${signer} ed25519`);
      assert.equal(pin.mlDsa87SpkiPem, keys.ml.publicKeyPem, `${signer} ml-dsa-87`);
      ed.add(pin.ed25519SpkiPem);
      ml.add(pin.mlDsa87SpkiPem);
    }
    assert.equal(ed.size, 11);
    assert.equal(ml.size, 11);
  });

  it("each pin file has the bytes the Go generator writes for its value, which the expected script writes too", () => {
    for (const signer of V2_SIGNERS) {
      const raw = readFileSync(join(V2_PINS, `${signer}.json`));
      assert.equal(formatVectorJson(JSON.parse(raw.toString("utf8"))), raw.toString("utf8"), signer);
    }
    assert.equal(formatVectorJson({ b: "<&>\u2028", a: [], c: {} }), '{\n  "a": [],\n  "b": "\\u003c\\u0026\\u003e\\u2028",\n  "c": {}\n}\n');
  });
});

describe("v2 expected script", () => {
  it("writes the reference expected into each vector file with sorted keys, and a second run changes nothing", (t) => {
    if (!requirePositiveRuntime()) return;
    // A tree of its own with the pins and one vector file, so the files a part commits under v2 do not change the counts.
    const dir = tempDir(t, "cedulon-v2-script-");
    cpSync(V2_PINS, join(dir, "pins"), { recursive: true });
    mkdirSync(join(dir, "erasure-record"));
    const target = join(dir, "erasure-record", "neg-other-pair.json");
    writeFileSync(target, JSON.stringify(erasureVector({ verdict: "accepted" }, ["other"])));
    const run = () =>
      spawnSync(process.execPath, ["--experimental-strip-types", join(root, "tools", "pq-interop", "v2-expected.ts"), dir], { encoding: "utf8", timeout: 120_000 });
    const first = run();
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /v2 expected: 1 written, 0 unchanged/);
    const written = readFileSync(target, "utf8");
    assert.deepEqual(JSON.parse(written).expected, { verdict: "refused", code: "issuer-key-mismatch" });
    assert.equal(written, formatVectorJson(JSON.parse(written)));
    assert.equal(canonicalJson(JSON.parse(written).input), canonicalJson(erasureVector({}, ["other"]).input));
    const second = run();
    assert.equal(second.status, 0, second.stderr);
    assert.match(second.stdout, /v2 expected: 0 written, 1 unchanged/);
    assert.equal(readFileSync(target, "utf8"), written);
  });

  it("refuses a usage without exactly one directory", () => {
    const ran = spawnSync(process.execPath, ["--experimental-strip-types", join(root, "tools", "pq-interop", "v2-expected.ts")], { encoding: "utf8" });
    assert.equal(ran.status, 2);
  });
});

function byOctets(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

describe("v2 single-record files", () => {
  it("commits exactly the files the design note names: erasure 12, disclosure 14, opening 13, retention 11, rail extract 13, effect extract 11, manifest 11, decision record 11, inclusion 11, countersign 11, blinded holder 16, checkpoint-slh 14", () => {
    assert.deepEqual(
      Object.entries(RECORD_FILES).map(([record, files]) => [record, Object.keys(files).length]),
      [
        ["erasure-record", 12],
        ["disclosure-record", 14],
        ["dispute-opening", 13],
        ["recipient-retention", 11],
        ["rail-extract", 13],
        ["effect-extract", 11],
        ["manifest", 11],
        ["decision-record", 11],
        ["inclusion", 11],
        ["countersign", 11],
        ["blinded-holder", 16],
        ["checkpoint-slh", 14],
      ],
    );
    assert.deepEqual(recordInventoryProblems(PQ_V2), []);
  });

  it("reports a file the design note does not name and a named file that is absent", (t) => {
    const dir = tempDir(t, "cedulon-v2-inventory-");
    for (const record of [...Object.keys(RECORD_FILES), "dispute"]) cpSync(join(PQ_V2, record), join(dir, record), { recursive: true });
    writeFileSync(join(dir, "erasure-record", "neg-extra.json"), "{}\n");
    rmSync(join(dir, "disclosure-record", "neg-unheld.json"));
    assert.deepEqual(recordInventoryProblems(dir), ["extra erasure-record/neg-extra.json", "missing disclosure-record/neg-unheld.json"]);
  });

  it("reports every file of a missing record directory", (t) => {
    const dir = tempDir(t, "cedulon-v2-inventory-");
    for (const record of [...Object.keys(RECORD_FILES), "dispute"]) cpSync(join(PQ_V2, record), join(dir, record), { recursive: true });
    rmSync(join(dir, "manifest"), { recursive: true });
    assert.deepEqual(
      recordInventoryProblems(dir),
      Object.keys(RECORD_FILES.manifest!).map((name) => `missing manifest/${name}`).sort(byOctets),
    );
  });

  it("states the design note's result in each file, with the reference's detail where it returns one", () => {
    const counts: Record<string, { accepted: number; refused: number }> = {};
    for (const [record, files] of Object.entries(RECORD_FILES)) {
      counts[record] = { accepted: 0, refused: 0 };
      for (const [name, result] of Object.entries(files)) {
        const rel = `${record}/${name}`;
        const file = readVectorFile(readFileSync(join(PQ_V2, record, name)), rel);
        assert.equal(file.record, record, rel);
        assert.equal(canonicalJson(file.expected), canonicalJson(statedExpected(result)), rel);
        counts[record]![result === "accepted" ? "accepted" : "refused"] += 1;
      }
    }
    assert.deepEqual(counts, {
      "erasure-record": { accepted: 2, refused: 10 },
      "disclosure-record": { accepted: 3, refused: 11 },
      "dispute-opening": { accepted: 3, refused: 10 },
      "recipient-retention": { accepted: 3, refused: 8 },
      "rail-extract": { accepted: 2, refused: 11 },
      "effect-extract": { accepted: 2, refused: 9 },
      manifest: { accepted: 3, refused: 8 },
      "decision-record": { accepted: 2, refused: 9 },
      inclusion: { accepted: 3, refused: 8 },
      countersign: { accepted: 3, refused: 8 },
      "blinded-holder": { accepted: 2, refused: 14 },
      "checkpoint-slh": { accepted: 4, refused: 10 },
    });
  });

  it("the disclosure-record files carry the opening, the three root lists and the held receipt hashes; only neg-no-opening lacks the opening", () => {
    for (const name of Object.keys(RECORD_FILES["disclosure-record"]!)) {
      const rel = `disclosure-record/${name}`;
      const file = readVectorFile(readFileSync(join(PQ_V2, "disclosure-record", name)), rel);
      const roots = file.caller.roots as Json;
      assert.deepEqual(Object.keys(roots).sort(), ["arbiter", "issuer", "payee"], rel);
      for (const list of Object.values(roots)) assert.ok(Array.isArray(list), rel);
      assert.ok(Array.isArray(file.caller.heldReceiptHashes), rel);
      if (name === "neg-no-opening.json") {
        assert.equal(Object.hasOwn(file.evidence, "opening"), false, rel);
        continue;
      }
      const opening = file.evidence.opening as Json;
      assert.deepEqual(Object.keys(opening).sort(), ["claims", "coseHex", "publicKeyPem", "signature"], rel);
    }
  });

  it("sign-node-vector.ts writes every record's node-positive.json with its own signer and an expected member before the expected script runs, and leaves a present one in place", async (t) => {
    if (!requirePositiveRuntime()) return;
    const records = Object.keys(V2_NODE_RECORDS);
    // checkpoint-slh has no Go-signed positive file: the writer writes all of its files.
    assert.deepEqual(records, Object.keys(RECORD_FILES).filter((record) => record !== "checkpoint-slh"));
    const dir = tempDir(t, "cedulon-v2-node-");
    cpSync(V2_PINS, join(dir, "pins"), { recursive: true });
    for (const record of records) {
      mkdirSync(join(dir, record));
      cpSync(join(PQ_V2, record, "positive.json"), join(dir, record, "positive.json"));
    }
    const run = () =>
      spawnSync(process.execPath, ["--experimental-strip-types", join(root, "tools", "pq-interop", "sign-node-vector.ts"), dir], { encoding: "utf8", timeout: 120_000 });
    const first = run();
    assert.equal(first.status, 0, first.stderr);
    const written = new Map<string, Buffer>();
    for (const record of records) {
      const rel = `${record}/node-positive.json`;
      const bytes = readFileSync(join(dir, record, "node-positive.json"));
      written.set(rel, bytes);
      const raw = JSON.parse(bytes.toString("utf8")) as Json;
      assert.ok(Object.hasOwn(raw, "expected"), rel);
      assert.equal(raw.expected, null, rel);
      assert.equal(bytes.toString("utf8"), formatVectorJson(raw), rel);
      const file = readVectorFile(bytes, rel);
      const positive = readVectorFile(readFileSync(join(dir, record, "positive.json")), `${record}/positive.json`);
      assert.equal(canonicalJson(file.caller), canonicalJson(positive.caller), rel);
      const row = V2_NODE_RECORDS[record]!;
      const { [row.evidence]: nodeRecord, ...nodeRest } = file.evidence as Json;
      const { [row.evidence]: goRecord, ...goRest } = positive.evidence as Json;
      assert.equal(canonicalJson(nodeRest), canonicalJson(goRest), rel);
      const nodeClassic = nodeClassicOf(row, nodeRecord as Json) as Json;
      const goClassic = nodeClassicOf(row, goRecord as Json) as Json;
      if (row.claims !== null) assert.equal(canonicalJson(nodeClassic[row.claims]), canonicalJson(goClassic[row.claims]), rel);
      assert.deepEqual(Object.keys(nodeRecord as Json).sort(), Object.keys(goRecord as Json).sort(), rel);
      assert.deepEqual(Object.keys(nodeClassic).sort(), Object.keys(goClassic).sort(), rel);
      if (row.keyMember !== null) assert.equal(nodeClassic[row.keyMember], readPinFile(V2_PINS, row.signer).ed25519SpkiPem, rel);
      assert.ok(row.pqMembers.length > 0, rel);
      for (const member of row.pqMembers) {
        assert.equal(typeof memberAt(nodeRecord, member), "string", `${rel}: ${member}`);
        assert.notEqual(memberAt(nodeRecord, member), memberAt(goRecord, member), `${rel}: ${member}`);
      }
    }
    const second = run();
    assert.equal(second.status, 0, second.stderr);
    for (const [rel, bytes] of written) assert.deepEqual(readFileSync(join(dir, ...rel.split("/"))), bytes, rel);
    const { written: filled } = await writeExpected(dir);
    const slhFiles = Object.keys(RECORD_FILES["checkpoint-slh"]!).map((name) => `checkpoint-slh/${name}`);
    assert.deepEqual(filled, [...records.map((record) => `${record}/node-positive.json`), ...slhFiles].sort(byOctets));
    for (const rel of slhFiles) {
      const file = readVectorFile(readFileSync(join(dir, ...rel.split("/"))), rel);
      assert.deepEqual(file.expected, statedExpected(RECORD_FILES["checkpoint-slh"]![rel.slice("checkpoint-slh/".length)]!), rel);
    }
    for (const record of records) {
      const file = readVectorFile(readFileSync(join(dir, record, "node-positive.json")), `${record}/node-positive.json`);
      assert.deepEqual(file.expected, { verdict: "accepted" });
    }
  });
});

/** The twelve sealed files and the result each one states. */
const SEALED_RESULTS: Readonly<Record<string, string>> = Object.freeze({
  "positive.json": "opened",
  "positive-holder.json": "opened",
  "neg-pq-absent.json": "pq-signature-missing",
  "neg-ciphertext.json": "disclosure-open-failed",
  "neg-aad.json": "disclosure-open-failed",
  "neg-kid.json": "disclosure-kid",
  "neg-statement-hash.json": "disclosure-statement-hash",
  "neg-alg.json": "disclosure-alg",
  "neg-detached.json": "disclosure-encoding",
  "neg-holder-missing.json": "pq-signature-missing",
  "neg-holder-changed.json": "pq-signature-bad",
  "neg-issuer-payload.json": "disclosure-encoding",
});

describe("v2 sealed files", () => {
  it("commits exactly the twelve sealed files, two opened and ten refused", () => {
    assert.deepEqual(
      listTree(PQ_V2).filter((rel) => rel.startsWith("sealed/")),
      SEALED_VECTORS,
    );
    assert.deepEqual(Object.keys(SEALED_RESULTS).map((name) => `sealed/${name}`).sort(byOctets), [...SEALED_VECTORS]);
    let opened = 0;
    let refused = 0;
    for (const [name, result] of Object.entries(SEALED_RESULTS)) {
      const rel = `sealed/${name}`;
      const file = readVectorFile(readFileSync(join(PQ_V2, "sealed", name)), rel);
      assert.equal(file.record, "sealed", rel);
      assert.equal(file.verify, "openSealedDisclosure", rel);
      if (result === "opened") {
        const expected = file.expected as Json;
        assert.equal(expected.verdict, "opened", rel);
        const receipts = (expected.receipts as unknown[]).length;
        assert.equal((expected.plaintexts as unknown[]).length, receipts, rel);
        assert.equal(receipts, name === "positive.json" ? 2 : 1, rel);
        opened += 1;
      } else {
        assert.equal(canonicalJson(file.expected), canonicalJson({ verdict: "refused", code: result }), rel);
        refused += 1;
      }
    }
    assert.deepEqual({ files: opened + refused, opened, refused }, { files: 12, opened: 2, refused: 10 });
  });

  it("opens both sealed objects of the positive file, and refuses the presented record as disclosure-encoding", async () => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const rel = "sealed/positive.json";
    const file = readVectorFile(readFileSync(join(PQ_V2, "sealed", "positive.json")), rel);
    const caller = buildCaller(file);
    const facts = sealedRecordFacts(file.evidence, caller);
    const recordPolicy = caller.recordPolicy as HybridPolicy;
    const input = {
      recordPolicy,
      receiptPolicy: caller.receiptPolicy as HybridPolicy,
      kemStatementHash: caller.kemStatementHash as string,
      recipientPrivateKey: new Uint8Array(caller.recipientSeed as Uint8Array),
      sealed: file.evidence.sealed as readonly unknown[],
    };
    const opened = await openSealedDisclosure({ ...input, record: facts });
    assert.equal(opened.ok, true, opened.ok ? "" : opened.code);
    if (!opened.ok) return;
    const expected = file.expected as Json;
    assert.deepEqual(opened.receipts, expected.receipts);
    const plaintexts = expected.plaintexts as { receiptHash: string; plaintextHex: string }[];
    assert.equal(plaintexts.length, facts.receiptHashes.length);
    const kemStatementHash = Buffer.from(caller.kemStatementHash as string, "hex");
    const externalAad = Buffer.from(facts.disclosureRecordHash, "hex");
    for (let i = 0; i < input.sealed.length; i += 1) {
      const kept: { payload: Uint8Array | null } = { payload: null };
      const envelope = verifyHybridEnvelopeWithPair(input.sealed[i], recordPolicy, "receipt", CTY_SEALED_DISCLOSURE, (payload) => {
        kept.payload = new Uint8Array(payload);
        return null;
      });
      assert.equal(envelope.ok, true, rel);
      assert.ok(kept.payload !== null);
      const plain = await openEncrypt0(kept.payload!, {
        recipientPrivateKey: input.recipientPrivateKey,
        kid: facts.recipient,
        kemStatementHash,
        receiptHash: Buffer.from(facts.receiptHashes[i]!, "hex"),
        externalAad,
      });
      assert.equal(plain.ok, true, rel);
      if (!plain.ok) return;
      assert.equal(Buffer.from(plain.plaintext).toString("hex"), plaintexts[i]!.plaintextHex, facts.receiptHashes[i]);
      assert.equal(plaintexts[i]!.receiptHash, facts.receiptHashes[i]);
    }
    const presented = await openSealedDisclosure({ ...input, record: file.evidence.record as typeof facts });
    assert.equal(presented.ok, false);
    if (!presented.ok) assert.equal(presented.code, "disclosure-encoding");
  });

  it("opens the compact holder file: one receipt, its plaintext, and the holder half", async () => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const { file, opened } = await openCommittedSealed("positive-holder.json");
    await checkExpected(file);
    assert.equal(opened.ok, true, opened.ok ? "" : opened.code);
    if (!opened.ok) return;
    const expected = file.expected as Json;
    assert.equal((expected.receipts as unknown[]).length, 1);
    assert.deepEqual(opened.receipts, expected.receipts);
    const plaintexts = expected.plaintexts as { plaintextHex: string }[];
    assert.equal(plaintexts.length, 1);
    assert.equal(plaintexts[0]!.plaintextHex.length % 2048, 0);
    const receipt = opened.receipts[0] as { presentation: { receipt: { holderPqCoseHex?: string } } };
    assert.equal(typeof receipt.presentation.receipt.holderPqCoseHex, "string");
    assert.notEqual(receipt.presentation.receipt.holderPqCoseHex, "");
  });

  it("refuses a two-element plaintext of a receipt that names claim -71101 as pq-signature-missing", async () => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const { file, opened } = await openCommittedSealed("neg-holder-missing.json");
    await checkExpected(file);
    assert.equal(opened.ok, false);
    if (!opened.ok) assert.equal(opened.code, "pq-signature-missing");
  });

  it("refuses a changed holder half as pq-signature-bad", async () => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const { file, opened } = await openCommittedSealed("neg-holder-changed.json");
    await checkExpected(file);
    assert.equal(opened.ok, false);
    if (!opened.ok) assert.equal(opened.code, "pq-signature-bad");
  });

  it("refuses an issuer half whose payload is not null as disclosure-encoding", async () => {
    if (!requirePositiveRuntime()) return;
    if (!requirePositiveHpkeRuntime()) return;
    const { file, opened } = await openCommittedSealed("neg-issuer-payload.json");
    await checkExpected(file);
    assert.equal(opened.ok, false);
    if (!opened.ok) assert.equal(opened.code, "disclosure-encoding");
  });
});

async function openCommittedSealed(name: string) {
  const rel = `sealed/${name}`;
  const file = readVectorFile(readFileSync(join(PQ_V2, "sealed", name)), rel);
  const caller = buildCaller(file);
  const facts = sealedRecordFacts(file.evidence, caller);
  const opened = await openSealedDisclosure({
    record: facts,
    recordPolicy: caller.recordPolicy as HybridPolicy,
    receiptPolicy: caller.receiptPolicy as HybridPolicy,
    kemStatementHash: caller.kemStatementHash as string,
    recipientPrivateKey: new Uint8Array(caller.recipientSeed as Uint8Array),
    sealed: file.evidence.sealed as readonly unknown[],
  });
  return { file, opened };
}

describe("v2 dispute files", () => {
  const read = (rel: string) => readVectorFile(readFileSync(join(PQ_V2, ...rel.split("/"))), rel);

  it("commits exactly the eight dispute chain files the design note lists: two accepted, five refused, one finding only", () => {
    assert.deepEqual(DISPUTE_VECTORS, [
      "dispute/claims-exceed.json",
      "dispute/neg-opening-hash.json",
      "dispute/neg-opening-stripped.json",
      "dispute/neg-recipient.json",
      "dispute/neg-retention-hash.json",
      "dispute/neg-retention-signer.json",
      "dispute/no-retention.json",
      "dispute/positive.json",
    ]);
    assert.deepEqual(listTree(PQ_V2).filter((rel) => rel.startsWith("dispute/")), [...DISPUTE_VECTORS]);
    const counts = { accepted: 0, refused: 0, findingOnly: 0 };
    for (const rel of DISPUTE_VECTORS) {
      const file = read(rel);
      assert.equal(file.record, "dispute", rel);
      assert.equal(file.verify, "verifyDisputeHybrid", rel);
      const stated = DISPUTE_REPORTS[rel.slice("dispute/".length)]!;
      assert.equal(canonicalJson(file.expected), canonicalJson(stated), rel);
      if (stated.ok) counts.accepted += 1;
      else if (Object.hasOwn(stated, "refused")) counts.refused += 1;
      else counts.findingOnly += 1;
    }
    assert.deepEqual(counts, { accepted: 2, refused: 5, findingOnly: 1 });
  });

  it("claims-exceed.json states ok false, an unconditional guarantee, one finding, and no refused member", () => {
    const expected = read("dispute/claims-exceed.json").expected as Json;
    assert.equal(expected.ok, false);
    assert.equal(expected.guarantee, "unconditional");
    assert.deepEqual(expected.findings, ["recipient-claims-exceed-check"]);
    assert.equal(Object.hasOwn(expected, "refused"), false);
  });

  it("keeps dispute out of the single-record and Node signing tables, and reports a Node-signed dispute file and a missing chain file", (t) => {
    assert.equal(Object.hasOwn(RECORD_FILES, "dispute"), false);
    assert.equal(Object.hasOwn(V2_NODE_RECORDS, "dispute"), false);
    const dir = tempDir(t, "cedulon-v2-dispute-inventory-");
    for (const record of [...Object.keys(RECORD_FILES), "dispute"]) cpSync(join(PQ_V2, record), join(dir, record), { recursive: true });
    assert.deepEqual(recordInventoryProblems(dir), []);
    writeFileSync(join(dir, "dispute", "node-positive.json"), readFileSync(join(PQ_V2, "dispute", "positive.json")));
    rmSync(join(dir, "dispute", "claims-exceed.json"));
    assert.deepEqual(recordInventoryProblems(dir), ["extra dispute/node-positive.json", "missing dispute/claims-exceed.json"]);
    rmSync(join(dir, "dispute"), { recursive: true });
    assert.deepEqual(recordInventoryProblems(dir), DISPUTE_VECTORS.map((rel) => `missing ${rel}`).sort(byOctets));
  });

  it("each chain carries the opening, the record and the caller's trust; only no-retention.json lacks the retention, and the stripped opening has no pqCoseHex", () => {
    for (const rel of DISPUTE_VECTORS) {
      const file = read(rel);
      const evidence = Object.keys(file.evidence).sort(byOctets);
      assert.deepEqual(evidence, rel === "dispute/no-retention.json" ? ["disclosure", "opening"] : ["disclosure", "opening", "retention"], rel);
      assert.deepEqual(Object.keys(file.caller).sort(byOctets), ["heldReceiptHashes", "policy", "recipientPolicy", "roots"], rel);
      assert.equal(Object.hasOwn(file.evidence.opening as Json, "pqCoseHex"), rel !== "dispute/neg-opening-stripped.json", rel);
    }
  });

  it("the reference reads recipientPolicy from the caller only: without it, the positive chain is refused as retention-signature", async () => {
    if (!requirePositiveRuntime()) return;
    const doc = JSON.parse(readFileSync(join(PQ_V2, "dispute", "positive.json"), "utf8")) as Json;
    delete ((doc.input as Json).caller as Json).recipientPolicy;
    const file = readVectorFile(bytesOf(doc), "dispute/positive.json");
    assert.deepEqual(await referenceExpected(file), { ok: false, guarantee: "conditional", refused: "retention-signature", findings: [], warnings: [] });
  });

  it("a recipientPolicy carried in the evidence fails the file; it is never a verdict", () => {
    const doc = JSON.parse(readFileSync(join(PQ_V2, "dispute", "positive.json"), "utf8")) as Json;
    ((doc.input as Json).evidence as Json).recipientPolicy = ((doc.input as Json).caller as Json).recipientPolicy;
    faultOf(() => readVectorFile(bytesOf(doc), "dispute/positive.json"), "evidence-unknown", "input.evidence.recipientPolicy");
  });
});
