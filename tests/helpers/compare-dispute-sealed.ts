/**
 * Compares `verifyDisputeSealed` of this tree with the same function of
 * another built tree, for example the tag v0.23.0:
 *
 *  1. on every case of the dispute corpus (`dispute-structured-corpus.ts`),
 *     presented plain and behind logging proxies, with no sealed object and
 *     options that are not an object, as the compatibility test calls it;
 *  2. on a set of cases with real sealed objects and real HPKE options: one
 *     dispute whose record lists two receipts, sealed by this tree's
 *     `sealDisclosure` for the recipient's KEM key, then opened, or refused,
 *     with one change per case. Each case runs with the input plain and
 *     behind a logging proxy.
 *
 * Each comparison checks the whole result (its members, the report, the
 * refusal's code and detail, the opened receipts) and the read log of the
 * input.
 *
 *   node --experimental-strip-types tests/helpers/compare-dispute-sealed.ts <packages-dir>
 *
 * `packages-dir` is the other tree's `packages` directory, built with
 * `npm run build:packages` and with its dependencies installed. The signed
 * and sealed material is made once, by this tree; each tree verifies under
 * policies built by its own `createHybridPolicy` from the same pairs. Prints
 * each difference and the counts; exits 1 when any comparison differs.
 *
 * The runtime is checked before any key is made: the material needs ML-DSA-87
 * and the HPKE suite (Node 24.7 or later). On an older runtime the script
 * makes no key, compares nothing, says so on stderr and exits 0; with
 * CEDULON_REQUIRE_PQ=1 it fails instead, as the tests do.
 */
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";

import { pemPqSigner, pemSigner, type HybridPin, type HybridPolicy } from "@cedulon/cose";
import { MemoryRecipientHistory, MemorySenderHistory, sealDisclosure, type HybridRecord } from "@cedulon/disclosure-hpke";
import {
  disclosureRecordHash,
  disputeOpeningHash,
  keyThumbprint,
  signDisclosureRecord,
  signDisputeOpening,
  signHybridBlindedReceipt,
  signRecipientRetention,
  type DisclosureClaims,
  type DisclosureRecord,
} from "@cedulon/receipts";

import { ed25519Pair, mlDsa87Pair, receiptClaims, requirePositiveRuntime } from "../pq-fixtures.ts";
import {
  DAY,
  DISPUTE,
  NOW,
  OTHER_DISPUTE,
  OTHER_OPENING,
  acceptedStatus,
  bytesOf,
  checkOptions,
  checked,
  holder,
  provePossession,
  type KeyHolder,
  type Party,
} from "./disclosure-hpke-kem.ts";
import { requirePositiveHpkeRuntime } from "./disclosure-hpke.ts";

type Sealed = (input: unknown, sealed: unknown, options: unknown) => Promise<Record<string, unknown>>;
type CreatePolicy = (config: unknown) => { ok: boolean; policy?: unknown; code?: string };

const otherDir = process.argv[2];
if (otherDir === undefined || otherDir === "") {
  process.stderr.write("usage: compare-dispute-sealed.ts <packages-dir of the other built tree>\n");
  process.exit(2);
}

const corpus = await import("./dispute-structured-corpus.ts");
const hereHpke = (await import("@cedulon/disclosure-hpke")) as unknown as { verifyDisputeSealed: Sealed };
const hereCose = (await import("@cedulon/cose")) as unknown as { createHybridPolicy: CreatePolicy };
const distOf = (name: string): string => pathToFileURL(join(otherDir, name, "dist", "index.js")).href;
const thereHpke = (await import(distOf("disclosure-hpke"))) as { verifyDisputeSealed: Sealed };
const thereCose = (await import(distOf("cose"))) as { createHybridPolicy: CreatePolicy };

type Side = { name: "here" | "there"; sealed: Sealed; create: CreatePolicy };
const sides: readonly Side[] = [
  { name: "here", sealed: hereHpke.verifyDisputeSealed, create: hereCose.createHybridPolicy },
  { name: "there", sealed: thereHpke.verifyDisputeSealed, create: thereCose.createHybridPolicy },
];

function versionOf(dir: string): string {
  return (JSON.parse(readFileSync(join(dir, "disclosure-hpke", "package.json"), "utf8")) as { version: string }).version;
}

function policyFrom(side: Side, issuerId: string, pins: readonly HybridPin[]): HybridPolicy {
  const created = side.create({ mode: "hybrid", issuerId, receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(`${side.name}: createHybridPolicy refused the pair: ${created.code}`);
  return created.policy as HybridPolicy;
}

/** The sealed result as plain data: its members, the report, the refusal's code and detail, the receipts. */
function normal(result: Record<string, unknown>): unknown {
  const refusal = result.refusal as { code: string; detail: string } | null | undefined;
  return {
    keys: Object.keys(result),
    frozen: Object.isFrozen(result),
    ok: result.ok,
    report: JSON.parse(JSON.stringify(result.report)) as unknown,
    refusal: refusal === undefined ? "absent" : refusal === null ? null : { code: refusal.code, detail: refusal.detail },
    receipts: result.receipts === undefined ? "absent" : (JSON.parse(JSON.stringify(result.receipts)) as unknown),
  };
}

let comparisons = 0;
let differences = 0;
function compare(id: string, here: { result: unknown; log: readonly string[] }, there: { result: unknown; log: readonly string[] }): void {
  comparisons += 1;
  const sameResult = isDeepStrictEqual(here.result, there.result);
  const sameLog = isDeepStrictEqual(here.log, there.log);
  if (sameResult && sameLog) return;
  differences += 1;
  const what = [sameResult ? "" : "result", sameLog ? "" : "reads"].filter((x) => x !== "").join(" and ");
  process.stdout.write(`difference ${id}: ${what}\n`);
}

// 1. The dispute corpus, with no sealed object and options that are not an object.
type CorpusCounts = { cases: number; comparisons: number; encoding: number; opened: number; differences: number };

/** Makes the corpus material, ML-DSA-87 keys included, and compares every case on both sides. */
async function compareCorpus(): Promise<CorpusCounts> {
  const m = corpus.makeMaterial();
  const corpusPin = { ed25519Spki: m.issuer.publicKeyPem, mlDsa87Spki: m.pq.publicKeyPem };
  const corpusPolicy = new Map(sides.map((side) => [side.name, policyFrom(side, "dispute-structured", [corpusPin])]));

  /** A copy of a case's plain tree with the material's policy replaced by `policy`. */
  function withPolicy(value: unknown, policy: unknown): unknown {
    if (value === m.policy) return policy;
    if (value === null || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map((item) => withPolicy(item, policy));
    if (Object.getPrototypeOf(value) !== Object.prototype) return value;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) out[key] = withPolicy((value as Record<string, unknown>)[key], policy);
    return out;
  }

  const cases = corpus.buildCorpus(m);
  let corpusOpened = 0;
  let corpusEncoding = 0;
  for (const c of cases) {
    for (const proxy of [false, true]) {
      const runs = [];
      for (const side of sides) {
        const policy = corpusPolicy.get(side.name)!;
        const presented = { ...c, tree: withPolicy(c.tree, policy) };
        const outcome = corpus.runDispute(presented, policy, proxy, (input) => side.sealed(input, [], null));
        runs.push({ result: normal(await outcome.result), log: outcome.log });
      }
      const here = runs[0]!.result as { ok: boolean; refusal: unknown };
      if (here.ok) corpusOpened += 1;
      if (here.refusal !== null && here.refusal !== "absent") corpusEncoding += 1;
      compare(`${c.id} ${proxy ? "proxied" : "plain"}`, runs[0]!, runs[1]!);
    }
  }
  return { cases: cases.length, comparisons, encoding: corpusEncoding, opened: corpusOpened, differences };
}

// 2. Real sealed objects and real HPKE options.
type Keys = { publicKeyPem: string; privateKeyPem: string };
type Member = Party & { ed: Keys };

function member(): Member {
  const ed = ed25519Pair();
  const pq = mlDsa87Pair();
  return {
    ed,
    signer: pemSigner(ed.privateKeyPem, ed.publicKeyPem),
    pqSigner: pemPqSigner(pq.privateKeyPem, pq.publicKeyPem),
    pin: { ed25519Spki: ed.publicKeyPem, mlDsa87Spki: pq.publicKeyPem },
    thumbprint: keyThumbprint(ed.publicKeyPem),
  };
}

const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];
const RETENTION_UNTIL = NOW + 30 * DAY;

type Policies = { record: HybridPolicy; receipt: HybridPolicy };
type RealCase = {
  id: string;
  /** The options are the recipient's own, valid for this dispute and record. */
  validOptions: boolean;
  input?: (p: Policies) => Record<string, unknown>;
  sealed?: readonly unknown[];
  options?: (p: Policies) => Record<string, unknown>;
};

/** Logs every trap on the input; the members' values are not wrapped. */
function logged(target: Record<string, unknown>, log: string[]): Record<string, unknown> {
  return new Proxy(target, {
    get(t, key, receiver) {
      log.push(`get ${String(key)}`);
      return Reflect.get(t, key, receiver);
    },
    getOwnPropertyDescriptor(t, key) {
      log.push(`descriptor ${String(key)}`);
      return Reflect.getOwnPropertyDescriptor(t, key);
    },
    ownKeys(t) {
      log.push("ownKeys");
      return Reflect.ownKeys(t);
    },
    has(t, key) {
      log.push(`has ${String(key)}`);
      return Reflect.has(t, key);
    },
    getPrototypeOf(t) {
      log.push("prototype");
      return Reflect.getPrototypeOf(t);
    },
  });
}

type RealCounts = { cases: number; comparisons: number; valid: number; opened: number; differences: number; codes: readonly string[] };

/** Makes the members' keys, ML-DSA-87 included, signs and seals the material, and compares every real case on both sides. */
async function compareRealSealed(): Promise<RealCounts> {
  const before = { comparisons, differences };
  const issuer = member();
  const sender = member();
  const recipient = member();
  const stranger = member();
  const holderKeys = ed25519Pair();
  const issuedOne = () => signHybridBlindedReceipt(receiptClaims(), issuer.signer, holderKeys.publicKeyPem, issuer.pqSigner);
  const a = issuedOne();
  const b = issuedOne();
  const hashes = [a.receiptHash, b.receiptHash].sort();
  const rows = hashes.map((hash) => ({ receiptHash: hash, claims: hash === a.receiptHash ? ["payee", "amount"] : ["amount"] }));
  const opening = signDisputeOpening(
    { disputeId: DISPUTE, receiptHashes: hashes, opener: sender.thumbprint, parties: [recipient.thumbprint], claims: rows, checks: ["manifest-terms"] },
    sender.ed.privateKeyPem,
    sender.ed.publicKeyPem,
  );
  const openingHash = disputeOpeningHash(opening);
  const recordOf = (over: Partial<DisclosureClaims>): DisclosureRecord =>
    signDisclosureRecord(
      {
        disputeId: DISPUTE,
        recipient: recipient.thumbprint,
        receiptHashes: hashes,
        claims: rows,
        createdMs: NOW,
        retentionUntilMs: RETENTION_UNTIL,
        openingHash,
        ...over,
      },
      sender.signer,
      sender.pqSigner,
    );
  const record = recordOf({});
  const otherRecord = recordOf({ createdMs: NOW + 1000 });
  const retentionOf = (r: DisclosureRecord) =>
    signRecipientRetention(
      {
        thumbprint: recipient.thumbprint,
        disputeId: DISPUTE,
        claims: ["amount"],
        retentionUntilMs: RETENTION_UNTIL,
        checks: ["manifest-terms"],
        disclosureHash: disclosureRecordHash(r),
      },
      recipient.ed.privateKeyPem,
      recipient.ed.publicKeyPem,
    );
  const retention = retentionOf(record);
  const roots = { issuerRootPem: [sender.ed.publicKeyPem], payeeRootPem: [recipient.ed.publicKeyPem], arbiterPem: [] };
  const openingOctets = bytesOf(openingHash);
  const fresh = (p: Party, over: { disputeId?: string; openingHash?: Uint8Array } = {}): Promise<KeyHolder> =>
    holder(new MemoryRecipientHistory(), p, { disputeId: DISPUTE, openingHash: openingOctets, ...over });

  const recipients = new MemoryRecipientHistory();
  const own = await holder(recipients, recipient, { disputeId: DISPUTE, openingHash: openingOctets });
  const keys = {
    own,
    second: await fresh(recipient),
    stranger: await fresh(stranger),
    otherDispute: await fresh(recipient, { disputeId: OTHER_DISPUTE }),
    otherOpening: await fresh(recipient, { openingHash: OTHER_OPENING }),
  };
  const history = new MemorySenderHistory();
  const statement = checked(own.statement, checkOptions(recipient, { disputeId: DISPUTE, openingHash: openingOctets }));
  await provePossession(history, recipients, own, statement);
  const status = await acceptedStatus(history, recipient, statement);
  const sealedResult = await sealDisclosure(history, {
    record: {
      recipient: recipient.thumbprint,
      disclosureRecordHash: disclosureRecordHash(record),
      receiptHashes: hashes,
      claims: rows,
      retentionUntilMs: RETENTION_UNTIL,
      pair: { edKey: createPublicKey(sender.pin.ed25519Spki), pqKey: createPublicKey(sender.pin.mlDsa87Spki) },
    },
    disputeId: DISPUTE,
    openingHash,
    recipientRetentionUntilMs: RETENTION_UNTIL,
    receipts: rows.map((row) => {
      const r = row.receiptHash === a.receiptHash ? a : b;
      return { receiptHash: r.receiptHash, issued: r.issued, pqCoseHex: r.pqCoseHex, disclosures: row.claims.map((name) => r.disclosures[HIDEABLE.indexOf(name)]!) };
    }),
    receiptPolicy: policyFrom(sides[0]!, "dispute-sealed", [issuer.pin]),
    holder: pemSigner(holderKeys.privateKeyPem, holderKeys.publicKeyPem),
    kemStatement: own.statement,
    kemPins: [recipient.pin],
    status,
    signer: sender.signer,
    pqSigner: sender.pqSigner,
    clock: () => NOW,
  });
  if (!sealedResult.ok) throw new Error(`sealDisclosure refused: ${sealedResult.code}: ${sealedResult.detail}`);
  const [first, second] = sealedResult.sealed as readonly HybridRecord[];

  const inputOf = (p: Policies, over: Record<string, unknown> = {}): Record<string, unknown> => ({
    opening,
    disclosure: record,
    retention,
    pins: roots,
    heldReceiptHashes: hashes,
    policy: p.record,
    ...over,
  });
  const optionsOf = (p: Policies, key: KeyHolder, over: Record<string, unknown> = {}): Record<string, unknown> => ({
    receiptPolicy: p.receipt,
    kemStatement: key.statement,
    kemPins: [key.party.pin],
    recipientPrivateKey: key.privateKey,
    ...over,
  });
  const REAL: readonly RealCase[] = [
    { id: "accepted with retention", validOptions: true },
    {
      id: "accepted without retention (conditional)",
      validOptions: true,
      input: (p) => {
        const { retention: _r, ...rest } = inputOf(p);
        return rest;
      },
    },
    { id: "objects in reverse order", validOptions: true, sealed: [second, first] },
    { id: "one object only", validOptions: true, sealed: [first] },
    { id: "one object twice", validOptions: true, sealed: [first, first] },
    { id: "empty sealed list", validOptions: true, sealed: [] },
    { id: "objects sealed for another record of the dispute", validOptions: true, input: (p) => inputOf(p, { disclosure: otherRecord, retention: retentionOf(otherRecord) }) },
    { id: "object without its ML-DSA-87 half", validOptions: true, sealed: [{ hybrid: 1, receipt: first!.receipt }, second] },
    { id: "receipt policy that pins the sender", validOptions: false, options: (p) => optionsOf(p, own, { receiptPolicy: p.record }) },
    { id: "second statement and key of the recipient", validOptions: false, options: (p) => optionsOf(p, keys.second) },
    { id: "own statement with the second key's private key", validOptions: false, options: (p) => optionsOf(p, own, { recipientPrivateKey: keys.second.privateKey }) },
    { id: "statement for another dispute", validOptions: false, options: (p) => optionsOf(p, keys.otherDispute) },
    { id: "statement for another opening", validOptions: false, options: (p) => optionsOf(p, keys.otherOpening) },
    { id: "another recipient's statement under its pins", validOptions: false, options: (p) => optionsOf(p, keys.stranger) },
    { id: "kemPins of another party", validOptions: false, options: (p) => optionsOf(p, own, { kemPins: [stranger.pin] }) },
    { id: "31-octet private key", validOptions: false, options: (p) => optionsOf(p, own, { recipientPrivateKey: own.privateKey.subarray(0, 31) }) },
    {
      id: "absent kemStatement",
      validOptions: false,
      options: (p) => {
        const { kemStatement: _s, ...rest } = optionsOf(p, own);
        return rest;
      },
    },
  ];


  const policies = new Map(
    sides.map((side) => [side.name, { record: policyFrom(side, "dispute-sealed", [sender.pin]), receipt: policyFrom(side, "dispute-sealed", [issuer.pin]) }]),
  );
  let realOpened = 0;
  let realValid = 0;
  const realCodes: string[] = [];
  for (const c of REAL) {
    for (const proxy of [false, true]) {
      const runs = [];
      for (const side of sides) {
        const p = policies.get(side.name)!;
        const log: string[] = [];
        const plain = c.input === undefined ? inputOf(p) : c.input(p);
        const input = proxy ? logged(plain, log) : plain;
        const result = await side.sealed(input, c.sealed ?? [first, second], c.options === undefined ? optionsOf(p, own) : c.options(p));
        runs.push({ result: normal(result), log });
      }
      const here = runs[0]!.result as { ok: boolean; refusal: { code: string } | null | "absent" };
      if (!proxy) {
        if (here.ok) realOpened += 1;
        if (c.validOptions) realValid += 1;
        realCodes.push(`${c.id}: ${here.ok ? "opened" : here.refusal === null || here.refusal === "absent" ? "dispute refused" : here.refusal.code}`);
      }
      compare(`real: ${c.id} ${proxy ? "proxied" : "plain"}`, runs[0]!, runs[1]!);
    }
  }
  return {
    cases: REAL.length,
    comparisons: comparisons - before.comparisons,
    valid: realValid,
    opened: realOpened,
    differences: differences - before.differences,
    codes: realCodes,
  };
}

/** The runtime check comes first; no key is made unless it passes. */
async function main(): Promise<number> {
  if (!(requirePositiveRuntime() && requirePositiveHpkeRuntime())) {
    process.stderr.write(`compare-dispute-sealed: Node ${process.versions.node} has no ML-DSA-87 or HPKE suite; no key was made, nothing was compared\n`);
    return 0;
  }
  const c = await compareCorpus();
  const r = await compareRealSealed();
  process.stdout.write(
    `verifyDisputeSealed: this tree ${versionOf(join(import.meta.dirname, "..", "..", "packages"))}, other tree ${versionOf(otherDir!)}\n` +
      `corpus: ${c.cases} cases, ${c.comparisons} comparisons (${c.cases} plain, ${c.cases} proxied), ` +
      `${c.encoding} reached the options (disclosure-encoding), ${c.opened} opened, ${c.differences} differences\n` +
      `real sealed objects: ${r.cases} cases, ${r.comparisons} comparisons (${r.cases} plain, ${r.cases} proxied), ` +
      `${r.valid} with the recipient's valid options, ${r.opened} opened, ${r.differences} differences\n` +
      r.codes.map((line) => `  ${line}\n`).join("") +
      `total: ${comparisons} comparisons, ${differences} differences\n`,
  );
  return differences === 0 ? 0 : 1;
}

process.exit(await main());
