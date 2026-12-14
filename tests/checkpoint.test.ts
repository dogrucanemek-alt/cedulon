import { TEST_HASH, TEST_HASH_OTHER } from "./hash-fixtures.ts";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { audit } from "@cedulon/audit";
import { CTY_CHECKPOINT, fixtureEd25519Pems, signCoseSign1 } from "@cedulon/cose";
import { NONCE_MIN_BYTES, generateReceiptKeys, signReceipt, type SpendReceiptClaims } from "@cedulon/receipts";
import {
  MemoryTransparencyService,
  anchorCheckpoint,
  anchorReceipt,
  buildCheckpointClaims,
  checkpointHash,
  checkpointToCbor,
  findCheckpointChainBreak,
  findEquivocation,
  signCheckpoint,
  verifiedStructuralClaims,
  verifyCheckpoint,
  verifyCheckpointIgnoringFurtherLabels,
  verifyCheckpointUnderPin,
  type CheckpointClaims,
  type SignedCheckpoint,
} from "@cedulon/checkpoint";

function sampleClaims(nonce: string, amount = "1"): SpendReceiptClaims {
  return {
    payer: "p",
    payee: "q",
    amount,
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: nonce,
    timestampMs: 1_700_000_000_000,
    nonce: nonce.padEnd(NONCE_MIN_BYTES, "-"),
    prevReceiptHash: null,
    outcome: "settled",
  };
}

describe("epoch checkpoints", () => {
  it("RED then GREEN: checkpoint byte tamper fails verify", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), k.privateKeyPem, k.publicKeyPem);
    const claims = buildCheckpointClaims(1, [receipt], 1, 2, null);
    const signed = signCheckpoint(claims, k.privateKeyPem, k.publicKeyPem);
    assert.equal(verifyCheckpoint(signed), true);
    const raw = Buffer.from(signed.coseHex, "hex");
    raw[raw.length - 1] ^= 0x01;
    const tampered = { ...signed, coseHex: raw.toString("hex") };
    assert.equal(verifyCheckpoint(tampered), false);
    assert.equal(verifyCheckpoint(signed), true);
  });

  it("a signed checkpoint whose chainHeadHash is not 64 lowercase hex does not verify", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-hash"), k.privateKeyPem, k.publicKeyPem);
    const claims = { ...buildCheckpointClaims(1, [receipt], 1, 2, null), chainHeadHash: "NOT-A-HASH" };
    assert.throws(() => signCheckpoint(claims, k.privateKeyPem, k.publicKeyPem), /malformed-chain-head-hash/);
    const cose = signCoseSign1(checkpointToCbor(claims), k.privateKeyPem, CTY_CHECKPOINT);
    const signed = {
      claims,
      publicKeyPem: k.publicKeyPem,
      encoding: "cose" as const,
      coseHex: Buffer.from(cose).toString("hex"),
    };
    assert.equal(verifyCheckpoint(signed), false);
    assert.equal(verifyCheckpoint(signed, k.publicKeyPem), false);
  });

  it("a usable pin names a bad chainHeadHash as grammar, not as a different key", () => {
    const k = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-upper"), k.privateKeyPem, k.publicKeyPem);
    const signed = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1_700_000_000_000, 1_700_003_600_000, null),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const head = signed.claims.chainHeadHash;
    assert.equal(typeof head, "string");
    const dirty = { ...signed, claims: { ...signed.claims, chainHeadHash: head!.toUpperCase() } };
    const report = audit({
      receipts: [receipt],
      checkpoints: [dirty],
      issuerTrust: { publicKeyPem: k.publicKeyPem },
    });
    const mismatch = report.findings.find((f) => f.code === "issuer-key-mismatch" && f.id === "epoch-1");
    assert.ok(mismatch, report.findings.map((f) => `${f.code}:${f.id}`).join(","));
    assert.match(mismatch.detail, /malformed-chain-head-hash/);
    assert.doesNotMatch(mismatch.detail, /signed by a key other/);
    assert.ok(report.findings.some((f) => f.code === "malformed-chain-head-hash" && f.id === "epoch-1"));
    const anchor = audit({
      receipts: [receipt],
      checkpoints: [],
      anchorCheckpoint: dirty,
      issuerTrust: { publicKeyPem: k.publicKeyPem },
    });
    const anchorMismatch = anchor.findings.find((f) => f.code === "issuer-key-mismatch" && f.id === "anchor");
    assert.ok(anchorMismatch, anchor.findings.map((f) => `${f.code}:${f.id}`).join(","));
    assert.match(anchorMismatch.detail, /malformed-chain-head-hash/);
    assert.doesNotMatch(anchorMismatch.detail, /signed by a key other/);
  });

  it("RED then GREEN: equivocation on the same epoch", () => {
    const k = generateReceiptKeys();
    const a = signReceipt(sampleClaims("n1", "1"), k.privateKeyPem, k.publicKeyPem);
    const b = signReceipt(sampleClaims("n2", "2"), k.privateKeyPem, k.publicKeyPem);
    const cp1 = signCheckpoint(buildCheckpointClaims(7, [a], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const cp2 = signCheckpoint(buildCheckpointClaims(7, [b], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const hit = findEquivocation([cp1, cp2]);
    assert.ok(hit);
    assert.equal(hit.epoch, 7);
    assert.equal(hit.hashes.length, 2);
    assert.equal(findEquivocation([cp1, cp1]), null);
  });

  it("RED then GREEN: broken checkpoint chain is detected", () => {
    const k = generateReceiptKeys();
    const r = signReceipt(sampleClaims("n1"), k.privateKeyPem, k.publicKeyPem);
    const first = signCheckpoint(buildCheckpointClaims(1, [r], 1, 2, null), k.privateKeyPem, k.publicKeyPem);
    const secondOk = signCheckpoint(
      buildCheckpointClaims(2, [r], 2, 3, checkpointHash(first)),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    const secondBroken = signCheckpoint(
      buildCheckpointClaims(2, [r], 2, 3, TEST_HASH_OTHER),
      k.privateKeyPem,
      k.publicKeyPem,
    );
    assert.equal(findCheckpointChainBreak([first, secondOk]), null);
    const brk = findCheckpointChainBreak([first, secondBroken]);
    assert.ok(brk);
    assert.equal(brk.reason, "broken-link");
    assert.equal(brk.index, 1);
  });
});

describe("mock transparency service", () => {
  it("registers a receipt and returns a verifiable inclusion receipt", () => {
    const issuer = fixtureEd25519Pems();
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const ts = new MemoryTransparencyService(issuer);
    const inc = anchorReceipt(ts, receipt);
    assert.equal(ts.verifyInclusion(inc, receipt.coseHex!), true);
    assert.equal(inc.index, 0);
    assert.equal(inc.alg, "rfc9162-sha256");
    assert.equal(inc.treeSize, 1);
    assert.equal(ts.size(), 1);
  });

  it("registers a checkpoint after a receipt", () => {
    const issuer = fixtureEd25519Pems();
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const cp = signCheckpoint(
      buildCheckpointClaims(1, [receipt], 1, 2, null),
      rk.privateKeyPem,
      rk.publicKeyPem,
    );
    const ts = new MemoryTransparencyService(issuer);
    const a = anchorReceipt(ts, receipt);
    const b = anchorCheckpoint(ts, cp);
    assert.equal(ts.verifyInclusion(a, receipt.coseHex!), true);
    assert.equal(ts.verifyInclusion(b, cp.coseHex!), true);
    assert.equal(b.index, 1);
  });

  it("returns structural claims decoded from the payload, not the caller's totals array", () => {
    const rk = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n1"), rk.privateKeyPem, rk.publicKeyPem);
    const cp = signCheckpoint(buildCheckpointClaims(1, [receipt], 1, 2, null), rk.privateKeyPem, rk.publicKeyPem);
    const decoded = verifiedStructuralClaims(cp);
    assert.ok(decoded);
    assert.notEqual(decoded.totals, cp.claims.totals);
    assert.deepEqual(decoded.totals, cp.claims.totals);
    assert.equal(decoded.endMs, cp.claims.endMs);
    let reads = 0;
    const callerTotals = ["not-the-payload"];
    const wrapped = {
      coseHex: cp.coseHex,
      publicKeyPem: cp.publicKeyPem,
      encoding: cp.encoding,
      get claims() {
        reads += 1;
        if (reads >= 3) return { ...cp.claims, endMs: 42, totals: callerTotals };
        return cp.claims;
      },
    };
    const attacked = verifiedStructuralClaims(wrapped as typeof cp);
    assert.notEqual(attacked?.endMs, 42);
    assert.notEqual(attacked?.totals, callerTotals);
  });

  it("reads a known claim held as a non-enumerable data property, as 0.21.0 did", () => {
    const issuer = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n-enum"), issuer.privateKeyPem, issuer.publicKeyPem);
    const signed = signCheckpoint(buildCheckpointClaims(3, [receipt], 1, 2, null), issuer.privateKeyPem, issuer.publicKeyPem);
    const hiddenEpoch = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(hiddenEpoch, "epoch", { value: signed.claims.epoch, enumerable: false });
    const presented = { ...signed, claims: hiddenEpoch as typeof signed.claims };
    assert.equal(verifyCheckpoint(presented, issuer.publicKeyPem), true);
    assert.equal(verifyCheckpointUnderPin(presented, issuer.publicKeyPem), true);
    // The same value moved off by one is still refused: the signed bytes decide.
    const wrongEpoch = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(wrongEpoch, "epoch", { value: signed.claims.epoch + 1, enumerable: false });
    assert.equal(verifyCheckpoint({ ...signed, claims: wrongEpoch as typeof signed.claims }, issuer.publicKeyPem), false);
    // A non-enumerable field that is not a claim is not read, as in 0.21.0.
    const extra = { ...signed.claims } as Record<string, unknown>;
    Object.defineProperty(extra, "note", { value: "beside", enumerable: false });
    assert.equal(verifyCheckpoint({ ...signed, claims: extra as typeof signed.claims }, issuer.publicKeyPem), true);
  });

  it("does not verify an attacker signature under the issuer pin when the carried PEM changes", () => {
    const issuer = generateReceiptKeys();
    const attacker = generateReceiptKeys();
    const receipt = signReceipt(sampleClaims("n2"), issuer.privateKeyPem, issuer.publicKeyPem);
    const claims = buildCheckpointClaims(1, [receipt], 1, 2, null);
    const forged = signCheckpoint(claims, attacker.privateKeyPem, attacker.publicKeyPem);
    let reads = 0;
    const wrapped = {
      coseHex: forged.coseHex,
      claims: forged.claims,
      encoding: forged.encoding,
      get publicKeyPem() {
        reads += 1;
        return reads < 3 ? issuer.publicKeyPem : attacker.publicKeyPem;
      },
    };
    assert.equal(verifyCheckpoint(wrapped as typeof forged, issuer.publicKeyPem), false);
  });
});

/**
 * The released 0.21.0 verifier, checked in under tests/fixtures. Each carried
 * `totals` shape below is compared with its verdict on the same signed bytes.
 */
const RELEASED_0210_CHECKPOINT = join(
  dirname(fileURLToPath(import.meta.url)),
  "fixtures",
  "verifier-0.21.0",
  "node_modules",
  "@cedulon",
  "checkpoint",
  "dist",
  "index.js",
);

type CheckpointVerifiers = {
  verifyCheckpoint: typeof verifyCheckpoint;
  verifyCheckpointUnderPin: typeof verifyCheckpointUnderPin;
  verifyCheckpointIgnoringFurtherLabels: typeof verifyCheckpointIgnoringFurtherLabels;
};

let released0210: Promise<CheckpointVerifiers> | undefined;
function releasedVerifier(): Promise<CheckpointVerifiers> {
  released0210 ??= import(pathToFileURL(RELEASED_0210_CHECKPOINT).href) as Promise<CheckpointVerifiers>;
  return released0210;
}

type SignedTotals = CheckpointClaims["totals"];
type GetterCalls = { calls: number };
type CarriedTotalsShape = {
  name: string;
  /** The signed totals, by name in SIGNED_TOTALS, that 0.21.0 accepts this shape against. */
  acceptedAgainst: readonly string[];
  carry(claims: Record<string, unknown>, signed: SignedTotals, getter: GetterCalls): void;
};

const SIGNED_TOTALS: ReadonlyArray<readonly [string, SignedTotals]> = [
  ["{}", {}],
  ['{"USD":"1.00"}', { USD: "1.00" }],
  ['{"0":"1.00"}', { "0": "1.00" }],
  ["null", null],
];
const SIGNED_MAPS = ["{}", '{"USD":"1.00"}', '{"0":"1.00"}'];
const EVERY_SIGNED = [...SIGNED_MAPS, "null"];
const OTHER_TOTALS = { EUR: "9.99" };

/** The signed entries as own data; none for signed null. */
function signedEntries(signed: SignedTotals): Record<string, string> {
  return { ...(signed ?? {}) };
}

/** A fresh copy of the signed value: the map, or null. */
function signedValue(signed: SignedTotals): SignedTotals {
  return signed === null ? null : { ...signed };
}

class CarriedTotals {
  constructor(entries: Record<string, string>) {
    Object.assign(this, entries);
  }
}

/** Replace `totals` with a getter that counts its calls; `answer` gets the call number. */
function totalsGetter(
  claims: Record<string, unknown>,
  enumerable: boolean,
  getter: GetterCalls,
  answer: (call: number) => unknown,
): void {
  delete claims.totals;
  Object.defineProperty(claims, "totals", {
    get() {
      getter.calls += 1;
      return answer(getter.calls);
    },
    enumerable,
    configurable: true,
  });
}

function throwingTotals(): never {
  throw new Error("carried totals getter");
}

const CARRIED_TOTALS: readonly CarriedTotalsShape[] = [
  { name: "[]", acceptedAgainst: [], carry: (claims) => void (claims.totals = []) },
  { name: '["1.00"]', acceptedAgainst: [], carry: (claims) => void (claims.totals = ["1.00"]) },
  {
    name: "an array with an own USD property",
    acceptedAgainst: [],
    carry: (claims) => void (claims.totals = Object.assign([], { USD: "1.00" })),
  },
  {
    name: "an array whose prototype is Object.prototype, holding the signed entries",
    acceptedAgainst: [],
    carry: (claims, signed) =>
      void (claims.totals = Object.setPrototypeOf(Object.assign([], signedEntries(signed)), Object.prototype)),
  },
  { name: "new Date(0)", acceptedAgainst: ["{}"], carry: (claims) => void (claims.totals = new Date(0)) },
  { name: "new Map()", acceptedAgainst: ["{}"], carry: (claims) => void (claims.totals = new Map()) },
  {
    name: "Object.create(null) with the signed entries",
    acceptedAgainst: SIGNED_MAPS,
    carry: (claims, signed) => void (claims.totals = Object.assign(Object.create(null), signedEntries(signed))),
  },
  {
    name: "a class instance with the signed entries",
    acceptedAgainst: SIGNED_MAPS,
    carry: (claims, signed) => void (claims.totals = new CarriedTotals(signedEntries(signed))),
  },
  {
    name: "the signed entries as a plain object",
    acceptedAgainst: SIGNED_MAPS,
    carry: (claims, signed) => void (claims.totals = signedEntries(signed)),
  },
  { name: "null", acceptedAgainst: ["null"], carry: (claims) => void (claims.totals = null) },
  { name: "the field absent", acceptedAgainst: [], carry: (claims) => void delete claims.totals },
  {
    name: "an enumerable getter returning the signed value",
    acceptedAgainst: EVERY_SIGNED,
    carry: (claims, signed, getter) => totalsGetter(claims, true, getter, () => signedValue(signed)),
  },
  {
    name: "a non-enumerable getter returning the signed value",
    acceptedAgainst: EVERY_SIGNED,
    carry: (claims, signed, getter) => totalsGetter(claims, false, getter, () => signedValue(signed)),
  },
  {
    name: "an enumerable getter that throws",
    acceptedAgainst: [],
    carry: (claims, _signed, getter) => totalsGetter(claims, true, getter, throwingTotals),
  },
  {
    name: "a non-enumerable getter that throws",
    acceptedAgainst: [],
    carry: (claims, _signed, getter) => totalsGetter(claims, false, getter, throwingTotals),
  },
  {
    name: "a plain object whose USD getter throws",
    acceptedAgainst: [],
    carry: (claims, _signed, getter) =>
      void (claims.totals = {
        get USD(): string {
          getter.calls += 1;
          throw new Error("carried USD getter");
        },
      }),
  },
  {
    name: "an enumerable getter answering the signed value first, other totals later",
    acceptedAgainst: EVERY_SIGNED,
    carry: (claims, signed, getter) =>
      totalsGetter(claims, true, getter, (call) => (call === 1 ? signedValue(signed) : OTHER_TOTALS)),
  },
  {
    name: "an enumerable getter answering other totals first, the signed value later",
    acceptedAgainst: [],
    carry: (claims, signed, getter) =>
      totalsGetter(claims, true, getter, (call) => (call === 1 ? OTHER_TOTALS : signedValue(signed))),
  },
  {
    name: "a non-enumerable getter answering the signed value first, other totals later",
    acceptedAgainst: EVERY_SIGNED,
    carry: (claims, signed, getter) =>
      totalsGetter(claims, false, getter, (call) => (call === 1 ? signedValue(signed) : OTHER_TOTALS)),
  },
  {
    name: "a non-enumerable getter answering other totals first, the signed value later",
    acceptedAgainst: [],
    carry: (claims, signed, getter) =>
      totalsGetter(claims, false, getter, (call) => (call === 1 ? OTHER_TOTALS : signedValue(signed))),
  },
];

type CheckpointVerify = (verifiers: CheckpointVerifiers, presented: SignedCheckpoint, pin: string) => boolean;
const CHECKPOINT_VERIFIES: ReadonlyArray<readonly [string, CheckpointVerify]> = [
  ["verifyCheckpoint", (v, presented, pin) => v.verifyCheckpoint(presented, pin)],
  ["verifyCheckpointUnderPin", (v, presented, pin) => v.verifyCheckpointUnderPin(presented, pin)],
  ["verifyCheckpointIgnoringFurtherLabels", (v, presented, pin) => v.verifyCheckpointIgnoringFurtherLabels(presented, pin)],
];

type CarriedOutcome = { verdict: "accept" | "refuse" | "throws"; getterCalls: number };

/** One verify call on a fresh presentation of `signed` that carries `shape`. */
function carriedOutcome(
  verifiers: CheckpointVerifiers,
  verify: CheckpointVerify,
  signed: SignedCheckpoint,
  shape: CarriedTotalsShape,
  pin: string,
): CarriedOutcome {
  const claims: Record<string, unknown> = { ...signed.claims, totals: signedValue(signed.claims.totals) };
  const getter: GetterCalls = { calls: 0 };
  shape.carry(claims, signed.claims.totals, getter);
  const presented = { ...signed, claims: claims as CheckpointClaims };
  try {
    return { verdict: verify(verifiers, presented, pin) ? "accept" : "refuse", getterCalls: getter.calls };
  } catch {
    return { verdict: "throws", getterCalls: getter.calls };
  }
}

describe("carried totals keep the 0.21.0 verdict (compatibility)", () => {
  const issuer = generateReceiptKeys();
  const current: CheckpointVerifiers = { verifyCheckpoint, verifyCheckpointUnderPin, verifyCheckpointIgnoringFurtherLabels };
  for (const [signedName, signedTotals] of SIGNED_TOTALS) {
    const signed = signCheckpoint(
      { ...buildCheckpointClaims(1, [], 1, 2, null), totals: signedTotals },
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    for (const shape of CARRIED_TOTALS) {
      const expected = shape.acceptedAgainst.includes(signedName) ? "accept" : "refuse";
      it(`${shape.name} against signed totals ${signedName}: ${expected}, as 0.21.0, no getter read more often`, async () => {
        const released = await releasedVerifier();
        for (const [name, verify] of CHECKPOINT_VERIFIES) {
          const before = carriedOutcome(released, verify, signed, shape, issuer.publicKeyPem);
          const after = carriedOutcome(current, verify, signed, shape, issuer.publicKeyPem);
          assert.equal(before.verdict, expected, `0.21.0 ${name}`);
          assert.equal(after.verdict, expected, name);
          assert.ok(
            after.getterCalls <= before.getterCalls,
            `${name}: the getter ran ${after.getterCalls} times, 0.21.0 ran it ${before.getterCalls}`,
          );
        }
      });
    }
  }
});
