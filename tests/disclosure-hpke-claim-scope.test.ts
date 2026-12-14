import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { bytesToHex, createHybridPolicy, pemPqSigner, pemSigner } from "@cedulon/cose";
import { STRUCTURAL_CLAIMS, checkClaimScope, type ClaimScopeRow } from "@cedulon/disclosure-hpke";
import { presentBlindedReceipt, signHybridBlindedReceipt, type BlindedSignOptions, type SpendReceiptClaims } from "@cedulon/receipts";
import { TEST_HASH } from "./hash-fixtures.ts";
import { ed25519Pair, mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";

const here = dirname(fileURLToPath(import.meta.url));
const AUD = "recipient-1";
/** The order `signBlindedReceipt` writes disclosures in: the five hideable claims. */
const HIDEABLE = ["payer", "payee", "amount", "currency", "x402PaymentRef"];

function claims(): SpendReceiptClaims {
  return {
    payer: "payer-one",
    payee: "payee-one",
    amount: "1",
    currency: "USD",
    policyHash: TEST_HASH,
    manifestHash: null,
    noManifest: true,
    x402PaymentRef: "ref-scope-1",
    timestampMs: 1_700_000_000_000,
    nonce: "n0--------------",
    prevReceiptHash: null,
    outcome: "settled",
  };
}

function material(options?: BlindedSignOptions) {
  const issuer = ed25519Pair();
  const holder = ed25519Pair();
  const pq = mlDsa87Pair();
  const issuerSigner = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
  const holderSigner = pemSigner(holder.privateKeyPem, holder.publicKeyPem);
  const pqSigner = pemPqSigner(pq.privateKeyPem, pq.publicKeyPem);
  const signed = signHybridBlindedReceipt(claims(), issuerSigner, holder.publicKeyPem, pqSigner, options);
  const pins = [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pq.publicKeyPem }];
  const created = createHybridPolicy({ mode: "hybrid", issuerId: "scope", receiptPairs: pins, checkpointPairs: pins });
  if (!created.ok) throw new Error(created.code);
  const redacted = options?.redactable ?? HIDEABLE;
  /** The issuer's disclosure for one claim name. */
  const disclosure = (name: string): Uint8Array => {
    const index = redacted.indexOf(name);
    if (index < 0) throw new Error(`${name} is not redacted`);
    return signed.disclosures[index]!;
  };
  const evidence = (disclosures: readonly Uint8Array[], aud = AUD) => ({
    hybrid: 1,
    receipt: { coseHex: bytesToHex(presentBlindedReceipt(signed.issued, disclosures, holderSigner, { aud })) },
    pqCoseHex: signed.pqCoseHex,
  });
  const row = (names: string[]): ClaimScopeRow => ({ receiptHash: signed.receiptHash, claims: names });
  return { signed, policy: created.policy, disclosure, evidence, row };
}

describe("claim scope: clear and disclosed business claims equal the authorized row", () => {
  it("accepts every redacted claim disclosed against a row that authorizes all five", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence(HIDEABLE.map(m.disclosure)), m.policy, AUD, m.row([...HIDEABLE]));
    assert.equal(result.ok, true, JSON.stringify(result));
    if (result.ok) assert.equal(result.verified.receiptHash, m.signed.receiptHash);
  });

  it("accepts an authorized claim left clear without a disclosure", () => {
    if (!requirePositiveRuntime()) return;
    const m = material({ redactable: ["amount"] });
    const result = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row([...HIDEABLE]));
    assert.equal(result.ok, true, JSON.stringify(result));
  });

  it("refuses a claim in the clear that the row does not authorize (disclosure-clear-claim-unauthorized)", () => {
    if (!requirePositiveRuntime()) return;
    const m = material({ redactable: ["amount"] });
    const result = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row(["amount"]));
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-clear-claim-unauthorized");
  });

  it("accepts the same authorized row when the receipt redacts the other claims and only amount is disclosed", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row(["amount"]));
    assert.equal(result.ok, true, JSON.stringify(result));
  });

  it("refuses a redacted authorized claim without its disclosure (disclosure-claim-set)", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row(["amount", "payer"]));
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-claim-set");
  });

  it("refuses a disclosed claim the row does not authorize (disclosure-claim-set)", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("amount"), m.disclosure("payer")]), m.policy, AUD, m.row(["amount"]));
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-claim-set");
  });

  it("counts the row as a list: a claim the row names twice is disclosure-claim-set", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row(["amount", "amount"]));
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "disclosure-claim-set");
  });

  it("maps a repeated disclosure, refused first by the receipts reader as duplicate-disclosure, to disclosure-claim-set", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const once = checkClaimScope(m.evidence([m.disclosure("amount")]), m.policy, AUD, m.row(["amount"]));
    assert.equal(once.ok, true, JSON.stringify(once));
    const twice = checkClaimScope(m.evidence([m.disclosure("amount"), m.disclosure("amount")]), m.policy, AUD, m.row(["amount"]));
    assert.deepEqual(twice, { ok: false, code: "disclosure-claim-set", detail: "duplicate-disclosure" });
  });

  it("leaves the structural claims out of the comparison: clear on every receipt, accepted", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("payee")]), m.policy, AUD, m.row(["payee"]));
    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    const clear = result.verified.claims.filter((claim) => !claim.disclosed).map((claim) => claim.name);
    assert.deepEqual(clear, [...STRUCTURAL_CLAIMS].sort((a, b) => order(a) - order(b)));
    const named = checkClaimScope(m.evidence([m.disclosure("payee")]), m.policy, AUD, m.row(["outcome", "payee"]));
    assert.equal(named.ok, true, JSON.stringify(named));
  });

  it("names the structural claims of spec/notes/blinded-receipt.md lines 83-85", () => {
    const lines = readFileSync(join(here, "..", "spec", "notes", "blinded-receipt.md"), "utf8").split("\n").slice(82, 85).join(" ");
    assert.match(lines, /Structural claims stay clear/);
    const named = [...lines.matchAll(/`([A-Za-z0-9]+)`/g)].map((match) => match[1]);
    assert.deepEqual(named.slice(0, 7), [...STRUCTURAL_CLAIMS]);
    assert.equal(Object.isFrozen(STRUCTURAL_CLAIMS), true);
  });
});

describe("claim scope: the row and the presentation", () => {
  it("refuses a row for another receipt hash (disclosure-receipt-set) beside the row for this one", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const evidence = m.evidence([m.disclosure("amount")]);
    assert.equal(checkClaimScope(evidence, m.policy, AUD, m.row(["amount"])).ok, true);
    const other = checkClaimScope(evidence, m.policy, AUD, { receiptHash: "a".repeat(64), claims: ["amount"] });
    assert.equal(other.ok, false);
    if (!other.ok) assert.equal(other.code, "disclosure-receipt-set");
  });

  it("returns any other refusal of the presentation as the receipts reader gave it", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const result = checkClaimScope(m.evidence([m.disclosure("amount")], "other-verifier"), m.policy, AUD, m.row(["amount"]));
    assert.deepEqual(result, { ok: false, code: "pq-suite-mismatch", detail: "kbt-aud", cause: "kbt-aud" });
  });

  it("reads the row once as plain data: a getter, a Proxy, a prototype field or a long list is refused, the getter not called", () => {
    if (!requirePositiveRuntime()) return;
    const m = material();
    const evidence = m.evidence([m.disclosure("amount")]);
    let calls = 0;
    const getter = { receiptHash: m.signed.receiptHash } as Record<string, unknown>;
    Object.defineProperty(getter, "claims", {
      get() {
        calls += 1;
        return ["amount"];
      },
      enumerable: true,
    });
    const inherited = Object.create({ claims: ["amount"] }) as Record<string, unknown>;
    inherited.receiptHash = m.signed.receiptHash;
    const rows: unknown[] = [
      getter,
      new Proxy(m.row(["amount"]), {}),
      inherited,
      m.row(Array.from({ length: 33 }, () => "amount")),
      { receiptHash: m.signed.receiptHash, claims: [1] },
      { receiptHash: m.signed.receiptHash.toUpperCase(), claims: ["amount"] },
      null,
    ];
    for (const row of rows) {
      const result = checkClaimScope(evidence, m.policy, AUD, row as ClaimScopeRow);
      assert.equal(result.ok, false);
      if (!result.ok) assert.equal(result.code, "disclosure-claim-set");
    }
    assert.equal(calls, 0);
  });
});

function order(name: string): number {
  return ["policyHash", "manifestHash", "noManifest", "x402PaymentRef", "timestampMs", "nonce", "prevReceiptHash", "outcome"].indexOf(name);
}
