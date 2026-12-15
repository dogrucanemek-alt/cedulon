/**
 * Compatibility of a credential with a hybrid holder: claim -71101 beside an
 * unchanged `cnf`, and the holder PQ half beside `coseHex`. The 0.23.0
 * functions ignore both and keep their 0.23.0 results. The inputs are built
 * from 0.23.0 primitives only, so these tests pass on 0.23.0 as well.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { audit } from "@cedulon/audit";
import { CTY_KBT, bytesToHex, classifyBlindedClassic, encodeCbor, verifyPqHalf } from "@cedulon/cose";
import {
  presentBlindedReceipt,
  signBlindedReceipt,
  signHybridBlindedReceipt,
  verifyBlindedReceipt,
  verifyHybridBlindedReceipt,
  verifyHybridBlindedReceiptStructured,
} from "@cedulon/receipts";
import { createHash, randomBytes } from "node:crypto";
import { AUD, PQ_CNF, handBuiltHolder, holderAudits, holderEvidence, payloadEntries, type HolderFixture } from "./helpers/blinded-holder.ts";
import { claims, keys } from "./helpers/blinded-present.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";
import { pemPqSigner } from "@cedulon/cose";

let shared: HolderFixture | undefined;
function fixture(): HolderFixture {
  shared ??= handBuiltHolder();
  return shared;
}

describe("0.23.0 results on a credential with a hybrid holder", () => {
  it("builds the credential with claim -71101 beside cnf", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const keys = payloadEntries(f.issued).map(([key]) => key);
    assert.equal(keys.includes(PQ_CNF), true);
    assert.equal(keys.includes(8), true);
  });

  it("signBlindedReceipt and signHybridBlindedReceipt issue no claim -71101", () => {
    if (!requirePositiveRuntime()) return;
    const k = keys();
    const pq = mlDsa87Pair();
    const classic = signBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem);
    const hybrid = signHybridBlindedReceipt(claims(), k.issuerSigner, k.holder.publicKeyPem, pemPqSigner(pq.privateKeyPem, pq.publicKeyPem));
    for (const issued of [classic.issued, hybrid.issued]) {
      assert.equal(payloadEntries(issued).some(([key]) => key === PQ_CNF), false);
    }
  });

  it("presentBlindedReceipt presents the credential and signs the KBT only", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const presented = presentBlindedReceipt(f.issued, f.disclosures, f.k.holderSigner, { aud: AUD, iat: 1_700_000_000 });
    const parsed = classifyBlindedClassic(presented);
    assert.equal(parsed.kind, "presentation");
    if (parsed.kind === "presentation") assert.equal(bytesToHex(parsed.issued), bytesToHex(f.issued));
    // Ed25519 is deterministic: the same inputs give the same KBT, with no second signature.
    assert.equal(bytesToHex(presented), bytesToHex(f.kbt));
  });

  it("verifyBlindedReceipt accepts the presentation", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const result = verifyBlindedReceipt(f.kbt, { aud: AUD, pins: [f.k.issuer.publicKeyPem] });
    assert.equal(result.ok, true);
    if (result.ok) assert.deepEqual(result.claims, f.body);
  });

  it("verifyBlindedReceipt refuses a disclosure for label -71101 as disclosure-structural", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const extra = encodeCbor([new Uint8Array(randomBytes(16)), new Uint8Array(8), PQ_CNF]);
    const presented = presentBlindedReceipt(f.issued, [...f.disclosures, extra], f.k.holderSigner, { aud: AUD });
    const result = verifyBlindedReceipt(presented, { aud: AUD, pins: [f.k.issuer.publicKeyPem] });
    assert.deepEqual(result, { ok: false, code: "disclosure-structural" });
  });

  it("verifyHybridBlindedReceipt accepts the presentation with and without holderPqCoseHex beside coseHex", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    assert.deepEqual(verifyHybridBlindedReceipt(holderEvidence(f), f.policy, AUD), { ok: true });
    assert.deepEqual(verifyHybridBlindedReceipt(holderEvidence(f, f.holderPqCoseHex), f.policy, AUD), { ok: true });
  });

  it("verifyHybridBlindedReceiptStructured gives one result with and without holderPqCoseHex", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const without = verifyHybridBlindedReceiptStructured(holderEvidence(f), f.policy, AUD);
    const beside = verifyHybridBlindedReceiptStructured(holderEvidence(f, f.holderPqCoseHex), f.policy, AUD);
    assert.equal(without.ok, true);
    assert.equal(beside.ok, true);
    if (!without.ok || !beside.ok) return;
    assert.deepEqual(beside.claims, without.claims);
    assert.deepEqual([...beside.gaps], [...without.gaps]);
    assert.equal(beside.receiptHash, without.receiptHash);
    assert.equal(beside.receiptHash, createHash("sha256").update(f.issued).digest("hex"));
  });

  it("verifyHybridBlindedReceipt refuses holderPqCoseHex on the wrapper as wrapper-members", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const evidence = { ...holderEvidence(f), holderPqCoseHex: f.holderPqCoseHex };
    assert.deepEqual(verifyHybridBlindedReceipt(evidence, f.policy, AUD), {
      ok: false,
      code: "pq-suite-mismatch",
      detail: "wrapper-members",
    });
  });

  it("verifyPqHalf on the holder PQ half under the holder's pair gives protected-label", () => {
    if (!requirePositiveRuntime()) return;
    const f = fixture();
    const x = { hybrid: 1 as const, receipt: { coseHex: bytesToHex(f.kbt) }, pqCoseHex: f.holderPqCoseHex };
    assert.deepEqual(verifyPqHalf(x, f.holderPolicy, "receipt", CTY_KBT), {
      ok: false,
      code: "pq-suite-mismatch",
      detail: "protected-label",
    });
  });

  it("audit(input) gives one report with and without holderPqCoseHex: ok, no finding, no warning", () => {
    if (!requirePositiveRuntime()) return;
    const run = holderAudits(fixture());
    const without = audit(run.classic());
    const beside = audit(run.classic(fixture().holderPqCoseHex));
    assert.equal(without.ok, true, JSON.stringify(without.findings));
    assert.deepEqual(without.findings, []);
    assert.deepEqual(without.warnings, []);
    assert.equal(JSON.stringify(beside), JSON.stringify(without));
  });

  it("audit(input, policy) gives one report with and without holderPqCoseHex: ok, no finding, no warning", () => {
    if (!requirePositiveRuntime()) return;
    const run = holderAudits(fixture());
    const without = audit(run.hybrid(), run.policy);
    const beside = audit(run.hybrid(fixture().holderPqCoseHex), run.policy);
    assert.equal(without.ok, true, JSON.stringify(without.findings));
    assert.deepEqual(without.findings, []);
    assert.deepEqual(without.warnings, []);
    assert.equal(JSON.stringify(beside), JSON.stringify(without));
  });
});
