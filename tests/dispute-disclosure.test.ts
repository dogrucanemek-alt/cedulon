/**
 * Dispute opening, disclosure record, and recipient retention.
 * An accepted case sits beside each refusal. Records are handed over;
 * nothing here queries a store.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { FINDING_CODES, verifyDispute } from "@cedulon/audit";
import { CBOR_MAX_BYTES, encodeCbor, createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  DISPUTE_CHECK_CLAIMS,
  claimsReadByChecks,
  disclosureRecordHash,
  disputeOpeningHash,
  keyThumbprint,
  signDisclosureRecord,
  signDisclosureRecordUnchecked,
  signDisputeOpening,
  signDisputeOpeningUnchecked,
  signRecipientRetention,
  verifyDisclosureRecord,
  verifyDisputeOpening,
  verifyRecipientRetention,
  verifyRecipientRetentionBound,
  type DisclosureClaims,
  type DisclosureRecord,
  type DisputeOpening,
  type DisputeRoots,
  type RetentionClaims,
} from "@cedulon/receipts";

import { testHash } from "./hash-fixtures.ts";
import { mlDsa87Pair, requirePositiveRuntime } from "./pq-fixtures.ts";
import { generateReceiptKeys } from "@cedulon/receipts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const HASH_A = testHash("cedulon/dispute-receipt-a");
const HASH_B = testHash("cedulon/dispute-receipt-b");
const issuer = generateReceiptKeys();
const payee = generateReceiptKeys();
const arbiter = generateReceiptKeys();
const stranger = generateReceiptKeys();

const roots: DisputeRoots = {
  issuerRootPem: [issuer.publicKeyPem],
  payeeRootPem: [payee.publicKeyPem],
  arbiterPem: [arbiter.publicKeyPem],
};

function messageOf(fn: () => unknown): string {
  try {
    fn();
    return "";
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

function openingBody(
  who: { publicKeyPem: string },
  patch: {
    disputeId?: string;
    receiptHashes?: string[];
    parties?: string[];
    claims?: { receiptHash: string; claims: string[] }[];
    checks?: string[];
    opener?: string;
  } = {},
) {
  const receiptHashes = patch.receiptHashes ?? [HASH_A];
  return {
    disputeId: patch.disputeId ?? "dispute-1",
    receiptHashes,
    opener: patch.opener ?? keyThumbprint(who.publicKeyPem),
    parties: patch.parties ?? [keyThumbprint(payee.publicKeyPem)],
    claims: patch.claims ?? [{ receiptHash: HASH_A, claims: ["amount"] }],
    checks: patch.checks ?? ["step-8-match"],
  };
}

describe("dispute opening", () => {
  it("accepts an opening signed by the issuer root, the payee root, or a pinned arbiter", () => {
    for (const [label, who] of [
      ["issuer", issuer],
      ["payee", payee],
      ["arbiter", arbiter],
    ] as const) {
      const signed = signDisputeOpening(openingBody(who), who.privateKeyPem, who.publicKeyPem);
      const result = verifyDisputeOpening(signed, roots, [HASH_A]);
      assert.equal(result.ok, true, label);
      if (result.ok) assert.equal(result.openingHash, disputeOpeningHash(signed));
    }
  });

  it("refuses an unpinned signer", () => {
    const signed = signDisputeOpening(openingBody(stranger), stranger.privateKeyPem, stranger.publicKeyPem);
    const result = verifyDisputeOpening(signed, roots, [HASH_A]);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "unpinned-signer");
  });

  it("refuses a record without disputeId, and a receipt hash the verifier does not hold", () => {
    assert.equal(
      messageOf(() => signDisputeOpening(openingBody(issuer, { disputeId: "" }), issuer.privateKeyPem, issuer.publicKeyPem)),
      "missing-dispute-id",
    );
    const crafted = signDisputeOpeningUnchecked(
      openingBody(issuer, { disputeId: "" }),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const missing = verifyDisputeOpening(crafted, roots, [HASH_A]);
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.code, "missing-dispute-id");

    const held = signDisputeOpening(openingBody(issuer), issuer.privateKeyPem, issuer.publicKeyPem);
    assert.equal(verifyDisputeOpening(held, roots, [HASH_A]).ok, true);
    const unheld = signDisputeOpening(
      openingBody(issuer, {
        receiptHashes: [HASH_B],
        claims: [{ receiptHash: HASH_B, claims: ["amount"] }],
      }),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const refused = verifyDisputeOpening(unheld, roots, [HASH_A]);
    assert.equal(refused.ok, false);
    if (!refused.ok) assert.equal(refused.code, "receipt-unheld");
  });

  it("refuses an opener thumbprint that is not the pinned signer", () => {
    const crafted = signDisputeOpeningUnchecked(
      openingBody(issuer, { opener: keyThumbprint(payee.publicKeyPem) }),
      issuer.privateKeyPem,
      issuer.publicKeyPem,
    );
    const result = verifyDisputeOpening(crafted, roots, [HASH_A]);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "opener-mismatch");
    assert.equal(
      messageOf(() =>
        signDisputeOpening(
          openingBody(issuer, { opener: keyThumbprint(payee.publicKeyPem) }),
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        ),
      ),
      "opener-mismatch",
    );
  });

  it("returns dispute-shape when an opening list is not an array", () => {
    const signed = signDisputeOpening(openingBody(issuer), issuer.privateKeyPem, issuer.publicKeyPem);
    const broken = { ...signed, claims: { ...signed.claims, receiptHashes: 1 as unknown as string[] } };
    let threw = false;
    let result: ReturnType<typeof verifyDisputeOpening> | undefined;
    try {
      result = verifyDisputeOpening(broken, roots, [HASH_A]);
    } catch {
      threw = true;
    }
    assert.equal(threw, false);
    assert.equal(result?.ok, false);
    if (result && !result.ok) assert.equal(result.code, "dispute-shape");
  });

  it("refuses an opening hex above the CBOR cap before scanning it", () => {
    const signed = signDisputeOpening(openingBody(issuer), issuer.privateKeyPem, issuer.publicKeyPem);
    const huge = "gg".repeat(CBOR_MAX_BYTES + 1);
    assert.ok(huge.length > CBOR_MAX_BYTES * 2);
    const result = verifyDisputeOpening({ ...signed, coseHex: huge }, roots, [HASH_A]);
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.code, "cbor-too-large");
  });
});

describe("disclosure record and recipient retention", () => {
  function policyFor(): HybridPolicy {
    const created = createHybridPolicy({
      mode: "hybrid",
      issuerId: "dispute-disclosure",
      receiptPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pqPublic() }],
      checkpointPairs: [{ ed25519Spki: issuer.publicKeyPem, mlDsa87Spki: pqPublic() }],
    });
    if (!created.ok) throw new Error(created.code);
    return created.policy;
  }

  let pqPublicPem = "";
  let pqPrivatePem = "";
  function pqPublic(): string {
    return pqPublicPem;
  }

  function armPq(): boolean {
    if (!requirePositiveRuntime()) return false;
    if (pqPublicPem === "") {
      const pq = mlDsa87Pair();
      pqPublicPem = pq.publicKeyPem;
      pqPrivatePem = pq.privateKeyPem;
    }
    return true;
  }

  function signedOpening(
    patch: Parameters<typeof openingBody>[1] = {},
  ): DisputeOpening {
    return signDisputeOpening(openingBody(issuer, patch), issuer.privateKeyPem, issuer.publicKeyPem);
  }

  function disclosureBody(opening: DisputeOpening, patch: Partial<DisclosureClaims> = {}): DisclosureClaims {
    return {
      disputeId: patch.disputeId ?? "dispute-1",
      recipient: patch.recipient ?? keyThumbprint(payee.publicKeyPem),
      receiptHashes: patch.receiptHashes ?? [HASH_A],
      claims: patch.claims ?? [{ receiptHash: HASH_A, claims: ["amount"] }],
      createdMs: patch.createdMs ?? 1_700_000_000_000,
      retentionUntilMs: patch.retentionUntilMs ?? 1_700_000_100_000,
      openingHash: patch.openingHash ?? disputeOpeningHash(opening),
    };
  }

  function signDisclosure(claims: DisclosureClaims, unchecked = false): DisclosureRecord {
    const classic = pemSigner(issuer.privateKeyPem, issuer.publicKeyPem);
    const pq = pemPqSigner(pqPrivatePem, pqPublicPem);
    return unchecked
      ? signDisclosureRecordUnchecked(claims, classic, pq)
      : signDisclosureRecord(claims, classic, pq);
  }

  function retentionBody(disclosure: DisclosureRecord, patch: Partial<RetentionClaims> = {}): RetentionClaims {
    return {
      thumbprint: patch.thumbprint ?? keyThumbprint(payee.publicKeyPem),
      disputeId: patch.disputeId ?? "dispute-1",
      claims: patch.claims ?? ["amount"],
      retentionUntilMs: patch.retentionUntilMs ?? 1_700_000_100_000,
      checks: patch.checks ?? ["step-8-match"],
      disclosureHash: patch.disclosureHash ?? disclosureRecordHash(disclosure),
    };
  }

  it("accepts a disclosure to a named party within the request, and to the pinned arbiter", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const toParty = signDisclosure(disclosureBody(opening));
    const party = verifyDisclosureRecord(toParty, opening, policy, roots, [HASH_A]);
    assert.equal(party.ok, true);
    const toArbiter = signDisclosure(
      disclosureBody(opening, { recipient: keyThumbprint(arbiter.publicKeyPem) }),
    );
    const arbiterResult = verifyDisclosureRecord(toArbiter, opening, policy, roots, [HASH_A]);
    assert.equal(arbiterResult.ok, true);
  });

  it("refuses each disclosure case by name", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    assert.equal(messageOf(() => signDisclosure(disclosureBody(opening, { disputeId: "" }))), "missing-dispute-id");
    const missing = verifyDisclosureRecord(
      signDisclosure(disclosureBody(opening, { disputeId: "" }), true),
      opening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.code, "missing-dispute-id");

    const outsider = verifyDisclosureRecord(
      signDisclosure(disclosureBody(opening, { recipient: keyThumbprint(stranger.publicKeyPem) })),
      opening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(outsider.ok, false);
    if (!outsider.ok) assert.equal(outsider.code, "recipient-not-party");

    const wide = signedOpening({ checks: ["step-8-match", "receipt-payload"] });
    const notRequested = verifyDisclosureRecord(
      signDisclosure(
        disclosureBody(wide, { claims: [{ receiptHash: HASH_A, claims: ["payer"] }] }),
      ),
      wide,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(notRequested.ok, false);
    if (!notRequested.ok) assert.equal(notRequested.code, "claim-not-requested");

    const requestedPayer = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["amount", "payer"] }],
      checks: ["step-8-match"],
    });
    const outside = verifyDisclosureRecord(
      signDisclosure(
        disclosureBody(requestedPayer, { claims: [{ receiptHash: HASH_A, claims: ["payer"] }] }),
      ),
      requestedPayer,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(outside.ok, false);
    if (!outside.ok) assert.equal(outside.code, "claim-outside-check");

    const structuralOpening = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["amount", "nonce"] }],
      checks: ["receipt-payload"],
    });
    assert.equal(
      messageOf(() =>
        signDisclosure(
          disclosureBody(structuralOpening, { claims: [{ receiptHash: HASH_A, claims: ["nonce"] }] }),
        ),
      ),
      "structural-claim",
    );
    const structural = verifyDisclosureRecord(
      signDisclosure(
        disclosureBody(structuralOpening, { claims: [{ receiptHash: HASH_A, claims: ["nonce"] }] }),
        true,
      ),
      structuralOpening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(structural.ok, false);
    if (!structural.ok) assert.equal(structural.code, "structural-claim");

    const otherHash = verifyDisclosureRecord(
      signDisclosure(disclosureBody(opening, { openingHash: testHash("cedulon/other-opening") })),
      opening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(otherHash.ok, false);
    if (!otherHash.ok) assert.equal(otherHash.code, "opening-unverified");
  });

  it("refuses a disclosure whose PQ half was removed", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const signed = signDisclosure(disclosureBody(opening));
    const stripped = verifyDisclosureRecord(
      { ...signed, pqCoseHex: "" },
      opening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(stripped.ok, false);
    if (!stripped.ok) assert.equal(stripped.code, "pq-signature-missing");
  });

  it("refuses a disclosure with a wrapper member other than hybrid, receipt and pqCoseHex", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const signed = signDisclosure(disclosureBody(opening));
    const code = (record: unknown): string | undefined => {
      const result = verifyDisclosureRecord(record as typeof signed, opening, policy, roots, [HASH_A]);
      return result.ok ? undefined : result.code;
    };
    assert.equal(code(signed), undefined);
    assert.equal(code({ ...signed, displayName: "shown" }), "pq-suite-mismatch");
    assert.equal(code({ ...signed, checkpoint: signed.receipt }), "pq-suite-mismatch");
    // A required member missing is a shape refusal, whether or not another member is there.
    const { pqCoseHex: _pq, ...noPq } = signed;
    assert.equal(code(noPq), "dispute-shape");
    assert.equal(code({ ...noPq, displayName: "shown" }), "dispute-shape");
    // A non-enumerable member is not in Object.keys, as pq-hybrid-01 reads a wrapper.
    const hidden = { ...signed };
    Object.defineProperty(hidden, "displayName", { value: "shown", enumerable: false });
    assert.equal(code(hidden), undefined);
    const symbolKeyed = { ...signed, [Symbol("note")]: "shown" };
    assert.equal(code(symbolKeyed), undefined);
    // An enumerable accessor beside the members is an extra member; it is not called.
    let calls = 0;
    const accessor = { ...signed };
    Object.defineProperty(accessor, "displayName", {
      get: () => {
        calls += 1;
        return "shown";
      },
      enumerable: true,
    });
    assert.equal(code(accessor), "pq-suite-mismatch");
    assert.equal(calls, 0);
    // A JSON `__proto__` member is an own key, and an extra one.
    const parsed = JSON.parse(`{"__proto__":{"x":1},${JSON.stringify(signed).slice(1)}`) as unknown;
    assert.equal(Object.hasOwn(parsed as object, "__proto__"), true);
    assert.equal(code(parsed), "pq-suite-mismatch");
    const report = verifyDispute({
      opening,
      disclosure: { ...signed, displayName: "shown" } as typeof signed,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(report.ok, false);
    assert.equal(report.refused, "pq-suite-mismatch");
    assert.equal(report.guarantee, "conditional");
  });

  it("accepts a matching retention statement and refuses a mismatched id, thumbprint, or record hash", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    assert.equal(verifyDisclosureRecord(disclosure, opening, policy, roots, [HASH_A]).ok, true);
    const matched = signRecipientRetention(
      retentionBody(disclosure),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    assert.equal(verifyRecipientRetention(matched, disclosure).ok, true);

    const wrongId = signRecipientRetention(
      retentionBody(disclosure, { disputeId: "dispute-2" }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const idResult = verifyRecipientRetention(wrongId, disclosure);
    assert.equal(idResult.ok, false);
    if (!idResult.ok) assert.equal(idResult.code, "retention-dispute-mismatch");

    const wrongThumb = signRecipientRetention(
      retentionBody(disclosure, { thumbprint: keyThumbprint(stranger.publicKeyPem) }),
      stranger.privateKeyPem,
      stranger.publicKeyPem,
    );
    const thumbResult = verifyRecipientRetention(wrongThumb, disclosure);
    assert.equal(thumbResult.ok, false);
    if (!thumbResult.ok) assert.equal(thumbResult.code, "retention-thumbprint-mismatch");

    const wrongHash = signRecipientRetention(
      retentionBody(disclosure, { disclosureHash: testHash("cedulon/not-the-disclosure") }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const hashResult = verifyRecipientRetention(wrongHash, disclosure);
    assert.equal(hashResult.ok, false);
    if (!hashResult.ok) assert.equal(hashResult.code, "retention-record-hash");
  });

  it("warns when the retention statement is missing and finds a claim no named check reads", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const input = {
      opening,
      disclosure,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    };
    const missing = verifyDispute(input);
    assert.equal(missing.ok, true);
    assert.equal(missing.guarantee, "conditional");
    assert.equal(missing.refused, undefined);
    assert.deepEqual(
      missing.warnings.map((item) => item.code),
      ["recipient-retention-unstated"],
    );
    assert.equal(missing.findings.length, 0);

    const stated = signRecipientRetention(
      retentionBody(disclosure),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const clean = verifyDispute({ ...input, retention: stated });
    assert.equal(clean.ok, true);
    assert.equal(clean.guarantee, "unconditional");
    assert.equal(clean.warnings.length, 0);
    assert.equal(clean.findings.length, 0);

    const extra = signRecipientRetention(
      retentionBody(disclosure, { claims: ["amount", "payer"], checks: ["step-8-match"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const exceeded = verifyDispute({ ...input, retention: extra });
    assert.equal(exceeded.ok, false);
    assert.equal(exceeded.guarantee, "unconditional");
    assert.equal(exceeded.findings.some((item) => item.code === "recipient-claims-exceed-check"), true);
    assert.equal(exceeded.findings.some((item) => item.detail.includes("payer")), true);
    assert.equal(exceeded.warnings.length, 0);
  });

  it("returns the verified opening's claims with the disclosure", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosed = verifyDisclosureRecord(
      signDisclosure(disclosureBody(opening)),
      opening,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(disclosed.ok, true);
    const openingClaims = (disclosed as { opening?: { disputeId: string; checks: readonly string[] } }).opening;
    assert.equal(openingClaims?.disputeId, "dispute-1");
    assert.deepEqual(openingClaims?.checks, ["step-8-match"]);
  });

  it("refuses a retention check the opening does not name", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const input = {
      opening,
      disclosure,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    };
    const extraCheck = signRecipientRetention(
      retentionBody(disclosure, { checks: ["step-8-match", "window"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    assert.equal(verifyRecipientRetention(extraCheck, disclosure).ok, true);
    const report = verifyDispute({ ...input, retention: extraCheck });
    assert.equal(report.ok, false);
    assert.equal(report.refused, "retention-check-not-opened");
    assert.equal(report.findings.length, 0);
  });

  it("judges a retention claim against the opening's checks, not the statement's", () => {
    if (!armPq()) return;
    const policy = policyFor();
    const wide = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["amount", "payer"] }],
      checks: ["receipt-payload", "step-8-match"],
    });
    const wideDisclosure = signDisclosure(
      disclosureBody(wide, { claims: [{ receiptHash: HASH_A, claims: ["payer"] }] }),
    );
    const narrowed = signRecipientRetention(
      retentionBody(wideDisclosure, { claims: ["payer"], checks: ["step-8-match"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const accepted = verifyDispute({
      opening: wide,
      disclosure: wideDisclosure,
      retention: narrowed,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(accepted.ok, true);
    assert.equal(accepted.guarantee, "unconditional");
    assert.equal(accepted.findings.length, 0);
    assert.equal(accepted.refused, undefined);

    const narrow = signedOpening();
    const narrowDisclosure = signDisclosure(disclosureBody(narrow));
    const widened = signRecipientRetention(
      retentionBody(narrowDisclosure, { claims: ["payer"], checks: ["receipt-payload"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const exceeded = verifyDispute({
      opening: narrow,
      disclosure: narrowDisclosure,
      retention: widened,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(exceeded.ok, false);
    assert.equal(exceeded.refused, undefined);
    assert.equal(exceeded.guarantee, "unconditional");
    assert.equal(
      exceeded.findings.some((item) => item.code === "recipient-claims-exceed-check" && item.detail.includes("payer")),
      true,
    );
  });

  it("refuses a retention that outlasts the disclosure or lists a claim the disclosure did not disclose", () => {
    if (!armPq()) return;
    const policy = policyFor();
    const opening = signedOpening({ checks: ["receipt-payload"] });
    const disclosure = signDisclosure(disclosureBody(opening));
    const until = disclosure.receipt.claims.retentionUntilMs;
    const input = {
      opening,
      disclosure,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    };
    const later = signRecipientRetention(
      retentionBody(disclosure, { retentionUntilMs: until + 1, checks: ["receipt-payload"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const laterStatement = verifyRecipientRetention(later, disclosure);
    assert.equal(laterStatement.ok, false);
    if (!laterStatement.ok) assert.equal(laterStatement.code, "retention-until-exceeded");
    assert.equal(verifyDispute({ ...input, retention: later }).refused, "retention-until-exceeded");

    const earlier = signRecipientRetention(
      retentionBody(disclosure, { retentionUntilMs: until - 1, checks: ["receipt-payload"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const keptShorter = verifyDispute({ ...input, retention: earlier });
    assert.equal(keptShorter.ok, true);
    assert.equal(keptShorter.guarantee, "unconditional");

    const undisclosed = signRecipientRetention(
      retentionBody(disclosure, { claims: ["amount", "payer"], checks: ["receipt-payload"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const undisclosedStatement = verifyRecipientRetention(undisclosed, disclosure);
    assert.equal(undisclosedStatement.ok, false);
    if (!undisclosedStatement.ok) assert.equal(undisclosedStatement.code, "retention-claim-undisclosed");
    const undisclosedReport = verifyDispute({ ...input, retention: undisclosed });
    assert.equal(undisclosedReport.refused, "retention-claim-undisclosed");
    assert.equal(undisclosedReport.findings.length, 0);
  });

  it("refuses __proto__, constructor and toString on a retention statement", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const input = {
      opening,
      disclosure,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    };
    const failures: string[] = [];
    for (const name of PROTO_CHECK_NAMES) {
      try {
        const signed = signRecipientRetention(
          retentionBody(disclosure, { checks: [name] }),
          payee.privateKeyPem,
          payee.publicKeyPem,
        );
        const verified = verifyRecipientRetention(signed, disclosure);
        if (verified.ok) failures.push(`${name} passed`);
        else failures.push(`${name} ${verified.code}`);
        try {
          verifyDispute({ ...input, retention: signed });
          failures.push(`${name} dispute returned`);
        } catch (err) {
          const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
          failures.push(`${name} crashed ${message}`);
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (message !== "unknown-check") failures.push(`${name} threw ${message}`);
      }
    }
    for (const [from, to] of PROTO_STAND_INS) {
      const signed = signRecipientRetention(
        retentionBody(disclosure, { checks: [from] }),
        payee.privateKeyPem,
        payee.publicKeyPem,
      );
      const verified = verifyRecipientRetention(
        { ...signed, coseHex: replaceCheckName(signed.coseHex, from, to) },
        disclosure,
      );
      if (verified.ok || verified.code !== "unknown-check") {
        failures.push(`tamper ${to} ${verified.ok ? "passed" : verified.code}`);
      }
    }
    assert.deepEqual(failures, []);
  });

  it("judges retention from the first disclosure when a getter returns another record", () => {
    if (!armPq()) return;
    const policy = policyFor();
    const openingA = signedOpening();
    const openingB = signedOpening({ disputeId: "dispute-2" });
    const disclosureA = signDisclosure(disclosureBody(openingA));
    const disclosureB = signDisclosure(disclosureBody(openingB, { disputeId: "dispute-2" }));
    const retentionA = signRecipientRetention(retentionBody(disclosureA), payee.privateKeyPem, payee.publicKeyPem);
    const retentionB = signRecipientRetention(retentionBody(disclosureB), payee.privateKeyPem, payee.publicKeyPem);
    let reads = 0;
    const disclosure = () => {
      reads += 1;
      return reads === 1 ? disclosureA : disclosureB;
    };
    const onFirst = verifyDispute({
      opening: openingA,
      get disclosure() {
        return disclosure();
      },
      retention: retentionA,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(reads, 1);
    assert.equal(onFirst.ok, true);
    assert.equal(onFirst.guarantee, "unconditional");
    assert.equal(onFirst.refused, undefined);

    reads = 0;
    const mixed = verifyDispute({
      opening: openingA,
      get disclosure() {
        return disclosure();
      },
      retention: retentionB,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(reads, 1);
    assert.equal(mixed.ok === true && mixed.guarantee === "unconditional", false);
    assert.equal(mixed.refused, "retention-record-hash");
  });

  it("checks an empty disclosure row against the opening and the held receipts", () => {
    if (!armPq()) return;
    const policy = policyFor();
    const opening = signedOpening();
    const authorised = signDisclosure(
      disclosureBody(opening, { claims: [{ receiptHash: HASH_A, claims: [] }] }),
    );
    const kept = verifyDisclosureRecord(authorised, opening, policy, roots, [HASH_A]);
    assert.equal(kept.ok, true);
    const foreign = signDisclosure(
      disclosureBody(opening, {
        receiptHashes: [HASH_B],
        claims: [{ receiptHash: HASH_B, claims: [] }],
      }),
    );
    const refused = verifyDisclosureRecord(foreign, opening, policy, roots, [HASH_A, HASH_B]);
    assert.equal(refused.ok, false);
    if (!refused.ok) assert.equal(refused.code, "receipt-unheld");
  });

  it("discloses ref-sieve and repeated-ref fields and refuses receipt amount on step-8-completeness", () => {
    if (!armPq()) return;
    const policy = policyFor();
    assert.deepEqual(DISPUTE_CHECK_CLAIMS["ref-sieve"], ["x402PaymentRef"]);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS["repeated-ref"], ["amount", "currency", "x402PaymentRef"]);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS["step-8-completeness"], ["x402PaymentRef"]);

    const sieve = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["x402PaymentRef"] }],
      checks: ["ref-sieve"],
    });
    const sieveResult = verifyDisclosureRecord(
      signDisclosure(disclosureBody(sieve, { claims: [{ receiptHash: HASH_A, claims: ["x402PaymentRef"] }] })),
      sieve,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(sieveResult.ok, true);

    const repeated = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["amount", "currency", "x402PaymentRef"] }],
      checks: ["repeated-ref"],
    });
    const currency = signDisclosure(
      disclosureBody(repeated, { claims: [{ receiptHash: HASH_A, claims: ["currency"] }] }),
    );
    const currencyResult = verifyDisclosureRecord(currency, repeated, policy, roots, [HASH_A]);
    assert.equal(currencyResult.ok, true);
    const currencyKept = signRecipientRetention(
      retentionBody(currency, { claims: ["currency"], checks: ["repeated-ref"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const currencyReport = verifyDispute({
      opening: repeated,
      disclosure: currency,
      retention: currencyKept,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(currencyReport.ok, true);
    assert.equal(currencyReport.guarantee, "unconditional");

    const completeness = signedOpening({
      claims: [{ receiptHash: HASH_A, claims: ["amount", "currency", "x402PaymentRef"] }],
      checks: ["step-8-completeness"],
    });
    const amount = verifyDisclosureRecord(
      signDisclosure(disclosureBody(completeness, { claims: [{ receiptHash: HASH_A, claims: ["amount"] }] })),
      completeness,
      policy,
      roots,
      [HASH_A],
    );
    assert.equal(amount.ok, false);
    if (!amount.ok) assert.equal(amount.code, "claim-outside-check");
    const refOnly = signDisclosure(
      disclosureBody(completeness, { claims: [{ receiptHash: HASH_A, claims: ["x402PaymentRef"] }] }),
    );
    assert.equal(verifyDisclosureRecord(refOnly, completeness, policy, roots, [HASH_A]).ok, true);
    const amountKept = signRecipientRetention(
      retentionBody(refOnly, { claims: ["amount"], checks: ["step-8-completeness"] }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    const amountReport = verifyDispute({
      opening: completeness,
      disclosure: refOnly,
      retention: amountKept,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(amountReport.ok, false);
    assert.equal(amountReport.findings[0]?.code, "recipient-claims-exceed-check");
  });

  it("returns dispute-shape when a retention list is not an array, and caps the hex", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const signed = signRecipientRetention(retentionBody(disclosure), payee.privateKeyPem, payee.publicKeyPem);
    const broken = { ...signed, claims: { ...signed.claims, claims: 1 as unknown as string[] } };
    let threw = false;
    let result: ReturnType<typeof verifyRecipientRetention> | undefined;
    try {
      result = verifyRecipientRetention(broken, disclosure);
    } catch {
      threw = true;
    }
    assert.equal(threw, false);
    assert.equal(result?.ok, false);
    if (result && !result.ok) assert.equal(result.code, "dispute-shape");

    const huge = "gg".repeat(CBOR_MAX_BYTES + 1);
    const capped = verifyRecipientRetention({ ...signed, coseHex: huge }, disclosure);
    assert.equal(capped.ok, false);
    if (!capped.ok) assert.equal(capped.code, "cbor-too-large");
  });

  it("does not accept a retention statement whose public key changes between reads", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    let signerReads = 0;
    const twoFaced = {
      get publicKeyPem() {
        signerReads += 1;
        return signerReads === 1 ? payee.publicKeyPem : stranger.publicKeyPem;
      },
      sign: pemSigner(stranger.privateKeyPem, stranger.publicKeyPem).sign,
    };
    const forged = signRecipientRetention(retentionBody(disclosure), twoFaced);
    let reads = 0;
    const getterRet = {
      claims: forged.claims,
      coseHex: forged.coseHex,
      signature: forged.signature,
      get publicKeyPem() {
        reads += 1;
        return reads === 3 ? payee.publicKeyPem : stranger.publicKeyPem;
      },
    };
    const report = verifyDispute({
      opening,
      disclosure,
      retention: getterRet as never,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(report.ok, false);
    assert.notEqual(report.guarantee, "unconditional");
  });

  it("verifies the disclosure record the descriptors name, not a later receipt read", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const forged = signDisclosure(
      disclosureBody(opening, {
        recipient: keyThumbprint(arbiter.publicKeyPem),
        retentionUntilMs: 9_999_999_999_999,
      }),
    );
    const proxied = new Proxy(disclosure, {
      get(target, key, receiver) {
        return key === "receipt" ? forged.receipt : Reflect.get(target, key, receiver);
      },
    });
    const result = verifyDisclosureRecord(proxied, opening, policy, roots, [HASH_A]);
    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.equal(result.claims.recipient, keyThumbprint(payee.publicKeyPem));
    assert.notEqual(result.disclosureHash, disclosureRecordHash(forged));
  });

  it("does not judge a retention statement against bytes that are not the disclosure", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const verified = verifyDisclosureRecord(disclosure, opening, policy, roots, [HASH_A]);
    assert.equal(verified.ok, true);
    if (!verified.ok) return;
    const strangerRet = signRecipientRetention(
      retentionBody(disclosure, { thumbprint: keyThumbprint(stranger.publicKeyPem) }),
      stranger.privateKeyPem,
      stranger.publicKeyPem,
    );
    const result = verifyRecipientRetentionBound(strangerRet, {
      claims: { ...verified.claims, recipient: keyThumbprint(stranger.publicKeyPem) },
      coseBytes: new Uint8Array([1, 2, 3]),
      disclosureHash: verified.disclosureHash,
    });
    assert.equal(result.ok, false);
  });

  it("does not drop an exceed finding when the retention claims change on a later read", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const honest = signRecipientRetention(
      retentionBody(disclosure, { claims: ["payer"], retentionUntilMs: 9_000_000_000_000 }),
      payee.privateKeyPem,
      payee.publicKeyPem,
    );
    let reads = 0;
    const wrapped = {
      coseHex: honest.coseHex,
      publicKeyPem: honest.publicKeyPem,
      signature: honest.signature,
      get claims() {
        reads += 1;
        return reads === 1 ? honest.claims : { ...honest.claims, claims: ["amount"] };
      },
    };
    const report = verifyDispute({
      opening,
      disclosure,
      retention: wrapped as never,
      pins: roots,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(report.ok, false);
    const exceed = report.findings.some((item) => item.code === "recipient-claims-exceed-check");
    assert.equal(exceed || report.refused === "dispute-shape", true);
    assert.notEqual(report.refused, "retention-until-exceeded");
  });

  it("reads arbiterPem and heldReceiptHashes once", () => {
    if (!armPq()) return;
    const opening = signedOpening();
    const policy = policyFor();
    const disclosure = signDisclosure(disclosureBody(opening));
    const counts: Record<string, number> = {};
    const pins = {
      get issuerRootPem() {
        counts.issuerRootPem = (counts.issuerRootPem ?? 0) + 1;
        return [issuer.publicKeyPem];
      },
      get payeeRootPem() {
        counts.payeeRootPem = (counts.payeeRootPem ?? 0) + 1;
        return [payee.publicKeyPem];
      },
      get arbiterPem() {
        counts.arbiterPem = (counts.arbiterPem ?? 0) + 1;
        return [arbiter.publicKeyPem];
      },
    };
    let iterations = 0;
    const held = new Proxy([HASH_A], {
      get(target, key, receiver) {
        if (key === Symbol.iterator) iterations += 1;
        return Reflect.get(target, key, receiver);
      },
    });
    const honest = verifyDispute({ opening, disclosure, pins, heldReceiptHashes: held, policy });
    assert.equal(honest.ok, true, JSON.stringify(honest));
    assert.equal(counts.arbiterPem, 1);
    assert.equal(counts.issuerRootPem, 1);
    assert.equal(counts.payeeRootPem, 1);
    assert.equal(iterations, 1);

    let arbiterReads = 0;
    const swapping = {
      issuerRootPem: [issuer.publicKeyPem],
      payeeRootPem: [payee.publicKeyPem],
      get arbiterPem() {
        arbiterReads += 1;
        return arbiterReads === 1 ? [arbiter.publicKeyPem] : [stranger.publicKeyPem];
      },
    };
    const toStranger = signDisclosure(
      disclosureBody(opening, { recipient: keyThumbprint(stranger.publicKeyPem) }),
    );
    const swapped = verifyDispute({
      opening,
      disclosure: toStranger,
      pins: swapping,
      heldReceiptHashes: [HASH_A],
      policy,
    });
    assert.equal(arbiterReads, 1);
    assert.equal(swapped.ok, false);
    assert.equal(swapped.refused, "recipient-not-party");
  });
});

const PROTO_CHECK_NAMES = ["__proto__", "constructor", "toString"] as const;

/** Same-length stand-ins so a COSE payload can be rewritten without moving the CBOR length. */
const PROTO_STAND_INS = [
  ["ref-sieve", "__proto__"],
  ["beneficiary", "constructor"],
  ["boundary", "toString"],
] as const;

function replaceCheckName(hex: string, from: string, to: string): string {
  assert.equal(Buffer.byteLength(from), Buffer.byteLength(to), `${from} -> ${to}`);
  const fromHex = Buffer.from(from, "utf8").toString("hex");
  const toHex = Buffer.from(to, "utf8").toString("hex");
  assert.equal(hex.split(fromHex).length - 1, 1, from);
  return hex.replace(fromHex, toHex);
}

describe("prototype check names", () => {
  it("refuses __proto__, constructor and toString on an opening", () => {
    const failures: string[] = [];
    for (const name of PROTO_CHECK_NAMES) {
      try {
        const signed = signDisputeOpening(
          openingBody(issuer, { checks: [name] }),
          issuer.privateKeyPem,
          issuer.publicKeyPem,
        );
        const verified = verifyDisputeOpening(signed, roots, [HASH_A]);
        failures.push(verified.ok ? `${name} passed` : `${name} ${verified.code}`);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (message !== "unknown-check") failures.push(`${name} threw ${message}`);
      }
    }
    for (const [from, to] of PROTO_STAND_INS) {
      const signed = signDisputeOpening(
        openingBody(issuer, { checks: [from] }),
        issuer.privateKeyPem,
        issuer.publicKeyPem,
      );
      const verified = verifyDisputeOpening(
        { ...signed, coseHex: replaceCheckName(signed.coseHex, from, to) },
        roots,
        [HASH_A],
      );
      if (verified.ok || verified.code !== "unknown-check") {
        failures.push(`tamper ${to} ${verified.ok ? "passed" : verified.code}`);
      }
    }
    assert.deepEqual(failures, []);
  });

  it("does not read or throw on __proto__, constructor or toString", () => {
    for (const name of PROTO_CHECK_NAMES) {
      assert.equal(claimsReadByChecks([name]).size, 0, name);
    }
    const mixed = claimsReadByChecks(["step-8-match", "beneficiary"]);
    assert.equal(mixed.has("amount"), true);
    assert.equal(mixed.has("payee"), true);
    assert.equal(mixed.has("toString"), false);
  });

  it("returns the fixed refusal when dispute verification throws", () => {
    assert.deepEqual(
      verifyDispute({
        get disclosure() {
          throw new Error("not-a-code");
        },
      } as never),
      {
        ok: false,
        guarantee: "conditional",
        refused: "dispute-shape",
        findings: [],
        warnings: [],
      },
    );
  });
});

describe("names registered with the finding list and the note", () => {
  it("appends the two dispute codes and keeps them out of the refusal list of findings that are sign names", () => {
    assert.equal(FINDING_CODES.length, 103);
    assert.equal(FINDING_CODES.at(-6), "recipient-retention-unstated");
    assert.equal(FINDING_CODES.at(-5), "recipient-claims-exceed-check");
    assert.equal(FINDING_CODES.at(-4), "claim-erased");
    assert.equal(FINDING_CODES.at(-3), "erasure-of-financial-claim");
    assert.equal(FINDING_CODES.at(-2), "erasure-record-unmatched");
    assert.equal(FINDING_CODES.at(-1), "erasure-record-invalid");
    assert.equal(FINDING_CODES.includes("structural-claim" as (typeof FINDING_CODES)[number]), false);
    assert.equal(FINDING_CODES.includes("unpinned-signer" as (typeof FINDING_CODES)[number]), false);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS["step-8-match"], ["amount", "currency", "x402PaymentRef"]);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS.beneficiary, ["payee"]);
    assert.equal(DISPUTE_CHECK_CLAIMS["receipt-payload"].includes("payer"), true);
    assert.equal(Object.hasOwn(DISPUTE_CHECK_CLAIMS, "window"), true);
    // The verifier reads its decisions from this table: neither it nor a row can change at run time.
    assert.equal(Object.isFrozen(DISPUTE_CHECK_CLAIMS), true);
    for (const row of Object.values(DISPUTE_CHECK_CLAIMS)) assert.equal(Object.isFrozen(row), true);
    assert.throws(() => (DISPUTE_CHECK_CLAIMS.totals as string[]).push("payer"));
  });

  it("the CBOR encoder writes only the simple values its decoder reads back", () => {
    assert.equal(Buffer.from(encodeCbor({ $simple: 59 })).toString("hex"), "f83b");
    for (const bad of [256, 31, 59.5, -1]) assert.throws(() => encodeCbor({ $simple: bad }), /cbor-unsupported/);
  });

  it("the note states the records, the refusals, and the list items, and there is no query", () => {
    const note = readFileSync(join(root, "spec", "notes", "disclosure-record.md"), "utf8");
    assert.equal(note.includes("This note is not a posted draft."), true);
    for (const name of [
      "missing-dispute-id",
      "unpinned-signer",
      "receipt-unheld",
      "opener-mismatch",
      "recipient-not-party",
      "claim-not-requested",
      "claim-outside-check",
      "structural-claim",
      "opening-unverified",
      "retention-dispute-mismatch",
      "retention-thumbprint-mismatch",
      "retention-record-hash",
      "retention-check-not-opened",
      "retention-until-exceeded",
      "retention-claim-undisclosed",
      "recipient-retention-unstated",
      "recipient-claims-exceed-check",
      "unknown-check",
      "dispute-shape",
      "cbor-too-large",
      "pq-signature-missing",
    ]) {
      assert.equal(note.includes(name), true, name);
    }
    assert.equal(note.includes("MUST"), true);
    assert.equal(note.includes("SHOULD"), true);
    assert.equal(note.includes("Item 4"), true);
    assert.equal(note.includes("Item 5"), true);
    assert.equal(note.includes("Item 9"), true);
    assert.equal(
      note.includes("https://mailarchive.ietf.org/arch/msg/audit/jFdK8S-A4peH1oeB8GPgAHjiyw0/"),
      true,
    );
    assert.equal(
      note.includes("https://mailarchive.ietf.org/arch/msg/audit/uNg4l3vigRpgSlnOjicwHM2NhUk/"),
      true,
    );
    assert.equal(note.includes("no query"), true);
    const src = readFileSync(join(root, "packages", "receipts", "src", "dispute.ts"), "utf8");
    const auditSrc = readFileSync(join(root, "packages", "audit", "src", "dispute.ts"), "utf8");
    assert.equal(/export function (query|pull|fetch)/.test(src + auditSrc), false);
  });
});
