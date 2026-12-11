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
import { createHybridPolicy, pemPqSigner, pemSigner, type HybridPolicy } from "@cedulon/cose";
import {
  DISPUTE_CHECK_CLAIMS,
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
});

describe("names registered with the finding list and the note", () => {
  it("appends the two dispute codes and keeps them out of the refusal list of findings that are sign names", () => {
    assert.equal(FINDING_CODES.length, 99);
    assert.equal(FINDING_CODES.at(-2), "recipient-retention-unstated");
    assert.equal(FINDING_CODES.at(-1), "recipient-claims-exceed-check");
    assert.equal(FINDING_CODES.includes("structural-claim" as (typeof FINDING_CODES)[number]), false);
    assert.equal(FINDING_CODES.includes("unpinned-signer" as (typeof FINDING_CODES)[number]), false);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS["step-8-match"], ["amount", "currency", "x402PaymentRef"]);
    assert.deepEqual(DISPUTE_CHECK_CLAIMS.beneficiary, ["payee"]);
    assert.equal(DISPUTE_CHECK_CLAIMS["receipt-payload"].includes("payer"), true);
    assert.equal(Object.hasOwn(DISPUTE_CHECK_CLAIMS, "window"), true);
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
      "recipient-retention-unstated",
      "recipient-claims-exceed-check",
      "unknown-check",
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
