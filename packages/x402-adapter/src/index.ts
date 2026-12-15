import {
  failClosedEvaluate,
  naivePayAlwaysAllow,
  policyDocument,
  type PolicyEngine,
  type SpendRequest,
} from "@cedulon/core";
import { canonical } from "@cedulon/core";
import { coseDecodeRefusalHex, pemSigner } from "@cedulon/cose";
import {
  isManifestExpired,
  manifestGrammarRefusal,
  manifestHash,
  manifestSignedBody,
  manifestTerms,
  sha256Hex,
  verifyManifest,
  type SignedManifest,
} from "@cedulon/manifest";
import {
  isValidNonce,
  signReceipt,
  type SignedReceipt,
} from "@cedulon/receipts";
import { RailLedger, type RailSettlement } from "./rail.ts";

/**
 * Manifest bytes that hit a decoder bound or a duplicate key are a named
 * refusal, not a signature verdict, and the gate denies under that name.
 * Verification itself never throws, so a gate that forgot to ask would still
 * deny - less precisely, but closed.
 */
function manifestVerdict(
  manifest: SignedManifest,
  trust: string | undefined,
): { ok: boolean; refusal: string | null } {
  const ok = verifyManifest(manifest, trust);
  return { ok, refusal: ok ? null : coseDecodeRefusalHex(manifest.coseHex) };
}

function manifestTermsMismatch(manifest: SignedManifest, req: SpendRequest): boolean {
  const terms = manifestTerms(manifest);
  return (
    terms.amount !== req.amount.toString() ||
    terms.currency !== req.currency ||
    (typeof terms.payee === "string" && terms.payee !== req.payee)
  );
}

export {
  RailLedger,
  DEFAULT_CLOCK_SKEW_MS,
  EXTRACT_SCOPE_FIELDS,
  SETTLEMENT_CORE_FIELDS,
  generateExtractKeys,
  railExtractEncodeRefusal,
  railExtractShapeRefusal,
  signRailExtract,
  verifyRailExtract,
  type RailExtractBody,
  type RailSettlement,
  type SignedRailExtract,
} from "./rail.ts";

export type AdapterKeys = {
  receiptPrivatePem: string;
  receiptPublicPem: string;
};

export type PayInput = {
  req: SpendRequest;
  payer: string;
  manifest?: SignedManifest;
  paymentHeader?: string;
  /**
   * The key the caller holds for whoever was entitled to publish this manifest.
   * Without it the manifest is checked against the key it carries, so a payer
   * can present terms they minted and the receipt records their hash as if the
   * named party had authorised them.
   */
  manifestTrust?: string;
};

export type PayResult =
  | {
      status: 402;
      reason: string;
      headers: { "PAYMENT-REQUIRED": string };
    }
  | {
      status: 200;
      receipt: SignedReceipt;
      headers: { "PAYMENT-RESPONSE": string };
    };

function requiredEnvelope(req: SpendRequest): string {
  return Buffer.from(
    canonical({
      scheme: "exact",
      amount: req.amount.toString(),
      currency: req.currency,
      payTo: req.payee,
    }),
    "utf8",
  ).toString("base64");
}

export function deny402(req: SpendRequest, reason: string): PayResult {
  return {
    status: 402,
    reason,
    headers: { "PAYMENT-REQUIRED": requiredEnvelope(req) },
  };
}

export function challenge(req: SpendRequest): PayResult {
  return deny402(req, "payment-required");
}

export function unguardedSettle(
  input: PayInput,
  keys: AdapterKeys,
  nowMs: number,
  ledger?: RailLedger,
): PayResult {
  const naive = naivePayAlwaysAllow(null, input.req);
  if (!naive.allow) {
    return challenge(input.req);
  }
  return issue(input, keys, nowMs, "unguarded", null, null, ledger);
}

/** Rail settles with no Cedulon receipt. The audit extract still lists it. */
export function bypassRailOnly(input: PayInput, nowMs: number, ledger: RailLedger): RailSettlement {
  const row: RailSettlement = {
    ref: `bypass-${input.req.nonce}`,
    amount: input.req.amount.toString(),
    currency: input.req.currency,
    timestampMs: nowMs,
  };
  ledger.record(row);
  return row;
}

export function gatedSettle(
  engine: PolicyEngine | null,
  input: PayInput,
  keys: AdapterKeys,
  nowMs: number,
  prevReceiptHash: string | null = null,
): PayResult {
  if (!input.paymentHeader) {
    return challenge(input.req);
  }

  // Padding a short nonce up to the minimum made two different requests share
  // one receipt nonce while the policy engine still saw them as distinct. A
  // nonce is the caller's promise that this request is not another one; a value
  // too short to carry that promise is refused rather than repaired.
  if (!isValidNonce(input.req.nonce)) {
    return deny402(input.req, "nonce-too-short");
  }

  // The request document's manifestHash is the verified manifest, or null
  // when there is none. A caller-supplied hash with no manifest is not that
  // document: the PDP would hash it and the receipt would carry null.
  if (!input.manifest && input.req.manifestHash != null) {
    return deny402(input.req, "manifest-hash-without-manifest");
  }

  if (input.manifest) {
    // A manifest verifies against the key it carries unless the caller supplies
    // the one they hold for the party they believe they are dealing with, so
    // without that key the check answers itself and the receipt goes on to
    // carry the hash of terms nobody authorised. The audit path was given a
    // manifest root for this; the payment path is where the money moves, so it
    // refuses rather than settling and reporting the doubt afterwards.
    if (input.manifestTrust === undefined) {
      return deny402(input.req, "manifest-unauthenticated");
    }
    const gateVerdict = manifestVerdict(input.manifest, input.manifestTrust);
    if (gateVerdict.refusal !== null) {
      // The manifest bytes hit a decoder bound or a duplicate key. The gate
      // denies by that name (MUST-T4-18, MUST-T4-19) instead of throwing
      // into whoever called it - a thrown gate is not fail-closed.
      return deny402(input.req, gateVerdict.refusal);
    }
    if (!gateVerdict.ok) {
      return deny402(input.req, "manifest-bad-sig");
    }
    const signedBody = manifestSignedBody(input.manifest);
    const grammar = signedBody ? manifestGrammarRefusal(signedBody) : null;
    if (grammar) {
      return deny402(input.req, grammar);
    }
    if (isManifestExpired(input.manifest, nowMs)) {
      return deny402(input.req, "expired-manifest");
    }
    // Terms that name a payee are terms for that payee (MUST-T8-9); a payment
    // to anyone else is not the payment they describe.
    if (manifestTermsMismatch(input.manifest, input.req)) {
      return deny402(input.req, "manifest-mismatch");
    }
    input.req.manifestHash = manifestHash(input.manifest);
  }

  const decision = failClosedEvaluate(engine, input.req);
  if (!decision.allow) {
    return deny402(input.req, decision.reason);
  }
  if (engine) {
    const consumed = decision.token
      ? engine.consumeDecisionToken(decision.token, input.req, nowMs)
      : engine.consumeDecision(decision.decisionId, decision.requestHash, input.req);
    if (!consumed.allow) {
      return deny402(input.req, consumed.reason);
    }
  }
  return issue(input, keys, nowMs, `x402-${input.req.nonce}`, prevReceiptHash, engine, undefined);
}

export function gatedSettleWithLedger(
  engine: PolicyEngine | null,
  input: PayInput,
  keys: AdapterKeys,
  nowMs: number,
  ledger: RailLedger,
  prevReceiptHash: string | null = null,
): PayResult {
  const result = gatedSettle(engine, input, keys, nowMs, prevReceiptHash);
  if (result.status === 200) {
    const ref = result.receipt.claims.x402PaymentRef ?? `x402-${input.req.nonce}`;
    ledger.record({
      ref,
      amount: result.receipt.claims.amount,
      currency: result.receipt.claims.currency,
      timestampMs: result.receipt.claims.timestampMs,
    });
  }
  return result;
}

function issue(
  input: PayInput,
  keys: AdapterKeys,
  nowMs: number,
  x402Ref: string,
  prevReceiptHash: string | null = null,
  engine: PolicyEngine | null = null,
  ledger?: RailLedger,
): PayResult {
  // Every path that mints a receipt refuses the same input the same way. The
  // gated path checks earlier so a rejected request never reaches the policy
  // counters; without this second check the unguarded path would throw out of
  // signReceipt where its sibling returns a payment error.
  if (!isValidNonce(input.req.nonce)) {
    return deny402(input.req, "nonce-too-short");
  }
  // Recording a manifest hash is a claim that these terms were published by the
  // party the receipt names. The gated path checks that; the unguarded path
  // reached here directly and wrote the hash of terms nobody had looked at, into
  // a receipt that is otherwise perfectly real. Being unguarded is about the
  // policy gate, not about signatures.
  if (input.manifest) {
    const verdict = manifestVerdict(input.manifest, input.manifestTrust);
    if (verdict.refusal !== null) {
      return deny402(input.req, verdict.refusal);
    }
    if (!verdict.ok) {
      return deny402(input.req, "manifest-bad-sig");
    }
    const signedBody = manifestSignedBody(input.manifest);
    const grammar = signedBody ? manifestGrammarRefusal(signedBody) : null;
    if (grammar) {
      return deny402(input.req, grammar);
    }
    // The hash a receipt carries claims these terms; terms that do not describe
    // this payment are not written into it, on either path.
    if (manifestTermsMismatch(input.manifest, input.req)) {
      return deny402(input.req, "manifest-mismatch");
    }
  }
  const policyHash = engine
    ? sha256Hex(canonical(policyDocument(engine.policy)))
    : sha256Hex("no-policy");
  if (ledger) {
    ledger.record({
      ref: x402Ref,
      amount: input.req.amount.toString(),
      currency: input.req.currency,
      timestampMs: nowMs,
    });
  }
  const issuer = pemSigner(keys.receiptPrivatePem, keys.receiptPublicPem);
  const receipt = signReceipt(
    {
      payer: input.payer,
      payee: input.req.payee,
      amount: input.req.amount.toString(),
      currency: input.req.currency,
      policyHash,
      manifestHash: input.manifest ? manifestHash(input.manifest) : null,
      noManifest: !input.manifest,
      x402PaymentRef: x402Ref,
      timestampMs: nowMs,
      nonce: input.req.nonce,
      prevReceiptHash,
      outcome: "settled",
    },
    issuer,
  );
  return {
    status: 200,
    receipt,
    headers: {
      "PAYMENT-RESPONSE": Buffer.from(canonical(receipt.claims), "utf8").toString("base64"),
    },
  };
}

export { railExtractTextRefusal } from "./rail.ts";
export { signHybridRailExtract, verifyHybridRailExtract, type HybridRailExtract } from "./hybrid-rail.ts";
