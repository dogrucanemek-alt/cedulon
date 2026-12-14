# Erasure record

Input for a later draft. This note is not a posted draft.

Audit item 7 (Darren Wright, 18 November 2026,
https://mailarchive.ietf.org/arch/msg/audit/jFdK8S-A4peH1oeB8GPgAHjiyw0/)
asks what happens when a claim that a check would have read is no longer
there. Francesco (19 November 2026) keeps three results apart: the check
said no, the check was not done, and the check could not be done. The
last two leave the question open. Neither is a pass.

`disclosure-absent` is "was not done": a check that reads the claim found
no disclosure, and no verified erasure explains it. `claim-erased` is
"could not be done": that same check's absence is replaced because a
verified erasure record names the receipt, the claim, and the basis. A
hidden `payer` or `payee` that no check reads does not become either
warning. `erasure-of-financial-claim` is "said no": a financial claim was
destroyed while the window's signed retention still required it, or no
such retention is signed, whether or not the claim is still disclosed. An
amount that is still disclosed and does not match is still a mismatch.
`erasure-record-unmatched` is the warning when the record names a receipt
the audit was not given. That warning is not a pass.

There is no query. A sender hands the record over.

## Record

The record MUST be a hybrid COSE_Sign1 in the receipt slot, the same
envelope as a disclosure record. Both halves MUST use the content type
`application/cedulon-erasure-record`. That name is not an IANA `+cbor`
registration. Removing the ML-DSA half is `pq-signature-missing`.

The payload MUST be one deterministic CBOR map (RFC 8949 §4.2.1).

| Claim | Label | Content |
| --- | --- | --- |
| `receiptHashes` | -70901 | SHA-256 receipt hashes, lowercase hex, sorted, at least one, no repeats |
| `claims` | -70902 | Rows of `[receiptHash, [claim names]]`, one row per receipt hash, sorted |
| `erasedAtMs` | -70903 | Non-negative safe integer, milliseconds |
| `basis` | -70904 | `subject-request` or `retention-ended` |
| `signer` | -70905 | Thumbprint of the signing key |

A thumbprint MUST be the SHA-256, lowercase hex, of the key's
SubjectPublicKeyInfo DER. Arrays that are not sorted, or that repeat an
entry, MUST be refused as `erasure-shape`. A getter, a non-enumerable
own key, or an inherited field is the same refusal, and a getter is not
called. An empty claim list is `erasure-shape`. Shape failures are that
name, not a TypeError.

The signer MUST be a key the verifier already pins as an issuer root
(core-08 §11). The carried public key MUST NOT be the trust decision.
`signer` MUST be the thumbprint of the pin that verified. A key outside
those pins is `unpinned-signer`.

## What may be erased

`payer` and `payee` MAY be erased at any time. `amount`, `currency`, and
`x402PaymentRef` MAY be erased only when `erasedAtMs` is greater than or
equal to the signed `retentionUntilMs` of a verified checkpoint whose
signed window contains the receipt's signed `timestampMs`. Before that
instant, or when no such retention is signed, the audit MUST report `erasure-of-financial-claim`,
including when the claim is still disclosed.

Overlapping verified checkpoint windows that hold one receipt and state
different signed retention times are ambiguous, and the audit reports
`window-coverage`.

One presented object that verifies in the same audit with two different
sets of signed values is refused.

`claim-erased` replaces only a `disclosure-absent` an existing check
already produced for that receipt and claim. An aborted receipt whose
hidden `amount` or `currency` was erased at or after retention MUST warn
`claim-erased` for `totals`. The report MUST NOT read as balanced and
unconditional.

A record that names a receipt the audit was not given MUST warn
`erasure-record-unmatched` and MUST NOT be a pass. A presented record
that fails verification MUST be the finding `erasure-record-invalid`,
with the refusal name in the detail, and MUST NOT be dropped.
`erasedAtMs` later than the trusted-time bound, earlier than the
receipt's `timestampMs`, or a `retention-ended` basis before the signed
`retentionUntilMs` is the same finding. The bound is the auditor's own
clock plus five minutes. A time anchor or a fresh block reference can
bound when the record was made, never when the data was destroyed or
what was kept before. `trustedNowMs` is the auditor's own clock and
must not be taken from the presented package. A financial erasure is
allowed only when that clock, or a verified block time, is at or after
the signed `retentionUntilMs`. The five-minute skew is not part of that
comparison. With no trusted time, erasing `amount`, `currency`, or
`x402PaymentRef` is `erasure-of-financial-claim` and the detail says
`no trusted time`. An empty list needs no policy. The record is verified
once per run. Two verified records
for the same receipt and claim report the lexicographically earlier
`basis`, then the earlier `erasedAtMs`. A repeated identical record
changes nothing. Chain, count, and checkpoint checks still run on the
signed digests. Reconciliation still matches on `x402PaymentRef` and
`amount` when `payer` and `payee` are erased.

On a hybrid `audit` the erasure policy is the second argument. An
`erasurePolicy` field on the input is `presented-object-malformed` with
detail `erasure-policy-not-input`. On a classic `audit` or `auditWindows`,
records require a `HybridPolicy` instance. `null` and `{}` are
`presented-object-malformed` with detail `erasure-policy-invalid` when
records are present, and are ignored when they are not. The list is read
once. More than 256 records, or more than 4096 receipts in a window, is
`audit-too-large` before an index is read. `signer-mismatch` stays its
own refusal.
