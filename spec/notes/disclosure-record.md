# Dispute opening, disclosure record, and recipient retention

Input for a later draft. This note is not a posted draft.

A disclosure stays what the blinded receipt made it: a selected claim,
not a copy of the receipt. This note decides who may receive which
claim, and records that decision. It does not encrypt a disclosure.
`spec/notes/disclosure-encryption.md` does. There is no query. A sender
hands the record to a recipient.

The opening MUST name the dispute, the receipts, the opener, the
parties, the claims requested for each receipt, and the checks the
dispute runs. The parties and the checks are signed on the opening
because a later disclosure is valid only for the opening's parties or
the pinned arbiter, and only for claims those checks read. The
disclosure record does not repeat the check list. It carries the hash
of the opening.

## Dispute opening

The opening MUST be a COSE_Sign1 (RFC 9052) whose content type is
`application/cedulon-dispute-opening`. The payload MUST be one
deterministic CBOR map (RFC 8949 §4.2.1).

| Claim | Label | Content |
| --- | --- | --- |
| `disputeId` | -70601 | A non-empty text of at most 256 characters |
| `receiptHashes` | -70602 | SHA-256 receipt hashes, lowercase hex, sorted, at least one |
| `opener` | -70603 | Thumbprint of the signing key |
| `parties` | -70604 | Thumbprints the opening names, sorted |
| `claims` | -70605 | Rows of `[receiptHash, [claim names]]`, one row per receipt hash |
| `checks` | -70606 | Check names from the control-field table, sorted |

A thumbprint MUST be the SHA-256, lowercase hex, of the key's
SubjectPublicKeyInfo DER. Arrays that are not sorted, or that repeat an
entry, MUST be refused as `dispute-shape`.

The signer MUST be a key the verifier already pins in the core-08
Section 11 sense: an issuer root for the paying side, or a payee root
for the paid side, or a pinned arbiter key. The carried public key
MUST NOT be the trust decision. `opener` MUST be the thumbprint of the
key that verified.

An opening with no `disputeId` MUST be refused as `missing-dispute-id`.
A signer outside those pins MUST be refused as `unpinned-signer`.
A receipt hash the verifier does not hold MUST be refused as
`receipt-unheld`. An opening or retention hex longer than twice the
CBOR byte cap MUST be refused as `cbor-too-large` before the hex is
scanned. A list that is not an array of strings MUST be refused as
`dispute-shape`, and the verifier MUST NOT throw. An `opener` that is
not the pinned signer's thumbprint MUST be refused as `opener-mismatch`. A check name that is
not in the control-field table MUST be refused as `unknown-check`.
A check name is an own row of that table. `__proto__`, `constructor`
and `toString` are not rows. They MUST be refused as `unknown-check`
and MUST NOT be read from the object's prototype.

## Disclosure record

The disclosure record MUST be a pq-hybrid envelope in the receipt slot:
Ed25519 and ML-DSA-87, through the existing wrapper, and only after the
runtime probe. The content type MUST be
`application/cedulon-disclosure-record` on both halves. Removing the
ML-DSA half MUST be refused as `pq-signature-missing`.
A record whose shape reads (own data members `hybrid`, `receipt` and
`pqCoseHex`) but whose `Object.keys` holds another member is refused as
`pq-suite-mismatch`, as pq-hybrid-01 refuses an extra wrapper member;
0.23.0 accepted it. `verifyDisclosureRecord` and `verifyDispute` read the
key list once, after the shape. A record missing one of the three is still
`dispute-shape`, with or without another member: `pqCoseHex` left out is
`dispute-shape`, while `pqCoseHex: ""` is `pq-signature-missing`. A record
whose `hybrid` is not 1 is `dispute-shape` before any extra member is looked
at.

| Claim | Label | Content |
| --- | --- | --- |
| `disputeId` | -70701 | The dispute this record answers |
| `recipient` | -70702 | Thumbprint of the recipient key |
| `receiptHashes` | -70703 | The receipts whose claims are disclosed |
| `claims` | -70704 | Rows of `[receiptHash, [claim names]]` |
| `createdMs` | -70705 | When the record was made, as a non-negative safe integer of milliseconds |
| `retentionUntilMs` | -70706 | Until when the sender says the recipient may keep it |
| `openingHash` | -70707 | SHA-256 of the opening COSE_Sign1 octets |

The record MUST reference a verified opening: `openingHash` MUST be the
hash of that opening, and the opening MUST verify under the same pins
and the same held receipts. Otherwise the record MUST be refused as
`opening-unverified`. A `disputeId` that is not the opening's MUST be
refused as `dispute-id-mismatch`. An empty `disputeId` MUST be refused
as `missing-dispute-id`.

The recipient MUST be one of the opening's parties, the opener, or a
pinned arbiter. Any other recipient MUST be refused as
`recipient-not-party`.

Each disclosed claim MUST be inside the opening's request for that
receipt and inside the claims the opening's checks read. The control-field
table is `spec/notes/control-fields.md`. Structural receipt claims
MUST NOT be disclosed: `policyHash`, `manifestHash`, `noManifest`,
`timestampMs`, `nonce`, `prevReceiptHash`, and `outcome`. A structural
claim MUST be refused as `structural-claim`, including when a check
reads it. A claim the opening did not request MUST be refused as
`claim-not-requested`. A claim the named checks do not read MUST be
refused as `claim-outside-check`. The first of those three names that
applies is the refusal.

`payer` is read by the shared receipt payload-equality row
(`receipt-payload`). `step-8-match` reads `amount`, `currency`, and
`x402PaymentRef`. `ref-sieve` reads `x402PaymentRef`. `repeated-ref`
reads `amount`, `currency`, and `x402PaymentRef`.
`step-8-completeness` reads `x402PaymentRef` only: the amount and
currency of that check are the reconciliation row, not the receipt.
A row with an empty claim list is still a row. Its `receiptHash` MUST
be in the opening and in the held receipts. An empty list MUST NOT
skip that membership test. Either miss MUST be refused as
`receipt-unheld`. A verifier SHOULD treat a check with an empty
redactable set as reading no business claim.

## Recipient retention statement

The recipient SHOULD state what it keeps. The statement MUST be a
COSE_Sign1 whose content type is
`application/cedulon-recipient-retention`, signed by the recipient key.

| Claim | Label | Content |
| --- | --- | --- |
| `thumbprint` | -70801 | Thumbprint of the recipient key |
| `disputeId` | -70802 | The dispute |
| `claims` | -70803 | Claim names received |
| `retentionUntilMs` | -70804 | Until when the recipient keeps them |
| `checks` | -70805 | The checks those claims were needed for |
| `disclosureHash` | -70806 | SHA-256 of the disclosure record's classic COSE_Sign1 octets |

`disputeId` MUST be the disclosure record's. Otherwise the statement
MUST be refused as `retention-dispute-mismatch`. The thumbprint MUST be
the disclosure's recipient, and it MUST be the signing key. Otherwise
the statement MUST be refused as `retention-thumbprint-mismatch`.
`disclosureHash` MUST be the hash of that disclosure record. The
dispute reads the disclosure once, verifies that record, and binds
the retention statement to those bytes and claims. A later read of
the same property MUST NOT be used. Otherwise the statement MUST be
refused as `retention-record-hash` when the hash differs, or as
`retention-dispute-mismatch` when the dispute id differs. A signature
that does not verify MUST be refused as `retention-signature`.

When the dispute is handed over without a statement, the verifier MUST
report `recipient-retention-unstated`. That is a warning. The guarantee
MUST be conditional. It is not a pass. The claims a statement may list
are the claims the opening's checks read, not the checks the statement
names. When the statement lists a claim that none of the opening's
checks reads, the verifier MUST report `recipient-claims-exceed-check`.
That is a finding. The guarantee for that finding is unconditional.
A check the opening does not name MUST be refused as
`retention-check-not-opened`. A `retentionUntilMs` later than the
disclosure record's MUST be refused as `retention-until-exceeded`.
An earlier instant is not that refusal. A claim the disclosure record
did not disclose MUST be refused as `retention-claim-undisclosed`.
When a claim is both undisclosed and unread by the opening's checks,
the finding is the result. If verification throws, the verifier MUST
return `dispute-shape` and MUST NOT propagate the exception. These two
finding names are finding codes. The refusal names above are not.

## Hybrid opening and retention statement

The opening and the retention statement each have a hybrid form beside
the classic one: the wrapper `{ hybrid: 1, receipt, pqCoseHex }`, whose
`receipt` is the classic record and whose `pqCoseHex` is an ML-DSA-87
COSE_Sign1. Both halves sign the same payload, and the ML-DSA-87 half
binds the whole classic COSE_Sign1 octets through a SHA-384 pair digest
in its protected header. Both halves carry the record's content type. `openingHash` and `disclosureHash` stay the
hashes of the classic octets. `verifyHybridDisputeOpening` takes the
roots as `{ issuer, payee?, arbiter? }`, each a policy built by
`createHybridPolicy`. `verifyHybridRecipientRetention` takes the
recipient's policy. Both read the `receipt` role pairs only.

Roots that are not a plain object, lack `issuer`, carry another member,
hold an accessor or a non-enumerable member, or hold a member that is
not a built policy MUST be
refused as `hybrid-policy-invalid` before any evidence is read, and a
getter MUST NOT be called. The same holds for a recipient policy that is
not a built policy. Both halves MUST verify under one pair of those
policies. A pair no policy pins, or an Ed25519 half and an ML-DSA-87
half from two different pairs, MUST be refused as
`issuer-key-mismatch`. `opener`, and the statement's `thumbprint`, MUST
be the thumbprint of the Ed25519 key of the pair that verified.

A bare classic record presented to a hybrid verifier MUST be refused as
`pq-signature-missing` with detail `legacy-object`. A wrapper whose
`pqCoseHex` is absent or empty MUST be refused as `pq-signature-missing`
with detail `pq-absent`. The wrapper and its classic half are read once,
as own data. An accessor, a symbol key, or a non-enumerable member on
the wrapper MUST be refused as `pq-suite-mismatch` with detail
`wrapper-members`, and a wrapper that is not a plain object with detail
`wrapper-type`; on the classic half it is `dispute-shape`. The other
codes keep the names above, and a hybrid refusal also carries the
hybrid layer's detail. `retention-until-exceeded` and
`retention-claim-undisclosed` keep the signed claims, and only after
both halves verified.

The classic half's `publicKeyPem` and `signature` members are not
signed. They are informative: the keys that decide are the pairs of the
caller's policy, so a classic half whose `publicKeyPem` names another
key gives the same result. The classic verifier does the same: it
checks the opening under the caller's roots, not under the presented
key.

## Hybrid dispute report

`verifyDisputeHybrid(input, trust)` and
`verifyDisputeHybridStructured(input, trust)` give the dispute report for
a hybrid opening, a disclosure record, and an optional hybrid retention
statement. `input` holds the presented records and the caller's held
receipt hashes. `trust` holds the pairs: `roots`, the sender's `policy`,
and `recipientPolicy`.

`trust` MUST be read once, before any evidence, and a getter on it or on
`roots` MUST NOT be called. A `trust` or `roots` that is not a plain
object, has another member, or holds an accessor or a non-enumerable
member MUST be refused as `hybrid-policy-invalid`. So MUST an absent
`roots.issuer` or `policy`, and any policy that `createHybridPolicy` did
not build. An input member named `pins`, `roots`, `policy`, or
`recipientPolicy`, own or inherited, MUST be refused as
`dispute-trust-not-input` before any evidence is verified, whatever its
value.

The disclosure record MUST be bound to the classic opening inside the
verified hybrid wrapper. Its `openingHash` MUST be the hash of those
octets, or the dispute is refused as `opening-unverified`. The recipient
may be the arbiter by the thumbprint of an Ed25519 key in the `receipt`
role of `roots.arbiter`; a key that policy pins only in its `checkpoint`
role is not the arbiter's, and the record is refused as
`recipient-not-party`. An opening the
hybrid verifier refuses gives that verifier's code. A retention
statement without `trust.recipientPolicy`, or one signed by a pair that
policy does not pin, MUST be refused as `retention-signature`. The other
codes, findings, and warnings are the classic report's.

## What the list asked for

Item 4, Darren Wright, 18 November 2026,
<https://mailarchive.ietf.org/arch/msg/audit/jFdK8S-A4peH1oeB8GPgAHjiyw0/>:
"Disclosure only in a dispute, and only to its parties." The opening
names the dispute and the parties. A disclosure that is not for a
verified opening, or not for one of those parties or the pinned
arbiter, is refused.

Item 5, the same message: "Stated retention. Every record, and every
auditor, states how long it keeps what it holds. An auditor keeps only
what its check needs." The disclosure carries `retentionUntilMs`. The
recipient states the same for the claims it received, and names the
checks. A claim the opening's checks do not read is
`recipient-claims-exceed-check`. A later retention instant is
`retention-until-exceeded`. A claim the disclosure did not disclose is
`retention-claim-undisclosed`. A missing statement is
`recipient-retention-unstated`.

Item 9, Mark Atwood, 3 December 2026,
<https://mailarchive.ietf.org/arch/msg/audit/uNg4l3vigRpgSlnOjicwHM2NhUk/>:
"evidence is handed over, and no party learns of a check by being asked
to answer it." These records are objects a sender hands to a recipient.
There is no query.
