# Finding object (design note)

This is not a specification. `-01` says finding codes are diagnostic
identifiers, not an interop surface
(`spec/draft-dogru-cedulon-01.md`, the paragraph that begins "The
identifiers below are for diagnostic output"). That decision was
correct for `-01`: inventing a wire format in the same turn as the
codes would have frozen a guess.

The cost is that two implementations cannot compare findings
machine-to-machine. This note is the portable object we would emit
today, and the schema next to it is what `audit --json` already
satisfies. Whether that object becomes normative in `-02` is a later
call; the recommendation at the end is the one this tree would make.

## Envelope

```
{
  findingObjectVersion: 1,
  ok: boolean,
  guarantee: "unconditional" | "conditional",
  summary: string,          // raw value; formatAudit prints it on a summary-tagged line
  receipts: number,         // counts.receipts.submitted, the total the audit measured
  findings: Finding[],      // severity is fail or omitted
  warnings: Finding[],
  scope?: AuditScope,       // the account, rail and window an extract declared
  counts: AuditCounts       // the class every row landed in
}
```

`ok` is true only when `findings` is empty. `guarantee` is
`unconditional` only when there are no warnings and the extract itself
was not doubted. Those two fields are the ones a consumer can act on
without understanding every code.

`counts` is the population the findings were drawn from: on the
receipt side how many were submitted, attested, covering, in scope,
aborted and settled, and of the settled ones how many were matched,
deferred, carried by an adjacent window, unmatched, repeated or left
unreconciled; on the settlement side the rows and the same classes less
`carried`. `attested` is only receipts that verify under a usable pinned
issuer key (zero with no pin, or when a stated pin cannot be read).
`covering` is the coverage set: under a usable pin, the attested set;
with no pin stated, every submitted receipt the profile admits; empty
when a stated pin cannot be read. The identity
`attested ≤ covering ≤ submitted` holds on every report (measured in
`tests/audit-counts.test.ts`). Every settled receipt and every row lands
in exactly one class, so the totals add up on both sides, and `matched`
is the same number on each.
A row the audit rightly excluded without a finding, a receipt the next
window names or a spend that was aborted, is on the record here and
nowhere else (`EXTERNAL_REVIEW.md`, Round 5). `counts` is optional in
this object, because the posted draft asks no implementation for class
counts and another producer may not compute them; a producer that emits
it emits the whole shape. This implementation always emits it, and that
is a promise of the package, not of the schema.

## Finding

```
{
  code: string,             // diagnostic id from -01, or an extension
  id: string,               // subject (ref, nonce, epoch, "extract")
  detail: string,           // operator-facing sentence
  severity?: "fail" | "warn",
  needs?: {                 // boundary-deferred only
    evidence: "previousExtract" | "nextExtract" | "receipts",
    ref: string,
    windowEndMs?: number,   // previousExtract: where that extract must end
    windowStartMs?: number, // nextExtract: where that extract must start
    rowFromMs?: number,     // the adjacent extract's band facing this window,
    rowToMs?: number        // half-open, where its row must sit
  }
}
```

`needs` says what would resolve a `boundary-deferred` item, in the
names of the audit input. A receipt deferred at the opening edge needs
the previous window's extract, ending where this window starts, with a
row for its `ref`, amount and currency inside that extract's facing
band; at the closing edge, the following window's extract. A deferred
settlement row needs a presented receipt that names its `ref`, at any
timestamp, so it carries no band. The field changes nothing about the
verdict, and no other finding carries it.

Decision-profile codes (0.13.0 prepared, not published):
`decision-without-effect` (allow, no row), `effect-without-decision`
(row, no record), `effect-against-refusal` (deny/defer and a row on
the same ref; the worst), `effect-mismatch` (allow, row, hash differs),
`effect-class-mismatch` (allow, row, `effectClass` differs, hash equal).

`presented-object-malformed` (audit fails): the audit input or its
configuration could not be read; no report could be computed. Used by the
safety net around `audit` / `auditWindows` with finding id `input`.

Unknown properties on a finding are allowed. The schema says so. A
producer may add `ref`, `amount`, or a language tag without a version
bump, as long as it does not rename or reuse `code` / `id` / `detail`.

## Relation to `guarantee`

`guarantee` is not a finding. It is a statement about the report. A
consumer that only understands `ok` and `guarantee` already knows
whether to treat the books as closed. Findings explain why.

A warning such as `unauthenticated-extract` keeps `ok` true and forces
`guarantee=conditional`. That split is the point of `MUST-T10-14`: the
human output already prints both. The JSON object must not hide either.

## Versioning

`findingObjectVersion` is an integer. A consumer that sees a version it
does not implement must not claim it understood the object. It may
still read `ok` and `guarantee` if those keys are present and typed as
here; that is a courtesy, not a contract.

Adding an optional field on a finding is not a version bump. Removing
or renaming a required envelope field is. Adding a new `code` is not a
version bump (see unknown codes). Adding an envelope member the schema
lists as optional is not one either, and a consumer that validates with
`additionalProperties: false` from an older copy of the schema will
refuse the new member until it updates the schema; `scope` and `counts`
both arrived that way, at version 1.

The version-1 `code` enum also names four hybrid diagnostics, appended
after `presented-object-malformed` and in this order:
`pq-signature-missing`, `pq-signature-bad`, `pq-suite-mismatch`,
`pq-unsupported-runtime`. A consumer that validates hybrid audit output
needs that expanded enum. An older copy of the enum rejects those four
strings. `findingObjectVersion` stays 1.

After those four, the same enum appends the time-anchor and retention
diagnostics, in this order: `time-anchor-missing`,
`time-anchor-pending`, `time-anchor-header-unpinned`,
`time-anchor-late`, `time-anchor-block-time-skew`,
`time-anchor-before-window-end`, `time-anchor-digest-mismatch`,
`time-anchor-bad-magic`, `time-anchor-bad-version`,
`time-anchor-file-hash-op`, `time-anchor-truncated`,
`time-anchor-trailing-bytes`, `time-anchor-unknown-op`,
`time-anchor-unknown-attestation`, `time-anchor-proof-too-large`,
`time-anchor-too-deep`, `time-anchor-too-many-ops`,
`time-anchor-msg-too-long`, `time-anchor-malformed`,
`time-anchor-merkle-mismatch`, `time-anchor-block-hash-mismatch`,
`time-anchor-header-difficulty`, `time-anchor-test-network`,
`time-anchor-header-malformed`, `time-anchor-bad-window`,
`time-anchor-endms-mismatch`, `retention-before-window-end`,
`retention-unstated`, `retention-short`, `count-audience-unstated`,
`count-audience-exceeded`. An extract time anchor reuses these codes
and does not add one. The finding `id` names a checkpoint as `epoch-`
plus the epoch. A finding bound to a presented extract is `extract:`
plus its account, rail and window. A malformed hex proof, an unreadable
proof header, and an unmatched digest use `id: "time-anchor"`. The
refusals `retention-until-invalid`, `dispute-period-invalid` and
`count-audience-invalid` are sign and decode names, not finding codes.
Adding these codes does not change `findingObjectVersion`, which stays
1. The published `0.20.1` packages still report 62 finding codes.
0.21.0 is a published release and its packages report 93 codes,
including this time-anchor and retention list.

After `count-audience-exceeded` this tree appends
`identifier-scope-unstated`, `identifier-scope-global`, and
`timing-audience-exceeded`. The refusals `identifier-scope-invalid` and
`timing-audience-invalid` are sign and decode names, not finding codes.
`findingObjectVersion` stays 1. An optional `checksNotRun` array on the
finding object lists checks that were not run; it is omitted when empty.
The published 0.21.0 packages still report 93 finding codes.

After `timing-audience-exceeded` this tree appends `disclosure-absent`.
It is a warning. A blinded receipt did not disclose a claim that one
check reads, so that check was not run. The guarantee is conditional.
It is not a pass and it is not a balanced result. The refusal names of
the blinded profile (`missing-kbt`, `kbt-aud`, `kbt-cnf`,
`disclosure-digest-mismatch`, `disclosure-structural`,
`duplicate-disclosure`) are sign and verify names, not finding codes.
`findingObjectVersion` stays 1. That brought this tree's `FINDING_CODES` to 97.

After `disclosure-absent` this tree appends `recipient-retention-unstated`
and `recipient-claims-exceed-check`. The first is a warning: a dispute
was handed over without the recipient's retention statement, and the
guarantee is conditional. The second is a finding: the statement lists
a claim that none of the opening's checks reads. The refusal names of the
dispute records (`missing-dispute-id`, `unpinned-signer`,
`receipt-unheld`, `opener-mismatch`, `recipient-not-party`,
`claim-not-requested`, `claim-outside-check`, `structural-claim`,
`opening-unverified`, `retention-dispute-mismatch`,
`retention-thumbprint-mismatch`, `retention-record-hash`,
`retention-check-not-opened`, `retention-until-exceeded`,
`retention-claim-undisclosed`) are sign and
verify names, not finding codes. `findingObjectVersion` stays 1. That
brought this tree's `FINDING_CODES` to 99. The published 0.21.0 packages
still report 93.

After `recipient-claims-exceed-check` this tree appends `claim-erased`,
`erasure-of-financial-claim`, `erasure-record-unmatched`, and
`erasure-record-invalid`.
`claim-erased` is a warning: a check already reported `disclosure-absent`
for a claim, and a verified erasure record names that claim. It does not
invent a check for a hidden `payer` or `payee` that nothing reads. The
guarantee is conditional. `erasure-of-financial-claim` is a finding:
`amount`, `currency`, or `x402PaymentRef` was erased before the window's
signed `retentionUntilMs`, or no such retention is signed, whether or not
the claim is still disclosed. Equality with `retentionUntilMs` is allowed.
`erasure-record-unmatched` is a warning: the record names a receipt the
audit was not given. `erasure-record-invalid` is a finding: the presented
record failed verification, or its `erasedAtMs` is later than trusted
time, earlier than the receipt, or a `retention-ended` basis before the
signed retention. The detail carries the verify refusal
(`erasure-shape`, `unpinned-signer`, `signer-mismatch`,
`pq-signature-missing`). Those names stay sign and verify names. With no
trusted clock, and no verified block time at or after the signed
retention, a financial erasure says `no trusted time`. A block time
before that retention does not end it, and it is not an upper bound on
`erasedAtMs`. `findingObjectVersion` stays 1. This tree's
`FINDING_CODES` is 103. The published 0.22.0 packages still report 99.

## Unknown codes

Carry-and-mark, not fail-closed on the code itself.

- If `ok` is false, an unknown `code` does not make the report
  healthier. Leave `ok` false.
- If `ok` is true and a finding or warning carries a code the consumer
  does not know, the consumer must not keep an unconditional
  guarantee. Mark the row (`unrecognized: true` is enough) and treat
  `guarantee` as conditional.
- The consumer must not invent a failure solely because a code is new.
  That would make adding a diagnostic a breaking change.

Fail-closed on the *envelope* (`ok`, `guarantee`) stays. Fail-closed on
an unknown *string* would punish evolution.

## Extensibility

New codes are lowercase kebab-case. A vendor prefix (`x-…`) is for
local diagnostics that will not be asked of another implementation.
Do not put a vendor prefix on a code that `-02` might later name.

## `-02` recommendation

Do not make this object normative in `-02`.

`-01` kept the codes diagnostic so two implementations could still
disagree on how they print. Turning the envelope into a MUST before a
second implementation has emitted it would freeze field names we have
only used ourselves.

What `-02` can say, if it says anything:

- An implementation that emits machine-readable findings MUST include
  `ok` and `guarantee` with the meanings already in `-01`.
- Finding `code` values remain diagnostic identifiers.
- A published JSON shape is optional (`MAY`) and, if used, SHOULD
  match this version-1 envelope.

The schema in `docs/finding-object.schema.json` is the running check
for that MAY, not a draft section.
