# Control fields

Input for selective disclosure. This note is not a posted draft.

Every check `audit` runs is one row below. A claim is listed when that
check compares its value or uses it to decide membership. A digest that
covers a whole signed object is named as that digest. The claims inside
the octets are not repeated on the row.

`tests/control-fields.test.ts` locks the rows marked "tested": changing
a listed claim makes that check's finding appear, and changing a claim
the row does not list leaves that check's result as it was.

Labels live in one place:

| Object | Labels | Where |
|---|---|---|
| Spend Receipt | -70001..-70012 | `packages/receipts/src/index.ts:32-45` |
| Countersignature | -70401..-70402 | `packages/receipts/src/index.ts:48-52` |
| Epoch checkpoint | -70101..-70112 | `packages/checkpoint/src/checkpoint.ts:30-43` |
| Trade Manifest | -70201..-70208 | `packages/manifest/src/index.ts:17-26` |
| Decision Record | -70501..-70513 | `packages/core/src/decision-record.ts:27-41` |

Rail-extract fields have no integer label. A row is `ref`, `amount`,
`currency`, `timestampMs`, and optional `beneficiary`
(`packages/x402-adapter/src/rail.ts:115-122`). The body adds
`accountId`, `railId`, `windowStartMs`, `windowEndMs`, `settlements`,
and optional `clockSkewMs` (`rail.ts:124-132`). Absent `clockSkewMs`
is 300000 (`rail.ts:29`). An effect row is `ref`, `effectHash`,
`effectClass`, `timestampMs`, and optional `actor`
(`packages/effect-extract/src/effect.ts:9-15`).

`receiptHash` is SHA-256 of the receipt's COSE octets
(`packages/receipts/src/index.ts:579-584`). `checkpointHash` is the
same construction for a checkpoint
(`packages/checkpoint/src/checkpoint.ts:646-651`).

## Shared steps

These run before a row's own comparison. A later row says "shared …" instead of listing the claims again.

| Step | What it reads | Where |
|---|---|---|
| Receipt signature and payload equality | The signature, the COSE encoding, and whole-payload equality of the decoded claims with the presented claims. Every receipt claim is in that equality, including `payer`. | `verifyReceiptUnderPin`, `packages/receipts/src/index.ts:447-469` |
| Checkpoint signature and payload equality | The signature under the pin, and equality of the decoded payload with the presented claims. A further label the verifier does not know fails this check. | `verifyCheckpointUnderPin`, `packages/checkpoint/src/checkpoint.ts:621`; payload equality in `payloadClaimsMatch`, `packages/checkpoint/src/checkpoint.ts:563-574` |
| Decision signature, shape, and payload equality | The signature, then `assertDecisionRecordClaims`, then whole-payload equality. `requestHash` and `inputsHash` are also format-checked. | `verifyDecisionRecord`, `packages/core/src/decision-record.ts:207-223`; shape at `:142-176` |
| Manifest pin | The stated publisher key against the manifest signature. | `packages/audit/src/index.ts:2677-2752` |
| Manifest body | Canonical equality of the decoded payload and the presented JSON body. That includes `description` and `cancelCondition`. A difference is `manifest-body-mismatch`. | `manifestBodyDiffers`, `packages/manifest/src/index.ts:209-216`; reported at `index.ts:2743-2751` |
| Effect shape | Effect row `actor`, when present, must be a string. A non-string is `malformed-effect-actor`. | `packages/effect-extract/src/effect.ts:113-114` |
| Extract signature and shape | The rail signature, decoded as base64, and the body shape (`accountId`, `railId`, the window, and each row). | `railExtractShapeRefusal` and `verifyRailExtract`, `packages/x402-adapter/src/rail.ts:37-110`, `:169-200` |

## Spend audit

Columns after the finding codes split one check's reads: signature, encoding, shape, or whole-payload equality; which records are selected; the business comparison; and what the finding id or text uses.

| Check | Finding codes | Verify | Select | Compare | Finding id or text | Where |
|---|---|---|---|---|---|---|
| chain (step 6) | `receipt-chain-break` | Shared receipt payload equality. | Issuer-chain order by `prevReceiptHash` (-70011). A valid anchor also selects from checkpoint `chainHeadHash` (-70105). | `prevReceiptHash` against `receiptHash` of the previous receipt. | Nonce is the finding id. | `findReceiptChainBreak`, `packages/audit/src/index.ts:793` |
| window, tested | `window-coverage` | Shared receipt payload equality. | Receipt `timestampMs` (-70009) in checkpoint `startMs` (-70102) and `endMs` (-70103). Adjacency reads `epoch` (-70101) and `prevCheckpointHash` (-70107). | One window, half-open. | The receipt nonce, or `epoch-N`. | `inCheckpointWindow`, `index.ts:599`; `findWindowCoverage`, `index.ts:1432` |
| count | `checkpoint-total-mismatch` (id `epoch-N-count`) | Shared receipt payload equality. | Every receipt in the half-open window, aborted included, by `timestampMs`, `startMs`, `endMs`. | Checkpoint `receiptCount` (-70104) against that count. | id `epoch-N-count`. | `findCheckpointTotalMismatches`, `index.ts:1499` |
| totals, tested | `checkpoint-total-mismatch` (id `epoch-N`), `malformed-amount`, `checkpoint-totals-redacted` | Shared receipt payload equality. | Same window. `outcome` aborted is skipped. | Per-currency sum of `amount` (-70003) and `currency` (-70004) against checkpoint `totals` (-70106). `totals: null` skips the comparison. | id `epoch-N`. | `totalsFromReceipts`, `checkpoint.ts:291-316`; `index.ts:1499` |
| checkpoint head | `checkpoint-head-mismatch` | Shared receipt payload equality. | Last in-window receipt on the issuer chain (`timestampMs`, `startMs`, `endMs`, `prevReceiptHash`). | Checkpoint `chainHeadHash` (-70105) against that `receiptHash`. | id `epoch-N-head`. | `findCheckpointTotalMismatches`, `index.ts:1499` |
| checkpoint chain | `checkpoint-total-mismatch` (id `checkpoint-chain-N`) | The checkpoint signature. | Epoch order. | `prevCheckpointHash` (-70107) against `checkpointHash` of the previous checkpoint. | id `checkpoint-chain-N`. | `findCheckpointTotalMismatches`, `index.ts:1499` |
| equivocation | `equivocation` | The checkpoint signature. | Verified checkpoints of one `epoch`. | Distinct `checkpointHash` values. | id `epoch-N`. | `findEquivocationFinding`, `index.ts:1633` |
| step 4 manifest terms, including payee | `manifest-terms-mismatch` | Shared manifest pin and manifest body. Terms are the signed payload. | Receipts whose `manifestHash` (-70006) names the presented manifest, including a receipt that is also `noManifest` (-70007); a receipt with `noManifest` and a null `manifestHash` is not compared. | Receipt `amount`, `currency`, `timestampMs`, `payee` (-70002) against manifest `amount` (-70202), `currency` (-70203), `expiresAtMs` (-70206), and string `payee` (-70208). | The receipt ref or nonce. | `profile.ts:151-170` |
| manifest cover | `manifest-covers-no-receipt` | Shared manifest pin. | Presented receipts. | Receipt `manifestHash` against the manifest hash. | id `manifest`. | `auditDetailed` |
| manifest pin | `unauthenticated-manifest`, `trust-key-unreadable`, `manifest-key-mismatch`, `carried-key-mismatch` | Shared manifest pin. | The presented manifest. | The signature under the pinned publisher key. | id `manifest`. | `index.ts:2677-2752` |
| manifest body | `manifest-body-mismatch` | Shared manifest body. | A manifest whose signature verified under the pin. | Canonical equality of the decoded payload and the presented body, including `description` and `cancelCondition`. | id `manifest`. | `index.ts:2743-2751` |
| hash grammar | `malformed-policy-hash`, `malformed-manifest-hash`, `malformed-prev-receipt-hash`, `malformed-chain-head-hash`, `malformed-prev-checkpoint-hash`, `malformed-acceptance-criteria-hash`, `malformed-ap-two-mandate-hash` | Shared receipt payload equality also format-checks these hashes. | The presented receipt, checkpoint, or manifest. | `policyHash` (-70005), `manifestHash`, `prevReceiptHash`, checkpoint `chainHeadHash` and `prevCheckpointHash`, manifest `acceptanceCriteriaHash` (-70204) and `ap2MandateHash` (-70207) are 64-character lowercase hex. | The field name is the code. | `findMalformedHashClaims`, `index.ts:2297` |
| step 5 ref sieve, tested | `receipt-without-settlement` is raised or withheld by what this sieve keeps. The sieve's own result is `counts.receipts.inScope`. | Shared receipt payload equality and shared extract signature. | A ref on the extract is in scope. Otherwise receipt `timestampMs` against extract `windowStartMs` and `windowEndMs`. | Membership. Amount is not read. | `counts.receipts.inScope`. | in-scope filter in `auditDetailed`; `profile.ts:187-188` |
| step 5 boundary and adjacent naming | `boundary-deferred`; may replace a completeness finding | Shared extract signature. | Receipt `timestampMs` and the row's `timestampMs` against `windowStartMs`, `windowEndMs`, and `clockSkewMs`. A neighbour row is selected by `ref` and that extract's window edge. | `x402PaymentRef`, `amount`, and `currency` name the carried row. | The row `ref` for a row. The receipt nonce for the receipt side. | Row `timestampMs` at `index.ts:1258`; receipt id `r.claims.nonce` at `index.ts:1350`; `classifySettlementMatches`, `index.ts:1120` |
| step 7 duplicate ref | `duplicate-ref` | Shared receipt payload equality. | Settled receipts (`outcome`) and extract rows, grouped by ref. | A ref that appears more than once. | The ref, and the side word. | `pushDuplicateRefsFromGroups`, `index.ts:876`; called at `:1157-1158` |
| duplicate nonce, tested | `duplicate-nonce` | Shared receipt payload equality. | Settled receipts. A shared `x402PaymentRef` suppresses the finding. | `nonce` (-70010) repeated across distinct refs. | The nonce. | `findReceiptNonceClashes`, `index.ts:951` |
| step 8 match, tested | `settlement-mismatch` | Shared receipt payload equality and shared extract signature. | Joined by receipt `x402PaymentRef` and row `ref`. | `amount` and `currency` as exact strings. Row `timestampMs` is not compared. | The ref. | `profile.ts:198-206` |
| step 8 completeness | `settlement-without-receipt`, `receipt-without-settlement`, `settled-without-ref` | Shared receipt payload equality. | `outcome` settled, and whether `x402PaymentRef` is on the extract. | A side with no counterpart. | Nonce for a receipt; ref for a row. The unmatched-row sentence names `amount` and `currency`. | `classifySettlementMatches`, `index.ts:1120`; `rowWithoutRecordDetail`, `profile.ts:219-221` |
| step 9 repeated ref, tested | `settlement-mismatch`, `settlement-without-receipt`, `malformed-amount` | Shared receipt payload equality. | Grouped by receipt `x402PaymentRef` and row `ref`. | Per-currency sums of `amount`. An amount outside `0\|[1-9][0-9]*` is `malformed-amount`. Redistributing row amounts that keep the same per-currency total still passes. | The ref. | `profile.ts:94-148` |
| beneficiary | `beneficiary-mismatch` | Shared receipt payload equality. | A one-to-one matched ref whose row `beneficiary` is a string. | Exact octets of row `beneficiary` and receipt `payee`. | The ref. | `index.ts:1313` |
| counterparty unbound | `counterparty-unbound` (warning) | Shared manifest body. | Fires when both identity fields are missing: no string manifest `payee` and no string row `beneficiary`. | The receipt `payee` is not read here. | id `counterparty`. | `counterpartyUnbound`, `profile.ts:227-230`; id at `index.ts:3345` |
| countersign | `countersign-bad`, `countersign-key-mismatch`, `countersign-missing`, `unauthenticated-countersigner`, `carried-key-mismatch` | The countersignature over `receiptCose` (-70401). | Settled receipts (`outcome`). The pin map is keyed by `payee`. | The bound COSE. | The receipt nonce. | `findCountersignFindings`, `index.ts:1818` |
| delivery | `delivery-mismatch` | Shared manifest body for `acceptanceCriteriaHash`. | Receipts that name the manifest (`manifestHash`, `noManifest`). | Countersignature `deliveredHash` (-70402) against that hash. | The receipt nonce. | `findCountersignFindings`, `index.ts:1818` |
| step 10 aborted | (no code; the receipt is left out of match and totals) | Shared receipt payload equality. | `outcome` aborted. | The receipt is not summed and does not expect a row. | — | `profile.ts:190-191`; `totalsFromReceipts`, `checkpoint.ts:291-296` |
| step 1 extract rows | `extract-settlement-mismatch` | Shared extract signature and shape. | The presented row list. | Row `ref`, `amount`, `currency`, `timestampMs` against the caller list. | The row ref. | `sameSettlements`, `index.ts:1970` |
| step 2 extract signature | `unauthenticated-extract`, `extract-key-mismatch`, `trust-key-unreadable`, `settlement-comparison-skipped` | Shared extract signature and shape. | The presented extract. | The signature under the pinned rail key. | id `extract`. | `verifyPresentedExtract`, `index.ts:564` |
| step 3 extract scope | `extract-scope-mismatch`, `unstated-audit-window`, `unstated-audit-scope` | Shared extract signature. | Body `windowStartMs`, `windowEndMs`, `accountId`, `railId`, and the same fields on a neighbour. | Row `timestampMs` inside that window, and row `ref`. | id `extract`, or the row ref. | `expectedWindowState`, `index.ts:2320` |
| issuer pin | `issuer-key-mismatch`, `unauthenticated-issuer`, `trust-key-unreadable`, `carried-key-mismatch` | Shared receipt payload equality. Diagnosis also reads checkpoint `epoch`, `chainHeadHash`, and `prevCheckpointHash`. | Receipts and checkpoints that verify under a usable issuer pin. | The pin, not the carried key. | Nonce, ref, or `epoch-N`. | `pinnedKeys`, `index.ts:257` |
| retention and audience | `retention-before-window-end`, `retention-short`, `retention-unstated`, `count-audience-unstated`, `count-audience-exceeded`, `identifier-scope-unstated`, `identifier-scope-global`, `timing-audience-exceeded` | The checkpoint signature under a usable issuer pin. A carried key is not this decision. | Coverage checkpoints. | `retentionUntilMs` (-70108), `endMs`, `disputePeriodMs` (-70109), `countAudience` (-70110), `identifierScope` (-70111), `timingAudience` (-70112). | `epoch-N`. | `receiptTimeGate`, `index.ts:3949`; `applyRetentionAudience`, `index.ts:3964` |
| checkpoint time anchor | `time-anchor-missing`, `time-anchor-digest-mismatch`, `time-anchor-endms-mismatch`, `time-anchor-before-window-end`, `time-anchor-late`, `time-anchor-header-unpinned`, and the proof-parse codes | SHA-256 of the checkpoint COSE octets. Bitcoin options are read only after that digest matches. | The checkpoint whose digest matches. | Signed `endMs` against the block time. A different caller `endMs` is `time-anchor-endms-mismatch`. | `epoch-N`, or `id: "time-anchor"` when no checkpoint matches. | `verifyCheckpointTimeAnchor`, `packages/checkpoint/src/time-anchor.ts:658` |
| extract time anchor | the same `time-anchor-*` codes | The signature is re-encoded as standard padded base64. The body must be I-JSON. The key must be a SubjectPublicKeyInfo. | The presented extract whose anchored digest matches. A failed proof does not cover. | Signed `windowEndMs` from the hashed copy, against the block time. | A bound extract is `extract:` plus account, rail and window. Hex, an unreadable header, and an unmatched digest use `id: "time-anchor"`. | `prepareAnchoredExtract`, `time-anchor.ts:814`; `collectExtractAnchorNotes`, `index.ts:4074` |
| witness | `checkpoint-not-anchored`, `witness-entry-unattributable`, `checkpoint-withheld`, `witness-inclusion-invalid`, `witness-inclusion-not-exercised`, `equivocation`, `unauthenticated-witness` | The inclusion receipt and the checkpoint signature. | Checkpoints and inclusion receipts. `epoch` and `statementHash` select the log entry. | The inclusion proof against the checkpoint's signed octets. | `epoch-N`. `unauthenticated-witness` names the missing witness pin. | `findTransparencyWitness`, `index.ts:1716`; pushed at `index.ts:3472` |

`identifierScope` (-70111) is `interaction`, `domain`, or `global`.
`timingAudience` (-70112) is `public`, `parties`, or `auditor`, the same
order as `countAudience`. Absent claims are omitted. Null is refused
(`identifier-scope-invalid`, `timing-audience-invalid`). Those two names
are sign and decode refusals, not finding codes. `requireIdentifierScope`
warns `identifier-scope-unstated` when the claim is absent and
`identifier-scope-global` when the claim is `global`. A verifier role
outside `timingAudience` warns `timing-audience-exceeded`. The checks that
read receipt `timestampMs` are withheld only for checkpoints that verify
under a usable issuer pin. A carried key does not withhold them. When
every such checkpoint excludes the role, the checks are listed and not
run, and the report does not record a pass for them: per-receipt window
membership, count, totals, checkpoint head, the expiry sentence of step 4
manifest terms, the time arm of step 5 ref sieve, and the receipt arm of
step 5 boundary. When only some trusted checkpoints exclude the role,
those checks are withheld only for that checkpoint's window, and
`checksNotRun` names that window. Membership is the checkpoint chain,
not receipt `timestampMs`. Window adjacency, the receipt chain, and the
checkpoint chain do not read receipt `timestampMs` and still run. The
list is built in `packages/audit/src/index.ts:3910-3962`.

`auditWindows` runs the same per-window audit. Across windows it reads
`nonce` and `outcome` (`packages/audit/src/windows.ts:154-170`),
`x402PaymentRef` and `outcome` (`windows.ts:180-194`), and deferred-row
`ref` (`windows.ts:301-320`). The hybrid entry verifies the PQ envelope
and then runs this walk. It compares no extra spend claim
(`packages/audit/src/hybrid-audit.ts`).

## Decision profile

These rows run when the audit's profile is the decision profile.
`packages/audit/src/profiles/decision.ts`.

| Check | Finding codes | Verify | Select | Compare | Finding id or text | Where |
|---|---|---|---|---|---|---|
| decision match | `effect-mismatch`, `effect-class-mismatch` | Shared decision payload equality. Effect shape reads `actor` and does not compare it. | `decision` allow, joined by `ref` (-70508). | `effectHash` (-70509) and `effectClass` (-70513) against the effect row. | The ref. | `decision.ts:24-47` |
| decision expects a row | `decision-without-effect`, `effect-without-decision`, `effect-against-refusal` | Shared decision payload equality. | `decision` (-70506). `allow` expects a row. The finding names `ref` and `nonce`. | Whether that ref has an effect row. | The nonce or the ref. | `decision.ts:27-28`, `:57-62` |
| decision duplicate ref | `duplicate-ref` | Shared decision payload equality. | Decision refs are grouped for the aggregate only. `pushDuplicateRefsFromGroups(receiptGroups, [])` does not emit a finding. | Repeated effect rows. | The effect row ref. | `index.ts:1157-1158` |
| decision aggregate | `decision-without-effect`, `effect-without-decision` | Shared decision payload equality. | Records with `decision` allow, and rows, grouped by `ref`. | Counts. No amount. | The ref. | `decision.ts:81-101` |
| decision chain | `receipt-chain-break` | Shared decision payload equality. | Chain order by `prevRecordHash` (-70512). | That hash against the previous record's hash. Verification reads `nonce`. | The nonce. | `decision-record.ts:246-260` |
| decision window, count, totals | `window-coverage`, `checkpoint-total-mismatch` | Shared decision payload equality and the checkpoint signature. | `timestampMs` (-70510) in checkpoint `epoch`, `startMs`, `endMs`. | `receiptCount` and `totals`, which count `decision` as allow / deny / defer. The head uses `decisionRecordHash` of the last in-window record. | The nonce, or `epoch-N`. | `checkpoint.ts:278-288`; `findCheckpointTotalMismatches`, `index.ts:1499` |
| decision hash grammar | `malformed-policy-hash` | Shared decision shape also format-checks `requestHash` and `inputsHash`. | The presented record. | `policyHash` (-70504) is 64-character lowercase hex. | The nonce. | `findMalformedHashClaims`, `index.ts:2297`; shape at `decision-record.ts:142-151` |

## Claims read by verification

No signed claim is left unread. The claims that used to be listed as unread are read by the shared steps, not by a business comparison of their own:

- Receipt `payer` (-70001) is inside receipt payload equality.
- Manifest `description` (-70201) and `cancelCondition` (-70205) are inside manifest body equality (`manifest-body-mismatch`).
- Effect row `actor` is read by effect shape (`malformed-effect-actor`). The decision match still does not compare it (`decision.ts:72-76`).
- Decision `decider` (-70501), `subject` (-70502), `requestHash` (-70503), `inputsHash` (-70505), and `reasonCode` (-70507) are inside decision payload equality. `requestHash` and `inputsHash` are also format-checked.

`payer` is also inside `receiptHash`. The chain and the checkpoint head compare that digest. They do not open `payer` as a business field.

## Step 8 and a pseudonymous payee

Step 8 matches three rail-extract fields: `ref`, `amount`, and
`currency`.

The join is receipt `x402PaymentRef` to row `ref`
(`profile.ts:187-188`, `index.ts:1230`). The one-to-one comparison
is `amount` and `currency` as exact strings (`profile.ts:198-206`).
Row `timestampMs` is not part of that comparison. Row `beneficiary` is
the separate beneficiary check. Receipt `payee` is not read by this
match when the ref is disclosed. It is read by the shared receipt
payload equality. On the hidden-ref path a row that names a
`beneficiary` is compared with a disclosed `payee` before the row is
paired (`fieldsFit`).

A pseudonymous payee, an HMAC of a domain key and an interaction id
rendered as text, leaves step 8 unchanged. `payee` is a text claim
(`receipts/src/index.ts:96-99`). When the ref is disclosed, the match
does not inspect it. The
same text on an otherwise matching receipt produces no
`settlement-mismatch`. `tests/control-fields.test.ts` signs that
pseudonym and checks this.

Two other checks compare the payee text as exact octets:

- `beneficiary-mismatch`, when the row's `beneficiary` is a string and
  differs from `payee` (`index.ts:1313`). The same HMAC text on
  both sides passes. A row with no `beneficiary` does not run the check.
- `manifest-terms-mismatch`, when the signed manifest payload has a
  string `payee` and it differs (`profile.ts:168-169`). The same text
  on both sides passes.

The countersignature pin is stored under the payee text
(`index.ts:1830`). A pin stored under that same pseudonym resolves.
The check does not parse the text.

The dispute disclosure table follows the same rows. The ref sieve may
disclose `x402PaymentRef`. Step 8 completeness may disclose
`x402PaymentRef` and may not disclose receipt `amount` or `currency`:
those two come from the reconciliation row. Step 9 repeated ref may
disclose `amount`, `currency`, and `x402PaymentRef`, because the
per-currency sum reads the receipt currency.

Chain, window, count, totals, the ref sieve, duplicate ref, duplicate
nonce, and delivery do not compare the payee text. A receipt signed
with the pseudonym as its payee still links, because `receiptHash` is
taken over the COSE octets it was signed with. Writing the pseudonym
over a payee that was already linked changes `receiptHash`, and the
next link and the checkpoint head break. That is true of every claim.
