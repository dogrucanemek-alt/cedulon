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
| Epoch checkpoint | -70101..-70110 | `packages/checkpoint/src/checkpoint.ts:30-41` |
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
(`packages/receipts/src/index.ts:550-554`). `checkpointHash` is the
same construction for a checkpoint
(`packages/checkpoint/src/checkpoint.ts:556-561`).

## Spend audit

| Check | Finding codes | Claims read | Where |
|---|---|---|---|
| chain (step 6) | `receipt-chain-break` | Receipt `prevReceiptHash` (-70011), compared with `receiptHash` of the previous receipt. With a valid anchor, checkpoint `chainHeadHash` (-70105). Nonce is the finding id. | `packages/audit/src/index.ts:659`, `:697-758`, `:2892`; called at `:3226-3230` |
| window, tested | `window-coverage` | Receipt `timestampMs` (-70009). Checkpoint `epoch` (-70101), `startMs` (-70102), `endMs` (-70103). Anchor path also reads anchor `epoch`, `endMs`, `chainHeadHash`, and the first checkpoint's `prevCheckpointHash` (-70107). | `index.ts:583-591`, `:1333-1381`, `:2865-2892` |
| count | `checkpoint-total-mismatch` (id `epoch-N-count`) | Checkpoint `receiptCount` (-70104), `startMs`, `endMs`. Receipt `timestampMs`. Every receipt in the half-open window counts, aborted included. | `index.ts:1423-1424`, `:1455-1460` |
| totals, tested | `checkpoint-total-mismatch` (id `epoch-N`), `malformed-amount`, `checkpoint-totals-redacted` | Receipt `amount` (-70003), `currency` (-70004), `outcome` (-70012; aborted is skipped). Checkpoint `totals` (-70106), and `startMs` / `endMs` / receipt `timestampMs` for who is in the window. The sum is keyed by currency. `totals: null` is the redaction warning and skips the comparison. | `packages/checkpoint/src/checkpoint.ts:230-255`; `index.ts:1438-1453`, `:3452-3460` |
| checkpoint head | `checkpoint-head-mismatch` | Checkpoint `chainHeadHash` (-70105), compared with `receiptHash` of the last in-window receipt on the issuer chain. Membership uses `timestampMs`, `startMs`, `endMs`. Chain order uses `prevReceiptHash`. | `index.ts:1462-1482` |
| checkpoint chain | `checkpoint-total-mismatch` (id `checkpoint-chain-N`) | Checkpoint `prevCheckpointHash` (-70107), compared with `checkpointHash` of the previous checkpoint. | `packages/checkpoint/src/checkpoint.ts:570-586`; `index.ts:1485-1504` |
| equivocation | `equivocation` | Checkpoint `epoch`, and `checkpointHash` of each verified checkpoint. | `packages/checkpoint/src/checkpoint.ts:596-608`; `index.ts:1509-1521`, `:3282` |
| step 4 manifest terms, including payee | `manifest-terms-mismatch` | Receipt `amount`, `currency`, `timestampMs`, `payee` (-70002), `manifestHash` (-70006), `noManifest` (-70007). Manifest `amount` (-70202), `currency` (-70203), `expiresAtMs` (-70206), `payee` (-70208). Payee is compared only when the signed payload carries a string payee. A `noManifest` receipt is skipped. Terms are the signed payload. | `packages/audit/src/profile.ts:148-163`; `index.ts:2922-2944` |
| manifest cover | `manifest-covers-no-receipt` | Receipt `manifestHash`. The manifest's own hash. | `index.ts:2635-2646` |
| hash grammar | `malformed-policy-hash`, `malformed-manifest-hash`, `malformed-prev-receipt-hash`, `malformed-chain-head-hash`, `malformed-prev-checkpoint-hash`, `malformed-acceptance-criteria-hash`, `malformed-ap-two-mandate-hash` | Receipt `policyHash` (-70005), `manifestHash`, `prevReceiptHash`. Checkpoint `chainHeadHash`, `prevCheckpointHash`. Manifest `acceptanceCriteriaHash` (-70204), `ap2MandateHash` (-70207). | `index.ts:2142-2177`, `:2624-2625`; codes from `packages/core/src/types.ts:104-108` |
| step 5 ref sieve, tested | `receipt-without-settlement` is raised or withheld by what this sieve keeps. The sieve's own result is `counts.receipts.inScope`. | Receipt `x402PaymentRef` (-70008) and, only when that ref is absent from the extract, `timestampMs`. Extract row `ref`. Extract `windowStartMs`, `windowEndMs`. | `index.ts:2948-2969`; ref accessor `profile.ts:179-180` |
| step 5 boundary and adjacent naming | `boundary-deferred`; may replace a completeness finding | Receipt `timestampMs`, `x402PaymentRef`, `amount`, `currency`. Extract `windowStartMs`, `windowEndMs`, `clockSkewMs`. A neighbour row's `ref`, `amount`, `currency`, `timestampMs`, and that extract's window edge. | `index.ts:891-895`, `:976-1003`, `:1147-1291`, `:3114-3135` |
| step 7 duplicate ref | `duplicate-ref` | Receipt `x402PaymentRef`, `outcome` (settled only). Extract row `ref`. | `index.ts:839-846`, `:1055-1061`, `:2988-2998`; `profile.ts:182-183` |
| duplicate nonce, tested | `duplicate-nonce` | Receipt `nonce` (-70010), `x402PaymentRef` (the shared-ref exception), `outcome` (settled only). | `index.ts:855-874`, `:2988-2998` |
| step 8 match, tested | `settlement-mismatch` | Receipt `x402PaymentRef` (the join), `amount`, `currency`. Extract row `ref`, `amount`, `currency`. Compared as exact strings. | `profile.ts:190-197`; `index.ts:1191-1207` |
| step 8 completeness | `settlement-without-receipt`, `receipt-without-settlement`, `settled-without-ref` | Receipt `x402PaymentRef`, `outcome`, `nonce` (finding id). Extract row `ref`. A null ref is `settled-without-ref` over the presented receipts, and `receipt-without-settlement` when the extract was reconciled. | `index.ts:820-831`, `:1159-1311` |
| step 9 repeated ref, tested | `settlement-mismatch`, `settlement-without-receipt`, `malformed-amount` | Grouped by receipt `x402PaymentRef` and row `ref`. Per currency: receipt `amount` and `currency`, row `amount` and `currency`. An amount outside `0\|[1-9][0-9]*` is `malformed-amount`. | `profile.ts:91-145`; one-sided amount `index.ts:1014-1021`, `:1114-1122` |
| beneficiary | `beneficiary-mismatch` | Extract row `beneficiary`. Receipt `payee`. Exact octets, and only on a one-to-one matched ref. | `index.ts:1208-1218` |
| counterparty unbound | `counterparty-unbound` (warning) | Manifest `payee` present as a string on the signed payload. Extract row `beneficiary` present as a string. The receipt payee is not read. | `profile.ts:219-222`; `index.ts:3173-3181` |
| countersign | `countersign-bad`, `countersign-key-mismatch`, `countersign-missing`, `unauthenticated-countersigner`, `carried-key-mismatch` | Receipt `payee` (the pin-map key), `outcome` (a missing countersignature is asked of settled receipts). Countersignature `receiptCose` (-70401) is the bound COSE. | `index.ts:1694-1798`; `packages/receipts/src/index.ts:520-537` |
| delivery | `delivery-mismatch` | Countersignature `deliveredHash` (-70402). Manifest `acceptanceCriteriaHash`. Receipt `manifestHash`, `noManifest`. | `index.ts:1802-1831`; `packages/receipts/src/index.ts:490-497` |
| step 10 aborted | (no code; the receipt is left out of match and totals) | Receipt `outcome`. | `profile.ts:182-183`; `checkpoint.ts:233-235` |
| step 1 extract rows | `extract-settlement-mismatch` | Extract row `ref`, `amount`, `currency`, `timestampMs`, against the caller list. The audit then reconciles the extract. | `profile.ts:185-188`; `index.ts:1846-1857`, `:2351`, `:2360` |
| step 2 extract signature | `unauthenticated-extract`, `extract-key-mismatch`, `trust-key-unreadable`, `settlement-comparison-skipped` | The extract signature and the carried key. No receipt claim. | `index.ts:2368-2452`, `:3143-3152` |
| step 3 extract scope | `extract-scope-mismatch`, `unstated-audit-window`, `unstated-audit-scope` | Row `timestampMs` and `ref`. Body `windowStartMs`, `windowEndMs`, `accountId`, `railId`. The same fields on a neighbour extract. | `index.ts:2373-2490`, `:3003-3112` |
| issuer pin | `issuer-key-mismatch`, `unauthenticated-issuer`, `trust-key-unreadable`, `carried-key-mismatch` | The COSE signature and `kid`. Nonce and ref are finding text. No claim is compared for its business value. | `index.ts:2670-2776` |
| retention and audience | `retention-before-window-end`, `retention-short`, `retention-unstated`, `count-audience-unstated`, `count-audience-exceeded` | Checkpoint `retentionUntilMs` (-70108), `endMs`, `disputePeriodMs` (-70109), `countAudience` (-70110), `epoch`. | `packages/checkpoint/src/checkpoint.ts:149-203`; `index.ts:3720-3747` |
| checkpoint time anchor | `time-anchor-missing`, `time-anchor-digest-mismatch`, `time-anchor-endms-mismatch`, `time-anchor-before-window-end`, `time-anchor-late`, `time-anchor-header-unpinned`, and the proof-parse codes | SHA-256 of the checkpoint COSE octets. The time rule reads signed `endMs`. A caller `endMs` that differs is `time-anchor-endms-mismatch`. `epoch` names a missing proof. | `index.ts:3572-3612`, `:3750-3757`; `packages/checkpoint/src/time-anchor.ts` |
| extract time anchor | the same `time-anchor-*` codes, with `time-anchor-missing` naming account, rail, and window | The anchored octets are the RFC 8785 encoding of `body`, `signature`, and `spki` (`time-anchor.ts:704-719`). The time rule reads signed `windowEndMs` (`time-anchor.ts:722-726`, `:737-764`). | `index.ts:3811-3817`, `:3831-3964`, `:3967-3970` |
| witness | `checkpoint-not-anchored`, `witness-entry-unattributable`, `checkpoint-withheld`, `witness-inclusion-invalid`, `witness-inclusion-not-exercised`, `equivocation` | Inclusion-receipt fields and the checkpoint's signed octets. No spend-receipt claim. | `index.ts:1562-1684`, `:3254-3444` |

`auditWindows` runs the same per-window audit. Across windows it reads
`nonce` and `outcome` (`packages/audit/src/windows.ts:154-170`),
`x402PaymentRef` and `outcome` (`windows.ts:180-194`), and deferred-row
`ref` (`windows.ts:300-319`). The hybrid entry verifies the PQ envelope
and then runs this walk. It compares no extra spend claim
(`packages/audit/src/hybrid-audit.ts`).

## Decision profile

These rows run when the audit's profile is the decision profile.
`packages/audit/src/profiles/decision.ts`.

| Check | Finding codes | Claims read | Where |
|---|---|---|---|
| decision match | `effect-mismatch`, `effect-class-mismatch` | Decision `ref` (-70508), `effectHash` (-70509), `effectClass` (-70513). Effect row `ref`, `effectHash`, `effectClass`. | `decision.ts:24-47` |
| decision expects a row | `decision-without-effect`, `effect-without-decision`, `effect-against-refusal` | Decision `decision` (-70506). `allow` expects a row. | `decision.ts:27-28`, `:57-62` |
| decision duplicate ref | `duplicate-ref` | Decision `ref`. Effect row `ref`. | same ref index as spend, `index.ts:1045-1061` |
| decision aggregate | `decision-without-effect`, `effect-without-decision` | Counts of records and rows for one `ref`. No amount. | `decision.ts:81-101` |
| decision chain | `receipt-chain-break` | Decision `prevRecordHash` (-70512), compared with the previous record's hash. | `packages/core/src/decision-record.ts:246-260`; `index.ts:3214-3222` |
| decision window, count, totals | `window-coverage`, `checkpoint-total-mismatch` | `timestampMs` (-70510) for the window. Totals count `decision` as allow / deny / defer. | `packages/checkpoint/src/checkpoint.ts:217-227` |
| decision hash grammar | `malformed-policy-hash` | Decision `policyHash` (-70504). | `index.ts:2162-2163` |

## Claims no check reads

These are carried and signed. No audit check compares them.

| Claim | Label | Evidence |
|---|---|---|
| Receipt `payer` | -70001 | The only audit write is the unsigned-claims fallback, which appends U+0000 so a non-object body fails verification (`index.ts:295-300`). No check compares the payer text. |
| Manifest `description` | -70201 | Encoded in `packages/manifest/src/index.ts:62`. The terms walk does not read it. |
| Manifest `cancelCondition` | -70205 | Encoded in `manifest/src/index.ts:66`. The terms walk does not read it. |
| Effect row `actor` | (no label) | `effect.ts:14`. The decision profile records that `actor` is carried and not measured (`decision.ts:72-76`). |
| Decision `decider` | -70501 | No read under `packages/audit`. |
| Decision `subject` | -70502 | No read under `packages/audit`. |
| Decision `requestHash` | -70503 | Not in the audit hash grammar. `findMalformedHashClaims` pushes `policyHash` only (`index.ts:2163`). |
| Decision `inputsHash` | -70505 | No read under `packages/audit`. |
| Decision `reasonCode` | -70507 | No read under `packages/audit`. |

`payer`, and every other claim, is still inside `receiptHash`. The chain
and the checkpoint head compare that digest. They do not open `payer`.

## Step 8 and a pseudonymous payee

Step 8 matches three rail-extract fields: `ref`, `amount`, and
`currency`.

The join is receipt `x402PaymentRef` to row `ref`
(`profile.ts:179-180`, `index.ts:1130-1141`). The one-to-one comparison
is `amount` and `currency` as exact strings (`profile.ts:190-197`).
Row `timestampMs` is not part of that comparison. Row `beneficiary` is
the separate beneficiary check. Receipt `payee` is not read.

A pseudonymous payee, an HMAC of a domain key and an interaction id
rendered as text, leaves step 8 unchanged. `payee` is a text claim
(`receipts/src/index.ts:96-99`). The match does not inspect it. The
same text on an otherwise matching receipt produces no
`settlement-mismatch`. `tests/control-fields.test.ts` signs that
pseudonym and checks this.

Two other checks compare the payee text as exact octets:

- `beneficiary-mismatch`, when the row's `beneficiary` is a string and
  differs from `payee` (`index.ts:1208-1218`). The same HMAC text on
  both sides passes. A row with no `beneficiary` does not run the check.
- `manifest-terms-mismatch`, when the signed manifest payload has a
  string `payee` and it differs (`profile.ts:160-162`). The same text
  on both sides passes.

The countersignature pin is stored under the payee text
(`index.ts:1706`). A pin stored under that same pseudonym resolves.
The check does not parse the text.

Chain, window, count, totals, the ref sieve, duplicate ref, duplicate
nonce, and delivery do not compare the payee text. A receipt signed
with the pseudonym as its payee still links, because `receiptHash` is
taken over the COSE octets it was signed with. Writing the pseudonym
over a payee that was already linked changes `receiptHash`, and the
next link and the checkpoint head break. That is true of every claim.
