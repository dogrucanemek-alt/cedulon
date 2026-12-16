# Upgrading to 0.3.0

0.3.0 is a breaking release. It came out of five rounds of adversarial review
against 0.2.4, and the changes are the kind that have to break: a verifier that
kept the old behaviour would keep reporting a clean audit over a forged receipt.

## 0.25.0: an optional SLH-DSA checkpoint signature and a sealed holder presentation

An optional SLH-DSA signature may be presented beside a hybrid
checkpoint. The policy carries its keys as `checkpointSlh`. Without
`checkpointSlh`, `verifyHybridCheckpoint` does not read its third
argument, and `audit`, `auditHybrid` and `auditWindowsHybrid` give
the 0.24.0 report or exception on the same inputs. A success of
`verifyPqHalf` also carries `classicOctets`, which a 0.24.0 success
did not.

The launchers `cedulon` and `cedulon-mcp` move to 1.12.0 and depend on
`^0.25.0`. `release.yml` publishes the ten `@cedulon/*` packages and
does not publish the launchers; 1.12.0 is a separate publish. The
1.11.0 launchers depend on `^0.24.0`, which does not accept 0.25.0.

### `@cedulon/cose`

`COSE_ALG_SLH_DSA_SHA2_256S` is -65537, the COSE `alg` of
SLH-DSA-SHA2-256s.

`COSE_ALG_SLH_DSA_SHAKE_256S` is -65538, the COSE `alg` of
SLH-DSA-SHAKE-256s.

`HybridSlhPin` is one checkpoint key of either parameter set, the
string `slhDsaSpki`.

`SlhSigner` is the checkpoint's third signature: `alg` is -65537 or
-65538, `publicKeyPem` is the signer's key, and `sign` returns a pure
SLH-DSA signature with the empty context, 29,792 octets.

`pemSlhSigner(privateKeyPem, publicKeyPem)` returns an `SlhSigner`
after the private PEM, at most 512 characters, is checked as the
150-octet PKCS#8 of one parameter set and the public key is the
canonical SPKI of the same set.

`signSlhCoseSign1(classicCoseBytes, slhSigner, expectedContentType)`
returns the SLH-DSA COSE_Sign1 over the classic payload. It calls
`sign` once, and `cedulon-slh-pair` holds SHA-384 of those classic
octets.

`verifyCheckpointSlh(classicCoseBytes, slh, policy)` checks that object
against the classic octets the hybrid verifier accepted. Under a policy
without `checkpointSlh` it does not read `slh` and returns `{ ok: true }`.

`readCheckpointSlh(slh, policy)` reads the object once when the policy
has `checkpointSlh`. Its `CheckpointSlhReading` is a refusal, or the
hex, the pair digest, and `bind` and `verify` for the later steps.

`CheckpointSlhSignature` is the presented object: `slh` is 1 and
`slhCoseHex` is the lowercase hex of the COSE_Sign1. `@cedulon/checkpoint`
exports the same type.

`SLH_DETAILS` is the one list of every `slh-` detail, with the code it
is returned with, or with none when the signer throws it.

`SlhDetail` is a name of `SLH_DETAILS`.

`policyHasCheckpointSlh(policy)` is true when `createHybridPolicy` built
`policy` from a configuration that had `checkpointSlh`.

`policyRequiresCheckpointSlh(policy)` is true when that `checkpointSlh`
had `required: true`.

`verifyHybridEnvelopeWithClassic` runs the same checks as
`verifyHybridEnvelope` and, on success, also returns `pair` and
`classicOctets`, the classic COSE_Sign1 octets that verification read
once. `HybridEnvelopeClassicResult` is that success or the same
refusal.

A success of `verifyPqHalf` carries `classicOctets`. For a receipt or
a checkpoint those are the COSE_Sign1 octets of the one read of
`coseHex`. For a blinded receipt they are the issued SD-CWT octets:
a holder presentation's `kcwt` restored to that COSE_Sign1 with an
empty unprotected header, and an issued SD-CWT returned with an empty
unprotected header. A cache hit returns the same octets. 0.24.0's
success had `ok` and `inner` only.

### `@cedulon/checkpoint`

`verifyHybridCheckpoint(evidence, policy, slh?)` takes the optional
SLH-DSA object as its third argument. Without `checkpointSlh` on the
policy, that argument is not read and the result is the 0.24.0 result.

`signCheckpointSlh(checkpoint, slhSigner)` returns the
`CheckpointSlhSignature` of a hybrid checkpoint and does not change the
checkpoint's `coseHex`, `pqCoseHex`, or `checkpointHash`.

### `@cedulon/audit`

`HybridAuditInput` takes `checkpointSlh`, the objects for its
`checkpoints`, and `anchorCheckpointSlh`, the object for
`anchorCheckpoint`. `HybridWindowInput` takes `checkpointSlh` for that
window. `HybridWindowsInput` takes `anchorCheckpointSlh` for the run,
and each window takes its own `checkpointSlh`. `HybridRecordsAuditInput`
keeps those two members: it is `HybridAuditInput` with the record
forms of the receipts, the inclusion receipts, the extracts and the
manifest, and with `profile` only as the exported `DECISION_PROFILE`.
The same reading applies. All of them are read only when the policy
has `checkpointSlh`.

A `checkpointSlh` that is present and not a list is
`presented-object-malformed` / `not-array`, on `checkpointSlh` or
`windows[<i>].checkpointSlh`. A list holds at most 256 objects, the
`AUDIT_MAX_CHECKPOINTS` bound; a longer list throws `audit-too-large`
before any element is inspected. Each `slhCoseHex` counts toward
`HYBRID_AUDIT_HEX_BUDGET`. Two or more objects with different
`slhCoseHex` for one checkpoint are each `slh-duplicate`, and none of
them is verified; the same `slhCoseHex` twice is one object. When the
policy's `checkpointSlh` has `required: true`, each accepted
checkpoint without an accepted object is `pq-signature-missing` /
`slh-absent` and is not handed to the classic audit. When the
signature is not required, that checkpoint stays accepted. A hybrid
finding on the report leaves it `ok: false` and `conditional`.

### `@cedulon/disclosure-hpke`

`sealDisclosure` takes an optional `holderPq`, an ML-DSA-87 signer (`alg`
-50) beside `holder`. With it, the sealed plaintext's label -71011 is the
compact triple `[presentation, detachedIssuerHalf, holderPqHalf]`. The issuer
half travels with its payload as the CBOR simple `null`; the opener rebuilds
that payload from the issued SD-CWT in the presentation's `kcwt` and the
rebuilt half is the one verification uses. Without `holderPq`, label -71011
stays the 0.24.0 two-element array `[presentation, pqHalf]`, beside the pad
under -71012. A padded plaintext
is still at most 14336 octets. With `holderPq`, a receipt that names no claim
-71101 is refused as `pq-signature-missing`, and a `holderPq` whose key is not
the one claim -71101 names is refused as `issuer-key-mismatch`. Both are
refused before the seal transaction, with the code the opener would give.

`openSealedDisclosure` returns `presentation` on each opened receipt: `{ hybrid:
1, receipt: { encoding: "cose", coseHex, holderPqCoseHex? }, pqCoseHex }`.
`holderPqCoseHex` is present when the plaintext carried the holder half. That
object is what `auditHybrid(input, policy, { holder: true })` accepts, with
`input.presentationAudience` equal to the recipient's thumbprint. A successful
`verifyDisputeSealed` or `verifyDisputeSealedHybrid` carries that same
presentation on each receipt, beside `receiptHash` and the business `claims`
(the structural claims left out). An opening refusal is still `result.refusal`,
and `report` stays the dispute report (`verifyDispute` or `verifyDisputeHybrid`).
A refused dispute returns no receipts.

A 0.24.0 sealed object still opens, with one changed result. A two-element
object whose issued receipt names claim -71101 and carries no holder half
opened in 0.24.0 (12288 octets padded for the receipt that discloses all five
hideable claims). From 0.25.0 that object is `pq-signature-missing`, and
`sealDisclosure` refuses to seal such a receipt without `holderPq` with the
same code instead of writing a classic presentation. A two-element object
whose receipt does not name claim -71101 opens as in 0.24.0 (7168 octets
padded for that same five-claim receipt).

A 0.24.0 opener refuses the new shape as follows. A compact triple within
14336 octets is `disclosure-encoding`, detail `the value of -71011 has 3
elements, not 2`. A label other than -71011 and -71012 is
`disclosure-padding`, detail `key -71013 is not one of -71011 and -71012`,
and that check runs before the array is read. A plaintext longer than 14336
octets is `disclosure-too-large` before the map is read, detail `the sealed
plaintext is 14337 octets; at most 14336`. The plain triple that still carries
the issuer payload does not fit: for that five-claim receipt it is 17408
octets (presentation 3690, issuer half 7953, holder half 4825). Decoding a
byte string of that length is `cbor-too-large`. The compact form of the same
receipt is 13312 octets.

`interop/pq/v2/sealed/` holds twelve files. The eight files of 0.24.0
stay. `positive-holder.json` is the compact triple of a receipt that
names claim -71101. `neg-holder-missing.json` is that receipt as a
two-element plaintext, refused as `pq-signature-missing`.
`neg-holder-changed.json` changes one octet of the holder half.
`neg-issuer-payload.json` carries a payload in the issuer half
instead of the CBOR simple `null`. `interop/pq/v2` holds 184 files.

## 0.24.0: hybrid records, hybrid window audits, and a hybrid holder key

The launchers `cedulon` and `cedulon-mcp` move to 1.11.0 and depend on
`^0.24.0`. `release.yml` publishes the ten `@cedulon/*` packages and does
not publish the launchers; 1.11.0 is a separate publish. The 1.10.0
launchers depend on `^0.23.0`, which does not accept 0.24.0.

### `issuerId` with a lone UTF-16 surrogate

`createHybridPolicy` refuses an `issuerId` that holds a lone UTF-16
surrogate: a high surrogate (U+D800 to U+DBFF) that no low surrogate
follows, also at the end of the text, or a low surrogate (U+DC00 to
U+DFFF) that no high surrogate precedes. The refusal is
`hybrid-policy-invalid` with detail `issuer-id`, the code and detail of
the other `issuerId` refusals. A well-formed surrogate pair is still
accepted, and the 256-unit bound still counts UTF-16 code units. This is
the one change to a 0.23.0 result of `createHybridPolicy` for a
configuration whose members are plain data, and through it of
`audit(input, policy)`. The calls it changes, each only for a
configuration whose `issuerId` holds a lone surrogate:

- `createHybridPolicy(config)`: `ok` in 0.23.0, `hybrid-policy-invalid` /
  `issuer-id` from 0.24.0.
- `audit(input, policy)`: it passes `policy` to `createHybridPolicy`
  before it reads any evidence. In 0.23.0 the audit ran. From 0.24.0 the
  report is the finding `presented-object-malformed` with `id` `policy`
  and detail `hybrid-policy-invalid`, as for any other invalid policy.
- Every verifier that takes a `HybridPolicy` the caller built: the
  caller's own `createHybridPolicy` call now refuses, so the verifier is
  not reached. The verifier itself is unchanged.

`audit(input)` and `auditWindows(input)` take no policy and are
unaffected. The `issuerId` texts the packages pass to
`createHybridPolicy` themselves are fixed and are not affected.

`createHybridPolicy` now reads `issuerId` once and keeps the value it
validated. 0.23.0 read the member a second time when it built the policy,
so an accessor could make the policy keep a value the check never saw.

### `classicIssuerKeys(role?)`

`HybridPolicy.classicIssuerKeys` in `@cedulon/cose` takes an optional
`role`. In 0.23.0 it took no parameter: it returned the Ed25519 keys of
every pinned pair, receipt pairs first, each once, as SPKI PEM, and an
argument was ignored. Without an argument, or with `undefined`, it returns
that same list. With `"receipt"` or `"checkpoint"` it returns the keys of
that role's pairs only. Any other value returns an empty list, where 0.23.0
returned every key. `verifyDisclosureRecordWithHybridOpening` reads the
`receipt` role of `roots.arbiter`; the other callers in the packages pass no
role.

### `auditHybrid`: the records beside a hybrid bundle

`@cedulon/audit` exports `auditHybrid(input, policy, records)`. It is
`audit(input, policy)` with a third argument: the caller's pairs for the
records a hybrid bundle carries beside its receipts and checkpoints
(`rail`, `effect`, `manifest`, `witness`, `payee`, each a `HybridPolicy`
built by `createHybridPolicy`), and the flags `holder` and `strict`, each
the literal `true`. New type names: `HybridRecordsAuditInput`,
`HybridRecordOptions`, `HybridRecordReceipt`, `HybridPresentedExtract`,
`HybridCounterSignedReceipt`, `HybridWitnessedInclusionReceipt`.

- Each record type whose pair is given is verified as presented, both
  halves. A spend audit reads every extract as a rail extract, under
  `rail`; under the decision profile (below) every extract is an effect
  extract, under `effect`. A classic record there is `pq-signature-missing` /
  `legacy-object`. A refused record does not reach the classic audit; its
  refusal, named by member or index (`extract`, `previousExtract`,
  `nextExtract`, `manifest`, `inclusionReceipts[<i>]`,
  `receipts[<i>].counter`, `receipts[<i>].holder`), is the finding.
- An accepted hybrid manifest reaches the classic audit as its classic
  half, `receipt`, which is checked under `manifestTrust` as in 0.23.0.
- `holder: true` verifies every blinded presentation under the issuer's
  pair of `policy`, with the audience `input.presentationAudience`. With it
  absent, or a presentation made for another audience, the finding is
  `pq-suite-mismatch` / `kbt-aud`.
- `strict: true` refuses a presented record type without its pair as
  `presented-object-malformed` with `id` `records.<type>` and detail
  `strict-unpaired`, and implies `holder`.
- `records` is read once, before the evidence. A value that is not a plain
  object, a member other than the seven, an accessor, or a pair member not
  built by `createHybridPolicy` is `presented-object-malformed` with `id`
  `records` and detail `hybrid-policy-invalid`. A `records` member on the
  input is `record-pairs-not-input`. The records' hex counts toward
  `HYBRID_AUDIT_HEX_BUDGET`.

No finding code is added, and the finding object version stays 1. This is
a new function: `audit(input)` and `audit(input, policy)` keep their 0.23.0
results, also for a `profile` only `Object.prototype` holds, with one
exception: `audit(input, policy)` refuses a `policy` whose `issuerId` holds
a lone UTF-16 surrogate as `presented-object-malformed` with `id` `policy`
and detail `hybrid-policy-invalid`, where 0.23.0 ran the audit (see
`issuerId` with a lone UTF-16 surrogate above).
`auditHybrid(input, policy, {})` gives the report of `audit(input, policy)`
when all of these hold:

- the input has no `profile` member, own or inherited, and
  `Object.prototype` holds no `profile` either: `auditHybrid` refuses a
  `profile` only `Object.prototype` holds (`input` / `hybrid-profile`),
  while `audit(input, policy)` audits under it;
- the input has no `records` member: `auditHybrid` refuses it
  (`record-pairs-not-input`), while `audit(input, policy)` does not read it;
- the hex of the record members (`counterPqCoseHex`, `holderPqCoseHex`,
  `witnessPqCoseHex` and the `pqCoseHex` of the extracts and the manifest),
  and the classic hex members the hybrid layer reads beside them
  (`receipt.counterCoseHex`, `inclusionReceipts[i].coseHex`,
  `manifest.coseHex` and `manifest.receipt.coseHex`),
  stays within `HYBRID_AUDIT_HEX_BUDGET` with the other evidence:
  `auditHybrid` charges it and throws `audit-too-large` past the budget,
  while `audit(input, policy)` does not charge it.

Without a member, that record type stays on the `audit(input, policy)`
path.

### `auditWindowsHybrid`

`@cedulon/audit` exports `auditWindowsHybrid(input, policy, records)`. It
returns a `WindowsReport`. `policy` and `records` are those of
`auditHybrid`, read once for the run. New type names: `HybridWindowInput`,
`HybridWindowsInput`, `HybridSpendReceipt`, `HybridSpendCheckpoint`. The
constant `AUDIT_MAX_WINDOWS` is 256. A longer `windows` list throws
`audit-too-large` on `windows`, before a window is verified. Each window's
`receipts` and `checkpoints` are read as lists before the count: in a longer
run, a list that is not an array is `presented-object-malformed`, detail
`not-array`. `auditWindows` has no window bound.

`auditWindows(input)` and `formatWindows` of its report stay byte for byte
what they are for a caller who does not call `auditWindowsHybrid`, because
the hybrid options (a hybrid policy, record pairs, the window bound) and the
post-quantum check of a holder presentation were not added to the classic
entry. A window
whose extract the layer refused keeps its index, its
report and its finding. A window that presents no extract keeps its index
and has no finding of its own. The run walks both. Tiling fails as
`extract-scope-mismatch` on `windows`, with detail
`window <i> has no accepted extract` for the lowest such window, and every
window is audited without the stated run bounds. An edge that faces that
window stays outer. When `erasureRecords` is present and is not an empty
list, the run reviews those records once and binds that review to every
window. `null`, one record and a non-empty list are present. An empty list
equals leaving the field off, and neither is reviewed. One record is the
same review as the one-element list that holds it. A receipt the records
name and the run did not verify is one warning, after the walk. A report `auditWindowsHybrid` returns counts each finding
once in the summary and in `formatWindows`. A report rebuilt from JSON
counts a copied window finding again, because the count follows the report
object the function returned. The exported `DECISION_PROFILE` joins the
run as it joins `auditHybrid`: receipts are decision records, extracts
follow `records.effect`, and `strict` asks for `records.effect`. The window
reports and the run summary use the decision words. A spread copy is
`input` / `not-data`, and a plain copy is `profile` / `hybrid-profile`.
`audit(input, policy)` with a hybrid policy still refuses that profile.
The classic `audit(input)` and `auditWindows(input)` take it over classic
records, as at 0.23.0. Under `records.holder` or `strict`, a windows run
verifies each blinded presentation the issuer pair accepted once, with
`presentationAudience` as the audience. The same object in two windows is
charged twice, and a refusal is reported in each window that presents it.
`auditHybrid` verifies every accepted presentation again, including one
object presented twice. A later windows run verifies the object again.

In an `auditWindowsHybrid` report a `pq-*` finding makes the guarantee
`conditional`. The run's guarantee is `conditional` when any finding the run
counts once, a run finding or a window finding, has a code that starts with
`pq-`, and a window's guarantee is `conditional` when that window's findings
hold one, also after the erasure review adds its findings. `auditWindows(input)`
does not apply this rule: its guarantee is computed as in 0.23.0.

### The hybrid decision record and `DECISION_PROFILE` in `auditHybrid`

`@cedulon/core` exports `signHybridDecisionRecord(claims, signer, pqSigner)`,
`verifyHybridDecisionRecord(evidence, policy)` and the type
`HybridDecisionRecord`. The record is the wrapper
`{ hybrid: 1, receipt, pqCoseHex }`: `receipt` is the classic record
`signDecisionRecord` makes for the same claims and Ed25519 key, and the
ML-DSA-87 half binds its COSE octets. Both halves carry
`application/cedulon-decision-record+cbor`. `decisionRecordHash` stays the
hash of the classic octets, so `prevRecordHash` and checkpoints bind the
classic half. The verifier takes the decider's pair, the `receipt` role
pairs of a `HybridPolicy`; a bare classic record is
`pq-signature-missing` / `legacy-object`, and a wrapper without its PQ half
is `pq-signature-missing` / `pq-absent`. The decision token stays classical.

`auditHybrid` takes the exported `DECISION_PROFILE` object itself as
`profile`. The own member is read once and, when it is that object, set
aside before the plain-data check. Then the receipts are hybrid decision
records under the receipt pairs of `policy`, the checkpoints are under its
checkpoint pairs, a classic decision record is `pq-signature-missing` /
`legacy-object`, and the extracts follow `records.effect`, also under
`strict`. Every other value keeps the order and the refusals of
`audit(input, policy)`: a value holding a function (a spread copy,
`SPEND_PROFILE`) is `input` / `not-data`, any other own `profile` is
`profile` / `hybrid-profile`, and a profile on a custom prototype is
`input` / `not-data`. `issuerTrust` stays refused. When every PQ half
verifies, the report is the one the one-argument `audit(classicInput)`
gives for the classic halves of the same evidence with the Ed25519 keys of
`policy` as `issuerTrust`.

`audit(input, policy)` is unchanged: it still gives `not-data` for
`DECISION_PROFILE` and `hybrid-profile` for a plain copy. For a caller of
`auditHybrid` who does not use the profile, one result changes, and only
when `Object.prototype` carries a `profile`: `auditHybrid` now refuses that
input as `presented-object-malformed` with `id` `input` and detail
`hybrid-profile`, before any evidence is verified. Before, the hybrid
layer saw no profile while the classic stage inherited it, so the two
stages audited the input under two different profiles.

### A disclosure record with an extra wrapper member

`verifyDisclosureRecord` and `verifyDisclosureRecordWithPair` in
`@cedulon/receipts`, and `verifyDispute` and `verifyDisputeStructured` in
`@cedulon/audit`, refuse a disclosure record that has the three members
`hybrid`, `receipt` and `pqCoseHex` and also another enumerable own string
key. The refusal is `pq-suite-mismatch`. 0.23.0 copied those three members
and accepted the extra one. A record missing one of the three stays
`dispute-shape`, including when `pqCoseHex` is left out and another member
is present. `pqCoseHex` as `""` stays `pq-signature-missing`. An extra
member of the presented `claims` is still ignored; a named member that
differs, such as `createdMs`, stays `pq-suite-mismatch`.
`verifyDisputeSealed` calls `verifyDisputeStructured`, so its report
changes for the same record. `verifyDisclosureRecordWithHybridOpening`
snapshots the three members and does not apply this refusal. The erasure
record, and every other disclosure result in the 0.23.0 table, stays as
0.23.0 reported it.

### Hybrid dispute opening and recipient retention

`@cedulon/receipts` exports `signHybridDisputeOpening`,
`verifyHybridDisputeOpening`, `signHybridRecipientRetention`,
`verifyHybridRecipientRetention` and
`verifyDisclosureRecordWithHybridOpening`, and the types
`HybridDisputeOpening`, `HybridDisputeRoots`, `HybridOpeningVerifyResult`,
`HybridRecipientRetention` and `HybridRetentionVerifyResult`.
`@cedulon/audit` exports `verifyDisputeHybrid(input, trust)` and
`verifyDisputeHybridStructured(input, trust)`, and the types
`HybridDisputeInput`, `HybridDisputeStructuredResult`, `HybridDisputeTrust`
and `HybridDisputeVerified`. `@cedulon/disclosure-hpke` exports
`verifyDisputeSealedHybrid`. `@cedulon/cose` exports `isPinnedPolicy`.

The trust is the second argument. A `pins`, `roots`, `policy` or
`recipientPolicy` member on the input is `dispute-trust-not-input`. A
retention without `trust.recipientPolicy` is `retention-signature`. A
classic opening under the new verifier is `pq-signature-missing` /
`legacy-object`, and a missing PQ half is `pq-signature-missing` /
`pq-absent`. `verifyDispute`, `verifyDisputeStructured` and
`verifyDisputeSealed` keep the 0.23.0 report on 0.23.0 inputs, apart from
the extra wrapper member above.

### Hybrid countersignature and witness envelope

`@cedulon/receipts` exports `counterSignHybrid` and
`verifyHybridCounterSignature`. A receipt that has `counterCoseHex` and no
`counterPqCoseHex` is `pq-signature-missing` / `legacy-object`; the empty
string is `pq-signature-missing` / `pq-absent`. `counterSign` and
`verifyCounterSignature` keep the 0.23.0 result of a receipt that already
carries `counterCoseHex`. `@cedulon/checkpoint` exports
`verifyHybridInclusionEnvelope`. `MemoryTransparencyService.registerHybrid`
signs the witness envelope; `register` keeps its 0.23.0 body.

### Hybrid rail extract, effect extract and trade manifest

`@cedulon/x402-adapter` exports `signHybridRailExtract`,
`verifyHybridRailExtract` and the type `HybridRailExtract`.
`@cedulon/effect-extract` exports `signHybridEffectExtract`,
`verifyHybridEffectExtract` and the type `HybridEffectExtract`.
`@cedulon/manifest` exports `signHybridManifest`, `verifyHybridManifest`
and the type `HybridManifest`. `@cedulon/cose` exports `CTY_RAIL_EXTRACT`,
`CTY_EFFECT_EXTRACT`, `signPqExtractSign1`, `verifyHybridExtractEnvelope`,
`openHybridSibling`, and the types `HybridExtractClassic`,
`HybridExtractMembers`, `HybridSiblingForm` and `HybridSiblingResult`.

A hybrid extract is the 0.23.0 extract plus `pqCoseHex`. `verifyRailExtract`
and `audit` give the same result with and without that member. The new
verifier refuses a hybrid extract without `signature` as
`pq-signature-missing` / `legacy-object`; a 0.23.0 auditor reports
`extract-key-mismatch` for that form. Under the pair, an extract whose
`pqCoseHex` was removed is `pq-signature-missing` / `legacy-object`, and
`pqCoseHex: ""` is `pq-signature-missing` / `pq-absent`.
`verifyHybridManifest` refuses a classic `SignedManifest` as
`pq-signature-missing` / `legacy-object`. The `exports` maps of the
packages are unchanged. `@cedulon/effect-extract` and
`@cedulon/x402-adapter` each depend on `@cedulon/checkpoint` at `^0.24.0`.

### Hybrid holder key

`@cedulon/receipts` exports `signHybridHolderBlindedReceipt`,
`presentHybridBlindedReceipt`, `verifyHybridHolderPresentation` and the
type `HybridBlindedPresentation`. `@cedulon/cose` exports
`verifyHolderPqHalf`. A presentation from `presentBlindedReceipt` is
`pq-signature-missing` / `pq-absent` under the new verifier. A credential
without claim -71101 is `pq-signature-missing` / `legacy-object`.
`holderPqCoseHex` on the wrapper is `pq-suite-mismatch` /
`wrapper-members`, as 0.23.0 already reported. `verifyPqHalf` on the
holder PQ half still returns `pq-suite-mismatch` / `protected-label`.
`presentBlindedReceipt`, `verifyBlindedReceipt`,
`verifyHybridBlindedReceipt`, `verifyHybridBlindedReceiptStructured` and
`audit` keep the 0.23.0 result on a hybrid-holder credential.

## 0.23.0: erasure records and disclosure encryption

The launchers `cedulon` and `cedulon-mcp` move to 1.10.0 and depend on
`^0.23.0`. `release.yml` publishes the ten `@cedulon/*` packages and does
not publish the launchers; 1.10.0 is a separate publish. The 1.9.0
launchers depend on `^0.22.0`, which does not accept 0.23.0.

The published 0.22.0 packages are unchanged, and their finding list is still 99. This tree appends four codes and does not bump `findingObjectVersion`.

`claim-erased` is a warning. It replaces a `disclosure-absent` that an existing check already produced for that receipt and claim, after a verified erasure record names the claim, the receipt, and a basis (`subject-request` or `retention-ended`). It does not invent a check. A hidden `payer` or `payee` that no existing check reads stays silent when no record is given, and a record that names only those claims does not add a warning. The guarantee is conditional when `claim-erased` is present. The summary and the result line name it apart from `disclosure-absent`.

`erasure-of-financial-claim` is a finding. `amount`, `currency`, and `x402PaymentRef` may be erased only at or after the window's signed `retentionUntilMs`, and only when the auditor's clock or a verified block time is at or after that retention. The five-minute skew does not count in that comparison and must not shorten retention. Before that instant, or when no verified checkpoint covering the receipt states `retentionUntilMs`, the audit reports this finding whether or not the claim is still disclosed. `erasedAtMs` equal to `retentionUntilMs` is allowed. `payer` and `payee` may be erased at any time.

`erasure-record-unmatched` is a warning. A verified record names a receipt the audit was not given. The record is ignored. The warning is not a pass, and the summary and the result line name the code. Two verified records for the same receipt and claim report the lexicographically earlier basis, then the earlier `erasedAtMs`. A repeated identical record adds nothing. The choice does not depend on input order.

`erasure-record-invalid` is a finding, appended after `erasure-record-unmatched`. A presented record that fails verification is named here, and the detail is the refusal (`pq-signature-missing`, `erasure-shape`, and the other verify names). It is not dropped. `erasedAtMs` later than the trusted-time bound is the same finding, and the detail says `later than trusted time`. `erasedAtMs` earlier than that receipt's `timestampMs` says `earlier than receipt`. Basis `retention-ended` before the signed `retentionUntilMs`, or with no signed retention on a receipt the audit holds, says `retention-ended` and is not also `erasure-of-financial-claim`. The bound on `erasedAtMs` is only the auditor's `trustedNowMs` plus five minutes (`ERASURE_TRUSTED_TIME_SKEW_MS`). A time anchor or a fresh block reference can bound when the record was made, never when the data was destroyed or what was kept before. `trustedNowMs` is the auditor's own clock and must not be taken from the presented package. A financial erasure is allowed only when that clock, or a verified block time, is at or after the signed `retentionUntilMs`; the skew does not shorten retention. With no auditor clock and no verified block time at or after that retention, erasing `amount`, `currency`, or `x402PaymentRef` is `erasure-of-financial-claim` and the detail says `no trusted time`, including an `erasedAtMs` in 2099. Equality with the bound, with the receipt timestamp, and with `retentionUntilMs` is allowed. An empty `erasureRecords` list needs no policy and reports as a call that omits the field. The record is verified once per run, including a run with no windows, and its `coseHex` and `pqCoseHex` count toward the hybrid hex budget. `findingObjectVersion` stays 1. This tree's list is 103. Published 0.22.0 packages still report 99.

`audit` and `auditWindows` take `erasureRecords` (one record or a list, at most 256, or `audit-too-large` on `erasureRecords` before an index is read) and, on the classic entry, `erasurePolicy` (a `HybridPolicy` instance). `null` and `{}` with records present are `presented-object-malformed` (`erasure-policy-invalid`). The same values with no records are ignored. A hybrid `audit` takes the pair from its second argument only. An `erasurePolicy` field on that input is `presented-object-malformed` (`erasure-policy-not-input`). `auditWindows` has no second argument; it uses the classic rule. The carried `publicKeyPem` is not the trust decision; the verifier's issuer root is. Chain, count, and checkpoint checks still run on the signed digests. An aborted receipt with a hidden `amount` or `currency` erased at or after retention warns `claim-erased` for `totals`, so the report is not balanced or unconditional. Fields 0.22.0 read are still read on that path. `erasureRecords`, `trustedNowMs`, and `erasurePolicy` are taken only from the own enumerable properties of the copy that path already makes. A new field that copy lacks is not presented.

When two of these bounds are crossed together, the first refusal is:

| API | Both over their bound | First refusal |
| --- | --- | --- |
| `audit` | 4097 receipts + 257 records | `receipts` |
| `audit` | 257 extract anchors + 257 records | `erasureRecords` |
| `auditWindows` | 4097 receipts + 257 records | `erasureRecords` |
| `auditWindows` | 257 extract anchors + 257 records | `extractAnchors` |
| hybrid | 4097 receipts + 257 records | `receipts` |

A hybrid audit names `erasure-policy-not-input` when the copy owns `erasurePolicy` before it applies the size check. An `erasureRecords` list past 256 is `audit-too-large` on `erasureRecords` before the hex budget is charged.

New exports: `@cedulon/cose`: `CTY_ERASURE_RECORD`. `@cedulon/receipts`: `ERASURE_BASES`, `erasureRecordHash`, `signErasureRecord`, `signErasureRecordUnchecked`, `verifyErasureRecord`. New types: `ErasureBasis`, `ErasureClaimRow`, `ErasureClaims`, `ErasureRecord`, `ErasureVerifyResult`.

### Disclosure encryption

`@cedulon/disclosure-hpke` seals a disclosure to its recipient and opens it. It is published with this release. The first publish is by hand, a prerelease under a dist-tag that is not `latest`; the trusted publisher is set on that package, and this release then publishes `0.23.0` through `release.yml`.

Names added beside the existing functions: `@cedulon/cose` `verifyHybridEnvelopeWithPair`; `@cedulon/receipts` `verifyHybridBlindedReceiptStructured` and `verifyDisclosureRecordWithPair`; `@cedulon/audit` `verifyDisputeStructured`. The package's entry points are `sealDisclosure`, `openSealedDisclosure`, and `verifyDisputeSealed`. `commitSeal`'s `now` also takes a clock function. `verifyDispute` and every 0.22.x function keep their results.

## 0.22.1: a fix to 0.22.0, no new API

- Checkpoints: 0.22.0 copied a checkpoint's carried `claims` with a spread, which turned an array `totals` into a plain object. A
  presentation carrying `totals: []` then verified against a signed empty totals map, and an array with an own currency property
  verified against a signed map holding that entry. 0.21.0 refused both, and 0.22.1 refuses them again. A presented amount that differs
  from the signed one was refused in every version. A `totals` getter that throws is now a refusal instead of an exception, and a
  non-enumerable `totals` getter is read once by name, as in 0.21.0. Applies to `verifyCheckpoint`, `verifyCheckpointUnderPin` and
  `verifyCheckpointIgnoringFurtherLabels`.

## 0.22.0: blinded receipts, dispute records, scoped identifiers, and extract time anchors

The launchers `cedulon` and `cedulon-mcp` move to 1.9.0 and depend on
`^0.22.0`. `release.yml` publishes the nine `@cedulon/*` packages and does
not publish the launchers; 1.9.0 is a separate publish. The 1.8.0
launchers depend on `^0.21.0`, which does not accept 0.22.0.

### The result line of a conditional report

`formatAudit` prints `result	conditional findings=0` for a passing report whose `guarantee` is `conditional`, and so does `formatWindows`, new in this release. 0.21.1's `formatAudit`, like 0.21.0's, printed `result	balanced findings=0` there, beside a `guarantee	conditional` line, so a reader of the result line alone lost the condition. The `summary` string of a report, and of each entry of `windows`, is unchanged: it counts findings and says `audit: balanced` when there are none, naming only a time reason or `disclosure-absent`, so a conditional report can still read `audit: balanced` there (an unpinned rail extract is one case). Read the condition from `guarantee` or from the result line, not from `summary`. A passing report with an unconditional guarantee still prints `result	balanced findings=0`. A caller that matched the balanced line to mean "passed" matches `ok` instead.

### New exports

Every name below is new since 0.21.1, which added none, and additive: no export was removed or renamed. The sections that follow say what each feature does.

- `@cedulon/cose`: `COSE_HDR_KCWT`, `COSE_HDR_SD_ALG`, `COSE_HDR_SD_CLAIMS`, `COSE_HDR_TYP`, `CTY_BLINDED_RECEIPT`, `CTY_DISCLOSURE_RECORD`, `CTY_DISPUTE_OPENING`, `CTY_KBT`, `CTY_RECIPIENT_RETENTION`, `KBT_TYP`, `SD_ALG_SHA256`, `SD_CWT_TYP`, `cborSimple`, `classicBlindedIssuedOctets`, `classifyBlindedClassic`, `decodeCoseSign1AllowingUnprotected`, `isBlindedHybridClassic`, `isCborSimple`, `mapGetSimple`, `signCoseSign1WithHeader`.
- `@cedulon/receipts`: `DISPUTE_CHECK_CLAIMS`, `blindedIssuedOctets`, `claimsReadByChecks`, `disclosureRecordHash`, `disputeOpeningHash`, `keyThumbprint`, `presentBlindedReceipt`, `sdCwtRedactedClaimHash`, `signBlindedReceipt`, `signDisclosureRecord`, `signDisclosureRecordUnchecked`, `signDisputeOpening`, `signDisputeOpeningUnchecked`, `signHybridBlindedReceipt`, `signRecipientRetention`, `verifyBlindedReceipt`, `verifyDisclosureRecord`, `verifyDisputeOpening`, `verifyRecipientRetention`.
- `@cedulon/checkpoint`: `IDENTIFIER_SCOPES`, `checkpointClaimsFor0210Verifier`, `isIdentifierScope`, `verifiedStructuralClaims`, `verifierOutsideTimingAudience`.
- `@cedulon/audit`: `formatWindows`.

New types: `@cedulon/audit`: `CheckNotRun`, `DisputeReport`. `@cedulon/checkpoint`: `ExtractAnchorSource`, `IdentifierScope`, `VerifyExtractTimeAnchorOptions`. `@cedulon/cose`: `BlindedClassicParse`, `CborSimple`, `CoseSign1Loose`. `@cedulon/receipts`: `BlindedReceipt`, `BlindedSignOptions`, `BlindedSpendClaims`, `BlindedVerifiedClaims`, `BlindedVerifyResult`, `DisclosureBinding`, `DisclosureClaims`, `DisclosureRecord`, `DisclosureVerifyResult`, `DisputeOpening`, `DisputeOpeningClaims`, `DisputeRoots`, `OpeningVerifyResult`, `RecipientRetention`, `RetentionClaims`, `RetentionVerifyResult`.

Two behaviours a 0.21.1 caller can see:

- A field a verifier needs must be a plain data property of the object itself. A getter on it, even one that returns the same value every time, makes the object refused, and so does a value the object only inherits from its prototype, such as a `publicKeyPem` set on a class prototype; 0.21.0 and 0.21.1 accepted both. Copy each field by name, for example `{ ...signed, publicKeyPem: signed.publicKeyPem }`: a spread or `JSON.stringify` alone leaves an inherited field behind. A known checkpoint claim held as own data that is not enumerable is read, as 0.21.0 read it. Pass plain data: copy the fields into ordinary object properties before verifying. The fields each verifier needs:

  | Verifier | Fields that must be plain data |
  |---|---|
  | `verifyCheckpoint`, `verifyCheckpointIgnoringFurtherLabels` | `claims`, `coseHex`, `publicKeyPem` |
  | `verifyCheckpointUnderPin` | `claims`, `coseHex` (the key is the pin) |
  | `verifyReceiptCose` | `claims`, `coseHex`, `publicKeyPem` |
  | `verifyReceiptJson` | `claims`, `signature`, `publicKeyPem` |
  | `verifyReceipt` | `claims`, `coseHex`, `publicKeyPem` for a COSE receipt, checked as `verifyReceiptCose`. `encoding` is read once with an ordinary read to choose the path, so a getter there is called, not refused. A JSON receipt returns false, as in 0.21.0 (use `verifyReceiptJson`) |
  | `verifyReceiptUnderPin` | `claims`, `coseHex`, `encoding` (a JSON receipt is refused, as in 0.21.0) |

  `verifyReceiptCose` does not read a COSE receipt's `signature`, so a getter there is not called.
- The CBOR decoder reads a two-byte simple value in 32..255 (for example `simple(59)`, SD-CWT `redacted_claim_keys`) as `{ $simple: 59 }` instead of refusing it as `cbor-unsupported`. Other simple values (0..19, and `undefined`) are still refused. The encoder writes only the values the decoder reads back.

### Dispute opening, disclosure record, retention statement

Encryption of a disclosure is not in this change.

`verifyDispute` in `@cedulon/audit` takes an opening, a disclosure
record, and an optional recipient retention statement that a sender
hands over. It does not query a store. With this section's codes the finding list is 99, the length of `FINDING_CODES` in this release.
`recipient-retention-unstated` and `recipient-claims-exceed-check` are
appended after `disclosure-absent`. The first is a warning and leaves
the guarantee conditional. The second is a finding: the statement lists
a claim the opening's checks do not read. A check the opening does not
name is `retention-check-not-opened`. A later `retentionUntilMs` is
`retention-until-exceeded`. A claim the disclosure did not disclose is
`retention-claim-undisclosed`. Those three are refusals, not finding
codes. The other sign and verify refusals of these records are not
finding codes either. `findingObjectVersion` stays 1. An opening or retention hex longer than the CBOR cap is `cbor-too-large` before the string is scanned. `verifyRecipientRetentionBound` judges a retention statement against disclosure bytes already read once. `anchoredExtractPrepared`, `verifyAnchoredExtractTimeAnchor`, and `timeAnchorCheckpointScanCount` are public and are named here so a caller can find them.

### An OpenTimestamps anchor for a signed extract

`anchoredExtractOctets` and `verifyExtractTimeAnchor`, in
`@cedulon/checkpoint`, build and check an OpenTimestamps proof for a
presented extract. The anchored octets are the UTF-8 of the RFC 8785
encoding of `{ "body", "signature", "spki" }`: an I-JSON copy of the
scoped body, the signature decoded with the rail verifier's base64
rule and re-encoded as standard padded base64, and the base64 of the
carried key's SubjectPublicKeyInfo DER. A private-key PEM is refused. The proof commits to SHA-256 of
those octets. A proof over the body alone does not match.

`audit` and `auditWindows` take `extractAnchors` as one object or a
list. The proof is `otsProofHex`, lowercase hex with the same grammar
as `timeAnchor`. `hex-odd`, `hex-not-lowercase` and `hex-not-hex` are
`presented-object-malformed` on `time-anchor`. More than 256 anchors
throws `audit-too-large` on `extractAnchors`. The window end compared
with the block time is the signed `windowEndMs` of the extract the
proof digest matches. `endMs` on the anchor object does not replace
that claim; a different value is `time-anchor-endms-mismatch`. An
anchor whose digest matches no presented extract is
`time-anchor-digest-mismatch`. `requireExtractAnchor` true warns
`time-anchor-missing` for each presented extract that has no proof, and
that warning names the extract's account, rail and window. One anchor
does not cover another extract. A neighbour extract used for a boundary
decision is in that set. On `auditWindows` each window's extract is
named once. These checks reuse the existing `time-anchor-*` codes.
That feature adds no finding code. An audit that passes neither new option
produces the same report as before.

### Scoped identifiers and a timing audience

`FINDING_CODES` in the 0.21.1 packages is 93.

This tree adds `identifierScope` (-70111) and `timingAudience` (-70112).
With this section's codes, and before the blinded receipt's, the finding list is 96. `identifier-scope-unstated`,
`identifier-scope-global`, and `timing-audience-exceeded` are appended
after `count-audience-exceeded`. The refusals `identifier-scope-invalid`
and `timing-audience-invalid` are sign and decode names, not finding codes.
A verifier outside `timingAudience` does not receive a pass for the checks
that read a receipt timestamp. `scopedIdentifier` is HMAC-SHA-256 of a
fixed encoding of role and interaction id.

### Blinded spend receipt

A blinded receipt is an SD-CWT. The chain identity is the issued octets.
`disclosure-absent` is appended after `timing-audience-exceeded`. The
finding list is 97 with this section's code and before the dispute records'. It is a warning, not a sign or decode refusal.
A check that needs a claim with no disclosure stays open. The result is
conditional. `findingObjectVersion` stays 1.

### Hybrid content type and a blinded audience

`verifyPqHalf` and `verifyHybridEnvelope` take an optional content type.
A caller from 0.21.0 that omits it, or that passes the cache or the claims
callback in that position, still verifies. The default content type is the
0.21.0 role default. `verifyHybridBlindedReceipt` takes an optional `aud`.
Without `aud`, an issued SD-CWT is checked and a presentation is refused.
With `aud`, only a presentation for that audience is accepted; an issued
SD-CWT is `missing-kbt`. On both paths `iss` must name the classic pin that
verified the issued octets (`issuer-signature`) and `sub` must name the
`cnf` key (`kbt-cnf`).

## 0.21.1: fixes to 0.21.0, no new API

- `audit(input, undefined)`: a second argument that is present but `undefined` is `presented-object-malformed` with id `policy` and detail `hybrid-policy-invalid`, as `null` or a number already was. 0.21.0 ran the classic audit for an explicit `undefined`, as if the argument were absent. The one-argument call is unchanged. A policy object that throws when read (a revoked Proxy) is now the fixed failing report instead of an exception.
- Time anchors: the end and epoch a proof is compared with come from the signed checkpoint bytes its digest matched, not from the presented `claims`. A proof that does not verify covers no checkpoint, so `requireTimeAnchor` still names that checkpoint `time-anchor-missing`. Coverage is computed once at the end, so the work grows with checkpoints plus proofs. An `otsProofHex` that is present and empty or not text is `presented-object-malformed` with detail `ots-proof-not-text`; 0.21.0 skipped it. An `otsProofHex` that is absent or `undefined` is not a presented proof, as before. A pinned Bitcoin header that is present and not text (`null`, a number) is `time-anchor-header-malformed`; 0.21.0 threw. A height whose pin is `undefined` counts as unpinned, as an absent one does.
- `verifyCheckpoint`, `verifyCheckpointIgnoringFurtherLabels`, `verifyReceiptCose` and `verifyReceiptJson` read the carried `publicKeyPem`, the `claims` and the signed bytes once. The key compared with the pin is the key the signature is verified under. A plain data object verifies as in 0.21.0.

## 0.21.0: optional checkpoint claims, and an OpenTimestamps time anchor

0.21.0 adds optional checkpoint claims and optional audit inputs. It
removes no existing behaviour. A checkpoint that does not carry the new claims,
audited without the new options, gives the same results as 0.20.1.
`tests/retention-audience.test.ts` holds a single audit and a window
run to those reports, and `tests/time-anchor.test.ts` holds an audit
that does not pass `timeAnchor` or `requireTimeAnchor`.

A checkpoint may carry three optional claims. `retentionUntilMs`
(-70108) is the instant until which the issuer keeps the window's
receipts and the checkpoint. `disputePeriodMs` (-70109) is the dispute
period the issuer assumed, in milliseconds. `countAudience` (-70110) is
who may see `receiptCount` and the totals: `public`, then `parties`,
then `auditor`. The claims are omitted when unstated. Null is not a
value of them. Signing and decoding refuse `retention-until-invalid`,
`dispute-period-invalid` and `count-audience-invalid`. A retention
instant below `endMs` can still be signed; the audit reports it.
Changing a signed claim breaks the signature.
`verifyCheckpointIgnoringFurtherLabels` still accepts a checkpoint that
carries the new labels and still checks the structural ones. A true
result attests only those seven fields. 0.21.0 reads a 0.20.1
seven-field checkpoint. 0.20.1 does not accept a later label on the
presented object.

`audit` and `auditWindows` report the claims as follows.
`retention-before-window-end` is a finding when `retentionUntilMs` is
below `endMs`, and the audit fails. `retention-short` is a finding when
retention is before `endMs` plus the dispute period, and the audit
fails. The period is the greater of the caller's `disputePeriodMs` and
the signed claim; a caller value that is not a non-negative safe
integer is not a known period, and zero is not substituted for it.
Retention equal to `endMs`, or equal to `endMs` plus the period, is not
short. One millisecond short is `retention-short`. `retention-unstated`
is a warning, and the guarantee is conditional, only when
`requireRetention` is true and the checkpoint does not state
`retentionUntilMs`. `count-audience-unstated` is a warning, and the
guarantee is conditional, only when `requireCountAudience` is true and
`countAudience` is absent. `count-audience-exceeded` is a warning, and
the guarantee is conditional, when `verifierRole` is outside the stated
audience. A later role may read an earlier audience, and only `public`
is open to every role. With no `verifierRole`, that warning is not
raised. Each note names the checkpoint's epoch.

`audit` takes `timeAnchor` as one object or a list. The proof is
`otsProofHex`, lowercase hex with the same grammar as `coseHex`. The
audit does not accept the proof as bytes. `hex-odd`,
`hex-not-lowercase` and `hex-not-hex` are `presented-object-malformed`
on `time-anchor`. An empty string or a non-text `otsProofHex` is
`presented-object-malformed` with detail `ots-proof-not-text`. `requireTimeAnchor` true warns `time-anchor-missing`
for each presented checkpoint that has no proof, names that
checkpoint's epoch from the signed bytes, and leaves the guarantee conditional. A proof whose verification status is not a full success does not cover the checkpoint. `pending` does not cover. A hard `time-anchor-*` finding leaves the guarantee conditional. The window
end compared with the block time is the signed `endMs` of the
checkpoint the proof digest matches. `endMs` on the anchor object does
not replace that claim. The verifier does not fetch a block header.
`pinnedBitcoinHeaders` are the verifier's own trust anchor.

`verifyCheckpointTimeAnchor`, in `@cedulon/checkpoint`, is the check
the audit calls after it has decoded the hex. It takes `otsProofBytes`.
Its result is `anchored`, `pending` or `failure`.

The finding codes appended after `pq-unsupported-runtime`, in order,
are `time-anchor-missing`, `time-anchor-pending`,
`time-anchor-header-unpinned`, `time-anchor-late`,
`time-anchor-block-time-skew`, `time-anchor-before-window-end`,
`time-anchor-digest-mismatch`, `time-anchor-bad-magic`,
`time-anchor-bad-version`, `time-anchor-file-hash-op`,
`time-anchor-truncated`, `time-anchor-trailing-bytes`,
`time-anchor-unknown-op`, `time-anchor-unknown-attestation`,
`time-anchor-proof-too-large`, `time-anchor-too-deep`,
`time-anchor-too-many-ops`, `time-anchor-msg-too-long`,
`time-anchor-malformed`, `time-anchor-merkle-mismatch`,
`time-anchor-block-hash-mismatch`, `time-anchor-header-difficulty`,
`time-anchor-test-network`, `time-anchor-header-malformed`,
`time-anchor-bad-window`, `time-anchor-endms-mismatch`,
`retention-before-window-end`, `retention-unstated`, `retention-short`,
`count-audience-unstated` and `count-audience-exceeded`.
`findingObjectVersion` stays 1. The published 0.20.1 packages still
report 62 finding codes.

More than `AUDIT_MAX_CHECKPOINTS` anchors throws `audit-too-large` on
`timeAnchors`. That cap is 256, the same bound as checkpoints.

`npm run example:worked` re-runs the Appendix C 10.00 TRY spend from
the published test seeds in `examples/worked-10try`, including the
checkpoint claims and a synthetic time anchor. It does not use the
network. The keys are test keys and must not be used for real money.

The launchers `cedulon` and `cedulon-mcp` move to 1.8.0 and depend on
`^0.21.0`. `release.yml` publishes the nine `@cedulon/*` packages and does
not publish the launchers; 1.8.0 is a separate publish. 1.6.0 and 1.7.0
were prepared and never published, so before 1.8.0 the launchers on npm
were 1.5.0, which depend on `^0.18.0` and do not accept 0.19.0 or later.

## 0.20.1: a shared key identifier across roles is refused, and an empty crit array is refused

`createHybridPolicy` refuses two different DER keys that share a key
identifier in one algorithm anywhere in the policy, including across
the receipt role and the checkpoint role. The refusal is
`hybrid-pin-invalid` with detail `kid-ambiguous`. The same DER bytes
may still repeat. An empty COSE `crit` array is `cose-protected-header`
in the TypeScript decoder and in the Go interop runner. `0.20.0`
accepted both.

## 0.20.0: a failed re-submission stays indeterminate, a repeated nonce is named, and hybrid signatures are opt-in

These changes came out of a payment the issuer cannot see completed, a nonce
used on more than one settled receipt, and an optional second signature.
They change what `retryIndeterminate` does when the rail answers "failed",
what `audit` and `auditWindows` report for a repeated nonce, and what
`audit` reports when it is called with a hybrid policy. The hybrid
profile changes nothing for an audit called without a policy argument or
with `{ mode: "classic" }`; that audit, like every audit in 0.20.0, can
report `duplicate-nonce` as described below. Each paragraph below
describes one change.

`CedulonSession.retryIndeterminate`, on a rail with `idempotentSubmit`
true, no longer treats a `"failed"` answer as authenticated evidence.
0.19.0 released the nonce and the allowance and journalled `failed`, with
reason `rail-failed`. This tree leaves the payment `indeterminate`, writes
no `failed` row, and returns `rail-failed-unverified`. The nonce stays
reserved, so a later `spend` of it that reaches the nonce check is `replay-nonce`, and an amount that
fits only if that reserve had been returned is still refused. A second
session opened on the same state file sees the same phase, nonce and
allowance. A first `submitExternal` that the rail answers `"failed"` before
the record is lost is still `rail-failed` and still returns the reserve;
that payment never became indeterminate (`MUST-T12-4` is the re-submission).

The payment leaves `indeterminate` in two ways. An idempotent retry that
answers `"settled"` records the receipt. `resolveIndeterminate` first
checks the state file and that the nonce is indeterminate
(`state-conflict`, `not-indeterminate`), then uses a rail extract only
when it verifies under `railKeyPem`, a non-empty string. At that step
any other evidence, including evidence that cannot be copied as data, is
`evidence-unverified`, and the journal and the reserve are unchanged. The evidence is read once and the extract is copied, so the
key checked is the key used and the body verified is the body read.

The rows of that extract are then read against the latest reservation
of the nonce. When the nonce was reserved before, only a row timestamped
at or after the latest reservation counts, with no clock-skew allowance;
a first use has no time rule. The compared row is the first one named
`x402-<nonce>` that counts. With a compared row, the extract window
(start included, end excluded) must cover at least one submission since
the latest reservation, or the result is `window-not-covering`; then its
amount and currency must match, or the result is `evidence-mismatch`. A
later row does not repair a mismatch. When rows carry the name and none
counts, the result is `evidence-mismatch`. With no row named, the reserve
is released and `failed` journalled only when the window covers every
submission since the latest reservation; otherwise the result is
`window-not-covering`. `tests/t12-4-retry.test.ts` and
`tests/evidence-guard.test.ts` hold these cases.

`audit` reports `duplicate-nonce` when one nonce is on more than one
settled receipt and those receipts do not all carry the same non-null
ref. Two settled receipts with null refs are `duplicate-nonce`. Three
settled receipts whose refs are not all the same ref are
`duplicate-nonce`. `duplicate-nonce` is omitted only when every receipt
in that nonce group carries the same non-null ref, and that group is
reported as `duplicate-ref`. When two receipts share a ref and another
receipt in the nonce group carries a different ref or null, both codes
are reported. With a usable issuer pin the check runs on the settled
receipts that pin accepts, decision records excluded. With no usable pin
it runs on the receipts that are not refused by name, decision records
excluded, not on the raw submitted set. The time filter is computed
first; the ref and nonce checks then run on the set that was not passed
through that filter, so a pair outside the extract window is still
reported. Under a usable issuer pin the finding fails the audit. With no
usable issuer pin the same clash is a warning (`severity` `warn`) and
does not by itself fail the audit. `auditWindows` reports a clash whose
settled receipts all sit in one window on that window. A clash whose
settled receipts sit in more than one window is reported on the run: a
finding under a usable issuer pin, a warning without one.
The run check does not remove a window finding, so the same nonce can be
reported at both levels. Settled receipts in different windows that
carry the same non-null ref, and are in the set the check compares, are
`duplicate-ref` on the run when the settlement-row check has not already
named that ref. Under a usable issuer pin that code fails the run; with
no usable issuer pin it is a warning on the run.

Hybrid Ed25519 and ML-DSA-87 signatures are opt-in. `createHybridPolicy`,
`pemPqSigner`, `signPqCoseSign1` and `verifyHybridEnvelope` are the
`@cedulon/cose` entry points. `signHybridReceipt` and `verifyHybridReceipt`
are the `@cedulon/receipts` entry points. `signHybridCheckpoint` and
`verifyHybridCheckpoint` are the `@cedulon/checkpoint` entry points. The
existing classic functions behave as in 0.19.0 and do not read `pqCoseHex`:
`verifyCoseSign1`, `verifyReceipt`, `publicAnchorEncoding`, `receiptHash`,
`scittAnchorStub`, `checkpointHash` and inclusion proofs. `audit` takes a
hybrid policy configuration (`HybridPolicyConfig`) as its second argument
and prepares the policy itself; the prepared `HybridPolicy` is for
`verifyHybridEnvelope` and the hybrid verify functions. `checkHybridPresentedForm` walks the wrapper. `audit`
with no policy argument, or with `{ mode: "classic" }`, is the classic
audit of this tree, including `duplicate-nonce`. `audit(input, undefined)`, and a wrapper that forwards an explicit `undefined` policy, are `hybrid-policy-invalid`. `auditWindows` takes no
hybrid policy. The MCP server and the demo CLI call `audit` with one
argument. The x402 adapter does not call `audit`. The four codes appended after
`presented-object-malformed`, in that order, are `pq-signature-missing`,
`pq-signature-bad`, `pq-suite-mismatch` and `pq-unsupported-runtime`. The
finding-object version stays 1. A report that contains one of them is not
successful, and its guarantee is conditional. `createHybridPolicy` checks
the policy shape, then the pin text (form, bounds, canonical DER, `kid`
collisions), then the verification probe; the keys are imported and their
algorithm checked after the probe succeeds. A shape failure is
`presented-object-malformed` with detail `hybrid-policy-invalid`; the
classic policy never reaches that function. A pin that does not read is
`trust-key-unreadable` with detail `hybrid-pin-invalid`.
`pq-unsupported-runtime` is the probe failing after the shape and pin-text checks pass,
and that refusal does not read the evidence. A PQ half that names no
configured pair is
`issuer-key-mismatch`, which is a code of the classic audit, not a fifth
appended code.

The launchers `cedulon` and `cedulon-mcp` move to 1.7.0 and depend on
`^0.20.0`. `release.yml` publishes the nine `@cedulon/*` packages and does
not publish the launchers; 1.7.0 is a separate publish. The 1.6.0
launchers depend on `^0.19.0`. That range does not accept 0.20.0. It
accepts a compatible 0.19.x and is not pinned to 0.19.0.

## 0.19.0: attested counts follow a usable pin, an unpinned witness warns, and a null rail ref is its own finding

These changes came out of separating what a usable issuer pin attests from
what an audit still covers, the witness verdict when that pin is absent or
unreadable, and the null rail-ref finding. They change what
`counts.receipts.attested` counts, what an unpinned witness body returns,
and which findings a settled receipt with a null rail ref carries. Each
paragraph below describes one change.

Verification of a Spend Receipt now rejects a nonce shorter than 16
UTF-8 bytes, even when the COSE signature holds. Eight U+00E9
characters still sign and verify. A signer refuses a claim whose CBOR
type is wrong (`payer-tstr` and the same shape for payee, currency,
nonce, and a non-null non-string `x402PaymentRef`, and `amount` must
be text in the decimal grammar). `signManifest` omits a null `payee`
and refuses a non-null payee that is not text. A protected `crit`
header is accepted when it names only `alg`, content type, and `kid`,
each present and unique; any other critical label is still
`cose-protected-header`. Release 0.18.0 refused every `crit` header.
`verifyDecisionToken` rejects `requestHash` or `policyHash` outside
the 64-lowercase-hex grammar, including at the exact expiry instant.
`gatedSettle` does the same for a hash claim, and it refuses
`manifest-hash-without-manifest` when the request carries
`manifestHash` and no manifest. Delivery comparison is not made for
an acceptance digest that is not 64 lowercase hex. A receipt with
`noManifest` true is not compared for delivery or for terms, even
when `manifestHash` is filled and no issuer pin is held. Settlement
and effect row identity is the JSON array of the compared fields, so
two rows that differ only by a U+0000 inside a field are not the same
row. An expected window that is not a pair of safe integers with
start strictly before end is `extract-scope-mismatch` and the audit
fails; it is not an unconditional guarantee. On the legacy three-entry
inclusion proof, `validInclusionProof` rejects a present `treeSize`,
including null.

`counts.receipts.attested` is only the receipts that verify under a usable
pinned issuer key. With no issuer pin stated, or a stated pin that cannot be
read, it is 0. The coverage-set size is reported beside it as
`counts.receipts.covering` (JSON and the `formatAudit` receipts line). Under a
usable pin the two are equal; without one, presented-unattested receipts can
still cover settlements while `attested` stays 0. Callers that treated the old
unpinned `attested` count as coverage must read `covering` instead.

Without an issuer pin, or with a stated pin that cannot be read, a witness
body no longer produces `checkpoint-withheld` or `equivocation`. A log entry
verified under a usable witness pin that does not bind a presented checkpoint
is reported as the conditional warning `witness-entry-unattributable` instead
(MUST-T11-16). A witness that only verifies the presented checkpoint raises neither
warning nor that failing verdict. With no usable witness pin, when
inclusion receipts are supplied, the report carries
`unauthenticated-witness` and does not carry
`witness-entry-unattributable`. This is a verdict change: an unpinned audit
that failed in 0.18.0 for a same-key withheld or twin body, once that body
verifies under a usable witness pin, can now return conditional with no
failing finding from that body alone. Under a usable issuer pin the same
bodies still fail as `checkpoint-withheld` / `equivocation`.

Coverage and diagnostic sets are separated. Step 6 reads the diagnostic set. Under a pin that cannot be read, a presented checkpoint with no surviving record is still `checkpoint-not-anchored`, and a record that matches one is not counted as unattributable. 0.18.0 gave step 6 the attested set, which is empty there. A checkpoint the usable pin
rejects leaves the coverage set and the coverage chain walk; it is named as
`issuer-key-mismatch` (or a decoder refusal) and does not cover a window. A
stated pin that cannot be read reports `trust-key-unreadable`, keeps
`attested` and `covering` at 0, and still names decoder refusals on the
diagnostic set rather than falling back to carried keys. Bound checks still
throw `audit-too-large` before the safety net turns other surprises into
`presented-object-malformed`. Fields 0.22.0 read are still read that way. `erasureRecords`, `trustedNowMs`, and `erasurePolicy` are taken only from own enumerable properties of the copy that path makes. Under a usable issuer root, `auditWindows`
anchors window i>0 on the last coverage-set checkpoint of window i-1,
never on a refused or merely diagnostic one. Without a usable issuer
root the prior window does not become an anchor: as with an
`anchorCheckpoint` presented with no `issuerTrust`, the chain is walked
from genesis.

An unsigned member that is missing, null, a number, an empty string, or other text that is not the signed value takes the same named result as a member that differs, except a Spend Receipt's `claims` when no usable issuer pin is held. The finding codes for each measured value are the generated tables in draft-dogru-cedulon-core-06 (How a signed object is presented). A JSON body that is not an object means a Spend Receipt, an epoch checkpoint, or a Rail Extract does not verify. `signManifest` omits a null `ap2MandateHash` from the presented claims. Under a usable issuer pin, 0.18.0 failed the whole audit as `presented-object-malformed` for a carried key on a receipt, a checkpoint, or an anchor that was missing, null, or a number, and, under a usable publisher pin, for such a key on a manifest. Under any pin, 0.18.0 failed the same way for a Spend Receipt, checkpoint, or anchor claims body that was missing or null. It wrote a null `ap2MandateHash` into the presented manifest body.

A presented object refused by name (decoder / shape / hex) is not coverage:
it leaves `covering` (and under a usable pin, `attested`), covers no
settlement and covers no window, and the finding or warning names the
refusal (`refused: <name> - ...`, not a bare signature failure). The same
rule applies to a rail extract whose body is refused by name with or without
a rail pin: its rows are not reconciled, and the report carries
`settlement-comparison-skipped` so a reader can tell a skipped comparison
from one that found nothing. 0.18.0 already skipped comparison when a
stated rail pin refused the extract; 0.19.0 also skips it for a named body
refusal when no pin is stated.

An `anchorCheckpoint` answers only to a usable issuer root. With no
`issuerTrust`, the audit reports `unauthenticated-issuer` on
`id: "anchor"` and the anchor anchors nothing — the chain is walked from
genesis. A stated pin that cannot be read likewise anchors nothing (no
fallback to the key the anchor carries).

`inclusionReceipts: []` is a supplied list. It reports
`witness-inclusion-not-exercised` when no tier-2 input was supplied
(MUST-T11-10, MUST-T11-19). A tier-2 input supplied beside that empty list
does not raise the warning; the tier-2 walk reports its own result,
`witness-inclusion-invalid` when the input does not verify. 0.18.0 emitted
that warning only for a non-empty list presented without a tier-2 pair; an
empty list was silent. Absence of the field (`undefined` / `null`) is still
silence.

Uint-typed claims refuse a negative at sign and at verify:
`malformed-timestampMs` on a Spend Receipt (and the same gate on a Decision
Record via `decision-record-timestamp`), `malformed-expiresAtMs` on a Trade
Manifest, `malformed-expiryMs` on a Decision Token. A well-signed object
that carries a negative in any of those fields does not verify. `isUintClaim`
is exported from `@cedulon/core` for callers that share the gate.

COSE hex on receipt, manifest, decision-token, decision-record and
countersignature verify / hash paths is read only through `hexToBytes`
(whole lowercase hex): a trailing non-hex suffix, odd length, or uppercase
no longer verifies, and the hash helpers throw `hex-odd` /
`hex-not-lowercase` / `hex-not-hex`. Checkpoint paths already used
`strictHexBytes` in 0.18.0; this release closes the same hole on the other
signed objects. `NAMED_DECODE_REFUSALS` also names `cbor-eof`,
`cbor-trailing`, `cbor-unsupported`, `cbor-indefinite`, `cbor-not-array`,
`cbor-not-map`, `cose-sign1-length`, `cose-sign1-types`,
`cose-protected-header`, and the three hex refusals, so an audit reports
them as decoder refusals rather than as signature failures.

`canonical` refuses a non-finite number as `non-finite-number` (was
`non-finite number`). Callers that matched the old message by equality must
take the new name; `railExtractEncodeRefusal` and the audit's named-refusal
path already surface it that way.

`canonical` refuses a lone surrogate that is the last code unit of a string
(`lone-surrogate`). A high surrogate with no following low surrogate used to
pass, because `charCodeAt` past the end is `NaN` and every comparison with
`NaN` is false. A document that encoded `"...\uD800"` no longer canonicalizes.

`verifyRailExtract` returns false when the carried key is not Ed25519. An
Ed448 key and an Ed448 signature used to verify, because `crypto.verify`
follows the key and the profile's text says Ed25519. `signRailExtract`
already refused a non-Ed25519 private key. A bare base64 SPKI spelling of
the carried Ed25519 key is the same key as PEM. `crypto.verify` on the raw
string used to reject that spelling.

`verifyCoseSign1` accepts a bare base64 SPKI spelling of an Ed25519 key, the
same key `toSpkiDer` already compared equal to PEM. A pin written that way
used to count as readable and then fail the signature check.

A countersignature that verifies under the pinned payee key stays approval
when the unsigned carried PEM is rewritten. The rewrite is the warning
`carried-key-mismatch`. The guarantee is conditional because of that warning,
and `countersign-missing` does not open, so the receipt stays in the approved
set and delivery comparison still runs. 0.18.0 and the previous tree reported
`countersign-bad` and `countersign-missing` for that rewrite and left the
receipt out of the approved set. A signature that fails the pin and verifies
under the carried key is still `countersign-key-mismatch` and is still not
approval.

`clockSkewMs: 0` defers nothing. A settlement timestamp exactly at
`windowEndMs` is outside the half-open window: `extract-scope-mismatch` and,
when unmatched, `settlement-without-receipt`. It is not `boundary-deferred`.
A positive allowance is unchanged.

A repeated `ref` whose other side has no record at all is
`receipt-without-settlement` when the receipts are the side that exists,
and `settlement-without-receipt` when the rows are, whatever the amounts,
including `"0"`. The previous tree sent that ref to the step 9 sum, which
reports nothing when both totals are 0 and reports `settlement-mismatch`
when the receipt total is the only one and it is not 0. A repeated `ref`
with records on both sides is still that amount comparison. A repeated
`ref` inside the edge band is `boundary-deferred`, as a single ref is.
Those one-sided records are counted in `unmatched` or `deferred`, not in
`repeated`, so the two report-header identities still hold.

A settled receipt with a null rail ref is reported as
`receipt-without-settlement` as well as `settled-without-ref`, identified by
the receipt's nonce (MUST-T10-3: a ref that is null is not on the extract).
This holds whether the extract has no rows, has only rows for other refs, or
was not presented, and with no issuer pin when the receipt is not refused by
name, or under a usable issuer pin when the receipt verifies under it. It is
never deferred as `boundary-deferred`, because no adjacent extract can name a
null ref. The receipt was already
counted in `counts.receipts.unmatched`; the counts do not change, but the
report now carries one more failing finding for it. Under a usable issuer pin
the receipt does not verify under, because another key signed it, the receipt
is outside the coverage set and never reaches the extract comparison: the
report carries `settled-without-ref` and the pin's refusal of the receipt
(`issuer-key-mismatch` when it carries its own key, `receipt-chain-break`
when it carries the pinned key) and no `receipt-without-settlement`, the
receipt is counted in `counts.receipts.submitted` and in no other receipt
count, and the audit fails. Under an issuer pin that cannot be read, the
coverage set is empty, so the receipt never reaches the extract comparison:
the report carries `trust-key-unreadable` and `settled-without-ref` and no
`receipt-without-settlement`, the receipt is counted in
`counts.receipts.submitted` and in no other receipt count, and the audit
fails. The finding is limited to receipts that enter the comparison and are
in scope. When the receipt's timestamp sits outside an accepted extract's
window, the receipt is outside that set: the report carries
`settled-without-ref` and no `receipt-without-settlement`. When a stated
rail pin refuses the extract, comparison is skipped
(`settlement-comparison-skipped`): the report carries `settled-without-ref`
and the pin's refusal of the extract and no `receipt-without-settlement`.

A Trade Manifest that verifies under the pinned publisher key stays
attributed when the unsigned carried PEM is rewritten. The rewrite is
the warning `carried-key-mismatch`, identified by `manifest`.
`verifyManifest(signed, pin)` checks the COSE signature under the pin
and does not require the carried PEM to be that key. 0.18.0 and the
previous tree reported `manifest-key-mismatch` and failed the audit.
A signature that does not verify under the pin is still
`manifest-key-mismatch`.

A Trade Manifest whose COSE signature verifies under the pinned
publisher key stays attributed when the presented JSON body differs
from the decoded payload. The difference is the warning
`manifest-body-mismatch`, identified by `manifest`. Terms, expiry, and
the payee a gate compares are that payload. `verifyManifest` does not
treat the difference as a signature failure, including when the JSON
body cannot be canonicalized (a lone surrogate). 0.18.0 and the previous
tree returned false from `verifyManifest` and the audit failed as
`manifest-key-mismatch`. With no publisher pin the difference is not
reported; the payload is still what the comparison reads.

Terms, a manifest `payee`, and `acceptanceCriteriaHash` are read from
the COSE payload. A JSON body that differs from that payload does not
raise `manifest-terms-mismatch`, `delivery-mismatch`, or the
suppression of `counterparty-unbound`. With no publisher pin the
signature is still not an origin check (`unauthenticated-manifest`);
the payload is what the comparison reads.

`acceptanceCriteriaHash` and `ap2MandateHash` are read from that COSE
payload, not from the JSON body. A body outside the 64-lowercase-hex
grammar does not raise `malformed-acceptance-criteria-hash` or
`malformed-ap-two-mandate-hash` when the payload is in grammar. A
payload outside that grammar does, including when the body has been
rewritten into grammar. The check is skipped when the payload does not
decode, and when a stated publisher pin refuses the manifest. 0.18.0
read the unsigned JSON body, so a rewritten body could found the
finding or hide one that belonged to the payload.

An anchor that verifies under the usable issuer pin counts as presented for `checkpoint-withheld`. An
inclusion receipt whose statement is that anchor no longer fails the
audit. A body that does not verify under the issuer pin is not an
anchor for this purpose.

`verifyCheckpoint` and `verifyCheckpointUnderPin` return false when
`chainHeadHash` or `prevCheckpointHash` is outside the 64-lowercase-hex
grammar (null remains allowed). A witness-only body with that grammar
no longer verifies and no longer sources `checkpoint-withheld`; when
the receipt itself verifies, the report carries
`witness-entry-unattributable`. A top-level checkpoint or anchor with
that grammar is still `malformed-chain-head-hash` (or
`malformed-prev-checkpoint-hash`). Under a usable issuer pin the same
checkpoint also leaves the coverage set as `issuer-key-mismatch`, and
the detail names the grammar of the presented claims, when those claims
are outside it, rather than saying the key was a different
one; receipts of its window can be `window-coverage`. An anchor with
that grammar is `issuer-key-mismatch`, identified by `anchor`, beside
the malformed-hash finding. With no issuer pin the checkpoint chain
walk can report `checkpoint-total-mismatch` for it. 0.18.0 accepted
such an anchor; the report carried the malformed-hash finding and, for
a head outside the grammar where the following window held a receipt, `receipt-chain-break` and
`checkpoint-head-mismatch` on the following window. A top-level
`prevCheckpointHash` outside the grammar was `checkpoint-total-mismatch`
on the chain walk. A top-level `chainHeadHash` outside the grammar was
`checkpoint-head-mismatch`. `verifyCheckpoint` returned true for a
signed body whose hash text was not in grammar.

A witness receipt whose statement body is not a checkpoint object is
not a verifying checkpoint. The body is ignored and the receipt stays
usable for the hash comparison, which is what 0.18.0 did. A list item
that is not an object, or whose `issuerPublicKeyPem` is missing or not
text, is omitted, and the rest of the list is still read. Under a usable witness pin, 0.18.0 failed the whole audit as
`presented-object-malformed` on that item. A tier-2 `inclusionProof`
of JSON null is `witness-inclusion-invalid`, the missing-member code.
0.18.0 failed the whole audit as `presented-object-malformed`.

A Trade Manifest `coseHex` that is missing, null, or a number is not `presented-object-malformed`. With no publisher pin the audit succeeds and the guarantee is conditional (`unauthenticated-manifest`). 0.18.0 failed the whole audit as `presented-object-malformed` for that shape under every publisher pin state.

`verifyReceipt` and `verifyDecisionToken` return false when the carried PEM is missing, null, or a number and an expected key is passed. 0.18.0 threw `TypeError` on that call. `verifyReceipt`, `verifyReceiptCose`, `verifyReceiptJson`, and `verifyReceiptUnderPin` return false when `claims` is missing or null. 0.18.0 threw `TypeError` reading `noManifest`.

What breaks: any consumer that assumed `attested` counted the pinless coverage
set, that parsed the receipts counts line without a `covering=` field, that
treated an unpinned witness body as a failing `checkpoint-withheld` /
`equivocation` verdict, that reconciled rows out of an extract refused by
name, that treated a carried-key anchor without `issuerTrust` as binding, that
expected silence from `inclusionReceipts: []`, that accepted a negative uint
claim or a second hex spelling of a receipt / manifest / token, that
matched the canonical error string `non-finite number`, that canonicalized
a string whose last code unit is a high surrogate, that verified a rail
extract under an Ed448 key, that rejected a bare base64 SPKI spelling equal
to the PEM, that reported `countersign-bad` and `countersign-missing` when
the pinned payee key still verified and the unsigned carried PEM was
rewritten, that treated `clockSkewMs: 0` as deferring a timestamp exactly
at `windowEndMs`, or that expected a rewritten manifest PEM under a correct publisher
pin to fail as `manifest-key-mismatch`, or that expected a JSON body
different from the manifest COSE payload to raise
`manifest-terms-mismatch` or `delivery-mismatch`, or that expected a
presented JSON body different from a payload that still verifies under
the publisher pin to fail as `manifest-key-mismatch`, or that expected a
valid anchor's own witness receipt to fail as `checkpoint-withheld`,
or that expected `verifyCheckpoint` to accept a hash claim outside
the 64-lowercase-hex grammar, or that expected a JSON body outside
the 64-lowercase-hex grammar to fail the audit when the COSE payload
is in grammar, or that expected a payload outside that grammar to pass
because the JSON body was rewritten into grammar, or that expected a
witness-list item that is not a receipt, or a tier-2 `inclusionProof`
of JSON null, to fail the whole audit as `presented-object-malformed`,
or that expected
`settled-without-ref` to be the only finding for an in-scope settled receipt
with a null rail ref that enters the extract comparison, with no issuer pin
when the receipt is not refused by name, or under a usable issuer pin it
verifies under, or that expected a missing, null, or numeric manifest `coseHex` with no publisher pin to fail the whole audit as `presented-object-malformed`, or that expected `verifyReceipt` or `verifyDecisionToken` to throw when the carried PEM is missing, null, or a number and an expected key is passed, or that expected `verifyReceipt` to throw when `claims` is missing or null,
or that expected a repeated ref with no record on the other side, including
amount `"0"`, to omit `receipt-without-settlement` or `settlement-without-receipt`.

The launchers `cedulon` and `cedulon-mcp` move to 1.6.0 and depend on
`^0.19.0`. `release.yml` publishes the nine `@cedulon/*` packages and does
not publish the launchers; 1.6.0 is a separate publish, and 1.5.0 stays on
the `0.18.x` range. A `^0.18.0` range does not accept 0.19.0, so 1.5.0 keeps
installing 0.18.0.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

## 0.18.0: an audit that reports instead of throwing, tagged report lines, and an RFC 9162 log

These changes came out of a line-by-line review of the audit and checkpoint
packages and of a public question about checkpoint order. They change what
`audit` returns for input it cannot read, what `formatAudit` prints, how a
checkpoint is read and ordered, and the tree the in-process transparency log
signs. Each paragraph below describes one change.

`audit` and `auditWindows` wrap the existing walk in a call-scoped safety net:
unexpected exceptions become a fixed `presented-object-malformed` report
(finding id `input`) instead of escaping to the caller. The net rethrows only
errors stamped by `audit-too-large` in that call (same message and `code` as
before). Broken caller trust configuration (for example `issuerTrust: {}`) no
longer throws; it returns the same fixed failed report. This is a behaviour
change. `auditWindows` applies the net at run level and shares the stamp set
with each window walk.

A presented `settlements` or `inclusionReceipts` that is neither absent
(`undefined` or `null`) nor a list now returns that same fixed failed report.
In 0.17.0 a falsy value of the wrong type (`0`, `""`, `false`) was read as
nothing presented when it was `inclusionReceipts`, or `settlements` beside an
extract; as `settlements` without an extract it threw a `TypeError`. A truthy
value of the wrong type produced `extract-settlement-mismatch`, an
`unauthenticated-witness` warning or a thrown `TypeError`, depending on where
the walk met it. This is a behaviour change. The documented bound is
still checked first, so a value that already threw `audit-too-large` still
throws it. Fields 0.22.0 read are still read that way. `erasureRecords`, `trustedNowMs`, and `erasurePolicy` are taken only from own enumerable properties of the copy that path makes. `auditWindows` applies the same check to its run-level
`inclusionReceipts`, including for a run with no window.

Issuer-chain ordering inside `audit` returns the same results for inputs that
are unchanged while read, and is much faster near the documented bounds.

`audit` now applies the existing settlement-row bound to every presented row
array on its own, including a caller-supplied `settlements` list beside an
extract and the rows of `nextExtract` / `previousExtract`; oversized arrays
that previously ran are refused as `audit-too-large` before comparison or
sorting work.

The formatter reads the report once and prints from a plain snapshot.

`formatAudit` text report lines are now tagged. Every line starts with a
fixed tag written by the package, then a TAB, then fields. External text never
opens a line: every slot has one expected runtime type. A string slot prints
only when `typeof value === "string"` (then `escapeReportText`, and scope
identity also escapes `=`, `[`, `)`, `,`); a number slot prints only when
`Number.isSafeInteger(value)` (counts and finding totals also require
`>= 0`); `ok` accepts only `=== true` or `=== false`. Absence of an optional
report field (`scope`, a warning's `needs`) is only `undefined` (missing
property or value `undefined`); any other value is present. A wrong-typed or
otherwise invalid present value prints the unforgeable marker `\u{0}` on the
marked line for that field (for `scope`, one line with every scope slot
marked; for `needs`, a `need` line whose evidence tag is marked unless
evidence is exactly one of `previousExtract`, `nextExtract`, or `receipts`)
and never `String(value)`, so a wrong-typed payload cannot forge another
field or silently drop a line. The verdict is a separate fixed-word `result`
line: `balanced findings=0` only when `ok === true`, findings is an empty
array, and no slot printed the marker; `fail findings=N` when `ok` is false
and every slot is well typed; `inconsistent ok=true findings=N` when `ok` is
true but findings are present; `inconsistent ok=invalid findings=invalid`
when `ok` is not boolean, findings is not an array, any slot printed the
marker, or an optional field was present but invalid. `formatAudit` does not
throw on a non-object or revoked Proxy report: it prints a single
`result\tinconsistent ok=invalid findings=invalid` line. Old to new:

```
audit: balanced
receipts=2
findings=0
guarantee=conditional
scope=acct/rail [1700000000000,1700003600000)
counts	receipts	...
warn	unauthenticated-extract	...
```

becomes:

```
summary	audit: balanced
result	balanced findings=0
guarantee	conditional
scope	accountId=acct	railId=rail	windowStartMs=1700000000000	windowEndMs=1700003600000
counts	receipts	...
warning	unauthenticated-extract	...
```

A failing report prints `summary\t...`, then `result\tfail findings=N`, then
`finding\t<code>\t<id>\t<detail>` for each finding. Scope values escape
`=`, `[`, `)`, and `,` after `escapeReportText` so a rail id cannot forge a
window token. TAB was already escaped by `escapeReportText` (`\u0009`).
Parsers that keyed on untagged first lines, `warn\t`, `scope=`, `guarantee=`,
or bare `receipts=` / `findings=0` lines must follow the tags instead.
`toFindingObject` and `audit()` are unchanged.

Checkpoint verification now consumes `coseHex` only as whole lowercase hex
(`strictHexBytes`): a trailing non-hex suffix, odd length, uppercase, or an
empty string no longer verifies, and `checkpointHash` throws `cose-hex` for
those inputs. Decoded checkpoint integers (`epoch`, `startMs`, `endMs`,
`receiptCount`) must be safe non-negative integers, so a well-signed payload
that carries a negative in any of those fields fails verification. The same
uint gate runs on encode and sign (`checkpointToCbor` / `signCheckpoint`),
which throw `checkpoint-uint` rather than emitting a negative or a non-safe
integer. `audit` and `auditWindows` do not throw when a presented checkpoint
or witness body has dirty `coseHex`: they leave the unreadable hash out. A
dirty presented checkpoint, when audited without an issuer pin, keeps the
existing hard finding (`checkpoint-total-mismatch`, signature failed); with
the matching `issuerTrust` pin it is `issuer-key-mismatch` instead. A dirty
witness body alone,
with a valid presented checkpoint, produces no signature finding; the
inclusion receipt's `statementHash` can still anchor the presented
checkpoint. Ledger export reports `hash: null` for a stored checkpoint whose
encoding is not strict hex.

`formatAudit` visibly escapes backslash, C0/C1 controls, DEL, U+00AD, U+034F,
U+061C, U+115F-U+1160, U+17B4-U+17B5, U+180B-U+180F, lone surrogates
(U+D800-U+DFFF), U+200B-U+200F, U+2028, U+2029, U+202A-U+202E, U+2060-U+206F,
U+3164, variation selectors U+FE00-U+FE0F, U+FEFF, U+FFA0, U+FFF0-U+FFFB,
U+1BCA0-U+1BCA3, U+1D173-U+1D17A, tag characters U+E0000-U+E007F, and
variation selectors U+E0100-U+E01EF in every untrusted field it prints;
non-BMP code points use `\u{...}`. Combining marks are not escaped.
`escapeReportText` is exported for callers that print the same fields beside
the report. Parsers of that text report must treat `\uXXXX`, `\u{...}`, and
`\\` in those fields as escapes rather than as the raw extract or finding
bytes.

`checkpoint-withheld` is raised only for a log entry that can be attributed to
the presented issuer. With or without an issuer pin, the unsigned checkpoint
body beside an inclusion receipt must hash to the statement that receipt
signed. 0.17.0 did not compare them, so a receipt for one statement that
carried the pinned issuer's body for another was reported as
`checkpoint-withheld` and failed the audit; that entry is now counted under
the `witness-entry-unattributable` warning and does not fail the audit by
itself. When an audit is run without an issuer pin, `checkpoint-withheld` is
raised for a log entry whose body verifies under a key that also signed a
presented checkpoint; other log entries that this chain does not present are
counted under `witness-entry-unattributable` instead of being treated as
withholding by the presented issuer.

A witness pin counts as configured only when at least one key in it can be
read as a public key. When `inclusionReceipts` is presented beside a
`witnessTrust` whose key list is empty or unreadable, 0.17.0 treated the
witness as configured. The audit now adds the `unauthenticated-witness`
warning and leaves the receipts out of the comparison, so the guarantee is
conditional.

`audit` layer 2 (candidate statement bytes plus an inclusion proof) accepts a
receipt only under a verifier-supplied pinned witness key (`witnessTrust`).
Earlier builds accepted a receipt that verified against the key it carried when
no pin was present. Callers that exercised layer 2 without `witnessTrust` now
see `witness-inclusion-invalid`; supply the log's key out of band.

`audit` walks the checkpoint hash chain in epoch order, as the verification
algorithm requires. A bundle whose `prevCheckpointHash` links follow
presentation order while epochs are shuffled (for example 3 then 1 then 2) is
now a `checkpoint-total-mismatch` chain break. The change runs the other way
too: a chain linked in epoch order and presented in another array order (for
example 2 then 1 then 3) was a chain break in 0.17.0 and is a clean audit in
0.18.0. The exported helper `findCheckpointChainBreak` is unchanged in this
respect: it walks the array in the order it is given, and `audit` sorts by
epoch before calling it.

New inclusion receipts from the in-process transparency log use the RFC 9162
Merkle Tree Hash (Section 2.1): leaf `HASH(0x00 || entry)`, interior node
`HASH(0x01 || left || right)`. Each new receipt signs a five-entry CBOR map:
`statementHash`, `index`, `treeHead`, `treeSize` (unsigned int), and
`alg` (`rfc9162-sha256`). Unsigned `alg` and `treeSize` on the receipt and
on the inclusion proof must equal those signed values. `leafHash` sits
beside the COSE and is not signed; when present it is recomputed from the
candidate and compared. A proof with `treeSize` greater than `2^32 - 1` is
refused. `applyInclusionProof` throws `inclusion-proof` for an RFC 9162
proof, because that helper is the legacy pad-even walk. Verifiers at 0.17.0
and earlier do not verify a five-entry receipt.

A three-entry signed payload is the -00 (legacy) map: `statementHash`,
`index`, and `treeHead`. That receipt must omit unsigned `alg` and
`treeSize`, and its proof must omit them too. Callers of `verifyInclusion`
see the same boolean contract; call `verifyInclusionDetailed` when you need
`{ ok, legacyTree }`. `legacyTree` is true when the signed payload is the
three-entry map, including when a later check on that receipt fails; it is
false when the payload is five-entry or cannot be read. Three-entry receipts still verify
under the older walk, in `verifyInclusion` and in tier 2 of `audit`; acceptance
there still requires the statement hash, the index, and the reproduced root to
match the payload the log signed. `audit` raises no separate finding when it
accepts one.

The older tree paired an odd last node with itself and did not separate leaves
from interior nodes, so the leaf lists `[a, b, c]` and `[a, b, c, c]` produced
the same root and could not be told apart from the root alone. The RFC 9162
tree removes that collision.

The signed inclusion payload is read strictly, for both forms. It is a map of
exactly three or exactly five entries, `statementHash` and `treeHead` are
64-character lowercase hex, and `index` is a safe non-negative integer. Under
0.17.0 a payload with an extra entry, a hash in another form or a negative
index could verify when the rest matched. It no longer verifies, and
`decodeInclusionPayload` throws `inclusion-payload` for it.

`@cedulon/checkpoint` adds exports: `verifyInclusionDetailed` with the type
`InclusionVerifyResult`, and the RFC 9162 helpers `RFC9162_EMPTY_ROOT`,
`rfc9162LeafHash`, `rfc9162NodeHash`, `rfc9162Root`, `rfc9162InclusionProof`
and `rfc9162VerifyInclusion`. `@cedulon/audit` adds `escapeReportText`.

The launchers `cedulon` and `cedulon-mcp` move to 1.5.0 and depend on
`^0.18.0`. A `^0.17.0` range does not accept 0.18.0, so 1.4.0 keeps
installing 0.17.0.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

## 0.17.0: a mainnet rail by its own name, the window that was asked for, and refusals that say what they refused

These changes came out of an independent run of 0.15.0 on Base mainnet USDC.
They change how `@cedulon/base-extract` names and bounds the extract it
builds, and what two refusals say. B moves a verdict and says which way.

A. `@cedulon/base-extract`: the rail id follows the USDC contract. 0.16.0
labelled every extract `base-sepolia-usdc`, including one built from Base
mainnet. The Base Sepolia USDC contract maps to `base-sepolia-usdc` and the
Base USDC contract (`BASE_USDC`, chain `BASE_CHAIN_ID` 8453) to `base-usdc`.
`fetchUsdcExtract` reads `eth_chainId` and refuses a known contract on the
other chain as `usdc-chain-mismatch`, and a non-numeric chain id as
`rpc-chain-id-shape`. A contract that is not in the map needs an explicit
`railId`; without one it is `unknown-usdc-contract`. An explicit `railId`
does not override a known contract. `RAIL_ID` keeps its Sepolia meaning.

What to do: an audit that pinned `base-sepolia-usdc` as the rail of a Base
mainnet extract, because 0.16.0 named it so, pins `base-usdc` instead.

B. `@cedulon/base-extract`: the window is the requested block range. 0.16.0
took `windowStartMs` and `windowEndMs` from the transfers it found, so a
range with one transfer gave a 1 ms window and a range with none gave 0..0.
The window now runs from the `fromBlock` timestamp to the `toBlock`
timestamp plus 1 ms, whether or not a transfer fired. `fetchUsdcExtract`
fetches both boundary blocks. `logsToExtract` throws
`missing-boundary-block <n>` when `blocks` has no timestamp for `fromBlock`
or `toBlock`, and both refuse a `fromBlock` after `toBlock` as
`inverted-block-range` before any query.

An audit of such an extract now covers the range the operator asked for. A
receipt inside that range but outside the span of the transfers found was
out of scope under 0.16.0 and is in scope now, where it has to be matched.

What to do: a direct caller of `logsToExtract` puts the `fromBlock` and
`toBlock` timestamps into `blocks`.

C. `@cedulon/audit`: `audit-too-large` says which bound it exceeded. The
message names the axis, the count and the bound, for example
`audit-too-large: settlements 5000 > 4096; split the window`, and the error
carries `code: "audit-too-large"`. The bounds are unchanged; a window over
one is refused, not truncated.

What to do: a caller that compared the message to `audit-too-large` by
equality compares `err.code` instead.

D. `@cedulon/audit`: with settlement rows and no rail extract, the
`unauthenticated-extract` warning says no rail extract was supplied and the
rows arrived unsigned. 0.16.0 said the rail extract was unsigned, although
none had been passed. The code and the verdict are unchanged, and so is the
wording for an extract presented without a pin.

What to do: a reader that matches the warning's detail text follows the new
wording; one that reads the code is unaffected.

E. The live demo prints `guarantee=` once. It covers Base mainnet as well as
Sepolia through `--usdc`.

F. The launchers `cedulon` and `cedulon-mcp` move to 1.4.0 and depend on
`^0.17.0`. A `^0.16.0` range does not accept 0.17.0, so 1.3.0 keeps
installing 0.16.0.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

## 0.16.0: the window's four edges, one receipt encoding, and consecutive windows as one run

This release moves verdicts both ways, and each item says which. Some
things 0.15.0 charged are now deferred, or pass with a warning, because
0.15.0 was accusing an honest party or failing an object whose unsigned
label had been rewritten. Some things 0.15.0 passed now fail, because 0.15.0
let one settlement or one receipt count twice.

A. `@cedulon/audit`: all four edges of the window defer (MUST-T10-17).
0.15.0 deferred an unmatched settlement row only at the opening edge and an
unmatched settled receipt only at the closing edge. A receipt the issuer
signed just after the window opened, whose settlement sits at the end of the
previous window, was `receipt-without-settlement`, and a row at the closing
edge whose receipt was signed in the next window was
`settlement-without-receipt`. Both are now `boundary-deferred`, a warning.
The allowance itself is unchanged: within `clockSkewMs` of an edge means
t < windowStartMs + clockSkewMs or t >= windowEndMs - clockSkewMs, and an
allowance of zero defers nothing.

What to do: nothing, to keep what passed. To turn the new warnings into
verdicts, present the adjacent window's extract (B) or audit the windows
together (H).

B. `audit()` takes `previousExtract`, the mirror of `nextExtract`: it
resolves or hardens a receipt deferred at the opening edge, under the same
account, rail and abutment checks. An adjacent extract now carries a
deferred receipt only through a row in its band facing this window, within
`clockSkewMs` of the shared edge, whose `ref`, `amount` and `currency` equal
the receipt's. 0.15.0 let any row of the following extract with the
receipt's `ref` carry it, wherever in that window the row sat and whatever
its amount, so
one settlement could cover a receipt on each side of the edge. Such a
receipt now hardens into `receipt-without-settlement`.

What to do: the adjacent extract has to settle a deferred receipt near the
shared edge, for its amount and currency.

C. `audit()` takes `anchorCheckpoint`, the issuer-signed checkpoint
immediately before the first presented one. With a valid anchor the
checkpoint chain starts from its hash and the receipt chain from its
`chainHeadHash`, so one window is audited without the stream's history; the
anchor's own window is not audited. Under an issuer pin, an anchor the pin
does not attest is `issuer-key-mismatch` on id `anchor`; one that does not
meet the first checkpoint (epoch, `endMs`, hash link) is `window-coverage`
on id `anchor`. Either anchors nothing. Without an anchor the chain is
walked from genesis, as before.

D. `audit()` compares a countersignature's `deliveredHash` only for a
receipt whose `manifestHash` names the presented manifest (MUST-T8-9).
0.15.0 compared every attributable countersignature with the presented
manifest, so a `noManifest` receipt, or one naming another manifest, could
be `delivery-mismatch` against terms it never named.

E. A Spend Receipt is COSE or it does not verify (MUST-T4-1). `verifyReceipt`,
`verifyReceiptUnderPin` and `verifyCounterSignature` refuse a receipt whose
`encoding` is not `cose`. `audit()` names it in the chain walk under
`receipt-chain-break`, as `receipt 0 refused: receipt-not-cose - outside the
core profile (MUST-T4-1), not a signature verdict`. It keeps the receipt out
of scope, so the receipt's row is reported uncovered, with or without an
issuer pin, and with no issuer key stated `counts.receipts.attested` no
longer counts it. `signReceiptJson` and `verifyReceiptJson` stay and are
deprecated. `verifyReceiptJson` accepts only the padded base64 spelling of
the signature: the JSON receipt's hash covers that text, and 0.15.0 accepted
an unpadded copy of one receipt under a second hash.

What to do: sign receipts in COSE, which is `signReceipt`'s default. A
receipt signed with `signReceipt(..., "json")` has to be issued in COSE to
count in an audit.

F. Under a usable issuer pin, a checkpoint the pin attests is no longer
verified again against the key it carries. 0.15.0 did that in the totals
comparison, the checkpoint chain walk, the redaction warning and the
equivocation pool. A checkpoint whose carried key had been swapped failed
the audit or lost its `checkpoint-totals-redacted` warning. Worse, it
dropped out of the equivocation comparison, so a second checkpoint for one
epoch went unreported. It is now `carried-key-mismatch`, a warning, and
stays attested, as the issuer root states. With no pin the carried key is
still the one checked. A stated pin that cannot be read attests nothing and
falls back to no carried key, as before.

G. The rail pin takes one key or a list (MUST-T4-12). `trust.publicKeyPem`
accepts a string or an array of strings, for the presented, previous and
following extracts alike, so a rail that rotated its key at a window edge
can be audited across it with its pin in place. An unreadable key in the
list is `trust-key-unreadable`, and the readable ones are still used.

H. New in `@cedulon/audit`; nothing is removed.

- `auditWindows` audits consecutive windows as one run. Each window sees
  its neighbours' extracts and is anchored on the last checkpoint the
  previous window's audit attested. A settlement row deferred at an inner
  edge resolves when the adjacent window carried a receipt for its `ref`,
  and is otherwise `settlement-without-receipt`. A row used twice across
  the run, in its own window and carried for a receipt next door, is
  `duplicate-ref`. Windows that do not tile the stated run are
  `extract-scope-mismatch` on id `windows`. Each window's report comes back
  as that window's audit made it, warnings included; what the run resolves
  or hardens is in the run's own `findings`, `resolved` and `guarantee`, and
  only deferrals at the run's two outer edges leave that guarantee
  conditional. A row in both bands of a window shorter than twice the
  allowance keeps its warning while one band faces outside the run. A
  receipt in both bands follows the single-window rule of step 5: either
  adjacent extract that is presented and does not name it hardens it.
- A `boundary-deferred` warning carries `needs`, naming the audit input
  that would resolve it: the previous or following extract, with the band
  its row must sit in, or a receipt that names the row's `ref`.
  `formatAudit` prints one `need` line per deferral after the warnings. The
  finding object stays at version 1, and the schema declares `needs` as an
  optional member.
- `checkPresentedForm(bundle)` reports, before an audit, each place a
  bundle departs from the presented form of the core draft: missing and
  unlisted members, hex and base64 spelling, encoding, claims against the
  COSE octets, and the decoder floor. It does not verify signatures.
- `presentedInRange(input, report, fromMs, toMs)` lists what was presented
  inside `[fromMs, toMs)`, with the codes the report gave each id.

- Signatures that grew, each by trailing parameters with defaults, so
  existing calls behave as before: in `@cedulon/checkpoint`,
  `findCheckpointChainBreak` takes the expected first `prevCheckpointHash`
  and then a verifier, and `findEquivocation` a verifier, and
  `checkpointHash` is now exported; in `@cedulon/audit`,
  `orderByIssuerChain` and `findReceiptChainBreak` take the expected first
  `prevReceiptHash`, `findCheckpointTotalMismatches` both expected first
  hashes and a verifier, and `findEquivocationFinding` a verifier. The
  `Finding` type gains the optional `needs`, and `RailTrustPin.publicKeyPem`
  widens to a string or an array of strings.

What to do: a reader of `formatAudit` output that rejects line kinds it
does not know has to accept `need`.

I. The launchers `cedulon` and `cedulon-mcp` move to 1.3.0 and depend on
`^0.16.0`. A `^0.15.0` range does not accept 0.16.0, so 1.2.0 keeps
installing 0.15.0.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

## 0.15.0: the server keeps what it holds, and a reserve goes back only where it was taken

This release refuses things 0.14.0 accepted, and changes one call in
`@cedulon/core`. Each change is on the side of refusing: where 0.15.0 says
no and 0.14.0 went ahead, 0.14.0 could lose a receipt, pay twice, or pay
someone the terms did not name.

A. `@cedulon/mcp-server` refuses a state file it cannot read. 0.14.0 took
every read error to mean "no state yet". A file whose read permission had
been removed, or that a scanner held open at startup, started the server
with no receipts and a newly generated key, and the first save renamed over
the file; measured on Windows, three receipts and the signing key were gone.
Only a file that is not there (`ENOENT`) is a fresh start now. Any other
read error is `cedulon-state-unreadable`, so a server started against such
a file stops instead of starting empty. A `reload()` that fails leaves the session as it was:
0.14.0 emptied the session before it read the file, and the next payment
saved one receipt over the history.

What to do: if the server stops with `cedulon-state-unreadable`, restore
read access to the file or wait for whatever holds it. Do not delete it;
it holds the receipts and the key.

B. The state lock is no longer taken from a holder that is still writing
it. The lock is an exclusive create followed by a write of the pid, and a
second server that arrived in between read an empty file, called the holder
gone, and took the lock: two writers, one receipt erased by the later
rename. An unreadable lock now counts as held for one minute after its last
write, and so does one stamped in the future by a clock that runs ahead;
after that it is taken over. The caller sees `state-locked:unknown` where
0.14.0 went ahead.

What to do: nothing. A refused payment can be tried again; a lock left by a
crash clears itself after a minute. A lock stamped far in the future stays
until the clock is a minute past its stamp, and can be deleted by hand.

C. External rails. A rail whose `submit` throws gave no answer, which
MUST-T12-4 calls indeterminate. (An error whose message is exactly
`cedulon-rail-crash` or `cedulon-injected-crash`, the names the suite uses
to stand for a dead process, is rethrown as before; a restart folds it.) 0.14.0 stopped the journal at `submitted`,
so `retryIndeterminate` and `resolveIndeterminate` answered
`not-indeterminate` until the server was restarted; the same session can
now retry or resolve it. The reason returned is still `state-io`, and the
reserve stays held. `resolveIndeterminate` releases on an extract with no
matching row only if the extract's window covers every submit since the
nonce's latest reserve, not only the last one; otherwise it answers
`window-not-covering` and the payment stays indeterminate. A matching row is
still proof of settlement, as before.

What to do: an absence extract has to cover the first submit of a payment
as well as any retry.

D. `@cedulon/core`: `PolicyEngine.release(nonce, amount, reservedAtMs)`
takes the time the reserve was made. This breaks TypeScript callers that
pass two arguments. The nonce is always freed. The window's counters change
only for a finite time inside the current window. 0.14.0 took every
released reserve off the current window, so a reserve given back after its
window had rolled gave the new window a payment more than `maxPayments`
allows. A JavaScript caller that still passes no time frees the nonce and
refunds no window.

What to do: pass the time `evaluate` ran for that reserve. The MCP server
passes the time of the nonce's latest `prepared` journal row. A reserve made
with a clock behind the window's start is judged old and stays on the
counters until the window rolls: that refuses, it does not overspend.

E. `@cedulon/x402-adapter` compares the payee a manifest names. A manifest
body may name a payee, compared as exact octets (MUST-T8-9), and `audit()`
already did. The payment path did not: with terms that named `payee-A`, a
payment to `payee-B` settled, and its receipt carried the hash of terms that
never named the party it paid. `gatedSettle` now refuses it as
`manifest-mismatch` before the policy engine is consulted. The unguarded
path (`unguardedSettle`) refuses a manifest whose payee, amount or currency
does not describe the payment; it still skips the policy gate and the
manifest's expiry. A manifest that names no payee is unchanged.

What to do: a request settled with a manifest that names a payee has to pay
that payee.

F. The launchers `cedulon` and `cedulon-mcp` move to 1.2.0 and depend on
`^0.15.0`. A `^0.14.0` range does not accept 0.15.0, so 1.1.0 keeps
installing 0.14.0 and the state-file loss in A.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

## 0.14.0: one encoding per value, and a verifier that closes what it used to let through

This release refuses things 0.13.1 accepted. Each change is in the
verifier's favour: an audit that passed on 0.13.1 can fail on 0.14.0, and
where it does, the input was one the profile never allowed.

A. `@cedulon/cose` reads one encoding per value. `receiptHash` is SHA-256
over the transport octets, and 0.13.1 accepted a second spelling of a
signed message: a longer head on the outer array, or `b8 00` for the empty
unprotected map, verified under the same signature with a different hash.
Anyone holding a receipt could mint that second identity without the key.
`decodeCbor` now re-encodes what it read and refuses the input unless the
bytes are the same (`cbor-non-deterministic`); it refuses text that is not
UTF-8 instead of replacing it (`cbor-invalid-text`) and a negative integer
below the safe range (`cbor-too-large`). Both new names are on
`NAMED_DECODE_REFUSALS`, so an audit reports them as decoder refusals, not
as signature failures. `encodeCbor` refuses a map with a repeated key and a
string with a lone surrogate; `hexToBytes` refuses characters that are not
hex digits (`hex-not-hex`).

What to do: nothing, if your bytes come from this encoder; every vector in
the repository and both Appendix A vectors were already in the one
encoding. If you produce Cedulon COSE with another CBOR encoder, it has to
emit deterministic CBOR (RFC 8949 §4.2.1); a second spelling is refused now.

B. `@cedulon/cose` checks the key. The header always says Ed25519 (-19),
while `crypto.sign` and `crypto.verify` follow the key, so an Ed448 key
signed and verified under -19. `signCoseSign1` and `pemSigner` refuse a key
that is not Ed25519 (`cose-key-type`) and `verifyCoseSign1` returns false
for one. A protected header that names a critical parameter (label 2) is
refused, as RFC 9052 requires for parameters the profile does not
understand. An empty expected content type is compared instead of skipped.

C. `@cedulon/audit` closes four places where its result did not match
Section 12:

- A following extract closes a deferred closing-edge receipt only if it is
  for the same account and rail, starts where the presented extract ends,
  and carries the ref on a row inside its own window. Anything else is
  `extract-scope-mismatch` (id `nextExtract`, or the row's ref) and is not
  used.
- Payee approval belongs to the receipt it was given for. 0.13.1 keyed it
  by nonce, so one countersignature covered a second settled receipt with
  the same nonce and the guarantee went unconditional (MUST-T4-14).
- Checkpoint totals compare by currency, so the same signed totals
  presented with their members in another order no longer fail.
- An amount outside the grammar is `malformed-amount` and the report still
  comes back. 0.13.1 threw out of `audit()` on `"1.5"`, and summed `"0x10"`
  as 16. One unreadable amount on a repeated ref no longer hides another
  currency's shortfall on that ref (MUST-T10-13).

`@cedulon/checkpoint` keeps a currency named `"__proto__"` as a member of
its totals instead of dropping it, and `totalsFromReceipts` refuses an
amount outside the grammar. A checkpoint built over receipts that
`signReceipt` produced is unaffected: `signReceipt` already enforces the
grammar.

D. The unscoped launchers work. `cedulon` and `cedulon-mcp` find the server
by resolving `@cedulon/mcp-server/package.json`, and the server's exports
map did not list that subpath, so `cedulon@1.0.0` and `cedulon-mcp@1.0.0`
stopped with "cannot resolve @cedulon/mcp-server" before the server started.
`@cedulon/mcp-server` 0.14.0 exports `./package.json`, and the launchers move
to 1.1.0, depending on `^0.14.0`. The scoped command the README documents
(`npx -y @cedulon/mcp-server`) was never affected.

Unchanged, and repeated here because the gate reads each version's own
section: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1). The 0.13.1 section below says the posted
draft did not name it; the posted core-04 does.

## 0.13.1: the registry entry points at the product site

Nothing to do. No source, no interface, no behaviour changed between 0.13.0 and
0.13.1 — the diff is version fields and this section.

The release exists because one line of metadata was wrong and could not be
corrected in place. `server.json` named the GitHub repository as the project
website, so the MCP registry — and the directories and assistants that read it —
never pointed anyone at cedulon.com. The fix landed in #3, but the registry
refuses to accept a version number it already holds, and 0.13.0 was already
published. A correction to a published entry therefore costs a version.

Worth knowing before the next one: whatever `server.json` carries at tag time is
what the registry keeps until the version after it.

Unchanged, and repeated here because the gate reads each version's own section
rather than inheriting the one before it: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail it;
and
`requestHash` is still the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted draft does not name.

## 0.13.0: the decision profile, nine packages, and a tag that stops on a package npm has never seen

A. The five money-shaped axes behind `audit()` now sit on
`ReconciliationProfile` (`packages/audit/src/profile.ts`). Today's spend
walk moved behind `SPEND_PROFILE`; texts and order did not move. The
profile also owns the three one-sided match sentences
(`recordWithoutRowDetail`, `rowWithoutRecordDetail`,
`rowAgainstRefusalDetail`), the counterparty axis
(`counterpartyUnbound`, null on a profile that has none), and the
population: `audit()` reads every presented document as the profile's
record and row types, never by the shape of the body, so a rail extract
carrying an extra `effects` member is still a rail extract. Report
sentences that both profiles can emit are built from
`ReconciliationProfile.words`; the spend list is today's English. The tree
now carries `tests/spend-golden.test.ts` (fifteen cases generated from
the pre-seam source); unproven until a change that should have shifted
a finding fails that file. `docs/DECISION_PROFILE.md` is the
decision-side note.

B. The tree now carries `DecisionRecordClaims` and `SignedDecisionRecord`
(`packages/core/src/decision-record.ts`, CWT `-70501`…`-70513` after D, content
type `application/cedulon-decision-record+cbor`) and
`@cedulon/effect-extract` (`EffectRow` / `EffectExtractClaims`).
`decisionRecordHash` hashes the COSE Sign1 bytes, the same input
`receiptHash` uses on the COSE path. `verifyDecisionRecord` re-applies
the signer's claim rules (hash grammar; allow requires `ref` and
`effectHash`; deny and defer carry no `effectHash`) on the decoded
payload, so a record signed below `signDecisionRecord` verifies false;
under a pinned decider key the chain walk names it. Under a pin the
signature is checked against the pin and the carried key is a surface,
as it is for a receipt: a swapped carried key is `carried-key-mismatch`
and the record stays attested. `timestampMs` is refused unless it is a
non-negative safe integer. `@cedulon/effect-extract` no longer exports
a media type name: the extract is a JSON body with a detached
signature, as the rail extract is, and has none. `buildCheckpointClaims` takes two
optional functions after the previous-checkpoint hash: `totalsFn`
(default `totalsFromReceipts`) and `headHashFn` (default `receiptHash`).
The tree now carries those objects; unproven until a foreign verifier
round-trips a record it did not mint.

C. `DECISION_PROFILE` binds allow to an effect row on `effectHash`, and
treats deny/defer as the aborted class. Four codes join the catalogue:
`decision-without-effect`, `effect-without-decision`,
`effect-against-refusal`, `effect-mismatch`; a fifth,
`effect-class-mismatch`, joins in D, and `FINDING_CODES` is 55; the
schema enum lists the same 55. `interop/mizan-ig` turns two proposed
JSONL files into that audit. The tree now carries twenty conformance
cases (two of them from D) and four offline fixtures; unproven until the live bridge log is
measured and only `fromBridgeLine` / `fromMetaLine` have to move.
`AuditInput.trust` on this profile is the effect-extract signer;
`issuerTrust` is the decider. `terms()` is empty: policy binding is not
exercised. The behaviour carried forward is unchanged: an audit still
reports `manifest-terms-mismatch` with the split 0.6.0 introduced, where
with a usable issuer pin the departure is a finding that fails the
audit, and without a pin the same departure is a warning that does not
by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted
`-03` named a hash for without naming the octets.

D. `effectClass` is now a signed Decision Record claim (`-70513`,
`tstr / null`). The thirteen labels are always present. An allow
without a non-empty class is `allow-requires-effect-class` at sign and
at verify. A refusal may name the class it refused or carry null.
`DECISION_PROFILE.bind` compares `effectHash` first; equal hash and a
different class is `effect-class-mismatch`. `FINDING_CODES` is 55; the
schema enum lists the same 55. Twenty conformance cases. A -00 record
with the twelve-label map is refused by this reader as
`decision-record-tstr-or-null` (measured: `decisionRecordFromCbor` on
a twelve-pair CBOR map; the missing `-70513` is `undefined`, not CBOR
null). `verifyDecisionRecord` on those bytes returns false. There is
no distribution of -00 records (companion + IG adapter only).

E. The release path carries nine public packages. `@cedulon/effect-extract`
entered the workspace with B and `@cedulon/audit` imports it at runtime;
`release.yml` now publishes and reads it back between `x402-adapter` and
`audit`, and a pre-flight step asks npm whether every package exists
before anything is sent, because a package that has never been published
cannot go out through trusted publishing. The first publish of
effect-extract was made by hand at `0.12.0` (4 September 2026, no
provenance, `gitHead` `9955382`) so that the step passes. Two guards that
let this through are repaired: the workflow's package loops are compared
with the public workspace by a test, and a 404 from npm fails the
post-release guard by name instead of being read as offline. Unproven
until the next tag runs the nine-package loop.

What breaks: nothing on the spend path; the golden test in
`tests/spend-golden.test.ts` compares byte for byte. Callers of
`buildCheckpointClaims` that already passed five arguments keep compiling;
the two new parameters are optional. A verifier that still accepts a
twelve-label Decision Record will not read this tree's records, and
this tree will not attest that verifier's -00 records.

## 0.12.0: the inclusion verifier binds to the bytes the caller holds

A. `release.yml` now logs in with `mcp-publisher login github-oidc` and publishes
the repo-root `server.json` after the npm readback and the post-release suite.
The tree now carries the step; it is unproven until the next tag runs it. A tag
that reached npm and then failed this step is still a completed npm release;
the later step does not roll it back.

B. After those steps a second job builds `cedulon-<tag>.mcpb`, refuses a
manifest whose version is not the tag, and attaches the file to the GitHub
release (creating the release if it is missing). The tree now carries the
step; it is unproven until the next tag runs it.

The workflow answers to tags only: the `workflow_dispatch` trigger is gone,
because a manual run had `github.ref` on a branch, skipped the tag guard and
still ran the npm publish steps; the `publish` job carries the tag condition
at job level as well. The release notes are the whole UPGRADING section for
the tag, produced by `scripts/release-notes.ts` and written on both the
create and the upload path; the bundle's manifest is read with `unzip` and
Node rather than Python. `tests/release-workflow.test.ts` holds that shape,
`tests/release-notes.test.ts` the notes.

C. The public inclusion verifier now binds the receipt to the candidate bytes
the caller holds. `verifyInclusionReceipt` is gone. The envelope check (signature
plus `{statementHash, index, treeHead}`) is `verifyInclusionEnvelope`. Coverage
is `verifyInclusion(receipt, candidateHex, witnessKey)`, which hashes the
candidate, requires a proof, and accepts only when the leaf, index, and
reproduced root match the signed envelope. Why: the same defect we wrote into
the CCF -04 Last Call (a receipt verified without `HASH(candidate)` equality
establishes inclusion, not coverage) was measured on this API on 3 September.

What breaks: `verifyInclusionReceipt` is gone; a call that verified an envelope
now reads `verifyInclusionEnvelope`, and a call that meant to check that a
receipt covers the bytes you hold now reads `verifyInclusion(receipt,
candidateHex, witnessKey)` and fails without a proof.

A review pass over the first cut found two more holes, both closed here. Hex
was read with `Buffer.from(hex, "hex")`, which stops at the first character it
cannot read and keeps what it decoded so far: a candidate of `aazz` hashed like
`aa`, a receipt whose `coseHex` carried a trailing suffix verified as the
receipt without it, and the in-memory log registered an empty statement. The
checkpoint package now reads hex in one place (`strictHexBytes`: lowercase,
even length, at least one byte, nothing else) and `register`, the envelope
check, `verifyInclusion` and the audit's layer-2 input all refuse anything
else; `register` throws `statement-hex`. And a proof was applied without
looking at its shape: an empty path at index 1 returned the leaf unchanged, so
a witness-signed envelope whose tree head was that leaf passed, and a `null`
path threw out of the public verifier. `validInclusionProof` now names the
shape (a non-negative safe-integer index, 32-byte lowercase siblings, and an
index that resolves to the root when the path ends); `verifyInclusion` answers
false to anything else without throwing, `applyInclusionProof` refuses it by
name, and the audit reports `witness-inclusion-invalid`. The path's depth is
not capped: a safe-integer index resolves under any path of 53 levels or
more, and the walk is one hash per level. A third reader found the shape
check was still read with `Array.prototype.every`, which skips holes, so a
sparse array with one filled slot passed and the walk met `undefined`; the
check walks by index now, and the two remaining loose readers in the package
(`decodeInclusionPayload`, and the leaf and sibling hashes under
`applyInclusionProof`) refuse anything that is not lowercase hex of the right
length by name.

The behaviour carried forward is unchanged: an audit still reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail
it; and `requestHash` is still the SHA-256 of the six-field canonical
document in lowercase hex, the digest the posted `-03` named a hash for
without naming the octets.

## 0.11.0: the report counts what it classed

This one adds a member and prints two lines. It refuses nothing that used to
pass, and it changes the findings on one input only, a receipt object
presented twice in one array (under "What breaks").

`AuditReport` gains `counts`: how many receipts were submitted, attested, in
scope, aborted and settled, and of the settled ones how many were matched,
deferred, carried into the next window, unmatched, repeated or left
unreconciled; and on the settlement side the rows and the same classes less
`carried`. The reconciliation computed every one of these on its way to the
findings; what changes is that the report now publishes them. Every settled
receipt and every row lands in exactly one class, so the totals add up on
both sides, `matched` is the same number on each, and a reader can check the
population against the findings rather than take the summary's word for it.

Why. Round 5 of `docs/EXTERNAL_REVIEW.md` ran the accounting rules of a
neighbouring draft over this reconciler and two did not pass, for one reason:
two rows leave a window's accounting correctly and without a finding, and the
report gave a reader no way to tell such a window from one that held no such
row. A settled receipt inside the closing clock-skew boundary whose ref the
following window carries belongs to that window's report; it was dropped here
with no finding and no warning, and `audit: balanced` read the same whether
the row existed or not. It is now `carried`. An `aborted` receipt is right to
have no row on the extract and no finding; it was absent from the report
altogether, and a window holding one refused spend read the same as a window
holding none. It is now `aborted`. Neither is a new check. The behaviour that
excluded the rows was right and is unchanged; the exclusion is now reported.

The member is on every surface the report reaches. The finding object carries
`counts` (`docs/finding-object.schema.json` names the shape as an optional
envelope member; `docs/FINDING_OBJECT.md` counts that among the changes that
are not a version bump, and the object version stays 1). Optional in the
portable object because the posted draft asks no implementation for class
counts and another producer may not compute them; this implementation always
emits it, and that is a promise of this package, not of the schema. `formatAudit` prints
two `counts` lines, one per side, after the guarantee and scope lines and
before the warnings, so the documented `npm run audit` output in
`docs/RUN_AS_VERIFIER.md` and `docs/INTEROP_RUN.md` grew those two lines. The
`receipts` total in the finding object and the `receipts=` line of the printed
report are now `counts.receipts.submitted`, the number the audit measured; the
second parameter of `toFindingObject` and `formatAudit` is still accepted so
existing calls compile, and is not read. The `cedulon_audit` result on the MCP server carries
`counts` beside `scope`, and `cedulon_export_ledger` carries the counts of the
in-process audit it exports, because an export is a structure returned for
that audit and the counts are never absent the way a scope can be.

When the pinned rail key refuses the presented extract the comparison does
not run (`settlement-comparison-skipped`, 0.9.0). The counts say so in their
own terms: every attested settled receipt and every row is `unreconciled`, no
other class is claimed, and the identities still hold. Painting zeros into
`matched` and `unmatched` there would have read as a comparison that found
nothing. The refused document does not get to sieve that population either:
its declared window is no more evidence than its rows, so on that path
`inScope` is every attested receipt, as it is when no extract was presented.
The scope line still names what the presented document declared, refused or
not, and the finding beside it says it was refused.

A review pass over the first cut of this release found two defects the
identities could not see. A refused extract still sieved the receipts with
the window it declared, so a forged document declaring a far-off window
emptied the population and every count came back zero with the identities
intact. And the issuer-chain walk tracked receipts by object identity, so one
receipt object presented twice counted as one attested receipt while every
other check counted two. Both are fixed in this tree; the tests that watched
them fail are numbers 9 and 10 in `tests/audit-counts.test.ts`.

What breaks: nothing at the boundary. A consumer of the finding object that
validates against the version-1 schema from an older tree will see an
unknown envelope member; the schema in this tree names it. A type that
constructs `AuditReport` or `FindingObject` literals now needs `counts`. A
caller that passed something other than the submitted count as the receipt
total gets the measured number instead; every caller in this tree outside the
test that exercises the change passed the submitted count, and the documented
output did not move. One input reads differently: a receipt object presented
twice in one array was folded into a single occurrence by the issuer-chain
walk, which tracked receipts by object identity, while every other check
already counted two. The walk now tracks positions, so the findings name the
duplicate (`duplicate-ref`, the checkpoint totals and head) where they used to
be silent, and `attested` counts both occurrences.

Where this stands against the posted draft. No requirement in `-08` asks for
class counts; `MUST-T10-19` asks the report to name its population, and this
member says what became of every row in it. The two Round 5 findings are
closed by it, and `conformance/counted-splits.ts` registers no split, because
the posted text lacks a rule the code has, not the other way round; the next
revision can state one if the neighbouring draft's vocabulary settles.

The behaviour carried into this release is unchanged and still current. An
audit still reports `manifest-terms-mismatch` with the split 0.6.0 introduced:
with a usable issuer pin the walk is the attested set and the departure is a
finding that fails the audit; without a pin the same departure is a warning
that does not by itself fail it. And `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted `-03`
named a hash for without naming the octets.

## 0.10.0: an audit over a presented extract says what it covered

This one adds an input and a member, and it refuses one shape that used to
pass: an extract whose window does not end after it starts. It changes no
finding.

`cedulon_audit` on the MCP server now takes `extract`: a signed rail extract
the caller was presented with, in the shape `signRailExtract` produces
(`{ body: { accountId, railId, windowStartMs, windowEndMs, settlements,
clockSkewMs? }, signature, publicKeyPem }`). Present, that document is the
settlement side of the audit and this server's in-process ledger is not
consulted: the rail operator's signed statement has standing the server's own
simulation of a rail does not, and the two cannot both be the population.
The receipt side is still this server's own receipt chain and checkpoints, so
an extract for an account or rail this server did not settle on reports this
server's receipts as unmatched; that is the correct reading of that pairing,
and the tool description says so. Rows added through `extraSettlements`
beside an `extract` are refused as `extra-settlements-with-extract` rather
than reconciled with a warning, on the reasoning `MUST-T10-20` gives from the
other side: a row added beside the signed document is a charge no rail key
stands behind. An empty list adds no row and is accepted. A malformed
`extract` is refused as `extract: ...` before anything is reconciled: the gate
applies the rule the library itself applies before it signs or verifies an
extract (`railExtractShapeRefusal`: safe-integer window and timestamps, the
amount grammar on every row, a non-negative clock skew, and from this release
a window that ends after it starts), and on top of it refuses an empty
account or rail, an empty signature, and a public key that is not a PEM. A
missing member is not coerced into an empty string, an empty one is not
accepted, and `null` is a presented value that is refused rather than read as
"no extract", because an audit would otherwise name an account nobody
declared or answer a question the caller did not ask. A review pass over the
first cut of this release found that a negative clock skew, an empty
signature and an inverted window walked through a type-only gate and came
back as a balanced audit, the inverted window under an unconditional
guarantee; the gate now names what is wrong with the document instead.

What breaks: `railExtractShapeRefusal` gains one clause,
`malformed-extract-window`, for a body whose `windowEndMs` is not greater
than its `windowStartMs`. `signRailExtract` refuses to sign such a body and
`verifyRailExtract` refuses it before the signature, so an integration that
produced one will see a named refusal where it used to see a signature. The
window is half-open and nothing honest produces an empty or inverted one; the
posted draft states the rule from `-08`.

The result gains `scope`: the account, rail and window the audit was computed
over, present exactly when it ran over a presented extract and absent when it
ran over the server's own ledger, which declares no population. That is the
member `AuditReport` and the finding object have carried since 0.8.0, on one
more surface. `cedulon_export_ledger` is unchanged: its audit is always over
the in-process ledger, so it has no declared scope to name, and a member that
is always absent would say nothing.

Where this stands against the posted draft. `-07` states `MUST-T10-19` for the
printed report and the finding object, and says in its own change note that
the MCP result and the ledger export return the finding list and the guarantee
without a scope field, and that a revision widening the requirement to every
returned structure will ship with the package that carries it. This is that
package: the MCP result now carries the member, and the next revision widens
the requirement to name it. No rule in `-07` is unmet by this release and none
is stated by it that the companion lacks, so `conformance/counted-splits.ts`
registers no split for it; what runs ahead of the posted text is a
description, not a requirement.

The behaviour carried into this release is unchanged and still current. An
audit still reports `manifest-terms-mismatch` with the split 0.6.0 introduced:
with a usable issuer pin the walk is the attested set and the departure is a
finding that fails the audit; without a pin the same departure is a warning
that does not by itself fail it. And `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted `-03`
named a hash for without naming the octets.

## 0.9.0: a refused extract stops being evidence

This one changes what a report says about an extract the verifier has already
refused, and a caller reading individual findings will see the difference.

Since 0.5.0 a verifier that pins a rail key and is handed an extract signed by
some other key gets `extract-key-mismatch` and a failed audit. Until this
release the audit then went on to reconcile that document's rows anyway, so the
same report could name `settlement-mismatch` against an honest receipt, or
report money as unaccounted for, out of a body it had just rejected. An
attacker who can present an extract signs their own and chooses the amounts the
accusation is written from. The audit still failed either way; what they could
choose was who it appeared to accuse.

`MUST-T10-20` closes it. Where a stated rail pin refuses the extract, no
settlement finding is read out of that document: not a mismatch, not an
unaccounted settlement, and not a receipt left unmatched by rows the refused
document omits. This is `MUST-T8-9`'s rule for a refused Trade Manifest applied
on the money axis, for the reason that requirement already gives: a charge that
no key stands behind is one a forged document can invent against an honest
payer.

Saying nothing would have been the other failure, and this release does not
make it. A reader cannot tell a comparison that found nothing from one that
never ran, so the report carries a new warning, `settlement-comparison-skipped`,
naming what did not happen. It makes the guarantee conditional, which
`extract-key-mismatch` already did. A pinned key the verifier cannot decode is
`trust-key-unreadable`, is the verifier's own configuration fault rather than a
refusal of the document, and does not reach this rule.

What breaks: an integration that read `settlement-mismatch` from a report
whose extract failed its pin will stop seeing it. That finding was never
attributable and should not have been acted on, but code that counted findings
will count fewer. `FINDING_CODES` gains one member, so a consumer that
enumerates it exhaustively should take the new list.

The behaviour carried into this release is unchanged and still current. An
audit still reports `manifest-terms-mismatch` with the split 0.6.0 introduced:
with a usable issuer pin the walk is the attested set and the departure is a
finding that fails the audit; without a pin the same departure is a warning
that does not by itself fail it. And `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted `-03`
named a hash for without naming the octets.

The two splits that stood against posted `-06` are closed: `-07`, posted on
2 September 2026, states this rule and the scope rules 0.8.0 added
(`MUST-T10-18`, `MUST-T10-19`, `MUST-T10-20`), so
`conformance/counted-splits.ts` carries no living split and the published
0.9.0 packages and the posted draft agree on all three.

## 0.8.0: an audit says which settlement path it covered

This one does not refuse anything new. It stops a result from being read as
wider than it was measured.

An extract covers one account on one rail over one window. Since 0.5.0 a
verifier that stated no period got `unstated-audit-window` and a conditional
guarantee, because otherwise the extract is free to define the period it
reports on. The account and the rail are the same kind of axis and never got
the same treatment. A verifier that pinned a rail key and named neither now
gets `unstated-audit-scope`, also a warning, and the guarantee is conditional
for the same reason. If you pin a key, name the account and the rail as well;
`RailTrustPin` already carried both fields and they were only ever compared
when you supplied them.

`AuditReport` gained `scope` and so did the finding object: the account, rail
and window the extract declared, present whenever an extract was, absent when
none was presented. `formatAudit` prints it as a `scope=` line beside
`guarantee=`. The JSON schema in `docs/finding-object.schema.json` allows the
new member; a consumer that rejected unknown members against the old schema
should take the new one. Nothing that was in the object moved or changed
meaning.

What this is for: an account able to settle on a second rail has a settlement
path no presented extract covers. A spend that left that way is not an
unmatched row, it is outside the declared population, which is the bypass T10
is named after. A balanced audit under an unconditional guarantee has always
been a statement about one account on one rail over one window, and until this
release the report did not say so. Enumerating an account's rails is still the
deployment's statement; no extract can be asked to prove that enumeration is
complete.

The behaviour carried into this release is unchanged and still current. An
audit still reports `manifest-terms-mismatch` with the split 0.6.0 introduced:
with a usable issuer pin the walk is the attested set and the departure is a
finding that fails the audit; without a pin the same departure is a warning
that does not by itself fail it. And `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted `-03`
named a hash for without naming the octets.

The posted `-06` states neither requirement, so this release runs ahead of the
draft. It opened the living split `V-T10-18-unstated-audit-scope`, registered
in `conformance/counted-splits.ts` for `MUST-T10-18` and `MUST-T10-19`: the
companion warned and named its scope where the posted draft was silent. The
difference closed on 2 September 2026, when `-07` was posted stating both. For
what that file carries now, read the current release's section rather than this one.

## 0.7.0: the amount grammar at every boundary, and refusals that answer

This one breaks, and it breaks two things that used to be accepted.

A boundary now checks the amount as text before anything parses it. `spend` on
the MCP server and the tool guard both took the caller's string, ran it through
`BigInt()`, and printed the result back: `"01"` entered as `1n` and left as
`"1"`. The octets `MUST-T8-2` compares were gone before the gate ever saw them,
and one number had two spellings. Both boundaries now answer
`malformed-amount` for a spelling the grammar forbids - `"01"`, `" 1"`,
`"0x10"`, `"1n"`, `""` - and `signManifest` refuses the same set, which
`signReceipt` has refused since -00. A manifest that stated `"01"` stated terms
no honest spend could match: the receipt carries `"1"` and the gate calls it a
mismatch. Callers that were sending non-canonical spellings and relying on the
reinterpretation will now be refused; send the canonical decimal string.

Verification answers instead of throwing. `verifyCoseSign1`,
`verifyReceipt`, `verifyCheckpoint`, `verifyManifest`,
`verifyCounterSignature`, `verifyInclusionReceipt` and `verifyDecisionToken`
return `false` for bytes they cannot read - a decoder bound, a duplicate key,
anything malformed - and never throw. The name of that refusal is a separate
question, asked of the bytes: `coseDecodeRefusal` and `coseDecodeRefusalHex`
return `cbor-too-large`, `cbor-too-deep`, `cbor-duplicate-key`, or `null` when
the bytes decode and the verdict really was the signature. An interim shape had
verification rethrow those names so a caller could report them; that put every
caller one forgotten `try` away from an uncaught exception, and a 65KB
checkpoint took a whole `audit()` down. Fail-closed is the default now, and
naming the reason is opt-in. If you wrapped a Cedulon verifier in a `try/catch`
for named refusals, the catch is dead - read the name from the bytes instead.

The behaviour those refusals report is unchanged and still current. An audit
still reports `manifest-terms-mismatch` with the split 0.6.0 introduced: with a
usable issuer pin the walk is the attested set and the departure is a finding
that fails the audit; without a pin the same departure is a warning and does not
by itself fail it, because a charge no key stands behind is one a forged receipt
can invent. `requestHash` is still the SHA-256 of the six-field canonical
document, lowercase hex; `-04` states the digest and the exact JSON shape that
`-03` left to the reader.

Both divergences from the posted draft are closed, and they closed by the
draft moving rather than by the code being talked into agreeing. `-04` is
posted. MUST-T8-9 now states the two-branch form this tree implements: with a
usable issuer pin an unpinned departure fails the audit, without one it is
reported and does not, because a charge no key stands behind is one a forged
receipt can invent against an honest payer. MUST-T3-4 now names SHA-256, the
RFC 8785 encoding, and the request document member by member, which is what
this tree binds. A reader implementing the posted draft literally now matches
a 0.7.0 token.

The conformance runner records that: the two `-03` / `-04` divergences are
ordinary vectors now, checked against the draft instead of recorded as
departing from it. The request-hash vector carries the expected digest, which
the draft's silence used to forbid: writing one while `-03` named no digest
would have recorded this implementation's answer as though it were the
specification's.

The split that stood against posted `-05` is closed: `-06` states the rule
(`MUST-T4-20`), so a rail extract whose JSON text repeats a member name is
refused as `json-duplicate-key` by the draft as well as by this tree, and
`conformance/counted-splits.ts` carries no living split. The refusal is
still ahead of the published packages rather than in them: `@cedulon/*@0.7.0`
on npm parses extract text with `JSON.parse`, which keeps the last value and
drops the evidence of the other. The next published version carries the
refusal.

**What to change:** send canonical decimal amounts. Delete a `try/catch`
written for a rethrown decoder refusal, and read the name from the bytes with
`coseDecodeRefusalHex` where you want to report it. A `false` from a verifier
means unverified, whatever the reason - it is fail-closed on its own.

## 0.6.0: named refuse codes, input bounds, and a narrower terms charge

This one breaks. Inputs that used to throw `RangeError` (a truncated CBOR length
header, nesting past the stack) now throw named `cbor-eof`,
`cbor-too-deep`, `cbor-too-large`, `cbor-unsupported`, or
`cbor-duplicate-key`. An audit whose receipt, settlement, checkpoint,
or inclusion list exceeds the bound in `docs/LIMITS.md` is refused with
`audit-too-large`. A third-party decoder that does not apply the same
bounds is answering a different question.

It also narrows `manifest-terms-mismatch`. 0.5.0 reported that finding
and set `ok: false` whenever a presented receipt named the manifest and
departed from its terms, pinned or not. This tree does not. With a
usable issuer pin the walk is the attested set and the charge is a
finding: a receipt that does not verify under the pinned key cannot
invent a terms violation. Without a pin the same departure is reported
as a warning (`severity: "warn"`) and does not by itself fail the
audit. `manifest-covers-no-receipt` is unchanged — it is still a
warning over the presented list, because asking whether a hash was
named is not the same as charging a party with breaking the terms they
signed.

The published draft `-03` (MUST-T8-9) says an unpinned departure is
reported as `manifest-terms-mismatch` and fails the audit. This tree
does not fail the audit on that path. The difference will be closed in
`-04`, with the reason. A reader who implements `-03` and runs 0.6.0
should take the split from this section, not discover it in production.

The published draft `-03` (MUST-T3-4 / MUST-T6-1) says a Decision
Token is bound to a hash of the six request fields, and does not name
the octets or the digest. This tree binds SHA-256 of the six-field
canonical JSON document (lowercase hex), the same digest and encoding
`policyHash` already uses. A reader who implements `-03` as the
canonical JSON without a digest, or as SHA-256 of some other encoding,
will not match a 0.6.0 token. The difference will be closed in `-04`,
with the reason.

**What to change:** catch the named codes instead of `RangeError`. Do
not treat a missing catch as "the input was accepted". If you treated
`ok: false` as the signal that a receipt broke its terms, stop: that
signal is now only a terms finding, and a terms finding is raised only
when a usable pin attests the receipt. A warning on the same code is
not a fail. The eight packages are published on npm at `0.6.0`.

## 0.5.0: a bound receipt that breaks its terms fails the audit

This one breaks. `audit()` used to report `guarantee=unconditional` over a
receipt whose `manifestHash` matched a presented Trade Manifest while
the receipt amount, currency, or settlement time departed from those
terms (`amount=99` against a manifest of `1`). `MUST-T8-2` and
`MUST-T3-3` already refused that spend at the gate; the verifier had
no counterpart, so a settled record that the gate would have denied
still looked clean. It now reports `manifest-terms-mismatch` and
`ok: false`. `MUST-T4-17` (a presented manifest that no receipt
names) is in the same release.

**What to change:** if you treat `ok: true` and `guarantee=unconditional`
as "the window was spent under these terms", read the new finding. A
receipt that does not name the manifest is not judged against it. A
no-manifest audit is unchanged.

## 0.4.0: the payment path refuses an unattributable manifest

This one breaks. `gatedSettle` used to accept a presented Trade Manifest with no
`manifestTrust`, verify it against the key the manifest itself carried, settle, and write
that manifest's hash into the receipt. A payer could be handed terms signed by anyone and
the receipt would record them as if the named party had agreed. It now answers `402` with
`manifest-unauthenticated` when a manifest is presented and no key is supplied for it.

**What to change:** if you pass `manifest` to `gatedSettle`, pass `manifestTrust` with it -
the key you hold out of band for the party you believe you are dealing with. If you have no
such key, do not present the manifest; a request with no manifest is unaffected and
`unguardedSettle` is unchanged, being the demonstration hole it has always been.

The audit path was given the same root one release earlier and reports the doubt rather
than refusing, which is the right split: an audit describes what it found, a payment
decides whether money moves. Reporting doubt after settling is not a report, it is a
regret.

## The manifest root in the audit path: not a breaking change

The manifest root is **not** a breaking change in `audit()`. `audit()` grew two optional
fields, `manifest` and `manifestTrust`. Callers that present no Trade Manifest
see the same report they saw on 0.3.1. A no-manifest deployment is still
silent. What 0.3.1 did in silence, and what this names, is the other case: a
manifest is presented and the verifier has no pin, or a pin it cannot read, or
a pin the manifest does not answer to.

- Presented, no pin: warning `unauthenticated-manifest`, guarantee
  `conditional`. The audit does not fail.
- Presented, pin unreadable: finding `trust-key-unreadable` on `id:
  "manifest"`. The audit fails.
- Presented, pin does not match: finding `manifest-key-mismatch`. The audit
  fails.

`verifyManifest` still takes an optional pin, the same way `verifyReceipt`
does. `true` without a pin means internally consistent, not authentic.
`verifyRailExtract` now takes the same optional pin (`MUST-T10-8` at the
function, not only later in `audit()`). Omitting it keeps the old self-check.

`cedulon_audit` accepts `manifest` and `manifestTrust` beside the other
roots it already took.

## 0.3.1: no new breakage, four repairs

Nothing in this section changes in 0.3.1. It repairs defects that only appear
away from the platform 0.3.0 was written on, three of them reported by an
independent runner who cloned the tagged commit and ran the suite on Linux, and
a fourth found while repairing those.

- A directory that cannot be written refuses the lock before it refuses the
  record. Only `EEXIST` was recognised there, so the refusal arrived as an
  uncaught exception instead of `{ ok: false, reason: "state-io" }`. If you
  wrapped `spend()` in a try/catch to survive that, the throw it caught is gone
  and the refusal now comes back as a value. **Keep the catch.** `spend()` still
  throws `cedulon-state-symlink` when the state path, or any directory above it,
  has been replaced by a link. That one is deliberate: it is a refusal to write
  to a destination the caller did not choose, and it must not be mistaken for a
  payment that merely failed.
- The state path is checked for symbolic links **before** the fingerprint is
  read, not after. A replaced path used to produce a fingerprint mismatch and be
  reported as `state-conflict`, which reads as another writer rather than as a
  hijacked destination. It now raises `cedulon-state-symlink`, as documented.
- The test covering that guarantee called `require` in a package declared as
  ESM, so it never reached its assertion. The guarantee was untested on every
  platform, not weakly tested on one.
- `npm pack --json` returns an array in npm 10.9 and an object in earlier
  versions; the packaging check accepts both.

## Why the audit answers differently

Every signed object used to be verified against the key it carried. A receipt
verifies against the key inside the receipt; a checkpoint against the key inside
the checkpoint. That is a question which answers itself, and it meant an attacker
who never touched the issuer key could mint their own, sign a receipt for a
settlement they were never authorised to make, and the audit reported nothing at
all.

`audit()` now takes the roots the verifier holds out of band:

```ts
audit({
  receipts,
  checkpoints,
  extract,
  trust:       { publicKeyPem: railKey },              // as before
  issuerTrust: { publicKeyPem: issuerKey },            // new
  witnessTrust:{ publicKeyPem: logKey },               // new, with inclusionReceipts
  payeeTrust:  { "payee-1": payeeKey },                // new, with countersignatures
});
```

`issuerTrust` and `witnessTrust` also accept a list of keys, so a rotation does
not turn honest receipts into a wall of findings.

**When layer 2 is not exercised, an audit with no roots is not an error, but it
is not unconditional either.** It reports `unauthenticated-issuer`,
`unauthenticated-witness` and `unauthenticated-countersigner` as warnings and the
guarantee stays `conditional`. Layer-2 input requires a pinned witness key
(`witnessTrust`); without a readable one the pair is `witness-inclusion-invalid`.
Code that asserted `guarantee === "unconditional"` without passing the roots
will now fail, and that is the point of the release.

New finding codes: `issuer-key-mismatch`, `countersign-key-mismatch`,
`countersign-missing`, `witness-entry-unattributable`, and the three
`unauthenticated-*` warnings above. Consumers already have to carry unknown codes
without treating the report as healthier - see `docs/FINDING_OBJECT.md`.

## Why a short nonce is now refused

`padNonce` widened a short nonce to the minimum length, so `"a"` and `"a0"`
became one receipt nonce while the policy engine still counted them as two
requests. The specification asks for at least 128 bits of randomness in that
field; padding satisfied the length and none of the requirement. `padNonce` is
gone, and a nonce shorter than 16 bytes is refused with `nonce-too-short` on
every path that mints a receipt.

If you were relying on the padding, generate the nonce properly instead:

```ts
import { randomBytes } from "node:crypto";
const nonce = randomBytes(16).toString("hex");
```

## Why a payment can now be refused for a reason that is not policy

`cedulon_spend` used to settle, append the receipt, and then save. A save that
failed left the rail ledger holding a settlement whose receipt existed only in
memory - restart the server and that is a settlement with no receipt, which is
the one condition this project exists to make impossible.

Settling and saving are one operation now, and the whole of it is undone if the
record cannot be written. New deny reasons:

| reason | meaning | what to do |
|---|---|---|
| `state-io` | the state file could not be written | check disk, permissions, the directory mode |
| `state-conflict` | another writer changed the file | call `reload()`, or restart; two servers must not share a state path |
| `state-locked:<pid>` | that process holds the write lock | it is named so you can act on it |
| `amount-not-positive` | zero or negative amount | it used to reopen an exhausted budget |
| `nonce-too-short` | fewer than 16 bytes of nonce | see above |

`reload()` is new: it takes the state file as it now stands and returns the
nonces this session was holding that the file does not have, so a recovery cannot
lose a receipt quietly.

## Other behaviour worth knowing

- `mcp-guard` no longer assumes your paying tool is called `spend` or `pay`.
  Pass `spendTools` with your own names; the old pair is the default, and a
  default is not coverage.
- `cedulon_verify_receipt` takes `expectIssuerKeyPem` / `expectPayeeKeyPem` and
  reports `issuerCheckedAgainstSuppliedKey` / `payeeCheckedAgainstSuppliedKey`,
  so a caller cannot mistake the weaker answer for the stronger one.
- `cedulon_audit` takes the same four roots as `audit()`.
- `cedulon_status` reports `stateProtection`, read off the file rather than
  guessed from the platform: `owner-only`, `unprotected-on-this-platform`,
  `encrypted-at-rest`, `absent`, or `in-memory`.
- On Windows the issuer private key is wrapped with DPAPI (`CurrentUser`)
  before it is written. The rest of the state file stays clear. The optional
  entropy is the UTF-8 bytes of `cedulon-state-v1` (not a secret; it only
  keeps this app's blobs apart from other CurrentUser data). A file that
  already holds a blob is never rewritten as a PEM. A blob that cannot be
  unprotected refuses to open (`cedulon-state-key-unreadable`) and does not
  mint a replacement key. POSIX still writes the PEM.
- The state path is refused if anything on it is a symlink.

## What is still open, on purpose

- On Windows the issuer private key is a CurrentUser DPAPI blob
  (`encrypted-at-rest` when that wrap is measured). Cases 40, 60, 68 and 75
  now assert the blob and the report rather than skipping. POSIX file and
  directory modes are still not the access control there; the mode-bit half of
  those cases stays on Linux. Cases 42, 70, 76 and 83 skip when the host
  cannot create a symbolic link (Windows without Developer Mode returns
  `EPERM`). Cases 80 and 81, the undo after a failed write, do run on
  Windows: a read-only state file makes the atomic rename fail the same way a
  POSIX directory mode 0500 does. macOS Keychain wrapping is not built.
- `demo:unguarded` still allows 100 payments with no gate. That is the hole the
  rest of the demos exist to show closed.
- SMB and UNC shares, and a second Windows user account reading the state file,
  have not been measured.
