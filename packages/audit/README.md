# `@cedulon/audit`

Compare a rail extract to the receipt chain and checkpoints. A settlement
without a receipt is a finding.

```ts
import { audit } from "@cedulon/audit";

const report = audit({ receipts, checkpoints, settlements });
// report.summary is "audit: balanced" or lists findings
```

An unmatched receipt or row within the clock-skew allowance of a window
edge, which no presented adjacent extract resolves or hardens, is
reported as `boundary-deferred` rather than charged, and the warning's
`needs` says which document would resolve it: the previous or following
window's extract, or a receipt that names the row's ref.

```ts
import { auditWindows } from "@cedulon/audit";

const run = auditWindows({ windows: [w0, w1, w2], trust, issuerTrust });
// run.windows: each window's own report; run.findings: what the run adds
```

`auditWindows` audits consecutive windows as one run. Each window sees its
neighbours' extracts and is anchored on the last checkpoint the previous
window's audit attested. In the run's own findings, a row deferred at an
inner edge either resolves, when the adjacent window carried a receipt for
its ref, or becomes `settlement-without-receipt`, and only deferrals at the
run's two outer edges leave the run conditional; each window's own report
is returned as that window's audit made it. The rail pin, like the issuer
pin, takes one key or a list of keys.

`auditWindowsHybrid(input, policy, records)` is that run with the hybrid
layer of `auditHybrid`. It returns a `WindowsReport`. More than
`AUDIT_MAX_WINDOWS` (256) windows throws `audit-too-large` on `windows`,
before a window is verified. Each window's `receipts` and `checkpoints` are
read as lists before the count, so a longer run with a list that is not an
array is refused as `presented-object-malformed`, detail `not-array`.
`auditWindows(input)` has no window bound.

`auditWindows(input)` and `formatWindows` of its report stay byte for byte
what they are for a caller who does not call `auditWindowsHybrid`. That
holds because the hybrid options (a hybrid policy, record pairs, the
window bound) and the post-quantum check of a holder presentation were not
added to the classic entry. A window whose extract the layer refused keeps
its index, its report and its finding. A window that presents no extract
keeps its index and has no finding of its own. The run walks both. Tiling
fails as `extract-scope-mismatch` on `windows`, with detail
`window <i> has no accepted extract` for the lowest such window, and every
window is audited without the stated run bounds. An edge that faces that
window stays outer. When `erasureRecords` is present and is not an empty
list, the run reviews those records once and binds that review to every
window. `null`, one record and a non-empty list are present. An empty list
equals leaving the field off, and neither is reviewed. One record is the
same review as the one-element list that holds it. A receipt the records
name and the run did not verify is one warning, after the walk. A report `auditWindowsHybrid` returns counts
each finding once in the summary and in `formatWindows`. A report rebuilt
from JSON counts a copied window finding again: the count follows the
report object the function returned. Passing the exported
`DECISION_PROFILE` joins the run as it joins `auditHybrid`: receipts are
decision records, extracts follow `records.effect`, and `strict` asks for
`records.effect`. The window reports and the run summary use the decision
words. A spread copy is `input` / `not-data`, and a plain copy is
`profile` / `hybrid-profile`. `audit(input, policy)` with a hybrid policy
still refuses that profile. The classic `audit(input)` and
`auditWindows(input)` take it over classic records, as at 0.23.0. Under
`records.holder` or `strict`, a windows run verifies each blinded
presentation the issuer pair accepted once, with `presentationAudience`
as the audience. The same object in two windows is charged twice, and a
refusal is reported in each window that presents it. `auditHybrid`
verifies every accepted presentation again, including one object presented
twice. A later windows run verifies the object again.

`auditWindows` takes the same optional `timeAnchor` list and
`requireTimeAnchor` flag as `audit`. The proof is `otsProofHex`, lowercase
hex with the same grammar as `coseHex`. The audit does not take proof bytes.
More than 256 anchors is `audit-too-large` on `timeAnchors`, the same bound
as checkpoints. The window end is the signed `endMs`
of the checkpoint the proof digest matches. A checkpoint without an anchor
is `time-anchor-missing`, and that warning names the checkpoint's epoch.
An anchor that matches no checkpoint in the run is
`time-anchor-digest-mismatch`. With neither input set, the run is unchanged.

`extractAnchors` is the same kind of input for presented extracts,
including a neighbour extract used at a boundary. The proof is again
`otsProofHex`. It commits to SHA-256 of the anchored extract octets
(the body, the signature and the carried key together), and the window
end is that extract's signed `windowEndMs`. More than 256 such anchors
is `audit-too-large` on `extractAnchors`. `requireExtractAnchor: true`
warns `time-anchor-missing` for each presented extract without a proof,
and that warning names the extract's account, rail and window. One
anchor does not cover another extract. On a window run each window's
extract is named once. With neither extract option set, the report is
unchanged.

`erasureRecords` is one erasure record or a list of them, for claims a
holder says it destroyed. More than 256 is `audit-too-large` on
`erasureRecords`, before an index is read. On a classic audit,
`erasurePolicy` must be a `HybridPolicy` when records are present;
`null` and `{}` are `presented-object-malformed`
(`erasure-policy-invalid`) and are ignored when no records are given.
A hybrid `audit` takes that pair from the second argument only. An
`erasurePolicy` field on the input is `presented-object-malformed`
(`erasure-policy-not-input`). `claim-erased` replaces a
`disclosure-absent` an existing check already produced, for a hidden
claim erased at or after the window's signed `retentionUntilMs`, and
leaves the guarantee conditional. It does not invent a warning for a
hidden `payer` or `payee` that no check reads. Omitting the records
leaves that receipt as 0.22.0 left it. Erasing `amount`, `currency`, or
`x402PaymentRef` before that retention, or with no signed retention, is
the finding `erasure-of-financial-claim` whether or not the claim is
still disclosed. A record for a receipt this audit was not given warns
`erasure-record-unmatched`. It is not a pass. A record that fails
verification, or whose `erasedAtMs` is outside the trusted-time bound,
is the finding `erasure-record-invalid`. With no trusted time, erasing
`amount`, `currency`, or `x402PaymentRef` says `no trusted time`. An
empty list needs no policy. The record is verified once per run.

```ts
import { checkPresentedForm, presentedInRange } from "@cedulon/audit";

checkPresentedForm(bundle);                       // [] or { object, member, problem }[]
presentedInRange(input, report, fromMs, toMs);    // what was presented in [fromMs, toMs)
```

`checkPresentedForm` reads a bundle against the presented form the core
draft fixes (section "The presented form") before an audit: missing and unlisted
members, hex and base64 spelling, encoding, claims against the COSE
octets, and the decoder floor. It does not verify signatures.

Hybrid evidence is a library call. The policy is the issuer root, and it
is passed beside the bundle:

```ts
import { audit, checkHybridPresentedForm } from "@cedulon/audit";

const report = audit(bundle, {
  mode: "hybrid",
  issuerId,
  receiptPairs,
  checkpointPairs,
});
checkHybridPresentedForm(bundle);
```

`audit(bundle)` and `audit(bundle, { mode: "classic" })` stay on classic
evidence, including when the caller also holds a hybrid wrapper it does
not submit. `auditWindows`, the MCP tools, the x402 path, and the CLI
keep that classic entry. `checkHybridPresentedForm` checks the wrapper
and its bounds. It does not verify ML-DSA and it does not take pins.

`auditHybrid(input, policy, records)` is the same hybrid audit with the
caller's pairs for the records a bundle carries beside its receipts and
checkpoints. Each pair is a `HybridPolicy` built by `createHybridPolicy`
for that record's own signer:

```ts
import { auditHybrid } from "@cedulon/audit";

const report = auditHybrid(bundle, policy, {
  rail: railPair, // extract, previousExtract, nextExtract
  manifest: manifestPair, // the Trade Manifest
  witness: witnessPair, // the witness envelope of each inclusion receipt
  payee: payeePair, // each payee countersignature
  holder: true, // each blinded presentation
});
```

A record type whose pair is given is verified as presented, both halves,
Ed25519 and ML-DSA-87. A classic record there is `pq-signature-missing` /
`legacy-object`. A refused record does not reach the classic audit, and
its refusal is the finding, named by its member or index: `extract`,
`manifest`, `inclusionReceipts[<i>]`, `receipts[<i>].counter`,
`receipts[<i>].holder`. No finding code is added.

- `manifest`: the classic audit receives the accepted manifest's classic
  half, its `receipt`, and checks it under `manifestTrust` as before.
- `holder: true`: each blinded presentation is verified under the issuer's
  pair of `policy`, with the holder's ML-DSA-87 key from the signed claim
  -71101 and the audience `presentationAudience`. With that member absent,
  or a presentation made for another audience, the finding is
  `pq-suite-mismatch` / `kbt-aud`.
- `strict: true` refuses a presented record type whose pair is not given
  (`records.<type>` / `strict-unpaired`) and implies `holder`.
- `effect`: under the decision profile (below) every extract is an effect
  extract, verified under this pair. A spend audit reads every extract as
  a rail extract, under `rail`, and does not use this pair.

Without a member, that record type stays on the `audit(input, policy)`
path. `auditHybrid(input, policy, {})` gives the report of
`audit(input, policy)` when all of these hold:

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

`records` is read once, before the evidence: a
value that is not a plain object, a member other than the seven, or an
accessor is `presented-object-malformed` (`hybrid-policy-invalid`) on
`records`, and a `records` member on the input is
`record-pairs-not-input`. The records' hex counts toward
`HYBRID_AUDIT_HEX_BUDGET`.

Under a policy with `checkpointSlh` (the optional SLH-DSA checkpoint
signature of `@cedulon/cose`), `audit(input, policy)`, `auditHybrid` and
`auditWindowsHybrid` read the SLH-DSA members of the input:
`checkpointSlh`, a list of `CheckpointSlhSignature` objects for the
checkpoints (on the input, or on each window of a run), and
`anchorCheckpointSlh`, one object for `anchorCheckpoint`. A `checkpointSlh`
that is present and not a list is `presented-object-malformed` /
`not-array` on its name (`checkpointSlh`, `windows[<i>].checkpointSlh`). A
list holds at most `AUDIT_MAX_CHECKPOINTS` objects; a longer one throws
`audit-too-large` before any of its elements is inspected. Each
`slhCoseHex` counts toward `HYBRID_AUDIT_HEX_BUDGET`.

Each object names its checkpoint by the SHA-384 digest it signs, and is
matched against the accepted checkpoints of its own input or window only
(the anchor's object against the anchor). An object that names none of them
is `pq-suite-mismatch` / `slh-pair-digest`; two or more different objects
for one checkpoint are each `slh-duplicate` and none is verified (the same
object twice is one); the others are verified once per run under the
policy's SLH-DSA pins, and a failure is the refusal of
`verifyCheckpointSlh`. Each such finding is named `checkpointSlh[<j>]` (with
its `window` in a run) or `anchorCheckpointSlh`. When the policy does not
require the signature, a failing object leaves its checkpoint accepted, and
the report is `ok: false` and `conditional`. When it does, each accepted
checkpoint without an accepted object is also `pq-signature-missing` /
`slh-absent` on `checkpoints[<i>]` or `anchor` and is refused: the classic
audit does not receive it and the next window does not anchor on it. An
inclusion body is then used only when its classic octets are those of a
checkpoint accepted with its object, and is `slh-absent` on
`inclusionReceipts[<i>].checkpoint` otherwise. An accepted object never
accepts a checkpoint on its own: the classic audit still decides it. The
findings use the existing hybrid codes. Without `checkpointSlh`,
nothing specific to these members runs: like every other member they must
be plain data, and the report is the one without the feature.

`auditHybrid` also takes the decision profile, which `audit(input, policy)`
refuses. Pass the exported `DECISION_PROFILE` object itself as `profile`,
from the same copy of the package as `auditHybrid`:

```ts
import { DECISION_PROFILE, auditHybrid } from "@cedulon/audit";

const report = auditHybrid({ ...bundle, profile: DECISION_PROFILE }, policy, {
  effect: effectPair, // extract, previousExtract, nextExtract
});
```

- `receipts` are hybrid decision records (`signHybridDecisionRecord` in
  `@cedulon/core`) under the receipt pairs of `policy`, which pin the
  decider. Checkpoints are under its checkpoint pairs. A classic decision
  record is `pq-signature-missing` / `legacy-object`, and a wrapper without
  its ML-DSA-87 half is `pq-signature-missing` / `pq-absent`.
- Each extract is an effect extract under `records.effect`. Under `strict`,
  one presented without that pair is `records.effect` / `strict-unpaired`.
- Any other `profile` value keeps the refusal of `audit(input, policy)`: a
  copy that keeps the functions (a spread) and a profile on a custom
  prototype are `input` / `not-data`, a plain copy is `profile` /
  `hybrid-profile`. A `profile` that only `Object.prototype` holds is
  `input` / `hybrid-profile`, before any evidence. `issuerTrust` stays
  refused.
- When every PQ half verifies, the report is the one the one-argument
  `audit(classicInput)` gives for the classic halves of the same evidence,
  with the Ed25519 keys of `policy` as `issuerTrust`.

Repository: https://github.com/dogrucanemek-alt/cedulon
