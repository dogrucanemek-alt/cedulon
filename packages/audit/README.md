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

Repository: https://github.com/dogrucanemek-alt/cedulon
