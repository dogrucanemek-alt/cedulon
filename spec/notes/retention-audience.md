# Stated retention and count audience

Input for checkpoint-03. This note is not a posted draft.

Spend receipts keep their twelve labels. This note adds nothing to a receipt.

A checkpoint MAY carry three further signed claims. The signature over the
whole payload still binds the labels a verifier knows.
`verifyCheckpointIgnoringFurtherLabels` ignores a further signed label.
A further signed label MUST be ignored.
A true result attests only the seven structural claims: `epoch`,
`startMs`, `endMs`, `receiptCount`, `chainHeadHash`, `totals`, and
`prevCheckpointHash`. It does not attest `retentionUntilMs`,
`disputePeriodMs`, `countAudience`, `identifierScope`, or
`timingAudience`. `verifiedStructuralClaims` returns those seven claims
when the helper is true, and null otherwise. The direction is one way:
0.21.0 reads a 0.20.1 seven-field checkpoint, and 0.20.1 compares the
decoded seven fields with the entire presented JSON, so a later label
fails there.
Released 0.21.0 `verifyCheckpoint`, `verifyCheckpointUnderPin`, and
`verifyHybridCheckpoint` accept these three claims and refuse a checkpoint
object that also carries `identifierScope` or `timingAudience`. Released
0.21.0 `verifyCheckpointIgnoringFurtherLabels` accepts that object.
`checkpointClaimsFor0210Verifier` returns the claims view those three 0.21.0
entry points accept: the structural claims plus these three, without
`identifierScope` or `timingAudience`. The signed bytes stay the same.
That view is how such a checkpoint is handed to a 0.21.0 verifier.

Absent claims MUST be omitted, not encoded as null. The map MUST be
deterministic CBOR (RFC 8949 §4.2.1). A null under one of these labels is
not a redaction and MUST be refused.

| Claim | Label | Content |
| --- | --- | --- |
| `retentionUntilMs` | -70108 | The instant, as a safe integer count of milliseconds, until which the issuer keeps every receipt in the window and this checkpoint |
| `disputePeriodMs` | -70109 | The dispute period, in milliseconds, that the issuer assumed. It MUST be a non-negative safe integer |
| `countAudience` | -70110 | Who may see `receiptCount` and the totals: `public`, `parties`, or `auditor` |

Any other `disputePeriodMs` MUST be refused as `dispute-period-invalid`.
Any other countAudience MUST be refused as `count-audience-invalid`.

These claims MUST be covered by the issuer signature and MUST NOT be redactable.
Where a pq-hybrid wrapper signs the same checkpoint payload, that half covers
these claims as well. No separate label is added for it. Withholding totals
MUST NOT drop these claims.

A retentionUntilMs below endMs MUST be reported as `retention-before-window-end`.
That is a finding. The value is still a signed claim: verification succeeds,
and the audit fails.

The verifier MAY set `disputePeriodMs`. There is no default dispute period.
A caller value that is not a non-negative safe integer is not a known period,
and the verifier MUST NOT substitute zero for it.

`retention-short` is a finding when
`retentionUntilMs < endMs + max(caller disputePeriodMs, issuer disputePeriodMs)`.
The check MUST run only when at least one of those periods is known.
A retention equal to `endMs` is not before the window end.
A retention equal to `endMs` plus the known period is not short.
A retention one millisecond below that sum is short, and it is not
`retention-before-window-end` when it is still at or after `endMs`.

An absent retentionUntilMs MUST be reported as `retention-unstated` when the caller sets `requireRetention`.
That warning MUST leave the guarantee conditional.
Without `requireRetention`, an absent retention claim produces no note.
`requireRetention: false` produces none either.

The verifier MAY set `verifierRole` to `public`, `parties`, or `auditor`.
The audience order is public, then parties, then auditor.
An auditor MAY read a parties count.
Only a public count is open to every role.
A role may read an audience at its own place in that order or at an earlier one.

An absent countAudience MUST be reported as `count-audience-unstated` when the caller sets `requireCountAudience`.
A verifier role outside the stated audience MUST be reported as `count-audience-exceeded`.
That is a warning, not a finding: the bytes are already held, and the
over-disclosure is what the warning records. The guarantee is conditional.
When the caller sets no `verifierRole`, there is no exceeded warning.
When the audience is absent, there is no exceeded warning.

A single-checkpoint audit MUST apply these rules to each verified checkpoint
it presents. A consecutive-window run MUST apply these rules to every checkpoint.
The anchor checkpoint is the previous window's statement; its own window is
not re-audited here. A caller that sets none of the new options MUST receive the same report as before.

`retention-short` and `retention-before-window-end` fail the audit.
`retention-unstated`, `count-audience-unstated`, and `count-audience-exceeded`
do not. `count-audience-invalid` is a refusal at sign and at decode. It is
not an audit finding code.
