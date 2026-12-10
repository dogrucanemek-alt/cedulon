# Timing audience

This note is not a posted draft.

A checkpoint may carry `timingAudience` at label -70112. It says who may
see per-receipt timestamps. The values are `public`, `parties`, and
`auditor`, in that order, the same order as `countAudience`. A later role
may read an earlier audience. The claim is omitted when absent. Null and
any other value are refused as `timing-audience-invalid`. The claim is
covered by the issuer signature and by the pq-hybrid half. It is not
redactable. An older verifier ignores it.

There is no `requireTimingAudience`. An absent claim, or a verifier that
states no role, produces no `timing-audience-exceeded` warning. When
`verifierRole` is set and is outside the stated audience of a checkpoint
the audit already trusts, the audit warns `timing-audience-exceeded` and
the completeness guarantee is conditional.

Withholding is decided only from checkpoints the audit already trusts
for coverage: those that verify under a usable issuer pin. A carried
key is not that pin. `verifyCheckpoint` on the key a checkpoint carries
is not used for this decision. With no usable issuer pin, receipt times
are not withheld and every check runs.

When every trusted coverage checkpoint excludes the role, the checks
below are not run. The guarantee is conditional. `checksNotRun` lists
them and the reason. `ok` is not a pass for a check on that list. The
warning says which checkpoint excluded the role.

If only some trusted checkpoints carry a stricter `timingAudience`,
receipt-time comparisons are withheld only for that checkpoint's window.
The other trusted windows still run. `checksNotRun` is omitted, because
the checks did run for the windows that include the role.
`timing-audience-exceeded` names each withheld epoch, so a missing
finding on that epoch is not a pass, and the guarantee is conditional.

A verifier outside `timingAudience` cannot check window membership per
receipt. The checks that read receipt `timestampMs` are not run. The
audit lists those checks and does not report a pass for them. The reason
is that per-receipt timestamps were not available to this verifier. Window
adjacency, the receipt chain, and the checkpoint chain do not read receipt
`timestampMs` and still run. Count, totals, and the checkpoint head do
read receipt `timestampMs` for membership, so they are not run and are not
reported as passed.

Handing out receipts one by one reveals a count.

The spend checks listed when receipt times are withheld, in control-fields
table order, are window, count, totals, checkpoint head, step 4 manifest
terms, step 5 ref sieve, and step 5 boundary. The decision profile lists
`decision window, count, totals`, checkpoint head, step 5 ref sieve, and
step 5 boundary. Step 4 still compares amount, currency, and payee; only
the expiry sentence, which reads receipt `timestampMs`, is left out, and
the check is still listed so a missing time finding is not a pass. A named
ref stays in the ref sieve. An unnamed ref is not placed by time. A null
ref stays in scope. Row timestamps on the boundary still run. Receipt-side
boundary membership does not.
