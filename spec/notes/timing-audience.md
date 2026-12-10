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
`verifierRole` is set and is outside the stated audience, the audit warns
`timing-audience-exceeded` and the completeness guarantee is conditional.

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
