# Appendix C, re-runnable

Replacement text for Appendix C in the next core revision. This note is not a posted draft. The posted drafts are left as they are.

---

# Appendix C. Worked Example: A 10.00 TRY Spend

This appendix is informative. An agent pays 10.00 Turkish lira (TRY)
for a file. Amounts are integer minor units, so the amount is `1000`.
No real rail was involved.

The keys, the signed objects, and the instructions for running this
example offline are in `examples/worked-10try/`. They are TEST KEYS,
derived from published seeds in that directory. These TEST KEYS must
never be used for real money. Re-run the example from a checkout of
this implementation with:

```
npm run example:worked
```

The script rebuilds every Ed25519 object from those seeds and prints
both audits. SHA-256 of each committed file is listed in
`examples/worked-10try/README.md`. Ed25519 signing is deterministic,
so those files match the script byte for byte. The ML-DSA-87 half is
hedged, so a re-run produces different ML-DSA bytes that also verify.
Wrapping that half needs Node 24.6 or later. The time anchor in the
example is SYNTHETIC.

1. The PDP allows the request (amount `1000`, currency `TRY`, payee
   `shop-1`) and the adapter settles it under rail reference
   `x402-n-10try-example-0001`.
2. The Receipt Issuer signs a Spend Receipt with these claims.
   `policyHash` is the SHA-256 of the canonical policy document
   published at `examples/worked-10try/built/policy.jcs.json` (without
   that file's trailing line feed):
   `3bc084cebbeb2b9204c8d738952323aff643e3dc414cb5344e7a2beddbeb71a2`.

~~~~
payer=agent-1   payee=shop-1   amount=1000   currency=TRY
policyHash=3bc084cebbeb2b9204c8d738952323aff643e3dc414cb5344e7a2beddbeb71a2
manifestHash=null   noManifest=true
x402PaymentRef=x402-n-10try-example-0001
timestampMs=1789400600000   nonce=n-10try-example-0001
prevReceiptHash=null   outcome=settled
~~~~

{: start="3"}
3. The rail signs an extract for account `acct-1`, rail `rail-1` and
   the one-hour window `[1789400000000, 1789403600000)`, with one row:
   ref `x402-n-10try-example-0001`, amount `1000`, currency `TRY`, at
   the receipt timestamp. The issuer signs one checkpoint for the same
   hour (epoch 1). That checkpoint states `retentionUntilMs`
   `1789490000000`, `disputePeriodMs` `86400000`, and `countAudience`
   `public`.
4. A verifier that holds the issuer key and the rail key, and states
   that account, rail and window, reconciles them. The result is
   balanced under an unconditional guarantee. It carries the scope
   record `counterparty-unbound`, because no manifest names a payee.

The same audit was then run against an extract the rail signed with a
second 10.00 TRY row, ref `rail-ref-unreceipted`, twenty minutes into
the window (`1789401200000`), that no receipt names. The verifier
reported `settlement-without-receipt` for that ref and the audit
failed. That row is the case this document exists to detect: money
that left through the rail without a receipt.

The issuer ML-DSA-87 TEST KEY for the pq-hybrid half is published beside
the Ed25519 issuer key. On Node 24.6 or later the example wraps the
receipt and the checkpoint with that half (`signHybridReceipt`,
`signHybridCheckpoint`). A verifier that pins both halves runs the
hybrid audit: both halves verify, and the result is the same pair as
the Ed25519 audits above (balanced, then `settlement-without-receipt`).
A wrapper whose PQ half has been removed is refused under that hybrid
policy. Ed25519 bytes reproduce. ML-DSA-87 signature bytes differ per
run, because that signer is hedged and does not expose a deterministic
mode. A re-run produces different ML-DSA bytes that also verify. One
run is committed as a sample. On an older runtime the Ed25519 part
still runs, and the PQ part skipped for this runtime is stated in the
script's output.

The checkpoint in the example is also accompanied by a SYNTHETIC
OpenTimestamps proof and a pinned header, labelled as such in
`examples/worked-10try/`. They are not a Bitcoin anchor. A deployment
stamps the checkpoint COSE bytes through an OpenTimestamps calendar
and pins the resulting header from a node the verifier runs.
Verification of the synthetic header requires
`allowTestNetworkDifficulty`. The two audits above do not take that
proof as input.

The same control has also been run once with real money, by a related
implementation from the same author that records a spend as a signed
decision and effect record rather than as the Spend Receipt of this
document. On 6 September 2026 an agent asked to spend 10.00 TRY on
advertising, the policy deferred the request, it was approved under the
operator's account, and the amount was paid by card to the advertising
platform. The next day the payer's bank statement arrived, and its line
for that payment was reconciled against the approved spend: one
matched, none unaccounted for. Two limits apply. The statement was
received as an image rather than as a signed file from the bank, and
the line was transcribed from it, so under this document the result
would be conditional (`unauthenticated-extract`). The line also did not
carry the spend reference, because the platform billed under its own
descriptor, so the match rested on amount, currency and date alone.
