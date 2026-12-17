# Worked example: the 10.00 TRY spend, with the privacy records

TEST KEYS. Every key in this directory is derived from a published seed.
These TEST KEYS must never be used for real money.

This is the same spend as `examples/worked-10try`: 10.00 TRY, the same hour
window, the receipt ten minutes in, and an unreceipted rail row twenty
minutes in. That example leaves the payer, the payee, the amount, and the
reference in the clear. This one scopes the identifiers, salts the guessable
claims, discloses three of them inside one dispute, and records an erasure
after the window's retention. The erasure presentation discloses the two of
those three that remain, sealed to the same recipient in that dispute. The
posted drafts are not edited here.

## Re-run

From the repository root, after the packages have been built
(`npm test` builds them):

```
npm run example:dispute
```

The script derives the keys from the seeds, signs every record, seals the
disclosure, opens it, audits both extracts, seals a second presentation that
omits the erased amount, opens that too, checks the erasure, checks the
SYNTHETIC time anchor, and prints the lines below. It does not use the
network. This directory is not an npm workspace. The command above runs
`examples/worked-dispute/run.ts` from the repository root. Pass `--write` to
rewrite the files in `seeds/` and `built/`.

ML-DSA-87 needs Node 24.6 or later. The sealed disclosure uses HPKE with
MLKEM1024-P384, which needs Node 24.7 or later (`hpke` 1.1.10). Ed25519
signing is deterministic. Node's ML-DSA-87 `crypto.sign` is hedged, the
receipt salts are fresh, and the HPKE encapsulation is fresh, so those
bytes differ per run and still verify.

## Claims

| Claim | Value |
| --- | --- |
| payer | HMAC-SHA-256 of role `payer` and the interaction id, under the domain TEST KEY |
| payee | HMAC-SHA-256 of role `payee` and the interaction id, under the domain TEST KEY |
| interaction id | `worked-dispute-interaction-0001` |
| amount | `1000` (10.00 TRY, integer minor units) |
| currency | `TRY` |
| manifestHash | null |
| noManifest | true |
| x402PaymentRef | `x402-n-10try-example-0001` |
| timestampMs | `1789400600000` |
| nonce | `n-dispute-10try-0001` |
| prevReceiptHash | null |
| outcome | `settled` |
| account | `acct-1` |
| rail | `rail-1` |
| window | `[1789400000000, 1789403600000)` |
| epoch | `1` |
| retentionUntilMs | `1789490000000` (window end plus one day) |
| disputePeriodMs | `86400000` |
| countAudience | `parties` |
| timingAudience | `parties` |
| identifierScope | `interaction` |

The one-row extract carries ref `x402-n-10try-example-0001` at the receipt
timestamp. The second extract carries ref `rail-ref-unreceipted`, amount
`1000`, currency `TRY`, at `1789401200000`.

`worked-10try` uses nonce `n-10try-example-0001`. That string is inside the
reference `x402-n-10try-example-0001`. A blinded receipt refuses that pair
(`derivable-ref`): the reference must not contain the nonce. This example
keeps the reference and uses nonce `n-dispute-10try-0001`, which is not a
substring of it.

The receipt carries `policyHash`, the SHA-256 of the canonical policy
document. That document is `built/policy.jcs.json` without the trailing LF
that makes the file a text file. The hash is
`e89b1ce1bf1958f16d2b0cb7a387270fe29bb413d0d455fdd87b2f509e02f97d`.
`allowedPayees` is the scoped payee, not `shop-1`.

## What each record shows

The gate is the issuer and the holder: one Ed25519 key and one ML-DSA-87
key. Claim -71101 names that ML-DSA-87 key. The rail signs both extracts
and opens the dispute. The auditor is a party to that opening, the
recipient, the arbiter, and the holder of the KEM key.

Scoped identifiers (`scopedIdentifier`) are HMAC-SHA-256 of a fixed encoding
of the role and the interaction id, under the domain key. The checkpoint
states `identifierScope: "interaction"`. The packages do not recompute that
HMAC. `requireIdentifierScope` checks the checkpoint's statement. A plain
`shop-1` is not the payee this example signs.

The receipt is a blinded SD-CWT (`signHybridHolderBlindedReceipt`). `payer`,
`payee`, `amount`, `currency`, and `x402PaymentRef` are redacted with fresh
salts. The gate keeps those disclosures. The issued octets do not contain
the clear claims, and the script does not ask the issuer to retain a clear
twelve-label copy. The salts are disclosed only by handing over the
disclosures inside the dispute below.

The dispute id is `worked-dispute-10try`. The rail's opening names the
receipt, the opener (the rail), the parties (the auditor, the gate, and the
rail), and the checks `step-8-completeness`, `step-8-match`, and `totals`.
For the receipt it requests the claims those checks read: `amount`,
`currency`, and `x402PaymentRef`. The gate's disclosure record names the
auditor as recipient and discloses exactly those three. The recipient is
one of the parties. A claim the opening requests that none of those checks
reads is `claim-outside-check`. A claim the opening does not request is
`claim-not-requested`.

The auditor signs a recipient retention statement for those claims, until
the same `1789490000000` the checkpoint and the disclosure record state.
The auditor also signs a KEM key statement for this dispute. Sealing
requires a proof of possession of that key and a status of `valid` signed
by the same pair; without them `sealDisclosure` refuses the key. Those are
the seal's preconditions, not a further audit check.

The gate seals that disclosure once, with its holder ML-DSA-87 signer. The
sealed plaintext is the compact triple and carries the holder half. The
auditor calls `verifyDisputeSealedHybrid` for it. That opens what was handed
over. There is no query. The presentation on the result is the presentation
the seal carried, and it is the presentation both extract audits read. The
receipt hash that
result names is the hash of that presentation, and the holder half is
present. A two-element plaintext of this receipt, which names claim -71101
and omits the holder half, is `pq-signature-missing`. A private key that is
not the auditor's is refused.

Both audits call `auditHybrid` with `holder: true` and the rail's pinned
pair, `verifierRole: "auditor"`, `presentationAudience` equal to the
auditor's thumbprint, and `requireRetention`, `requireCountAudience`, and
`requireIdentifierScope`. An auditor may read a `parties` audience. Without
the rail pair the extracts' ML-DSA-87 half is not checked.

The one-row extract is balanced, with an unconditional guarantee. The only
warning is `counterparty-unbound`: no manifest names a payee, and no row
names a beneficiary. The second extract carries the same matched row and
one more, `rail-ref-unreceipted`, and fails with
`settlement-without-receipt` for that row only.

## What each record does not show

A recipient that opened the seal learned `amount`, `currency`, and
`x402PaymentRef`. The record does not stop that recipient from passing
those values on. The retention statements say how long the signer keeps
what it holds. They are not a deletion. A checkpoint with no
`retentionUntilMs`, audited with `requireRetention`, warns
`retention-unstated`. A dispute with no recipient retention statement warns
`recipient-retention-unstated` and the guarantee is conditional. Opening
still proceeds.

After the window's signed retention the gate signs an erasure record for
`amount`, basis `retention-ended`, `erasedAtMs` equal to `1789490000000`.
The auditor's trusted clock is `1789490000001`, one millisecond past that
retention, and at or after `erasedAtMs`. The erasure presentation discloses
only `currency` and `x402PaymentRef`: the claims this dispute disclosed,
without `amount`, and without `payer` or `payee`. Those disclosures carry
their salts. The gate seals them to the auditor under a second disclosure
record bound to the same opening. That record authorizes `currency` and
`x402PaymentRef` and names the same recipient. The auditor signs a
recipient retention statement for those two claims, until the same
`1789490000000`, bound to that disclosure record. The auditor opens that
seal, and the presentation it returns is the one the erasure audit reads.
That audit warns `claim-erased` instead of `disclosure-absent`, and the
guarantee is conditional. The salts of that presentation are inside its
seal. The erasure record is a statement that
the claim was erased. It is not proof that every copy is gone. Erasing
`payee` alone would change nothing: no check in this audit reads `payee`.
Erasing `amount` before the signed retention on a
`subject-request`, with a trusted clock or with none, is
`erasure-of-financial-claim`. The same early instant with basis
`retention-ended` is `erasure-record-invalid`.

The SYNTHETIC proof is not an input to the two audits. Its warning,
`time-anchor-test-network`, would make a guarantee conditional. The script
checks the anchor on its own and marks it SYNTHETIC. Height 1 is not a
Bitcoin block this example observed. There is no network, and no party is
asked a question in order to learn that a check is running.

## TEST KEYS

The seed is SHA-256 of a fixed UTF-8 label.

| Key | Label | Seed |
| --- | --- | --- |
| gate Ed25519 | `cedulon/worked-dispute/TEST-KEY/gate-ed25519/v1` | `dd22531846efa434a0a44f504d7c11fe33a6089dc5ec14fa39276f7972334dfd` |
| gate ML-DSA-87 | `cedulon/worked-dispute/TEST-KEY/gate-ml-dsa-87/v1` | `effe067685a59a1d1f139e05f5342248c4cfe9c9ed5dd8603954027f691b8e05` |
| rail Ed25519 | `cedulon/worked-dispute/TEST-KEY/rail-ed25519/v1` | `e8d18f3e0da12143271218dc61089c1a67e5d9e70527bdc525741753cd92abfc` |
| rail ML-DSA-87 | `cedulon/worked-dispute/TEST-KEY/rail-ml-dsa-87/v1` | `629dc72a433819f3a79c47c41c039ac651b6ab116b74078732825bb9040c085d` |
| auditor Ed25519 | `cedulon/worked-dispute/TEST-KEY/auditor-ed25519/v1` | `619e99ceabb5c079686dcbca11104267c221d13713ddfc597bac1850155669c7` |
| auditor ML-DSA-87 | `cedulon/worked-dispute/TEST-KEY/auditor-ml-dsa-87/v1` | `4a008c41eb723ec5601503e690294b16aa55effc749d4ae515317f4222c60971` |
| domain HMAC | `cedulon/worked-dispute/TEST-KEY/domain/v1` | `094da5161ef1788b940a12cbc45def1adcbc3021a4f60d8bfb615788f8b7bda3` |

The public PEMs are published. The private keys are not committed: `run.ts`
derives them from the seeds on every run. The ML-DSA-87 key comes from its
seed (PKCS#8, OID 2.16.840.1.101.3.4.3.19, 32-byte seed).

## SHA-256

SHA-256 of each deterministic file, lowercase hex of the file bytes (a
trailing LF is part of the file). A re-run builds these bytes again.

| File | SHA-256 |
| --- | --- |
| `seeds/gate-ed25519-TEST-KEY.seed.hex` | `73733830534a031961ad99e71aa826ef2c4fd39f0dedcf5827d5497b10d4f99f` |
| `seeds/gate-ml-dsa-87-TEST-KEY.seed.hex` | `57bc7f0d901b8376a906e42ef1f4590d27a429f53fff13693b8fcf0e901dcfef` |
| `seeds/rail-ed25519-TEST-KEY.seed.hex` | `6e3cdaafeb0112c2fcff64e14258359e8f2f4e2f789656dd422135b3ed49433d` |
| `seeds/rail-ml-dsa-87-TEST-KEY.seed.hex` | `bde7f7a9398f4b17b0542e0619f7b8cb3bf2974b588fb324305202348db37e03` |
| `seeds/auditor-ed25519-TEST-KEY.seed.hex` | `62ac760eb283bec87f4913b8fd9bc2ccdee978fed16b962d8c2d006940ef7f84` |
| `seeds/auditor-ml-dsa-87-TEST-KEY.seed.hex` | `5d959af9b0fc61e4c04375d88988c13868a6d56671649b31e7411ce7ac830db7` |
| `seeds/domain-TEST-KEY.seed.hex` | `791d770314354c93aadf35271c9e899876a3a8f5e5579d1016fff9fd52215132` |
| `built/gate-ed25519-TEST-KEY.public.pem` | `76400964c63ac303a9c13256a2021d718d0920fe4b46c5ad28a6734262247007` |
| `built/gate-ml-dsa-87-TEST-KEY.public.pem` | `d00c552f9645b8884f3008763b9a49965fff872340d445a5237a5f3ba6957a67` |
| `built/rail-ed25519-TEST-KEY.public.pem` | `382a869b7caf4f24ff1f6dd243b723d32e16e349375cb3aa58161874582629f6` |
| `built/rail-ml-dsa-87-TEST-KEY.public.pem` | `7677e21948ed3c27e34974708387eba06033aeed506e1b9f4e4981d4379d2ff8` |
| `built/auditor-ed25519-TEST-KEY.public.pem` | `bc0c0a731e1a82107308c8a2f8ca753c05791c6b90a9ab60a254550aa070ecfe` |
| `built/auditor-ml-dsa-87-TEST-KEY.public.pem` | `318bf4f6207a092a62e64dd3e270ec383c50096985bfcd456f442c8f7ff9c467` |
| `built/policy.jcs.json` | `396a16b44e2df7d89ac37f5a1502f5c0acdb6e72ca95afeedd3e8e9f9938da6f` |

The rows below are one sample. A re-run differs and still verifies. The
receipt sample is the issued SD-CWT and its ML-DSA-87 half. The checkpoint
sample's chain head is that run's receipt hash. The extract samples carry
that run's hedged rail signature. The SYNTHETIC proof matches that
checkpoint sample, not the next run.

| File | SHA-256 |
| --- | --- |
| `built/receipt.issued.hex` | `7629eff965d6f2c57a63ae511f0c50c4af400bddd783a6c899e2c5fd3be61304` |
| `built/receipt.pq.hex` | `22bb361da750a55d178a17eae14bf7f5fb767bf76084c196285304a3843d2ce3` |
| `built/checkpoint.hybrid.json` | `b93eaa133053390b8a742d0cea5d4c29da9bfc628f7898f74c051e8f14cf8dc4` |
| `built/extract.matched.hybrid.json` | `ecac40c880cb9c2a807eb428ad9929fc154081226913eadd3f55d4a0648e86ee` |
| `built/extract.unreceipted.hybrid.json` | `b87cdc204304fcc28c63b677c3e13ef95c9ae36adafae6da273a77faa4011663` |
| `built/SYNTHETIC-ots-proof.hex` | `4def139919f8dc28f69c1c0e0cb37e7bce6ccf5d4ff1a56a246c20a866ce3cde` |
| `built/SYNTHETIC-pinned-header.hex` | `b4eb97d983c77814894978dd5890979efb5287589cf06e9c1c21f362181fa90b` |
