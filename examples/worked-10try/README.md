# Worked example: a 10.00 TRY spend

TEST KEYS. Every key in this directory is derived from a published seed.
These TEST KEYS must never be used for real money.

This is the Appendix C spend from `spec/draft-dogru-cedulon-core-05.md`,
rebuilt so anyone can run it offline. The posted appendix used keys generated
for that run and did not publish them. The posted drafts are not edited here.
Replacement text for the next core revision is `spec/notes/appendix-c-rerun.md`.

## Re-run

From the repository root, after the packages have been built
(`npm test` builds them):

```
npm run example:worked
```

The script derives the keys from the seeds, signs the receipt, the checkpoint,
and both rail extracts, checks the SYNTHETIC time anchor, and prints both
audits. It does not use the network. This directory is not an npm workspace.
The command above runs `examples/worked-10try/run.ts` from the repository
root. Pass `--write` to rewrite the files in `seeds/` and `built/`. The
Ed25519 files are what the script already builds. The two `*.hybrid.json`
files are one sample of the hedged ML-DSA-87 half: `--write` replaces them
with a new run.

## Claims

| Claim | Value |
| --- | --- |
| payer | `agent-1` |
| payee | `shop-1` |
| amount | `1000` (10.00 TRY, integer minor units) |
| currency | `TRY` |
| manifestHash | null |
| noManifest | true |
| x402PaymentRef | `x402-n-10try-example-0001` |
| timestampMs | `1789400600000` |
| nonce | `n-10try-example-0001` |
| prevReceiptHash | null |
| outcome | `settled` |
| account | `acct-1` |
| rail | `rail-1` |
| window | `[1789400000000, 1789403600000)` |
| epoch | `1` |
| retentionUntilMs | `1789490000000` (window end plus one day) |
| disputePeriodMs | `86400000` |
| countAudience | `public` |

The one-row extract carries ref `x402-n-10try-example-0001` at the receipt
timestamp. The second extract adds ref `rail-ref-unreceipted`, amount `1000`,
currency `TRY`, twenty minutes into the window (`1789401200000`).

Appendix C omits `policyHash`. A Spend Receipt in this implementation has to
carry one (MUST-T4-3 in the posted core): 64 lowercase hex characters, the
SHA-256 of the canonical policy document. That document is
`built/policy.jcs.json` without the trailing LF that makes the file a text
file. The hash is `3bc084cebbeb2b9204c8d738952323aff643e3dc414cb5344e7a2beddbeb71a2`.

## TEST KEYS

The seed is SHA-256 of a fixed UTF-8 label.

| Key | Label | Seed |
| --- | --- | --- |
| issuer Ed25519 | `cedulon/worked-10try/TEST-KEY/issuer-ed25519/v1` | `b9dcbc34e480a490a26f4827fd7ee869922ed307122a13997e021f625b4efa50` |
| issuer ML-DSA-87 | `cedulon/worked-10try/TEST-KEY/issuer-ml-dsa-87/v1` | `f772df2b0ac342d574cca8bd3e84dc4dfa53ae20f68e96ad11e8aa73f07386be` |
| rail Ed25519 | `cedulon/worked-10try/TEST-KEY/rail-ed25519/v1` | `0237d8573492ed673086be5a9da41933cd9a62a714c253367be1be3b3771deff` |

Ed25519 signing is deterministic, so the receipt, the checkpoint, both
extracts, the key PEMs derived from the seeds, and the SYNTHETIC anchor
files reproduce byte for byte.

The issuer ML-DSA-87 TEST KEY is the pq-hybrid half. On a runtime whose
probe succeeds, `signHybridReceipt` and `signHybridCheckpoint` wrap the
receipt and the checkpoint: the Ed25519 COSE_Sign1 stays the classic half,
and an ML-DSA-87 COSE_Sign1 is bound to those exact bytes. The probe is
`ensureVerifyProbe` and `ensureSignProbe` in `@cedulon/cose`. It needs
Node 24.6 or later. The PQ part skipped for this runtime is what the
script prints when the probe does not succeed; the Ed25519 audits still
run.

The public and private PEMs are published, derived from the seed
(PKCS#8, OID 2.16.840.1.101.3.4.3.19, 32-byte seed). Deriving them also
needs that runtime. Node's `crypto.sign` for ML-DSA-87 is hedged. It
draws a fresh randomness string on every call, and this Node does not
expose the FIPS 204 deterministic mode (32 zero bytes of randomness).
ML-DSA-87 signature bytes differ per run. A re-run produces different ML-DSA bytes that also verify.
One such run is committed as
`built/spend-receipt.hybrid.json` and `built/epoch-checkpoint.hybrid.json`.
The test checks those signatures. It does not require the next run's
ML-DSA bytes to equal the sample.

## Audits

Both audits pin the issuer Ed25519 TEST KEY and the rail TEST KEY, and they
state account `acct-1`, rail `rail-1`, and the hour window.

The one-row extract is balanced, with an unconditional guarantee. The only
warning is `counterparty-unbound`: no manifest names a payee, and no row
names a beneficiary.

The second extract fails with `settlement-without-receipt` for
`rail-ref-unreceipted`.

The SYNTHETIC proof is not an input to those two audits. Its warning,
`time-anchor-test-network`, would make the guarantee conditional. The script
checks the anchor on its own.

## SYNTHETIC time anchor

There is no Bitcoin header for this checkpoint that can be fetched offline,
and this example does not talk to the network. `built/SYNTHETIC-ots-proof.hex`
and `built/SYNTHETIC-pinned-header.hex` are a SYNTHETIC OpenTimestamps proof
and a pinned header. They are built the way `tests/time-anchor.test.ts`
builds its synthetic case: the proof is a detached timestamp whose file
digest is SHA-256 of the checkpoint COSE_Sign1 bytes, then one SHA-256 append
of the four bytes `11 22 33 44`, then a Bitcoin attestation at height 1.
The header's merkle root is that commitment. Its time is the checkpoint
`endMs` in seconds. Its compact target is the easy `nBits` `0x1f00ffff`, so
verification sets `allowTestNetworkDifficulty`. The result is anchored, with
the warning `time-anchor-test-network`. Height 1 here is not a block this
example observed.

A real deployment stamps the checkpoint through an OpenTimestamps calendar.
It submits the checkpoint COSE_Sign1 bytes to a calendar (the `ots stamp`
operation on those bytes). The calendar returns a proof that is pending
until a Bitcoin attestation upgrades it. The verifier pins the 80-byte
header at that height from a Bitcoin node it runs itself, and it calls
`verifyCheckpointTimeAnchor` without `allowTestNetworkDifficulty`. That
function takes the proof bytes. An audit presents the same bytes as
`otsProofHex`, the lowercase hex in `built/SYNTHETIC-ots-proof.hex`, and
does not take the proof as bytes. A header
offered by the party under audit is not a pin.

## SHA-256

SHA-256 of each built file, lowercase hex of the file bytes (a trailing LF
is part of the file):

| File | SHA-256 |
| --- | --- |
| `seeds/issuer-ed25519-TEST-KEY.seed.hex` | `1701649cb7997fee8ded19d9453c9eaa0b1eda66ee5303dd7a731d3a23b10634` |
| `seeds/issuer-ml-dsa-87-TEST-KEY.seed.hex` | `add682971d8a19675a15258e3ae5c202539888e161c4c8202f084a85f10c3e5a` |
| `seeds/rail-ed25519-TEST-KEY.seed.hex` | `e39680b0dd87a65e78a7bc55143085aeb6ba8249b3848b49f6ecae505b76eb51` |
| `built/issuer-ed25519-TEST-KEY.public.pem` | `7894577eaa4d78d2960fb904bedb6bb4b032fb5f15078c0be3416775584b795f` |
| `built/issuer-ed25519-TEST-KEY.private.pem` | `1c7a3a77bae7bee98c62a4998969b3c0bb0b611c1252d72f5922f4d2128dd980` |
| `built/issuer-ml-dsa-87-TEST-KEY.public.pem` | `40a035ee6e9b2e9d1483b828d29d13dc15b5e932fcb81966000c9d57a7d8908d` |
| `built/issuer-ml-dsa-87-TEST-KEY.private.pem` | `782887c22ef4f50bf0bfa6d4935fa5ce0268510e75233680870476d53e51792b` |
| `built/rail-ed25519-TEST-KEY.public.pem` | `67287be75360ca078855ca165f9c4592275fa6e14206a4cab70ae14b99c4797f` |
| `built/rail-ed25519-TEST-KEY.private.pem` | `3c69ddb176d574f4ae1492cc6e5c0fde177753dbbef6b8f0c3cc22808df72840` |
| `built/policy.jcs.json` | `3f9af47c215be0ff0339d10d47716f904e1faf1181350e34b8016a650a8ce846` |
| `built/spend-receipt.json` | `2b7180aae0acad96c202a56ea7b8d85167ea551aedf4a3148c1d172b22c6389c` |
| `built/spend-receipt.cose.hex` | `aeef58904c95bb4cba5bc7cbf6a462fea7611fcdcc810fe008d2008ee71093ee` |
| `built/epoch-checkpoint.json` | `8ce94fdb36dd81bf910eebc3bd641ea7f892a4da9299a6654eec4f75c0bef5af` |
| `built/epoch-checkpoint.cose.hex` | `2f7a01a3b2dac4e8e160bcd1cd66b033c8bf10a06304f15a6137efc9b29db4bf` |
| `built/rail-extract.json` | `bd677d624072fba26f42aa2c2cd0a12c167ac95191e38b4a4a28172d799a1374` |
| `built/rail-extract-unreceipted.json` | `549affd11c3dc128c13ce71d3da2a1f15203eded254badc05bc89f33c00c4680` |
| `built/SYNTHETIC-ots-proof.hex` | `b126ea3e733c2d049fba58d49763cb302f16f490e422578f0fc88111d5b01364` |
| `built/SYNTHETIC-pinned-header.hex` | `28969b62cefa2746c6dc7519a04a71e6a06e0e386d300fd660782e3dcbeeaf6e` |
| `built/spend-receipt.hybrid.json` | `ce8fa388730729ec2bf4aa30108efb1ab71927b847a6e5ab2169dea5f44359fa` |
| `built/epoch-checkpoint.hybrid.json` | `025fd1d054d62205f47447769e1979f31195be23e07e4f28b8308109f7ae1416` |

The two hybrid rows are one hedged sample. A re-run produces different ML-DSA bytes that also verify, so those two hashes name this sample only.
