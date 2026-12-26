# PQ interop v3

Reference vectors for the Cedulon SHA-512 profile. Private keys are not
stored: every key is derived from SHA-256 of a `cedulon-pq-v3` label below.
Ed25519 and ML-DSA-87 signatures are deterministic, so regenerating writes
the same octets for every file. These vectors check Cedulon's rules only.
The files that carry x-t state windowStartMs, windowEndMs, accountId and
railId as fixed values of the vectors; they do not show how an auditor
chooses the scope.

## Tool

- Go 1.27 (`go` line of `tools/pq-interop/go.mod`), standard library only
- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/sha512

From the repository root, in this order:

1. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -set v3 -out ../../interop/pq/v3`
2. `node --experimental-strip-types tools/pq-interop/v3-expected.ts interop/pq/v3`
3. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v3`

`generate -set v3` writes `pins/<signer>.json`, the 18 single-object vector
files, the nine audit files, this file, and `SHA256SUMS`. `v3-expected.ts` writes each file's
`expected` member from the TypeScript reference and refuses any mismatch
with the table in `tests/pq-v3-vectors.ts`. `checksum` lists every other file under `v3`, by
relative path with `/` separators, sorted, LF line ends.

## File format

Each vector file is one JSON object with four members: `record`, `verify`,
`input`, and `expected`. A single-object file holds `evidence` and `caller`
in `input`. An audit file holds the call's arguments under their names:
`input` for `audit`, and `input`, `policy` and `records` for `auditHybrid`.

| `record` | `verify` | `input.evidence` | `input.caller` | `expected` |
| --- | --- | --- | --- | --- |
| `decision-record-classic` | `verifyDecisionRecord` | `record` (classic `SignedDecisionRecord`) | `issuer` (v3 signer pin name for `ed25519SpkiPem`), `sha512` (128 lowercase hex stated `decisionRecordHashSha512(record)`) | `{ verdict }` (`accepted` or `refused`) |
| `decision-record-sha512` | `verifyHybridDecisionRecordSha512` | `record` (hybrid wrapper or bare classic record) | `policy` (`{ issuerId, pins }` of v3 signer names) | `{ verdict }` or `{ verdict, code, detail }` |
| `checkpoint-sha512` | `verifyHybridCheckpointSha512` | `checkpoint` (hybrid wrapper) | `policy` (`{ issuerId, pins }` of v3 signer names; no `checkpointSlh`) | `{ verdict }` or `{ verdict, code, detail }` |
| `effect-extract-sha512` | `verifyEffectExtractSha512` | `extract` (Ed25519 SHA-512 `SignedEffectExtract`) | `signer` (v3 signer pin name for `ed25519SpkiPem`) | `{ verdict }`; for `neg-x-64hex.json`, `{ verdict, shapeRefusal }` (`verifyEffectExtractSha512` verdict and `effectExtractShapeRefusalSha512(extract.body)` as two separate members) |

## Seeds

Each seed is SHA-256 of the UTF-8 octets of its label.

| Signer | Ed25519 seed label | ML-DSA-87 seed label |
| --- | --- | --- |
| `classic` | `cedulon-pq-v3 classic ed25519 seed` | `cedulon-pq-v3 classic ml-dsa-87 seed` |
| `issuer` | `cedulon-pq-v3 issuer ed25519 seed` | `cedulon-pq-v3 issuer ml-dsa-87 seed` |
| `recovery` | `cedulon-pq-v3 recovery ed25519 seed` | `cedulon-pq-v3 recovery ml-dsa-87 seed` |
| `extract` | `cedulon-pq-v3 extract ed25519 seed` | `cedulon-pq-v3 extract ml-dsa-87 seed` |

## Pins

`pins/<signer>.json` holds `ed25519SpkiPem` and `mlDsa87SpkiPem`.

| Signer | Ed25519 SPKI DER SHA-256 | ML-DSA-87 SPKI DER SHA-256 |
| --- | --- | --- |
| `classic` | 206bbfc56b181035cc66e1ff7f3402f5fe5b40576843b4b4dccf1714d3f3d7d6 | 0c20ba0bae85204f85172dc3c029e5e02565d8811112744d803e3ed6d438914a |
| `issuer` | fef26d0a175a6c292f1ad912a0c319287f7da4e039df4abbda77b35a8e6252e7 | 399172e8287a9028cc764893543bdc312cc17a0fd8c33473675ea21dc31c8f0d |
| `recovery` | 9edfa558f169a7349a6abcf012928b3e50cebed88401ac96a12de82eaff4cb9e | 9fd51de3ca33cf5f2c7ced7cacd33fe25de4a36b720c9393ea735c92c6d6061a |
| `extract` | ac469612b45f68cb877ac63992d31f3f0652f86fceb3106042e9ed2e638aa019 | 757b13f60e82249202bf2635ae56e4d25e020f7cce73c68ae053f23c782c5512 |

## Single objects

| File | Object | Expected |
| --- | --- | --- |
| `c-last.json` | last classic decision record before the transition, with stated SHA-512 identity | `{"verdict":"accepted"}` |
| `k-t-epoch0-full.json` | checkpoint at the transition covering c-0 and c-last, epoch 0 | `{"verdict":"accepted"}` |
| `k-t-epoch0.json` | empty checkpoint at the transition, epoch 0 | `{"verdict":"accepted"}` |
| `k-t-full.json` | checkpoint at the transition covering c-last, epoch 1 | `{"verdict":"accepted"}` |
| `k-t.json` | empty checkpoint at the transition, epoch 1 | `{"verdict":"accepted"}` |
| `neg-bare.json` | classic half of t presented bare without a hybrid wrapper | `{"verdict":"refused","code":"pq-signature-missing","detail":"legacy-object"}` |
| `neg-mark-grammar.json` | k-t with a 64-hex lastClassicSha512 signed below the API | `{"verdict":"refused","code":"pq-suite-mismatch","detail":"checkpoint-transition-invalid"}` |
| `neg-mark-stripped.json` | k-t presented with its transition mark stripped | `{"verdict":"refused","code":"pq-suite-mismatch","detail":"claims"}` |
| `neg-pair-sha384.json` | decision record of the transition with a version 2 pair carrying a 48-octet digest | `{"verdict":"refused","code":"pq-suite-mismatch","detail":"pair-value"}` |
| `neg-pair-v1.json` | decision record of the transition with a version 1 pair | `{"verdict":"refused","code":"pq-suite-mismatch","detail":"pair-version"}` |
| `neg-stripped.json` | decision record wrapper with pqCoseHex omitted | `{"verdict":"refused","code":"pq-signature-missing","detail":"pq-absent"}` |
| `neg-t-64hex.json` | decision record of the transition with a 64-hex prevRecordHash signed below the API | `{"verdict":"refused","code":"pq-suite-mismatch","detail":"malformed-prev-record-hash"}` |
| `neg-x-64hex.json` | effect extract with a 64-hex effectHash signed below the API | `{"verdict":"refused","shapeRefusal":"malformed-effect-hash"}` |
| `recovery.json` | SHA-512 hybrid key-recovery decision record signed by the recovery pair | `{"verdict":"accepted"}` |
| `rotation.json` | SHA-512 hybrid key-rotation decision record linked to t | `{"verdict":"accepted"}` |
| `t-genesis.json` | SHA-512 hybrid decision record of the transition with null prevRecordHash | `{"verdict":"accepted"}` |
| `t.json` | SHA-512 hybrid decision record of the transition linked to c-last | `{"verdict":"accepted"}` |
| `x-t.json` | SHA-512 effect extract carrying the effect row for t | `{"verdict":"accepted"}` |

## Audits

| File | Audit | Result |
| --- | --- | --- |
| `neg-anchor-count.json` | range-start-full with no anchor records | `{"ok":false,"findings":[{"code":"checkpoint-total-mismatch","id":"anchor-count"},{"code":"checkpoint-total-mismatch","id":"anchor"},{"code":"checkpoint-head-mismatch","id":"anchor-head"}],"warnings":[],"guarantee":"conditional","anchorCoverage":"failed"}` |
| `neg-no-effect.json` | range-start without extract, trust, or settlements | `{"ok":false,"findings":[{"code":"decision-without-effect","id":"cedulon-pq-v3-t-nonce"}],"warnings":[{"code":"unauthenticated-extract","id":"extract"}],"guarantee":"conditional","anchorCoverage":"passed"}` |
| `neg-range-start.json` | range-start with prevRecordHash equal to the SHA-512 of c-0 | `{"ok":false,"findings":[{"code":"receipt-chain-break","id":"cedulon-pq-v3-t-nonce"}],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}` |
| `range-start-epoch0-full.json` | range 1 from k-t-epoch0-full with c-0 and c-last as anchor records | `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}` |
| `range-start-full-unpinned.json` | range-start-full without an anchorIssuer pin | `{"ok":true,"findings":[],"warnings":[{"code":"unauthenticated-issuer","id":"anchorRecords"}],"guarantee":"conditional","anchorCoverage":"passed"}` |
| `range-start-full.json` | range 1 from k-t-full with c-last as the anchor record | `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}` |
| `range-start-genesis.json` | range 1 of the ledger that starts at t-genesis, from k-t-epoch0 | `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}` |
| `range-start.json` | range 1 from empty k-t with prevRecordHash equal to the SHA-512 of c-last | `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}` |
| `range0-tail.json` | classic audit of c-0 and c-last under k-last-short | `{"ok":false,"findings":[{"code":"window-coverage","id":"cedulon-pq-v3-c-last-nonce"}],"warnings":[{"code":"unauthenticated-extract","id":"extract"}],"guarantee":"conditional"}` |
