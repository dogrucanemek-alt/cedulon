# PQ interop v1

Reference bytes for the Cedulon hybrid profile. Private keys are not stored.
Regenerating `generate` with the same Go release reproduces these bytes:
ML-DSA signatures are FIPS 204 deterministic, and both seeds are SHA-256
of the labels below.

## Tool

- Go go1.27.0 windows/amd64
- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/sha512
- command: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -out ../../interop/pq/v1 -probe-ts ../../packages/cose/src/pq-probe-vector.ts`
- verify: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . verify -receipt ../../interop/pq/v1/node-hybrid-receipt.json -pins ../../interop/pq/v1/node-pins.json -role receipt`
- checksum: `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v1`

The Node receipt is signed by `tools/pq-interop/sign-node-vector.ts` after
`npm run build -w @cedulon/cose` and the receipt and checkpoint builds.
That signature is hedged, so the command is not a second generator of
these Go bytes. Run it only to replace the Node vector, then `checksum`.

## Seeds

- Ed25519: SHA-256 of `cedulon-pq-v1 ed25519 seed`
- ML-DSA-87: SHA-256 of `cedulon-pq-v1 ml-dsa-87 seed`
- ML-DSA-65 (COSE -49 negative only): SHA-256 of `cedulon-pq-v1 ml-dsa-65 seed`
- ML-DSA-44 (COSE -48 negative only): SHA-256 of `cedulon-pq-v1 ml-dsa-44 seed`
- wrong-context string: `cedulon-pq-v1-context`

## Pins

Ed25519 SPKI DER SHA-256: 586da6b3c8847b9ff43521c85a351a78c474a97a12d2492b795aec63ea718fba

ML-DSA-87 SPKI DER SHA-256: 55930c5ec65f10d4607c8ec21de9d4c98e30f5b1cddd4185488df6a91ab08cae

The PEM texts are `go-pins.json`. `go-vector.json` carries a
`sigStructureHex` of `00`. The verifier rebuilds each Sig_structure
from the protected header and payload it parses and does not read that
field. `probe.json` is the ML-DSA-87 public key, the PQ Sig_structure,
and the deterministic signature, which the Node package embeds.

## Negatives

Profile negatives are valid signatures over the offending input. The
classic receipt bytes of those files are the positive receipt.
Encoding negatives keep that signature and change only a CBOR head
or a declared length. Truncation negatives declare an array, map, or
string longer than the bytes that follow. Wrapper negatives change
`hybrid` or add a member. `neg-crit-unknown.json` is a valid
signature whose crit names label 99. `neg-crit-empty.json` is a valid
signature whose crit is an empty array. `crit-content-type.json` is a
positive receipt: both protected headers carry crit [3], which Node
accepts. `hybrid-one-point-zero.json` is `go-hybrid-receipt.json`
with the JSON number 1.0. `neg-claims-amount.json` changes the presented
amount. `neg-receipt-encoding.json` sets encoding to json.
`signature-copy-ignored.json` changes the base64 signature copy and
is accepted: the copy is an unsigned surface, not an acceptance condition.
`neg-checkpoint-claims.json` changes the presented receiptCount.
`neg-pq-hex-too-long.json` carries 131074 characters that are not hex,
so the character cap refuses it before a CBOR size check.
`neg-outer-evidence.json` adds a valid evidence member to the wrapper.
`neg-spki-bound-pins.json` prefixes the Ed25519 PEM with 4096 `#`
characters. Expected Node refusals are the `expected` member when
that member is present.
