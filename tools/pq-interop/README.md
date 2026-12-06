# PQ interop

Standard-library Go 1.27 tool. It signs the committed ML-DSA-87 vector and
verifies a hybrid receipt. It does not download modules.

`generate` writes `interop/pq/v1/` and the embedded probe constants. Ed25519
and ML-DSA seeds are SHA-256 of the labels in `PROVENANCE.md`. ML-DSA
signatures use `SignDeterministic` with an empty context, except the
wrong-context negative. The verifier parses both COSE_Sign1 envelopes,
rebuilds each Sig_structure from the protected header and payload bytes, and
checks the pinned keys, the pair digest, and the role. It does not read
`sigStructureHex`. It rejects non-canonical CBOR heads and lengths, refuses
a declared array, map, or string that exceeds the remaining input before
allocating, accepts a protected `crit` header on the same terms as Node
(a non-empty array of labels 1, 3, and 4, each present once; an empty
array is `cose-protected-header`), and requires wrapper version 1
with only the role member and `pqCoseHex`. The JSON number 1.0 is version 1.
The top-level value is the hybrid wrapper. The CLI does not read an
`evidence` member unless `-vector` is set. With `-vector`, that member is
the hybrid wrapper and the other vector members are not wrapper members.
An outer wrapper that also has `evidence` is still checked for its own
members. Evidence and pin files share one reader: at most 262144 bytes,
UTF-8 with no replacement, depth at most 64 counting the top-level value
as 0, and a repeated name keeps the last value. A number is the IEEE-754
value of its decimal, and overflow is ±infinity. Presented claims, and a
receipt's encoding, are checked the way Node checks them. A checkpoint's
encoding and a receipt's base64 signature copy are not acceptance conditions.
Hex longer than 131072 characters is refused before it is scanned. Public
PEM longer than 4096 characters is refused before it is parsed.

From the repository root, with the module cache kept inside this worktree:

```text
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . generate -out ../../interop/pq/v1 -probe-ts ../../packages/cose/src/pq-probe-vector.ts
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . verify -receipt ../../interop/pq/v1/node-hybrid-receipt.json -pins ../../interop/pq/v1/node-pins.json -role receipt
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . verify -vector -receipt ../../interop/pq/v1/go-vector.json -pins ../../interop/pq/v1/go-pins.json -role receipt
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . checksum -dir ../../interop/pq/v1
```

`go run -C` is the module directory. The repository root is not a Go module, so the tool is not `go run ./tools/pq-interop` from that root.

On Windows the same variables are set in the shell before `go run`. A
tampered receipt must exit non-zero. `verify` prints `ok receipt` on success.
