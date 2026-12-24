# PQ interop

Standard-library Go 1.27 tool. It signs the committed ML-DSA-87 vector and
verifies a hybrid receipt. It does not download modules. The code is the
`runner` package; `main.go` runs it without an SLH-DSA verification, and the
separate module `tools/pq-interop-slh` runs it with one.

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

`generate -set v2` writes `interop/pq/v2/`: `pins/<signer>.json` for the
eleven signers, each record directory of the generator table in `v2.go`,
`PROVENANCE.md`, and `SHA256SUMS`. Every v2 key is derived from SHA-256 of a
label that `v2/PROVENANCE.md` lists. `generate` without `-set` writes v1 as
before. Each single-record directory's `node-positive.json` is the positive
record signed again by the Node reference with a hedged ML-DSA-87 signature;
`sign-node-vector.ts` writes it only where it is absent. The dispute chains
and the sealed files are all Go-generated and have no `node-positive.json`. Each v2 vector file
states its own `expected`; the TypeScript reference writes it, and
`checksum` runs last:

```text
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . generate -set v2 -out ../../interop/pq/v2
node --experimental-strip-types tools/pq-interop/sign-node-vector.ts
node --experimental-strip-types tools/pq-interop/v2-expected.ts interop/pq/v2
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . checksum -dir ../../interop/pq/v2
```

`generate -set v3` writes `interop/pq/v3/`: `pins/<signer>.json` for the four
v3 signers (`classic`, `issuer`, `recovery`, `extract`), the 18 single-object
SHA-512 profile vector files, the nine audit files, `PROVENANCE.md`, and
`SHA256SUMS`. Every v3 key is derived from SHA-256 of a `cedulon-pq-v3` label;
all signatures are deterministic Ed25519 and ML-DSA-87, so regenerating
reproduces every byte. TypeScript runs all 27 vector files. The Go runner
runs 16 of them: the single-object files except the two extract files.
`-probe-ts` with `-set v3` is a usage error. `v3-expected.ts` writes each
file's `expected` member from the TypeScript reference (refusing any
mismatch with the table in `tests/pq-v3-vectors.ts`), and `checksum` runs last:

```text
GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -set v3 -out ../../interop/pq/v3
node --experimental-strip-types tools/pq-interop/v3-expected.ts interop/pq/v3
GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v3
```

`checksum -dir` lists every file under the directory, at any depth, except
the top-level `SHA256SUMS`, by relative path with `/` separators, sorted.

`verify -record <record>` checks one v2 vector file of `erasure-record`,
`disclosure-record`, `dispute-opening`, `recipient-retention`,
`rail-extract`, `effect-extract`, `manifest`, `decision-record`, `inclusion`,
`countersign`, `blinded-holder`, or `checkpoint-slh`, or one v3 vector file
of `decision-record-classic`, `decision-record-sha512`, or
`checkpoint-sha512`. `-receipt` names the file and `-pins` the
v2 or v3 `pins` directory; the signer names in the file's `caller` select the pin
files. The v2 checks are those of `verifyErasureRecord`,
`verifyDisclosureRecord`, `verifyHybridDisputeOpening`,
`verifyHybridRecipientRetention`, `verifyHybridRailExtract`,
`verifyHybridEffectExtract`, `verifyHybridManifest`,
`verifyHybridDecisionRecord`, `verifyHybridInclusionEnvelope`,
`verifyHybridCounterSignature`, and `verifyHybridHolderPresentation`, in their
order and with their refusal codes, under the `receipt` pair role; the content
type is the record's own. The countersignature and the witness envelope carry
their ML-DSA-87 half beside the classic one (`counterPqCoseHex`,
`witnessPqCoseHex`); an extract's PQ half signs the RFC 8785 octets of `body`
with its pair digest over the anchored extract octets; the holder's ML-DSA-87
key is read from claim -71101 of the credential the issuer's pair verified,
never from `cnf`. The
file's `expected` is not read. For v2 records, stdout is `{"verdict":"accepted"}` (exit 0) or
`{"code":"<code>","verdict":"refused"}` (exit 1); the Go detail of a refusal
is on stderr.

The three v3 `-record` values check the SHA-512 profile single-object files:

- `decision-record-classic`: `verifyDecisionRecord(record, issuerPem)` and
  `decisionRecordHashSha512(record) === sha512` (boolean verdict: stdout
  `{"verdict":"accepted"}` on exit 0 or `{"verdict":"refused"}` on exit 1).
- `decision-record-sha512`: `verifyHybridDecisionRecordSha512` (`@cedulon/core/sha512`)
  under the `receipt` pair role, with pair version 2 (`[2, [-19, -50], SHA-512(classic)]`)
  and 128-hex hash claims.
- `checkpoint-sha512`: `verifyHybridCheckpointSha512` (`@cedulon/checkpoint/sha512`)
  under the `checkpoint` pair role (`-role receipt` exits 2), with pair version 2,
  128-hex hash claims, and the optional `transition` claim (`-70113`).

For `decision-record-sha512` and `checkpoint-sha512`, a refusal prints
`{"code":"<code>","detail":"<detail>","verdict":"refused"}` on stdout (exit 1)
and `pq-interop: <code>: <detail>` on stderr. The v3 effect-extract files
(`x-t.json`, `neg-x-64hex.json`) are verified by TypeScript only and have no
`-record` value. `verify -record` with `decision-record-classic`,
`decision-record-sha512` or `checkpoint-sha512` exits 2 for an extract file.
The default, `receipt`, exits 1 for it. The nine audit files are run by
TypeScript only. One of them given to `verify` with otherwise valid arguments
is a usage error (exit 2, nothing on stdout) that says the file is an audit
file which the TypeScript reference runs. The file is known by its content,
not by its name, on the default path, with `-vector`, and with a v3 `-record`
value. `-record range-audit-sha512` and `-record range-audit-classic` are
unknown kinds.

`-role checkpoint` (for receipt-role records), `-vector`, another record name, and a file
that is not a vector of the record, or whose pins cannot be read, exit 2 with
nothing on stdout.

`verify -record checkpoint-slh` checks a hybrid checkpoint and its optional
SLH-DSA signature the way `verifyHybridCheckpoint` does, under the
`checkpoint` pair role (`-role receipt` exits 2): the nine hybrid steps, then,
where the policy names `slhPins`, the absent and required outcomes and the
object's steps S1 to S8 of the SLH-DSA checkpoint design note: its members,
version and hex; the COSE decode, the labels, `alg`, the content type and
payload equality; the shape of `cedulon-slh-pair` and its SHA-384 digest of
the classic octets; the `kid` as SHA-256 of the pinned SPKI DER; the key's
parameter set against `alg`; and the signature length. Each `slhPins` name
selects a pin file holding `slhDsaSpkiPem` and `akpCoseKeyHex`; the SPKI is
read by its fixed 18-octet prefix, not by `crypto/x509`, and the AKP `pub`
must equal the SPKI's last 64 octets. The standard library has no SLH-DSA, so
the signature itself (S9) is not checked: a file that passes every other step
exits 3 with nothing on stdout (structure checked, SLH-DSA signature not
checked). Of the fourteen `checkpoint-slh` files, `positive-sha2.json`,
`positive-shake.json`, `neg-signature-sha2.json`, and
`neg-signature-shake.json` exit 3; the ten others give their `expected`. The
differential test accepts status 3 for those four files only, and fails it
where `CEDULON_REQUIRE_SLH=1`.

`tools/pq-interop-slh` is a separate Go module, so that this one keeps the
standard library only. It pins and vendors `github.com/cloudflare/circl`
v1.6.5 and builds this runner with S9: CIRCL's `sign/slhdsa`, pure SLH-DSA
with the empty context string over the object's ToBeSigned octets, under the
pinned key, for SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s. Its binary takes
the same arguments; it decides the four files as well (status 0 or 1, a
refused signature being `pq-signature-bad` / `slh-verify`) and never exits
3. Where it is built, the differential test runs it on every
`checkpoint-slh` file: status 3 fails for each, its result on the ten others
must equal this runner's, and `CEDULON_REQUIRE_SLH=1` passes.

```text
GOTOOLCHAIN=local GOPROXY=off go build -C tools/pq-interop-slh -o ../../build/pq-interop-slh .
build/pq-interop-slh verify -record checkpoint-slh -receipt interop/pq/v2/checkpoint-slh/positive-sha2.json -pins interop/pq/v2/pins
```

```text
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . verify -record erasure-record -receipt ../../interop/pq/v2/erasure-record/positive.json -pins ../../interop/pq/v2/pins
```

`dispute -case <file> -pins <dir>` checks one `v2/dispute` chain the way
`verifyDisputeHybrid` does: the hybrid opening under the caller's `roots`,
the disclosure record under `policy` with that opening (its `openingHash`
over the opening's classic octets, the dispute id, the recipient among the
opener, the parties and the arbiter, and each disclosed claim against the
opening's rows and the control-field table), then the retention statement
under the caller's `recipientPolicy`, bound by `disclosureHash` to the
record's classic octets. A statement no pair of `recipientPolicy` signs, or
a statement without a `recipientPolicy`, is `retention-signature`; a
retained claim no check of the opening reads is the finding
`recipient-claims-exceed-check`. stdout is the report as one JSON object
with sorted keys: `findings` and `warnings` as code lists, `guarantee`, `ok`,
and `refused` only when the report has a refusal. The exit status follows
`ok`: 0 when it is true, 1 when it is false, for a refusal and for a report
with findings and no refusal alike. The Go detail is on stderr. A usage
error, a file that is not a dispute vector, and pins that cannot be read
exit 2 with nothing on stdout.

```text
GOTOOLCHAIN=local GOPROXY=off GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp go run -C tools/pq-interop . dispute -case ../../interop/pq/v2/dispute/positive.json -pins ../../interop/pq/v2/pins
```

`go run -C` is the module directory. The repository root is not a Go module, so the tool is not `go run ./tools/pq-interop` from that root.

On Windows the same variables are set in the shell before `go run`. A
tampered receipt must exit non-zero. `verify` prints `ok receipt` on success.
