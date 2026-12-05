# Hybrid signature profile (phase 1)

This note is the wire, policy, and audit contract for Ed25519 + ML-DSA-87. It is
not a published draft. `auditWindows`, MCP, x402, and the CLI stay on the
classic entry.

## Wire

A hybrid receipt is exactly `{ "hybrid": 1, "receipt": <SignedReceipt>, "pqCoseHex": "<hex>" }`.
A hybrid checkpoint is the same shape with `checkpoint` in place of `receipt`.
No other member is accepted. The nested object keeps the classic shape, so a
legacy verifier reads `.receipt` or `.checkpoint` and ignores the wrapper.

The classic half is the existing COSE_Sign1: `alg` -19, content type
`application/cedulon-receipt+cbor` or `application/cedulon-checkpoint+cbor`,
no `cedulon-pair` label. The PQ half is an untagged COSE_Sign1 over the same
payload bytes, empty unprotected header, `alg` -50 (ML-DSA-87, RFC 9964).
Its protected map is `alg`, `kid`, content type, and the text label
`cedulon-pair`. That label is not in `crit`. Its value is exactly
`[1, [-19, -50], bstr]` where the bstr is SHA-384 of the entire presented
classic COSE_Sign1, signature included. The hash is of those original bytes.

`kid` is the first 8 bytes of SHA-256 over that algorithm's canonical SPKI DER.
Ed25519 signatures are 64 bytes. ML-DSA-87 signatures are 4627 bytes.
The signature is pure ML-DSA over `Sig_structure`, empty external AAD, empty
context. COSE -48 and -49 are refused.

`receiptHash`, `checkpointHash`, chain links, countersignature claim -70401,
witness commitments, and SCITT commitments stay on the classic bytes. The
receipt's base64 `signature` is the Ed25519 signature. A different valid PQ
signature over the same classic bytes does not change those identities.
Hash-only exports receive only the classic object.

## Policy

`createHybridPolicy` takes `{ mode: "hybrid", issuerId, receiptPairs, checkpointPairs }`.
Each role is a non-empty list of at most 32 `{ ed25519Spki, mlDsa87Spki }`
pairs. Pins are bounded public PEM or canonical padded base64 SPKI. The same
DER may repeat. Two different DERs that share a kid in one role and algorithm
are `hybrid-pin-invalid` / `kid-ambiguous`. The verifier selects one configured
pair whose two kids match the two protected headers, then checks both
signatures under that pair. A key carried on the evidence has no authority.
A mismatching `publicKeyPem` is visible to the caller and is not a hybrid
refusal: success is only `{ ok: true }`.

Configuration precedence:

1. Not an object, a mode other than `hybrid` (including `pq-only`), or a bad
   `issuerId` is `hybrid-policy-invalid`. Mode is decided before pins.
2. Pin shape, bounds, canonical DER, count, and kid collision are
   `hybrid-pin-invalid`. No probe and no native import.
3. A failed verification probe is `pq-unsupported-runtime`. No pin import.
4. A native type mismatch after that probe is `hybrid-pin-invalid` / `spki-type`.

On Node 24.22, `createPublicKey` accepts any 2592-byte ML-DSA-87 payload inside
the canonical envelope, so `spki-type` is not reached for a well-formed pin on
this runtime. A signature that does not verify is still `pq-signature-bad`.

Evidence precedence, after a real `HybridPolicy`:

1. Legacy classic object, or an otherwise-applicable wrapper with absent,
   undefined, or empty `pqCoseHex`: `pq-signature-missing`. A present
   `pqCoseHex` that is not a string, including null, a number, or an object,
   is `pq-signature-bad` / `pq-hex-type`. A wrong `hybrid` value is
   `pq-suite-mismatch` / `wrapper-version`.
2. Classic hex or COSE decode: `pq-suite-mismatch`, decoder detail kept.
3. PQ hex or COSE decode: `pq-signature-bad`, decoder detail kept.
4. Profile (algorithms, content type, extra labels, pair binding, payload
   equality, digest): `pq-suite-mismatch`.
5. Presented claims: `pq-suite-mismatch`.
6. No configured pair: `issuer-key-mismatch`.
7. PQ length other than 4627, then classic length other than 64, before any
   verifier call.
8. Classic signature, then the receipt's base64 copy, then the PQ signature.

Signing throws `cose-key-type`, `pq-unsupported-runtime`, `cose-key-mismatch`,
`pq-signer-failed`, `pq-suite-mismatch`, or `cbor-too-large`. Hybrid receipt
and checkpoint signing encode the claims once, measure those bytes against
the string and nested limits, and sign those same bytes. A failure returns
no container.
The PQ self-check rebuilds `Sig_structure` from the protected header and
payload that are written into the COSE. It does not verify a buffer the
signer callback can modify.
`pemPqSigner` accepts only the 54-byte seed PKCS#8 (Node's `PRIVATE KEY`
export), checks the type, and requires the derived SPKI to equal the supplied
public key. An expanded private key is outside this phase.

## Bounds

Each hex envelope is capped at 131072 characters before it is scanned.
CBOR stays at 65536 bytes, depth 16, 4096 array or map entries, and 16384
bytes per string. Public pin text is capped at 4096 characters before decode.
Ed25519 SPKI DER is 44 bytes. ML-DSA-87 SPKI DER is 2614 bytes, OID
2.16.840.1.101.3.4.3.19, parameters absent, unused bits zero. The check is
the whole prefix, not an OID substring. Private PEM text is capped at 512
characters. `issuerId` is 1 to 256 characters with no C0 control and no DEL.

## Presented files

An evidence file and a pin file are one JSON text. Both verifiers admit the
raw bytes before any member is used.

The size, the UTF-8 check, the depth, and the top-level shape apply to
evidence presented as bytes or a file. TypeScript reads those bytes through
`readPresentedJson`. `verifyHybridReceipt` and `verifyHybridCheckpoint` take
an object the caller has already parsed. A byte limit cannot apply to an
object. Read a file through `readPresentedJson` before those functions.

The file is at most 262144 bytes. A longer file is refused, and no member of
it is read.

The bytes are UTF-8. An ill-formed sequence, including an overlong form, is
refused. The decoder does not replace those bytes with U+FFFD. A leading
EF BB BF is U+FEFF. It is not stripped and it is not JSON whitespace, so the
text is refused.

The top-level value is depth 0. Each value inside an array or object is one
level deeper than the array or object that contains it. A value whose depth
is greater than 64 is refused, including a value inside a member the verifier
does not read. Sixty-three ignored arrays nested directly under the role
object, the innermost one empty, put that array at depth 64, and it is
accepted. A 0 inside that array is depth 65 and is refused.

A repeated member name keeps the last value, in an evidence file and in a
pin file.

A number is the IEEE-754 binary64 value of its decimal, the same value
`JSON.parse` produces. An exponent that overflows that format is ±infinity.
A non-finite number used as a version or a claim is refused. -0 and 0 are
one claim value.

The top-level value of an evidence file is the hybrid wrapper. The Go CLI
does not read an `evidence` member of that wrapper. `-vector` selects the
vector format: the file's `evidence` member is the hybrid wrapper, and the
other members of the vector file are not wrapper members. A hybrid wrapper
that also has an `evidence` member is refused for that extra member.

A pin file uses the same reader. `ed25519SpkiPem` and `mlDsa87SpkiPem` are
strings. The PEM and base64 bounds apply after the file has been admitted.

## Probes

Verification and signing each run one capability probe per process and cache
the failure as well as the success. The verification probe uses the Go
vector compiled into `@cedulon/cose` (`pq-probe-vector.ts`). It does not read
a fixture path. The signing probe generates one ML-DSA-87 key, signs
`cedulon-pq-sign-probe-v1`, and checks length 4627. Classic callers and
verification-only callers do not generate a signing key. Importing the
package does not probe.

There is no environment variable for the probe. A test process may call
`setPqProbeFaultForTests("verify" | "sign" | "both")` before the first
attempt. The value is read once, cached with the attempt, and is not a
production switch. `.env.example` does not list it.

## Audit

`audit(input)` and `audit(input, { mode: "classic" })` are the classic entry.
Any other policy goes through `createHybridPolicy`. Precedence is the policy,
then the verification probe, then the evidence. `hybrid-policy-invalid` is
reported as `presented-object-malformed` with detail `hybrid-policy-invalid`.
`hybrid-pin-invalid` is `trust-key-unreadable` with detail `hybrid-pin-invalid`.
A failed probe is one finding, `pq-unsupported-runtime`, and the evidence is
not read.

After a live policy, a present `issuerTrust` is `presented-object-malformed`
with detail `hybrid-issuer-trust`, and a present `profile` is the same code
with detail `hybrid-profile`. When both are present, `issuerTrust` is the one
finding. The issuer root is the role lists on the policy. Receipts answer to
`receiptPairs`. Checkpoints, the anchor, and an attached witness body answer
to `checkpointPairs`.

No receipts, no checkpoints, no anchor, and no inclusion checkpoint body is
`presented-object-malformed` with detail `hybrid-evidence-empty`. Settlements
alone do not count. The existing count caps stay. A further budget of 64 Mi
hex characters covers classic `coseHex` and `pqCoseHex` on those issuer
envelopes, including the anchor and attached witness checkpoint bodies, and
excludes the witness COSE. Crossing it throws `audit-too-large` on the
`hybrid-hex` axis before a decode.

The hybrid layer judges only the post-quantum half of each object: the
wrapper, alg -50, the `cedulon-pair` header bound to the exact classic COSE
bytes, the role, and the pinned pair named by both kids. Each distinct PQ half
is verified once per policy. The classic object of an accepted wrapper goes,
by reference, to the classic audit pinned to the policy's Ed25519 keys. A
refused object is left out, with one PQ finding. The classic audit then
answers every classic question as it does without a policy, so for data
whose every PQ half verifies the hybrid report is the classic report. The
exceptions are an empty submission; `receipts` or `checkpoints` that is not
a list, which is `presented-object-malformed` with detail `not-array` under
its own name where the classic audit gives its generic input failure (both
fail); and the bounds: the hex budget below,
and the data walk, where an object or array nested deeper than 256
levels, more than 4,000,000 objects, or an array longer than 4,000,000 entries throws `audit-too-large`
on the `hybrid-depth`, `hybrid-objects` or `hybrid-array-length` axis
before anything is read. PQ findings come first
in the report. The four PQ codes are appended to finding-object version 1,
after `presented-object-malformed`. The version stays 1. The published
guarantee sentence is unchanged. A hybrid refusal still sets `guarantee` to
conditional, including `pq-unsupported-runtime`.

Witness envelopes and proofs stay classic. An attached hybrid body is judged
like any checkpoint. An attached classic body stays only when its exact COSE
bytes are those of a checkpoint whose PQ half verified in the same window; any
other classic body is `pq-signature-missing` and is removed before the classic
audit reads the record. Each body is read once, and the value judged is the
value the classic audit receives.

The hybrid audit takes data, and checks it before anything else: plain
objects (prototype `Object.prototype` or `null`), arrays with only indices
and `length`, and primitives, each member an own data property with a string
key, with no proxy, accessor, or function. JSON input
parsed in the same JavaScript realm always passes; data parsed in another
realm has that realm's prototypes and must be parsed again, or cloned, here. Any other input is `presented-object-malformed` with detail
`not-data`, before any member is read, so no caller code runs during the
audit and every value read is the value judged. An inclusion record or body
that is not an object carries no checkpoint and is read the way the classic
audit reads it.

`checkHybridPresentedForm` is form only. It does not probe and does not take
pins, so it runs where ML-DSA verification does not. `checkPresentedForm` is
unchanged.

## Go gate

The tool is `tools/pq-interop`, module `cedulon.local/pq-interop`, Go 1.27,
standard library only (`crypto/mldsa`, `crypto/ed25519`, `crypto/x509`).
The repository root is not a Go module, so the tool is run with `-C`.
No module download. Run this on a machine that has Go 1.27; CI does not.

```text
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go run -C tools/pq-interop . verify -receipt ../../interop/pq/v1/node-hybrid-receipt.json -pins ../../interop/pq/v1/node-pins.json -role receipt
```

`verify` parses both COSE envelopes, rebuilds each Sig_structure from the
protected header and payload, and does not trust `sigStructureHex`.
`go-vector.json` carries that field as `00` on purpose.
It applies Node's presented-object checks for receipts and checkpoints:
hash grammar, canonical claim equality, the receipt nonce, and encoding
`cose` on a receipt. As the core draft states (Changes since -05),
`encoding` is not read on a checkpoint, and the receipt's base64
signature copy is an unsigned surface, not an acceptance condition.
A hex envelope longer than 131072
characters is refused before the characters are scanned. A public PEM longer
than 4096 characters is refused before PEM decode. The JSON number
`1.0` is version 1. Evidence files and pin files are admitted as described
in Presented files, before a member is used. `node-hybrid-receipt.json` is
the hybrid wrapper. `go-vector.json` and a `neg-*.json` file whose top level
is the vector envelope are read with `-vector`. `neg-outer-evidence.json` is
the hybrid wrapper plus an `evidence` member, and it is read without `-vector`.
Negatives in `interop/pq/v1/neg-*.json` include valid signatures over the
offending input (wrong context, COSE -48, COSE -49, the checkpoint content
type, a digest that does not match, and `crit` naming label 99) and
encoding or wrapper defects: a non-canonical array head, a non-canonical
byte-string length, a truncated array, map, or string whose declared size
exceeds the following bytes, `hybrid` other than 1, and an extra wrapper
member. `crit-content-type.json` is a positive receipt whose protected
headers carry `crit: [3]`. `hybrid-one-point-zero.json` is a positive receipt
whose `hybrid` member is the JSON number 1.0. The Go verifier rejects
non-canonical heads and lengths, bounds a declared array, map, or string
against the remaining input before allocating, accepts the same `crit` forms
as Node, and checks the wrapper version and member set.

Worktree caches, so the gate does not write outside the tree:

```text
GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp
```
