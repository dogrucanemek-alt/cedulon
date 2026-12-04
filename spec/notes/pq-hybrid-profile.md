# Hybrid signature profile (phase 1)

This note is the wire and policy contract for Ed25519 + ML-DSA-87. It is not
a published draft. Audit integration and a presented-form change are out of
this phase.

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
and checkpoint signing measure the CBOR payload against the string and nested
limits before either signer is called. A failure returns no container.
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
Negatives in `interop/pq/v1/neg-*.json` include valid signatures over the
offending input (wrong context, COSE -48, COSE -49, the checkpoint content
type, a digest that does not match, and `crit` naming label 99) and
encoding or wrapper defects: a non-canonical array head, a non-canonical
byte-string length, a truncated array, map, or string whose declared size
exceeds the following bytes, `hybrid` other than 1, and an extra wrapper
member. `crit-content-type.json` is a positive receipt whose protected
headers carry `crit: [3]`. The Go verifier rejects non-canonical heads and
lengths, bounds a declared array, map, or string against the remaining
input before allocating, accepts the same `crit` forms as Node, and checks
the wrapper version and member set.

Worktree caches, so the gate does not write outside the tree:

```text
GOCACHE=build/go-cache GOMODCACHE=build/go-mod GOTMPDIR=build/go-tmp
```
