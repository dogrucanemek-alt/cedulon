# SCITT envelope for a Cedulon checkpoint

This directory is not part of any published package. It does not change
Cedulon checkpoints, receipts, or any file under `packages/`. A Cedulon
epoch checkpoint stays a bare, untagged COSE_Sign1. The code here wraps
those bytes as a tagged COSE_Sign1 and can issue a tagged inclusion
receipt over a fixed eight-leaf log.

`envelope.ts` builds and checks the two messages. `make-vectors.ts`
writes one vector set. `tests/scitt-envelope.test.ts` reads that set and
does not generate it again.

## Provenance

| | |
|---|---|
| Generator | `interop/scitt/make-vectors.ts` |
| Base commit named for this set | `7db5f99` |

The generator creates three Ed25519 keys for the process: an issuer, a
log, and one other key. It writes the public PEM files only. Private
keys are not stored. The keys are test keys for this set. The files
under `v1/` are already in the repository; that set is the reference.
`manifest.json` sets `stability` to `append-only`. Here that means
those `v1/` bytes are not revised in place.

The command below is how `v1/` was made. Running it again draws new
keys and overwrites every file under `v1/`, `manifest.json`, and
`SHA256SUMS` in place, still labelled `v1`. It is not a verification
step; if it was run on a checkout, `git checkout -- interop/scitt`
restores the reference set. A revised set belongs in a new version
directory, which this generator does not write.

It was run once, after `npm run build:packages`:

```bash
node --experimental-strip-types interop/scitt/make-vectors.ts
```

## Checkpoint inside the payload

Each `payload.bin` is one bare Cedulon checkpoint COSE, produced by
`buildCheckpointClaims` and `signCheckpoint`:

| field | value |
|---|---|
| epoch | 1 |
| startMs | 0 |
| endMs | 86400000 |
| receipts | none (`receiptCount` 0, `chainHeadHash` null, `totals` `{}`) |
| prevCheckpointHash | null |

On `valid-outer-inner-checkpoint-wrong-key` that checkpoint is signed by
the other key. Every other vector signs it with the issuer key. The
Signed Statement around it is signed by the issuer key in every vector.

## Layout

```
manifest.json
SHA256SUMS
v1/<vector-id>/
  statement.cose
  payload.bin
  receipt.cose
  issuer-key.pub
  log-key.pub
  expected.json
```

`SHA256SUMS` lists every file under `v1/`. Paths are relative to this
directory. Two spaces separate the digest and the path.

| id | result | failure_code |
|---|---|---|
| `valid-ed25519` | VALID | — |
| `fail-tampered-path` | INVALID | `TAMPERED_INCLUSION_PATH` |
| `fail-unsupported-vds` | INVALID | `UNSUPPORTED_VDS` |
| `fail-bad-statement-sig` | INVALID | `BAD_STATEMENT_SIGNATURE` |
| `fail-bad-receipt-sig` | INVALID | `BAD_RECEIPT_SIGNATURE` |
| `valid-outer-inner-checkpoint-wrong-key` | VALID | — |

`valid-outer-inner-checkpoint-wrong-key` is VALID at this layer. Its
`cedulon_inner_checkpoint.verifies_under_issuer_key` field is false.
Every other vector sets that field to true. A reader that does not know
the field leaves it unread.

## What the messages contain

Signed Statement protected header, deterministic CBOR:

`{1: -19, 3: "application/cedulon-checkpoint+cbor", 4: kid, 15: {1: iss, 2: sub}}`

`iss` is `https://test-vectors.cedulon.invalid`. `sub` is
`urn:cedulon:test-vectors:scitt:v1:<vector-id>`. The unprotected header
is an empty map. The payload is the checkpoint bytes. The message is
prefixed with CBOR tag 18 (`0xd2`).

`kid` is the first 8 bytes of SHA-256 of the signer's SPKI DER, the same
value `kidFromPublicKeyPem` returns.

Receipt protected header:

`{1: -19, 4: kid, 15: {1: iss, 2: sub}, 395: vds}`

`vds` is 1, except `fail-unsupported-vds`, where it is 2. The unprotected
header is `{396: {-1: [bstr]}}`. That bstr is CBOR
`[tree_size, leaf_index, [audit path]]`. The payload slot is nil. The
signature is over the Sig_structure whose payload is the Merkle root.

The log entry for a statement is SHA-256 of the complete tagged
statement bytes. The tree has size 8. The statement's entry is at index
2. Filler entry `i` is SHA-256 of the ASCII string
`cedulon scitt test vectors v1 :: <vector-id> :: filler leaf <i>`.
Leaf and node hashes use `rfc9162LeafHash`, `rfc9162Root`, and
`rfc9162InclusionProof` from `@cedulon/checkpoint`.

`expected.json` records `alg` as `Ed25519` and `alg_code` as `-19`.
That name is the one a scitt-cose build reports when it maps code point
-19 to `Ed25519`.

## Checks

`verifySignedStatement` and `verifyReceipt` return `{ ok: false, code }`
for input they reject. They do not throw on that input.

`fail-tampered-path` keeps the log `kid` and flips an audit-path byte.
`fail-bad-receipt-sig` is signed by the other key, so its `kid` is that
key's. The receipt payload is nil, and both cases fail a signature check
over the rebuilt root. `verifyReceipt` uses the `kid` to choose
`TAMPERED_INCLUSION_PATH` or `BAD_RECEIPT_SIGNATURE`.

## Verify

The frozen vectors are already in this repository, under `v1/`.
Verifying them does not require the generator to have run. From the
repo root:

```bash
npm run test:interop-scitt
```

That builds the packages and runs `tests/scitt-envelope.test.ts` only.
The same file is on `npm run test:all`. It is not on `npm run test:pre-release`.

```bash
pip install "git+https://github.com/action-state-group/scitt-cose@233ad45c60032f0a9aa3735b466e7aa9c1bcdc45"
python -m scitt_cose.vectors interop/scitt
```

The 0.5.0 release does not accept alg -19, and every vector fails under it.

The Python runner reads `manifest.json` and each `expected.json`. It
checks the payload digest, that `leaf_entry` is SHA-256 of
`statement.cose`, the statement signature and the statement header
fields it knows, the receipt verdict, and, when the receipt is valid,
the root, `tree_size`, and `leaf_index`. It does not check
`cedulon_inner_checkpoint`.
