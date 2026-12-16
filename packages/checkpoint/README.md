# `@cedulon/checkpoint`

Epoch checkpoints (totals, chain head, previous hash) and an in-process
transparency log stub.

```ts
import { buildCheckpointClaims, signCheckpoint } from "@cedulon/checkpoint";

const claims = buildCheckpointClaims(1, receipts, startMs, endMs, null);
const checkpoint = signCheckpoint(claims, privateKeyPem, publicKeyPem);
```

`signHybridCheckpoint` / `verifyHybridCheckpoint` add an ML-DSA-87 COSE_Sign1
over those same classic bytes. `checkpointHash` remains SHA-256 of the classic
`coseHex`. Inclusion proofs are unchanged and do not cover `pqCoseHex`.

`signCheckpointSlh(checkpoint, slhSigner)` makes the optional SLH-DSA
signature of a hybrid checkpoint, a separate `CheckpointSlhSignature` over
the classic payload, bound to SHA-384 of the exact classic COSE_Sign1. The
hybrid checkpoint itself does not change. `verifyHybridCheckpoint(evidence,
policy, slh)` takes that object as a third argument. Under a policy without
`checkpointSlh` it is not read, and the result is the result without it.
Under a policy with `checkpointSlh`, the hybrid checkpoint is verified first,
and then the object, against the classic octets that verification returned.
`coseHex` is read once. When the policy has `required: true`, a call without
the object is `slh-absent`. A presented object that fails is refused even
when it is not required.

## Inclusion receipts

New receipts from `MemoryTransparencyService.register` use the RFC 9162
Merkle Tree Hash (Section 2.1): leaf `HASH(0x00 || entry)`, interior
node `HASH(0x01 || left || right)`. A new receipt carries:

```ts
{
  statementHash, // SHA-256(statement); COSE label 1 (signed)
  index,         // COSE label 2 (signed)
  treeHead,      // COSE label 3 (signed)
  treeSize,      // COSE label 4 (signed); unsigned copy must match
  alg: "rfc9162-sha256", // COSE label 5 (signed); unsigned copy must match
  leafHash,      // HASH(0x00 || statement); beside the COSE; compared when present
  inclusionProof: { leafIndex, siblings, alg: "rfc9162-sha256", treeSize },
  issuerPublicKeyPem,
  coseHex,
}
```

The log-signed payload is the five-entry map above. `leafHash` is not
signed; when present it is recomputed from the candidate and compared.
The inclusion proof's `alg` and `treeSize` must equal the signed values.
A proof with `treeSize` greater than `2^32 - 1` is refused.
`applyInclusionProof` throws `inclusion-proof` for an RFC 9162 proof
(that helper is the legacy pad-even walk). Verifiers at 0.17.0 and
earlier do not verify a five-entry receipt.

```ts
import { verifyInclusion, verifyInclusionDetailed } from "@cedulon/checkpoint";

const ok: boolean = verifyInclusion(receipt, candidateHex, witnessKey);
const detailed = verifyInclusionDetailed(receipt, candidateHex, witnessKey);
// { ok: boolean, legacyTree: boolean }
```

`verifyInclusion` stays a boolean. Call `verifyInclusionDetailed` when
you need `legacyTree`. `legacyTree` is true when the signed payload is
the three-entry (-00) map and that walk was selected; false when the
payload is five-entry or cannot be read. A three-entry receipt must
omit unsigned `alg` and `treeSize`. An unknown `alg` is refused.

Repository: https://github.com/dogrucanemek-alt/cedulon

## Retention and count audience

Three optional signed claims may sit beside the structural ones. Spend
receipts are unchanged: a receipt still has its twelve labels. The new
claims are inside the checkpoint COSE_Sign1 payload, so the issuer
signature covers them. Where a pq-hybrid wrapper signs that same payload,
the PQ half covers them too; this package does not add a second signature.

Absent claims are omitted. They are not encoded as null, and they are
not redactable. `redactCheckpointTotals` withholds totals only.

| Claim | Label | Rule |
| --- | --- | --- |
| `retentionUntilMs` | -70108 | Safe integer. Below `endMs` is the finding `retention-before-window-end`. The checkpoint still verifies |
| `disputePeriodMs` | -70109 | Non-negative safe integer, the dispute period the issuer assumed. Anything else is the refusal `dispute-period-invalid` |
| `countAudience` | -70110 | `public`, `parties`, or `auditor`. Anything else is the refusal `count-audience-invalid` |

The verifier takes `disputePeriodMs` with no default, and `verifierRole`
(`public`, `parties`, or `auditor`). The audience order is public, then
parties, then auditor. An auditor may read a `parties` count. Only a
`public` count is open to every role.

`retention-short` is a finding when
`retentionUntilMs < endMs + max(caller disputePeriodMs, issuer disputePeriodMs)`,
and only when at least one of those periods is known. A caller period that
is not a non-negative safe integer is not known, and zero is not put in its
place. Equal to `endMs`, and equal to `endMs` plus that period, are not
short. One millisecond under the sum is short.

| Result | When |
| --- | --- |
| `retention-before-window-end` | finding; stated retention is below `endMs` |
| `retention-short` | finding; stated retention ends before `endMs` plus the known dispute period |
| `retention-unstated` | warning; `requireRetention: true` and the claim is absent. The guarantee is conditional |
| `count-audience-unstated` | warning; `requireCountAudience: true` and the claim is absent |
| `count-audience-exceeded` | warning; `verifierRole` is outside the stated audience |
| `count-audience-invalid` | refusal at sign and decode; not an audit finding |

`requireRetention: false` and `requireCountAudience: false` ask for nothing.
A checkpoint without these claims, audited without the new options, produces
the same report as before. A single audit and a run of consecutive windows
both apply the rules to every checkpoint in the run. `verifyCheckpointIgnoringFurtherLabels` checks the seven structural
claims and does not read these three. A true result attests only
`epoch`, `startMs`, `endMs`, `receiptCount`, `chainHeadHash`, `totals`,
and `prevCheckpointHash`. 0.21.0 reads a 0.20.1 seven-field checkpoint.
0.20.1 compares those seven decoded fields with the entire presented
JSON, so a later label fails there.

Encoding is deterministic CBOR. The optional labels are omitted when absent,
and the map is bytewise key order.

## Identifier scope and timing audience

Two further optional signed claims may sit beside the retention claims.
They are omitted when absent, they are not encoded as null, and they are
not redactable. The issuer signature covers them, and so does the pq-hybrid
half. `verifyCheckpointIgnoringFurtherLabels` does not read them. A true
result from that helper is only the seven structural claims.
`verifiedStructuralClaims` returns those seven fields decoded from the
signed payload, not the object the caller handed in.

| Claim | Label | Rule |
| --- | --- | --- |
| `identifierScope` | -70111 | `interaction`, `domain`, or `global`. Anything else, including null, is the refusal `identifier-scope-invalid` |
| `timingAudience` | -70112 | `public`, `parties`, or `auditor`, the same order as `countAudience`. Anything else, including null, is the refusal `timing-audience-invalid` |

`requireIdentifierScope: true` warns `identifier-scope-unstated` when the
claim is absent, and `identifier-scope-global` when the claim is `global`.
Both leave the guarantee conditional. `timing-audience-exceeded` is a
warning when `verifierRole` is outside the stated `timingAudience`. A
verifier outside that audience does not receive a pass for the checks that
read a receipt `timestampMs`. The report lists those checks as not run.

## Time anchor

`verifyCheckpointTimeAnchor` checks an OpenTimestamps proof for the bare
checkpoint COSE_Sign1 bytes. The verifier does not fetch anything. The caller
pins Bitcoin headers (`height` to 80-byte header hex).

`pinnedBitcoinHeaders` are the verifier's own trust anchor. They must come
from a source the verifier chose, such as its own node, not from the party
under audit. They have the same role as the rail key pin in core-08.

The anchor proves that the checkpoint bytes existed by roughly the block
time, within the block-time tolerance (default 2 hours). It does not prove
that the checkpoint content is true.

OTS uses only hash functions (SHA-256, and RIPEMD-160 where an older proof uses it inside the tree) and Bitcoin proof of work; it does not depend on any signature algorithm.

A clean result is `anchored`, with the block height, the header time, and the
block hash. `pending` means the proof has only calendar attestations.

| Result | Effect |
| --- | --- |
| `time-anchor-missing` | warning |
| `time-anchor-pending` | warning |
| `time-anchor-header-unpinned` | warning; the height is not in the pinned set |
| `time-anchor-late` | warning; the block is later than `endMs + maxLagMs` (default 24h) |
| `time-anchor-block-time-skew` | warning; the block time is earlier than `endMs` but within `blockTimeToleranceMs` (default 2h). The detail names both times |
| `time-anchor-before-window-end` | finding; the block time is earlier than `endMs - blockTimeToleranceMs` |
| `time-anchor-digest-mismatch` | finding; the proof digest is not SHA-256 of the checkpoint bytes. In an audit, an anchor that matches no presented checkpoint is the same finding |
| `time-anchor-bad-magic` | finding |
| `time-anchor-bad-version` | finding |
| `time-anchor-file-hash-op` | finding |
| `time-anchor-truncated` | finding |
| `time-anchor-trailing-bytes` | finding |
| `time-anchor-unknown-op` | finding |
| `time-anchor-unknown-attestation` | finding |
| `time-anchor-proof-too-large` | finding; proof longer than 65536 bytes, refused on the caller's length before those bytes are copied |
| `time-anchor-too-deep` | finding; nesting deeper than 256 |
| `time-anchor-too-many-ops` | finding; more than 4096 operations |
| `time-anchor-msg-too-long` | finding |
| `time-anchor-malformed` | finding |
| `time-anchor-merkle-mismatch` | finding |
| `time-anchor-block-hash-mismatch` | finding; the header's double-SHA-256 misses its proof-of-work target |
| `time-anchor-header-difficulty` | finding; the pinned header's target is easier than the Bitcoin mainnet minimum, nBits `0x1d00ffff` |
| `time-anchor-test-network` | warning; the caller set `allowTestNetworkDifficulty` and the header is easier than that minimum |
| `time-anchor-header-malformed` | finding |
| `time-anchor-bad-window` | finding |
| `time-anchor-endms-mismatch` | finding; a caller-supplied `endMs` is not the signed checkpoint end. The time rule still uses the signed end |

The audit takes the same check as an optional `timeAnchor` input: one anchor,
or a list with one anchor per checkpoint. The proof on that input is
`otsProofHex`, lowercase hex with the same grammar as `coseHex`
(`hex-odd`, `hex-not-lowercase`, `hex-not-hex`). The audit does not take
proof bytes. `verifyCheckpointTimeAnchor` still takes `otsProofBytes`.
More than 256 anchors is `audit-too-large` on `timeAnchors`, the same bound
as checkpoints. Callers who omit the input see the same
report as before. `requireTimeAnchor: true` asks for an anchor for every
presented checkpoint. Each checkpoint without one reports
`time-anchor-missing`, and that warning names the checkpoint's epoch. One
anchor does not cover the others. A run of consecutive windows takes that
same input and applies these rules to every checkpoint in the run. With no
anchor input and without `requireTimeAnchor`, that run is unchanged.

The window end is the signed `endMs` of the checkpoint the proof digest
matches. A caller-supplied `endMs` does not replace it. A supplied value that
is not that signed claim is `time-anchor-endms-mismatch`. An anchor whose
digest matches no presented checkpoint is `time-anchor-digest-mismatch`.

`anchoredExtractOctets` is the UTF-8 of the RFC 8785 encoding of an
I-JSON copy of the extract's body, its signature re-encoded as
standard padded base64, and the base64 SubjectPublicKeyInfo of the
carried key. A PKCS#8 private-key PEM is refused. `verifyExtractTimeAnchor` checks an OpenTimestamps
proof of SHA-256 of those octets. It uses the same parsing, the same
pinned-header check and the same result codes. The window end is the
extract's signed `windowEndMs`, and the time-rule detail says
`extract window end`. The anchor shows that those octets existed by
the block time. It does not show when the rail signed the extract, and
it does not show that the rows are complete. The size bound still runs
on the caller's proof length before those bytes are copied.
