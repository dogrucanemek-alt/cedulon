# Checkpoint time anchor

Input for checkpoint-03. This note is not a posted draft.

A checkpoint's `startMs` and `endMs` are statements by the issuer. A verifier
that wants evidence of when the checkpoint bytes existed, from a source the
issuer does not control, MAY take an OpenTimestamps proof and a set of Bitcoin
block headers the verifier itself pins.

`pinnedBitcoinHeaders` are the verifier's own trust anchor. They MUST come
from a source the verifier chose, such as its own node, and MUST NOT be taken
from the party under audit. They have the same role as the rail key pin in
core-08: the verifier supplies them out of band, and a header the audited
party offers is not a pin.

The anchor proves that the checkpoint bytes existed by roughly the block
time, within `blockTimeToleranceMs`. It does not prove that the checkpoint
content is true.

OTS uses only hash functions (SHA-256, and RIPEMD-160 where an older proof uses it inside the tree) and Bitcoin proof of work; it does not depend on any signature algorithm. A break of Ed25519 or ECDSA MUST NOT be treated as a
break of this anchor.

The verifier MUST NOT fetch a header, a calendar, or any other network
resource while checking the anchor. The pinned set is the only source of
headers.

## Presented proof

An audit presents the proof as `otsProofHex`: the proof bytes written as
lowercase hex. That is the same grammar as `coseHex`. Uppercase hex MUST be
refused as `hex-not-lowercase`. An odd number of digits MUST be refused as
`hex-odd`. A digit that is not hex MUST be refused as `hex-not-hex`. Each
of those is the finding `presented-object-malformed` on `time-anchor`, and
the detail is that refusal. An empty string, a non-string, or an
accessor MUST be `presented-object-malformed` with detail
`ots-proof-not-text`. An absent property, or a data value that is
`undefined`, is no proof. The audit MUST NOT accept the proof as bytes.
The `endMs` and `epoch` used for the comparison and the finding id MUST
be the values signed in the COSE payload, not an unsigned `claims` copy.
The first presented copy of the same COSE bytes wins, and a tampered
outer `endMs` or `epoch` on that copy MUST NOT change the comparison.
A proof whose status is not `anchored` MUST NOT cover the checkpoint.
`requireTimeAnchor` still reports `time-anchor-missing` for that
checkpoint, and a hard `time-anchor-` finding MUST leave the guarantee
conditional. Checkpoint digests are grouped once per slot. The walk
MUST be linear in the checkpoint count, not in anchors times checkpoints.

`verifyCheckpointTimeAnchor` still takes `otsProofBytes`. The audit decodes
`otsProofHex` and passes those bytes to it.

A list of more than 256 anchors MUST be refused as `audit-too-large` on the
`timeAnchors` axis, the same bound as checkpoints, and the audit returns no
report. After that cap, and after the proof's own size bound, the file
digest is read from the header once, before the proof bytes are copied.
The full check then runs once, on the checkpoint whose COSE_Sign1 bytes
hash to that digest. An anchor whose digest matches no checkpoint stays
`time-anchor-digest-mismatch`.

## Proof bytes

The proof MUST be an OpenTimestamps detached timestamp:

- The header magic MUST be the 31 bytes
  `00 4f70656e54696d657374616d7073 0000 50726f6f66 00 bf89e2e884e89294`.
  A different magic MUST be refused as `time-anchor-bad-magic`. A file shorter
  than the magic MUST be refused as `time-anchor-truncated`.
- The version byte MUST be 1. Any other version MUST be refused as
  `time-anchor-bad-version`.
- The file-hash operation MUST be SHA-256 (`08`). Any other file-hash tag
  MUST be refused as `time-anchor-file-hash-op`.
- The next 32 bytes are the file digest. They MUST equal SHA-256 of the bare
  checkpoint COSE_Sign1 bytes. A difference MUST be refused as
  `time-anchor-digest-mismatch`.
- The remainder is a timestamp tree. Operations the verifier accepts are
  SHA-256 (`08`), RIPEMD-160 (`03`), append (`f0`), and prepend (`f1`).
  RIPEMD-160 is required by the public 2015 hello-world proof, which builds
  a Bitcoin script hash on the way to the merkle root. Tag `ff` is a fork:
  another branch for the same message, then one more tag. An operation tag
  outside that set MUST be refused as `time-anchor-unknown-op`.
- An attestation is tag `00`, an 8-byte type, and a length-prefixed payload.
  Bitcoin is `0588960d73d71901` and the payload is a varint block height.
  Pending (calendar) is `83dfe30d2ef90c8e` and the payload is a length-prefixed
  URI. Any other type MUST be read as an unknown attestation and MUST NOT
  abort the parse by itself. A proof whose attestations are only of unknown
  type MUST be refused as `time-anchor-unknown-attestation`.
- Bytes after a complete timestamp MUST be refused as
  `time-anchor-trailing-bytes`. A read past the end of the file MUST be
  refused as `time-anchor-truncated`. A varint, attestation, or operation
  that is present but illegal MUST be refused as `time-anchor-malformed`.

## Decoder bounds

The verifier MUST refuse, by name, a proof that exceeds a bound, and MUST NOT
do so by exhausting memory or the stack.

- A proof longer than 65536 bytes MUST be refused as
  `time-anchor-proof-too-large`. That bound MUST be applied to the length of
  the supplied proof before the verifier copies those bytes.
- A timestamp nested more than 256 levels MUST be refused as
  `time-anchor-too-deep`.
- More than 4096 hash, append, or prepend operations MUST be refused as
  `time-anchor-too-many-ops`.
- An append or prepend whose argument or result is longer than 4096 bytes
  MUST be refused as `time-anchor-msg-too-long`.

## Bitcoin attestation

For each Bitcoin attestation the commitment is the message the operations
produced. That commitment MUST equal bytes 36..68 of the pinned 80-byte
header at the attested height. Those bytes are the merkle root in Bitcoin's
internal order. The same commitment, byte-reversed, is the merkle root as a
block explorer prints it. Comparing the reversed commitment to the explorer
string and comparing the commitment to the header field are one check. The
verifier MUST compare the commitment to the header field, because that is the
byte string the caller pins. A difference MUST be refused as
`time-anchor-merkle-mismatch`.

The block hash MUST be SHA-256(SHA-256(header)), byte-reversed, written as
64 lowercase hex characters. That hash MUST be less than or equal to the
compact proof-of-work target in header bytes 72..76, using Bitcoin's compact
encoding (including its negative and overflow rules). A header whose
double-SHA-256 does not meet that target MUST be refused as
`time-anchor-block-hash-mismatch`. A pinned value that is not 80 bytes of hex
MUST be refused as `time-anchor-header-malformed`.

A pinned header whose compact target is strictly greater than the target
encoded by the Bitcoin mainnet minimum difficulty (nBits `0x1d00ffff`) MUST
be refused as `time-anchor-header-difficulty`. That is a finding. The
comparison is of the decoded compact targets, using Bitcoin's negative and
overflow rules; a larger target is easier. The caller MAY set
`allowTestNetworkDifficulty` to true. That header is then accepted, and the
result MUST carry the warning `time-anchor-test-network`. A header whose
target is equal to or harder than `0x1d00ffff` MUST NOT produce that warning.

A height that is not in the pinned set MUST be reported as
`time-anchor-header-unpinned`. That is a warning. It leaves the guarantee
conditional. It is not a failed audit by itself.

The header time is the uint32 at bytes 68..72, little-endian, in seconds.
The verifier MUST compare `headerTime * 1000` with `endMs`.
`blockTimeToleranceMs` defaults to 7200000 (2 hours) and MAY be set by the
caller. It MUST be a non-negative safe integer, or the verifier MUST refuse
as `time-anchor-bad-window`. Bitcoin consensus lets a header time be earlier
than the moment the block was found: the time only has to exceed the median
time of the previous 11 blocks, and it may be up to 2 hours ahead of the
nodes' clocks. The default tolerance is that 2 hours.

- A header time earlier than `endMs - blockTimeToleranceMs` MUST be reported
  as `time-anchor-before-window-end`. That is a finding. The audit MUST fail.
  The detail MUST name the header time and `endMs`.
- A header time from `endMs - blockTimeToleranceMs` inclusive up to, but not
  including, `endMs` MUST be reported as `time-anchor-block-time-skew`. That
  is a warning. The result is still an anchor. The detail MUST name the
  header time and `endMs`.
- A header time later than `endMs + maxLagMs` MUST be reported as
  `time-anchor-late`. That is a warning. `maxLagMs` defaults to 86400000
  (24 hours) and MAY be set by the caller. A warning leaves the guarantee
  conditional, as core-08 already does for a warning (the reconciliation
  procedure's last step: a warning does not by itself fail the audit).
- A header time from `endMs` through `endMs + maxLagMs` inclusive, with the
  digest, merkle root, proof of work, and difficulty all holding, is an
  anchor. The result MUST name the height, the header time, and the block
  hash.

If any Bitcoin attestation in the proof is cryptographically verified (the
digest, the merkle root, and the proof of work hold) and its header time is
earlier than `endMs - blockTimeToleranceMs`, the result MUST be
`time-anchor-before-window-end`, even when another attestation in the same
proof is inside the window. A clean attestation MUST NOT hide that finding.
Otherwise, if several Bitcoin attestations verify, the verifier SHOULD prefer
one inside the lag window with no warning over a late one, and a late one
over one that does not verify. A proof that does not cryptographically
verify MUST NOT be preferred over that failure.

## Pending, missing, and the audit

A proof with no Bitcoin attestation and at least one calendar attestation
MUST be reported as `time-anchor-pending`. That is a warning.

No proof MUST be reported as `time-anchor-missing` when the caller asked.
That is a warning.

`timeAnchor` MAY be one anchor or a list of anchors. One anchor covers one
checkpoint. With `requireTimeAnchor` set, every presented checkpoint needs an
anchor of its own. A checkpoint that has none MUST be reported as
`time-anchor-missing`, and the warning MUST name that checkpoint's epoch.
One matching anchor MUST NOT satisfy the requirement for the others. The
warning leaves the guarantee conditional.

A consecutive-window run takes the same `timeAnchor` list and the same
`requireTimeAnchor` flag. The rules in this section apply to every
checkpoint presented in any window of the run. The window end is that
checkpoint's signed `endMs`. A checkpoint with no anchor MUST be reported
as `time-anchor-missing`, and the warning MUST name that checkpoint's
epoch. An anchor whose digest matches no checkpoint in the run MUST be
reported as `time-anchor-digest-mismatch`. A run that is not given an
anchor input and does not set `requireTimeAnchor` MUST produce the same
report as it did without this check.

The audit's window end MUST be the signed `endMs` of the checkpoint the
proof digest matches. A caller-supplied `endMs` MUST NOT replace that claim.
When the caller supplies an `endMs` and it is not that signed claim, the
audit MUST report `time-anchor-endms-mismatch`. That is a finding. The time
rule still uses the signed claim, so a later caller `endMs` MUST NOT turn
`time-anchor-before-window-end` into a pass.

An anchor whose digest matches no presented checkpoint MUST be reported as
`time-anchor-digest-mismatch`. The audit MUST NOT skip that anchor, and it
MUST NOT check bytes that were not presented as if they were the checkpoint.

An audit that is not given an anchor input and does not set
`requireTimeAnchor` MUST produce the same findings, warnings, and guarantee
as it did without this check.

`endMs`, `maxLagMs`, and `blockTimeToleranceMs`, when the time rule runs, MUST
be safe integers, and `maxLagMs` and `blockTimeToleranceMs` MUST be
non-negative. Otherwise the verifier MUST refuse as `time-anchor-bad-window`.
The `endMs` the audit passes into that rule is the signed checkpoint claim,
not a value the caller chose for the anchor.
