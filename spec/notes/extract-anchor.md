# Extract time anchor

Input for the next core revision. This note is not a posted draft.

core-08 Section 10.3 says the rail signs the RFC 8785 encoding of the
scoped body. The signature travels beside the body as base64, and the
carried key travels beside it as a SubjectPublicKeyInfo PEM. Neither is
part of the signed octets. An anchor over the body alone would still
match after those bytes were signed again, so the anchor covers the
body, the signature and the carried key together.

## Anchored octets

`anchoredExtractOctets` MUST be the UTF-8 octets of the RFC 8785
encoding of this object, with the three members as received:

```text
{ "body": <the scoped body as received>,
  "signature": <the signature as received, base64>,
  "spki": <base64 of the carried key's SubjectPublicKeyInfo DER> }
```

The OpenTimestamps proof MUST commit to SHA-256 of those octets. A
proof over the body octets alone MUST be refused as
`time-anchor-digest-mismatch`. The helper MUST return no octets when
the signature is not a string, the carried key is not a string, the
key is not a SubjectPublicKeyInfo, or the RFC 8785 encoding cannot be
formed. `"spki"` is that base64, not the PEM text.

## What the anchor shows

The anchor shows that those octets existed by roughly the Bitcoin block
time, within `blockTimeToleranceMs`. It does not show when the rail signed
the extract. It does not show that the rows are complete.

The verifier MUST NOT fetch a header, a calendar, or any other network
resource while checking the anchor. `pinnedBitcoinHeaders` are the
verifier's own trust anchor and MUST NOT be taken from the party under
audit. The proof is an OpenTimestamps detached timestamp, parsed and
checked by the same rules as a checkpoint time anchor, including the
file-hash operation SHA-256 and the proof size bound before the proof
bytes are copied.

## Window end

The window end MUST be the extract's signed `windowEndMs`. A caller
MUST NOT replace that claim. `verifyExtractTimeAnchor` does not take a
caller `endMs`. When an audit anchor object carries `endMs` and that
value is not the signed `windowEndMs`, the audit MUST report
`time-anchor-endms-mismatch` and MUST still compare the block time with
the signed `windowEndMs`. The time-rule detail MUST say
`extract window end`. A checkpoint's detail MUST keep saying
`checkpoint end`.

A block time earlier than `windowEndMs` minus the tolerance (default
two hours) MUST be `time-anchor-before-window-end`. A block later than
`windowEndMs` plus the lag (default 24 hours) MUST be the warning
`time-anchor-late`. A header that is not in the pinned set MUST be the
warning `time-anchor-header-unpinned`.

## Audit input

`audit` and `auditWindows` SHOULD take `extractAnchors` as one object
or a list. The proof is `otsProofHex`, lowercase hex, with the same
grammar as `timeAnchor`: `hex-odd`, `hex-not-lowercase` and
`hex-not-hex` MUST be `presented-object-malformed` on `time-anchor`.
The audit MUST NOT accept the proof as bytes. More than 256 anchors
MUST be `audit-too-large` on the `extractAnchors` axis, the same bound
as checkpoints, and the audit returns no report.

The proof digest MUST be matched to SHA-256 of the anchored octets of a
presented extract before the proof bytes are copied in full. An anchor
whose digest matches no presented extract MUST be
`time-anchor-digest-mismatch`. One digest covers every presented
extract with those exact octets. It does not cover a different extract.

`requireExtractAnchor: true` MUST warn `time-anchor-missing` for each
presented extract that has no matching proof. The warning MUST name
that extract's account, rail and window, and the guarantee is
conditional. One anchor does not cover another extract. The presented
set is the audit's `extract`, `previousExtract` and `nextExtract`,
including a neighbour extract used for a boundary decision. On
`auditWindows` each window's extract is in that set once; the neighbour
of one window is another window's extract and MUST NOT be named a
second time.

These checks reuse the existing `time-anchor-*` codes. The finding `id`
names the extract. No new finding code is required. An audit that
passes neither `extractAnchors` nor `requireExtractAnchor` MUST produce
the same report as an audit that has no time evidence for extracts.
