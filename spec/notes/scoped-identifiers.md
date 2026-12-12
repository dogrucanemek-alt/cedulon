# Scoped identifiers

This note is not a posted draft.

A domain that does not want a clear payer or payee name on a receipt can
put a scoped identifier in that text claim. The helper is `scopedIdentifier`
in `packages/receipts/src/index.ts`. It does not add a receipt label.

## Construction

The identifier is HMAC-SHA-256 of a fixed message, keyed by the domain key,
rendered as lowercase hex.

The message is the ASCII text `cedulon-scoped-identifier-v1`, a zero byte,
a role tag, a zero byte, the UTF-8 length of the interaction id as a
big-endian uint32, then the UTF-8 interaction id. The role tag is 1 for
`payer` and 2 for `payee`. A string key is UTF-8. A byte key is the raw
HMAC key.

The same key, role, and interaction id always produce the same identifier.
A different role or a different interaction id produces a different
identifier.

An empty key is refused as `scoped-identifier-key-empty`. An empty
interaction id is refused as `scoped-identifier-interaction-empty`. Any
role other than `payer` or `payee` is refused as
`scoped-identifier-role-invalid`. An interaction id that is not
well-formed Unicode is refused as `scoped-identifier-interaction-malformed`
before the id is encoded as UTF-8. A well-formed id outside the Basic
Multilingual Plane is accepted. A byte key is used as the raw HMAC key
and is not decoded as text.

Only the domain can resolve an identifier, and it discloses the mapping in a dispute.

## identifierScope

A checkpoint may carry `identifierScope` at label -70111. The values are
`interaction`, `domain`, and `global`. The claim is omitted when absent.
Null is refused as `identifier-scope-invalid`, and so is any other value.
The claim is covered by the issuer signature and by the pq-hybrid half.
It is not redactable. `verifyCheckpointIgnoringFurtherLabels` ignores it.
Released 0.21.0 `verifyCheckpoint`, `verifyCheckpointUnderPin`, and
`verifyHybridCheckpoint` refuse a checkpoint object that carries
`identifierScope`. Released 0.21.0 `verifyCheckpointIgnoringFurtherLabels`
accepts that object. `checkpointClaimsFor0210Verifier` omits this claim,
leaving the claims a 0.21.0 verifier knows, so those three entry points
can verify the same signed bytes. A true result from
`verifyCheckpointIgnoringFurtherLabels` attests only the seven
structural claims. 0.21.0 reads a 0.20.1 seven-field checkpoint. The
reverse is not true: 0.20.1 refuses a presented object that carries a
later label.

`global` means AUDIT item 2 is not met. When the caller sets
`requireIdentifierScope` and the claim is absent, the audit warns
`identifier-scope-unstated` and the completeness guarantee is conditional.
When the option is set and the claim is `global`, the audit warns
`identifier-scope-global` and the guarantee is conditional. `interaction`
and `domain` with the option set add no identifier warning. Without the
option, neither warning is reported.

## Step 8

Step 8 does not read `payee`. It compares ref, amount, and currency.
`beneficiary-mismatch` and the manifest payee compare the payee text as
exact octets, so the same scoped text must be used on both sides. A row
beneficiary or a manifest payee that differs from that text is a mismatch.
A receipt and a row that carry the same scoped text pass both checks.
