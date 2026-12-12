# Blinded spend receipt

Input for the next core revision. This note is not a posted draft.

The profile is SD-CWT, draft-ietf-spice-sd-cwt-09 (30 October 2026).
Where that draft and the Phase B revision disagree, the revision is what
this tree implements. The classic twelve-label receipt is unchanged.

## What the list asked for

AUDIT list, Darren Wright, 18 Nov 2026
(<https://mailarchive.ietf.org/arch/msg/audit/jFdK8S-A4peH1oeB8GPgAHjiyw0/>):

- Item 2. No identifier crosses domains. Identifiers are scoped to one
  interaction, or keyed per domain so they mean nothing outside it.
- Item 3. Fingerprints, not content. Anything shared or logged carries
  digests of records, not the records. Guessable content is salted, and
  the salt is disclosed only in a dispute.
- Item 4. Disclosure only in a dispute, and only to its parties.

Item 6 of the same list, restated by Darren Wright on 19 Nov 2026 after
Francesco, is why a missing disclosure is not a pass: absence leaves the
check open. This note is the receipt half of items 3 and 4. Item 2 is
the scoped identifier already in this tree; a blinded receipt can carry
that text in `payer` or `payee` and still salt it. The dispute record
that limits who receives a disclosure is a later revision. This profile
does not hand the holder a clear copy.

## Issued octets

The receipt MUST be the issued SD-CWT with an empty unprotected header.
`receiptHash`, `prevReceiptHash`, the checkpoint head, and the pq-hybrid
pair MUST bind those octets. A presentation MUST be checked by stripping
the unprotected header and comparing that hash. Two presentations of one
receipt MUST have one `receiptHash`.

The draft puts every disclosure in the unprotected header at issuance
(§6, §8). This profile returns the disclosures to the holder beside the
issued bytes. The chain element does not carry them. The issuer MUST NOT
keep a clear twelve-label copy. Asking the signer for one is
`blinded-clear-copy`.

COSE_Sign1 is the untagged four-element array this codebase already
decodes. The draft's tag 18 would not pass the pq-hybrid wrapper.
`typ` 293 (draft §4, SHOULD) is set. The content type is
`application/cedulon-receipt+sd-cwt`. The `+sd-cwt` suffix is the one
the draft asks for (§4, §5.6). The protected header also carries `sd_alg`
170 with value -16 (SHA-256). The draft says an absent `sd_alg` means
SHA-256 (§6). This profile always includes -16, so the algorithm is
covered by the signature.

## Disclosure

A redacted claim's disclosure MUST be a CBOR bstr whose contents are
`[salt, value, claim key]` (draft §4.1, salted-claim). The salt MUST be
16 bytes from a CSPRNG, fresh per claim and per receipt (§4.1 fixes the
length; §6.1 requires at least 128 bits). The digest MUST be SHA-256 of
the CBOR encoding of that bstr, including the bstr head (§3.2, Figures
7 and 8). Digests MUST sit in the payload under `redacted_claim_keys`,
simple value 59 (§4.1). This profile redacts map keys only, so tag 60
is not used.

Decoys are MAY (§10). This profile adds two, so the number of digests
is not the number of redacted claims. A decoy that matches a digest is
valid and reveals no claim.

The holder MUST carry the disclosures. They travel in the unprotected
header parameter `sd_claims`, label 17 (§3.2, §8). An empty `sd_claims`
array is invalid (§9 step 2) and is refused as `sd-claims-empty`. When
nothing is disclosed the parameter is omitted.

Redactable claims are `payer`, `payee`, `amount`, `x402PaymentRef`, and
`currency`. A `redactable` subset redacts only the named fields. Every
other redactable field stays in the clear payload, and the verifier
reads it from there. A name that is not an own key of that set,
including a name inherited from `Object.prototype`, is
`redactable-structural`. Currency is redactable. When it is hidden, a
public checkpoint MUST carry `totals: null` inside the signature
(`redactCheckpointTotals`). That includes a currency hidden only on an
aborted receipt. Any non-null totals, including an empty object, are
`checkpoint-total-mismatch`, and the totals check still reports
`disclosure-absent`. Hiding only an aborted receipt's amount does not
skip the numeric total. Structural claims stay clear: `policyHash`,
`manifestHash`, `noManifest`, `timestampMs`, `nonce`,
`prevReceiptHash`, `outcome`. Marking one of those redactable is
`redactable-structural`.

The verifier MUST refuse a disclosure whose salt is not a 16-byte bstr,
on a claim and on a decoy (`disclosure-digest-mismatch`). Every
`redacted_claim_keys` item MUST be a 32-byte bstr
(`issuer-signature`). A claim key that is both disclosed and present in
the clear payload is `disclosure-structural`. The issued payload MUST
obey the signer's claim rules: `noManifest` agrees with a missing
`manifestHash`, time is a non-negative safe integer, the nonce is at
least 16 UTF-8 bytes, the amount matches the integer grammar, hash
fields match the hash grammar, and a settled receipt whose ref is
present is not null. A breach is `issuer-signature`. A hidden ref is
not present, and is not checked as null.

A receipt whose `x402PaymentRef` contains the clear `nonce` MUST be
refused as `derivable-ref`. The MCP server's `x402-${nonce}` is that case.

The same payer on two receipts MUST produce unrelated digests.

## Credential and key binding

The credential MUST carry `cnf` (8), `iss` (1), and `sub` (2). `cnf`
MUST NOT be redacted (Table 2, §6). `iss` MUST NOT be redacted: this
profile has no issuer certificate in the header (Table 2). `sub` is
present and clear. `cnf` is confirmation method 1, a COSE_Key for the
holder's Ed25519 key (kty 1, crv 6, x the 32-byte key). `iss` is
`cedulon:issuer:` plus the SHA-256 hex of the issuer SPKI. `sub` is
`cedulon:holder:` plus the SHA-256 hex of the holder SPKI. `iss` MUST
be the thumbprint of the pin that verified the issuer signature, not of
some other pin in the list. `sub` MUST be the thumbprint of the `cnf`
key, which in a presentation is the key that verified the KBT. Both
rules hold for an issued credential verified without a KBT as well as
for a presentation. An issued `aud`, when present, MUST be the
expected recipient or a list of strings that contains it. An absent
issued `aud` is allowed.

A presentation without a key binding token is not allowed (draft §4,
§8, §8.1). Every presentation MUST be a KBT, including one that
discloses nothing and one where the issuer is its own holder. The KBT
is an outer untagged COSE_Sign1. Its protected header field `kcwt`
(label 13) contains the SD-CWT, disclosures included (§8.1). `typ` is
294. The content type is `application/kb+cwt`, because this profile's
decoder requires a string content type. The KBT unprotected header is
empty.

The KBT protected header MUST carry `typ` 294 and the content type
`application/kb+cwt` together. Either one alone is `missing-kbt`. The
KBT MUST carry `aud` equal to the recipient. It MUST carry `iat` or
`cti`, and MUST NOT carry both. It MUST NOT carry `iss` or `sub`
(Table 3, §8.1). The draft prefers `iat` when the holder has an accurate
clock. This profile uses `iat` only when the caller passes one.
Otherwise it uses a 16-byte `cti`, so a presentation does not depend on
the clock.

## Verification

The issuer signature MUST be checked first, on the issued octets. Under
a hybrid policy both halves MUST verify, through the existing pq-hybrid
wrapper. The expected content type is the one the calling API names.
A blinded presentation unwraps `kcwt` to the issued octets before the
pair digest, the payload, the kid, and the label check. The classic
audit still receives the KBT. A twelve-label API presented with an
issued SD-CWT fails `content-type`. A `kcwt` label on a twelve-label
receipt does not unwrap: the PQ half and the classic audit classify
those bytes the same way, and the receipt in the report is the bytes
whose ML-DSA half verified. A missing PQ half is
`pq-signature-missing`. `verifyHybridBlindedReceipt` accepts an issued
SD-CWT with no audience. It accepts a presentation only when the caller
passes `aud`, and then the holder, audience, and disclosure checks run.
A presentation with no `aud`, or a holder that did not sign it, is
`pq-suite-mismatch`. Payer or amount left in the clear by a redactable
subset is not a twelve-label clear copy. `retainClearCopy: true` still
throws `blinded-clear-copy` at sign time.

Then the KBT MUST be present, MUST be signed by the key in `cnf`, and
its `aud` MUST equal the audience the verifier expects. Each disclosure
MUST hash to a digest in the signed payload before its value is used.

Refusals, by name:

| Name | When |
| --- | --- |
| `missing-kbt` | The bytes are not a key binding token, or `typ` and the content type do not both name a KBT |
| `kbt-aud` | The KBT `aud`, or an issued `aud`, is not the expected recipient |
| `kbt-cnf` | The KBT is not signed by the `cnf` key, or `sub` is not that key |
| `kbt-claims` | The KBT carries `iss` or `sub` |
| `kbt-time` | `iat` and `cti` are both present or both absent |
| `sd-claims-empty` | `sd_claims` is present and empty |
| `disclosure-digest-mismatch` | A disclosure does not hash to a signed digest, or its salt is not a 16-byte bstr |
| `disclosure-structural` | A disclosure names a claim that is not redactable, or that claim is also in the clear payload |
| `duplicate-disclosure` | The same disclosure or the same claim key is repeated |
| `issuer-signature` | The issued octets do not verify under the pin named by `iss`, a digest is not 32 bytes, or a signed claim breaks the signer's rules |
| `derivable-ref` | The signer is asked to salt a ref that contains the clear nonce |
| `redactable-structural` | The signer is asked to redact a structural claim, or a name that is not an own redactable key |
| `blinded-clear-copy` | The signer is asked to keep a clear twelve-label copy |

`disclosure-absent` is not one of these. It is an audit warning.

## Audit

A blinded receipt enters the chain, the window, and the count with no
disclosure. Those checks key on the issued-octet hash and on
`timestampMs`, which stays clear. Reconciliation reads a disclosed
value, or a redactable value the issuer left in the clear payload.
When the caller supplied issuer pins, those pins are the only issuer
keys. A missing or different `publicKeyPem` does not drop the receipt.

A check that needs a claim with no disclosure MUST report
`disclosure-absent` for that check only. The warning leaves the
guarantee conditional. The summary and the result line MUST say
conditional and MUST name `disclosure-absent` when there is no harder
finding. That check MUST NOT pass, and the result MUST NOT be balanced.
A hidden ref MUST NOT be treated as null and MUST NOT be named as a
null rail ref. It MAY account for a settlement row only when every
comparable field fits: amount and currency when those claims are
disclosed, payee when it is disclosed and the row names a beneficiary,
and both timestamps inside the window when a boundary was supplied. A
unique mutual fit with the amount disclosed is counted matched on both
sides and is `disclosure-absent` for step 8. With the amount hidden any
figure fits, so a unique mutual fit is not a match: both sides are
counted unmatched, and a conditional finding names the receipt and the
disclosed fields the pairing used. A row that fits no such receipt stays a
hard `settlement-without-receipt` and is counted unmatched; the receipt
is then counted unmatched and is `disclosure-absent` for step 8. When
more than one row fits, the report does not pick one: each such row is
`settlement-without-receipt` and the detail names those refs, sorted,
so reversing the row order does not change the report. An empty
settlement list still places the receipt in the unmatched class and
reports `disclosure-absent` for step 8. A hidden `payee`,
when a countersignature or a payee pin is in play, is
`disclosure-absent` for countersign and, when a payee pin was supplied,
for the payee pin. It is not `countersign-missing`. A hidden amount
MUST NOT be treated as zero and MUST NOT be added into a total. An
aborted receipt is already outside the total, so hiding its amount does
not skip the window total. On a ref that repeats on both sides (step 9),
a hidden amount whose currency is disclosed leaves that currency's
total open as `disclosure-absent`, and every other currency on that ref
is still totalled and compared. A hidden currency could be any currency,
so it leaves every currency on that ref open. An independent finding on the same receipt,
such as `beneficiary-mismatch` when `payee` is disclosed, MUST still be
reported. A manifest comparison skips only a consistent absence
(`noManifest` true and `manifestHash` null). A hidden amount, currency,
or payee is `disclosure-absent` for step 4, and the fields that are
still clear are still compared.

When `currency` is hidden on any receipt in the window, including an
aborted receipt, public checkpoint totals are null inside the
signature. The audit still reports `disclosure-absent` for the totals
check. Any non-null totals, including an empty object, are also
`checkpoint-total-mismatch`. Hiding only an aborted receipt's amount
does not skip the numeric total.
`checkpoint-totals-redacted` remains the warning it already is for a
classic redacted total.
