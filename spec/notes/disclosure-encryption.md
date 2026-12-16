# Encrypting a disclosure to its recipient

Input for a later draft. This note is not a posted draft.

`spec/notes/disclosure-record.md` decides who may receive which
claim. It does not encrypt. This note is the encryption: one sealed
object per receipt the record lists, to that record's recipient.
There is no query. A sender hands the sealed objects over with the
record.

## Library and suite

The package is `@cedulon/disclosure-hpke`. It does not implement HPKE.
It calls the `hpke` library at 1.1.10, which uses the runtime's Web
Crypto.

One suite, and no other is accepted. The KEM is MLKEM1024-P384
(0x0051), the KDF is HKDF-SHA384 (0x0002), and the AEAD is
AES-256-GCM (0x0002): the suite of draft-ietf-hpke-pq-05 Appendix
A.6. ML-KEM-1024 is NIST category 5, the level of the ML-DSA-87
signatures this profile already uses. The public key is 1665 octets.
The private key the opener holds is the 32-octet seed. `ek` is 1665
octets. AES-256-GCM adds a 16-octet tag.

The sealer writes only this suite. An `alg` other than the private-use
value below is `disclosure-alg`. A KEM key statement whose `kemSuite`
is not 0x0051, or whose public key is not 1665 octets, is
`kem-key-length`. There is no second suite and no classical suite.

A runtime whose Web Crypto does not provide the suite returns
`pq-unsupported-runtime`. The cases that seal and open need Node 24.7.
Node 24.6 does not run the suite.

This package is the one that depends on `hpke`. `@cedulon/audit`,
`@cedulon/cose`, and `@cedulon/receipts` do not. A verifier that
checks a dispute and does not decrypt never loads this package.
`verifyDispute` does not import it.

## What the envelope does not give, and what supplies it

HPKE Base mode does not authenticate the sender. The sealer calls it
with an empty `info` and no `psk_id`. Anyone who knows the
recipient's public key can produce a ciphertext under the same
external AAD. Three rules close that.

Content integrity comes from the signed receipt, not from the
envelope. What is sealed, per receipt, is an SD-CWT presentation: the
issued blinded receipt, the selected disclosures, and a Key Binding
Token whose audience is the recipient, with the ML-DSA-87 half or
halves that bind it. A receipt that does not name claim -71101 is
sealed as `[presentation, pqHalf]`. A receipt that names claim -71101
is sealed as `[presentation, detachedIssuerHalf, holderPqHalf]`: the
issuer half is a COSE_Sign1 with a `null` payload, which the opener
restores byte for byte from the issued SD-CWT in the presentation's
`kcwt`, and the holder half is the third element. A two-element
object of a receipt that names claim -71101 is
`pq-signature-missing`. After opening, the presentation is verified.
A disclosure that does not match the salted digest the issuer signed is
`disclosure-digest-mismatch`. A Key Binding Token that is missing or
for another audience is `missing-kbt` or `kbt-aud`. The business
claims the recipient would see, clear and disclosed, counted as a
list, MUST equal the record's authorized row for that receipt. The
check runs before sealing and again after opening. An unauthorized
claim left in the clear is `disclosure-clear-claim-unauthorized`. A
claim missing, extra, or repeated against that row is
`disclosure-claim-set`. A presentation with no ML-DSA-87 half is
`pq-signature-missing`.

The record's key pair signs the envelope. The COSE_Encrypt0 is the
payload of a hybrid COSE_Sign1, content type
`application/cedulon-sealed-disclosure`. The Ed25519 key and the
ML-DSA-87 key that verify that signature MUST both be the pair that
verified the disclosure record. A matching classic thumbprint is not
enough: both halves are compared. A missing outer signature, or a
signature by another pair, is `disclosure-envelope-unsigned`. Removing
the ML-DSA half of that signature is `pq-signature-missing`.

Nothing visible beyond what the record authorizes holds for the
business claims. It does not hold for the structural claims. Those
are never redactable and are visible to every recipient:
`policyHash`, `manifestHash`, `noManifest`, `timestampMs`, `nonce`,
`prevReceiptHash`, and `outcome`. They are left out of the claim
comparison on both sides. A business claim the row does not authorize
is refused, as above.

## Envelope and byte contract

The COSE_Encrypt0 is the HPKE Integrated Encryption mode of
draft-ietf-cose-hpke-27 Section 3.2. It is an untagged array of
three: the protected header as a bstr, the unprotected header, and
the ciphertext. The ciphertext is carried in the structure. Nil
ciphertext, detached content, is `disclosure-encoding`.

`alg` is the private-use value -65601, "HPKE MLKEM1024-P384 /
HKDF-SHA384 / AES-256-GCM". draft-ietf-cose-hpke-27 registers only
classical KEMs. Values below -65536 are private use (RFC 9053). This
value is replaced by the registered value once one exists.

`kid` is in the protected header. It is the UTF-8 octets of the
record's `recipient`. An empty `kid`, or one that is not well-formed
UTF-8, is `disclosure-kid`.

The protected header also carries `kemStatementHash` (label -71001),
the SHA-256 of the classic COSE_Sign1 octets of the recipient's KEM
key statement, computed only after both halves of that statement
verify, and `receiptHash` (label -71002), the hash of the one receipt
inside, as a 32-octet bstr.

The unprotected header carries `ek` (label -4), the encapsulated key.
draft-ietf-cose-hpke-27 lists `ek` as TBD11 and assumes -4. This note
pins revision 27 and that assumed value. It changes with the
registration.

`external_aad` is `disclosureRecordHash`: the SHA-256 of the classic
COSE_Sign1 octets of the disclosure record, as a 32-octet bstr,
computed only after both halves of the record verify. It covers the
classic half only. The pair rule above is what ties the ML-DSA-87
half. The HPKE `aad` is the Enc_structure
`["Encrypt0", protected, external_aad]` (RFC 9052). An object moved
under another record fails to open (`disclosure-open-failed`).

Allowed protected labels are exactly 1 (`alg`), 4 (`kid`), -71001,
and -71002. The unprotected label is exactly -4 (`ek`). Any other
label, a label in the wrong bucket, or a value of the wrong type, is
`disclosure-header`. A label repeated inside one map is refused by the
CBOR reader first, as `disclosure-encoding`. An absent or malformed
`kid`, `kemStatementHash`, `receiptHash`, or `ek` is named under its
own refusal first.

Inside one object the refusal order is: the outer encoding
(`disclosure-encoding`; an octet length the `@cedulon/cose` reader
refuses as `cbor-too-large` is `disclosure-too-large`, and any other
bound of that reader, an element count or an integer range, stays
`disclosure-encoding`); then an absent or malformed `kid`,
`kemStatementHash`, `receiptHash`, or `ek` under its own name; then
any other header fault (`disclosure-header`); then `alg` (absent or
not an integer is `disclosure-header`; any other value is
`disclosure-alg`); then the values against the caller's; then opening.

Every CBOR item this package writes uses the core deterministic
encoding of RFC 8949 Section 4.2.1. A reader refuses any other
encoding of the same value as `disclosure-encoding`. The outer
structure and the protected-header bstr are checked separately: a
deterministic outer array can carry a non-deterministic protected
map, and that is `disclosure-encoding`.

Private-use labels, all below -65536, in the -71000 block:

| Label | Where | Meaning |
| --- | --- | --- |
| -71001 | COSE_Encrypt0 protected | `kemStatementHash`, 32-octet bstr |
| -71002 | COSE_Encrypt0 protected | `receiptHash`, 32-octet bstr |
| -71011 | sealed plaintext | `presentation`: `[presentation, pqHalf]`, or `[presentation, detachedIssuerHalf, holderPqHalf]` with the issuer payload `null` |
| -71012 | sealed plaintext | `pad`, a bstr of zero octets |
| -71021 | KEM key statement | `thumbprint`, tstr |
| -71022 | KEM key statement | `kemSuite`, uint, 0x0051 |
| -71023 | KEM key statement | `kemPublicKey`, bstr of 1665 octets |
| -71024 | KEM key statement | `disputeId`, tstr |
| -71025 | KEM key statement | `openingHash`, bstr of 32 octets |
| -71026 | KEM key statement | `notAfterMs`, uint |
| -71027 | KEM key statement | `destroyByMs`, uint |
| -71031 | KEM key status | `kemKeyHash`, bstr of 32 octets |
| -71032 | KEM key status | `status`, uint, 0 = valid, 1 = revoked |
| -71033 | KEM key status | `checkedAtMs`, uint |
| -71041 | proof of possession | `challenge`, bstr of 32 octets |
| -71042 | proof of possession | `statementHash`, bstr of 32 octets |
| -71043 | proof of possession | `openingHash`, bstr of 32 octets |
| -71044 | proof of possession | `mac`, bstr of 48 octets |

`kemKeyHash` is SHA-256 over the 1665-octet KEM public key. A hash
that 0.22.0 exposes as lowercase hex (`openingHash`,
`disclosureRecordHash`) is carried here as the 32 octets that hex
encodes, and compared as octets. These labels and -65601 change if
they are registered. -4 changes with the `ek` registration.

## Binding the encryption key to the party

A KEM key statement is a hybrid COSE_Sign1, content type
`application/cedulon-kem-key`, signed by the party's own pinned key
pair. The payload is one deterministic CBOR map of the seven labels
-71021 to -71027. One KEM key per dispute. A key generated for one
dispute limits a later leak of that private key to what was sealed to
it for that dispute.

A dispute is the pair (`disputeId`, `openingHash`), not `disputeId`
alone. A statement for another dispute or another opening is
`kem-key-dispute`.

The sender keeps one history for all parties, keyed by `kemKeyHash`,
not by party and not by signing key. A key signed under a second
pinned identity is the same key. Each entry holds the (`disputeId`,
`openingHash`) pair, the statement hash, and the signing identity,
and the identity is both keys of the pair. Every seal checks and
writes both invariants in one transaction, before it seals:

| Invariant | Same values again | Different values |
| --- | --- | --- |
| one KEM key, one (`disputeId`, `openingHash`, statement hash, signing identity), and no revocation | a second seal in the same dispute reuses the entry | `kem-key-reused`, `kem-key-statement-conflict`, or `kem-key-revoked` |
| one `disputeId`, one `openingHash` | allowed | `dispute-id-ambiguous` |

A revocation the history holds is named first (`kem-key-revoked`),
under every identity. Then another dispute for the same key is
`kem-key-reused`. Another statement hash, or another signing
identity, for a key already seen is `kem-key-statement-conflict`:
one KEM key has exactly one statement. Then another opening of a
`disputeId` already sealed is `dispute-id-ambiguous`. The same
values again are allowed. Sealing starts only after the transaction
commits. The store interface requires that no other transaction of
that store runs between the step's reads and its writes, and that
either every write is applied or none is. A refusal writes nothing.
The package ships no production store. The in-memory store is atomic
within one process. A real store must keep the pairings, the
revocations, and the proof-of-possession record durably, and must run
each transaction atomically.

The history protects one sender. Two senders do not share it. The
recipient closes that side. Its software generates a fresh KEM key
per (`disputeId`, `openingHash`), records the pairing, and answers a
proof-of-possession challenge only for a key that history already
holds under that same pair. A key it holds under another pair is
`kem-key-reused`, and it does not answer. A key it does not hold is
`kem-key-pop-failed`. A key it has revoked is `kem-key-revoked`.
Uniqueness across senders rests on that rule. The recipient history
uses the same store interface. A real recipient store must keep the
pairings and the revocations durably.

`destroyByMs` is the signed deadline by which the party destroys the
private key and every copy of it, backups included. The deadline is a
signed promise. Nothing in this package proves a key was destroyed.
A sender seals only when now < `destroyByMs` and `destroyByMs` is not
later than the disclosure record's `retentionUntilMs` or the
recipient retention statement's `retentionUntilMs`. A passed deadline
(now >= `destroyByMs`) is `kem-key-destroy-passed`. A later one is
`kem-key-destroy-late`. Sealing also requires a recipient retention
statement for that record. Where 0.22.0 reports a missing one as the
warning `recipient-retention-unstated` and leaves the guarantee
conditional, a sender refuses to seal without it
(`disclosure-retention-unstated`). That warning is unchanged for a
verifier that does not seal.

Before the first seal to a KEM key, the sender encapsulates to it and
sends the encapsulated key with a fresh 32-octet challenge, recorded
as unused, with `expiresAt` five minutes after the sender records it
(300000 ms). The party decapsulates, derives a confirmation key with
HKDF-SHA384 (salt empty, info "cedulon kem key confirmation", 48
octets), and returns an HMAC-SHA-384 over the deterministic CBOR
array

`["cedulon kem key confirmation v1", senderThumbprint, recipientThumbprint, enc, challenge, statementHash, openingHash]`

inside a hybrid COSE_Sign1, content type
`application/cedulon-kem-key-pop`. The confirmation key is used once
and then erased on each side. This is a key confirmation after the
pattern of NIST SP 800-227 Section 4.4. It does not claim conformance
to Section 4.4.1. Every challenge uses a fresh encapsulation, so the
confirmation key is fresh even when the KEM key is static.

The recipient answers only for a statement verified under its own
pin, naming its thumbprint, and only for a KEM key its history
already holds under that dispute and opening. The sender accepts the
answer only when the signature verifies under the pair that verified
the statement, the thumbprint in the MAC input is that pair's and
equals `statement.thumbprint`, the MAC verifies, and the challenge is
unused and unexpired. It then marks the challenge used, in the same
transaction that checks it. A challenge is accepted only while now <
`expiresAt`. Refusals: `kem-key-pop-failed` (the MAC or the bound
hashes do not verify, or no proof has passed for this key and pair),
`kem-key-pop-unsigned` (the signature is missing or by another key),
`kem-key-pop-replayed` (the challenge was never issued, already used,
or expired). The signed answer ties possession to the party. It does
not stop a party that holds a key from sharing it on purpose.

Before sealing, the sender MUST check all of the following. The
statement verifies under a signing key the sender passes in its own
pins for that party. A key carried only inside the presented
statement is not a pin, and sealing is refused (`kem-key-unpinned`).
The thumbprint of that verifying key, `statement.thumbprint`, and the
record's `recipient` are equal (`disclosure-thumbprint` when they are
not). `notAfterMs` has not passed: the statement is expired when
now is greater than `notAfterMs` (`kem-key-expired`); equality with
`notAfterMs` is still accepted. The suite is 0x0051. `disputeId` and
`openingHash` are the opening's.

The signature authorizes the KEM key. It does not prove the signer
holds the private key. The proof of possession is what checks that
the party can decapsulate to the key it signed. A party that signs a
key it cannot use locks itself out. A party that signs someone else's
key hands that person the disclosures meant for the party. Either way
the party's own pinned key made the choice.

A KEM key status is a hybrid COSE_Sign1 by that same pair, content
type `application/cedulon-kem-key-status`. It names `kemKeyHash`, not
a statement hash, so a revocation covers every statement that names
the key, under any identity. `status` is 0 (`valid`) or 1
(`revoked`). There is no third status. A revoked key stays revoked.
The party that needs encryption again generates a new KEM key and
signs a new statement. The sender keeps revocations in the same
history. A revocation it has seen always wins: a later `valid` status
does not undo it.

A status is accepted only when now - maximum age <= `checkedAtMs` <=
now + skew. The defaults are 300000 ms and 60000 ms. A caller may
pass shorter bounds and may not widen either past its default. A
missing status, or one for another KEM key, is
`kem-key-status-missing`. An older one is `kem-key-status-stale`. A
later one is `kem-key-status-future`. A revoked one is
`kem-key-revoked`. A status that does not verify under the statement's
pair is `kem-key-status-unsigned`. A `revoked` status is recorded and
refused whatever its time. Within the window, a `valid` status is
accepted when the history has not seen a revocation, including one
signed before a revocation the sender has not yet been shown.
Revocation does not unread what was sealed before it. `commitSeal`
reads the caller's `now` once inside the transaction, as a number or
as a function called once, and applies the window, `notAfterMs`, and
`destroyByMs` again there. A seal also requires that a proof of
possession has already passed for that key and pair
(`kem-key-pop-failed` when it has not).

## What is encrypted

One object per receipt the record lists, and the record lists at most
256. Each object holds one SD-CWT presentation: the issued blinded
receipt, the octets of its ML-DSA-87 half, the disclosures for the
authorized claims that are redacted, and the Key Binding Token with
`aud` set to the recipient, so that the business claims in the clear
together with the disclosed claims equal the authorized row.

The protected header's `receiptHash` names that receipt. An object
whose presentation is for another receipt is `disclosure-receipt-set`.
Across the objects presented for one record there is exactly one
object per listed receipt: none missing, none repeated, none for a
receipt the record does not list, and at least one. That is also
`disclosure-receipt-set`. Which object matches which receipt depends
on the protected `receiptHash`, not on the order the objects are
presented in. When more than one object is refused, the refusal
returned is that of the first refused object in the order presented,
at the earliest stage. `external_aad` stays `disclosureRecordHash`, so
an object cannot move to another record.

HPKE does not hide length. The sealed plaintext is a deterministic
CBOR map of exactly two keys, -71011 and -71012. The value of -71011
is the array `[presentation, pqHalf]` for a presentation that carries
only the issuer's ML-DSA-87 half. A hybrid holder presentation uses
three elements, `[presentation, detachedIssuerHalf, holderPqHalf]`:
the issuer half is a COSE_Sign1 whose payload is the CBOR simple
`null` (detached), and the opener restores that payload byte for byte
from the issued SD-CWT inside the Key Binding Token's `kcwt` before
verifying. The holder half is the third element. A two-element value
whose receipt names claim -71101 is `pq-signature-missing`. The
two-element array of a receipt that does not name that claim is
unchanged. The plain triple that keeps the issuer payload does not
fit in the bound below; the detached form does. `pad` is a bstr of zero
octets, the smallest length that makes the whole plaintext a multiple
of 1024 octets. The bstr header grows at 24 octets and at 256 octets,
so the smallest pad is at most 1279 octets. The encoder and the
decoder use one function for that length, from the stored lengths, not
from the restored issuer half. An opener refuses any other
pad length, a non-zero pad octet, a total that is not a multiple of
1024, or a missing or extra key (`disclosure-padding`). The padding
carries no chosen bits. What still leaks is the number of 1024-octet
blocks. The disclosure record stays signed and in the clear, and it
already lists its receipts, so their number was never hidden. Each
object hides that receipt's values. A padded plaintext is at most
14336 octets. Larger is `disclosure-too-large`. The limits of
`@cedulon/cose` do not change.

The clear record shows who was authorized to receive which claims. It
does not prove the sealed objects were delivered, or that the
recipient read them. After opening, what the recipient keeps is what
its signed retention statement already covers.

## What this guarantees and what it does not

It guarantees three things. Only the holder of the KEM private key
named by a statement that verifies under a key the caller pins for
that recipient can open the disclosure. The opened content is the
content the issuer signed, and the business claims are the row the
record authorized. The envelope verifies under the same Ed25519 and
ML-DSA-87 pair as the disclosure record.

It does not guarantee that a recipient keeps the plaintext to itself.
The retention statement is a signed promise, not a cryptographic
deletion. It does not guarantee confidentiality if that KEM private
key later leaks: what was sealed to the key can be opened. It does
not guarantee delivery. It does not guarantee the size of a disclosure
more closely than the 1024-octet block.

## Named refusals

A refusal is `{ ok: false, code, detail }`. The code is the name a
caller branches on. The detail is for people and is not parsed.
`sealDisclosure` and `openSealedDisclosure` return a code of this
package, or a cause they pass on from the presentation reader. They
do not throw that refusal.

The package's own codes:

| Code | What it names |
| --- | --- |
| `disclosure-encoding` | Not the deterministic CBOR this profile writes, or not its shape |
| `disclosure-kid` | `kid` absent, malformed, or not the recipient |
| `disclosure-statement-hash` | `kemStatementHash` absent, malformed, or not the statement |
| `disclosure-receipt-set` | The receipt set is wrong: a header `receiptHash`, or the objects against the record's receipts |
| `disclosure-ek` | `ek` absent, not a bstr, or not 1665 octets |
| `disclosure-header` | A header label outside the allowed set, in the wrong bucket, or of the wrong type (a label repeated in one map is `disclosure-encoding`) |
| `disclosure-alg` | `alg` other than -65601 |
| `disclosure-open-failed` | HPKE open failed, or the private key is not the 32-octet seed |
| `disclosure-too-large` | A padded plaintext over 14336 octets, or an octet length past the `@cedulon/cose` reader |
| `disclosure-padding` | The pad is not the smallest, not all zero, the total is not a multiple of 1024, or a key is missing or extra |
| `pq-signature-missing` | The ML-DSA-87 half is missing or empty |
| `kem-key-length` | The KEM public key is not 1665 octets, or `kemSuite` is not 0x0051 |
| `pq-unsupported-runtime` | This runtime's Web Crypto does not have the suite |
| `kem-key-unpinned` | The statement verifies under none of the caller's pinned pairs |
| `disclosure-thumbprint` | The verifying key, `statement.thumbprint`, and `recipient` are not all equal |
| `kem-key-expired` | now > `notAfterMs` |
| `kem-key-dispute` | The statement names another `disputeId` or another opening |
| `kem-key-destroy-passed` | `destroyByMs` is not after now |
| `kem-key-destroy-late` | `destroyByMs` is later than a retention it must not outlive |
| `disclosure-retention-unstated` | The sender holds no recipient retention statement; sealing is refused. The 0.22.0 warning `recipient-retention-unstated` is a different name and is unchanged |
| `kem-key-status-missing` | No status for this key and pair |
| `kem-key-status-stale` | `checkedAtMs` is older than now minus the maximum age |
| `kem-key-status-future` | `checkedAtMs` is later than now plus the skew |
| `kem-key-revoked` | The key is revoked, by a status presented now or by a revocation the history has seen |
| `kem-key-status-unsigned` | The status does not verify under the statement's pair |
| `kem-key-pop-failed` | The proof-of-possession MAC or its bound hashes do not verify, or no proof has passed for this key and pair |
| `kem-key-pop-unsigned` | The proof-of-possession answer does not verify under the statement's pair |
| `kem-key-pop-replayed` | The challenge was never issued, is already used, or is expired |
| `kem-key-reused` | The KEM key is already bound to another (`disputeId`, `openingHash`). The recipient uses the same name when it is asked to answer for a key it holds under another pair, and it does not answer |
| `kem-key-statement-conflict` | A second statement, or a second signing identity, for a KEM key already seen |
| `dispute-id-ambiguous` | A `disputeId` already sealed under another `openingHash` |
| `kem-key-sign-failed` | A signer failed while signing a statement, a status, or an answer. A runtime without ML-DSA-87 stays `pq-unsupported-runtime` |
| `disclosure-clear-claim-unauthorized` | A claim is in the clear and the record's row for that receipt does not authorize it |
| `disclosure-claim-set` | A claim is missing, extra, or repeated against the authorized row, counted as a list. A repeated disclosure, which the receipts reader names `duplicate-disclosure`, is returned as this code and is not passed on under that name |
| `disclosure-envelope-unsigned` | The outer hybrid COSE_Sign1 is missing, or it is signed by a pair other than the record's. Both halves are compared |

When the presentation reader or the presentation's hybrid envelope
refuses, `sealDisclosure` and `openSealedDisclosure` pass the cause on
as the code. The receipts result's own code is often
`pq-suite-mismatch`; the code this package returns is the cause, not
that wrapper. `duplicate-disclosure` is the exception: it is
`disclosure-claim-set`. The causes that are passed on are:

| Cause passed on | Where it comes from |
| --- | --- |
| `missing-kbt` | The bytes are not a presentation, or the Key Binding Token is missing |
| `kbt-aud` | The audience is missing or is not the recipient |
| `kbt-claims` | The Key Binding Token's claims are not the presentation's |
| `kbt-time` | The Key Binding Token's time claim is absent or malformed |
| `kbt-cnf` | The Key Binding Token is not signed by the holder the issuer bound |
| `issuer-signature` | The issued credential does not verify under the issuer pin |
| `sd-claims-empty` | The disclosure array is present and empty |
| `disclosure-digest-mismatch` | A disclosure does not match a salted digest the issuer signed |
| `disclosure-structural` | A disclosure names a claim that is not redactable, or one that is also in the clear |
| `hybrid-policy-invalid` | The receipt policy is not a pinned hybrid policy |
| `pq-unsupported-runtime` | The presentation's envelope, when the runtime has no ML-DSA-87. The package also uses this name for its own suite |
| `pq-signature-missing` | The presentation has no ML-DSA-87 half, or a two-element plaintext whose receipt names claim -71101. The package also uses this name for its own objects |
| `pq-suite-mismatch` | The presentation's envelope is not the hybrid receipt profile |
| `pq-signature-bad` | The presentation's ML-DSA-87 signature does not verify |
| `issuer-key-mismatch` | The presentation's key identifiers match no pinned pair |
| `classic-signature-bad` | The presentation's Ed25519 signature does not verify |

On the sealed object's own envelope, only `pq-signature-missing` and
`pq-unsupported-runtime` are returned as themselves. Any other failure
of that envelope is `disclosure-envelope-unsigned`. That mapping is
not the cause list above. The cause list is the presentation inside,
after the object has opened.

`verifyDisputeSealed` is separate from that refusal. It returns the
dispute report `verifyDispute` returns for the same input. When that
report's `ok` is false, the result is `{ ok: false, report, refusal: null }`,
whether or not the report has `refused`, and nothing is opened. A
sealed refusal is a different result: the report's `ok` is true, and
`refusal` is the first refusal of the options, the KEM key statement,
or the sealed objects. When opening succeeds, the result carries each
receipt's presentation beside the receipt hash and the business
claims. A missing recipient retention statement does not do either.
The report stays conditional, with the 0.22.0 warning
`recipient-retention-unstated`, and opening continues.

`verifyDisputeSealedHybrid` has the same result. Its report is the one
`verifyDisputeHybrid` returns for the same input and trust, so a failed
report can also be refused as `dispute-trust-not-input` or
`hybrid-policy-invalid`, or with the other codes of the hybrid dispute
report (`spec/notes/disclosure-record.md`, "Hybrid dispute report"); its
`refusal` is then null and nothing is opened. Its sealed refusals are
the codes above, in the same order; it adds no code.

## Entry points

`verifyDispute` is unchanged. It stays synchronous. It reads only the
fields it already read. It keeps no state between calls. It does not
import this package.

Sealed disclosures are checked by `verifyDisputeSealed(input, sealed, options)`
in this package. It runs the same dispute verification through
`verifyDisputeStructured`. The report on the result is that report.
The structured facts (the disclosed claims, the opening, the record's
classic COSE octets, `disclosureRecordHash`, the verified retention,
and the key pair that verified the record) are what opening uses. They
replace reading a `detail` string. The public results of `verifyDispute`
do not change. Each field of the dispute input is read at most once,
with the read `verifyDispute` uses for it, at the moment that path
asks for it.

Sealed disclosures of a dispute with a hybrid opening are checked by
`verifyDisputeSealedHybrid(input, trust, sealed, options)`. It runs
`verifyDisputeHybridStructured(input, trust)` the way
`verifyDisputeSealed` runs `verifyDisputeStructured`. `input` and
`trust` are read only by that verification, by its rules; the sealed
stage reads neither again. It uses what the structured result verified,
each fact read once: the opening's `disputeId`, the record's claims,
its hash, the pair that verified it, and the sender's policy as
`trust.policy` was read, which verifies each object's envelope. The
options are `verifyDisputeSealed`'s. The KEM key statement stays under
the caller's `kemPins`; its thumbprint MUST be the record's `recipient`,
and its `disputeId` and `openingHash` the opening's and the record's,
before anything is opened. Each object opens only under the verified
record's hash as `external_aad` and its `recipient` as `kid`.

`sealDisclosure(history, input)` seals every receipt the record lists,
or returns one refusal and no objects. It does not parse or verify
the disclosure record or the opening. The caller passes what its own
verification of them established, including the pair that verified the
record. The sender's signing pair MUST be that pair, both halves. A
history entry that an earlier receipt of the same call already
committed stays; a later seal with the same values is accepted again.

`openSealedDisclosure(input)` opens the sealed objects of one record.
The caller passes the record's verified facts, the policy the record
verified under, the policy that pins the receipts' issuer, the hash
of the recipient's KEM key statement, and the recipient's 32-octet
private key.

`verifyDispute` checks one opening per call and has no history, so it
does not apply `dispute-id-ambiguous`. `verifyDisputeSealed` and
`verifyDisputeSealedHybrid` do not either: one call sees one opening.

## Open question

`verifyDispute` accepts two signed openings that share a `disputeId`
and name different receipts. Each call sees one opening, and the
verifier keeps no history between calls. Sealing a second opening
under the same `disputeId` with a new KEM key is refused, in the
sender's history, as `dispute-id-ambiguous`; with the KEM key already
bound to the first opening it is refused as `kem-key-reused`. Whether
`verifyDispute` itself should refuse that case is open. Answering it
needs state the verifier does not have, or a new API, and this note
does not add either.
