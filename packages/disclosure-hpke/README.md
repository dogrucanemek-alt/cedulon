# `@cedulon/disclosure-hpke`

Seals each receipt a disclosure record lists to that record's recipient, and
opens those objects. `spec/notes/disclosure-encryption.md` is the note, not a
posted draft.

The entry points are `sealDisclosure`, `openSealedDisclosure`, and
`verifyDisputeSealed`. The three blocks below are one module, in that order.

```ts
import {
  openSealedDisclosure,
  sealDisclosure,
  verifyDisputeSealed,
  type OpenSealedDisclosureInput,
  type SealDisclosureInput,
  type SenderHistoryStore,
  type VerifyDisputeSealedOptions,
} from "@cedulon/disclosure-hpke";

export async function sealDisclosureExample(history: SenderHistoryStore, input: SealDisclosureInput) {
  const sealed = await sealDisclosure(history, input);
  if (!sealed.ok) return sealed;
  return sealed.sealed;
}

```

```ts
export async function openSealedDisclosureExample(input: OpenSealedDisclosureInput) {
  const opened = await openSealedDisclosure(input);
  if (!opened.ok) return opened;
  return opened.receipts;
}

```

```ts
export async function verifyDisputeSealedExample(
  input: Parameters<typeof verifyDisputeSealed>[0],
  sealed: readonly unknown[],
  options: VerifyDisputeSealedOptions,
) {
  const verified = await verifyDisputeSealed(input, sealed, options);
  if (!verified.ok) return verified;
  return verified.receipts;
}
```

`sealDisclosure` and `openSealedDisclosure` return `{ ok: true, ... }` or a refusal
`{ ok: false, code, detail }`. `verifyDisputeSealed` returns `{ ok: true, ... }` or
`{ ok: false, report, refusal }`: `refusal` is null when the dispute report itself
did not verify (nothing was opened), and otherwise names the first refusal.

## What it does not guarantee

Only the holder of the KEM private key named by a statement that verifies
under a key the caller pins can open the disclosure. The opened content is
what the issuer signed, and the business claims are the row the record
authorized. The envelope verifies under the record's Ed25519 and ML-DSA-87
pair, both halves. It does not guarantee that a recipient keeps the plaintext
to itself (the retention statement is a promise), confidentiality if that
KEM private key leaks, delivery, or the size of a disclosure more closely
than a 1024-octet block.

A verifier that does not decrypt never loads this package. `@cedulon/audit`,
`@cedulon/cose`, and `@cedulon/receipts` do not depend on it, and
`verifyDispute` does not import it.

## Suite

One suite, and no other is accepted: HPKE KEM MLKEM1024-P384 (0x0051), KDF
HKDF-SHA384 (0x0002), AEAD AES-256-GCM (0x0002), the suite of
draft-ietf-hpke-pq-05 Appendix A.6, through `hpke` 1.1.10. Base mode, empty
`info`, no `psk_id`. The public key is 1665 octets, the private key the
32-octet seed, `ek` 1665 octets.

## Object

- protected: exactly `{1: -65601, 4: kid, -71001: kemStatementHash, -71002: receiptHash}`;
  `kid` is the UTF-8 octets of the recipient string, both hashes 32 octets.
- unprotected: exactly `{-4: ek}`.
- ciphertext: carried in the structure (never nil), untagged.
- HPKE `aad`: the Enc_structure `["Encrypt0", protected, external_aad]`, where
  `external_aad` is the caller's 32-octet disclosure record hash.

The opener checks the outer encoding, then the protected header bstr on its
own, then an absent or malformed `kid` (an empty `kid`, or one that is not
well-formed UTF-8, is `disclosure-kid`), `kemStatementHash`, `receiptHash`
or `ek` under its own name, then any other header fault, then `alg`, then
the values against the caller's, then opens. The caller supplies the
expected `kid` and hashes; `sealEncrypt0` and `openEncrypt0` do not verify a
KEM key statement, a presentation or an outer signature.
`disclosure-too-large` names an octet length beyond a bound; any other
bound of the CBOR reader (element count, integer range) is
`disclosure-encoding`.

## KEM key statement, status and proof of possession

Each object is a hybrid COSE_Sign1 pair (Ed25519 and ML-DSA-87) carrying a
deterministic CBOR map; each is verified under one pinned pair at a time.

- `signKemStatement`, `checkKemStatement`: the recipient's statement of its
  KEM public key (`application/cedulon-kem-key`). The check verifies it
  under the caller's pins, then requires the verifying key's thumbprint,
  the statement's thumbprint and the record's recipient to be equal, then
  checks the expiry, the dispute and opening, and the destruction time
  against the record's and the recipient's retention. `kemStatementHash` is
  the SHA-256 of the classic half's octets.
- `signKemKeyStatus`, `checkKemKeyStatus`: a status signed by the
  statement's pair (`application/cedulon-kem-key-status`), accepted when
  `now - maxAgeMs <= checkedAtMs <= now + skewMs` (defaults 300000 and
  60000; a caller may pass shorter ones). A revoked status is refused and
  recorded; a recorded revocation is never undone.
- `issuePopChallenge`, `answerPopChallenge`, `acceptPopAnswer`: the proof
  of possession. A challenge is a fresh encapsulation to the statement's key
  and 32 random octets, valid for 300000 ms. The answer
  (`application/cedulon-kem-key-pop`) carries an HMAC-SHA-384 under
  HKDF-SHA384(shared secret, empty salt, "cedulon kem key confirmation", 48)
  and is signed by the statement's pair. The recipient answers only for a
  KEM key its history already holds. The signers are taken before the first
  await, and an answer is returned only when it verifies under that pair.
  Only an answer whose signature and MAC pass consumes the challenge, and
  only once. An expired challenge's expected MAC is cleared (zero-filled,
  then dropped) when that answer is refused and when a new challenge is
  issued. A signer that fails while signing a statement, a status or an
  answer is `kem-key-sign-failed`; a runtime without ML-DSA-87 stays
  `pq-unsupported-runtime`.
- `commitSeal`: records a seal in the sender history once a proof passed
  for that KEM key under that signing pair. Inside that transaction it
  reads the caller's clock once and refuses a stale or future status, a
  passed `notAfterMs` or a passed `destroyByMs`. A revocation already seen
  is still named first.

## Dispute with sealed disclosures

`verifyDisputeSealed(input, sealed, options)` runs `verifyDisputeStructured`
(`@cedulon/audit`) on the dispute input, reading each of its fields once, as
`verifyDispute` reads it; the report is `verifyDispute`'s. A report whose
`ok` is false is returned as it is (`refusal: null`) and nothing is opened.
Otherwise the recipient's statement (`options.kemStatement`) is verified
under `options.kemPins` and must name the record's `recipient`, the
opening's `disputeId` and the record's `openingHash`; then
`openSealedDisclosure` opens the objects with the record's facts and pair
from the structured result, the dispute input's own `policy` as the record
policy and `options.receiptPolicy` for the receipts. On success `receipts`
holds, per listed receipt, `receiptHash`, its business claims (the structural
claims left out), and `presentation`, the same object `openSealedDisclosure`
returns for that receipt (`holderPqCoseHex` only when the plaintext carried
the holder half). `verifyDisputeSealedHybrid` returns that same receipt
shape. Without a recipient retention statement the report stays conditional
with the 0.22.x warning `recipient-retention-unstated`. A refused dispute
returns no receipts.

## Histories

`MemorySenderHistory` and `MemoryRecipientHistory` implement one store
interface: `transaction(step)` runs a synchronous step over the state and
applies its writes before another transaction reads, so each check and its
write are one atomic operation. The sender history holds, per KEM key hash,
one (disputeId, openingHash), one statement and its signing identity (both
keys); one openingHash per disputeId; the revocations, permanent and
holding under every identity; the issued challenges; and the passed
proofs. The recipient history holds one (disputeId, openingHash) per KEM
key and its revocations; `exportData` and `importData` carry it as plain
data.

The in-memory stores are atomic within one process only. A real store must
keep the key pairings, the revocations and the proof-of-possession records
durably, and run each transaction atomically; this package ships no
production store.

## Sealed plaintext

The deterministic CBOR map `{-71011: [presentation, pqHalf], -71012: pad}`:
the presentation octets, the octets of its issuer ML-DSA-87 COSE half, and the
smallest all-zero pad (at most 1279 octets) that makes the map a multiple of
1024 octets. A padded plaintext is at most 14336 octets.

`sealDisclosure` takes an optional `holderPq`, the holder's ML-DSA-87 signer,
beside `holder`. With it, label -71011 holds
`[presentation, detachedIssuerHalf, holderPqHalf]`: the issuer half is a
COSE_Sign1 whose payload is the CBOR simple `null`, and the opener restores
that payload from the issued SD-CWT inside the presentation's `kcwt` before
verifying. Without `holderPq` the map stays the two-element map above. A
receipt whose issued payload names claim -71101 is refused as
`pq-signature-missing` when `holderPq` is absent; it is not sealed as a
classic presentation. With `holderPq`, a receipt that names no claim -71101
(`pq-signature-missing`) or a holder key other than the one claim -71101 names
(`issuer-key-mismatch`) is refused before the seal transaction.

`openSealedDisclosure` returns that presentation on each opened receipt
(`{ hybrid: 1, receipt: { encoding, coseHex, holderPqCoseHex }, pqCoseHex }`,
with `holderPqCoseHex` only when the plaintext carried the holder half), which
is the object `auditHybrid` accepts with `holder: true`. A 0.24.0 two-element
object still opens, except one whose receipt names claim -71101 and carries no
holder half: that object is `pq-signature-missing`. A 0.24.0 opener refuses a
compact triple inside the size bound as `disclosure-encoding` (`the value of
-71011 has 3 elements, not 2`), a new label as `disclosure-padding` (`key
-71013 is not one of -71011 and -71012`), and an object of 14337 octets as
`disclosure-too-large` (`the sealed plaintext is 14337 octets; at most 14336`)
before it reads the map.

## Labels

`alg` -65601 and the labels -71001, -71002, -71011, -71012 (and the -71021 to
-71044 labels named in `suite.ts`) are private-use values below -65536. `ek`
-4 is the value draft-ietf-cose-hpke-27 assumes for its TBD11. They change
when the values are registered.

## Runtime

The post-quantum cases need Node 24.7. Node 24.6.0 does not run MLKEM1024-P384
with `hpke` 1.1.10, and there sealing, and opening a well-formed object,
return `pq-unsupported-runtime`.

Repository: https://github.com/dogrucanemek-alt/cedulon
