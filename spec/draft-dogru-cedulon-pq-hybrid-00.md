---
title: "Hybrid Ed25519 and ML-DSA-87 Signatures for Cedulon Receipts and Checkpoints"
abbrev: Cedulon PQ Hybrid
docname: draft-dogru-cedulon-pq-hybrid-00
date: 2026-12-05
category: info
submissiontype: independent
ipr: trust200902
area: sec
workgroup:
keyword:
  - Cedulon
  - COSE
  - Ed25519
  - ML-DSA
stand_alone: true
smart_quotes: false
pi:
  - toc
  - sortrefs
  - symrefs
author:
  -
    ins: E. C. Dogru
    name: Emek Can Dogru
    org: VERAX TEKNOLOJI LIMITED SIRKETI
    country: Turkey
    email: e.dogru@cedulon.com
normative:
  RFC8032:
  RFC9052:
  RFC9964:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: "204"
    target: https://doi.org/10.6028/NIST.FIPS.204
  CEDULON-CORE:
    title: "Spend Receipts and Payment Rail Reconciliation for AI Agents"
    author:
      - ins: E. C. Dogru
        name: Emek Can Dogru
    date: 2026
    seriesinfo:
      Internet-Draft: draft-dogru-cedulon-core-07
    target: https://datatracker.ietf.org/doc/draft-dogru-cedulon-core/07/
informative:
  RFC7942:
---

--- abstract

This document specifies an optional second signature on the spend
receipts and epoch checkpoints of {{CEDULON-CORE}}. The nested object
keeps the core profile, including its Ed25519 signature. A wrapper
adds one ML-DSA-87 COSE_Sign1 over the same payload and binds that
signature to the classic COSE bytes. A verifier that does not
implement this profile reads the nested object and does not read the
wrapper.

--- middle

# Introduction

{{CEDULON-CORE}} defines a spend receipt and an epoch checkpoint as a
COSE_Sign1 {{RFC9052}} signed with Ed25519 {{RFC8032}}. This profile
adds a second COSE_Sign1, signed with ML-DSA-87 {{RFC9964}} {{FIPS204}},
in a wrapper around that object. The nested receipt or checkpoint is
not rewritten. Its claims, its Ed25519 signature, and its content type
stay the bytes {{CEDULON-CORE}} already defines. A verifier that does
not implement this profile reads the `receipt` or `checkpoint` member
and obtains that object unchanged.

The profile applies when the caller passes a hybrid policy to the
audit. An audit with no policy, and an audit whose policy has an own
enumerable member `mode` with the value `classic` and no other
enumerable member, is the audit of {{CEDULON-CORE}} and does not read
a PQ half. `auditWindows`, the MCP server, the x402 adapter, and
the command-line audit stay on that classic entry.

When a hybrid policy is in force, both halves are required. An object
that has only the Ed25519 signature is not accepted.

# Conventions

{::boilerplate bcp14-tagged}

PQ half:
: The ML-DSA-87 COSE_Sign1 carried in `pqCoseHex`.

Classic half:
: The nested receipt or checkpoint, which is a COSE_Sign1 of
  {{CEDULON-CORE}}.

The COSE algorithm identifier -19 is Ed25519. The COSE algorithm
identifier -50 is ML-DSA-87, registered by {{RFC9964}}.

# Wire format

A hybrid receipt is a JSON object with exactly three members:
`hybrid`, `receipt`, and `pqCoseHex`. A hybrid checkpoint is the same
object with `checkpoint` in place of `receipt`. No other member is
accepted. `hybrid` is the number 1. A JSON parser that accepts the
token `1.0` yields the number 1, and that value is version 1. Any
other value, including a string, is refused as `pq-suite-mismatch`
with detail `wrapper-version`.

Members of a wrapper presented as an object are own data properties.
An accessor is not called and is refused as `pq-suite-mismatch` with
detail `wrapper-members`. An inherited member is absent. An object
that has no `hybrid` member and that has `claims`, `coseHex`,
`encoding`, `signature`, or `publicKeyPem` is a classic object and is
refused as `pq-signature-missing` with detail `legacy-object`. Any
other object without `hybrid` is `pq-suite-mismatch` with detail
`wrapper-members`. The member for the other role, present while this
role's member is absent, is `pq-suite-mismatch` with detail
`wrapper-role`. The role member MUST be an object.

`pqCoseHex` absent, undefined, or the empty string is
`pq-signature-missing` with detail `pq-absent`. A present `pqCoseHex`
that is not a string, including null, a number, or an object, is
`pq-signature-bad` with detail `pq-hex-type`.

## Classic half

The classic half is the COSE_Sign1 already defined for that role. Its
protected header carries algorithm -19, a `kid`, and content type
`application/cedulon-receipt+cbor` or
`application/cedulon-checkpoint+cbor`, matching the role. It MUST NOT
carry the text label `cedulon-pair`. The unprotected header MUST be an
empty map. The signature value is 64 octets.

The receipt's base64 `signature` member is a copy of that Ed25519
signature. It is an unsigned surface. This profile does not read it,
and a different copy does not by itself refuse the object.
`encoding` on a receipt MUST be the string `cose`. `encoding` on a
checkpoint is not read.

`receiptHash`, `checkpointHash`, receipt and checkpoint chain links,
the countersignature claim -70401, witness commitments, and SCITT
commitments are computed from the classic COSE bytes, as
{{CEDULON-CORE}} defines them. A different ML-DSA-87 signature over
the same classic bytes does not change those values. The public-hash
anchor encoding and the SCITT anchor stub read the classic receipt
and do not read `pqCoseHex`.

## PQ half

The PQ half is an untagged COSE_Sign1: a CBOR array of four, with no
tag. The unprotected header MUST be an empty map. The payload MUST be
the same bytes as the classic payload. The protected header carries:

* algorithm -50
* the same content type as the classic half
* `kid`
* the text label `cedulon-pair`

`cedulon-pair` is not an integer label. Its value MUST be a CBOR array
of three items: the integer 1, an array of the two integers -19 and
-50 in that order, and a byte string. That byte string MUST be
SHA-384 of the entire presented classic COSE_Sign1, signature
included, which are the original classic bytes and not a re-encoding.
Any other PQ algorithm, including -48 and -49, is refused.

A protected `crit` header (label 2) is accepted on either half when
it is an array whose entries are drawn from the integers 1, 3, and 4,
each at most once, and each listed label is present in that header.
`cedulon-pair` is not one of those integers, so it cannot appear in
`crit`. Any other protected label is refused.

`kid` in each protected header is the leading 8 octets of SHA-256 of
that algorithm's canonical SubjectPublicKeyInfo DER. The verifier
does not treat a key carried on the evidence as the signer's
identity. It selects one configured pair whose two key identifiers
equal the two protected `kid` values, then checks each signature under
that pair's key.

The ML-DSA-87 signature is pure ML-DSA {{FIPS204}} over the COSE
`Sig_structure` {{RFC9052}}. The external additional authenticated
data is empty. The ML-DSA context string is empty, as {{RFC9964}}
requires for this algorithm. A signature produced under any other
context does not verify. The signature value is 4627 octets.
HashML-DSA is not this signature.

## Evidence checks

After a hybrid policy object, and after the verification probe of
{{probe}}, the evidence verifier applies these checks in order. A
value that is not a hybrid policy object is
`hybrid-policy-invalid` with detail `policy`, and the probe does not
run.

1. Wrapper shape, as this section states. A missing or empty
   `pqCoseHex` is `pq-signature-missing`. A `pqCoseHex` that is not a
   string is `pq-signature-bad`.
2. The PQ hex length, then the classic `coseHex`. A string longer
   than 131072 characters is refused before its characters are
   scanned: the PQ string as `pq-signature-bad` with detail
   `pq-hex-too-long`, the classic string as `pq-suite-mismatch` with
   detail `classic-hex-too-long`. An odd length, an uppercase digit,
   or a character that is not a hex digit keeps that decoder detail
   (`hex-odd`, `hex-not-lowercase`, `hex-not-hex`). Classic hex
   failures are `pq-suite-mismatch`. PQ hex failures are
   `pq-signature-bad`.
3. COSE decode of the classic bytes, then of the PQ bytes. A classic
   decode failure is `pq-suite-mismatch` and keeps the decoder's
   detail. A PQ decode failure is `pq-signature-bad` and keeps the
   decoder's detail.
4. The profile: algorithms, content types, labels, payload equality,
   and the `cedulon-pair` digest. A mismatch is `pq-suite-mismatch`.
5. Presented claims. On a receipt, `encoding`, the claim object, the
   manifest flag, the hash grammar, canonical equality of the decoded
   payload with the presented claims, and the receipt nonce. On a
   checkpoint, the claim object, the hash grammar, and that same
   canonical equality. `encoding` is not read on a checkpoint. A
   mismatch is `pq-suite-mismatch`.
6. No configured pair for the two `kid` values is
   `issuer-key-mismatch` with detail `kid`.
7. A PQ signature whose length is not 4627 octets, then a classic
   signature whose length is not 64 octets, before either verification
   call. The PQ length is `pq-signature-bad`. The classic length is
   `classic-signature-bad`.
8. The Ed25519 signature, then the ML-DSA-87 signature. The base64
   copy is not a step. An Ed25519 failure is `classic-signature-bad`.
   An ML-DSA-87 failure is `pq-signature-bad`.

Success of this evidence check is a result whose only member is `ok`
with the value true. A
`publicKeyPem` that differs from the pinned Ed25519 key is visible to
the caller and is not a refusal of this check. A throw from the
decoder or the platform verify operation on this path is
`pq-signature-bad` with detail `pq-verify`.

## Signing

Hybrid receipt signing and hybrid checkpoint signing encode the claims
once, measure those payload bytes against the string and nesting
limits of {{bounds}}, and sign those same bytes in both halves. A
failure throws, and no wrapper is returned.

The PQ signer accepts algorithm -50 only. The public key MUST be a
canonical ML-DSA-87 SPKI. The signing probe of {{probe}} runs before
the signature is requested. The self-check rebuilds `Sig_structure`
from the protected header and the payload that are written into the
COSE. It does not verify a buffer the signer callback can modify. The
returned signature MUST be 4627 octets and MUST verify under the
signer's public key. The names thrown on this path include
`cose-key-type`, `pq-unsupported-runtime`, `pq-suite-mismatch`,
`pq-signer-failed`, and `cbor-too-large`.

`pemPqSigner` accepts only a `PRIVATE KEY` PEM whose DER is 54 octets
and begins with the seed PKCS#8 prefix for ML-DSA-87. The text is at
most 512 characters, checked before import. The imported type MUST be
`ml-dsa-87`, and the SPKI derived from that key MUST equal the
supplied public key. An expanded private key does not match that DER
and is refused with `cose-key-type`. A derived SPKI that differs is
`cose-key-mismatch`. The signing probe runs before the private key is
imported, so a bad runtime on a well-formed seed is
`pq-unsupported-runtime` and not a key-type error.

# Policy {#policy}

`createHybridPolicy` takes one object. The members are `mode`,
`issuerId`, `receiptPairs`, and `checkpointPairs`. Any other member is
`hybrid-policy-invalid` with detail `config-shape`.

The checks run in this order. A failure returns at that step.

1. A value that is not an object, a `mode` other than `hybrid`
   (including `pq-only`), or an `issuerId` that fails the rule in
   {{bounds}} is `hybrid-policy-invalid`. The details are
   `config-type`, `mode`, and `issuer-id`. Mode is decided before any
   pin is read. An extra member is decided in this same step, still
   before pins.
2. Pin shape, bounds, canonical DER, count, and a kid collision are
   `hybrid-pin-invalid`. This step does not probe and does not import
   a key. A missing `receiptPairs` or `checkpointPairs` member is
   detail `pair-missing`.
3. A failed verification probe is `pq-unsupported-runtime` with detail
   `runtime`. No pin is imported.
4. After that probe, a native key whose type is not the expected
   algorithm is `hybrid-pin-invalid` with detail `spki-type`.

Each role is an array of 1 to 32 entries. Each entry has exactly the
members `ed25519Spki` and `mlDsa87Spki`. Each value is a public PEM or
canonical padded base64 SubjectPublicKeyInfo, within the bounds of
{{bounds}}. The same DER MAY appear in more than one entry. Two
different DERs that share a key identifier within one role and one
algorithm are `hybrid-pin-invalid` with detail `kid-ambiguous`.

The verifier selects the one configured pair for that role whose two
key identifiers equal the two protected headers. A key carried on the
evidence has no authority.

On the audit entry, `hybrid-pin-invalid` is reported as
`trust-key-unreadable` with detail `hybrid-pin-invalid`.
`pq-unsupported-runtime` is reported as that code.
`hybrid-policy-invalid` is reported as `presented-object-malformed`
with detail `hybrid-policy-invalid`. The finer policy details are not
copied into the audit report.

# Bounds {#bounds}

Each hex envelope, classic or PQ, is at most 131072 characters. The
length is decided before the characters are scanned and before CBOR
decode. 131072 is twice the CBOR size limit, in hex digits.

CBOR input is at most 65536 bytes. Nesting deeper than 16 levels is
refused. An array or a map of more than 4096 entries is refused. A
text or byte string of more than 16384 bytes is refused. The decoder
also refuses a non-deterministic encoding, a duplicate map key, a
truncated item, trailing bytes, a tag, a floating-point value, and an
indefinite length. The detail name is the decoder's name.

Public pin text is at most 4096 characters, checked before base64 or
PEM decode. Ed25519 SPKI DER is 44 octets. ML-DSA-87 SPKI DER is 2614
octets. The ML-DSA-87 algorithm identifier is OID
2.16.840.1.101.3.4.3.19, parameters are absent, and the bit string's
unused-bits octet is zero. The check is the whole canonical prefix and
the whole length. An OID that only occurs inside the key bits does
not pass.

A public value is either a `PUBLIC KEY` PEM or canonical padded
base64. PEM lines other than the armor are 64 characters, except the
last line, which is shorter or equal. An empty body line is refused.
Base64 is canonical when decoding it and encoding it again yields the
same text.

Private ML-DSA-87 PEM text is at most 512 characters, checked before
import.

`issuerId` is a string of 1 to 256 UTF-16 code units. No code unit
below U+0020 is accepted, and U+007F is not accepted.

# Presented files and JSON {#presented}

An evidence file and a pin file are one JSON text. Both are admitted
from the raw bytes before any member is used.

The file is at most 262144 bytes. A longer file is refused, and no
member of it is read. The bytes MUST be UTF-8. An ill-formed sequence,
including an overlong form, is refused. The decoder does not replace
those bytes with U+FFFD. A leading EF BB BF is U+FEFF. It is not
stripped, and it is not JSON whitespace, so the text is refused.

The top-level value is depth 0. Each value inside an array or object
is one level deeper than the array or object that contains it. A value
whose depth is greater than 64 is refused, including a value inside a
member the verifier does not read. Sixty-three arrays nested directly
under the role object, the innermost one empty, put that array at
depth 64 when the wrapper is the top-level value, and that array is
accepted. A number inside that array is depth 65 and is refused.

A repeated member name keeps the last value, in an evidence file and
in a pin file.

A number is the IEEE-754 binary64 value of its decimal, the same value
a JSON parser produces for that token. An exponent that overflows that
format is positive or negative infinity. A non-finite number used as a
version or a claim is refused. -0 and 0 are one claim value.

The top-level value of an evidence file is the hybrid wrapper. The Go
runner does not read an `evidence` member of that wrapper. Its
`-vector` flag selects the vector file: the file's `evidence` member
is the hybrid wrapper, and the other members of the vector file are
not wrapper members. A hybrid wrapper that also has an `evidence`
member is refused for that extra member when it is read without
`-vector`.

A pin file uses the same reader. `ed25519SpkiPem` and `mlDsa87SpkiPem`
MUST be strings. The PEM and base64 bounds apply after the file has
been admitted. Those two names are the file's names. The policy object
in {{policy}} uses `ed25519Spki` and `mlDsa87Spki` for the same DER
text.

`verifyHybridReceipt` and `verifyHybridCheckpoint` take an object the
caller has already parsed. A byte limit cannot apply to an object. A
file is read through the admission above before those functions.

The hybrid audit, before it reads a member for judgement, accepts only
plain data: objects whose prototype is `Object.prototype` or null,
arrays whose prototype is `Array.prototype`, and primitives. Every
member is an own data property with a string key. A proxy, an
accessor, a function, or a symbol key is refused. An array member
other than an index or `length` is refused. The refusal is
`presented-object-malformed` with detail `not-data`, before any member
is read, so no caller code runs during the audit, and every value read
is the value judged. JSON text parsed in the same JavaScript realm, and
within the walk bounds below, passes this check. Data parsed in
another realm has that realm's prototypes and MUST be parsed again, or
cloned, in this realm.

An object or array nested deeper than 256 levels, more than 4000000
objects, or an array longer than 4000000 entries throws
`audit-too-large` on the `hybrid-depth`, `hybrid-objects`, or
`hybrid-array-length` axis during this walk.

`checkHybridPresentedForm` checks form only. It does not probe and it
does not take pins, so it runs where ML-DSA-87 verification does not.
`checkPresentedForm` is unchanged and still walks only classic objects.

# Runtime probe {#probe}

Verification and signing each run one capability probe per process.
The result is cached, whether it succeeded or failed. A later call in
that process does not probe again.

The verification probe uses the ML-DSA-87 public key, message, and
signature compiled into the implementation. It does not read a fixture
path. The signature in that vector is 4627 octets. The probe imports
the key, requires the type `ml-dsa-87`, and verifies the signature.
Importing the package does not run a probe. A classic caller does not
run it. A verification-only caller does not generate a signing key.

The signing probe generates one ML-DSA-87 key, signs the ASCII bytes
of `cedulon-pq-sign-probe-v1`, requires a signature of 4627 octets, and
verifies that signature. It runs only when a PQ signature is
requested.

There is no environment variable for either probe. A test helper may
record a fault, `verify`, `sign`, or `both`, before the attempt. That
value is read once, cached with the attempt, and is not a production
switch.

A failed verification probe is `pq-unsupported-runtime`. On the audit
entry that is one finding, and the evidence is not read. A failed
signing probe throws `pq-unsupported-runtime` and returns no wrapper.

# Audit

The hybrid audit judges the PQ half, then runs the audit of
{{CEDULON-CORE}} on the classic objects with the policy's Ed25519 keys.

The order is the policy, then the verification probe inside policy
construction, then the evidence. A failed probe does not read the
evidence. A present `issuerTrust` is `presented-object-malformed` with
detail `hybrid-issuer-trust`. A present `profile` is the same code
with detail `hybrid-profile`. When both are present, `issuerTrust` is
the one finding. Presence includes an inherited member. The issuer
root for the window is the role lists on the policy. Receipts answer
to `receiptPairs`. Checkpoints, the anchor, and an attached witness
body answer to `checkpointPairs`.

No receipts, no checkpoints, no anchor, and no inclusion body that is
an object is `presented-object-malformed` with detail
`hybrid-evidence-empty`. A falsy anchor, including null, is not an
anchor. Settlements alone do not count. `receipts` or
`checkpoints` that is not a list is `presented-object-malformed` with
detail `not-array`, and the finding's identifier is that member's
name. The classic audit reports its generic input failure for the same
shape. Both fail, and the reports are not the same report.

The classic count caps apply before any hybrid decode: more than 4096
receipts, more than 256 checkpoints, more than 4096 settlements, or
more than 4096 inclusion receipts throws `audit-too-large` on that
axis. A further budget of 67108864 hex characters, which is 64 times
1024 times 1024, covers `coseHex` and `pqCoseHex` on the receipt,
checkpoint, anchor, and attached witness checkpoint bodies, including
the classic `coseHex` nested inside a wrapper. It does not cover the
witness receipt's own COSE. Crossing the budget throws
`audit-too-large` on the `hybrid-hex` axis before a decode. The data
walk of {{presented}} throws on `hybrid-depth`, `hybrid-objects`, or
`hybrid-array-length` before the evidence is judged.

The PQ layer judges only the PQ half of each object: the wrapper,
algorithm -50, the `cedulon-pair` header bound to the classic COSE
bytes, the role, the pinned pair named by both key identifiers, and
the ML-DSA-87 signature. It does not judge the Ed25519 signature, the
presented claims, `encoding`, or the base64 copy. Those are the
classic audit's questions. Within one audit, a verdict is cached by
the policy object, the role, and the two hex strings, so those two
envelopes are verified once in that audit. A later audit verifies
again.

The classic object of an accepted wrapper is passed by reference to
the classic audit. The issuer pin of that audit is the Ed25519 SPKI
values of the policy, receipt pairs before checkpoint pairs, each
distinct value once. A refused object is left out, with one PQ
finding. For input whose every PQ half verifies, and which was not
refused by the empty-submission rule, the non-list rule, or a bound
above, the hybrid report is that classic report.

PQ findings come before the classic findings. A report that contains
one is not successful, and its guarantee is conditional. The four
codes below are appended after `presented-object-malformed` in the
finding-object code list. The finding-object version remains 1. A
hybrid refusal sets `guarantee` to conditional, including
`pq-unsupported-runtime`.

| Code | Effect | Meaning |
|---|---|---|
| pq-signature-missing | audit fails; guarantee conditional | No ML-DSA-87 half is present: a classic object, or a wrapper whose `pqCoseHex` is absent or empty |
| pq-signature-bad | audit fails; guarantee conditional | The PQ half is present and does not verify, or its hex, length, or COSE encoding is refused |
| pq-suite-mismatch | audit fails; guarantee conditional | The wrapper, algorithms, content type, labels, pair binding, or presented claims do not match this profile |
| pq-unsupported-runtime | audit fails; guarantee conditional | This process cannot verify ML-DSA-87. The evidence is not read |

These four codes follow the codes of {{CEDULON-CORE}} in the finding
list.

A PQ half that names no configured pair is `issuer-key-mismatch`,
which is a code of {{CEDULON-CORE}}. The object is left out, and that
finding is placed with the PQ findings.

Witness envelopes and witness proofs stay classic. An attached hybrid
body is judged as a checkpoint. An attached classic body stays only
when the SHA-256 of its COSE octets equals the SHA-256 of a checkpoint
whose PQ half verified in the same audit. Any other classic body is
removed before the classic audit reads the record. When its `coseHex`
is a string longer than 131072 characters, the finding is
`pq-suite-mismatch` with detail `classic-hex-too-long`. Otherwise the
finding is `pq-signature-missing` with detail `legacy-object`. Each
body is read once. The value judged is the value the classic audit
receives, including a body read from an inherited member. An inclusion
record or body that is not an object carries no checkpoint and is
passed on as the classic audit reads it. An `inclusionReceipts` value
that is not a list is passed on the same way, under its own name.

# Test vectors

`interop/pq/v1` holds the vectors for this profile. `SHA256SUMS` in
that directory is the SHA-256 of each file there. The Go runner is
`tools/pq-interop`, module `cedulon.local/pq-interop`, Go 1.27, and it
links only the standard library (`crypto/mldsa`, `crypto/ed25519`,
`crypto/x509`). The repository root is not a Go module, so the tool is
run with `go run -C` on that directory. The run sets `GOTOOLCHAIN` to
`local`, `GOPROXY` to `off`, and `GOSUMDB` to `off`. It does not
download a module. `npm run test:pq` does not invoke it.

`verify` parses both COSE envelopes and rebuilds each `Sig_structure`
from the protected header and the payload. It does not trust
`sigStructureHex`. `go-vector.json` carries that field as `00` on
purpose. The Go signatures are FIPS 204 deterministic signatures under
the empty context. The Node vector is `node-hybrid-receipt.json`, with
`node-pins.json`. The Node ML-DSA-87 signature is hedged, and a re-run
does not reproduce it.

# Security Considerations

Both halves are required. The evidence verifier accepts an object only
when the Ed25519 signature and the ML-DSA-87 signature both verify
under one configured pair. The audit accepts an object as coverage
only when the PQ half verifies and the classic audit then accepts the
nested object under the policy's Ed25519 keys. A key carried on the
object is not that pair.

`receiptHash`, `checkpointHash`, chain links, countersignatures over
the classic COSE bytes (claim -70401), witness commitments, and SCITT
commitments name the classic bytes. They do not name `pqCoseHex`.

Under this profile, a broken Ed25519 key does not let an attacker
obtain acceptance of classic bytes the attacker newly chooses. The
ML-DSA-87 signature still has to verify, and `cedulon-pair` still has
to be SHA-384 of those classic bytes, signature included, under the
pinned ML-DSA-87 key. Changing the classic bytes changes that digest
and changes every identity computed from those bytes. This profile
does not change the nested object. A verifier that does not implement
the profile, and that reads only the nested object, relies on Ed25519
alone.

A broken ML-DSA-87 key lets an attacker produce a PQ half that
verifies for classic bytes of the attacker's choice. Acceptance still
requires the Ed25519 signature on those bytes under a pinned Ed25519
key. The attacker can therefore replace the PQ half of a classic
object that already verifies, and the identities above do not change,
because they do not include the PQ half. Breaking only ML-DSA-87 does
not produce a new claim map or a new classic signature.

# IANA Considerations

This document has no IANA actions.

It uses the COSE algorithm identifier -50, ML-DSA-87, registered by
{{RFC9964}}.

# Implementation Status

This section is to be removed before publishing as an RFC
({{RFC7942}}).

This section records the known implementation of this profile.

Implementation:
: One implementation, by one implementer, in the companion repository
  at <https://github.com/dogrucanemek-alt/cedulon>.

Coverage:
: The wrapper, both signatures, the policy, the file admission, the
  probes, and the hybrid audit are implemented there. `npm run test:pq`
  measures 85 cases on this tree, with none failing. The Go
  runner is `tools/pq-interop`. No independent implementation is known.

--- back
