---
title: "Hybrid Ed25519 and ML-DSA-87 Signatures for Cedulon Receipts, Checkpoints, and Audit Records"
abbrev: Cedulon PQ Hybrid
docname: draft-dogru-cedulon-pq-hybrid-02
date: 2026-12-15
category: info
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
  RFC8392:
  RFC8747:
  RFC8785:
  RFC9052:
  RFC9864:
  RFC9964:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: "204"
    target: https://doi.org/10.6028/NIST.FIPS.204
  FIPS205:
    title: "Stateless Hash-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: "205"
    target: https://doi.org/10.6028/NIST.FIPS.205
  CEDULON-CORE:
    title: "Spend Receipts and Payment Rail Reconciliation for AI Agents"
    author:
      - ins: E. C. Dogru
        name: Emek Can Dogru
    date: 2026
    seriesinfo:
      Internet-Draft: draft-dogru-cedulon-core-09
    target: https://datatracker.ietf.org/doc/draft-dogru-cedulon-core/09/
  CEDULON-DP:
    title: "Cedulon Decision Profile: Reconciling an Agent's Decisions Against Its Effects"
    author:
      - ins: E. C. Dogru
        name: Emek Can Dogru
    date: 2026
    seriesinfo:
      Internet-Draft: draft-dogru-cedulon-decision-profile-04
    target: https://datatracker.ietf.org/doc/draft-dogru-cedulon-decision-profile/04/
informative:
  RFC7942:
  RFC9053:
  RFC9338:
  RFC9942:
  RFC9943:
  RFC9955:
  I-D.ietf-jose-pq-composite-sigs:
  I-D.durga-pquip-pqc-agentic-delegation:
  I-D.ietf-spice-sd-cwt:
  I-D.dogru-cose-slh-dsa-256s:
  NIST-IR-8547:
    title: "Transition to Post-Quantum Cryptography Standards"
    author:
      - ins: D. Moody
        name: Dustin Moody
      - ins: R. Perlner
        name: Ray Perlner
      - ins: A. Regenscheid
        name: Andrew Regenscheid
      - ins: A. Robinson
        name: Angela Robinson
      - ins: D. Cooper
        name: David Cooper
    date: 2026-10
    seriesinfo:
      NIST IR: "8547"
    target: https://doi.org/10.6028/NIST.IR.8547
---

--- abstract

This document specifies an optional second signature on the spend
receipts and epoch checkpoints of the Cedulon core document
(draft-dogru-cedulon-core), and on the records an audit or a dispute
reads: the dispute opening, the recipient retention statement, the
trade manifest, the decision record, the rail and effect extracts, the
payee countersignature, and the witness inclusion envelope. It also
gives the holder of a blinded receipt an ML-DSA-87 key beside its
Ed25519 key, and specifies an optional third signature on an epoch
checkpoint, made with SLH-DSA and carried in a separate object, which
a verifier checks only when its own policy pins an SLH-DSA key. The
nested object
keeps the core profile, including its Ed25519 signature; for the rail
and effect extracts that signature is the raw Ed25519 signature the
core document defines, not a COSE_Sign1. A wrapper
adds one ML-DSA-87 COSE_Sign1 over the same payload and binds that
signature to the classic COSE bytes. A verifier that does not
implement this profile is given the nested object. It does not read
the wrapper.

Receipts, checkpoints, and these records may be retained for years.
Under a hybrid policy, a verifier accepts a hybrid object only when
both signatures verify under pinned keys, so an attacker who can forge
Ed25519 signatures, for example with a cryptographically relevant
quantum computer, cannot by that alone obtain acceptance of new
claims.

--- middle

# Introduction {#intro}

Cedulon receipts and checkpoints are audit records of AI agent
payment attempts and their reconciliation, and they may be retained
for years. Ed25519 offers no protection
against a cryptographically relevant quantum computer. NIST IR 8547
{{NIST-IR-8547}} deprecates quantum-vulnerable digital signature
algorithms, EdDSA among them, after 2030 and disallows them under NIST
standards and guidelines after 2035. A receipt signed with Ed25519
alone could be forged by an attacker with such a computer.

{{CEDULON-CORE}} defines a spend receipt and an epoch checkpoint as a
COSE_Sign1 {{RFC9052}} signed with Ed25519 {{RFC8032}}. This profile
adds a second COSE_Sign1, signed with ML-DSA-87 {{RFC9964}} {{FIPS204}},
in a wrapper around that object. The nested receipt or checkpoint is
not rewritten. Its claims, its Ed25519 signature, and its content type
stay the bytes {{CEDULON-CORE}} already defines. A verifier that does
not implement this profile does not read the wrapper. The caller
passes the nested receipt or checkpoint, and that object is unchanged.

The profile applies when the caller passes a hybrid policy
configuration (`HybridPolicyConfig`) to the audit, which prepares the
policy itself with `createHybridPolicy`; the audit does not take the
prepared `HybridPolicy` that the standalone verifier takes. An audit called with no policy argument is the audit of
{{CEDULON-CORE}} and does not read a PQ half. So is an audit whose
policy is an object other than null or an array, with an own
enumerable data property `mode` whose value is `classic`, and whose
only enumerable string key on that object or on a prototype before
`Object.prototype` is `mode`. `auditWindows`, the MCP server, and the
command-line audit stay on that classic entry.

When a hybrid policy is in force, a receipt, a checkpoint, and an
anchor each require both halves. An attached witness body that is only
the classic object stays when the SHA-256 of its COSE octets equals
the SHA-256 of a checkpoint whose PQ half verified in the same audit,
as {{audit}} states. On that entry, other inputs, such as the witness
envelope, extracts and manifests, are verified as {{CEDULON-CORE}}
states. {{records}} gives each of them, and the dispute records, a
hybrid form with its own verifier, and `auditHybrid` checks those forms
when the caller gives a pair for the record type ({{records-audit}}).
{{holder}} adds an ML-DSA-87 holder key to the blinded receipt.
{{slh}} adds an optional SLH-DSA signature to a checkpoint, in a
separate object presented beside it.

{{design}} explains why the profile uses two COSE_Sign1 objects and
what it does not provide.

# Conventions

{::boilerplate bcp14-tagged}

PQ half:
: The ML-DSA-87 COSE_Sign1 carried in `pqCoseHex`.

Classic half:
: The nested receipt or checkpoint, which is a COSE_Sign1 of
  {{CEDULON-CORE}}. For a record of {{records}}, the record's classic
  signature.

Wrapper form and sibling form:
: The two shapes of a hybrid record ({{records-common}}).

The COSE algorithm identifier -19 is Ed25519 {{RFC8032}}. That COSE
registration is Section 4.2.1 of {{RFC9864}}. The COSE algorithm
identifier -50 is ML-DSA-87, registered by {{RFC9964}}.

# Design Choices {#design}

## Two COSE_Sign1 Objects Instead of a Composite Signature {#why-two}

A composite signature, as {{I-D.ietf-jose-pq-composite-sigs}} defines
it for COSE, carries an ML-DSA signature and a traditional signature
under one algorithm identifier. This profile keeps the two signatures
in two COSE_Sign1 objects, for three reasons.

1. A verifier that implements only {{CEDULON-CORE}} keeps working. The
   classic half is the object {{CEDULON-CORE}} defines, byte for byte,
   so `receiptHash`, `checkpointHash`, chain links, and
   countersignatures over the classic COSE bytes do not change. A
   composite signature would replace the Ed25519 signature, and those
   values would change with it.
2. This profile uses only registered COSE algorithm identifiers, -19
   and -50. In revision -07 of {{I-D.ietf-jose-pq-composite-sigs}}, the
   COSE values of the composite algorithms are still to be assigned.
3. In that revision, the only composite algorithm with Ed25519 pairs
   it with ML-DSA-44. None pairs Ed25519 with ML-DSA-87.

{{RFC9338}} permits a standalone V2 countersignature, CBOR tag 19,
carried beside the target so the classic COSE bytes stay unchanged,
while an embedded countersignature (header label 11 or 12) is an
unprotected attribute and would change those bytes. The standalone
form is verified over a Countersign_structure rather than a COSE
Sig_structure. This profile uses ordinary COSE_Sign1 signing and
verification for both halves and binds the shared payload to the
complete classic encoding through the protected `cedulon-pair`
digest.

The rail and effect extracts are the exception to the two COSE_Sign1
objects: their classic half is the raw Ed25519 signature of
{{CEDULON-CORE}}, and the ML-DSA-87 COSE_Sign1 binds it through the
anchored extract octets ({{hybrid-rail}}).

The cost of this choice is that the PQ half can be removed.
{{properties}} states what follows from that.

## Hybrid Signature Properties {#properties}

In the terms of {{RFC9955}}, this profile is backwards compatible: a
verifier that does not implement it reads the classic half and
verifies Ed25519 as before. Section 6.1 of {{RFC9955}} states that
backwards compatibility and strong non-separability exclude each
other. This profile does not provide strong non-separability.

This profile defines no claim and no header in the classic half that
names a PQ half.
A classic half taken out of its wrapper verifies under Ed25519 alone
and shows no artifact of the separation, so this profile does not
provide weak non-separability either.

Removal of the PQ half is caught by policy. Under a hybrid policy, a
receipt, a checkpoint, or an anchor checkpoint presented without its
PQ half is not accepted ({{intro}}). The one exception is a classic
witness body attached to an inclusion receipt: the audit uses it when
the SHA-256 of its COSE octets equals the SHA-256 of a checkpoint whose
PQ half verified in the same audit ({{audit}}). As Section 6.2 of {{RFC9955}} describes, a
verifier that processes both component signatures can provide hybrid
unforgeability even when a legacy verifier, given only the nested
object, loses that property. A verifier that does not implement this profile
relies on Ed25519 alone.

## Parameter Set {#parameter-set}

This profile uses ML-DSA-87, which {{FIPS204}} places in security
category 5, the highest of its three parameter sets. That rating
applies to the ML-DSA-87 component only. Ed25519 preserves
compatibility with the core profile. {{RFC8032}} gives Ed25519 a
nominal strength of 128 bits (Section 8.5). That is about 128 bits
of classical security: the same section states that a quantum computer
demolishes Ed25519, and the introduction of {{RFC8032}} states that
Ed25519 is intended to operate at around the 128-bit security level
and that a sufficiently large quantum computer would break it. Against
an attacker who can forge Ed25519, protection against acceptance of
newly chosen classic bytes depends on ML-DSA-87 remaining unforgeable
under the pinned key and on the `cedulon-pair` binding remaining
sound. This profile does not define the use of ML-DSA-44 or
ML-DSA-65. In the TypeScript
verifier, a PQ half that passes the earlier checks and carries
algorithm -48 or -49 is `pq-suite-mismatch` with detail `pq-alg`. The
test vectors include both cases.

## Scope and Key Changes {#scope}

This profile does not define an object signed with ML-DSA-87 alone. `createHybridPolicy`
refuses a `mode` other than `hybrid`, including `pq-only` ({{policy}}).

{{slh}} adds an optional third signature, made with SLH-DSA, to a
checkpoint only. It replaces neither half, and it adds no signature
to a receipt or to a record of {{records}}. Its keys are a policy role
of their own, with 1 to 32 pins ({{slh-policy}}).

Each role of a policy lists 1 to 32 pairs ({{policy}}). An issuer can
add a new pair before it stops signing with an old one, and objects
signed under the old pair still verify while that pair stays in the
policy. This profile does not define how a verifier obtains the pins,
how it keeps the pins that applied when an object was signed, or a
trusted time for a signature. A PQ half added to archived classic
evidence authenticates the bound classic bytes under the PQ pin the
verifier selects. Establishing when either signature existed, or which
pins applied then, requires external evidence. A key carried on the
evidence has no authority.

## Related Work

{{I-D.durga-pquip-pqc-agentic-delegation}} applies its own hybrid suite
of Ed25519 and ML-DSA-65 signatures to delegation chains of AI agents and uses
SCITT {{RFC9943}} receipts {{RFC9942}} for archived records.

# Wire format {#wire}

A hybrid receipt is a JSON object with the members `hybrid`,
`receipt`, and `pqCoseHex`. A hybrid checkpoint is the same object
with `checkpoint` in place of `receipt`. A JSON text has no other
member: every JSON member is an own enumerable string key, and an
extra one is refused. The TypeScript verifier applies that extra-member
check to `Object.keys`. A non-enumerable key or a symbol key is not
in that list. `hybrid` is the number 1. A JSON parser that accepts the
token `1.0` yields the number 1, and that value is version 1. Any
other value, including a string, is refused as `pq-suite-mismatch`
with detail `wrapper-version`.

The wrapper check reads own data properties. An inherited member is
absent. An own enumerable accessor under a string key is not called and is refused as
`pq-suite-mismatch` with detail `wrapper-members`. A non-enumerable
accessor on an expected member is not that scan. It is treated as a
missing member, so the detail can be `wrapper-members`,
`legacy-object`, `wrapper-role`, or `pq-absent`. An object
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
signature. It is an unsigned surface. The evidence verifier does not
read it, and the pinned receipt check does not compare it. A different
copy does not by itself fail either check. The presented-form check
compares the copy with the classic signature.
`encoding` on a receipt MUST be the string `cose`. `encoding` on a
checkpoint is not read.

`receiptHash`, `checkpointHash`, receipt and checkpoint chain links,
the countersignature claim -70401, witness commitments, and SCITT {{RFC9943}}
commitments are computed from the classic COSE bytes, as
{{CEDULON-CORE}} defines them. A different ML-DSA-87 signature over
the same classic bytes does not change those values. The public-hash
anchor encoding and the SCITT anchor stub read the classic receipt
and do not read `pqCoseHex`.

## PQ half {#pq-half}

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
it is a non-empty array whose entries are drawn from the integers 1,
3, and 4, each at most once, and each listed label is present in that
header. Section 3.1 of {{RFC9052}} requires at least one element when
`crit` is present, so an empty array is `cose-protected-header`. The
TypeScript decoder and the Go runner both refuse it. `cedulon-pair`
is not one of those integers, so it cannot appear in `crit`. This
application profile requires `cedulon-pair` in the PQ protected header
and excludes it from `crit`, as Section 3.1 of {{RFC9052}} permits
for a header parameter an application requires. A Cedulon hybrid
verifier MUST check the label and its binding to the exact classic
COSE bytes even when both COSE signatures verify. Any other protected
label is refused.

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

## Evidence checks {#evidence-checks}

The TypeScript verifier requires the `HybridPolicy` that a successful
`createHybridPolicy` call returns in its `policy` member. A plain object, including one whose fields would be a valid
configuration, is `hybrid-policy-invalid` with detail `policy`, and
the verification probe of {{probe}} does not run. After that object
and that probe, the checks below run in this order. A failure returns
at that step. This order and these details are the TypeScript
verifier.

1. Wrapper shape, as this section states. A missing or empty
   `pqCoseHex` is `pq-signature-missing`. A `pqCoseHex` that is not a
   string is `pq-signature-bad`.
2. The length of the PQ hex string, in UTF-16 code units. More than
   131072 is `pq-signature-bad` with detail `pq-hex-too-long`, before
   the classic `coseHex` is read.
3. The classic `coseHex`, as an own data property. Missing, empty,
   not a string, or not own data is `pq-suite-mismatch` with detail
   `classic-hex-absent`. More than 131072 code units is
   `pq-suite-mismatch` with detail `classic-hex-too-long`, before the
   characters are scanned. An odd length, an uppercase digit, or a
   character that is not a hex digit keeps that decoder detail
   (`hex-odd`, `hex-not-lowercase`, `hex-not-hex`) and is
   `pq-suite-mismatch`. The classic bytes are then decoded as COSE.
   Header field types and `crit` are checked in that decode. A decode
   failure is `pq-suite-mismatch` and keeps the decoder's detail.
   `openCose` catches a throw from the decoder and returns that
   detail.
4. The PQ hex characters, then the PQ COSE decode. An odd length, an
   uppercase digit, or a character that is not a hex digit is
   `pq-signature-bad` with those same hex details. A PQ decode
   failure is `pq-signature-bad` and keeps the decoder's detail,
   including a throw `openCose` caught.
5. The profile, after both halves have decoded. The remaining label
   checks come before the algorithm and the content type, then
   payload equality and the `cedulon-pair` digest. A mismatch is
   `pq-suite-mismatch`.
6. Presented claims. On a receipt, `encoding` is `cose`, the claims
   value is an object, and `noManifest` is true exactly when
   `manifestHash` is null. `policyHash` is 64 lowercase hexadecimal
   characters. `manifestHash` and `prevReceiptHash` are that text or
   null. The decoded payload is canonically equal to the presented
   claims, and the nonce in that payload is at least 16 UTF-8 bytes.
   On a checkpoint, the claims value is an object, `chainHeadHash`
   and `prevCheckpointHash` are 64 lowercase hexadecimal characters
   or null, and the same canonical equality applies. `encoding` is
   not read on a checkpoint. The role's CBOR decoder also checks
   claim types and numeric fields. A payload that does not decode is
   detail `claims`, not the decoder's name. A mismatch is
   `pq-suite-mismatch`.
7. No configured pair for the two `kid` values is
   `issuer-key-mismatch` with detail `kid`.
8. A PQ signature whose length is not 4627 octets is
   `pq-signature-bad` with detail `pq-signature-length`. A classic
   signature whose length is not 64 octets is
   `classic-signature-bad` with detail `classic-signature-length`.
   The PQ length is checked first. Both are checked before either
   verification call.
9. The Ed25519 signature, then the ML-DSA-87 signature. The base64
   copy is not a step. An Ed25519 failure is `classic-signature-bad`
   with detail `classic-verify`. If the platform Ed25519 verification
   throws, that call is a failure and the detail is still
   `classic-verify`. An ML-DSA-87 failure is `pq-signature-bad` with
   detail `pq-verify`.

The Go runner does not follow this order. It checks the classic hex,
including its length, before the PQ hex length. It imports both pins,
decodes the classic COSE, and checks the presented claims before it
decodes the PQ COSE. A failure is text on the runner's standard error,
not a finding object. The two signature lengths are one result,
`signature-length`.

Success of this evidence check, in TypeScript, is a result whose only
member is `ok` with the value true. A `publicKeyPem` that differs
from the pinned Ed25519 key is visible to the caller and is not a
refusal of this check. A throw that is not caught as a decode refusal
or as a platform verification failure is `pq-signature-bad` with
detail `pq-verify`.

## Signing

Hybrid receipt signing and hybrid checkpoint signing encode the claims
once, measure those payload bytes against the string and nesting
limits of {{bounds}}, and sign those same bytes in both halves. A
failure throws, and no wrapper is returned.

The PQ signer accepts algorithm -50 only. The public key MUST be a
canonical ML-DSA-87 SPKI. In `signPqCoseSign1` the signing probe of
{{probe}} runs before the signature callback. The callback MUST
return a `Uint8Array` of 4627 octets. The verification probe then
runs, and the signature is checked under the signer's public key.
The self-check rebuilds `Sig_structure` from the protected header and
the payload that are written into the COSE. It does not verify a
buffer the signer callback can modify. `signHybridReceipt` and
`signHybridCheckpoint` verify both halves again before the wrapper is
returned. The names thrown on this path include
`cose-key-type`, `pq-unsupported-runtime`, `pq-suite-mismatch`,
`pq-signer-failed`, and `cbor-too-large`.

`pemPqSigner` accepts only a `PRIVATE KEY` PEM whose DER is 54 octets
and begins with the seed PKCS#8 prefix for ML-DSA-87. The text is at
most 512 characters, checked before import. The imported type MUST be
`ml-dsa-87`, and the SPKI derived from that key MUST equal the
supplied public key. An expanded private key does not match that DER
and is refused with `cose-key-type`. A derived SPKI that differs is
`cose-key-mismatch`. `pemPqSigner` checks the seed and the supplied
public SPKI before the probe. An invalid public SPKI is
`cose-key-type` even when the seed is well formed. The signing probe
runs after both of those checks and before the private key is
imported. When both have passed, a bad runtime is
`pq-unsupported-runtime` and not a key-type error.

# Policy {#policy}

`createHybridPolicy` takes one object. `mode`, `issuerId`,
`receiptPairs`, and `checkpointPairs` MUST be own properties.
`checkpointSlh` MAY be an own enumerable property ({{slh-policy}}).
Any other own enumerable string key is `hybrid-policy-invalid` with
detail `config-shape`. A non-enumerable key or a symbol key is not
that check.

For a configuration of plain data, the checks run in this order and a
failure returns at that step. A property getter that throws is outside
this order: its exception propagates out of `createHybridPolicy` as
thrown.

1. A value that is not an object, a `mode` that is not an own property
   or is other than `hybrid` (including `pq-only`), or an `issuerId`
   that is not own or that fails the rule in {{bounds}} is
   `hybrid-policy-invalid`. The details are `config-type`, `mode`, and
   `issuer-id`. Mode is decided before any pin is read. An extra own
   enumerable string key is decided in this same step, still before
   pins.
2. Pin shape, bounds, canonical DER, count, and a kid collision are
   `hybrid-pin-invalid`. This step does not probe and does not import
   a key. A missing `receiptPairs` or `checkpointPairs` member is
   detail `pair-missing`.
3. A failed verification probe is `pq-unsupported-runtime` with detail
   `runtime`. No pin is imported.
4. After that probe, a native key whose type is not the expected
   algorithm is `hybrid-pin-invalid` with detail `spki-type`.

With `checkpointSlh`, its checks are added after steps 2, 3, and 4
({{slh-policy}}).

Each role is an array of 1 to 32 entries. Each index MUST be an own
property. A pin entry passes the member check when `Object.keys`
returns two names and the entry has own `ed25519Spki` and own
`mlDsa87Spki`. That count does not include a non-enumerable key or a
symbol key. Each value is a public PEM or
canonical padded base64 SubjectPublicKeyInfo, within the bounds of
{{bounds}}. The same DER MAY appear in more than one entry, including
across the two roles. Two different DERs that share a key identifier
in one algorithm, within one role or across the two roles, are
`hybrid-pin-invalid` with detail `kid-ambiguous`. Each role is checked
while it is read, the receipt role before the checkpoint role, so a
collision inside the receipt role is reported before the checkpoint
role is read. A collision across the two roles is reported only after
both roles have passed this step's shape, bound, and canonical-DER
checks, and before the verification probe in step 3.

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

Each hex envelope, classic or PQ, is at most 131072, and so is
`slhCoseHex` ({{slh-refusals}}). TypeScript
measures that length in UTF-16 code units. The Go runner measures it
in bytes. A valid ASCII hex string meets the same limit in both. On a
string that is not ASCII, the first refusal and its detail can
differ. The length is decided before the characters are scanned and
before CBOR decode. 131072 is twice the CBOR size limit, in hex digits
of an ASCII encoding.

CBOR input is at most 65536 bytes. Nesting deeper than 16 levels is
refused. An array or a map of more than 4096 entries is refused. A
text or byte string of more than 16384 bytes is refused, with one
exception: the signature of the SLH-DSA checkpoint object, 29792
octets, is bounded only by the 65536-byte input limit
({{slh-refusals}}), and that object's protected header and payload
keep the 16384-byte limit. Both decoders also refuse a non-deterministic encoding, a duplicate map
key, a truncated item, trailing bytes, a tag, a floating-point value,
an indefinite length, ill-formed UTF-8, and an integer outside
-(2^53-1) through 2^53-1. The detail name is the decoder's name. When
the claim step cannot decode the payload, both implementations report
detail `claims` instead of that name.

Public pin text is at most 4096, in UTF-16 code units in TypeScript
and in bytes in the Go runner, checked before base64 or PEM decode.
Valid ASCII text meets the same limit in both. Ed25519 SPKI DER is 44
octets. SLH-DSA SPKI DER is 82 octets ({{slh-alg}}). ML-DSA-87 SPKI DER is 2614
octets. The ML-DSA-87 algorithm identifier is OID
2.16.840.1.101.3.4.3.19, parameters are absent, and the bit string's
unused-bits octet is zero. The check is the whole canonical prefix and
the whole length. An OID that only occurs inside the key bits does
not pass.

A public value is either a `PUBLIC KEY` PEM or canonical padded
base64. When the PEM body is more than one line, every line but the
last is 64 characters and the last line is at most 64, in both
parsers. A single body line may be longer than 64. An empty body line
is refused.

Base64 is canonical when decoding it and encoding it again yields the
same text.

Private ML-DSA-87 PEM text is at most 512 characters, checked before
import. So is private SLH-DSA PEM text ({{slh-signing}}).

`issuerId` is a string of 1 to 256 UTF-16 code units. It MUST be
well-formed UTF-16. A high surrogate that is not followed by a low
surrogate, including one at the end, and a low surrogate that does not
follow a high surrogate are refused as `hybrid-policy-invalid` with
detail `issuer-id`. A surrogate pair is accepted and counts as two code
units. No code unit below U+0020 is accepted, and U+007F is not
accepted. On the audit entry, such a configuration is the finding
`presented-object-malformed` with id `policy` and detail
`hybrid-policy-invalid`, before any evidence is read. That is the one
result of `audit(input, policy)` this revision changes. The internal
policies the packages build pass fixed `issuerId` text and are not
affected. `issuerId` is
local policy metadata and is not a field of the signed receipt or
checkpoint. The verifier selects a pinned pair by role and the two
`kid` values, so reusing the same pair for the same role across
issuers or environments requires external context to distinguish them.

# Presented files and JSON {#presented}

An evidence file and a pin file are one JSON text each. Each is
admitted from its raw bytes before any member of that file is used.

The file is at most 262144 bytes. A longer file is refused, and no
member of it is read. The Go runner's verify command reads the file
with `os.ReadFile` and applies that limit to the bytes already read.
The bytes MUST be UTF-8. An ill-formed sequence,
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
caller has already parsed. They do not call the file admission. A byte
limit cannot apply to an object. A caller that starts from a file
applies `readPresentedJson`, which enforces the 262144-byte limit
before it parses.

The audit selects the policy and reads the policy members before the
data walk. The walk then accepts the evidence only as plain data:
objects whose prototype is `Object.prototype` or null, arrays whose
prototype is `Array.prototype`, and primitives. It reads own
descriptors. It refuses a proxy, a function, a symbol key, an
accessor, and an array member other than an index or `length`, as
`presented-object-malformed` with detail `not-data`. JSON text parsed
in the same JavaScript realm, and within the walk bounds below, passes
this check. Data parsed in another realm has that realm's prototypes
and MUST be parsed again, or cloned, in this realm.

`hybrid-depth` and `hybrid-objects` apply to an object or array the
first time the walk sees it. A primitive, and a reference already
seen, is skipped before the depth check. `hybrid-objects` counts those
unique objects and arrays. An object or array at a depth greater than
256, more than 4000000 such objects, or an array longer than 4000000
entries throws `audit-too-large` on the `hybrid-depth`,
`hybrid-objects`, or `hybrid-array-length` axis.

`checkHybridPresentedForm` checks form only. It does not probe and it
does not take pins, so it runs where ML-DSA-87 verification does not.
`checkPresentedForm` is unchanged and still walks only classic objects.

# Runtime probe {#probe}

In the TypeScript implementation, verification and signing each run
one capability probe per loaded instance of the module. The result is
cached, whether it succeeded or failed, and a later call through that
instance does not probe again. The Go runner does not probe; it
verifies the signatures directly. The SLH-DSA verification probe of
{{slh-policy}} runs for a configuration with `checkpointSlh`, once for
each parameter set that its pins name, and when an SLH-DSA signature
is made ({{slh-signing}}), for the signer's parameter set. Its result
is cached for each parameter set, whether it succeeded or failed, so
verification and signing in one loaded instance run it at most once
for a parameter set.

The verification probe uses the ML-DSA-87 public key, message, and
signature compiled into the implementation. It does not read a fixture
path. The signature in that vector is 4627 octets. The probe imports
the key, requires the type `ml-dsa-87`, and verifies the signature.
Importing the package does not run a probe. A classic caller does not
run it. A verification-only caller does not generate a signing key.

The signing probe generates one ML-DSA-87 key, signs the ASCII bytes
of `cedulon-pq-sign-probe-v1`, requires a signature of 4627 octets, and
verifies that signature. `pemPqSigner` calls it when the signer is
created, before a signature is requested. Signing a PQ half also calls
it before the signature callback.

There is no environment variable for either probe. A test helper may
record a fault, `verify`, `sign`, or `both`, before the attempt. That
value is read once, cached with the attempt, and is not a production
switch.

A failed verification probe is `pq-unsupported-runtime`. On the audit
entry that is one finding, and the evidence is not read. A failed
signing probe throws `pq-unsupported-runtime` and returns no wrapper.

# Audit {#audit}

The hybrid audit judges the PQ half, then runs the audit of
{{CEDULON-CORE}} on the classic objects with the policy's Ed25519 keys.

The audit's second argument is the configuration. `createHybridPolicy`
checks the configuration and the pin text, runs the verification
probe, and then imports the keys; the evidence is read only after
that. A failed probe does not read the
evidence. An own data property `issuerTrust` is
`presented-object-malformed` with detail `hybrid-issuer-trust`. An own
data property `profile` is the same code with detail `hybrid-profile`.
When both are own data, `issuerTrust` is the one finding. An
`issuerTrust` or `profile` inherited from a prototype other than
`Object.prototype` is `not-data` from the data walk, before these
details. A member of `Object.prototype` is neither detail. The issuer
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
axis. The same settlement cap applies to the rows of a presented
`extract`, and to the settlement rows of a presented `nextExtract` or
`previousExtract` when those rows are an array. A
further budget of 67108864 hex characters, which is 64 times
1024 times 1024, covers `coseHex` and `pqCoseHex` on the receipt,
checkpoint, anchor, and attached witness checkpoint bodies, including
the classic `coseHex` nested inside a wrapper. It does not cover the
witness receipt's own COSE. Crossing the budget throws
`audit-too-large` on the `hybrid-hex` axis before a decode. The data
walk of {{presented}} throws on `hybrid-depth`, `hybrid-objects`, or
`hybrid-array-length` before the evidence is judged. Under a policy
with `checkpointSlh`, a list of more than 256 SLH-DSA objects throws
`audit-too-large` on the `checkpointSlh` axis, and the budget also
covers each `slhCoseHex` ({{slh-audit}}).

The PQ layer judges only the PQ half of each object: the wrapper,
algorithm -50, the `cedulon-pair` header bound to the classic COSE
bytes, the role, the pinned pair named by both key identifiers, and
the ML-DSA-87 signature. It does not judge the Ed25519 signature, the
presented claims, `encoding`, or the base64 copy. The classic audit
judges the Ed25519 signature, the presented claims, and `encoding`.
The pinned receipt check does not compare the base64 copy. That
comparison is `checkPresentedForm` and `checkHybridPresentedForm`.
Within one audit, the PQ verdict is cached by
the policy object, the role, and the two hex strings, so a repeated PQ
half is verified once in that audit; the Ed25519 signature is judged
by the classic audit. A later audit verifies again.

The classic object of an accepted wrapper is passed by reference to
the classic audit. The issuer pin of that audit is the Ed25519 SPKI
values of the policy, receipt pairs before checkpoint pairs, each
distinct value once. A refused object is left out, with one PQ
finding. The hybrid report is the classic report when the hybrid
layer produces no finding. A classic witness body stays when the
SHA-256 of its COSE octets equals the SHA-256 of a checkpoint whose
PQ half verified in the same audit. That set is the presented
checkpoints, the anchor, and a hybrid checkpoint attached to another
witness. Any other classic body is removed with a finding even when
every PQ half verifies.

PQ findings come before the classic findings. A report that contains
one is not successful, and its guarantee is conditional. When the
hybrid layer produces no finding, the report, including its
guarantee, is the classic report. In that report, `unconditional` is
the classic audit's completeness guarantee. On this
entry, a rail extract, a manifest, and a witness envelope stay under
those classic checks; {{records-audit}} describes the entry that checks
their hybrid forms. The four
codes below are appended after `presented-object-malformed` in the
finding-object code list. The finding-object version remains 1. A
hybrid refusal sets `guarantee` to conditional, including
`pq-unsupported-runtime`.

| Code | Effect | Meaning |
|---|---|---|
| pq-signature-missing | audit fails; guarantee conditional | No ML-DSA-87 half is present: a classic object, or a wrapper whose `pqCoseHex` is absent or empty |
| pq-signature-bad | audit fails; guarantee conditional | The PQ half is present and does not verify, or its hex, length, or COSE encoding is refused |
| pq-suite-mismatch | audit fails; guarantee conditional | The audit's PQ layer returns this when the wrapper, algorithms, content type, labels, or pair binding do not match, and when a classic witness `coseHex` is longer than 131072 code units. It does not compare presented claims; it passes them to the classic audit. The standalone hybrid verifier returns this code for those profile failures and also when the presented claims do not match |
| pq-unsupported-runtime | audit fails; guarantee conditional | This process cannot verify ML-DSA-87. The evidence is not read |

These four codes follow the codes of {{CEDULON-CORE}} in the finding
list. The SLH-DSA checkpoint signature uses them and
`issuer-key-mismatch`, with details that start with `slh-`, and adds
no code ({{slh-audit}}).

A PQ half that names no configured pair is `issuer-key-mismatch`,
which is a code of {{CEDULON-CORE}}. The object is left out, and that
finding is placed with the PQ findings.

Witness envelopes and witness proofs stay classic. An attached hybrid
body is judged as a checkpoint. An attached classic body stays only
when the SHA-256 of its COSE octets equals the SHA-256 of a checkpoint
whose PQ half verified in the same audit. Any other classic body is
removed before the classic audit reads the record. When its `coseHex`
is a string longer than 131072 code units, the finding is
`pq-suite-mismatch` with detail `classic-hex-too-long`. Otherwise the
finding is `pq-signature-missing` with detail `legacy-object`. A
matching classic body stays as the caller's record, and the classic
audit reads that record's `checkpoint` member again. A body inherited
from a prototype other than `Object.prototype`, and a body computed
by an accessor, are `not-data` from the data walk, before this
comparison. An inclusion
record or body that is not an object carries no checkpoint and is
passed on as the classic audit reads it. An `inclusionReceipts` value
that is not a list is passed on the same way, under its own name.

# Hybrid Records {#records}

This section specifies the hybrid form of eight records that an audit
or a dispute reads. {{CEDULON-CORE}} defines the dispute opening, the
recipient retention statement, the trade manifest, the rail extract,
the payee countersignature, and the witness inclusion envelope.
{{CEDULON-DP}} defines the decision record and the effect extract.
Each record keeps its classic form, byte for byte. The hybrid form adds
one ML-DSA-87 signature made by the same signer.

## Common rules {#records-common}

A record that is a COSE_Sign1 of its own takes the wrapper form
`{ hybrid: 1, receipt: <classic object>, pqCoseHex }`: the dispute
opening, the retention statement, the manifest, and the decision
record. The member is named `receipt` for the pair role, as in the
receipt wrapper of {{wire}}. A record whose classic signature sits at a
fixed place in an object that verifiers of {{CEDULON-CORE}} read takes
the sibling form: that object with one more member. The members are
`pqCoseHex` on the rail and effect extracts, `counterPqCoseHex` beside
`counterCoseHex` on a countersigned receipt, and `witnessPqCoseHex`
beside the inclusion receipt's `coseHex`. A verifier that does not
implement this profile reads the sibling object as before and does not
read the added member.

Where the classic half is a COSE_Sign1, the PQ half is laid out as in
{{pq-half}}: algorithm -50, the record's content type, `kid`, and
`cedulon-pair` with SHA-384 of the entire classic COSE_Sign1, signature
included. Its payload is the classic payload. Both halves carry the
record's own content type, which is unchanged from the classic record.
The two extracts have no classic content type; their PQ half carries a
new one.

Each verifier takes the signer's pinned pairs as a `HybridPolicy`
argument from the caller and uses its `receipt` role. It selects the
one configured pair whose two key identifiers equal the two `kid`
values. A key carried on the record has no authority. A record signer
repeats its pair in `checkpointPairs`, because `createHybridPolicy`
requires both roles ({{policy}}).

A verifier that holds a pair for a record refuses the classic form. For
the wrapper form, an object without `hybrid` that has `claims`,
`coseHex`, `encoding`, `signature`, or `publicKeyPem` is
`pq-signature-missing` with detail `legacy-object`, and a wrapper whose
`pqCoseHex` is absent or the empty string is `pq-signature-missing`
with detail `pq-absent`, as for a receipt ({{wire}}). For the sibling
form, the object without its PQ member is `legacy-object`, and the PQ
member present as the empty string is `pq-absent`. Neither is accepted
with a warning: the classic half of every hybrid record is itself a
valid classic record, so a warning would let a stripped record pass.

Hashes that bind one record to another stay over the classic octets:
`openingHash`, `disclosureHash`, and `disclosureRecordHash`. A
disclosure record of {{CEDULON-CORE}} can therefore name a hybrid
opening.

A verifier returns `{ ok: true }`, or a result with the extra members
the record states, and otherwise a code and a detail. It does not
throw. An exception inside a verifier is `pq-signature-bad` with detail
`pq-verify`, and `dispute-shape` in the two dispute record verifiers. A record signer verifies the PQ half it made before it
returns the record, and fails with `pq-signer-failed` when that check
fails.

For the wrapper form, the steps are those of {{evidence-checks}}:
policy and probe, wrapper shape, the PQ hex length, the classic hex
and decode, the PQ decode, the profile (labels, algorithms, content
type, payload equality, `cedulon-pair`), the record's own claim step,
the pinned pair by `kid` (`issuer-key-mismatch` with detail `kid`), the
signature lengths, then the Ed25519 signature and the ML-DSA-87
signature. Each PQ member is at most 131072 characters, checked before
its characters are scanned.

## Dispute opening {#hybrid-opening}

`signHybridDisputeOpening(claims, signer, pqSigner)` signs both halves
with content type `application/cedulon-dispute-opening`. The classic
half is the opening of {{CEDULON-CORE}}, with the members `claims`,
`coseHex`, `publicKeyPem`, and `signature`. `opener` MUST be the
thumbprint of the signer's Ed25519 key; otherwise signing fails with
`opener-mismatch`.

`verifyHybridDisputeOpening(opening, roots, heldReceiptHashes)` takes
`roots` as `{ issuer, payee?, arbiter? }`, each a `HybridPolicy`. The
checks run in this order:

1. `roots` that is not a plain container, or a root that is not a
   policy `createHybridPolicy` returned, is `hybrid-policy-invalid`
   with detail `roots` or `roots.<name>`.
2. `heldReceiptHashes` that is not a list of strings is
   `dispute-shape`.
3. The wrapper is read as own data. A value that is not a plain object
   is `pq-suite-mismatch` with detail `wrapper-type`; a symbol key, an
   accessor, or a non-enumerable member is `wrapper-members`. A classic
   object with a member other than the four above is `dispute-shape`.
4. Both halves are checked under the roots in the order issuer, payee,
   arbiter, as {{records-common}} states. Only `issuer-key-mismatch`
   with detail `kid` moves on to the next root; any other refusal is
   the result. When no root pins the pair, the result is
   `issuer-key-mismatch` with detail `kid`.
5. The checks of {{CEDULON-CORE}} on the signed payload, after both
   signatures verified: the payload decodes as an opening (its code,
   for example `dispute-shape` for unsorted `parties`); the named
   members of the presented `claims` equal the signed claims
   (`dispute-shape`; a member the opening does not name is not
   compared); `opener` equals the thumbprint of the Ed25519 key of
   the pair that verified (`opener-mismatch`); each receipt hash is
   held (`receipt-unheld`).

A dispute code has the empty string as its detail. Success is
`{ ok: true, claims, openingHash }`, with `openingHash` the SHA-256 of
the classic COSE_Sign1 octets.

`verifyDisputeHybrid(input, trust)` and
`verifyDisputeHybridStructured(input, trust)` check a dispute chain.
`trust` is `{ roots, policy, recipientPolicy? }`: the opening's roots,
the sender's pair for the disclosure record, and the recipient's pair
for the retention statement. An own member `pins`, `roots`, `policy`,
or `recipientPolicy` on the input, or on its prototype chain below
`Object.prototype`, is refused as `dispute-trust-not-input` without
reading its value. The disclosure record is checked under
`trust.policy`, the opening as above, and the record's `openingHash`
against the opening's classic octets (`opening-unverified`). Without a
retention statement the report is accepted with the warning
`recipient-retention-unstated`. A statement without
`recipientPolicy` is `retention-signature`, and so is a statement that
no pair of `recipientPolicy` signs. A refusal is a report with `ok`
false, a conditional guarantee, `refused` set to the code, and no
finding.

The files of `interop/pq/v2/dispute-opening/` ({{v2}}) state these
results: `neg-claims.json`, accepted; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-opener.json`, `opener-mismatch`; `neg-pair-digest.json`,
`pq-suite-mismatch` with detail `pair-digest`;
`neg-parties-unsorted.json`, `dispute-shape`; `neg-pq-absent.json`,
`pq-signature-missing` with detail `pq-absent`; `neg-pq-empty.json`,
`pq-signature-missing` with detail `pq-absent`; `neg-pq-signature.json`,
`pq-signature-bad` with detail `pq-verify`; `neg-unpinned-pair.json`,
`issuer-key-mismatch` with detail `kid`; `node-positive.json`, accepted;
`positive.json`, accepted.

## Recipient retention statement {#hybrid-retention}

`signHybridRecipientRetention(claims, signer, pqSigner)` signs both
halves with content type `application/cedulon-recipient-retention`.
`thumbprint` MUST be the signer's Ed25519 thumbprint; otherwise
signing fails with `retention-thumbprint-mismatch`.

`verifyHybridRecipientRetention(statement, disclosure, recipientPolicy)`
runs in this order:

1. A `recipientPolicy` that `createHybridPolicy` did not return is
   `hybrid-policy-invalid` with detail `recipientPolicy`.
2. The wrapper, as for the opening.
3. Both halves under `recipientPolicy`, as {{records-common}} states.
4. The disclosure record's classic payload is read and decoded
   (`dispute-shape`). This function does not verify the disclosure
   record's signatures; the dispute chain does.
5. The checks of {{CEDULON-CORE}}: the presented claims equal the
   signed claims (`dispute-shape`), `retention-dispute-mismatch`, the
   signed `thumbprint` equals the disclosure record's `recipient` and
   the Ed25519 thumbprint of the pair that verified
   (`retention-thumbprint-mismatch`), `disclosureHash` equals the
   SHA-256 of the disclosure record's classic octets
   (`retention-record-hash`), `retention-until-exceeded`, and
   `retention-claim-undisclosed`.

Success is `{ ok: true, claims }`. A refusal keeps `claims` only for
`retention-until-exceeded` and `retention-claim-undisclosed`, after
both halves verified, as the classic verifier does.

The files of `interop/pq/v2/recipient-retention/` ({{v2}}) state these
results: `neg-claims.json`, accepted; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Trade manifest {#hybrid-manifest}

`signHybridManifest(body, signer, pqSigner)` returns the wrapper whose
`receipt` is the signed manifest of {{CEDULON-CORE}}, with the members
`body`, `signature`, `publicKeyPem`, `encoding`, and `coseHex`. Both
halves carry `application/cedulon-manifest+cbor`.

`verifyHybridManifest(evidence, manifestPolicy)` follows
{{records-common}}. A `receipt` member other than those five, a symbol
key, an accessor, or a non-enumerable member is `pq-suite-mismatch`
with detail `wrapper-members`. The claim step decodes the signed
payload as a manifest; a payload that does not decode is
`pq-suite-mismatch` with detail `claims`. The presented `body`,
`signature`, and `publicKeyPem` are not acceptance conditions and are
not compared. The terms an audit reads come from the signed payload.

The files of `interop/pq/v2/manifest/` ({{v2}}) state these results:
`neg-claims.json`, accepted; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Decision record {#hybrid-decision-record}

`signHybridDecisionRecord(claims, signer, pqSigner)` returns the
wrapper whose `receipt` has the members `claims`, `publicKeyPem`,
`encoding`, and `coseHex`. Both halves carry
`application/cedulon-decision-record+cbor`.

`verifyHybridDecisionRecord(evidence, policy)` follows
{{records-common}}. A `receipt` member other than those four is
`pq-suite-mismatch` with detail `wrapper-members`. The claim step is
`pq-suite-mismatch` with detail `claims` when the payload does not
decode or fails the claim rules of {{CEDULON-DP}}, when the presented
`claims` is not an object, has a different number of members than the
thirteen claim names, lacks one, or holds a value other than the
signed one. This step comes before the pair and signature checks.

The files of `interop/pq/v2/decision-record/` ({{v2}}) state these
results: `neg-claims.json`, `pq-suite-mismatch` with detail `claims`;
`neg-content-type.json`, `pq-suite-mismatch` with detail `content-type`;
`neg-legacy.json`, `pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Rail extract {#hybrid-rail}

A hybrid rail extract is `{ body, signature, publicKeyPem, pqCoseHex }`.
`body`, `signature`, and `publicKeyPem` are the extract of
{{CEDULON-CORE}}: `signature` is the raw Ed25519 signature over the
{{RFC8785}} octets of `body`. `pqCoseHex` is an ML-DSA-87 COSE_Sign1
with content type `application/cedulon-rail-extract+json`. Its payload
is the {{RFC8785}} octets of `body`. Its `cedulon-pair` digest is
SHA-384 of the anchored extract octets: the UTF-8 octets of the
{{RFC8785}} encoding of `{ body, signature, spki }` that the extract
time anchor of {{CEDULON-CORE}} commits to. The PQ half therefore binds
the classic signature and the carried key. The time anchor reads the
same octets for a classic and a hybrid extract.

`signHybridRailExtract(body, privateKeyPem, publicKeyPem, pqSigner)`
returns that object. `verifyHybridRailExtract(extract, railPolicy)`
runs in this order:

1. A policy `createHybridPolicy` did not return is
   `hybrid-policy-invalid` with detail `policy`; a failed probe is
   `pq-unsupported-runtime`.
2. One own-data snapshot of the four members. A value that is not a
   plain object is `pq-suite-mismatch` with detail `wrapper-type`. Any
   other own key, an accessor, or a non-enumerable member is
   `wrapper-members`.
3. `pqCoseHex` or `signature` absent is `pq-signature-missing` with
   detail `legacy-object`. `pqCoseHex` as the empty string is
   `pq-absent`. A `pqCoseHex` that is not a string is
   `pq-signature-bad` with detail `pq-hex-type`; longer than 131072
   characters, `pq-hex-too-long`.
4. `signature` that is not a string is `classic-signature-bad` with
   detail `classic-signature-type`. A `publicKeyPem` that is not an
   Ed25519 key is `issuer-key-mismatch` with detail `carried-key`. A
   `body` that is not plain data is `pq-suite-mismatch` with detail
   `body-not-data`.
5. The shape rule of {{CEDULON-CORE}} on `body`, and the anchored
   octets. A failure is `pq-suite-mismatch` with the rule's name as
   detail, or `anchored-octets`.
6. The PQ hex and COSE decode (`pq-signature-bad`), then the profile:
   `protected-label`, `pair-missing`, `pq-alg`, `content-type`,
   `payload` (the PQ payload is not the {{RFC8785}} octets of `body`),
   `pair-value`, and `pair-digest`, each `pq-suite-mismatch`.
7. The pinned pair whose Ed25519 key identifier is that of the carried
   key and whose ML-DSA-87 key identifier is the PQ `kid`. None, or a
   pinned Ed25519 key other than the carried key, is
   `issuer-key-mismatch` with detail `kid`. The carried `publicKeyPem`
   MUST therefore be the pair's Ed25519 key.
8. The signature lengths, then the Ed25519 signature over the
   {{RFC8785}} octets under the pinned key (`classic-signature-bad`
   with detail `classic-verify`), then the ML-DSA-87 signature
   (`pq-signature-bad` with detail `pq-verify`).

The files of `interop/pq/v2/rail-extract/` ({{v2}}) state these results:
`neg-claims.json`, `pq-suite-mismatch` with detail `payload`;
`neg-content-type.json`, `pq-suite-mismatch` with detail `content-type`;
`neg-legacy.json`, `pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-payload.json`, `pq-suite-mismatch` with detail `payload`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-signature-removed.json`, `pq-signature-missing` with detail
`legacy-object`; `neg-unpinned-pair.json`, `issuer-key-mismatch` with
detail `kid`; `node-positive.json`, accepted; `positive.json`, accepted.

## Effect extract {#hybrid-effect}

The hybrid effect extract of {{CEDULON-DP}} is laid out and checked as
the rail extract, with content type
`application/cedulon-effect-extract+json`, through
`signHybridEffectExtract` and `verifyHybridEffectExtract(extract,
effectPolicy)`. Its shape rule refuses a `body` member the effect
extract does not define, so a `body` with a member `unsigned` is
`pq-suite-mismatch` with detail `unknown-effect-field-unsigned`. The
rail shape rule admits that member; the PQ payload then differs from
the {{RFC8785}} octets of `body`, which is `payload`.

The files of `interop/pq/v2/effect-extract/` ({{v2}}) state these
results: `neg-claims.json`, `pq-suite-mismatch` with detail
`unknown-effect-field-unsigned`; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Payee countersignature {#hybrid-countersign}

`counterSignHybrid(signed, payeeSigner, payeePqSigner,
expectedIssuerKeyPem?, deliveredHash?)` returns the receipt with
`counterCoseHex`, `payeePublicKeyPem`, and `counterPqCoseHex`. Both
halves carry `application/cedulon-countersign+cbor`. The payload is the
countersignature payload of {{CEDULON-CORE}}: claim -70401 with the
receipt's classic COSE octets, and claim -70402 when a delivered hash
is given.

`verifyHybridCounterSignature(signed, payeePolicy)` reads `encoding`,
`coseHex`, `counterCoseHex`, and `counterPqCoseHex` as own data. It does
not read `payeePublicKeyPem`. The checks run in this order:

1. Policy and probe, as for the extracts.
2. A value that is not an object is `pq-suite-mismatch` with detail
   `wrapper-type`. A symbol key, an accessor, a non-enumerable member,
   a member named `policy`, `receiptPairs`, `checkpointPairs`,
   `ed25519Spki`, `mlDsa87Spki`, or `payeePolicy`, a member whose value
   is a policy, or a read member found only on the prototype chain is
   `wrapper-members`. Other members are not read.
3. A `coseHex` longer than 131072 characters is `pq-suite-mismatch`
   with detail `classic-hex-too-long`. A `counterCoseHex` that is not a
   non-empty string is `classic-hex-absent`.
4. `counterPqCoseHex` absent is `pq-signature-missing` with detail
   `legacy-object`; the empty string is `pq-absent`; not a string is
   `pq-signature-bad` with detail `pq-hex-type`.
5. The steps of {{evidence-checks}} from the PQ hex length on, with
   the content type above and the pinned pair by `kid`.
6. The classic countersignature check of {{CEDULON-CORE}} under the
   pinned Ed25519 key: `encoding` is `cose`, and claim -70401 equals
   the `coseHex` octets. A failure is `classic-signature-bad` with
   detail `classic-record`.

The files of `interop/pq/v2/countersign/` ({{v2}}) state these results:
`neg-claims.json`, accepted; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Witness inclusion envelope {#hybrid-inclusion}

`registerHybrid(statementHex, pqSigner)` of the memory transparency
service returns the inclusion receipt of {{CEDULON-CORE}} with
`witnessPqCoseHex`. Both halves carry
`application/cedulon-inclusion+cbor`. The leaf is appended only after
the PQ half verified.

`verifyHybridInclusionEnvelope(receipt, witnessPolicy)` reads
`statementHash`, `index`, `treeHead`, `issuerPublicKeyPem`, `coseHex`,
`alg`, `treeSize`, and `witnessPqCoseHex`. It runs the steps of the
countersignature with `coseHex` as the classic half, `witnessPqCoseHex`
as the PQ member, and `witnessPolicy` as the refused member name. A
missing `witnessPqCoseHex` is `pq-signature-missing` with detail
`legacy-object`. Its last step is the classic envelope check under the
pinned Ed25519 key: `issuerPublicKeyPem` is that key, and
`statementHash`, `index`, `treeHead`, `alg`, and `treeSize` equal the
signed payload. A failure is `classic-signature-bad` with detail
`classic-record`.

The files of `interop/pq/v2/inclusion/` ({{v2}}) state these results:
`neg-claims.json`, accepted; `neg-content-type.json`,
`pq-suite-mismatch` with detail `content-type`; `neg-legacy.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## The hybrid audit entry {#records-audit}

`audit(input, policy)` keeps the checks of {{audit}} for these
records; this section does not change it. `auditHybrid(input, policy,
records)` takes, beside
the configuration of {{audit}}, a third argument with the members
`rail`, `effect`, `manifest`, `witness`, and `payee`, each a
`HybridPolicy`, and `holder` and `strict`, each `true` when given.
`strict` implies `holder`. With the decision profile of {{CEDULON-DP}}
the extracts are effect extracts; otherwise they are rail extracts.

`records` carried on the input is `presented-object-malformed` with id
`records` and detail `record-pairs-not-input`. With `strict`, a record
type that is presented while its member is absent is
`presented-object-malformed` with id `records.<member>` and detail
`strict-unpaired`, before any verification. A record refused by its
verifier is left out with one finding: `extract`, `previousExtract`,
`nextExtract`, `manifest`, `inclusionReceipts[<i>]`,
`receipts[<i>].counter` (the receipt stays without its
countersignature), or `receipts[<i>].holder` (the receipt is left
out). `classic-signature-bad`, `hybrid-policy-invalid`, and
`hybrid-pin-invalid` from a record verifier are reported as
`pq-suite-mismatch` with the same detail. A record type whose member
is absent, without `strict`, goes to the classic audit as presented.
When `records` is given, the hex members of these records count toward
the hex budget of {{audit}}. `auditHybrid` also reads the SLH-DSA
members of {{slh-audit}} under a policy with `checkpointSlh`.

# Hybrid Holder Key {#holder}

## Credential {#holder-credential}

A blinded receipt of {{CEDULON-CORE}} is an SD-CWT
{{I-D.ietf-spice-sd-cwt}} whose `cnf` claim (claim 8, {{RFC8747}})
holds the holder's Ed25519 COSE_Key as member 1. Section 3.1 of
{{RFC8747}} requires that `cnf` represent a single proof-of-possession
key and allows other claims to hold more keys. A credential with a
hybrid holder keeps `cnf` unchanged and carries claim -71101, named
`pq-cnf`, with the syntax and semantics of `cnf`: a map whose only
member is 1, an AKP COSE_Key {{RFC9964}} for ML-DSA-87 with exactly the
labels kty (1) with value 7, alg (3) with value -50, and pub (-1) with
the 2592-octet public key. It has no `kid`. -71101 is a private-use
claim key (Section 9.1.1 of {{RFC8392}}); {{iana}} requests a label
for it.

`sub` stays the identity of the Ed25519 key: `cedulon:holder:` followed
by the lowercase hex SHA-256 of that key's SubjectPublicKeyInfo DER.
The ML-DSA-87 key is not part of it. Claim -71101 is always in the
clear: it is not a redactable claim, and a disclosure for it is
refused as `disclosure-structural`.

`signHybridHolderBlindedReceipt(claims, signer, holder, pqSigner,
options?)` takes `holder` as `{ ed25519Spki, mlDsa87Spki }`. A member
that is not own enumerable string data, or an ML-DSA-87 key that does
not decode, fails with `holder-key`. Both issuer halves sign the issued
SD-CWT with content type `application/cedulon-receipt+sd-cwt`; the PQ
half's `cedulon-pair` digest is SHA-384 of the issued COSE_Sign1
octets. Both issuer halves therefore cover `cnf` and claim -71101.

## Presentation {#holder-presentation}

`presentHybridBlindedReceipt(issued, disclosures, holder, holderPq,
opts)` makes the one SD-CWT Key Binding Token (KBT) exactly as the
classic presentation does: an Ed25519 COSE_Sign1 signed with the `cnf`
key, content type `application/kb+cwt`, `typ` (16) 294, and the issued
SD-CWT with its disclosures in `kcwt` (13). It then signs the holder
PQ half, `holderPqCoseHex`: an ML-DSA-87 COSE_Sign1 whose payload is
the KBT's payload, with content type `application/kb+cwt`, `kid` from
the holder's ML-DSA-87 key, and `cedulon-pair` with SHA-384 of the KBT
octets. The digest binds the audience, the time claim, and the
presented SD-CWT with its disclosures. The holder PQ half carries no
`typ` and no `kcwt`, so it is not a KBT. It proves possession of the
`pq-cnf` key, as Section 8.1 of {{I-D.ietf-spice-sd-cwt}} allows a
profile to add.

The presentation is
`{ hybrid: 1, receipt: { encoding: "cose", coseHex, holderPqCoseHex }, pqCoseHex }`.
`holderPqCoseHex` sits beside `coseHex`, not on the wrapper: a hybrid
verifier of {{wire}} refuses an extra wrapper member.

## Verification {#holder-verification}

`verifyHybridHolderPresentation(evidence, policy, aud)` takes the
issuer's pair in `policy`. The holder's two keys come from the
credential the issuer's pair verified: the Ed25519 key from `cnf`
member 1 and the ML-DSA-87 key from claim -71101. It never reads the
ML-DSA-87 key from a disclosure, from `cnf`, from the policy, or from
the presented object. The checks run in this order:

1. A snapshot of the input. A value that is not a plain object, an
   accessor, or an own `__proto__` is `pq-suite-mismatch` with detail
   `presented-object`. A getter on `holderPqCoseHex` is not called.
2. `holderPqCoseHex` that is non-enumerable is `presented-object`; one
   that is present and not a string is `pq-signature-bad` with detail
   `pq-hex-type`; one longer than 131072 characters is
   `pq-hex-too-long`. Absent or empty passes this step.
3. The issuer's halves under `policy`, with content type
   `application/cedulon-receipt+sd-cwt`, in the order of
   {{evidence-checks}}. The classic half is the issued SD-CWT carried in
   the KBT's `kcwt`. `holderPqCoseHex` on the wrapper is
   `pq-suite-mismatch` with detail `wrapper-members`; a missing issuer
   PQ half is `pq-signature-missing` with detail `pq-absent`; an issuer
   pair that is not pinned is `issuer-key-mismatch` with detail `kid`.
4. The classic presentation check of {{CEDULON-CORE}}, with `aud`: a
   `coseHex` that is not hex is `pq-suite-mismatch` with detail
   `classic-hex`, a presentation that is not a KBT is `missing-kbt`, an
   empty `aud` is `kbt-aud`, and any other failure is `pq-suite-mismatch` with the classic code as detail, for
   example `disclosure-digest-mismatch` or `disclosure-structural`.
5. Claim -71101 from the verified payload. Absent is
   `pq-signature-missing` with detail `legacy-object`. That includes a
   credential whose ML-DSA-87 key is only a second member of `cnf`:
   the verifier reads `cnf` member 1 and nothing else. A claim that is
   not the map above is `pq-suite-mismatch` with detail `holder-key`.
6. `holderPqCoseHex` absent or empty is `pq-signature-missing` with
   detail `pq-absent`. A presentation from a classic wallet ends here.
7. The holder PQ half against the KBT, on a verification path of its
   own. The KBT is its classic half, and the KBT label rule admits, in
   that classic half only, labels 1, 2, 3, 4, `kcwt` (13), and `typ`
   (16) with value 294. The profile checks are then
   `protected-label`, `classic-pair-label`, `pair-missing`,
   `classic-alg`, `pq-alg`, `content-type` (both halves
   `application/kb+cwt`), `payload` (the KBT's payload), `pair-value`,
   and `pair-digest`, each `pq-suite-mismatch`. The label checks come
   first, so a presentation whose halves were signed again with another
   content type is refused as `protected-label`.
8. A `kid` other than the first 8 octets of SHA-256 of the holder's
   ML-DSA-87 SubjectPublicKeyInfo DER is `issuer-key-mismatch` with
   detail `kid`. A signature that is not 4627 octets is
   `pq-signature-bad` with detail `pq-signature-length`; one that does
   not verify is `pq-verify`.

`verifyPqHalf`, the exported check of a record's PQ half, keeps its
label rule.
Given the holder PQ half with the KBT as its classic half, it returns
`pq-suite-mismatch` with detail `protected-label`. A verifier of
{{CEDULON-CORE}} ignores claim -71101, as Section 3 of {{RFC8392}}
requires for a claim it does not understand, and ignores
`holderPqCoseHex`. It keeps its result and its holder assurance,
which is Ed25519.

The files of `interop/pq/v2/blinded-holder/` ({{v2}}) state these
results: `neg-claims.json`, `pq-suite-mismatch` with detail
`disclosure-digest-mismatch`; `neg-classic-holder.json`,
`pq-signature-missing` with detail `legacy-object`;
`neg-content-type.json`, `pq-suite-mismatch` with detail
`protected-label`; `neg-holder-absent.json`, `pq-signature-missing` with
detail `pq-absent`; `neg-holder-in-cnf.json`, `pq-signature-missing`
with detail `legacy-object`; `neg-holder-key.json`, `pq-suite-mismatch`
with detail `holder-key`; `neg-holder-on-wrapper.json`,
`pq-suite-mismatch` with detail `wrapper-members`; `neg-legacy.json`,
`pq-suite-mismatch` with detail `presented-object`;
`neg-mixed-pair.json`, `issuer-key-mismatch` with detail `kid`;
`neg-pair-digest.json`, `pq-suite-mismatch` with detail `pair-digest`;
`neg-pq-absent.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-empty.json`, `pq-signature-missing` with detail `pq-absent`;
`neg-pq-signature.json`, `pq-signature-bad` with detail `pq-verify`;
`neg-unpinned-pair.json`, `issuer-key-mismatch` with detail `kid`;
`node-positive.json`, accepted; `positive.json`, accepted.

## Claim label {#holder-label}

Until IANA assigns the label requested in {{iana}}, an issuer puts the
ML-DSA-87 holder key under claim -71101. After the assignment, issuers
MUST use the assigned label. Verifiers MUST continue to recognize
-71101 when the assigned label is absent. A credential containing both
labels MUST be refused with `pq-suite-mismatch` and detail
`holder-key`. The verifier decides by the labels the signed credential
carries, not by a time the issuer writes.

# Optional SLH-DSA Checkpoint Signature {#slh}

This section specifies an optional third signature on a hybrid
checkpoint, made with SLH-DSA-SHA2-256s or SLH-DSA-SHAKE-256s
{{FIPS205}}. It is implemented in the integration tree of the
companion repository, after Cedulon 0.24.0. No published Cedulon
release implements it, and 0.24.0 does not.

The signature helps only a verifier whose own policy configures it
({{slh-policy}}). The policy and the SLH-DSA key come from the
verifier's configuration, never from the presented object. The
signature is carried in a separate object, presented beside the hybrid
checkpoint. The hybrid checkpoint of {{wire}} does not change: its
wrapper has no new member, its two halves are the bytes {{wire}}
defines, and `checkpointHash` and the chain links do not change. A
verifier that does not implement this section verifies the hybrid
checkpoint as before. This section adds no third signature to a
receipt or to a record of {{records}}.

## The object {#slh-object}

The object is `CheckpointSlhSignature`, a JSON object with exactly two
members, `{ "slh": 1, "slhCoseHex": "<hex>" }`. `slh` is the number 1.
`slhCoseHex` is the lowercase hex of the SLH-DSA COSE_Sign1 of
{{slh-binding}}.

Each member is read once from its own descriptor. A value that is not
an object, including null, an accessor, which is not called, a symbol
key, a non-enumerable own key, a key other than `slh` and
`slhCoseHex`, a name of these two that answers only through the
prototype chain, and an object without an own `slh` are
`pq-suite-mismatch` with detail `slh-members`. An `slh` other than 1
is `pq-suite-mismatch` with detail `slh-version`. An `slhCoseHex` that
is absent, undefined, or the empty string is `pq-signature-missing`
with detail `slh-absent`. An `slhCoseHex` that is not a string is
`pq-signature-bad` with detail `slh-hex-type`.

The object has no member that names its checkpoint. It names the
checkpoint only through the signed digest in `cedulon-slh-pair`, so a
presented field that no signature covers never selects the checkpoint.

## The signature and its binding {#slh-binding}

The SLH-DSA signature is an untagged COSE_Sign1: a CBOR array of four,
with no tag, as the PQ half of {{pq-half}} is. The unprotected header
MUST be an empty map. The payload MUST be the same bytes as the
classic payload of the checkpoint, which the ML-DSA-87 half also
carries. The protected header carries:

* label 1 (`alg`): -65537 for SLH-DSA-SHA2-256s or -65538 for
  SLH-DSA-SHAKE-256s ({{slh-alg}});
* label 3 (content type): `application/cedulon-checkpoint+cbor`;
* label 4 (`kid`): the leading 8 octets of SHA-256 of the SLH-DSA
  key's canonical SubjectPublicKeyInfo DER, the rule of the other two
  halves ({{pq-half}});
* the text label `cedulon-slh-pair`.

A protected `crit` (label 2) is accepted under the rule of
{{pq-half}}. `cedulon-slh-pair` is not an integer label and cannot
appear in `crit`. Any other protected label is refused. The value of
`cedulon-slh-pair` MUST be a CBOR array of three items: the integer 1,
an array of the integer -19 and the value of label 1, in that order,
and a byte string of 48 octets. That byte string MUST be SHA-384 of
the entire presented classic COSE_Sign1 of the checkpoint, signature
included. These are the original classic bytes, not a re-encoding,
and not the wrapper, the PQ half, or the object.

The signature is pure SLH-DSA {{FIPS205}} over the COSE
`Sig_structure` {{RFC9052}}. The external additional authenticated
data is empty, and the SLH-DSA context string is empty. A signature
produced under any other context does not verify. HashSLH-DSA is not
this signature. The signature value is 29792 octets for both
parameter sets.

The verifier checks the object only after the hybrid checkpoint has
passed under the policy's pair. All three signatures are then over one
payload, and both bound signatures name the same classic bytes.

The binding by SHA-384 of the exact classic COSE bytes is deliberate.
The classic bytes are the checkpoint's identity: `checkpointHash` and
the chain links are computed from them. The same classic checkpoint
may be presented with different valid ML-DSA-87 signatures, because
ML-DSA-87 signing can be hedged ({{v1}}), and an object bound to one
PQ half would be refused beside another. The binding gives no
uniqueness of time or of presentation: it does not show when the
SLH-DSA signature was made, and it does not make one object the only
valid object for its checkpoint.

## Algorithms and keys {#slh-alg}

| Parameter set | COSE `alg` | SPKI algorithm OID | SPKI DER | Public key | Signature |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-256s | -65537 | 2.16.840.1.101.3.4.3.24 | 82 octets | 64 octets | 29792 octets |
| SLH-DSA-SHAKE-256s | -65538 | 2.16.840.1.101.3.4.3.30 | 82 octets | 64 octets | 29792 octets |

-65537 and -65538 are in the private-use range of the COSE Algorithms
registry, the integers less than -65536 (Section 10.2 of {{RFC9053}}).
They are the values of
{{I-D.dogru-cose-slh-dsa-256s}}, which asks for the registration of
these two algorithms; until then they are private-use values.
{{slh-migration}} states the rule for assigned values.

The key is an AKP COSE_Key (kty 7), as for ML-DSA in {{RFC9964}},
with `alg` and `pub` (label -1). `pub` is 64 octets: PK.seed followed
by PK.root. A policy pins the canonical SubjectPublicKeyInfo: the
18-octet prefix of its parameter set, with the algorithm OID above,
absent parameters, and zero unused bits, followed by the 64 octets of
`pub`. The check is the whole canonical prefix and the whole length,
as for ML-DSA-87 ({{bounds}}). A pin is a `PUBLIC KEY` PEM or
canonical padded base64 within the pin bounds of {{bounds}}. The pin
files of {{slh-vectors}} carry both forms, and their AKP `pub` MUST
equal the last 64 octets of their SPKI.

## Migration to assigned values {#slh-migration}

The rule keeps the private-use values accepted:

1. Until IANA assigns values to these two algorithms, a signer writes
   -65537 or -65538, and a verifier accepts exactly these two values.
2. A verifier that accepts an assigned value for a parameter set also
   accepts that parameter set's private-use value. A checkpoint stays
   evidence for years, and its issuer may no longer be able to sign it
   again.
3. The `alg` inside `cedulon-slh-pair` MUST equal label 1. An object
   that names an assigned value in one and a private-use value in the
   other is `pq-suite-mismatch` with detail `slh-pair-value`.
4. The pin and the `kid` do not change, because the SPKI names the
   parameter set by its NIST object identifier, not by a COSE value.

## Refusals of the object {#slh-refusals}

These checks run after the nine checks of {{evidence-checks}}, in this
order. A failure returns at its step. Every detail of the object
starts with `slh-`, so a result names the object even though
`verifyHybridCheckpoint` returns a code and a detail only. This order
and these details are the TypeScript verifier.

| Step | Check | Code | Detail |
|---|---|---|---|
| S1 | not an object with exactly the members of {{slh-object}}, or no own `slh` | `pq-suite-mismatch` | `slh-members` |
| S1 | an `slh` other than 1 | `pq-suite-mismatch` | `slh-version` |
| S1 | `slhCoseHex` absent, undefined, or the empty string | `pq-signature-missing` | `slh-absent` |
| S1 | `slhCoseHex` not a string | `pq-signature-bad` | `slh-hex-type` |
| S2 | `slhCoseHex` longer than 131072 UTF-16 code units, before any scan | `pq-signature-bad` | `slh-hex-too-long` |
| S3 | an odd length, then text that lowercasing changes, then a character that is not a hex digit | `pq-signature-bad` | `slh-hex-odd`, `slh-hex-not-lowercase`, `slh-hex-not-hex` |
| S4 | COSE decode, including the empty unprotected map | `pq-signature-bad` | `slh-cbor-too-large`, `slh-cbor-too-deep`, `slh-cbor-eof`, `slh-cbor-trailing`, `slh-cbor-duplicate-key`, `slh-cbor-non-deterministic`, `slh-cbor-invalid-text`, `slh-cbor-unsupported`, `slh-cbor-indefinite`, `slh-cbor-not-array`, `slh-cose-sign1-length`, `slh-cose-sign1-types`, `slh-cose-sign1-unprotected`, `slh-cose-protected-header` |
| S5 | the profile: a protected label other than 1, 2, 3, 4, and `cedulon-slh-pair`, then a missing `cedulon-slh-pair`, then `alg`, the content type, payload equality, the binding's shape, and its digest | `pq-suite-mismatch` | `slh-protected-label`, `slh-pair-missing`, `slh-alg`, `slh-content-type`, `slh-payload`, `slh-pair-value`, `slh-pair-digest` |
| S6 | no pinned SLH-DSA key has this `kid` | `issuer-key-mismatch` | `slh-kid` |
| S7 | the pinned key's parameter set is not the one `alg` names | `pq-suite-mismatch` | `slh-key-alg` |
| S8 | a signature whose length is not 29792 octets | `pq-signature-bad` | `slh-signature-length` |
| S9 | the SLH-DSA verification fails or throws | `pq-signature-bad` | `slh-verify` |

At S3 the text is first compared with its lowercase form: any text
that lowercasing changes is `slh-hex-not-lowercase`, an uppercase hex
digit, an uppercase letter that is not a hex digit, as in `G0`, and an
uppercase letter outside ASCII alike. Only lowercase text reaches the
check for a character that is not a hex digit, `slh-hex-not-hex`.

At S4 the detail is `slh-` followed by the name the COSE decoder gives
the object's octets ({{bounds}}), and only the fourteen names of the
table occur. A protected header that is not a map is
`slh-cose-protected-header`. S4 does not decode the payload, so the
decoder's `cbor-not-map` is not among them, and the decoder's hex
names are not either: S2 and S3 decide the hex before S4. The
signature is longer than the 16384-byte string limit of {{bounds}}, so
at S4 only the 65536-byte CBOR input limit bounds it, and S8 decides
its length. The protected header and the payload keep the string
limit.

At S5, `alg` is -65537 or -65538, the content type is
`application/cedulon-checkpoint+cbor`, the payload equals the classic
payload, the binding is the array `[1, [-19, alg], digest]` with
`alg` equal to label 1 and a 48-octet `digest`, and that digest is
SHA-384 of the classic bytes.
At S7, -65537 names SLH-DSA-SHA2-256s and -65538 names
SLH-DSA-SHAKE-256s. A throw that no step catches is `pq-signature-bad`
with detail `slh-verify`.

## Policy {#slh-policy}

`HybridPolicyConfig` ({{policy}}) has an optional member
`checkpointSlh`, of the type `{ pins: HybridSlhPin[], required?: true }`
with `HybridSlhPin` being `{ slhDsaSpki: string }`. `createHybridPolicy`
reads it only when it is an own enumerable string key of the
configuration. Without it, the steps of {{policy}} run as before, with
the same members, the same reads, the same probe, and the same imports.
With it, these checks are added, and a failure returns at its step:

1. After both pair roles and the kid check across them (step 2 of
   {{policy}}), `checkpointSlh` is read once from its own descriptor.
   It MUST be a data property whose value is an object with the
   prototype `Object.prototype` or null, an own data member `pins`,
   optionally an own data member `required`, and no other member.
   Anything else, including an accessor, which is not called, is
   `hybrid-policy-invalid` with detail `slh-config`. A `required` that
   is not the literal `true` is `hybrid-policy-invalid` with detail
   `slh-required`.
2. A `pins` that is not an array is `hybrid-policy-invalid` with
   detail `slh-config`. An array of other than 1 to 32 entries is
   `hybrid-pin-invalid` with detail `slh-pin-count`, before any entry
   is read. Each index MUST be an own data property, and each entry
   MUST have exactly one own member, `slhDsaSpki`; otherwise the
   detail is `slh-pin-members`. A value that is not a string, or not
   the canonical SPKI of one of the two parameter sets within the pin
   bounds, including an Ed25519 or ML-DSA-87 SPKI, is `slh-spki`. Two
   different SLH-DSA DERs with the same `kid` are `slh-kid-ambiguous`.
   The same DER MAY repeat. These refusals are `hybrid-pin-invalid`.
3. After the ML-DSA-87 verification probe (step 3 of {{policy}}), an
   SLH-DSA verification probe runs for each parameter set that a pin
   names. It verifies a key, a message, and a signature compiled into
   the implementation, does not generate a key and does not sign, and
   its result is cached for that parameter set. A failure is
   `pq-unsupported-runtime` with detail `slh-runtime`, and no pin is
   imported.
4. After the pairs are imported, the SLH-DSA pins are imported. A
   native key type other than the pin's parameter set is
   `hybrid-pin-invalid` with detail `slh-spki-type`.

| Step | Check | Code | Detail |
|---|---|---|---|
| 1 | `checkpointSlh` not a data property holding an object of the shape of step 1 | `hybrid-policy-invalid` | `slh-config` |
| 1 | a `required` other than the literal `true` | `hybrid-policy-invalid` | `slh-required` |
| 2 | a `pins` that is not an array | `hybrid-policy-invalid` | `slh-config` |
| 2 | other than 1 to 32 entries, before any entry is read | `hybrid-pin-invalid` | `slh-pin-count` |
| 2 | an index that is not an own data property, or an entry without exactly one own member `slhDsaSpki` | `hybrid-pin-invalid` | `slh-pin-members` |
| 2 | a value that is not the canonical SPKI of a parameter set | `hybrid-pin-invalid` | `slh-spki` |
| 2 | two different SLH-DSA DERs with the same `kid` | `hybrid-pin-invalid` | `slh-kid-ambiguous` |
| 3 | the SLH-DSA verification probe fails | `pq-unsupported-runtime` | `slh-runtime` |
| 4 | a native key type other than the pin's parameter set | `hybrid-pin-invalid` | `slh-spki-type` |

The policy holds the SLH-DSA keys in its private pin map beside the
pairs and does not expose them. The policy's Ed25519 keys for the
classic audit do not change. The SLH-DSA keys are a role of their own:
an SLH-DSA key never verifies an Ed25519 or ML-DSA-87 half, and a pair
key never verifies an SLH-DSA object. On the audit entry these
refusals are reported as {{policy}} states: `hybrid-pin-invalid` as
`trust-key-unreadable`, `hybrid-policy-invalid` as
`presented-object-malformed`, and `pq-unsupported-runtime` as that
code. A verifier of Cedulon 0.24.0 refuses a configuration with
`checkpointSlh` as `config-shape`, so a policy that requires the
signature never runs silently on a verifier that cannot check it.

| Policy | Object | `verifyHybridCheckpoint` | Audit |
|---|---|---|---|
| no `checkpointSlh` | any, or none | not read; the result of {{evidence-checks}} | not read; the report without this section |
| `checkpointSlh`, not required | absent | `{ ok: true }` | no finding |
| `checkpointSlh`, not required | valid | `{ ok: true }` | no finding |
| `checkpointSlh`, not required | refused at S1 to S9 | that refusal | that finding on the object; the checkpoint stays accepted |
| `checkpointSlh`, `required: true` | absent | `pq-signature-missing` / `slh-absent` | `slh-absent` on the checkpoint, which is refused |
| `checkpointSlh`, `required: true` | valid | `{ ok: true }` | no finding |
| `checkpointSlh`, `required: true` | refused at S1 to S9 | that refusal | that finding on the object, and `slh-absent` on the checkpoint, which is refused |

A verifier without `checkpointSlh` cannot tell a valid object from an
invalid one, so it does not read the object, and its result is the
result without this section.

## Verification {#slh-verification}

`verifyHybridCheckpoint(evidence, policy, slh)` takes the object as an
optional third argument. The checks of {{evidence-checks}} run first,
and a failure returns there: a checkpoint without its PQ half is
`pq-signature-missing` with detail `pq-absent` even beside a valid
object. When they pass and the policy has no `checkpointSlh`, the
result is `{ ok: true }`, and the third argument is not read. When the
policy has `checkpointSlh`, an undefined third argument is an absent
object: `pq-signature-missing` with detail `slh-absent` under a policy
that requires the signature, and `{ ok: true }` otherwise. Any other
value runs S1 to S9 against the classic bytes that the checks of
{{evidence-checks}} accepted, whether or not the signature is
required. Success is a result whose only member is `ok` with the value
true. A caller that does not pass the third argument therefore fails
closed under a policy that requires the signature.

The requirement belongs to the policy, not to an option of each call,
so every hybrid checkpoint path that takes the policy applies it:
`verifyHybridCheckpoint`, `audit(input, policy)`, `auditHybrid`, and
`auditWindowsHybrid`. One reading of the object and one set of
refusals, in `@cedulon/cose` (`verifyCheckpointSlh` and
`readCheckpointSlh`), serve all of them. `signHybridCheckpoint` builds
its self-check policy without `checkpointSlh` and does not change.

## Signing {#slh-signing}

`signCheckpointSlh(checkpoint, slhSigner)` returns a
`CheckpointSlhSignature` for a hybrid checkpoint. It opens the wrapper
with the reads and refusals of the hybrid verifier's opener; a refused
wrapper throws the detail of that refusal. It signs the classic
payload under the protected header of {{slh-binding}}, with `alg`, the
content type, `kid`, and `cedulon-slh-pair`, and no `crit`. It does
not verify the pair, because no policy is given, and it does not
change the hybrid checkpoint. It is a separate call from
`signHybridCheckpoint`, whose result does not change, so an issuer can
add the signature later, or in a worker, to a checkpoint already
published.

The signer is `{ alg, publicKeyPem, sign(bytes) }`, with `alg` -65537
or -65538. The signing path requires `alg` to be one of these values
and the public key to be the canonical SPKI of that parameter set, and
throws `cose-key-type` otherwise. It runs the SLH-DSA verification
probe of that parameter set (`pq-unsupported-runtime`), reads the
classic payload with the checks of the PQ signer, and calls `sign`
once with the `Sig_structure`. The result MUST be a `Uint8Array` of
29792 octets. It is copied, then verified under the declared key. A
throw from `sign`, another result, or a failed verification throws
`slh-signer-failed`.

`pemSlhSigner(privateKeyPem, publicKeyPem)` accepts only a `PRIVATE
KEY` PEM of at most 512 characters, checked before import, whose DER
is the 150-octet PKCS#8 of one parameter set. The public key MUST be
the canonical SPKI of the same parameter set, the imported type MUST
be that parameter set, and the SPKI derived from the private key MUST
equal the supplied public key. A derived SPKI that differs is
`cose-key-mismatch`; every other refusal is `cose-key-type`. The
signer signs with the empty context. The TypeScript signer produces
hedged signatures, so two signatures over the same bytes differ.

## The audit {#slh-audit}

These input members are read only under a policy with
`checkpointSlh`, each as own data of the copy the audit already makes
of the caller's members:

* `checkpointSlh`, a list of objects for `checkpoints`, on the input
  of `audit(input, policy)` and `auditHybrid`, and on each window of
  `auditWindowsHybrid`;
* `anchorCheckpointSlh`, one object for `anchorCheckpoint`, on the
  input of each of the three entries.

Without `checkpointSlh` these members are not read, and the report is
the report without this section. The data walk of {{presented}} still
checks them as it checks every member: an accessor is `not-data` and
is not called. `strict` of {{records-audit}} does not change.

With `checkpointSlh`, the length of each list is checked before the
data walk inspects any element: more than 256 objects throws
`audit-too-large` on the `checkpointSlh` axis. Over windows, the
window count is checked first. A `checkpointSlh` that is neither
absent nor a list is `presented-object-malformed` with detail
`not-array`, with the identifier `checkpointSlh` or
`windows[<k>].checkpointSlh`. Each `slhCoseHex` that is a string
counts toward the hex budget of {{audit}}.

The objects of a list are judged after the checkpoints of their input
or window, and the anchor's object after the anchor:

1. S1 to S4 read each object. Its `cedulon-slh-pair` digest selects,
   by SHA-384 of their classic bytes, one of the checkpoints that the
   PQ layer accepted in the same input or window; for the anchor's
   object, the anchor. S5 then runs against that checkpoint's classic
   bytes. An object whose digest names none of them, including the
   anchor's object when there is no accepted anchor, runs the checks
   of S5 that need no checkpoint and is then `pq-suite-mismatch` with
   detail `slh-pair-digest`. That index is built only when objects are
   presented or the signature is required.
2. Two or more objects with different `slhCoseHex` that name the same
   checkpoint are each `pq-suite-mismatch` with detail
   `slh-duplicate`, and none of them is verified. Identical
   `slhCoseHex` strings are one object: they are not `slh-duplicate`,
   and the object is verified once. Each index where it appears keeps
   its own result: an object that fails has its finding at every one
   of those indexes, and a valid object that is repeated adds no
   finding. The result therefore does not depend on the order of the
   list.
3. S6 to S9 run under the policy's SLH-DSA pins. Within one audit, the
   verdict is kept by the policy object, the classic bytes, and
   `slhCoseHex`, so an object is verified once in that audit.
4. When the signature is required, each accepted checkpoint without an
   accepted object is `pq-signature-missing` with detail `slh-absent`.
   It is removed from the accepted checkpoints and is not passed to
   the classic audit, and in `auditWindowsHybrid` the next window does
   not anchor on it. An anchor without an accepted object is
   `slh-absent` in the same way, and no window uses it.
5. When the signature is required, the attached body of an inclusion
   receipt, a hybrid checkpoint or a classic body that {{audit}} would
   keep, is kept only when its classic bytes are those of a checkpoint
   or an anchor that the audit accepted with its object. Otherwise it
   is `pq-signature-missing` with detail `slh-absent`, and the body is
   removed. When the signature is not required, an attached body is
   judged as {{audit}} states.

The PQ layer's acceptance of a checkpoint is provisional. A checkpoint
is finally accepted only when the classic audit also accepts it, its
ML-DSA-87 half has verified, and every signature the policy requires
has verified. The SLH-DSA check runs on a checkpoint that the PQ layer
accepted, and its result counts only when the classic audit also
accepts that checkpoint: an accepted object never makes a checkpoint
accepted by itself.

When the signature is not required, a refused object leaves its
checkpoint accepted, as a refused payee countersignature leaves its
receipt ({{records-audit}}). The finding stays in the report, which is
then not successful, and its guarantee is conditional, as for every
other hybrid finding. The findings use the codes of {{audit}} and
`issuer-key-mismatch`. This section adds no finding code, only
details, so the finding-object code list and its version do not
change.

| Finding | Code | Detail | Identifier |
|---|---|---|---|
| an object refused at S1 to S9 | that refusal's code | that refusal's detail | `checkpointSlh[<j>]` |
| an object whose digest names no accepted checkpoint | `pq-suite-mismatch` | `slh-pair-digest` | `checkpointSlh[<j>]` |
| two or more different objects that name one checkpoint | `pq-suite-mismatch` | `slh-duplicate` | `checkpointSlh[<j>]` |
| a checkpoint without an accepted object, when required | `pq-signature-missing` | `slh-absent` | `checkpoints[<i>]` |
| the anchor's object refused | that refusal's code | that refusal's detail | `anchorCheckpointSlh` |
| the anchor without an accepted object, when required | `pq-signature-missing` | `slh-absent` | `anchor` |
| an attached body without one, when required | `pq-signature-missing` | `slh-absent` | `inclusionReceipts[<i>].checkpoint` |

In `auditWindowsHybrid` the window is the object's window for an object
refused at S1 to S9, for an object whose digest names no accepted
checkpoint, and for two or more different objects that name one
checkpoint. It is the checkpoint's window for a checkpoint without an
accepted object, when required. It is none for the anchor's object
refused, for the anchor without an accepted object when required, and
for an attached body without one when required.

The object findings follow the findings of the checkpoints of their
input or window, in list order, and the `slh-absent` findings of
those checkpoints follow, in checkpoint order. In a window, the
extract findings come after them. The findings of the anchor's object
come right after the anchor's own findings.

## Test vectors {#slh-vectors}

`interop/pq/v2/checkpoint-slh/` holds 14 files of the record
`checkpoint-slh` in the format of {{v2}}. The reference function is
`verifyHybridCheckpoint`, and `evidence` holds `checkpoint`, a hybrid
checkpoint signed by the `issuer` pair, and, when an object is
presented, `slh`. The caller's policy reference of {{v2}} has two more
members for this record: `slhPins`, a list of SLH-DSA pin names that a
verifier builds into `checkpointSlh.pins` in the listed order, each
renamed to `slhDsaSpki`, and `slhRequired`, which is `true` when given
and becomes `checkpointSlh.required`. Without `slhPins` the
configuration has no `checkpointSlh`.

| File | SLH-DSA pin | Object | Result |
|---|---|---|---|
| `positive-sha2.json` | `issuer-slh-sha2` | valid, -65537 | accepted |
| `positive-shake.json` | `issuer-slh-shake` | valid, -65538 | accepted |
| `absent.json` | `issuer-slh-sha2`, not required | none | accepted |
| `unconfigured.json` | none | the object of `positive-sha2.json` with one signature octet changed | accepted: not read |
| `neg-required-absent.json` | `issuer-slh-sha2`, `slhRequired` | none | `pq-signature-missing`, `slh-absent` |
| `neg-signature-sha2.json` | `issuer-slh-sha2` | one signature octet changed | `pq-signature-bad`, `slh-verify` |
| `neg-signature-shake.json` | `issuer-slh-shake` | one signature octet changed | `pq-signature-bad`, `slh-verify` |
| `neg-wrong-key.json` | `issuer-slh-sha2` | signed by `other-slh-sha2` | `issuer-key-mismatch`, `slh-kid` |
| `neg-key-alg.json` | `issuer-slh-sha2` | `alg` -65538 under the `kid` of the SHA2 key | `pq-suite-mismatch`, `slh-key-alg` |
| `neg-pair-digest.json` | `issuer-slh-sha2` | bound to the classic bytes of another checkpoint with the same payload | `pq-suite-mismatch`, `slh-pair-digest` |
| `neg-pair-value.json` | `issuer-slh-sha2` | `[-19, -65538]` in the binding, `alg` -65537 | `pq-suite-mismatch`, `slh-pair-value` |
| `neg-payload.json` | `issuer-slh-sha2` | the payload of another checkpoint and the digest of this one | `pq-suite-mismatch`, `slh-payload` |
| `neg-signature-length.json` | `issuer-slh-sha2` | 29791 signature octets | `pq-signature-bad`, `slh-signature-length` |
| `neg-members.json` | `issuer-slh-sha2` | an extra member | `pq-suite-mismatch`, `slh-members` |

Each SLH-DSA key is derived from three labels,
`cedulon-pq-v2 <signer> <set> sk.seed`, `... sk.prf`, and
`... pk.seed`, where `<set>` is `slh-dsa-sha2-256s` or
`slh-dsa-shake-256s`, each hashed with SHA-256. The 96 octets are the
seed of the OpenSSL command
`openssl genpkey -algorithm SLH-DSA-SHA2-256s -pkeyopt hexseed:<hex>`
(`SLH-DSA-SHAKE-256s` for the other set). The pins
`pins/issuer-slh-sha2.json`, `pins/issuer-slh-shake.json`, and
`pins/other-slh-sha2.json` each hold `slhDsaSpkiPem` and
`akpCoseKeyHex`. `PROVENANCE.md` lists the labels and the SHA-256 of
each SPKI DER. SLH-DSA signing in Node is hedged, so these files are
written once by the TypeScript writer, which writes only a file that
is absent. `SHA256SUMS` pins them, a regenerated tree is compared with
them by verdict, and each `expected` is the TypeScript reference
result.

The Go standard library has no SLH-DSA. `verify -record
checkpoint-slh` of `tools/pq-interop` checks, with the standard
library only, the nine hybrid steps and, where the policy names
`slhPins`, the absent and required outcomes and S1 to S8: the object's
members, version, and hex; the COSE decode, the labels, `alg`, the
content type, and payload equality; the shape of `cedulon-slh-pair`
and its SHA-384 digest; the `kid` as SHA-256 of the SPKI DER, which it
reads by its two fixed prefixes; the AKP `pub` against the last 64
octets of the SPKI; the key's parameter set against `alg`; and the
signature length. On `positive-sha2.json`, `positive-shake.json`,
`neg-signature-sha2.json`, and `neg-signature-shake.json`, whose
result depends on S9, it exits with status 3 and writes nothing on
standard output: structure checked, SLH-DSA signature not checked. The
ten other files give their `expected` result.

`tools/pq-interop-slh`, module `cedulon.local/pq-interop-slh`, is a
separate Go module that pins and vendors `github.com/cloudflare/circl`
v1.6.5, so that it builds with `GOPROXY` set to `off` and
`tools/pq-interop` keeps the standard library only. It builds the same
runner from its source in the repository and adds S9: the
`sign/slhdsa` verification of that library, pure SLH-DSA with the empty
context string over the `Sig_structure`, under the pinned key, for
both parameter sets. It decides all 14 files with status 0 or 1 and
never exits 3. Under `CEDULON_REQUIRE_SLH=1` the standard-library
runner may still return 3 on those four files, and the SLH-DSA
module must decide them. Where `tools/pq-interop-slh` builds, the
test runs it on every `checkpoint-slh` file: its own status 3 fails,
and its result on the ten other files must equal the result of
`tools/pq-interop`.

# Test vectors {#vectors}

## The v1 vectors {#v1}

`interop/pq/v1` holds the vectors for this profile. `SHA256SUMS` in
that directory is the SHA-256 of the other 30 files there. The
producer excludes `SHA256SUMS` itself. The Go runner is
`tools/pq-interop`, module `cedulon.local/pq-interop`, Go 1.27, and it
links only the standard library (`crypto/mldsa`, `crypto/ed25519`,
`crypto/x509`). The repository root is not a Go module, so the tool is
run with `go run -C` on that directory. The documented commands set
`GOTOOLCHAIN` to `local` and `GOPROXY` to `off`. They do not set
`GOSUMDB`. The differential test sets `GOSUMDB` to `off` in its Go
build environment. Those runs do not download a module. `npm run test:pq`
builds and runs this runner from that differential test when Go is
installed. Without Go, that test is skipped; with a Go older than the
1.27 that `tools/pq-interop/go.mod` names, the build fails and the test
fails rather than skipping.

`verify` parses both COSE envelopes and rebuilds each `Sig_structure`
from the protected header and the payload. It does not trust
`sigStructureHex`. `go-vector.json` carries that field as `00` on
purpose. The Go signatures on the positive vectors are FIPS 204
deterministic signatures under the empty context. The wrong-context
negative vector is signed with the non-empty context
`cedulon-pq-v1-context`. The Node vector is `node-hybrid-receipt.json`, with
`node-pins.json`. The Node ML-DSA-87 signature is hedged, and a re-run
does not reproduce it. Verifiers MUST accept a valid pure ML-DSA-87
signature from either FIPS 204 signing variant when the context string
is empty. The TypeScript `crypto.verify` call and the Go `mldsa.Verify`
call do not take a signing-variant parameter. The TypeScript signer
produces the hedged variant: `pemPqSigner` calls `crypto.sign` with no
deterministic option, and a second signature over the same bytes is
expected to differ from the first. The Go vector generator produces the
deterministic variant: `signMLDSA` calls `SignDeterministic`, with an
empty context on the positive vectors.

## The v2 vectors {#v2}

`interop/pq/v1` stays as {{v1}} states. `interop/pq/v2` holds the
vectors for the records of {{records}} and {{holder}}, for the erasure
and disclosure records and the sealed disclosure of {{CEDULON-CORE}},
for dispute chains, and for the SLH-DSA checkpoint signature of
{{slh}}. `interop/pq/v2` holds 184 files in all:
`PROVENANCE.md`, `SHA256SUMS`, and the files of the directories below.
`SHA256SUMS` lists the other 183 files, by relative path with `/`
separators, sorted, with LF line ends.

Every key is derived from SHA-256 of a published label. No private key
is stored. Each of eleven signers (`issuer`, `payee`, `arbiter`,
`recipient`, `rail`, `effect`, `manifest`, `decider`, `witness`,
`holder`, and `other`) has an Ed25519 seed label
`cedulon-pq-v2 <signer> ed25519 seed` and an ML-DSA-87 seed label
`cedulon-pq-v2 <signer> ml-dsa-87 seed`. Distinct pairs make a vector
fail when a verifier accepts one signer's pair for another's record.
The sealed vectors also use `cedulon-pq-v2 kem recipient seed`, the
recipient's ML-KEM-1024-P384 private seed, published so that a verifier
can open them, and `cedulon-pq-v2 kem ephemeral seed`. The key pins are
`pins/<signer>.json`, each a JSON object with exactly the strings
`ed25519SpkiPem` and `mlDsa87SpkiPem`, the format of the `v1` pin files.
The three SLH-DSA keys of `checkpoint-slh/` are derived from labels as
well, and their pins hold `slhDsaSpkiPem` and `akpCoseKeyHex`
({{slh-vectors}}).

Each vector file is one JSON object with four members: `record`, the
directory; `verify`, the reference function that decides the case;
`input`, with `evidence` (the presented objects) and `caller` (what the
caller of that function supplies: pin references, held receipt hashes,
`aud`, the KEM seed label); and `expected`, in one of three forms:

* a single record: `{ verdict, code?, detail? }`, where `verdict` is
  `accepted` or `refused`. `detail` is stated only when the reference
  function returns one;
* a dispute chain: the report, with `ok`, `guarantee`, `refused` when
  the report has a refusal, and the finding and warning codes;
* a sealed case: `{ verdict: "opened", receipts, plaintexts }` or
  `{ verdict: "refused", code }`.

A policy reference in `caller` is `{ issuerId, pins }`, with `pins` a
list of signer names. A verifier builds `{ mode: "hybrid", issuerId,
receiptPairs, checkpointPairs }` from it, with both roles holding the
named pins in the listed order, each renamed to `ed25519Spki` and
`mlDsa87Spki`. In `checkpoint-slh` files the policy reference may also
hold `slhPins` and `slhRequired` ({{slh-vectors}}). In `dispute` and `dispute-opening` files, `roots` holds
policy references. In `disclosure-record` and `sealed` files, `roots`
holds lists of signer names, read as their Ed25519 PEM text. A seed reference is a label, read as SHA-256 of
its UTF-8 octets. Every other member is passed as parsed. The
TypeScript reference writes each `expected`; a test fails when a
committed `expected` differs from the reference result.

The Go runner checks every file through the subcommand of its record.
`verify -record <record> -receipt <file> -pins <dir>` writes
`{"verdict":"accepted"}` or the verdict with the code.
`dispute -case <file> -pins <dir>` writes the report.
`sealed -case <file> -pins <dir>`
gives the verdict, the code, and the plaintexts; the `receipts` list is
compared in TypeScript only. On four `checkpoint-slh` files, whose
result depends on the SLH-DSA signature, the runner exits with status
3, and `tools/pq-interop-slh` decides them ({{slh-vectors}}). Each count below was measured on the
files committed with this revision.

| Directory | Reference function | Go subcommand | Files |
|---|---|---|---|
| `blinded-holder/` | `verifyHybridHolderPresentation` | `verify -record blinded-holder` | 16 |
| `checkpoint-slh/` | `verifyHybridCheckpoint` | `verify -record checkpoint-slh` | 14 |
| `countersign/` | `verifyHybridCounterSignature` | `verify -record countersign` | 11 |
| `decision-record/` | `verifyHybridDecisionRecord` | `verify -record decision-record` | 11 |
| `disclosure-record/` | `verifyDisclosureRecord` | `verify -record disclosure-record` | 14 |
| `dispute/` | `verifyDisputeHybrid` | `dispute` | 8 |
| `dispute-opening/` | `verifyHybridDisputeOpening` | `verify -record dispute-opening` | 13 |
| `effect-extract/` | `verifyHybridEffectExtract` | `verify -record effect-extract` | 11 |
| `erasure-record/` | `verifyErasureRecord` | `verify -record erasure-record` | 12 |
| `inclusion/` | `verifyHybridInclusionEnvelope` | `verify -record inclusion` | 11 |
| `manifest/` | `verifyHybridManifest` | `verify -record manifest` | 11 |
| `pins/` | none: the key pins | none | 14 |
| `rail-extract/` | `verifyHybridRailExtract` | `verify -record rail-extract` | 13 |
| `recipient-retention/` | `verifyHybridRecipientRetention` | `verify -record recipient-retention` | 11 |
| `sealed/` | `openSealedDisclosure` | `sealed` | 12 |

Each single-record directory other than `checkpoint-slh/` holds
`positive.json`, `node-positive.json`
(the positive record signed again by the TypeScript reference, with a
hedged ML-DSA-87 signature), and the cases `neg-pq-absent.json`,
`neg-pq-empty.json`, `neg-legacy.json`, `neg-pq-signature.json`,
`neg-content-type.json`, `neg-pair-digest.json`,
`neg-unpinned-pair.json` (signed by the `other` pair),
`neg-mixed-pair.json` (the Ed25519 half of one pair and the ML-DSA-87
half of another, both pinned), and `neg-claims.json` (presented claims
with a member the signed payload lacks), plus the record's own cases.
Each file's `expected` member defines its result. A `neg-` filename
does not necessarily imply refusal. Each record section of {{records}}
and {{holder}} states its files' results, and {{slh-vectors}} states
the files of `checkpoint-slh/` and their results.

`dispute/` holds eight chains. In each, the issuer opens the dispute
with a hybrid opening that names the payee and the recipient and signs
the hybrid disclosure record; the recipient signs a hybrid retention
statement bound to the record's classic octets. The caller pins the
issuer and the payee as roots, the issuer as the record's policy, and
the recipient as `recipientPolicy`. Each refused file changes one link.

| File | The chain it checks | Report |
|---|---|---|
| `positive.json` | opening, disclosure record, retention statement, held receipt hashes | `ok`, unconditional |
| `no-retention.json` | the same without the retention statement | `ok`, conditional, warning `recipient-retention-unstated` |
| `neg-opening-hash.json` | the record names the `openingHash` of another opening | refused, `opening-unverified` |
| `neg-recipient.json` | the record discloses to a signer that is neither a party, the opener, nor an arbiter | refused, `recipient-not-party` |
| `neg-opening-stripped.json` | the opening without its ML-DSA-87 half; `openingHash` still matches its classic octets | refused, `pq-signature-missing` |
| `neg-retention-hash.json` | the statement is bound to another record | refused, `retention-record-hash` |
| `neg-retention-signer.json` | the statement names the recipient and is signed by the `other` pair, which `recipientPolicy` does not pin | refused, `retention-signature` |
| `claims-exceed.json` | the statement retains a claim that no check of the opening reads | not `ok`, unconditional, finding `recipient-claims-exceed-check` |

# Security Considerations

Both halves are required for a receipt, a checkpoint, and an anchor
checkpoint. An attached classic witness checkpoint body stays when the
SHA-256 of its COSE octets equals the SHA-256 of a checkpoint whose PQ
half verified in the same audit, and the classic audit then checks
that body.
The evidence verifier accepts an object only when the Ed25519
signature and the ML-DSA-87 signature both verify
under one configured pair. The audit passes a receipt, a checkpoint
in the checkpoint list, an attached hybrid checkpoint, or the anchor
checkpoint to the classic audit only when its PQ half verifies. The
classic audit then judges those nested objects under the policy's
Ed25519 keys. The attached classic witness body is the exception
above. A key carried on the object is not that pair.

`receiptHash`, `checkpointHash`, chain links, countersignatures over
the classic COSE bytes (claim -70401), witness commitments, and SCITT
commitments name the classic bytes. They do not name `pqCoseHex`.

Under this profile, a broken Ed25519 key does not let an attacker
obtain acceptance of classic bytes the attacker newly chooses. The
ML-DSA-87 signature still has to verify, and `cedulon-pair` still has
to be SHA-384 of those classic bytes, signature included, under the
pinned ML-DSA-87 key. Changing those classic bytes changes the SHA-384
`cedulon-pair` digest and the SHA-256 identities computed from those
bytes, under the second-preimage resistance of SHA-384 and SHA-256.
This profile
does not change the nested object. A verifier that does not implement
the profile, and that reads only the nested object, relies on Ed25519
alone. {{properties}} describes the removal of the PQ half in the
terms of {{RFC9955}}.

A broken ML-DSA-87 key lets an attacker produce a PQ half that
verifies for classic bytes of the attacker's choice. Acceptance still
requires the Ed25519 signature on those bytes under a pinned Ed25519
key. The attacker can therefore replace the PQ half of a classic
object that already verifies, and the identities above do not change,
because they do not include the PQ half. Breaking only ML-DSA-87 does
not produce a new claim map or a new classic signature.


## Hybrid records {#sec-records}

A forger who can make any Ed25519 signature and no ML-DSA-87 signature
cannot make a record of {{records}} that its verifier accepts: both
halves must verify under one pinned pair, and `cedulon-pair` binds the
PQ half to the classic octets. A verifier that holds no pair for a
record type, or an audit without the matching member of `records`,
relies on Ed25519 for that record. `strict` refuses a presented record
type without its pair, so the claim that every record is hybrid rests
on `strict`.

The dispute opening's `opener` and the retention statement's
`thumbprint` are Ed25519 thumbprints. The verifier compares each with
the Ed25519 key of the pinned pair whose two halves verified, so the
thumbprint alone, under another ML-DSA-87 key, is not accepted.

An extract's PQ half binds the classic signature and the carried key
through the anchored octets. The extract time anchor proves that those
classic octets existed by the block time. The PQ half needs no anchor
of its own: a forger without the signer's ML-DSA-87 key cannot make
one, early or late.

## Hybrid holder key {#sec-holder}

The holder's identity stays the Ed25519 key's: `sub` and a dispute
party are derived from that key, and claim -71101 adds a second proof
of possession, not a second identity. Both issuer halves cover the
issued octets, so the issuer's hybrid signature binds both holder keys.
A forger of Ed25519 cannot replace the ML-DSA-87 holder key without the
issuer's ML-DSA-87 key. The claim is never redactable: a disclosure for
it is refused, so a presentation cannot hide or replace the key the
verifier must use.

A forger of the holder's Ed25519 key can make a KBT for a verifier from
a credential it has seen. It cannot make the holder PQ half, whose
`cedulon-pair` digest covers the KBT octets. A verifier of
{{CEDULON-CORE}} ignores the claim and keeps an Ed25519 holder
assurance. The refusal of a credential that carries both labels
({{holder-label}}) keeps one credential from naming two ML-DSA-87 keys
to verifiers that read different labels.

## SLH-DSA checkpoint signature {#sec-slh}

The SLH-DSA signature of {{slh}} helps only a verifier whose own policy
configures it. A verifier without `checkpointSlh` does not read the
object, and the acceptance of a checkpoint rests on the pair. A
verifier whose `checkpointSlh` does not require the signature reports
a failing object and keeps the checkpoint, so its acceptance still
rests on the pair. Only `required: true` makes acceptance depend on
SLH-DSA: an attacker who can forge Ed25519 and ML-DSA-87 signatures
under the pinned keys then still needs an SLH-DSA signature, under a
pinned SLH-DSA key, over the same payload and bound to the same
classic bytes. Under such a policy, a checkpoint presented without its
object is `slh-absent`, as one presented without its PQ half is
`pq-signature-missing`. The policy and the key come from the
verifier's configuration. The object carries no key and no policy.

The binding by SHA-384 of the exact classic COSE bytes is deliberate.
The same classic checkpoint may be presented with different valid
ML-DSA-87 signatures. The binding gives no uniqueness of time or of
presentation. A time for the SLH-DSA signature, like a time for the
other two, requires external evidence ({{scope}}).

-65537 and -65538 are private-use values, which IANA does not assign,
so neither can come to mean a registered algorithm. Another deployment
may use the same values for other algorithms. The verifier therefore
also requires the checkpoint content type (S5) and a pinned key of the
parameter set the value names (S7), and the `alg` in
`cedulon-slh-pair` must equal label 1.

The signature is pure SLH-DSA with the empty context string. A
signature made under another context, or a HashSLH-DSA signature, does
not verify.

An SLH-DSA signature is 29792 octets, so each `slhCoseHex` is more than
59584 characters. The audit bounds each list of objects before any
element is read, charges each `slhCoseHex` to the hex budget, verifies
each object once per audit, and does not verify objects that are
refused as `slh-duplicate`.

## Issuer identifier {#sec-issuer-id}

`issuerId` is local policy metadata. A lone surrogate is refused so
that every reader of one configuration sees the same text: a reader
that replaced it with U+FFFD would accept an identifier other than the
one a reader that kept the code unit sees.

# IANA Considerations {#iana}

IANA is requested to register the following claim in the "CBOR Web
Token (CWT) Claims" registry that Section 9.1 of {{RFC8392}}
establishes. The requested Claim Key is from a range that registry
assigns, not a private-use value: an integer from 256 to 65535 or from
-65536 to -257, the ranges assigned under the Specification Required
policy.

* Claim Name: pq-cnf
* Claim Description: ML-DSA-87 confirmation key of the holder, beside cnf
* JWT Claim Name: N/A
* Claim Key: TBD
* Claim Value Type(s): map
* Change Controller: Emek Can Dogru
* Specification Document(s): {{holder}} of this document

Until the assignment, credentials carry the private-use claim key
-71101 (Section 9.1.1 of {{RFC8392}}). This document does not ask IANA
to register -71101. {{holder-label}} states the migration from -71101
to the assigned label.

This document uses the COSE algorithm identifier -50, ML-DSA-87, registered by
{{RFC9964}}.

This document requests no COSE algorithm registration. The
SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s registrations are requested
in {{I-D.dogru-cose-slh-dsa-256s}}. Until then, {{slh}} uses -65537 and
-65538, values of the private-use range of the COSE Algorithms
registry (Section 10.2 of {{RFC9053}}), which IANA does not assign. {{slh-migration}} states the
rule for assigned values.

The header labels `cedulon-pair` and `cedulon-slh-pair` are text
labels. This document does not register them in the COSE Header
Parameters registry. The content
types `application/cedulon-rail-extract+json` and
`application/cedulon-effect-extract+json` of {{records}} are COSE
content type values; this document does not register them.

# Implementation Status

This section is to be removed before publishing as an RFC
({{RFC7942}}).

This section records the known implementation of this profile.

Implementation:
: One implementation, by one implementer, in the companion repository
  at <https://github.com/dogrucanemek-alt/cedulon>.

Coverage:
: The wrapper, both signatures, the policy, the file admission, the
  probes, the hybrid audit, every record of {{records}}, and the hybrid
  holder key of {{holder}} are implemented there. On this tree, with Go
  go1.27.5 installed, `CEDULON_REQUIRE_PQ=1`, and
  `CEDULON_REQUIRE_SLH=1`, `npm run test:pq` measured 2328 tests: 2328
  passed, 0 failed, and 0 skipped. `interop/pq/v2` holds 184 files ({{v2}}), and the
  differential test checks each vector file in TypeScript and through
  the Go runner. The differential test in that command
  builds and runs the Go runner when Go 1.27 or later is installed, is
  skipped when Go is not installed, and fails with an older Go. On a runtime that cannot verify ML-DSA-87, some
  tests return without the positive verification. The Go runner is
  `tools/pq-interop`. It parses the wire format and verifies both
  signatures against one supplied key pair, and it does not apply a
  multi-role policy, rotation, an anchor, or a witness audit. For
  `interop/pq/v2` it checks each record, dispute chain, and sealed case
  against the pins the file names. For `checkpoint-slh` it checks every
  step but the SLH-DSA signature, and the separate module
  `tools/pq-interop-slh` checks that signature with
  `github.com/cloudflare/circl` v1.6.5 ({{slh-vectors}}). No
  independent implementation is known.

SLH-DSA checkpoint signature:
: {{slh}} is implemented in the integration tree of the companion
  repository, after Cedulon 0.24.0. It is not in a published Cedulon
  release: 0.24.0, the latest published release, refuses a policy
  configuration with `checkpointSlh` as `config-shape`.

Holder claim label:
: The implementation reads claim -71101 only. No label has been
  assigned, so it does not read an assigned label and does not apply
  the refusal of a credential that carries both labels
  ({{holder-label}}).

--- back

# Changes from -01
{:numbered="false"}

* The title and the abstract name the audit records.
* {{records}} is new. It specifies the hybrid form of the dispute
  opening, the recipient retention statement, the trade manifest, the
  decision record, the rail and effect extracts, the payee
  countersignature, and the witness inclusion envelope, with
  `verifyDisputeHybrid` and `auditHybrid`.
* {{holder}} is new: claim -71101 beside an unchanged `cnf`, the holder
  PQ half, and its own verification path with the KBT label rule.
* `issuerId` MUST be well-formed UTF-16. A lone surrogate is
  `hybrid-policy-invalid` with detail `issuer-id`.
* {{v2}} describes `interop/pq/v2`. `interop/pq/v1` is unchanged.
* IANA is asked for a CWT claim label for `pq-cnf`, with a migration
  rule from -71101 ({{holder-label}}).
* {{CEDULON-CORE}} is draft-dogru-cedulon-core-09. {{CEDULON-DP}},
  {{RFC8392}}, {{RFC8747}}, {{RFC8785}}, and {{I-D.ietf-spice-sd-cwt}}
  are added.
* Security Considerations has sections on the hybrid records, the
  hybrid holder key, and the issuer identifier.
* The rail and effect extracts use the content types
  `application/cedulon-rail-extract+json` and
  `application/cedulon-effect-extract+json`; this document does not
  register them.
* {{slh}} is new. It specifies the optional SLH-DSA checkpoint
  signature: the `CheckpointSlhSignature` object, the protected label
  `cedulon-slh-pair` with SHA-384 of the exact classic COSE bytes, the
  private-use algorithms -65537 and -65538, the refusals S1 to S9,
  `checkpointSlh` in the hybrid policy, the third argument of
  `verifyHybridCheckpoint`, the audit's handling, the migration rule,
  and the `interop/pq/v2/checkpoint-slh` vectors with their Go checks.
  It is in the integration tree, not in a published Cedulon release.
  {{FIPS205}} and {{I-D.dogru-cose-slh-dsa-256s}} are added.
* {{v2}} names the Go subcommand of `checkpoint-slh/`.
* The implementation-status counts are measured on this tree.

# Changes from -00
{:numbered="false"}

* The introduction states why the profile exists and cites NIST IR 8547.
* {{design}} is new. It states why the profile uses two COSE_Sign1
  objects and not a composite signature, the hybrid signature
  properties in the terms of RFC 9955, the parameter set, scope and key
  changes, and related work.
* SCITT is cited at its first use.
* Informative references added.
* Two different DERs that share a key identifier in one algorithm are
  refused across the two roles as well as within one role. The detail
  remains `kid-ambiguous`.
* An empty `crit` array is refused on either half. Section 3.1 of
  {{RFC9052}} requires at least one element. `neg-crit-empty.json` is
  added, so `SHA256SUMS` covers the other 30 files in `interop/pq/v1`.
* In revision -01, the implementation-status count was the
  `npm run test:pq` measurement on that tree: 86 cases, none failing
  and none skipped.
* {{CEDULON-CORE}} is draft-dogru-cedulon-core-08.
* The introduction names payment attempts and their reconciliation.
* After the composite reasons, {{design}} states why the profile uses
  a second COSE_Sign1 and not an {{RFC9338}} countersignature.
  {{RFC9338}} is an informative reference.
* Security Considerations states the classic witness-body exception.
* `cedulon-pair` is required by this application and excluded from
  `crit`. A hybrid verifier checks that label and its binding to the
  exact classic COSE bytes even when both COSE signatures verify.
* Category 5 applies to the ML-DSA-87 component only. Ed25519 has a
  nominal strength of 128 bits in {{RFC8032}}.
* Verifiers accept either FIPS 204 signing variant of pure ML-DSA-87
  under the empty context. The TypeScript signer produces the hedged
  variant, and the Go vector generator produces the deterministic
  variant.
* The Go runner's scope is the wire format and both signatures against
  one supplied key pair.
* A PQ half on archived classic evidence does not establish when a
  signature existed or which pins applied then.
* `unconditional` is the classic audit's completeness guarantee when
  the hybrid layer produces no finding.
* `issuerId` is local policy metadata. Key selection is the role and
  the two `kid` values.
