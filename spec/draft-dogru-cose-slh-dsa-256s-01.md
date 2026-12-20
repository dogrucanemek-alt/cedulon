---
title: "SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s for COSE"
abbrev: COSE SLH-DSA 256s
docname: draft-dogru-cose-slh-dsa-256s-01
date: 2026-12-21
category: std
submissiontype: IETF
ipr: trust200902
area: sec
workgroup:
keyword:
  - COSE
  - SLH-DSA
  - post-quantum
  - hash-based signatures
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
  RFC9052:
  RFC9053:
  RFC9964:
  FIPS205:
    title: "Stateless Hash-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: "205"
    target: https://doi.org/10.6028/NIST.FIPS.205
  I-D.ietf-cose-sphincs-plus:
    title: "SLH-DSA for JOSE and COSE"
    author:
      - ins: M. Prorock
        name: Michael Prorock
      - ins: O. Steele
        name: Orie Steele
      - ins: H. Tschofenig
        name: Hannes Tschofenig
    date: 2026-12-20
    seriesinfo:
      Internet-Draft: draft-ietf-cose-sphincs-plus-13
    target: https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/13/
informative:
  RFC9909:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    author:
      - org: National Institute of Standards and Technology
    date: 2024-08-13
    seriesinfo:
      FIPS: "204"
    target: https://doi.org/10.6028/NIST.FIPS.204
  IANA.cose:
    title: "CBOR Object Signing and Encryption (COSE)"
    author:
      - org: IANA
    target: https://www.iana.org/assignments/cose
  I-D.dogru-cedulon-pq-hybrid:
    title: "Hybrid Ed25519 and ML-DSA-87 Signatures for Cedulon Receipts and Checkpoints"
    author:
      - ins: E. C. Dogru
        name: Emek Can Dogru
    date: 2026-12-06
    seriesinfo:
      Internet-Draft: draft-dogru-cedulon-pq-hybrid-01
    target: https://datatracker.ietf.org/doc/draft-dogru-cedulon-pq-hybrid/01/
---

--- abstract

This document registers two further parameter sets of the Stateless
Hash-Based Digital Signature Algorithm (SLH-DSA) for CBOR Object
Signing and Encryption (COSE): SLH-DSA-SHA2-256s and
SLH-DSA-SHAKE-256s, the two "small" parameter sets of US NIST security
category 5 in FIPS 205. It follows the conventions that the COSE
registration of SLH-DSA defines for its parameter sets: the Algorithm
Key Pair (AKP) key type, pure SLH-DSA, and the empty context string.
The two algorithms are meant for signatures that are produced rarely
and verified for a long time, such as periodic transparency-log
checkpoints, where signing time matters little and signature size and
verification time matter.

--- middle

# Introduction {#intro}

{{I-D.ietf-cose-sphincs-plus}} registers SLH-DSA {{FIPS205}} for JOSE
and COSE with two parameter sets of US NIST security category 1,
SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s. Section 3 of
{{I-D.ietf-cose-sphincs-plus}} states that future documents may
register additional SLH-DSA parameter sets, including higher security
categories, as deployment experience identifies the need.

This document registers SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s, the
"small" parameter sets of security category 5, for COSE {{RFC9052}}.
It follows the COSE key representation and signing conventions of
{{I-D.ietf-cose-sphincs-plus}}: the key type, the key parameters, pure
SLH-DSA, and the empty context string. It requests two additional COSE
algorithm registrations and does not modify that specification. It
registers no JOSE algorithm,
no "fast" parameter set, no category 3 parameter set, and no algorithm
for HashSLH-DSA.

The need these two algorithms address is a signature that is produced
rarely and kept for a long time. A transparency log that signs a
checkpoint at intervals is one example: the log signs each checkpoint
once, and many verifiers check it, possibly years later. In that
setting the slow signing of the "small" parameter sets
({{measurements}}) is paid rarely, while signature size and
verification time are paid by every copy and every verifier. Section
6.2 of {{I-D.ietf-cose-sphincs-plus}} notes that the "small" parameter
sets verify faster than the corresponding "fast" ones. Category 5 is
the category of ML-DSA-87 {{FIPS204}}, which such a log may already use
({{use-case}}).

# Conventions

{::boilerplate bcp14-tagged}

The terms PK.seed, PK.root, SK.seed, SK.prf, n, and context string are
used as in {{FIPS205}}. The SLH-DSA terms that
{{I-D.ietf-cose-sphincs-plus}} uses are used here in the same sense.

# The Algorithms {#algorithms}

## Parameter Sets {#parameter-sets}

| Name | COSE alg | FIPS 205 parameter set | n (bytes) | Public key (bytes) | Private key (bytes) | Signature (bytes) |
|---|---|---|---|---|---|---|
| SLH-DSA-SHA2-256s | TBD1 | SLH-DSA-SHA2-256s | 32 | 64 | 128 | 29792 |
| SLH-DSA-SHAKE-256s | TBD2 | SLH-DSA-SHAKE-256s | 32 | 64 | 128 | 29792 |
{: title="The SLH-DSA Algorithms Registered by This Document"}

The values of n, the public key size, and the signature size are those
of Table 2 of {{FIPS205}}. The private key holds four components of n
bytes each, as Section 4 of {{I-D.ietf-cose-sphincs-plus}} describes.
The keys and signatures measured in {{measurements}} have these sizes.

Each algorithm identifies pure SLH-DSA, as specified by slh_sign and
slh_verify in {{FIPS205}}, instantiated with the parameter set of the
same name from Table 2 of {{FIPS205}}, as Section 3 of
{{I-D.ietf-cose-sphincs-plus}} specifies for its algorithms. The
algorithms registered in this document MUST NOT be used with
hash_slh_sign or hash_slh_verify. As Section 7.1 of
{{I-D.ietf-cose-sphincs-plus}} states for its algorithms, a key
identified by an algorithm of this document MUST NOT be used to
generate or verify a HashSLH-DSA signature, and a key identified for
use with HashSLH-DSA, for example by one of the HashSLH-DSA object
identifiers of {{RFC9909}}, MUST NOT be used with the algorithms of
this document.

## Keys {#keys}

These algorithms use the AKP key type (kty 7) of {{RFC9964}}, with the
key parameters pub (-1) and priv (-2), exactly as Section 4 of
{{I-D.ietf-cose-sphincs-plus}} defines them for its algorithms. The
alg parameter of an AKP key identifies the algorithm. The pub parameter
MUST contain the SLH-DSA public key PK.seed || PK.root. The priv
parameter, when present, MUST contain the SLH-DSA private key SK.seed
|| SK.prf || PK.seed || PK.root, and it MUST NOT be present in public
keys. For the algorithms registered in this document, n is 32 bytes,
so pub MUST be 64 bytes and priv, when present, MUST be 128 bytes.

Thumbprints are computed as {{RFC9964}} describes. The key validation
of Section 7.3 of {{I-D.ietf-cose-sphincs-plus}} applies, with the alg
parameter identifying one of the algorithms registered in this
document and the lengths of this section. When the priv parameter is
present, its last 64 bytes, which contain PK.seed || PK.root, MUST be
identical to the value of the pub parameter. A key that fails any of
these checks MUST be rejected. Keys of SLH-DSA-SHA2-256s and of
SLH-DSA-SHAKE-256s have the same lengths; the alg parameter of the key
identifies which of the two algorithms is used.

## Signing and Verification {#signing}

Signatures are produced and verified as Section 5 of
{{I-D.ietf-cose-sphincs-plus}} specifies. The ctx parameter MUST be the
empty string, that is, the zero-length byte string; a single zero byte
is a context string of length one, not the empty string. Pure SLH-DSA
therefore prefixes the content to be signed with two zero bytes.

The signature is the byte string that the signature generation of
{{FIPS205}} produces, 29792 bytes for both algorithms. It is carried in
a COSE_Sign1 or COSE_Signature structure without further encoding
(Section 4 of {{RFC9052}}). Both the deterministic and the randomized
(hedged) signing variants of {{FIPS205}} produce signatures that verify
with the same public key. As Section 7.5 of
{{I-D.ietf-cose-sphincs-plus}} specifies, the hedged variant SHOULD be
used, and a key pair SHOULD be used with only one of the two variants.
The deterministic variant is useful when signatures have to be
reproducible, as for the test vectors of {{vectors}}.

# Use Case: A Third Checkpoint Signature (Informative) {#use-case}

The hybrid checkpoint profile specified in
{{I-D.dogru-cedulon-pq-hybrid}} provides an example of this use case.
It keeps the Ed25519 COSE_Sign1 of each Cedulon epoch
checkpoint and adds a second COSE_Sign1, signed with ML-DSA-87
{{RFC9964}}, over the same payload. Under its hybrid policy, a verifier
accepts the checkpoint only when both signatures verify under pinned
keys.

A future extension could carry a third COSE_Sign1 alongside the
existing hybrid checkpoint, over the same payload, signed with
SLH-DSA-SHA2-256s or SLH-DSA-SHAKE-256s. Such an extension would need
to specify its representation, binding, and verification policy. The
security of SLH-DSA rests on its hash functions alone (Section 6.5 of
{{I-D.ietf-cose-sphincs-plus}}), not on the lattice problems behind
ML-DSA. If the assumption behind ML-DSA weakens, the checkpoint stays
verifiable through the hash-based signature, for a verifier whose
policy requires it ({{security}}).

No Cedulon release currently implements this third signature, and
{{I-D.dogru-cedulon-pq-hybrid}} does not define it. How a third
signature is bound to the other two is out of scope for this document.

# Measured Sizes and Times (Informative) {#measurements}

The figures in this section come from one machine: an Intel Xeon
Platinum 8488C with 16 logical CPUs, Linux kernel 6.18.65, x86_64. The
implementation is the crypto module of Node.js v24.22.3, which uses its
bundled OpenSSL 3.5.9. Each SLH-DSA key pair was generated for the run
and used only for hedged signing, with the empty context string; the
keys of {{vectors}} were not used.

The measurement of the -00 revision of this document signed with the
keys of {{vectors}} in the hedged variant, so those keys were used with
both signing variants, which Section 7.5 of
{{I-D.ietf-cose-sphincs-plus}} advises against. The figures below
replace those of -00. They were measured with the same hardware and
software configuration as those of -00, on 20 December 2026 (UTC).

For each algorithm, a program signed the COSE Sig_structure of a
COSE_Sign1 11 times and verified the first of those signatures 101
times, one operation at a time and without a warm-up run. The table
gives the median wall-clock time of one operation. The protected
header holds only the alg value, the unprotected header is empty, and
the payload is the 4-byte payload of {{vectors}}. The SLH-DSA objects
carry the private-use alg values of {{vectors}}, which take 5 bytes
each in the protected header. Ed25519 (alg -19) and ML-DSA-87 (alg
-50) were measured in the same run, with keys generated for the run,
for comparison. The COSE_Sign1 size includes CBOR tag 18. The timings
cover the cryptographic operations on a pre-encoded Sig_structure;
CBOR encoding and key generation are excluded.

| Algorithm | Sign, median (ms) | Verify, median (ms) | Public key (bytes) | Signature (bytes) | COSE_Sign1 (bytes) |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-256s | 511.435 | 0.665 | 64 | 29792 | 29811 |
| SLH-DSA-SHAKE-256s | 1050.753 | 1.435 | 64 | 29792 | 29811 |
| ML-DSA-87 | 0.827 | 0.213 | 2592 | 4627 | 4643 |
| Ed25519 | 0.031 | 0.088 | 32 | 64 | 78 |
{: title="One Measurement of COSE_Sign1 Signing and Verification"}

Every timed verification returned true, and every one of the 11
signatures of each algorithm verified. The times depend on the
platform, the implementation, and hardware support for the hash
functions (Section 6.2 of {{I-D.ietf-cose-sphincs-plus}}). They are
one measurement on one machine, not a benchmark. Times on other
platforms and for other implementations were not measured.

# Test Vectors {#vectors}

This section gives one COSE_Sign1 per algorithm. The algorithm values
TBD1 and TBD2 are not assigned yet. The vectors therefore use -65537
for SLH-DSA-SHA2-256s and -65538 for SLH-DSA-SHAKE-256s, values from
the private-use range (less than -65536) of the "COSE Algorithms"
registry {{IANA.cose}}. A later revision will replace them with the
assigned values, which changes the protected header, the signature,
and the digests below.

Key generation input:
: The seed is the 96 bytes 00 01 02 ... 5f (hexadecimal, each byte one
  more than the previous one). Its first 32 bytes are SK.seed, the next
  32 bytes SK.prf, and the last 32 bytes PK.seed. The key pair of each
  algorithm is the output of the internal key generation function of
  {{FIPS205}}, slh_keygen_internal, on these three values. The same
  seed is used for both algorithms.

Payload:
: The 4 bytes `h'66616b65'` (the ASCII string "fake"), the payload of
  the examples in Appendix B of {{I-D.ietf-cose-sphincs-plus}}.

Signing:
: Pure SLH-DSA with the empty context string, deterministic variant of
  {{FIPS205}}, so that signing again with the same key and payload
  gives the same signature. The external additional authenticated
  data is empty. These keys are for testing only; in this
  revision they are used with the deterministic variant only.

## SLH-DSA-SHA2-256s {#vector-sha2}

~~~
{
  / kty AKP           / 1: 7,
  / alg (private use) / 3: -65537,
  / public key        / -1:
h'404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
  da7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2',
  / private key       / -2:
h'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
  404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
  da7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2'
}
~~~
{: title="SLH-DSA-SHA2-256s Example COSE Key"}

The protected header is `h'a1013a00010000'`, that is, `{1: -65537}`. The
COSE Sig_structure (ToBeSigned) is the 26 bytes:

~~~
846a5369676e61747572653147a1013a00010000404466616b65
~~~

The COSE_Sign1 is 29811 bytes long. Its first 19 bytes, before the
signature bytes, are:

~~~
d28447a1013a00010000a04466616b65597460
~~~

The SHA-256 digest of the 29811 bytes of the COSE_Sign1 is:

~~~
8ed282890e538e624868ec169c6b8aa72172a9cc14418672e456b1270289012a
~~~

The signature is given in full in {{full-sha2}}.

## SLH-DSA-SHAKE-256s {#vector-shake}

~~~
{
  / kty AKP           / 1: 7,
  / alg (private use) / 3: -65538,
  / public key        / -1:
h'404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
  27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f',
  / private key       / -2:
h'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
  202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
  404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
  27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f'
}
~~~
{: title="SLH-DSA-SHAKE-256s Example COSE Key"}

The protected header is `h'a1013a00010001'`, that is, `{1: -65538}`. The
COSE Sig_structure (ToBeSigned) is the 26 bytes:

~~~
846a5369676e61747572653147a1013a00010001404466616b65
~~~

The COSE_Sign1 is 29811 bytes long. Its first 19 bytes, before the
signature bytes, are:

~~~
d28447a1013a00010001a04466616b65597460
~~~

The SHA-256 digest of the 29811 bytes of the COSE_Sign1 is:

~~~
ae4f69abb068fdbcd22df34f9a12d0a9f017b550268a0cfb6565c973f71b741c
~~~

The signature is given in full in {{full-shake}}.

## How the Vectors Were Produced and Checked

The keys were generated from the seed, and the vectors signed, with the
openssl command-line tool of OpenSSL 3.5.8. Signing a second time gave
the same bytes for both algorithms. The crypto module of Node.js
v24.22.3 (OpenSSL 3.5.9) and the openssl command-line tool each
verified both signatures, and each rejected both signatures with the
last byte changed. Both use the OpenSSL code base. The SLH-DSA
implementation of Cloudflare CIRCL v1.6.5, a separate code base in Go,
also verified both signatures over the ToBeSigned bytes given above,
with the empty context string, and rejected each signature with its
last byte changed and with the last byte of the ToBeSigned bytes
changed. The vectors were therefore produced by one implementation and
verified by two.

# IANA Considerations {#iana}

IANA is requested to add the following entries to the "COSE
Algorithms" registry under the "CBOR Object Signing and Encryption
(COSE)" registry group {{IANA.cose}}. The templates follow Section 8.1
of {{I-D.ietf-cose-sphincs-plus}} and the procedures of {{RFC9053}}.
The "Recommended" value is the one that Section 8.1 of
{{I-D.ietf-cose-sphincs-plus}} requests for its parameter sets. The
requested "Recommended" values are subject to IETF consensus.

## SLH-DSA-SHA2-256s

* Name: SLH-DSA-SHA2-256s
* Value: TBD1
* Description: CBOR Object Signing Algorithm for SLH-DSA-SHA2-256s
* Capabilities: `[kty]`
* Change Controller: IETF
* Reference: RFC XXXX
* Recommended: Yes

## SLH-DSA-SHAKE-256s

* Name: SLH-DSA-SHAKE-256s
* Value: TBD2
* Description: CBOR Object Signing Algorithm for SLH-DSA-SHAKE-256s
* Capabilities: `[kty]`
* Change Controller: IETF
* Reference: RFC XXXX
* Recommended: Yes

This document requests no other IANA action.

# Security Considerations {#security}

The security considerations of {{FIPS205}}, {{RFC9053}}, and Section 7
of {{I-D.ietf-cose-sphincs-plus}} apply to the algorithms registered in
this document. That includes the requirements on pre-hashing, key
validation, side channels, deterministic and randomized signing, and
randomness.

Randomness at n = 32:
: Section 7.6 of {{I-D.ietf-cose-sphincs-plus}} states its randomness
  requirements for n = 16. For the algorithms of this document, key
  generation takes three fresh 32-byte values from an approved random
  bit generator with a security strength of at least 256 bits (Sections
  3.1 and 10.1 of {{FIPS205}}), and hedged signing takes 32 bytes of
  fresh randomness for each signature, generated by the module that
  signs (Section 10.2 of {{FIPS205}}).

Digest size at category 5:
: Section 7.1 of {{I-D.ietf-cose-sphincs-plus}} gives the digest
  requirement for its category 1 parameter sets. When an application
  signs a digest of the content, maintaining the security strength of
  the parameter sets of this document requires an approved hash function
  or XOF providing at least 256 bits of classical security strength
  against both collision and second-preimage attacks. This requires a
  digest of at least 64 bytes, as described in Section 10.2 of
  {{FIPS205}}.

SHA-2 at category 5:
: As Section 7.2 of {{I-D.ietf-cose-sphincs-plus}} describes, an attack
  on SPHINCS+ at category 5 that exploits the 256-bit chaining state of
  SHA-256 led {{FIPS205}} to use SHA-512 for the affected functions of
  its SHA-2 parameter sets at categories 3 and 5. The argument that
  Section 7.2 of {{I-D.ietf-cose-sphincs-plus}} gives for
  SLH-DSA-SHA2-128s relies on n being half the width of that chaining
  state. It does not carry over to SLH-DSA-SHA2-256s, where n is 256
  bits. This document relies on {{FIPS205}} for the security of
  SLH-DSA-SHA2-256s and adds no analysis of its own.
  SLH-DSA-SHAKE-256s does not use a Merkle-Damgaard construction.

Slow signing:
: The "small" parameter sets trade signing time for signature size. In
  {{measurements}}, one signature took a median of 511.435 ms with
  SLH-DSA-SHA2-256s and 1050.753 ms with SLH-DSA-SHAKE-256s, against
  0.827 ms with ML-DSA-87 on the same machine. A signer that signs on
  request can be made to spend that time for each request; Section 6.2
  of {{I-D.ietf-cose-sphincs-plus}} describes authentication and rate
  limiting. A signer that signs checkpoints on its own schedule does not
  sign on request.

Statelessness:
: SLH-DSA keeps no state between signatures. Unlike a stateful
  hash-based scheme, a private key can be backed up, restored, and held
  by several signing devices without the risk of reusing state (Section
  6.4 of {{I-D.ietf-cose-sphincs-plus}}). The bound of at most 2^64
  signatures per key pair that Section 6.4 of
  {{I-D.ietf-cose-sphincs-plus}} describes applies.

A third signature:
: An additional SLH-DSA signature on an object that already carries
  Ed25519 and ML-DSA-87 signatures, as in {{use-case}}, helps only a
  verifier that checks it under a policy that requires it. A verifier
  that accepts the object when the other two signatures verify, and
  treats the SLH-DSA signature as optional, gains nothing from it: an
  attacker who can forge the other two signatures can remove or replace
  the SLH-DSA signature. The policy that requires the SLH-DSA signature
  and the SLH-DSA public key it is checked against come from the
  verifier's configuration, not from the object presented.

--- back

# Full Test Vector Signatures

Each signature is given as hexadecimal in lines of 64 characters. The
line breaks are not part of the value. The COSE_Sign1 is the 19 bytes
given in {{vectors}} followed by the 29792 signature bytes.

## SLH-DSA-SHA2-256s Signature {#full-sha2}

~~~
39cf95a824f15b440f88e90f8927700663e4028ae1e03bbf1f48081cb6e0f441
a5b553e205f25209592a93f4ed8edeb8c06e94f25fe9171098d73b0a58d88eb0
bf460a0d9190e4519a390641b94ca284fccfdcb5ba3d74da8109d84068eb54fe
32ac12907bfcd0dd7d81b11ac33eceda6e50a237829ccfc60d10db940bfe274a
7b0dbea55439848d2e8e00b2b93c76c74a042d80668bf18fadf0c351ce8dd37d
c45cc605b2af9cdc352f945548b9b9fcb7dfed4b20ddad4c84e47d51aa5c0e05
1e939948a93e0d70d4f6c01956c89adfea476c9b92ed6b2d4f275e43203c484f
bdc220735a784ff6d2bbbc24ea2441b39adde7b240b0126f704533e70cbf1773
a99ba525d179dda98a9c7572c95ba749180d8c2e0cd66aa79a86ac901d56414f
8b4e5902b72b02dc4d8fad5ab914b64f77707b8a2fe5d8f479d94885f53b1c93
f233db92e116c539658974636c3a9b7906c81ed673c0d640a0b2f1563f8fbe5f
e164f46cb56bab3ad6e0224b4cee57715f64dca7c94eeb205fe513a1a0c7c509
35478b6d6622e5e05f6d960ea0d713252d087131aa288d49cb8f71893a7cc6a4
bbdf6be576b2b5013437767853bb5ededb954eddb89e22869c291bc2bd9a3cb7
57c0c72d0889d6f1c788d770ce1364b4a104cc3c78ec541c835a162a7b27c9fd
e6f93c7741f0abeb87e0bbae6b30f4a330c4218321c001546120bc8e89bca359
711fcf02b358249000ce5005980da931989e572b6c1e38aac9056d0d99de982f
fe542c271dcf3950e9afd8716dc71f60a198bbbec447b63b9ebb0354fc45b4f4
4dc8ee11b4c36e61889732393533c10d2b2abf8e85a093ecfaa8093356ae0321
5bb00a47cf0f9e65c5b20540a0b8b5bce526ba5e7bc0591f2aa9718702e49760
faa741bf881c222e92675a7029417abe9db96284552afe2535fe6d0d1d8bdd3b
cf0f99687965e3e2005169fc56ced88bda62c615981f262fc36fd0230aaf70cf
4bfd7ef7e237b114986608a88c3c87398893b82e13fac23ccd7d083d160b5d36
056adc066f98f19baf68ffa2876e7970ca95901985c3f780db8b945386a9de2d
f63152d94ae1405db8d8125bd702e643eefa8928b69d3445a73d45a57ddc4128
45ed4ec583be4d44870a04479e3668446e654a64a934d17d1f96fca13eedb1ca
9327b8571b67aaa84539117522b65d32082b66305042c7511fbf658c8fe0e170
afad7492be9ad4c5eb761f5fff51875500a276feb7651cf89a62173760e0b9c6
6b0aa1882191b5a18f5af1557d0bff6d1ab48c3905e756f336f22af1a67a5399
711be09808363330a815c787dedc0b73c21aaa21046618442c0f8aecb2b4215e
2f4eb999694cad5aaeb69f1fce376e19d5587325f540cd4503ba567d1e0b00a2
c51059e1fc837fe29ca7406392852589e262f065d9b837864e2c5c55a0cb9a78
01e7fa1facff59bb60a19debe92e782046ecad30a35a6285af6f0457c258bbca
1633f3593b91dd998ab9303a9e7b1c211159a0cf78c0d3dd83a1f44163c6beb7
3e63ff11b2994e4085c931252da95fe6d53751fd202007c7e3973b67ae9d1916
5d3c34d256bb9b9a8215da8dfc668a9e96361d128ab29da91971876ae34a473b
d2190ce30397dff02a12ee236043219441e8f464307479ffeefd23cc8c03da6d
dc5b2a173b288915ca3e4acede269d1fc3e6750819b70389a9c26348d8c50091
ee62ef12a8cfe92c0be3e04102efeeb6dea61dc1a97c7743a468ab2cbaba29b3
33497a791db912cf229e19ef59fa698204d0bbaf517ea7e34bd08e766ed43dc2
22c58a29139e54d3454450bbc4cbb8b5f297338753bd88b3afbac6b6b8f583f8
1432656ae8ccce8383fde6750e131edbbe53332e198114974ed5043a3dc577af
02897093f927af8cb7da1b58400a1f10ca5da2027a5d605307943f352e9331d4
ebc45f0e41b6cdf285f5b6848af567ff445ee14af4abb1674e87af77008f5256
e339e61643d196a28e4f57f23927ead74c6d41e78423df53e895f09e3c48d02d
fb7b12223f66f56c9049491d2125166c66b9a654d8f2a12ea8a93fa680b15450
3e3361cf326dd28e21187dbe04f4da5d6f2ae1de7b6bde4f441a97f9931a733e
064eed8af217c0467adabb09d346d90f678fc285ab7cf1d48777c49613e3eb8d
2ca39f96a55b53c05402cac235cebe207a5654b30a23151caa8445847a38ce07
e32b7b0ea503a7a4caa76f1134016be353753e605435a8001782f709c348cefc
b507f786dd5622ce3d949cc7cbfcf303b56e66e7d3c63ce61969142fc49bd435
5277e695d4a07da544fcd0d44a6ac7ed7fa1a332afdfb722a311f6818b4f9f17
ed8d1e8ab8d28ccd59a66ce36637f1804e02e41e567989e2033e6796555ccf04
eb06ad406d1824548f0857eac0d23ef3ce2ab336d7a595e95984a8ffa9a3b409
1a008e117d1d6e544be8a812eaac5638cabfc5f0ef150d0e4827475e36e1d5c1
5194c57f0bb6835e2c61d76ec178c5139b595610ef7c221938008554a254ff2c
b8df942462ef08b0e658f039435d8508ce00184930c372bbb492a2e824487e89
9c508975285f014bbc7aa2b2d7e480dc1af5581d9fd35d2a2d8f8f92492b301b
71c2880d50ad159454c33c9be48d8c833ca8cd96269cbcafb0b786260c7ee36d
a5762c19e38cef04b28267e56564d7d18fd5428f741d679f9fc2a2e2612226e7
d73affb2f81218a340944060fdee96caa2c450ac48146e390e554693adff7c90
d7592354f24071cb8c5c7e032cce7596cc1fe5acf75262ac06e102cd073c5748
9d3c02a9aaaa22ab59f186ed6ca2afdc99e931f37a073048dea93f2ae6dd8e51
b179695b583309c773ce97c7ab5a1f2ef2887e996479eed840fcd52436ad35aa
f550144ce4ec49386dfbb1b183d004d42207e7a425e67235d7cd23ea36fc17b1
ffec9f8e291fc16ca21f03085b8843d6a311c1e7e92836391f0a8e899015ec01
89d90f25a5c9db74f0c2f35a80e02fbc6b42617e54b9982debda8baa22afa830
46083a039db11646b192cfacdf8addcf2feb8ebcefa0cf16307e3ed5ad9ccffe
0893356ff70374b8a68985fb8f4108223ba2cb9a4b7e4f1d73f3479d0d79ab8f
9fd1242953ba76b3239f35cac6db57e1264a72f12bd6b9c5e8a0e62b3e4d89a9
b8f14f1376e2563e889af4727e4e88144a604181f7b6712a80d9796538814faa
540802f4fe21a4896b1ca378d5d4d201b3850d84c954632b1b179005bd891460
79a832b3e004de2fc7f3f70fe539dceba70e6911e5782500019c17fbf11952e4
8c0010de0a9a7cbebeb2917bfbd74ac92b44f895df399228840c74cf02675c8a
3719ccc028b245e4f1deecf7e0288b514776466f25f1b767f49c5e93131b718b
8be47984d589f72f52dbba6dae40a59dc190a157d87c52c824947fa05b21550b
a64e29f56bc2ebb47f50f249c57d34526aa84765e7030ff7b741e0ebe413344f
cd36f55ef8edd7d7680ab9587b9f93ce3ddc6d9bea31ebc758263630d70b6678
f28ec51800aeda2a9abed612135c4a34bccdce950207f3fc3720a1fb6932f1d7
3a5a38663d51676efee65d90efa60e5a8a0bab61b59120d1c2e9a83e0fc5c2e8
5effe725b72d3a6319c387d9fec38180d1831c4eaac2669c11afcbdfb0789059
d78ac15dd30579cce74d27b6cedf3de127a2053f44a069b17b32a916c589ceed
ecf57a50c5f89c6e9ad71729eed31d52fb7a30bcdbe83ffd1000295c77310d83
669877efef9e3ca64aa099755b0424f18b1c980d0124dcfffff0f8eafccc31fc
2d91b4bba20adf4981a5811db3f8197953d99f6e47488b21e045fd306a020108
1bb8c4d54cf27d83cc71440f6d90079fa51d9323bfc8e8ca2ca5872096c6f2fe
0ae9e036a22bc5ddb32ca7201f27f8f0f3d2fd726754f7b29286f4cce09d26cb
8f606f73782ceefed3f379996c372f083d526c2fd25dbfdf2bfefbc0ccc448d2
d3df5b0803902bad372d9c5e5f601c65ff5f11ffb6b89291438ef4d933c67922
f2a0d0b0f01c3aa682dcba747f1407fa51b652f4ef1efd5f938aab86fe05befd
2a59ffefc95af0ea642fb782a232566b0cf612f3e41c5caad2798056e916e340
252684883f1841f03a520860faea6f7b6a565e3e739eae2fdb88c8c5390564f5
af0c78eee7221a8b7848b76e3a5bd1ce8ef72b63cd8634d26b827d65fb119c6a
783795ffe8866c7b790be60663cb0233c82f34f4be844b9d38d5b9f9210cf8b7
03abb80a5f48e9ed000a7272f970b461d2889bdc9917097613afae930064ffc4
06c086e22683dc0003b217cc661d6e2c9b6138807ec8abbbc312ab75b6c3086f
31a018e182682f9a8f949694625f3b37402c6998af1a9829f55349b1d1444fd0
f0d805e4d8871fe510f6c1e6a737f55e16f65e99c4d09ebfc597382c9e99460f
edc82d22453d85e95a30c1452f8af1c22e340f8e50a279cf28eea1f1a08ceaaf
226cfd4b2f5e78c08504e1adf79350f9121b6d1f33a83e8f149fadc326320f27
3206e92d057995bc37d66c2b8107540eed046560ec5a26388a9e39e65dc86a2a
a94adf5434765a90b9a6d0382560e6394b1e871f4e299d48eacbdff64c39b511
cff07abf5b9817f1c4258a1f2003277967cc3e064e00512602d6ee24064dffe5
2fadb74f6844908237a2d7b213b707a8bf9bf1eee8d48f9bba776f204f8fb85b
91a20eb9dd0221eb2964f0bb2266ee067cbf89a58004ba3d7942468600feeaad
620664e813475d463ab3e0605a286b6a2e90104d106d4bb91cf97a21e6c47a02
e46f2b9838e562153600f7d1828ac6652675b2b0f2922e794e6dcdae18bdc13d
5f015c2a17a2d3f6b25b9a24f9db027887490c3914c9f6c51b4834cdd9e8fedb
0fc70696fbe08eb7d323d98ef89320a5825e38ceb07faf13637399e817ed8072
1a3628a1cf3e118cd3e4eaf07de7a12bab71fa97c0a0a2a366dceeb83dbc3a8e
5a5db17a63ecfbeaa28a04467a152aa9404fc506c97d95a35b05a9730ec014ae
365c18762a9cd24ac9e39a883d38fbbb0ca14674192ecb99f9c1d2b3c5d9bae7
6ac22bb8cf65b865c5da91db317e3de3945785f78d44fd9cd2242f8ab5610205
931d9add38e9301ce281cc4617de554be9b5c094df990441257be1e336e9e2e7
37f2627ff87ac4f3dac08e53834be5c59b32f8d46183080ca89c4a6602906139
f584abeee1cc059c8ecd3c17e3dcfc5f61cc48d50d2150974092ea8235650a6e
6e2a2a4760cee568078fea5cb87a3927baa4c95eba97092663169f9ec316d091
d15381b53067ebb1ec303f0c614738d0e793c45ce11aa34625dd89c14fd3f186
9bef711a11c7af3ca2dc2e8434f2564342014e131162d3e53c8c684dc0cbc9dd
64c4e33f2d867869779327c6ff023a17aed7a5f9c8049e5655e8e2b514c216b0
19ed66b3fcbe37dd2f1e4ef3e5fdfc7f74bd7b0999b90557790e37dead07e906
cbc517173e1a734cdbf887a9804a1f99dc587171b042c6e44adc0eb7db08fc70
6e9580bc67cb3e93cf4810c05cf58ab0f8e2b43def39a7c9e55a561f195ed04a
b85f61de2c4d6be2434fae9f921c3343b083866b1b70361b0a76dac90f57225f
1e347cb6b37a4882c54d32f8a406cf10a7646a1dd1a8a7530c4e47de3cbb95f5
3fd399117c7ca8c3c081b4508c833a584c4a1139ab62a4bd9b2694af237f1681
eebca62864c8f9f2959ac3cc30522498e39ae56f7b273e9cc9619a64a7dcd3ba
b1b0f51db3a7df7032484f7e78ba08f9737af473a560315d6ccb8d88dd024015
4c97715e66020b074a866908689bfd50b5a6b75832385cc8319c3a5ccb6b87bc
f53da0a10dd8a192309f5ca5a0e8ae4e84b46a5ef3a4a6ce223cdf2c05773dbf
e86409b15484adde3ea51cff00ea004dba8d9aad1ab43d349ffae9a89080474e
fececf185741cbdaf1614e6ce42a1b12159e324a4810bd610efbe1ab9a085531
d100ed98325153f8c9b286357fa6522ce209d945e04fae1c28773b7617a7fdaa
3dd1c33e8d3d4e99eff8fb1428b876eee74729991c10e7fd5327ef447708fa1c
50c88924ef6d585810e8578c08e56ee67101589374a4b61d0c375ea59dcfec76
380ceb584cdd425cf65415f7976af2711900e38383d70d4bb4a9a134e0e926da
7bf9e11ce5cc48c7fa572556f5f12c04872ba7d581e40ec295d03ddf2a04c618
40453bf243376c4a7b9e0b21ab7b31c0d855f28550ee0c34457724f1732831e7
ec0c2364b2a800eb6074611dae0625ea01355ffb3e7fac80d58ddbc414065513
076dfaf9e24f2f849326d7dce2362a5415cc37306720a16630f563d46c64f80b
973baafdbda7b12926fd9b275077028d6b053f709d72d199edde05a56b847926
877b0e95b7a98a7c4562e798605477f4834c715366bc2f2c533b5b6a3aeeeb95
dd5bbc36c0db1cbf3ed843c6de6cf47c233510c7a420a8b3841c01efdd155b5f
e016595091261074349eb768f2c2642c29cfdc0ee7a58645e8ef473bf7d0c773
3bde9e12ae28031ecb68c89876e898312f8b68529269ee21f29e902a6a3e14ad
14cab4d8f622aaae5c2d659f114ff4ef6d86dc6dabb391eef582a5cff852eb83
b6fa7cd757052f9d75b5b31cad88a914f7fa2d533ab7f2b08b721c7e52834b6b
1e7f3092ef90d143768dae4f25750ad3d5ec723f564cb9a7b9bbad4b59eb959b
86c86bff1dda2452d2b427ab16a3236e70dd4fd8ec194d01d0674ed32edc2578
45d2c6561bac8a3078b583c88a14da2a0dbcdfddd901faf4d40cc488fdf987d8
5d8f8bbc77a999de394a819635ab535076caab8f13c502275eca6fa5805e067b
68c8424f2107f1229995cea8bdd4095fbc14d4a439a7bdca4c6b86cdb9c01829
c878b5675b1bd35ffcec818a09d9061cd60e9ea875512348eb16a74dee147e67
41895d804232f1cb275f36b1380108f876da76d181b387da30cd2df2b1daf365
bad287ea726d5eef450f4ebfccb754a14d5df7bd461da168aef8c7b817ea197b
67b4e75d20d2b5d6609fb15c39cfa4a90ebcf2345798fad248398702efe68fb7
9329d8ccb0e7380eca8d386e3b5e827ce95af8cf6239b0eb123cbb2463459b09
5549dc71206b7953b72316af24294219aea579775b3f8e8b2afbaf625283298b
f74071f273145203581ed4c95bfc5191399ebf04c110596629e900ab6c692f10
e7ec0918347a4fd2ed7280fe16f14a7f7fbc8be8fbd204a06076d73af9c88d4a
922ad286b1b758f75c6399c776c5b75b2603018633aa7f80d5ce9667564f5527
72ea114000a28d054ea4321edcb0a30ccb75a843d7a0c25d97230ddddb997372
629aba6e43a1e5dd10c835414a279bad92c5a95825a6851abe24ddb068da4213
f96e5ab0de1c5e2dc2730eef9fc3c4b445a6c339a119343be2b9849ec62ed0c0
def3e3c11aba7e24436e5cffa35334b89ed56cbbe75ddd7e639260265787abca
67560a77ddfc5a184d4a954bd96dcc61b23993408fd2a458a8117aa5b2a97b21
d722eca8bc434e3fbd154133267743e58520c7043e11ec472040b94af1dbde8e
d0fc08bcafe3af21aa0da5cef7ff0a0ef07763bc62c066a5f0a7db8d3f5b3ecc
b7d1f96fd1166e493c73b868e129620b21132f1bd727b062de44668f29f8169e
77b16fee4e3d2c825942ac83f90e534ecfc382b29b6176a904bb250d0c089834
53fa006938d0d0a9660ba14bf961d000666622149760dc47614059651cc6a569
fec4318b993e2ef533ae434549779f5bbe44b971b626ee06feef307d6455a9ca
be73c2b5d1cc9ee87d3c6357c5efa6f58229ed92e43ed67ca6be51169d8c80c0
94fee7b1c4963145ee642e3957b77c1418c39160fabcaadeb095b5fa0f82e040
4280c51587b25e608a9a2ee1a435887f98eee7b29d711f4ca9bc8e52ba7981be
c6d5831286ad7cda04b888b94b6dfcb216dee65edbf7a265ee8738ee0824bcb4
2a3b00b5d6e9f85dd23ee405ad60b52135fbf2ce64740a446b5dd144d3cf9ab3
a0caf225e4587b6f711f2bf5206c4f4a71630dcf46d5d3614b9f988ac982eabc
292800109ae36d501b03d8b3fd5487360dfb616752fc7b368d47d8b72e5aad16
50074cdab9993be4cfdc2139e01b1e8b208a1a340a6401c06ea3b5e43ee98d32
81430044cec2658913155cebf3d891f465574198055e8683f853d7d3b09a2c9b
1a82ddf84c2fecf8fe70dbde25b2c5362600a81953bb0cc100a83564df58a468
1ed7f8d4178b969116e4eb2677bb7c1ba9eb7361f1fa51976b147f486c6906ba
80cf1cd2c7ebcb0d1b2be6129809c8427a4032128735c5b493bd4b3ab22a9951
09ec96ef34a8247db20e5b74d2053a4bb426fb9552ecb70749217c38789c98b8
3b8552aadcd1d92c7c08562d25234b8c9d0edc534d1d9fd0d79e0c2e50bc39a0
f9c464b1bc0a166c83882beb45c338d92bccb93fdf91c0a072b69616610f8809
84a35e6f4e2102a67dde13124983d2cd41c50d284718873b432cb0e73fc640d8
457e455dc48cbbbebdc6eb12bf252d29ed2db342af473c38bcafbd8049610c0e
66518b60cc526d9a1d1b0560b9dc9c68fa04bea1e151c846c79ab874a77f2aaa
824ea1fe6a0120f36c467a971e0751faffc8e1c366df9f37c80dae5547aea58b
3052163345bc0193825806fd7f2ae365266f6790b78d98cec29e61323d714e3b
5de3480d2dccfddda896ca7fac0e9c7a40a3afb54447bc6243ed813319e42f6c
d0dc564f2fc4e8fc5ffdceaaf86b8e946ccb501f70e5a108e55528054864a134
65a3759a0f7f5a3d33770b19616bb2987d72aabe621c4e02f9ee493a7c9a94ee
f0f6e548910ab70bcbf6b8f2779db1250a773f8d53a7f8710d1f75321cfb3d61
b73c68a85e42cd91ef9eae3d7364cdcc36ae5875d4d52dd99d066030632b9284
8e2b9f1c411a40e81259ad858a68f1a32e80886f516d4702e07b557aaa680666
4fafc28d9f323c140d270f054939d7d4c23ac08e33b13305e0b0090c3c03f8ef
03007c48c328776832ed117499f15597d61ca5deb71cfdd6369dca623fcda312
40eaf85f6fec48bf00e4c2dbd05fc1e17289b0c0aab2086510734a2c292adfd8
73ae46d5efebc9348d1ed318b82bf12c07162543b82dd40a830ae3126f816e41
1d386a96883318f7edcde045a341df983a42f0d4b54b3617bb9c00efa06a4d2e
6e08f02a63f85ec2c9dbe8ac1c04c310c2a603a274eae516a938e6b383cf0eb2
c1b831f860be9fca06296523e311432e81203d66f8ae6d95b6d2ac13f9f6fb46
09a3cedd6a84a709fcf04734b6ad7a4392e370d9894ae04a8a5bbfeaa294859e
260d06aabf8a8c50ea85b2fc1bbfa084136994ddb9af3f3c7c3bd56428bfabc7
adf86d7c0202c31f8abb0044d56857eac34c1004d3ee512a6945891076f97f47
3bdda1d8fac9d24f3af0073ba58ae74a08dfdaf82204da7b5d327b66dc8e79a1
1b3f086bfe18c82f702a153a2764ff40605c52ca21016c91c81f5dbde64dfceb
86f50bbf6c34d168f98438853ff06cbcd58db473348dda52d038ba694ba9e3b3
ddf14a4654294e3fa04456833840b35f4f74b9b13d5da5473627826246943252
2e9b7796b4428128f0943978764bdb525d910010b06707a5e2b50abd2cfaeeb1
c59a99d7e7be516c8a33cecf20ea392ce7a347de35d0ba1505b95f1bbea5a018
b3378ca10995a6b009eda7cfbec8520ba1dc0c5ffc3de6e50cba2d4d6f51f6d4
63f7b208cb0ab1465452402691856075d0148a4cc10e9b377884cc0312e6290e
bd3f0368616cef812fbfc70ceaa81f1e1ad096da587b2a2d39f15dfcc21c9136
072871cd360bfe7a16ff6760385456d2dfc1b163aa034e27a6286abb421b0265
f732bfb6fa2b269eb0033e9d613bf11cea8dd91c016e4bb6770646911a2be9cc
9dabea0eea6ee8913fddb8a57fbae7b6986864b2bda5cb0c7a0142f4e17de517
25af43652b5c47ab01ccfb118de9f3c7e926c723583ebb8f6042c4857463d0f1
0ac9d3010676e76072593f1632be906995a7a79ebe1e9b3afedf4e0301492ff0
eecb69d9f0f50aeeff290f6c370b3cc413311095c02513668fc7182e8173387f
19730dae1d13e21b3932fe0096bb0b2a56094a62b1bff7cd4d73b2a043053936
273bcfdb8a7ebeea0a151a5af1653ce42be87ae42af3a3a8bf59f8d4118886d9
be986fca5e9200b4cf22f97df5a9532ee7271752dd8fce20bdb33666b885c93f
789451346d2781c10e1da094edd2d9311ef9297b1b98c90f49b073a7d9c28daa
cd0ceb1059a0d7b60fa9a832dfcadd27c088211f85a3da81fbb7b4c206031c96
f969975ccaf4bd698df5f5cf146940e31a2cbbae00bf4639eb655791b7c920ea
6adefff0da314a73265ac7772d3f96af001c74985b8d32f31036b1c74dd30c91
1ffc5df58de4e549d55b51353079f09e5f0ac058e864b7bb0a4dfad5f987217b
78911641d0d495d2c0bb57f040909ae7bd62f044b0e12117e6b44a85958fa98a
ef99194eecfc07d26431eb42c33917660e5d90d6ee0e3cf0e5e2a7c96b31fd8c
61434f3b27a89569e988e729f1f03746f75e018fc19f7eeda5ebe2cecbeb1c36
2aa5c3ea43acf00bbb13a61c62933fc4cb3798f1445a6dfa6c249fc4332bebd0
4603472bcca5a54ff3f1e9f9ac0d4bc830edb09bd74ff7550f2a5adbfa748dfb
261f95324db1362916530e4f524daf9b53b9c1445526a9cac35d8c56b345ddcd
123027c9085bb9a2a586146872156c1ae8616308d2086a771a3049c1df9fd071
54972619506a581d54d15d014790856c902f488ebd29ddf5921f1f1470f4f7f8
5e6819f7ae285fcd4c393add9449f9943063b4378199f22089ca0a5d426ec80d
8e2d3ee5a3309a911cf2b3ce9b1038feb7caa9797a1b00e0808e97a6ba6ae15a
f32d0f0711b5dab1ac70bfc9816de147418f91bfc560d50efc9390642a6dfc03
51d4d179167aa418e0ae66b8a9f9acc572b5dacdcd402c899308aff98fd03770
14c5b0b8490579181fa3a3a9aa18d85160527bc00370811db0e70467cb65d2ab
a84e6962e2ea73d8190ec4010aff244a473b08e10142bf8dc3b6ce463c1b9637
f5a637a3bae07cd9761080dd23d600161bacb86d20f263fd4b7d5678e8eb96e2
b5d2954b246207d16f34be377d0e751a2e70aa0bac51f0c33fb389d094d02e85
5d7ba7cbefc5152265270e44b176aa1a3bdd7bf5f19584b7d96447680701b7ac
90f9308e876ad78e3023d62ca837ff6fe6b3e2e889bee16751f6c01c256ec51e
d19f563c267443561b95f0d9a78311d5c5d207a5c3770a7e47a4e3545ef58101
cbb326b4f5cc0c45239bdddf4b7768e9e05ad7f77adc2f41144360a630175b72
74f07ff18e974170b287e1e121238bda9c0df38e99849ad1fa28b3074b4de680
7d403ba7e91aa347d411b18507ae4af01b14856ac933b13f211d24b8752fada9
6563f6c6fec2b61bb775341f9132669edd0dabf777214571f96f39ccd1a65eaa
e6fcdb24e2191b75e890781d465df886bf238f72bbb58286d466ff8964d3b3f1
31c698d012b9b7b8d48dc59b9f5709877630cb9e5c341a279ea2283a2b8f1336
70fbf4ed5505c0f641d4152bc7ec5c6530d9ed282070214c9f5e4f547bdfa6b8
cbd26bad512f71e847361668852fa7b84045db77170db999cdfef6dadd9f8cf0
d992a33d1267bf0aee72fb6237ce4cc72a25de5e142b8e5edbcb8f2375d43c8a
372528d0705fa323994f0e5c6de806778f0956ac4256282786cc9faf4406964b
996368b6dd68c5572a88614e4c429c1de807835ef6a1c3b0b2ebe425fe341491
4f24ec501ebca727c2f48a2527f2a36c208576c75c8f88e5e2b5bff5c5ce66e3
efe1f77c899c736fc0757c1ab0029fc8459ca4c2be880879ae9e0639dbe75de2
5af41dd11901083d1bf00c18a072f1c781905dca136c1258f1847b539367686b
f71bd6b942b46f8524b542ad3bdba8dc1b03336326d1f47bdcd0735618c9b9e1
66c25e42ad5c05d3d600a99f5b644ce007a78b4a479b748f5d4f347a54d3920a
986e63c9745361a8f23270c60c9fe4918a84e53d5945c7ecadafdc7e87f86c52
74a4c153fb4fc1280358f249879c7d1e52eba0fd4a3ebbc1d6784579b1170cd6
a14436e066bcd14d3786b0efe529b7e4ca5ccca9442879f9b23d163921eb2535
7d97dd1d155c55bf7f7aacbc13d2a8b29ffad666a900778410a3d43d24758fd6
5caa0d6cc11458e44c3c14b6ddd95255b4b4f4eea2d6a7d9b552f77d6adb06f6
ed83fc33ae3cb0546b45f3538c1effecd0bb5b09dac5f025c97da0dbd4bbb121
508302044b20aa101f99dfc8a8d721d40c99c1de05f65844e5bcd2c373e63561
c3df61005bdab434b321ce9dce0ca02906698c1b16eb62102a1d51a93694a2d2
0efbbd2604b478337b0d6ec84179a90ef169fc611661acc101e346b4da41328c
bfb854639cbfed2130208d0b8bdb962c4438b3552fbe6f6873291f8e8a99b0fc
7d9488e7c53e8b6326599aae83faddccaf6208a25d8392fb7ba054127c861cd6
cfd575b9a63e92c12fbc5881cf94d9b1b7b5c18a98f1c2bff60d9eacd32828b8
a673b302ff8e5149958b2705006564d5fd6c5ec13aaf17f2ed0af9a72cd19ea1
816d8d0a25260f6d1debc75e2e93e7138a590ce315d146c06b2725efabe83a3a
99282fbd351524135bce2d7c83be626f5da829703cba6946db5662b762a839b5
92a62088a957878367eeb0f877787281bcd04c492ae68d29938c486f3a835135
dff5139526107eef1eaa01b0c677fe1740bea79680277ec9e0ef141683a09a6f
9fe822cf767b34411f72fc2752436ea5edec8dea3dfbe05033c0a1e1f02c30e6
2fc944d1977559803f67532a17199f1669e7cc37096c41444b0d890b41936a3e
73b64f2d0b96ccf634158891bfd75ac829693fc94ad9be9671219c53a2ee9d0e
d3866cb6deb48aeff86f0c01e6c2123b8da20ad0ff1ab57b6bdb9e02ad3e1c63
4a08061ef4a4183b39d7b81610c70f3ec765367b8c7c8f6e176c8e8e44201b1e
6d880285880d159eb7d4307ac084338f1803fdbd3606f83f981064933045ce2f
afa049154fc558b8bfac3d74bfcacbfa40b613653467f7487f10a4ffb29f548d
0ebbbce66d2b29e2b64b0f5e10ff6ab81e668986f220cd0bf9e6cff67f0cc997
06ab714f5a8ac01e543da871d14ecd20adf045a1112f66122c8b34454a5ffafe
eb5201342d7450076781ee00068d0dcaf1f766108dc9eafbb6235fb49bbf2b19
c30aa62202d6dbdb1190b8edd417fd3d819662da8e86c8fe45b1928bcb7382d4
793e2e3ce07cdd6a64f99451edeac69bb9ec00026567ca82b9352c7ba9f8aa3b
8879e6cfac151f617ea483a4f2e5365f186fbbf86c5aab4a93db5ce558800b0e
b7094826e21ba020a3424eadd88948ca17b63fa53eefbe098169589d43322b68
5e1c480c7d4d74ac18d0540854cf55b744d01919d0c0b5e19a849e3f631b277d
c62e4fa79a2d1bc20b4fab77cc46964093bb4357976591d454a3f458ec3bff0b
7516791ced663e65b1ed36f91b92db41ffcfd8defe4b8b6a6a07a3adba8df38e
7b5603cde26d4476084293702c35554b5abb5a413c4b117b7e8b6572cb057a1f
e2f88e2b79d3608d3bbf2eccf88c430ce0a594f161eed9cff0ac7e9646a759f6
7653ba76f7bf35f29a05f1394249bebe77358227f7933de3ab5089ef3ca4ab64
e118f75fb06b0e418a3fe11ff437b2117a1e25abadf956d83982db8636ec74f4
50283d39cb8b1f23a28ecbb3b31f34a11f51384fc251edaf9f12ffffe21c787c
35aa30e59209a10fb877de60df98898366d5a07b7b5dd5ba7ea98ef187d9a233
4865f85594c029f54e7986cbfc173743b26fa30df4159bbc839b4516cffdc08e
edc782cc287d1bae8750efa59199f34da9c479cdc0fc7298d52c7fd69a80f4e7
33fb36665d403c4fb8c36e95fb59213518a8c5f274d379b2d975a281682f11b3
d424df28d9171398c75cf714fcfe9bd2733c52077ec65f23ec14304457985d8b
b7ad0ded77c804722567d4bd79e204910fb01b9db8707bceb85ea4103cf5aeb9
cdcf1542baec915e6aa462ad19db2a04b9c5279827c5239f734416969ad6d209
d2d3ab03065c726019c8224a4a1eafd9bf32ceb0e9b6f6b9bbf78f47fe835e1b
72e78b78e22e75ab51793965222dd1105ae927d31afe7c363f5725d4460c0c3b
178412009ddc5dfd172bcbb144000feec1cfeb266cad753dd206b78c5776f33c
46d92feec4b1d3e8d1f9e076f76c843cda57f50d2c0a552acefbf2ae33fd06b7
5105ef56cc974d114f5f2c960db526605d884cc4fb5313fa2e5ed1f928ea695c
9b2d443bd93f1f31376dacf20915b7369aade78985eb7230e007a4e8adef254e
5e371738666236b2abf7895daffeefaa8ac53c8c9f954ad537ceb32b654014d8
b99624686021208974d9dd4b206d5515a2814ded0c33304610a0d5fc8adce01b
9399450b33dbd5084f25aa0c949977d0fe11945f41f707e5b0632c35a2030889
f03188605b29ab0c340a8469694ca2cb2ae776ee1106efc4bb89ce34b88924c9
77703b1746cb20e09e2b941c4ad0f5e43a5c8df5823d231822f85e6cf9678917
f0d2215af07ad2bc984178685ffed8cab089e7e18a56c1369afd7e3d57a71b16
5d37740654ce057fa0835f237d88e023ac217245d795400558b67951a064bb22
3e692984dd22f2942dea9b177f628bf86c3e5847846220bcd55a3bb6c4c75f7d
5101e94e212856a815851622cfbc519380217de1d9fa1e0fe1a38fb7ec6e7016
0c901df7a0abc0fd49c6e73a11b4636e9688cd9f6ab079e3b7efefd3fa199e2d
879254f2edc1831fd63932323838df4dce8c3ea30a478513e9f84d6666e58c41
408da491979f341a47224336d5f24d755e4bc6d458600a2a13038f16ee8ea786
8e18c15a136e510d3668b0df847447b2b0f87718252c900cbbe60337b7bf14d9
d58fc73ef4bd1a31e4f69400ea99b1fd11f8a77032c7ebbadc5ea23115494a21
2056ada442a5554fdc26088803d1300926baf979b90770bbff1b348f81cfa368
da3b0c6b13468c329e40cbe9c003d756619ac1d072ec1b085f31e69c3190fbc6
737e7581767c1b6c9a18760754689f9d03f2841d48f02f954a95316bdbc53cd4
0103c5b39ac8500f85652e88be61b218f02bb51c7e370f77f1f24502b4dc5758
68639cee7367c0c0b4964c7626615309bd597fbe2e75c218521239a0e2ef7adf
bf242d4132ca8b83efe0d5b7b1e6513fba77a49b72c74c6bae1b6e92cb89165a
38bfcb81b45ca714f709a9e497e8c065b232f18595533cb6261b1f96660f1d8d
b0045b6dc1ed481e2bea6e16c1cc28e087611ad57d15bd8f258fa5df0f26418d
747d43d7c00375b537d062a775d8e73627b5ed4e97fccd0331675f7523236ab5
83ac9fa0f363706d21a3282fc5af84acf6e114a6ccd19587b0eb1fb38a1c8760
7e66587a5197192a6728946e6629253d40c6e4b4ed50adeea77ff7b7185f6602
a8852a490e840f84444a7dfa6955ba8cae25c8db0d735ff73d1a3d2f8b348d3c
9b36bdebf25c696a7d0c9d84588f95f9ca4290cbe0abf5048fa74e9b1b216e86
0593efcd7b217f28f1b4e53df5dfbab15666590c41df583839413c74bd76135b
a391e133a7aeb60c67f50af0f74cadf6ebaa44c7f4d0e06aedda66a32952a4d6
42a5be775849202c9e315da857023638982521d93c8f166cf224f27d623a596e
fd4ff70e405c33dae656e25c937d2999945db6f3cc3df81ab3aa6101ad56733e
6721cffe017a827e85ba1208665d5ad80c2417d7d68fcbad555f05e7ff4c1ac0
4ab8a343ad81e66c6a26b86e5f3b0a0af7309fc24d911ad6d93f05758b9f3e9a
5eabc8da780d2a14dc25f49e6de66dcf418b1d9d0ff45ae775be77eae64d3896
c9f2450adaf4bf4a6fa53b65172e04d96aaefdfd1d9cb1adf9e9c42dd7f45ba8
eacbb224b0015a5fc78cc0a17f205c863691eeb852b6ced76e704294328e943d
5d64c88849d72a66b152ae515fd56e59511dc19ac02ecb1cda47112dc3c2e917
7864b3b6f62b22c7aa3fa328cad9d47006168966d9bfff16a3f3f6599e5d9b4d
57fd79fad400a2fc9102d150537a31858c219c54e952c935a6ca8884c2d58826
048acf87ffc7340a5785dff164954f5a5106586635f0931b35bb754ada292582
2eb5850b9bc188eb22ccaf64c6b8b526dd7628c6278b69db9ed9954648ab4d05
80e1c4cd8f4b00c16530be376747bb402a94c513003bdfbf25e948ce0ecb771c
d0de17b15a31099fde28053fa93ee06ef6b2459fa385e21f14d5ea5b63ea015f
544c52b7595e285378d63e923466c73cb9440ef73fbad78ba4299ce66257c15b
56040f7b6df59d1ba94409e3a0a035fc16e9f97296fc8a599f10fd692a88d023
b112249e204990f904aa74d7c03d630985f89adca51cf15b003a3c6333f57e67
e81998b4230323c6325a2265a98dc4990343ca6c754664b658493819cc2baa72
b5fe143da879fc0bb5265d5ccfb61053916042c1b861d2f541cbe75d3c309dea
327109b8ea22414e93f73a80152f0915b27e4a0759d1e46b5fa2a22a8da7fea0
abe6b58aa5c33a3dbd9270dabec2480bcf0cdbc43099018607022cae0e015e89
a960b899c527865252425d94487449391ed4b7a16f9624cebb045087a009d88a
51d140a1108f8dcf7ca3d41336dc7cf9600f2cea56f59458b7466441d3e50f55
4afbd66244247e5e266e61769ade2d97bbcd145a7e673da16b6df6c0de9c2c64
ab3b0a76763014059ee1852fb2d188fd9538088059509cb642ef93650c3b5376
4d4fd0d406f57f72a20b44f93254609d6ead9bd72eabb5a4563f60eb33921df9
23a43f5a522197da12e041be89eb9949f32bb1ac820a6ce6c770fe651d941136
0b9b376ae108e603902f52e7fd7e5545973e685bb7f14e8096777086fa7c3a14
ce06777584cc5f18acf86f9eff0854bcd435f3f8d235660d012c47843c82a2a4
3ef530d65a0cf9c0bf92badea14994c3eaa6b7e5ea658010a164a5f8c108560e
ef703d5140df524b608eaf0307c048c9a9092855b5002c1cdbdf833b643abc75
7891488d7ef63f2121e6e9048023ee38f13023381b66d75fa437aa9ab5299a19
52db8ba6c6eb069682ed543bda0698420d1eacb3f538341ece9a4bacb7de31c7
74cf85a1b0c6e85b92aac5b6217e79e797928318b3110bad1e0a725e581888a6
0e6bd144b82b55bc053266ce945b16646552722d6d956869647684fb3cf985b9
237bfa8bd2bbd5c927c194e40d3b625cabe448effc4f68ece96cdb9407b1c71a
f38c4d684272c7621f126275c4aa440b0663c805af534d30c4830209c8d9583a
1b43ff522a5e7f251350886a3afa23eb424b91252f427e77a4d1e469221c6b26
ef89af0a0e13953572b538cf46c330e45101930a5ef866a1652d1c29ab667921
e4b4bd33ef8299b8716c6bfb4273f633401e305eb698ecbed9c2c65dc64a70ef
8af1f8695a1a47ef2043ab4b5988e707b877a288b37437b4921157d5bc78e3b8
2ce0becd56fa6b9d72dd415ccea6506ede2953fe191aa05f45bcfab53d82e841
545688555d879322c834976ab85c607fc04664a03b1b11e7454efcab4d9dabdc
5777a7655e42d1b1bd64c6b065786ce949c384f721159e53b48cad4178a800ee
4f934ef5992f9c9a054c96f7923ea9c2786c83ae18250fa1d828f55f22404abb
f5cbcbd7847c42d5375f99756c3c207c729a148179d8c453bce20edf3ad0aeb1
6bb45ea4ffe172e85ace9e29e3aeb77aa84cb5d3a048b0fb786096fdf772e8a1
2a14a6b73b8962a61bc3ab47fe72c9e5b443d3453b617f898fa28fc95bce6083
667863cc0464019c7a10c17f8872fe43b7f4897355c01117096d27657e436b4f
e13ad27c92b5370e1e74bc63970d21ae9e237358c0dcccc5159cbd8e77de6bf3
7be1c857b7f22fd996c87b112c879f705600a9261bd305d5f1594db660748986
dab5a53f3c462078d9af1a2b276a6388a7e74f1af175c267ea773f909588ee4b
d5efa1f0a7aed29718690857430a1eee345c333fa9ae77b4eb52a4231c6b8fac
67695b9c5c319e33cd4b148e00c16b8916c03e9f62765e3a3d004ba5a0635562
7a509abe6ba54ad7502679fa99806c0800c6a9ce3102b9008c2cce2047008135
0c4b88885abd8279471e12062b4e5175391fc01d4a74114a0ce504e07f737f1b
40c7077827944988188681bf391d6e714540f60af3e94605a6687ce91b8e42de
e271c46a4b1e5e60aaf4c30aa5ea8942b832ff017640124d4e901ac4ba81b119
db077e463c6365e38efd07feb4766343094a5859942fdd02cbec1f6669e46b4a
569b6682f72a7a883d04863068774030cb944b39809fe0f3fd58c1ce2ae42c9a
77b0bbc422b958c79006b4742b884713c5c2de21a8c9a75652f8d77ea5f0c77a
d72fda8c0e059f91a808626ad6100fe7caf611399d1fd1f8acf0688522283655
39f5b74155fc18e1603a14eeed44ce51dc048e060d115f6c7d60bf885b71e221
4a18357f4f71e19ccdc1c080d54102e4120614cf64ab2deb03084607aac55c97
671cd40de0ba41d516e29c1cfd2a7167be2d530d07abff971a87d7d03dfca305
175de868aa80b1b4c16490a7d31c1b88da2348ee924da37804db58f9820a0c64
dec4b93fa363abff39ae14dca9321bc3f04ebe42e5f7812001db0722a567808a
35c0910b28a0fc2f267f6b47b00755ead9979451af40d1a3427cec4b2cd38501
d11b22e982392415bf074fef656fd76f1ab347762da699a66a8cc964a6ebfd93
08a70cc37d8e7c2d024f8645bf75727afa47e3208b9800f2568f9b7ae99b901a
693d677be07770de17caae29fb7e04626d8f869816733d36fbcc4a343a9d51ef
1f340c9cfc77e5354cd41ed353e563b65b253692460786b701a1cc97e5034c4e
67d953e0abf803d800f0c8935abcc8688d60fb83ecf691a66c596b8fdba25d16
01efe663d9f63e67948a63f88397a33a6b67c5ea0a130d258976300a04b3ee1d
721bc3fc89f85aee30ff0c3033f7a6e1810a1f4a6238eb1b513dcebec90e1316
ec86c2a135d1caf0912945ff58e9c92b9beb8bfae790da8a56ce4330b25d801c
60a46437bf981fb48c2da942f1ab2724f6f77269c1cd04ee71301a9c3b4c7321
a09610d9766431539cc0fa3a6e4ac971f4c1f684012a74a700be9f6c566c4ce5
8e06ecc16fbd4fc3cecb4e518038d29f2d1cebd6bb48f8011af54e55b9382fdc
e2b3a18a2886c83e665acea1379c472d9870f03f05353ff3a5b40dc5ff695a00
90819270d80f569079dc6219684c6339e96792a4066130f6fd63223d7c8a5dd2
f95904ab6f03046e61dbf7039463eb976b95cdcc54f556c019dd4fb72fb48ad2
3a9e8601f292f9c908d5307e1d9b159e46429720e1b4ac28b0e4d22c6231324a
b7fee95a50f91ba48e3f7e192d1a73a0263f8a2d812b37e8e90678850b951a0e
2c569f54ebc69ed10db5b02c7ddabad0830b05ebb6d91be31d37b486f2435d6b
fb636596f93d4d3bfa6c320a0f7d5d7537e5e5e851812cd395d4663bfa661977
e72b2ba57fd56d886ffe0848f212fcdb609d2c9df903e137367f19167b30b0af
763a202b32b12ab4c46f7d9b3bc5043165d3d9e9f608eef067e422d45ef808f5
4b14fe2d77694e8407db7dabf9c526d5775f9bb99cb4e3f64684b41ccda32cc6
44b1f871cb7f97487117d8a3f32126dfa39ef2fcec977849500021bdd7a64f44
683c962b186abedf66e73213b0e9a079ea3b74519be157dd08c1e892f597666a
e370e8da39aca2c141fd0939f473f39044250896ad531c8c61f897b1ee8ce0e8
2087222a687dbb2af844e40ec34d8f5a5d2f7b1695e3486dced6f5be48dedf27
2d63a681f3d74a85e8d8ff6848599c55ed2da84676089a37c87cecc3b6a9d979
cc80254f5562f24937eeab473e8ef6d1e454bde1d220c589abe2093a98d0b3d3
0e16e2bfcb91e035b0e84c25ba64b978e37f726c4a03cb07a95a4f6c332dc18a
fe26c35aa2f94c4376803cab6642755e755ede603b861546ac530464ddcd9852
67559bbddd8ed64ceaddfb63289693c95c409ec68e1c12228ad2a402ffbbe8c0
251c9172af1079c800d077868d6c105ca067d4091800bfd98881f5df05663805
ac5bddafa87d97ea2c3d9b50f4f5606f2fe4f19470e57da507a36235ea009486
b1c00959613d37ac6a1ba7c1796b0cb32da2866bcdb5bfdfeaf792bc0a9bf54e
65472fe8a41a4ee57c0f0e875d0bd261932e63e937cfd1ea50c37523006590a7
3a545475c05ba084d11d646eb44701bc3afd75eb21458cf58168a66944810fe0
c90196785829061d0b954448deb0419e717ea91ece5ce43be48124429b8dea73
03b21ce12cb625edff5722c0f3a37cdb8bc0e95391fb0c30409780b24c9e3b66
c2e0d87ef6d18da11b35c8783af0bce6e469a64ac69377cc8b2bb3388cad1723
4397f6ceaac2e19a12553f69532b5555ed87dd71ff6a2205c8f4d478b0d932de
34649937d2f8d2503f2a1ea405390899d6feaa20c522a5b54cff4bebe5b4012e
621549348402e4e9ac6d563336e37a56727eb7182b6d7da4e985d3882ab34b97
d660bc7b244ef246abe2bd18f626a917925cfb17ed0a6cca261f54e514a5dc97
72df874258b2c167f474d21ad67a8d7a04edff8f960b774e67f77f4826c6e6af
75da5aca14fa3125ec8f37847e28ba09aceb8a5dcc533a15e0300449bf1fb810
eeef2c417515e5cc60501f547f94801f51f18279085371fa295b491be6a07588
c0527e1a450e9d0c48d9660afc13f28ad4ceaea9039ff2060bde268c35e6d266
cd62d7cc1ec2300ae1318ff1dd1d7d47ffc7b7d3f0fb632285ca256f8112ecfc
114b8f98762fba0ea5adcdc68f350d4a0cc48c12e00b03940dfa9534ba2ffb6b
dd2a4339a9e5407b58cfaea02fae6022793b68ea91f600cd40979a29f2b626e4
c975e68bf8708599ffdd1906581feb35545a1ce37da1d4f5883bd7e7f1b76a82
8dfae2f1c9d395b460536a581fd263edfee9c00f1de72d67e3c8f9447c71a287
45fd09dbfd49d0f3ac2ad8b7ccdb3a12492fc4005cac1c3a91821e618b092d4c
9a7fe15d5980e9e8e2b05dcd6d41c2cbaece4bf4848b86589b1f64a5bd35bb36
797b8fd25c8e5d33e8dd3c6b2c5a14233d17071dfa8b5eda37e4bcd65e3e2c37
c60e2293da950e30c6eb4255a1aa68928b415792cbb1451364939678a2602a25
fcd7ec3a7ab94c911c2d0a95cee18f61b8fe4b3d161b103bd92caed648fd8fff
709c2b97755b8d339ab42542d1d7ba97ea6cd7a362b2ad9584af7275a2d64901
94f4069c7f167adc678206ddbc6e90154f24d92b96e8e33d1fc4c68e385c874a
7da32200d20931f64bbc957fcc0f5664d51d85517b44df45c3bdc3f89943691c
2f26e808242729ad5366604210bf9c0297e0ba87e85ccccf649f09af612f087c
7bf00597b0b6bb9edff6b98a47ee1e6ef4a1c7da57a56d1bef3365ffe0e01bdb
84e31a86a5c3769a5b9f68b5ddacd2443062bf71c3a239cb9d9fddeb46014623
98b15d9b9af40f82c272adced19846473588c5ab8a792a06446f37d792c92100
5fa9452d2f0ea391112489e0f1c8f5da385f7680e55f36c865d2fa9260bed7f3
71046ce904a72db82a4c68da38e65ac6daecead5d19dcd3689b8cfcc2d89e97a
4582146c0c094104166a2366c3d6849025d1ddadcfe0c80574b2e4a54b7ec799
d638a0a99fc6ff5cafce833b538c0249148e11b52f6bcedf30ac39a6e6ef9ce0
d8387ffec492dfb53df3a6fffbccb18ab93cbae6610e63795395d786b41446e7
f454a767779feb9b74738dfe64bdb205da1e1b2fc0ba41b2431db5024e9bde81
d5f56f717afb5cb8235bc8723e49017edb01e93993e79e512e12f3bac23665ac
f80b87bd1a739b78626ccf04f73b1521a4eb608008f0ba47699dc69043b3646b
3f6b25763e0e2f95aef98542008dadc2091459a7343525dbb45500e69a03c258
a7ddad3782082587542af07c5a469e6e9c21edc730f84aca37679f479e16ee66
5f50dc1ecea319a9db5d16c2449de89eea6b26b4c93e310968b2f7592e62ee55
cab6901797f45961b34ac1961908f2a4d2f02e34d4813abc2f21be5737339a0e
e27b656a562ecaa0adff29aa25af6f04f37625462a89f6fdb35aee3bbc4c53aa
225dc914358e3cd51e277b074a2f6d0ddd30aa6d834c5c68e58fc52a25813c9d
ccdec4c853753e52193a871c0ebcaec1d6907110c0c01974326f5bb5d739c224
64ac43a8fe3ca2f9d5a92c5c0f516e95e1f2c7510b54ca03a0aabd51ed19c198
b6f917c7993f047fa6d0707938a58fbc30959143b25faf96aa942d0a749702be
01f5e993d34123b921eff15dbe60fecebbe5de1e6f31dee35983d0a0b91f511f
956458f09c4695141f0d0f206132ce82b18ad34e10e43a96347a67809a735f82
8726b610961ff4196a4266e13c9c605c91707d45b8ec6e06ebcf22c95b81dade
41f93465825191cf694003f51f4d7d39557a50678b4995e11b9b7f6121b4a675
14cdc8f033e40ece8ef58d07571991ae2dd5cc1d32aa897b7ee47e03e35d7ec5
1ec55ad1e1aa8fde7a343fa09f75009bf447b6c8726093507c4e4d140acce0e1
a838537f9b078b45ce116c787ed05c8ed96f6eca04672e0f06359da7f31cd296
794da56fc09db552ebb6bdf44c9c528aae90c47e8f701c7b3094a27a91422b09
57ccc7f6e1f0f7779b528a815ac358352f0a79fb5dd025f7a2772ac9f66ae93b
d66c9207f197cb69dbe3948a4c32305e8f2727e246d4806d0f03304843d8d66e
7e1567c2e3c686da7fff8ae7309e09a49f498e19cdcde595b5856cb6af88ffaa
155d4712d3b8febd7d24b0445d92ccf1c13e54f3316764379332b2080eece091
1e6b745fafba4ef1fd6397fbb9e6c576c0ba15547a020d4ace6dd0a51c49362d
86f14bf152db8abfaae1de9ce6b77d257202b0d092eacf40ebca68970f257011
8a6d959f04cbcd398330e6f6aee2ec9806509042086df53db5674ba9447fd471
e47dad9ad60c1abeb0de0900271b5aab1ae47dece46eff4c0e3ebe6ea98c0fd1
1c365afb83611d99ca90508ca30851b9c71d3e27a657b1a1d2b14a68c0b98781
072b4e8dd9d80bc905d02ae1e87677299e0d20998fef6ea123426c13097b8415
c5b100d85f77fc71f97d1fadaa4c232a260d67f29d70a042300f24e4a5281759
94954af8cb330578ef16696382ee7b49607aadd581e78292031a812b18158f2f
93f48c0bf7e1989a50ef36369545613e83fb569fb825a7a8b2ae52a7cf3aab42
286f92b526417218d15f6e6014b6f19e82b7be6937e7797f5ed411f80a0b68c2
adc48b3f23bc2893ef207d89b6e01b6654c8b413e2e3da1efb5578058b3320b3
ebb593a80ba5bb36c37f954518f7d0597c094f95619214a378ea5ec6b81c2153
3415a65698a35d266b81960114c44f50cde391e09e14a226a212f0b350aae03d
0efb0626ac38d36a38259fb44dd1cf1852b4918c06f05bba1e3bb3239c070c88
308844b27ad5ddd424d38737adc92a14ab31b0e0db05314b022244a766a191c6
5ac734542190468d7baaf774f8cba518b027716d0a1930889cd40558cfe5d4b8
15e9075ce8ef2c0c8594daaa960262403b8a7f1f97a4d7a8a6edc43e76a0869e
6a6d11e4b38ad59addd5934fd9ee6c465930910bf131923ec1361c76a2cdd9d5
d188590de45f5db94daa542ce11e65b40eac8fffa9cf7757404a37ec040a5ef3
22a8506d3ed29a4f85b735b2e6def958a3091703ea7f83bbc595ffc039ee5130
ffdea6882a3205f77a79c1740c08048da32cd5307aa18ebac73e750124c5c8f6
4e3c617cec5c73922ca7d33e4858009db34092ff89038b804bddb31f1f9765b9
23e522df7f486348385a236383f7f89989782dfae7c8dc3ba303a9668df1a07e
0951f17d8652c1a549fd4e8ac11eb909aec13f614f07186db344de607abde4c5
b0eddf1f24b015913789f831509f153c29217a7fb846d61532233a54a61773aa
f50b7fa70300ff087d0f5a078c2ef40f2945d3d08368eea821bdea0b750702e2
0f5d5b33cce5451056ff122c24907f20e49597f15587fa5fdea1b5fa816a6712
2c0a9bb57d428a31b9bd57886d09ea7e7793aaad75122812633edfd9f31ec262
010b99535faac45c7c166bf61a0a93f88881d5be62bc70fc3bda49097863a6bd
6633a18e13a2aa22bdb928a7828fa9438009e8129d8881d413653848ffd92e0f
5085f0504578561fd0beecfdf4f899cc77514cd25367eaf60363889acda3a1aa
e8e345788a28c5463c8b9214088ccb86ffb80eb98601a1d0a11e08dc8232b119
66647ebf166daa7ac51fbfc5382558233cea3fea3db4f842f59083239cb855bd
836a0fc5693d71d8e8145c99d4667ae1672e665ece6541dc9e6110213fa474b5
20c39d1c1ae120537aeef9f6152d59f8ede04e30f41dba93105d7e03917e8cff
a7fb785362dc09b816d9a6a5497df4575c20d6607a4ce35ed5a5792e82cfc503
cf7c25c98c020c979033efe04468afb02e9b9f25abe33d7779501cd3fbe58671
e992866a83ac380ea37d1c7ed0002761a7998f9218d20108f4947352a754d257
60b1b0c5f53a97ee598b19e0bcb62090e8631e166c58cdb0d547fa893ae7e8ce
854afe5234b309ec9644111dde3493e37125e539f6042bbdac993edf315cd72b
cee147d308a2556d2b6066a8aa9d82bb1c12032d2706fb9f36163e032f5f1ce9
2e5237d60931172203a89589d43f20304c3046ac3f150e1bf9871a90ff0f1e8e
3c526b8ddb6e7e51c5ffb89a75a180726dfb65ae8cd8172b2d5fe8d204b0cbaf
4169da27fd5c9b10520520ac57bdb3c470265d539cc684a4a2893d66e5c5e13c
5e45fa1e0588c625963dbcf5b9fc66d61be276190ecfb0a07fabb31a6e7a8f84
878eba535bfb73c0ce4f08c972c03c3fcba203b75c6dd3efea15787426660f90
e6d6711ad3551bfe13607c03d6870869b93408aca6cc8b94154c33b9e016a315
89df80f7a1f7d6a5a89adf57e3952cc18987882a08b8e0ad09c2e9c22839eee4
a2b4b251def35d9710bbf3ee205dc54a8e5b51608bef211bdf736a98f519e546
33e95d30202135c67fd14d5db5d5cdc175941e0759dcb032fae648c689ece454
09d00a6671b38dc6494e8fb6c548ae788329b3037b35aef191a5ef57b5e914b6
a0021920ca86cd7bf314110d066a0fa71df789bd576d680cc7d5d5acee276a82
458966c8587cb2163842980551e8af76e69c67abe47b5fd3dbdafcead4ab11e3
f5c6e97c3f591692d582eb5bee833de2b0545bb4d1845057681f19d9a20bcae7
22a3e2ce544323bd1b9099ebcbd710b950d1bcaf1b490c6401f54bf098ac08c4
69b1e42e1e3910118dccf22d9b7b3ea3358f24e92a3c6114c0267a9fcd2bf655
16b5d95a88b446604df961399ba1ceba59fc3212728f6a102c790d09b1361b13
4c0a4a980f19f27c3ceeaca54c43ad0f45d473a8e642ba41e2fd816214647d56
7f8ff072071d442d750afbe8ac68cf7377273aabd4df658b3b6a746534e293ca
73cd0d24db5f0a965d47ad767911faca199a4106daf4af4bffee63736df05683
4622dc6491d1a8809f1a9c067b3391150b2ad46266e676091028a5c655184740
de280840f76ee9ab09d897a902e803b244ce8f78e6b95c899d4fff942aa627b5
bf915cde7e6fbc62e68a70a1bf3c0eda0a4875bb71d17863d312bb165c9245f2
bedac8bf11341ef2a81d9568e5b7f80470f609cd57317acf7fd82058b4697394
b08699746c0bea4f55f71237279ca9a87e9af16ca7bd11b4ab2718508f538b8f
3a5cb4b3486c37480c04a089684bd8a6b5f15c3aed0ede61f0029303ed5eb025
29ac69c492ef9ec865e3acc01fc01ed8706b58716023a7e3ff9a34c1b8ef4a19
aa1341c8afdbb8aab733c306c67315cfc60ecf1d466d8bdc93db08cd5d70019a
df8e8162be414f4d45a274299261a76acec4ab71e8191ca20bacd5a41f3ff4b1
ff5f2428b5652ae0f1bf8167ad1a565f2971c1f01612e55ea8bf0f6e61cb9f6f
c12ba912870cdc2a15da145bbc651ebd018b003fef0bbf11112f73e4680b7146
a18d547f986ba9105c1aa07a6fac73f2369ded7cc197ca7956e329e7ea3c596d
57616b00fd49d5b897917dbcd3a792907cf030a388eefbb74ae02c35a7ef5991
48522d62ef524155c82f0576e7c87e77eb0e162e452f88272102f005792fa40d
70cad9bcfba46cdf9ce7dfcd8f14a2d1b6d3a84db52cd3312b5c8d4fc383f2c1
180eafe95baa1cb9624c0f2fdc5c2c39dafab4d6b139aed72f47feaae432fc58
ce0392ca6a0ef780b9ce5b138b5ce36ff4bfa952deaa3e43fc7ee04978d5265c
dd3d1de4bfefea338bb625be87fef6d378b39aa814f6e1e606040e9500ff7e0e
aebdba5df2c4dce92dafc757ea05f8730a25452d9f7950892a657aa5bdd43f78
b9d7fc40e8dd542298e7a5548dbec6b4d9b6acee6bcf08e0c29968ede060b773
215965c575cae60c08acab2b59f987e72b55187862412414f2df227aa3cf7e54
b8fe147f8252b05275653d566fb32c19698f6ff6cbb5a08147e15944f224d1e5
35de7aee6066de5774f739e294d21af76c039059b26acbd1fd318536b726831e
0dafe29819557ae608bd662d8a298f2da6da53348d44aa9323f7e5349658488c
ae446d18de36d60ec5f4ff31401f2f6f1458804c0f3e1549c72f0d9aa5f9f1fa
ddebfbae6712d19154e2c0be4bc5b15f7f1238d33eef62fb06b257b93e61f7bb
394a8333c2e946dbf4676c1a4c094459a207016ffcdbb5a60dd372df442a94f9
d33954d7602939792ab5a2328c9c0759fb9738873def4b39253c11c0424cd74f
fe60910f2eb54511609313234c5900c0abce296b0e09126c03cc258844e97cea
56135a4412c3cbea4e85a7162803651d18eadcf77b7a628968c073fa4511a0e9
1dbc776f7b31073b55d7976fdaccf49cd815ecc9a7e91bd069dd2eeefb1cadb4
c4dc56c5e7fe2658ec23e25960687e4ff44e901c52c52d4edc6ca90bef7435ab
c4b19b93777753e0f65c2cd4ed3c9e5d91500bff5db2db50d2c12e9840eba444
75dd1eeea2d49a9277c42814df28252e77345bf405152230104e44d36b2e8ca9
a2654cd908e8342aa696f2747f1c226f44c697452364bfd131053c82364c0328
581a6fe46028a4c1c8e5e6158b1e7f9752c780d77889e4584f2f3a88950975b1
54a1e4491ed7d3e2b93a0ef1353735b3150ea0aa7ddef3a1a252795c28d914e4
65c5db83811f86566d2baf5c898807f505732dfd80c56fa52f7359004f404295
4ffdd443d1058a5e5dce73778b322a0eef87c4750984a7193c9ca6b1c9d142f9
f1b1d152ee265bf6a7093ed1787e0350b18492ffd23f3df225c96b3846b0649d
df93c81f9b00058eeeaf97f245587466b8c5e2954014e40001bbf225533a20e4
41249001ac8ee5c55c7533a575f3a388d73a5737a5082b4404df6e21a0c1d44c
aa59906fd5d2a540441bc09fcbd606238fd53c699f3e8b26cbcde4fa37173268
c0908d0cc58c0eca7312db2d3fba19bc59887b34ebbf23e7f30aa2b384a222b4
4491ad542403e35cdcc5465100fd84f6cf483a9cf9cf950a4bc8899f239a8784
b929cf59e5d96a4bf8567edebce87ea14b78a64f7e4aa01ef757dbbbe4b1307d
7ff6dcc04451fcad2db3eaf7f9a7d697aac1677494ed9aed9d42481ce0fa88fd
0a6976a5663b169227a9ec3c037a4dfddac6177af0463959676725933b9f500e
4c057883393e42a444cc003e06c8231957ec4a9919c6359172aa1befa0f4d760
2a6e5fca30cf2e47af05bff6bb6c8fcecd050f976ee494e18725f32d5eb32fcc
3e0f9abdf4118c7158e45a58a8e3404c0e5f9ee0ad318902baaa3ee898cbc7e5
98711050ee09cca72a87746c6d467fcaf674884d6807bf19fd8a09304e1cd836
3a0a51616a3555b4fb75e88959a40328a92fa132547052dc1cd31a183b1e87b6
6c869d2450a5e0cbb86b3998bde7f9ecceb9f1eb0f19a33f88b8fcb5b0176d3b
bb1ec4fe311e280599d1c554ef295ffb2130d8a033ecdeffa6cfd7c48f88ab28
683f14413f576341304d8c51bc8e403ada9ec2eb971fad6a1013df36ba642bd3
2741d3ae3589298d2234741f8cd165949ce75aabb3298c9d36409b003cec1808
819c4cdf3814595146ba6a4d1bb9b2e7db7b78933535dc1babbb03f97643c904
46ecc5f8cbf483092348c3344da724d274e25e479625f2a9c9b3f075e737c2ad
e3b04eb8756a5c88bef35dfc4f11f8d0eced291d1685d1a422ca4acda694a9f7
ed77630af701e766552e38befc58b244d8d5f83696d177ff0a31e0c01955bb64
9d233438da4e262f01dd4f32b56ae167dfc80365fe482090772609c7be4b3fdc
edc705efa17648d32e09a1b1d3d1eb003b907bfc287460775e051a193da6a4c9
6c3c6662291102ac267b3d7de4b699e7c789ff1ba1d077aaa335da399c0be22c
def651967986239e8159c11536edf26dd9b82556fda6f58d9962205c29689840
d7c8c280f7c15565ecdb92d2f4d98d706102d613e1d2477c8de71cf9a3888d27
8ce45fee47a4f2798bb8be155d4b1368f681b402c721c11dc228b2056dc8098c
e889483c28b2927f59d939a2a3e2b54fec126834ec88ad9e88dcc117854e7832
bbe97d81cba48dcfc11536b8f0ec0bdcfaab23c6f76e2c67b112637af21a497a
13c7e745acd1c0c1b3b93a07626313deb4d8221b9cf4c4e212481f6136eb723f
f6a74f5add1cb1db2e4ac835f5f5485d65370239ddffb62c76b8eba4c0c5c172
8dbb5c24ca395f1930cb8103742c3544bd42a28436a43fd2e69ef2273a50231f
f44c739c2d575218cffe51bf32abd7fc41cf782796b1e4b8f1b3a61c7a586525
294ba377b7239536f02040e9b6b1958ed1dbb6507f0adfbf97d6706b76a3049a
bce76d3ce23c4aee5b525ae37e160c0695a5faa046fbbcfec24b9c67c7f9552b
edb0bbc3d163982339c404ad61be381c6d18b0c21d0375178894e5a63a5c0252
5f7b84d0ef4de5c9822c465c2b06b31e58509fda61bd117a7232e7fe024c087b
89765bc60d463b57655803ccaa147a5d5e02bccb1245a8de06700d3364078851
6d5aa54d3fed2b8a6562fccd756b3a4abb718ebe8f9facf3bfcccfac3acaa5f9
6f1d762685b15ab5a991c27507f5ed24fa6190893567d9dbfdab2db78979ff23
bc275fa455d269d4be8ea5d4716fa2daace8afecab45bc939f506ac956858218
3aa6275edddfd44cb62235c88234bcaad3e1e9d4c4a0188b939192abffcf9ab4
79ff535646cf2cf450336da1dd4d640befbe564f0d50b8025a55f2d2b1e519ad
3dcda821c3a78095fdca79eba5cdbb622728a7160d9f67151997734fab3a6663
e3570433055210e6a91a753757a97c3087a977d9dbcbeff84d0c53bc53f6117e
e25aede5761120a04b431efcd36541a21a8721bd5a77f3ca510ebe1cd55a0b7b
c7d8ebb2650025e4e0dadd16715d8d84482248041989e7c0d6a001a9742b860c
f423d511c233c15f3695226dfab7e2defa14869bb007d18433e7a9680f82e498
e57b7af0b6a06666d707baaf13a7ba0d09deb66c48d0d4a83331baf7216ade0d
1ac5f456fa777bdf1a3aeeba8307101f0891569e9d597165f0cef76010d02808
526d5822991049063e33e04b90f12091c71dced55e89fefdb21161747ec94e26
c63c92120671e8e96249f163bf8e58a9be61fa231d28feea0e6c9b10a04e3349
73b6f786bfcf3f7e70d4071a52c9951d29ac7f5f8a776a199d2a15f44cea8190
d6cbc79a4d676c899e37d49c5f20d850eece6515925b05ebb8457eed9ed6cdb9
f8ba1203827e95bce5aef6434840c5f50420a6452ec6146adcd40ee1532b0e30
927086a5f15cd3b0d7ecb64a760e56624c43c1137ee289fa0e662020ccc7de4e
f844fe8090b82781ec6eb1495ac11f65309af9ccabb8b43c1e2097152ee3d168
3abaa644ddb8549b82ca88f95f58948db6badf4b2a07f154b83e2feb6635b59c
d33be4e483e2630ad2cdb2335d6cfb14e26721cd80d82df01b7f719c04b48fab
14524fdf1e0f05a62d880b7b5110f4029b7cd81eda0d8bf4df08973b37f8faa7
2b84636669ef9be7f9545bb3552c738b8e7b525c785492af451437cda7f28c23
a9782256d8a528166ea401f156b394965edc7265ed7bed794726a830c5979078
8247ceb740b481118881ed9c4698648c947fc8cf167daf957a0745c58c25dc46
adfbee06b4ba82074cd3a9d31c08e8c8ead2bf5d4eff32717aae7f301cbfe91a
0df35fd95bcc3f90448a5e044b77e4ed2a6dcc3c40e140a32022fc1b70f0f560
0e3428272101a379e1599ad9504fd7967eeb34fa94e7ac2df5289f54ebf0c7dd
372ca2ee57ed3cb44bff1ed572d8d8a25cb79efc2606504966d7d4a2a49daf52
69c10670ebf16d2a24878f7f63736cf3cf55d3828ee5af1b6cade498ee463f3f
a5ce13c0419da176eaa50548d83e41fab994b577ac316380d711d8efc0be983e
068afa0451ad52932fb735d14218e37ce4b46520efc68d256badca59b6306e9a
6b48386018aab178b863c4114b92d9a2ce9f8b94e26accc9f1d10cca69a341da
a7546a9d392a83e62a58288dd7b57b1a52522f3f9ea497ae87586332aa1df644
1f10b1508c40a51849a229c52cf464c83d5dc9c5693d89b6494bf8d9df1a3015
8042068db8a8aa4568f0d1e9cd66328117077d6333f8afd37fa3c1cca97ce4a6
1dc316666a17ba695cac87d0d9520348bb084d800da7446cf49d5c16fe3d0d51
710d0c5ce5cb72f6289abca766589631aa919f0ab4b3291e927ce2daf6d23c89
2ed2f87cd6182b4b29a45974f06c24f8162712cb09604838d75d6197033ab95f
e5eecb6c2f0b885bb1297b59332d3b8ba81dfaac7559af223cfd258b1940fabc
c337ef78f7888726e7977c842d4ec32452b109d8c32a02bbfa6c1831c163a497
134cbf456ca126a792ae1aaf76a5d1ab01865c6b4fe16271471531fe070cf5bc
a764df92bd9d8da2eb15d9a6e7b9750299743e899867d615f97380e5994828bc
2a1070b34759eccc852eb6ec0a05be68e9e7bfadbbc073c39f539bd6948bfb3c
5c8d9ff2c70db44cc8bd1d6e502e53d8ead180a2d4660ca8c883e982008a9f83
939538626d5c1f88310a5952068084cb24ccac05a730307ec99afd101533832f
4144f5d4d58f49262327ca57dc44e18fd3f1404b807248b9140a388d656ed024
e8d12a8c99a0704f4bad2324e7c87a038b7d559818093e45191954fd80302b27
1f4ca42108602f83cd3bfe6081693a4401405a3a319bbf82db7271e4f636ee27
6f0ffa5098c670184b33ed3403ddeaa2e6e284b499641ae60e8e0cc86d4b4944
f23df6cd99a1d8db240fc8e58d60b913c1688dac288418ec3c2e4832cf1d03b3
a7192b46dda350a26537483939f41441a7b2c960c2aee3a42c3ac5c46fc99df6
db76f46ffe94d156b3d53842b0b2319054a241267dd0872fcaabfa1697d93897
47dbeedfb0f3b45ea8f4d3150bf9dd68ca9f595785f6896e1453057a4b2213fd
9d6873d9e10af93f7591474661247a86d1dacb7820fc17169bea21b2cc5547f2
a09c6ad1d25847dd3944ca2660d22aa87d1a2b6bce6b5edd977ec3a62776c4c2
f6517e59704f58051edac1f41900348937153aac3fd9288a12d2457052350234
35953439a6e2193aeee8d87ff1020968a7512a62ac15066a0c3d12782adbb6b7
eec7f0b66dafd3b55d980845383860e6eec65b2d3b15fed6e2af48051c42e086
dce46562821cbca01ffadf108728f267eb1ba3562d6b041ee680afb41a56379e
cc323776b2fa066ee454f8eb4cd1ea7c61700d87f4c82b582fa3cdacb9a330a4
61960a84cf55a9f32ea1b50ea8845621e1aa89a5bd68c43c188ceebadca69d44
9aedcb1fc443ebed8121e4c7460f7a2c5e016b783171a63ed9ad45e4a63a08c8
5992903a5c249d6206f084c10314c74b40d674f9c711c84538bcf319edde817c
086b4c6299b7757037b649c5798a812d8e8b0d5af6b770856fee1ff3c4a8fb2e
30605224fcfec92d1ac26455d653c6ef2c4e7be4f85f77b2ba4eba05357f1c94
3dd059e4cd8fc9831aae080461c19adb51051b76a4ec66f161c04d44bf6d2834
c4ac483cc890d0cf19f05c7bae84ef70d81a4b2360d7ccb94e0fdf63d9e8d850
5a38c80dbcba2bf77fdab95e5574f533fef3cd295a28b4e3e899adc023f9deab
4f6be3ebae91a51d7b3f63ac28786a7d262b34263c2419c7017737f6b46696d3
c83a00df8c7e886fbb620eb6e45ac253c8b903e32fa3e0118d4edcfabf355b15
a37b0a3b3ff7468c84b124597c4353fd52a5e3672801c618ba0ee9d1d2cb5911
9c48b7074f4e2a37a40969532481dbd6abf1f242912be241216d61303264cd37
7159f112c6b526397240382d45b7c8dc958b48a411fb1c5df91d8c0c2b691d24
c72dca2513742fa9b6180de0037842a7ba676565435fb6af9c356af713f8bc69
30bae747ab1fe98ac8259f2b925e7f5ceedb3f67bf40558496b377c550236a7f
7adcbd07f708100bbc7f335ab2153297f307e6c48e1d77e834c25cba03d7f6ed
e97bb8f5cf7436a943f544dff4ef9de8f3d5bf4ef658983e3e2e420c94084785
5e63f3fd234bd78e8528bc9d511893ff0e4cb2fed01f51d9f59be86c201f560d
e3368650abc14be9e11156c6e4d44e92a39a9d333ac4b37c442504e4bb247f9e
93913b9c18fa395e5ceba9c3241b0d40b42eed438ceb01c76d604671b10be4b4
13a9a61d9a278cd460d4f1a7316c6ee609b7342cf71a8dc0500c41b56285d9e2
5fe5f8916ebfc9ef3247e75f8d5a212193d0cd6263c1924096a753539ea47d2d
caa0cd01a88149d409bbbf42b7064434e80a381db75bedda2660d596f752663d
5936affbdfad3f7777b2472d852d2ae1818ac8b0865f881740b6f738c3dd8ba2
9d9ce304f88a9ac9289dd8413bc1f48336eaabead83acece5e8ea7cb6a250095
0f0ed1c4b057e6a7153cd9be1267176dc14e641e0ba58fde5895f39582917ac4
f200332291594518d30a9ad95a32c4c3003295736d92c48de75d90b36d6c3944
31b4ddcd3dc19b6cfc2a3b67a6b600378d4ba1a4874225593dcce5e2f10e39c9
9f709aaf6fe5f1dd8b81255a1308644daeb07254830163830a8f2f71ee4e13a6
c031f197373a98d39fde294c5fbc376147b6d1b0f0da8cebb4da6a6fe17b9e89
3838ccbd3ced0a36b74e01432e5dfa353a2ddd31ccb1d2a7d1050a77b08e0813
3f8b949f11f4c677e36cb0eecf61035bf4f1b9a7aceeb7b9fdbf0ba4e7e258de
bdb7e6bc90c7a4e1b081139a33df0214b1796a65fdbc69b3b3b552b973790891
f18f9bbe3945aafbc99d9c76fe0993e91b634099016e9540512bb999f1b560f1
aaf2f65a8cd30dc92e5f14bc0c90dc1682feb6fec7c234fe78487b86e1f98af8
cd65322adc4cff5bf6d2d90fe832ff1d9d2ecad055b471487deb5190b6984b1b
3fecf6fb699d6ca30de552f45eadacc9811b4ce33b78b1e9611ba6ae8bf94299
303b97681769384b78a72487474562f22350a532270858e74a11f11d48887799
562b2bab5eae77a6fd3fe2154f880acaf9665980ab700091a5505bc1ff6eeac5
0926427b62c0562f224bd4a6380815e274c5486c2019d30e38ab47850de88715
0d3ff1334085977c4b206d6b82071a738f576bca8ee138355407b38aaef7021f
426c8fca115e1974d2471e38c9e16aa7f113eec0c57ee1fe0d05a69e8d425b1d
57307656b608ecc720b6c3884aeb5029d29fa46ef61ada6bcabda39ec8448db2
543e8fa4258c89c5933de0190d9f92cc4186e93c6c21c7832b22c72865694bef
15aca6af4cf47343fa209cca5d7f0c094caebb58a5eb69cf821fb3374598eeed
454c4d609a88d82813bc630ec56b098f0023d1952fe647ebbf2a65e7a3d247b5
7dee37bff4777970374bf17b4f5a423a18e2b12e501688450570d11ad67dce43
4b1dc11e37d17968e5615eb9a1da0697f7105512dffb603d11c4fae627a0b016
eb10ab2efa64ff2aaff68d62e4e8837755e3c265fce5bb4dd7381dd78b139d6b
97c1b8576fa2d3dfbf9b3dff82efcb4059018bf5ca437fed209662bd8e22df8f
973d2ebead07e0c3552247ab7934fab8667b0f3b0de0957e6ab3a0634d03e40d
33dead0647dc52ff9aa99437c948bb35d11f006e28d50ba5c0638808a115e6ba
10a38903e45528d2876de1df55d9eba88e2f0a6c28672e66e166bb14d674fa37
b4f6f686970710dc9a03a646683d4d991b52efea30f8da8ed913d4a4610d2abe
703e4d6f13db2698be7dd86b791c28484008d9fe93397400f8ed115cbb4486e9
58fc38cfac4b80c27953726c91c2c702fd114bf6ed7185794cb3c63b1110547c
434c585399e5098e6ca423455fac737569e2464a6c8e0b9f92fdd3dada8ad794
212f79416597c2fa16feb4c13fcbba5cd5e4482329f2aa7a3f45d62382858d4e
756ddc39a70bf364eb4506e6a12c695a01eb157145f1382b0910e94499629e5e
6012e33a04ad33a9a1842b4624cbc19c7a197812dbbf3003dde16fd2f7d3a1a8
5763896a587f0e567ba16e5b74d26619ed0253071d271316c0406a094b16a054
c339059f4dd7cb87008a6ff14eac0641bd3e3390151089c4e72f2b4466f95059
64a4436891e373e6b089c58aedc1ab72ff95016baaf19b706cc3d3e14d8e267f
83ff58f95c0b23ca600425b9717067d4de48b9087e835ccf72d8b09df38924e1
b8e6b5129d6dc9786185267205d88cf8decde889067a6a7c6625b7cbb037f809
b8f4700d74914ef058949f626566a8d4c0ff585c8a33ad3e5bf5286b4a757964
d5f5a3af2d1946eeba5e2627a61e9d71f1ce021cc5c2ec30f41787c6796c0dde
7a30f8597c92d8c4557a24e64e30a3c276ade55e5fc15ef9760692ff934150c3
37c079abf5ad91d8640a3d2a25bc565e29a7f123aaae81162331f1428c70f70b
87a094cfddf6f03832bda762d9a3b66a7d5ee24e7ce4c443952cac0853222cf6
8604dad4d2245435da20f139c907741a07a7b7782276558cf933e48b0be2b917
6867ada77c4873590aa80a287d1d76f973c999905dfb980718899f2d43087e15
f4bc30282a85116f6079f2a31b3d52c6cb80c679f91749a1a01c576bd9a29014
79d20cd84434e0dbfc260275118d9a6dcc61735263119792a03c9cdb5331a0e4
5c98146cc9f6e75e983e4c64f7e5497cc285c36c39615ee9dce85f048edfc8ea
51d0838b0c055ac597118867adb5a701ef05a1e8e1630814c51609775fbe3b1c
47b8d42b45bb7eeabd284f94b4a58eb226844db529d77aaafe5858989c7a41d5
7d945227058471dc30bb5c2441fbea1b815095d552370e285d02f79e488883ac
91d8b332fd3142dc24bd5eb50656e0434fa1a4e2a10df9add3416b3346f2b9cc
cc14884c340d62cc9b2a5f11303a8854eff086104c031fd5f32f1f3761f2ad39
4676c058ea63d7ebc1dce62d74e2b8c736dd27c8f080e30f7675817a4fa5cd72
f8379d80bf66691142480e9d2ce0d7a2618d8e3845460b5486360dd0960ef566
85b8ea9e4476f3729ec6039d263eacfc4d98fb8a41e86c51c317d2659a284046
5f5405c610f691c8f4a5e6adefa697bc616048c114d5f4396ab88787680ed57d
4425e1e1a4fd08ae54eafa3b58271f8c7a9ce05c092099c06703a181c612eec5
7410e9fb030608358a7eb6b124a3d9bc751c35cda860ec69aef4ced227018847
6893f3ba40d8d2cdcc0a7200d517d20a666dc989f4959eeb3877495c4362e36f
966971dd73bc6b385b53599cc03d17256298fab4fc85dbcf5267c7370a9dbeac
f4061e04d634cd75a32993e2c8a01f5771e840b75f7fc4a4d44ca5fa5f6291df
67030cbf53826ead549976589f1d8662323690c9e004b12ef2799de476b00f5f
7d5c3e3feb05c64e06373d4a4a6c6e1263e1e859c26e964d4e4f23129ec8434f
cf9dc1a1740804d86f2f6d2894d6d91c1a1e64d03f843e756e22853cfb18419c
847622dc5a4c602d9000c5d03e8e5c895bf336c13d9f5f8742b3635c217068fc
4b9acf9664339f95aeaa7dc89ddf76397b67a241b527950906f1be447040dd49
191e6d436f77ef9a775436ae0707f9a0bf004f3a12ec4a015be22472bf1a9286
cbe15ee14d0370f899a5367fcdc03ea17ca03b8b9bb65ec5c15207f53b871a72
3a6372c7bacd7878fb904354bf6ea98167ec8bcebc77460e2389f57f6dd7f89b
19b4bc443b43021397eb2f05baaa12babb62f7fc4b0f4176a8db3824d8ddad2e
71951f10f1ebfab969475a100b11610793ccdf9496e7d06bb9a4032f5f8dca54
2d750b8e61be9ce3a653d10dc04b3cc403057ccf973deb565c6ff125c1e3041f
e5e7f093046e4b212731d6cddbea73b1b7662b12d7736b92f8d9c815f73bc1f6
82dbd204b24d7899397cb147264e7412baaf71e67fc8adcbe4f388a0d6dbee4e
26b2f09cbd921ae365473ba3aef20f979c25ad71a8bbd4b77a82597984f36377
92b31abe4b47cc1a8bdf3584dc25f56a4e0b1b673e55a3a0ba7a0bcd3301be1f
a6c90942d0c67c431564a7e4f4eca4de1d30e83be7e3f7b4f1903df1e0b0e71e
9694dc217f1893fa574793c9ec2175f6d36cec88f084353928ba3d750de8ce8b
d89aacef10fa59a861a2a4c82f3c33dfc46d91b99a1397050ac4c99f1d233faa
a190d3c9cb577e8d045dcd11715232127cfef11e22b5863b06837cb464c9c981
d9d3621e0d770ae135a0ae60572f367a8cd3f51a869aa6ea58ff4768ab9dce8b
a0f0bbb92782b5efa140bc22f548d03fcc0416a54fb2262787f9712e33eab3b6
34a902dd4ebffb255790800f6b2f0010363c674790dfd96bdab4983c36abc9cb
571ffea9e16ec96a565d03f2af2437232ad66ba09e7e4295aa75910f50220219
e80eb9ec2b44664679275ff8810ae19485fb531fa7af0c0a7ffb12beec065fc3
39fa8ce1b850fc17b8a3ca4b038e29658d2d9850ff08b60cc7a4da87ad2f3481
46a69ee03939bfc77bdfe8f19d4901d9d10342a30b6ca65722776491c0e06a6f
d2f84589d5f70c9280f3fd0df3a1ebcffeed1ab52a33457d20c100a56d34d509
5d1da85fea8041c1f7af310a6b597037fa7054ed0f1d097d56940b98d904019f
ee5800b49ac2535baf15434f53050eb9be4fb500a053083ac1ed26540747c826
313c4fbc150dc2ae413323efd7555f72731d61381a8fb0f1aeb075af5c8a69ff
355724a9a6e028757da191946c11886153dfad1078ad2cfe6dc597e1c4616d4a
fd967d040521faae29bf005ace207ff825f2c82208d9f155a19d95dafa99838c
151c8611820d9a443a032361be1aac9cd5df354f29ad26a412ec59860a289fdf
12c6ec6ea58a97e181ef570e92008b08ea8053f6f4c665ec3a60f3e22c104eb5
3e1a3b2228da40577845ef6a97c370ffa2d9f2155d926a5f29c41339f0c8bc80
ada1b8b2a125ad1b945063e5004836199e7131fd9f98ec8e25bae4444d8c14ef
edcec188acc64ed10c02c9817a1c2e6c4e84a278dfb162202a62f36fc7f0e05e
fd394b4f39934c6fb2352a5b6dff8386a51888f2da9f627552dd6a9da10f0a32
b16ed9564276ad2f9a83af2ba519cd72e4f209100ada6215c90ff1c72ba3d138
f73b1b40fca4148199ffe6506e4ed761b94f4b89144c9277f6e1f08eb36af2a3
954edff6b40fad0618d1729e41fb7a7f89eb8428c8f6ea820e60e5a3226f50bc
e8145a9aa67af81a49f15abd40c432eab6a9c9c8f318c3714743e6e29d037bb3
bba423956bef32b265ff05f2149589e8feb16ab9e0aad2002e34609e5825a87c
ea2d396b396917db4c2c659388c24c9a3228ae0518c365ebbcf9267469c139f0
0bd1e15cabbd5b0504bdb9152d88af3b421e24790a10592df6a86015ce48ffa3
224600f33086d506cc636f0a062e1a7601372f5d5a5db0c69b7a288e085e5a38
7289ca690f2e52e7009fb3f300e63134d39c0c5fc44177cf90f5ceb94466267f
7f839b7cd5e118dc6886237f1f78864207848bc16b0cc6e235976148ed36962d
541292da58471977933aa9c9e19308cd6b6a68487d459073d7a941e94e3df2d9
7e31fab6b9012b2e881bdf577b918fbea80ef124702386e51aee8230003833fd
def936cde975a6021944f98bcf0db43e6211329bb9e62098bca89aed0e0567e9
f5e1012abbbbc7f4dca8870089aa233903a09a5710b598e5592197adab8f9cd1
15668f3fb8247c1b3465c9efe18da2bc828dfe2172599ac50c9f81b965b58669
8718134a1820bb70a82a4a966f67e60d2a98f5f45fc61e4814fd39e091276dc4
6a85d93d9b210b59dd3848ddad51539ed741963ca4c595bccdc1603b720a3047
6bb2d0bb74cc15abb541c6b2ed252f44ea12fe5e51e35075f4f85cf9bdffc098
542854752299a1f5eab8e89ee526837de89a2301dc3228fd1654863c57a754e0
2e5e0755a5d3551146ccad765b68815afa3f9bd795dcc1449047c231aa7bf522
c55f07d6c3e186f4de5b2183b44fc3ec9d0974ad81e04d8fe8b01251fb8e8a16
585ab7e3164f701a2ab52c520302e37990148cbc7ee9149ed3014934aae3c5cc
88ccd0c5812539aca4565bd0841e3dae57390853c0646571b18c58fe5be7e5e4
5706f89f54bbdcc0ca0d0dd0137667702367fb3f31937cc4058e5e395a440321
84d7f7145781ee767874179fa42acd3ed6a209e046aca203020ab5eb1b74bf75
f14e53b34f5372540a47bf18c5e65d54cdbd7bd60f074ea889e256dd330bcba6
4298cec5a67b0ea8642751c7fff39406ef62a416a359434fbed8d84ce0e4c770
940018f202cd72cf5dc82133e9cba19de55fbeea274cb86d19b1ec2a8f00e9ec
c655cb975ea25bf63c015bd3fb108fe4bb5b5180df057860a695c8435dde52e2
df451c4b1c922b7b22dfa8b4795621ac7b8beafcc41f6244700c8d60543a7432
1cdc8f567f09ff7f656786f666e333b89d409f98089ae3756ff2e4dd5636ecca
75d2d327a26a4da97a267042df9e5344249e46cd85d6474675877867d55c5d04
2d88d33bc94b52c1f22867ed2eca2a469270f08dd7c307a8d642e3fb76972d17
14a7c9f34070834e7d854838367741efbc44a90e5e974c761b0eb0438d958c14
b5ad80fcca87a638202343cfc59b31e54f8913a070a8855f28fcd8817bb424be
e0a6a412a8400c3f534e5a49b49ae5d0cddac7ea2c0b4978c617116c20d07d55
19a8d53f9206576425a0055f798975e4133c354bab530280d0eaa3b46d0dede5
6644602a3a1edbed19a5d3dbebe219be7e68d5b2deb4fceec86936b63cd9d75c
2a16f15167a26ed3f474695b4f22875b7ce88838560b859c4724bb3c0c83b9c1
b9306ebbe5a73f037b049445efc1ca9a875bfdd24d03b1f8414410049be76a20
c6c8bcf4cac35746d58bf9ba7b5412a71cc945acec7176059a691080a2d104ec
71ab9088fb48c71c5abcdf6a9ff60f37e260d371ad9f05b1e13b8bdad34129b9
e54784671fdea95a5df25285455c2d12dae7fb9aa38fe1977c19a109ad5f5f25
637d0c9f5d1f0b635f28fa023e958b4108e1ee6cb24ba0e7e389d2836acd0bbc
5f2c85a2ef13d9a642ad4f8e53cef4d7bb929aff7938adf247eb7543a9ad0cb2
77fba0deb8e906183f54f87edb630228fdfddc559f2c91583b023d2fe899ff9c
6a0ce34c0cd6edee6184565f4da448897fba6ef4dff116181b105982d1557d03
6f7b1e69158af556fed531ddef6ea5a0bcf2afc1611c1fee5ceb1e37f32010d8
6786116491ce7832e2346e3cdd5a1ff78bb6b972fee59f457f59932e2e0bc317
8ee8bdb82dc2b3d8e5c501c937ecfc3f39976766a347334f1b5cf5006d4c967e
4d8f8b97f32b2c2fac9ba79f0481edeea8649a4232732b2743502c343449bc05
b85dcfd2cf2a6ef891b02440b5fb466bf072809ac0b82d9af161c5f02dbcaf11
6bff68ad73c65c32d5809c70742ea436018db565a0a918919ad5cb3be0a64cff
7f97c2505bac3077b4aad6d56b533728f0d06f6f773c04dabaf6676afc1a269c
88a1e4dda5b0fee8cb395f7d18f8a1685bbf79fa09841619275f4cc964e54e82
b9da6df2f8979bf5235d924b9a6888c1c2082ea68155c92d5328f07061d977f6
e587e615a717a68a1cab79d94225bdb5715a189df4184e4fe710313b7cfa4481
7f258239cc41e9c66fcdd87d18d354b8c6135941618ac48bca9eceabe1b75594
0a568fe58e421ba93ce86d0160b1fea6f891726a7a662978bc9a8fedb9da7b1b
4d57680e67390760e2d4611620025ac851b1feb9a67571eb27474e33ce9c8846
7d4e3553fedb7ada1de882113fa80bbc52da9d9d4bf43dee165574b66f363464
31902cb08ebadda45bfb31eeabc2b07e3da801f409a68ab85e99e74401648f17
1104e70d4001724e7cad8d067b63783c9b2d9e9edfb41330f290caa7097d5c0d
15f375259cd6cf013c788d529502c4cfb73bc0add7d11f729479528b576d14ed
93db3b761c0903915d65af8f02fe1cc20b0105bfa6bb1495f29b7ea6404b1ca3
ce2743fd6ee438bcb23bd944949d79dadc88a1d0d6aa761e60fce1dc00249f5f
784c91216e230938063a4b54049d2baea08728c19432c3809e5bc1146b890453
36b6a3cea7ab8fcd8e70fa3e43cf77c500473a3117290b87ee9ee42008ce2939
40ee48de77be0097e6b658d0c77025976f73e5faf4e47bdb4ffecfa92ada572c
db1bef7e5ae4b7f2399eb1c9a8b6541da7706826375403148a8b3afb6f3df357
d5fa8af559636c60077331ea27119b854c8b60893637813b13c4554b419857a1
d1abac8db106912382471e9e2c8788161e528cb166f62f8ef43dadfb572f8bc7
61e7546a4cf4cf989a9b995f7020df792111a4b71355618e17efbcc874141895
0a3c9de27e0ca831dd8303f71ad27784aa0a01f1a163d6b6579f7d6eba1553f7
4b4d573af95eabca7016326f478b32f5f4a8d370bdaa99cddca0f30ea4c3c843
82b8fdd50777fbc2c48fa5fbd8b1adcaa9d07ba7d17f809126d418618bc4fb12
805f67e47b865a0badcb4b3159e43a4e53f55c6f9d1cd1e0519b6246fc723f7a
48a9f58a33af4b13747a569d3f323b04cc6ac695804885f8b55aa1b436cb5466
d93c28b835e833a7fb878326ea0fb9d4d162032bae16c8976ec314dcd6b3dfdd
cfb0b5da12b6e8a9158f57ca620bd4e17950790c2f186ebdee6236c44a05dd04
9e0d135412cc6c725960322bc2684358c6e97cbd761d47836ae55ddc1cba0062
f603ed8982419925cf6d15f6eb3f2d3922b11c506c78d223f2af3d14ba657bd8
ee40fc219bd6c89fd9622e7b4248903b088a0dbc05dc74dfa600ac88153ea4fd
28db9a5bb36a62fbae5762d282b0c7a695cb963a89a96f66fe8104c21983a669
dc559dde0792ea9075871aaee85e92ff946ff94f3709b7d7e6aed9b1be3c89bb
8f4811af24025c8bd3d63f045e823a89db0291762e793c876f0845567dced126
932b242eaaaf872644f6345330c688af125dbb4d9487124f09331aa0c2fb3e93
5f8d86cf205d5f0a978d3fe40dc874c81e740ddd08ca76223e507e44d12dd801
ad4ac340b853313f79aa044cf02b798eb76dbd2e4fa37d60531737fdce35d69e
2b91a4618d6465a5b31a28e70e1d3eb860a9cb351178311e6eb15e2926dfa6e3
fd55d206a239748254a41af6f344c59453ced8cc107233790a1e69e4faa28a19
3f478cd296ea9c382a26c4ac1593ad1fbbeaad37d8979bf6eeb54695a2208a95
8031a2466323e455d3f78db01723965cc93c384064aedb64353b89b6a66b014c
13b56b9a74d101abe2a3ba140b631ff29abf77480f20dae8c2cdeab09477eadb
3f9ba7a2060ec2deb24d71f82ad2ced7a62d9b095659a0d3ddb0ac4422948310
afee9a07f85cd037bb36c54a0c1f434dc69bc2ebf0c630faad01a45b1213098c
ebb04313f64f7de99b36bc5ee766a61fefed21b050fc1a251cb0d910c00cd6d5
fe84136d15fd4df7231ebfc08f46c8b8b6180779a50e5b0e00ca971e3aabadf7
~~~

## SLH-DSA-SHAKE-256s Signature {#full-shake}

~~~
42848ec80238238a318645fc41aaaae4ac8ded2be9738f807bd9716d7da8a4aa
0760b7a8655ff05a69bd74c0a62bd5df4978dcf18adc1498728370de9df69e9b
8b826dffc329219a383abeec1406396b97d8f7705e6d786d716cd43b94472868
1666548e7c863a37850d800c88db6fe8a73bd828a3bf0dbd077556ef6cec1450
01bbf44d954150823b1942c3f590345f4e614660687696ed8e9b2a417704dcfc
2ffa0d23ef1bb2add7431ac4d02ce85162f3f65533b768d2c851b95da46c8e1d
1dd6510735e3a46957151ce3b95bf02fedeb82b06dcbf9b0e1402af80a80204c
d8cd4a189d119281c73270668ed5ba59ba34468959888babd74a8c523efb03c1
088335d844c3fc4808dd2030d44f787128d4f316942152821d3ac61ad707afde
17b77b7a8092ce8615475b549dc4242d1cf5ce6e36c1f6e501721e326589694e
fe383e554ed2933f4c382c5cdee1ca44be03f2b521d956f0fae8adfe984b5073
5614b4dc3055abd8c8fcfb01d255e2b81b7426ecfc2674a52ad469370e26abef
b0f594dc266936ebda86e396323a4ba20aac7ff9bd847d4f9b0afd2c5128cb06
53d8d97b87d31fc471bdbf02cb1491ee9150ba8a0979c655af20bc438cf04ae0
77a70e8e0db2ec002001fc9e31aff8d8d20d8e908dc33ce76d5e6514ee2996e3
be262a5f17c87ddb372af90264721e9459fc5eb82fddc7e88e57ed88a693a7ef
71792b09f74faca238aed121192f52e58872f7bbc0103a155132613be0dc8289
6edf4885ef5e270c9d7cbfe7590f4b88f64056454ba10e1e396bb5f5f40d32fe
2fbfc9895e9590a3fa9966573eb3d17020e082fb19b071e29d28a44d92327d37
596f6c988dbda3d4720167ca00592d9f95ce4d3534c00a4bf5883a1be55bfdad
a43fb6aa72d24d89c368c0127edfea78c48f04b7d3b831c056d0f7889e49887a
4936a54f51653457c5134c5a4f1abb0f15fe236d69ada67172a4e622f9ec88a9
510b881c76b06a9c334fa0bff2052ed2939eb7905d18db547b63ef2787ac0d02
6e95e344a89f49f8193efeb3bdc82847a094d0d692b0330d74b694360e8e6ec7
4e81781a02881f670288874931b207bab9660d84999f602ce2dcde49bf3320a6
65dccb1bdd1b1c24f053431fe55c16ddecc41f9f9fb1ee635e8df4978dbac716
86d416671ddd8d5e672a44b91529ba74388cf8b3ae00fb6cb11ba73dbfb19c31
3950de5e24dff1791e2b661662d92d73f714b330576021943fc575e5ac8d5a82
654f457e59d01769f42cf2a9f9e139409d911302ad750ac25a3d801c96709c6b
cd0946d4201eba1680e6dbbbb0fd3745795c641af52e5771ed1bdced98a54b25
318be23a437638690c18ddda8d0e4c131968775e66ea178eff2fd3851c3de814
038e983f0a671b66626a49dfb21e3939bed76792378f8ffe725b4433472dc2a9
8663b2f05170f5962cc0f45c8149be137ae118269040dd5d4fcdabb87e1cee11
4889e1c6cdbbea096d1171e3e6ec83fd9fff568fec1bd2069199c86d563fa2db
e29909a41a23d563339df669ebc4d61c3e9284b01d6064d2949f2167319a8204
81a60c568242a1527c6399c50e1245dde54ec46e6b426dcf91f2913d5e6ab696
4e078c7bc38c498cfb0575a0243b2a3ec6622c0e98e17b8aa4c42293b0d1bcc6
1dd47c3e15480e0f29f14e75c1a35ab58aa6511958b8342a02fe6b1f5f38ef9c
11afce7f8496185b25b7eea2df5ba4a7e6c5b684337c023c7210f302a7368dca
a65ef586c65ee2299c67cb17a09d372e2165958735b151142b55d868ccb1687b
cfe0f1d03541ef48d4bac38d8519b8963d3651c55706e00d4f6a46c202e16bde
9cd01d55996cf424d366e5bde80210cba228f6937915be5bd2584d254c2683f4
0ddaf23ea227588e79ffd03a4d9becdbd0e0b8f02c1ef134f2de6f6a53e51697
f0014104c18e29bd0dac3f5c8ff070ad8896a9c31e40aa004d9ceab27502a79d
d698ec04a40c969b40b2439bfad5654a41a3a430cb3687970662d41eb7d897fc
ecd437d2b04c6f49dc5c1e6ac11ff6fab928e98f734b896944a63d8a63ff187f
5975529a66ed6a5cff2a46d0535643b1c128c929edd344d99be07aeca66aabe0
5a93e9253ae172afebc0ccb35fac1eeb95550629721b040e0ce58e34dcccf8cb
e49dcb9177760c1a0878cddf4d4bc4a5824936037878003e586d535a8e823126
98f6a76dd9685a958cc655605ad1fbda32a91814ac51a31b505e486a6a1d474d
e6997736a4bff57751c4440d2538088ddc5c977b0f85754ee1e01887f63fa3c3
0c7e28f35566ed718e3e8aeeb32433e90912b061bddd9b61f9685af1c181982d
e56213b0e7071554a16c62f4de55bda46abbcc4ace08d475025d38687cabd16e
be00b56f805aed524014e13e61105b4128a7e07a6e1c548895741e9fba358d7c
327f626b2c804baccaa559a62fce3fa68b2acf35378cd95b1b811d4e8d1b027a
ad9e8950c05639df70b0fdf750fc97d1cfeb3f77600ad8f815d05c5c7137f6e0
2a2e556421aea4377df240ff67f5286bf41e2b0bef31c4cb3dce2c2ab4955440
fc680f7e304c65234a5e56f927f2d98260c549b2d32efde2a5fc421175d7bdfb
c043b6ef6cb961d8321453e36723530bda12a6222e3ca7398e780445c434c3ba
f84827b9533fc92859d8b0e377211b09fd6ef30e9ac4ceb7dacc5faf3bc6433c
96725c22b5be29c7e9b0a4d2f977c5095934f136011aae41571404bd539cbb18
4256942fb3691df8490f397673cbed69340db107532d8f8524412aabb8b44d5b
99edd38639c05339c0e2126e4c2ef2bb7792b4c2b17b9656dd0f22fe391dd125
3807c22a7cb9d83654a89e008f8cd94047a1ecf9fcc435294fbc13961c4597d8
d8337748565b0fb658c370201307a040a6e555b984a69461a656516339a314bd
50009f82f35aa29d2e5d97a760f73c9d13a9078b4ef67c8cf4966347020b51e6
53ce7647950943f19358462cdcf156f8ad586294f3bbb581167a7fde06eafe99
c786bb7df9edcd4b2c241db3de21b11f198fb746130a61ca3dcac8244ed2c3b4
0c96071786cc03f48c554341080ebe60cec93ecfc36cf094c76c87d6dfaa4576
f1e99dcbcc76152fb8b15094e18cd9886b11633df070af278e8ee86eb460b8bc
06899bfc1f1e1e60d8e5ae39e8d374b086a3dface12b4ce7d5175769d5105e92
dd2a0263561fa98679743c2055ed0ebc53075fc63d06465140bd225b4326e445
7caa6f86107c9c86ae9b36280d8e10d04d88d3b81f296d954e725e2dff94aafc
bd1e179ddc8a19c88aa0a322048b06d71dcb7df12da09b583dd1a75bf80b4b0e
01a7d10617358f74afce4d342de7569595233f4820a4fad9d9f96176d8807d27
0e0484ca0ca3c1c737abe15c16cb80a817bed37ccaeb39d506e498eb9a9604da
1114af1c48de549ebc024d4ed8d1e0ec9b9dd09e9897ba3e10de66602a28d25e
3a9e5aa21b8e71b2f469519b3bc74a6a569bcf3539433846ef24685a65a4a4f6
1503a246ad46fb742eea83fd404f566badc9a6ef67f486578f8f5784732ece0d
0e2d638bc11d08c21449ac0672d061fbb2bf8fdd79cc307636f8249f85e15fb9
a3336b6a3672fedfa1fbf16a3c6d9d2698eed9ef04e5abf70bba2f1987e6020e
41dafefefa24db1db6b9f6c1be88b693fb39efffd03c5dd43cb408ccd1ddb2ea
1dbfe965702d29afb8ccc3a4af879a18d6998f1530a05600cba0ae5fa0cdae46
40b7e80d350cdcee6bdc490f66faea0ebee64d54ee924a5271d4862a7b4a889a
a591c92cdae44ad8903972f67c29e204b1d73be8a297278da5e79b222ff1790e
6c3a5cbb1722bf5bc10a3e9010ce2edf652755c89b49f855fe59ab321483608f
196deabc673b01fca40ff484997a941bed4021100e9fbf33df1f7cf417845007
d27c981d3b5b5b44a8dc5863b32211cc0b2ad0c888543dbd05a030da2c111103
66dcffea2c5e100b03f8d974b0b84d2bced98c8e4a547d204b5243b6ab445668
86d74519f922b760911e46ab78e73ea45ef2bf6c059620b68ec53875e0ed7683
4ef188eea527b5426c13323988ec941a556b969f4729aba38892e5ac2a5aecbb
f9a2ce637871898b928f91536763f291c7dcb11e4e4fcf119b909a6630804e4b
906f1f9748b9502e69fdd975db18a0facd06e0c7cda90e2daddb878165ed9da0
62d50c5fd67fa268c8df8564b9ddd0f54e8a781711c028c02d1900c9934d9d81
533ff51fc1387f675d557a44dc491b6c9d111469a832774cabf3e7632a592407
9fda416c31611ae1aa2db0053ecf812a888f17bc7fd73624d2e718adc30e2bda
6029dceaaf05d2792cdc390da97f75e8fd0bd174977b77e187d4106f69debc33
a8556e55de793045981b28abb4bdbf10b0266a28938e181c176b650b3cc35d33
6e3e36d2941a67e8dce3ec1ccbc9ae6615152e6cd4e6e817c9332c80621a59d0
172b91cf4c064ab8c41d86a5c35b6a3278dc8d4e353bbd64718ae55020560243
e3e311396f5e85400eac029933979379967b4194d0da6bf38b1a530d9f3ce94a
8cf39078a3871e6daf452ca8462401e5815adcce5d641a82e8867acf0059226a
64c492b4554eba6e1a3a484f3a58d90235ad046ffdd66ea3b0f5d72ae51c3d40
7342b3c0a71342837d4be13cc1ed32743e99073aabf596ab2da4debcbed831a4
5659f2e3895065d6f3ab129bd9eb0ea7faf819c39bc0c7b62b5416492ddd246a
2a3d86f028c458a27ffcda69ee31d037e6d9eb7b208163f1829c00fc4c4cb7f7
65974c412757d025e5fe1ed0118e4b99ed410f0b4957630fd0804b43c70948d8
74da54fbd933d6e93045670e353ab93329bf0a988fd6acea93d19151dc5b31d4
b26241e7af51273a371aca89fef0adc9552e02da762685ac8c6aa71cc1d0910c
775bdc3bc1166400f210b84f846e4f31ee65fc51323d35cc1a04268fc89b85c5
df50761f99bfb9aa434f089d99f70dc911d97504922e5e8bacaab38cfb95807e
428ef4da97401d85455c65f66ed8dd6a466021e15db2b5b5a696e7802a62c080
9b7f535b611a3d862c115d33ab0c3a299607c244161baef27f5cb215351c9d73
28e952f2c9771332e438f2c67a5a100f06635c98cd454c834e2165c2ed5b7c99
80a7ad0c648cb3a38da831ce7b261af5b006b5beeb98c8c6745479cfda0040fa
05f6ac0e81b2f9ed5c9fe2db0d65a08cab8cb05df694f9b1c02dde328c4bd643
edc89b422e07ebc6d1a39e2d72cc4f9c26c160344dbb6ee428fa9ba647530ab7
615bcd03a139d97131d39dbfb62ef20cde7082d15099fc4c5ccb2a9b975f2c05
5cf3913d30b93f09e694d1e796b19b12ef369b2f0a255dee207e00a8d87bf9ac
8db5cf3da108858c7c4b3208fa7cb28f0d2bff6b23758b1d67f2fa0180ab9056
77869775caf567b81841722620612a8ffe9113e4cd03ae05f9c036fd07ca9beb
4f11c264f7ecf003711caad162d27a86ae4c386a84c9d4efd6bba4c9d299887d
776bacee756595ae77205107083195f990165dee3fdce1c12019235f0451979d
f79e45963dbf6c1e04edd9341b3ea13e6ecbc1c2d1b86311d6dc807136ada345
cc57cca3d0c6044a609f56067d9e6688d17c533137d9a783bea6b0ab1519f493
2a11ea8614306eaaf1033c28c85af8a4a4f390c9b430eb7d033cf193db23fb9f
e30e3224a5a8759a7036c9d3dcfae734d807330655c260583123f7a02fa46148
2b345cadda5e21f0bf45503b96e407d4a27166bb06a2f58d81123c8020060b67
e66c52ba7ce74214462bb6beaf6a64b3b36468bed92e7760932d74f23e3ded35
57b5c32adb3854d7f0be6d21052196a98bb925331d0dcb790c3059de4cc75322
d4520ddbcf69352dc108b2c934cac4db9a8ce4ed434e8196f7456b1dbe8db1bc
37b29a27af1ad3b3f11d3143532c6ed9809a50a61eaacd41ee4f2f5354d33dad
ac3a6e498f3560accfb0af98968b4e01e92d6ac140c8324d7ae5875592e0dab9
312b9a4fead0e086d7b3336c3693ed60eb3b2995308489fedf13373370765c4f
128f62a364b1a4e31a4ff984e5f5aedf158b32a8b5ab12b6855849969e8ac194
8d1baba668152f7c902521e601a6e32348a569557e2f500a0a562ae711ef3e77
e42e360e5e9ab466f0c03ea29b410ce1a1bcb2d66cb2a88247af5c3877a9e3f2
77f4b9c364b352efd2291c241774371c55b85da5ae9db228f493b0ead3115463
2b82bfe1250f9a96b7b7a00d3437d2cb60ae75f412da3cd4a43d025e76e24f85
413a9f7225e5f11cf35ab8ad865fc91d4855f5afa1851a923434201bbd543887
3856beccdf0a46c3ff34e2746c2788e68b4c323b2f8bf00b2369047197d6868f
e729d4ff4ffaf741f94bf228bd8d8dd47616fbf402946b5e46318708fe030f1f
d37718521c52eb84f8585b3e4767f95103b882fa94d9c906002a403e2165da30
c0e0c7525cc27197a6f218e06f00e1e69db417a8ff9210929a01b50e71359bb3
516404c43200ffda33458d8b1311136ab0170814056bb6551150b502633ea6f0
2db12b22f00365710c0cb95463b2ce2d952f7c7e4775de132f3203c2e943870e
76b69881e14f07fe1f9fa9dc169917496f2633b07c0e0b5ca095d2644f713b01
12ec0b6d4cc0f2242ca0387274261b22dec064fc400d361657bddb8e7f2d504b
cfe529836378917d368d6e73178c747c808159413a722bfa80504dd380bea1f7
20d8174401c92b891df5e3646b406cb568ff88e1b58a53c9d8b7b86fb5f16a70
1e990cfb87f014159c6868d452465755bdc26c887052ffef0ec13bbef8792e2f
8da6f2614a8fcf4a2f51dd44dc8233285bf4819571736e2625509db6fe76092a
e815d9dc3a52bfa09aa8f165472806a7330d27ea41203d7c9e1f9eadab63f2b0
f5b363e9f6a9fac7aae1d92577850713c7eb5e05785fa316f64eecaa376903a3
90c043fd07fddbb4c421134efe6fc9102dd1aeeade142e8047cf64e8d7ebf919
e732c7654073e8c8aa6b9f70171f01e779651048a5a2c406f6a15955532e0326
9e96ba8256f131b658ad8f5c0a113e49ccc9008e4402a83a73a21e680ddd8340
84b7372eb03739111cb4c108ff35fcecd79cb91c7d9dbcd0675be98c2163dc0c
3b87b1d68800bbe2bff3df50b9befd236607ab55afc89712b12224ee7b6a26c0
658cc50ce8b2a3cc44fbb9dfa14ce0c2ff12b477c6e68371e0fe3a7eb05cee27
2899820c95b78845065310bdb39e52f748c2669c9ffc1cb862b735af16c2c1c6
81efa6ed3e06ad883f6e589b5a2385300ec28e2423515f8518fc62da231ecd87
a42447479fc9215e287755455a9f63315abd713db576f7cd0fdbbeb0e27c3193
28285c26d16fb9f8303fdc1fad8a848f823cb246afef4441dc9d44b844aad754
d24f25bece9d75d7ee28c6c3979d1808b4b223289e6893af38712fed9c01db75
69ab27ed5b9d690de34eb1ac22d45aa0893e6c68f2e3eb20b0e45ddb7f6cad15
5e5fd91aef22b7591c1cf2aa4cfb101f28a1a78a5a407864474412401400683b
3e4ab3cfa8e47bdd86282ea1d8029f64e628e3b3310af0851c913a0c0723c1e5
411490c0aa591d9f95c3bc63fd0da89225da88b70ea46ecccd3e40c971f55306
c0604672e84c94391320447623502b1b78443e662f6e4a05fcc408869150de55
8446ebc83004a904d722f0387379f0dd760b5c4a7e16a09159313932fdb72eda
4bece9fc9fadce685816b205d2ddb6e2c750f773aee657d1044305d028021f6b
b753fd9198519f7288745f4ac65f32af87903b70de3eafc7e2f70bf0a6e10049
37cef27ffb882d5e8a8d4ca14d180e0c0fa71d511e7add363303966d7b983d57
4f7beebcdf8dec0d506cffc5fe4c77167979ab050946204a3128a1f59bbe2a88
26ef93a3f0c15ae8bf3b681a9d522a0a86bc680187cbf4c2f1f091def71e89b2
7e0677ddc5e05f7506360e0dcfaade4a8ce8038343596cc4c6220dfa6f111574
4f4935f7f2ccd00e595567084b27e07ab49b87f1d530597c03f2e83fed51e76c
d7f8bc9d913396b5e90a7a1665f81fa9ce1592383ca50467e3872bbf644a2af2
c8b45c979cbe58c417a87b16a0fd9f212ea6fd02d1b32d3086bd379aa320a623
eaa336f9c5d154be38daacc1b57a028e808418eabdf93aae801100232c232d36
7a11835772be6c74120c953a94eba762e361993996904fee58f8fdda7e8c0664
b0acbad1293d361fcdb20a841f294a6817d3f957895c0e20ba1a154b3a392e38
a9ddacf4d7e521c9d8c7cd815edf828ea00b973f3aded2e44b027f480f6d2de6
acf0d0f2ae46bc3afb82bce7e7e52241383b026634ec51f974476c1be0ea144e
90ac3fb6978eacdaffda9b464dc7d668a61df618c6755f5645aaafa494ed3f7f
520955630339594be16654bd0f9c4180f725e2eacefadf8d36404460cbd67d3c
a4f1a1fd6af1b31014c54638186605e91ddb80622553ed0bf6c7072b38cd5a10
c41d67a7c04b29ab2ddb2c20fa450b4f27a1bab2d9c5b45e4c76f0322c3cd771
6e8528033c79b0713e1a2f1b509b11700ceadde070c7c06be9793240bd6b1d53
3147df865629a094c3375c5026b635fea072e64c50a48203ff53f5d8630c7e7d
8b335ca7ca306b24864c1e84591374a55c51822dcc0355310b1c59fae191017a
2a7fbdad288101b9fe9c646ef7a2ecd7790ff3dbe178fcfffd24f1bdecee439c
ea0c3366a056d21e160d40729a8cd9f11c3dc621e9042ea5beff6bb31b5c54ea
b4b21739a46e2284325191e97eac9369e651dc5d39b3d9747f3200a945dcfaba
a792d5a4b1908ee2eef66adecb48675697f626ef9f2131909c7f7fb83ed8142f
d35c6e78a56dc046242c089e25f68a05b373dd69653154a9022ba31ad5148328
442aed6dc1c6b28fc75481fdb8bdc8c097ae18856f315196a218c80baea02b9b
9db2ed1d23e0b1205ff8d7f62ea2c9240afd8e6d1e3058e1feaaee84fadae7ae
ef11ac5d341395ce4e12f526b632e52cee8f34b1c3fa5d0fd9aaaea92188f214
e5c6c35a206c7ceb117b82e5d9ef03f441d1c565772f9f650cf91f6479cfd075
2c2d52971098327afe8c9439ffc0f46b4d3e6ac9ad880e4f441cbbce4b99432b
d14c13b2577a156e2d57c148ab20e7666ac1386207ba156e1b3f667ef2a213e2
a0ee5d7980797fbe3016c3aa0165a8b6641cf9ed56f0a261779e9415587af735
c04dbd15e1098208f0c6d44349299a8343e2d78e2e461ab5afc1a9d9ee183aa7
16bcf965afeb2df63ab1230305e410ff5b6ac8a35b7fc39908b86797fc5324da
9443485d909e99ab863df8129c65e9022c09e71762a622775282264fb55a7941
b119f9006626ac58553093e32bc14c0631b8b4d023344940008047ae8f70fa29
eb331b47bc69bf45fdb9beb7fc856d799a496a1e16f3bc6b6e0c154a659f4adb
a28982c4a87a50fe0e1e341c1451ff68d8311eca90954ad1319de447813b8aeb
f83bc16441566a546a0ed7207097d90493363e9509d535bbb65cc3508904cfde
537f7468a26254c1a0c841670a5c0cc00222fc543bd2010101307dd30d6532bf
9ff82ff06ddbbf5aeaf685ed7d766534014ef7a6bf266129b2e80cbb1f368b60
5b7503567c9b431dfe31ac3317efde9d7d1ffa003f34e8042910aa13d65bcbd3
b33b63740cf427be2d7967948afc31f119b1b18b2e972b57abbf1e5a508021bc
9ea7a7513dd4f1796dcc3ca9d5903b34e8f6fcbc206662cff13938f83761d821
f56b4ca08a76fd6ec2c1a1e58091feee761630c39a641761ce07264b2ef57450
cc9171130b7a0115bd53c7cb4e095680e6a927a27c971aaae38490c668cfb46b
c355798b3ad126f4687dbe972be7f4c3a10970b2e0ddfc3c1aaf29546de54aed
e2fa60c01dcdebd022834b14f628cf1c0a7ccf032fa131364bd00ff83f2f7927
58f81965f8ba91d79d60a58a83670e978df125d188076d2b0611c491db805db1
4701f095bb686e7ce7af4f41d4f612f5bb8aa3b17837e3052dec739335a48e34
b4467650f063cdf32819d6687ebc010a8ab1aa80100bb26af9c94fd979f4b1d3
6a90f9526b1d5fcaa9d7ddd7eb27f27d3d2c8638d10a6ff284382ef8f8fd4e70
caa3fc574c8dcdd2d758de36c5ab3eb9a2c7779b92574b9ef260d10dc83b23fb
d9e177e27bc77e2a0103280833aaa0e3efb4fca2852761e1895e08493bf2a788
84cef5b2eca7b29c621355484c176e4f9fe699937a7eecf206ef947face1e26b
59c7d702a96722504f274d1cb94d126a34e95b481ca6a3f159020efccb791c32
05288ed48741adbbb68f52582472b53d67ff60e7638c2f1ecd0281a0d35f79fe
1fcdb45e844ce7d9e0e9286daef60b091aabf4ca9d7d136bc543b140e23de950
ae150d23568b02aebe410261ac855dd103e738ac5732097d13dfa24ed62b951b
14bbd2855ca844ca89506ccde0e045fe67df61c0374838946f594c327f14afdc
90d042f2baa02a824a010c22fc7d01301284dfa0b1bc8d074cbb398564ce41ba
959d0c030455928477f6315c80f5d9628df9b9b8b2ec44a79a11044516a18f1a
1501788fd37dcfd8324415bd5c4c2a655bce32fda0cafbe3a107fc4e348bf961
cd3c4cb445acf1fd39d83d57a4690cc0ed9214de2cfa1e3cfd7405ebb2b0c464
f2669dcb5fa72bde59f7ab19aeea5113719b7a98c330049e53032ef93b138ad5
d7e73d371bb31bf24e2e75b9e8889a2e30e35b014d8758b71e0cf6b7ded912eb
31b40e7f489d3e02233ad3f5953e101dde928f95d3f31fd594f59ce97aeef7ea
e4e4eccb81ddf2f3630a096826db283093e585881ccc93fbaaf382a8c11b97b4
acd6a866b7a656374ac807054fdcdc9314ff18894b8c9035cae961a466e2c301
c203a4073eca1fcb3eed94d3cb2fd44d973877f23a489b7b62713c131eb75dc7
f8fc7039593c6409def887710045d37e04b46c8c9be5ab5f722265b283dc25d7
f9ad93152a5b5f13ed6039f923dd5f0bd2e494bbd6d902fe68894216fd7add8c
c85ca34c7989f2567eb832fb15d046432c48afb3892d06eb3542dbb4b9460ae6
1f3c6fe520a7d47bd19bd556daacefeb4293cca6caaf18526105fa13f5981bff
04ab8159c2fc894d596a1c7cbb165bbd661e65973b894c4c71113496782c2900
cce8afe653781b235b2c8eec876342bc03ac4a22815073f677c84fb47372c987
8b006acec4589b8d383a94948f02d8fbc63bdedc16ca246fe0b5a6ae0625f5a3
6bfc24bf3afb866b9400fe6eed63ab2e48dea5ef7548c7d5e6bc35da13a8a8f0
bb91bad6bdfe8b2ac3493a8652d9ede51309c062d253b167c1aae77c46981348
42a3032316cdb3b5978630c8869e4ef4ff3a6187c378b3e26a667b821b80c59d
5265cfc7b116419802406da5dd52f282ff8106626fecaf5b16fb60f0bc874a92
2e592cd9b78bf22db1a9aa8c2b75b79c749486f90c23c6f347cf5418e572dee6
4ff6f2d0d4abe89f4c3cdd69af5ab9a3c7727d07bc374a955875178a47a19ff4
e1c05d69719a076186b0809b7ce1b7667ad090365d6faece4944f938e92af4df
7adcdbf5cf8dc018f826bc4454cf819b542db5b1eba3d5968b780cf0660570c3
55a7e2518f84e55c89f5565409eb7e0954a5a67a8c132666079d2bd1211a6c40
9af497dcdfa3317edec9b5cdd284372c1ef12d788f7255d8bb4a8a8bec8f147f
1a5fa5bb70f9def78daed1a2bedb5b8d6d39990d247d32e0fb442333242d9ca0
a9881c6d495488c3492d67760aa732a78687c64e51f7c6c46f29a233c8a22f89
c0e6ac180efe6a0bf83436c1b41f68ed750d13786d41e48f0690a3ee0dd8c6f6
1cd7b8c31b2bd408607da15f66eddc4e3da08ef4fc31cd3fed1a5895bea6d4a3
b859323653ded68301ebe97044802ae12305925f6f23e26468ee89c941452994
262f3f8d5952bf06eaffc1277ea7111f88945db717662ca6050564359da60445
b582c6110a8b3fa4fb2d47e40dfa55d217da7ea6899ad68d71ede5afa0b423da
aec8744ad754d3b7fe36b2d0e16e74701066e557a83e5120b74125a0ebee196b
e76032fa7c0723cb5a346be53de00d43ca8418de769ebf4104670777b3e6ea26
c415701fdbc4c6ba7b97399b24fe9ff4cd15986fde2c3779bdc45cd8322b1928
49dcec2a80e057136485e1ff67a146440c7d3ea0263f8ae08f16b1ec6a7e7769
a874eb990c5ff28d2ca8c4b5ffcd29f8eb2ed338d41af798dfc862d03572a2b6
573db6cf2912e0153a6233d27667e5b29eaefa15f5b20dd639e2d836c6d73399
eb5c7683fb40630e2e1b54377b8d703c300671e95841d04ff658c83fd24f3019
30f71730a85697632e7a34d6dd833658a84a0cf8ce38c67420546d8c3834c969
19ccee1b7affbf5cad1e64c018f4c3408eee5f5ffb0ab5b7de88528eae4669a1
2cc3cd0e94c9e83edac9d415e51f08457fe899e951bfe0b7d9a518b0ab61e69c
be47cefc66052dd5ed491550e945555e4377ef24fc306f2c3e46c01413325f11
c47465ea661ee3dd425ee6b8ab6c4ae414d0bc426776b0dd87a5309b1c38a9b5
43553c04d832d03ff383e004b21efa2c93d99fe0233e3243901b0e3230003c20
e4a989272b9f9b70a764dc389909d0c2af87b964323b57b22ed6bf2377a8398f
8d21ca26cba1ee26d8500335d3604c6d0eeb395921b7f357ab0c21bd6ba4d3db
811473170ca2dcb93c98243e91c1dcdd274d13e11fb3a3ba5670879dfa0d8776
64e9a8a4f0a6af6bfca7f758e3eb83d9abea3701dfc1a3abf48eb42fd1567b53
10176d004afd078c40be3a1e7fcea2ff7faae09e84192fdb7e82f27773be7ba4
937979d115ad5f5b9a9650050320311c3f81338ef4d8f307ae43222bb806fb41
7cb4f18504068dec22adaf6fd29488f85b72cf2f1c5e888c86c6857a7e40fb99
8040d09ecea5bd1357ab2f74567100b76f2c978c1667a8e51d8ed3f777fd3892
f3a3df366f2dc189252d841ba9f43ff1b59f2e3d84af82edcb7a664f3b654d17
113aaf0bcf2bb17bf8cd02dcc4019c7ca60d78fd5b996f01e8368ea77a41a2be
42d4b8620f93682631a101893e253a4d919fc7d13e79bb83984e753bfd6743bf
aedd9c967ae87ff20458b69eb5f8e86207dbe5ecbdb3784986bb5c0a4bc20ef3
f22e50c6590400a74495c9819b5213f87ef01dac07d40257dc626f7ac92691e9
7702c5f52c705b591816311ebe39a2b291fc9faf931251c610ca1ada20577dfe
a1ac693788c1ca8f1d32ef409a790898f1ad7234a89969fbd29de2aa093405d1
59efceb9db42e15bbdc71d0fba9e14daf096d448c190be4d3950ca1bbc0b37b3
45e7371344878dfc147809373aad4769da70243284d80423a42bde81e4e09506
8794486ae79c978cb07f7cba1fbe014952b81620f23c849e12a2e61b15f3245d
fdefcb5aed58d5701a45773647761dace48050d6f2d2de073fb200373029bc70
756503a265e7d11dbdf05bb076bcb9a8960b33635ba978cbf1f5325c331dca93
48d7214ca28b0719e731aabf8d45129602f0204f2ded948714acfa1161d14b54
1d6f64a3c536a4c4d8bf6c3136890626464cc798087a0102f16d44a9cfa4b386
86296185564adf2f0dd3740833924d995e76d1bf80333ecc0fc18c489f0a38c0
43c8e4d22bcb4c4c59b7bc5b881afd5af0ec0685fb9d4d28385e705b5b466dbf
17192f89c9fa8ca27f01337a4c00fa9cfd9e6e48c9cbc0c68fb13efdbcf1382c
d910d04afe3983897dedb9483f6e47658033295de86a788b9d1ce9ef44d835dd
e05f91f3692877365a8a3e6c1a1016a03ef6d4c7cff741acad7d81338db72304
e6b9ae766b24bd08b1f0f8120a9f1e33a12af020621caa9b532ee41f21e36fdb
7db2f80356c920d4490e96989371b3b3fe341261ac4b7524bc82e271a3783657
7b5a1ae7fbde7e3400217dd5cfa85cddbfa187042b908034e064e6b2333ddf27
11f5355535b61347ad30590ebfe29200c0e1bbe40a1ccad31d199899668ba797
b31c4b10325628d81545b4f5ab7bd519b0453de07b4a29abb2a163c25e62d85e
47d14dbc827d5f3e221479b8bc4952125be3cebaaa0d09640066c56662bd2bb3
0b552a4540a17e3bd61bc0e1e05334edb17a55c0f03f8efa5282e85c8c473287
b26ef11655c3ecb186b04a005e1653dc209d36a72c9ec10882936f09d0e75236
a41896700112de92c0311b8cdca20b70752e991831d2aa2aa75d4ae0c0a83ba2
20806542cb1a3f1841e97852c7449cb950d5c36f380148852df79e533bec2aa9
8ce9d3208e95d119257797721061513025b911c91ec411676331bdd900392649
7819a9363356a76293bd0b012d0c7e8a6f2e6c8e40ccd0d2baf937c224ebb773
9d644b59cba2d821bb3447c2ec2694931a0655a50ae14124d18fe9053ca61fd2
4448fc3202d16b27e64385f60ab59379c531c01ce5e0cf1b872926dbfab12988
007e2b9c19337603147a2625ebcc19c07cc8ae7b3097b99bea68d861e3855efe
5d2b059d3e81a06d26291456e2f35c36f8c77675a63624962924f033a5e5dd1a
b00b99b479e851a432346480346d5c674d54631b055562c26125ef85e666bf52
7db5f81c98ac7e2ea18bd854ab82c5fff076ea98f3cc093fec7541792f1bb507
02a076ddd97dfdfc8ab324a5b2f0ce356d7347d7c85e5fb479940251206a575f
a3c3a828f28c6443dd11715134c4e92044c366f27bbf013e8f1b928426236cd4
a09abece80999a4431e39168d659dea5758d8527c5cf59bd41c662c16d7f971f
13a38e8c6075bd4af1434e7465a29a788c8cc6b562f353f805f1411b33f14cdc
7c8da8d452c7eaaf956e6573dd29d30154b1bd4c1778879ca8debbd570423d66
2461e9f51db8d17d9b4018bbf13281a3d49f6677948a1d5ed9204e7629130ab6
a0f0982405eb4956a540fbfdeb28f9bd5a1a36881e8b29523444629f2d62bdaf
59cafef20f061a779c3e8e86e3ece4af3a2d1407b031d12af78e40ed4e876ce0
422d08a6bb114da165b7bcf2135f74f8694f5abe2349d8c56501c511615a4ff4
31c9cf5b7cad548673e3a128af4731828b1cc9548f218e874e9cd7c7c7590be5
919f3a17c2002f4cdee2d4b62e87893033fb13d2b90c791425175bfd3750d422
fd700d618d2fbd55ea8b0438ba271cfe4b5d86675d69c574e937e86133d1b316
315033f506678ef00580be3e25b757efccb8a09002d3dbcc98107b8d6762068f
143e7c636fe26600188ca62f1db978ac7e46ac6142da28b9bb2267c480bbd8d9
c6189de44f1b38074ebdf057b6eb75b4388b286c10784d57855c976556229e0d
17ec2b49869c2bf6cc91824047badef03b6b60aff1dbf50e3c99d5f3a06670bf
704744b1460e4ba5ebb28a2ed2e030bce36bbe0506dcda7c19a38b556d2b4730
54f4d80a94c5369b56bd8ae7990a7692c5c1c089d22f166e8b8700b1e77561b1
863ac03c59f2500a8f879aae59c834db4ffe23287255eab45909be4f46b34539
feb0113b480efa8bf0ba551cd2aa0c845e6e5bcfb083f0fc7fed84fb9f7383f7
624ab338acf2004e8337745173e5b8fe921f44bc3dc4c03528fbb8cb8973bc85
6f55b847ad86128019ab2314953f9248dbc4e99d92e4cfadaaad2be7736eb799
8ae5e49156c4db09e46838c287f194e3d0c5ff12e56c10ab24eb0ba42431588c
5431ba357bc302f4abb89ae2c27b65ecbabcb5852b6c25960e2c1f81aa6ae4d0
047923377e47afa953437133fac60491bd67df83a0f4ad6ff30a3c4e61f995c8
741decd8a5e6e4d561f53d18b118f52feb0cef8ae651ffa0d34b80b8e5c1a46c
2073ea148c19cfaa670fa8476d44b251507b6e7a4586544b8f5737bc72b62351
cacf1c1c84fb6b508c909b69ee09f304f491006fec4fd7045a59775ac09eecfe
1203364318339554fdb272a2033cc533b1af1a1d40ce197b7c3fabc8f11e4648
e5f3237da4c2018f1f6f95e56aabd5596ee419ac7fb85a35bb730bddda7d8aad
a2fffd360eb0327a4a9db9f071c0eb13eea6ea4dbc12d2144a49c61e5951a9bd
4f9d205de5b5caad2a99dab73ff58cd54dce13a13fb9cacaabc29365fe76a0f1
3aaed376cd80557ede0f631f0f6530175e20405895b4817808f6139ac24d029c
e15a61d269c813129f6b5fe673a7476723d0999c744917e8da20187a5597856a
9c6ef7d10133584ef6b088c8cb12e5406688a65f3fb5add875eb270aec01a883
6808144a5b0ee4ac8b6950d628698a5751d15f0a1bb50f018e34639fd89752c0
113fecfbcb31e3a849cb85420520c93bb83535acbc0022d150fce6a840ba0cfc
b880b3a5ae11fa5d89a9c93e7d527d015309e9a86b8fc4e4880dbc14fcb16532
51836ac4885bde992086f9800e31f0bd58d764cb00f21fdebe3f4cc74e3456f5
0ee558ca0d54620683f3a5598ba4918f4d08cce833f93c21f99d9409bdaec877
d42e35d24c56bf37b75ca030ec71abf68a31f907e65988eaecc791ceb0d73129
ded8b64994c7d7d6b5d706df6393f8e72a09836095f6390e13cf3fdeef1880b7
fc0500219fb55109c4926f832d75aaee095f30cc5feb03721a2d5d184916526f
4f02fb9946e78123b6d27a3a434c74d4967bd0a3076f2e4f59763cd27dba87b0
43cb81e3a4e252a002032cf26d4fc8e03fce56ab21988d80cfa92112153bff6e
b9234ba15b16431580e792a094e8167093513766e32d2c9680d8943549acaf08
242644bddb81984dea6d72ebcecab766deb2d340a6b67a66a5fe056af0ec91d8
c75f28d29d0d36efe003a4f553c6a2a72b119230e19c9d113745ad45d5ecbab0
1e2a75fc23d37269a1a92d1656299cd9ee47ff7b6894321170d19bf91f9c0471
faa2c6e00724cd455c5d0169f42dee8769a56f796d3437f260e5b398f1068df2
057745004496d0ae2e1a3b9d0197aaa8a049dda77f902deffafa02dd7c38207c
d6aa7fc6c0fe8598080cb56d3e791c79d4a653bd20a93d56c6d51ef884939b78
9cfeb90659d18349fd418a20384af90d48d47fec125b907dafa6b03424753d95
31e964b0aef0ed89afe0b76a02786f5d221445df632fca23f71c40381b44323c
7b464abe78ae23868a2c680b2fce78696456aaa678bcd54c85fc9304e4812b4e
c46b2366ea8945cda883a99ca8178aef3e3e7d8482be6467f675d2f4847f47b8
76b87b78aaafa18b4c3010f66cd62009b84bc605b2df22af937e79c7192464bb
70bc040c17343a65cbdf4725fec6822fcb2600b9488340fb6700d85c282c3ff4
348fe65e7f76da439cdc6f78e58f653a7aee11d0de1befc96b36beb66ec57564
6586754b1404ad9993bdb4d37609eca211b79085bcb691b71ddbb2b5a176bbe9
acc9521095fb3e3eb27c782333b1b1e21bc5dbaf699be138ee26a38afdf49b2c
f02fac78d1cb5e0abd1e55c72a91d5e541e7c7d7dc8be7518502c5542a4b83ff
c39dfe22ab5172471658512a3c41a11fa2320b82370b536449fc3cdca39c8a79
6ef3bf72ce1a770af7e82d435f69c10c6858541c3a581c48dde557a234755d9f
8456233a78d3a65c464f149de5b30d1361046146832e89e084ced9fa8a70ad2f
33f014bdd02d4c86df9f68b2de208d9d7d451fb87266377e1644d3d6142d87af
f33d3b77e9251b615182fffb7e38639371d21db9ea2143525abd3593dc93eee2
8b242e45926a1b7b5eb136ca83b0b884ed5828071642e3e2fb5c0aeeb5c40cbc
be7adf9b507f550d484e8be0351462fc3ac8194a1bdbf471215f78ac4ca4b771
2c8ce802455dbf5bf1bcd40fd8011aed0ab9c89f684cc245f005a145fa70e2ba
aa172849c7e393c7b1d27194da934ca0b08c4add2dcc022953fcc015b8dd337a
665bc40a8088b8b253b1b8c9ecec7b784a7a00ef3897390ffa13abc96739fbaf
a2175a8ba1c699bebd986642b47d32b55404a50d303eeb079c11dd53f7cddfa4
e939476b23ed638426591d087e2950f7c835d99574fbd67dfbb6fd6e5c83e05d
81681b389862650344e045d57b59ae4912c01bcd8f42ca6ed226bea72917352b
02dc707a412bc2076810846cd7a6e6457c4887e5264ba2b14ea4088f1f4d3c05
9d6e15cf297f75c4790e3ae789a24f34dbb1130945484215c65d838dde4715fc
51e6511fa43569a23dd9f9422311d3309cfabe55a7e6b3f18fa09b6713b860f8
ab31cb29417e5af24061e5672deed45dd528bfc4c572551ac2aa6dc40904672e
f96f2c10a3ab60cb676ee33c7a759b798cfdacba935a989f1ef4f39dfd61de14
ba5810b4deb98610fa41c924790418598f5016cccb19fe86247207d12aafaa22
9809d70f6d50410bdcdedc3f5089337b20e0593004f8cae0886a78b64e3e1b17
d7374ce49872d76cce4e7d2b7e8ced0eb05193b3b1d9111abba4afd0cddc9d81
940c96828732592a8c319b35d4921e9fb1e38f99c7121f787241565c359f35fe
946b07be76e2d502693464bf6bbeb68e0e757fd0f8b95d32b6369095abd83260
1445701c297a5936b8916ea0c28c35c81bf15949847c0313272c883ba1c437dd
b33e7ef00b8483e2c1159d3d5bd3ff89b54ce2d3dd51a213dd851489c6b96027
8489a1275bfc3ea333ab6cbd2aec0d0adc395cb89661a565dce142f80291ff8b
073ddeb689f8056a8e073eb918297633de00c9bad60af98d3dd5d2ca1d70a527
17fa6feb599aa3acaeeab2ad5018dbc682bf0725a92072d2ddfa6b061723f2be
fc13a03cda8b02ec38e8dadc3a8dbc8381cbe7f418bd0282b21f5b18f68bc9b7
fff24abc8224b5c696f381270312f3a4fda782ab1046721712a9ccf53a87f544
8960b721fdd8a9edd4f505fb04854f595a7f1965dd2dc88b3753683f1f0575bd
ebef71c67cce20ad5fd7fceba24fcdeabc1486d08425aca647c8216d48999dfe
30a3eefa6b227eac5d5d0453765f548e575c81df3c077fa6528b5b4d53626f8a
760d3d3568f6d9bde0352b3262010f96a779af4ae3a45951c840ee53cec18a0f
39b02c2c31fb3388511f7f54a7f5289a4f6a4543f5adfd347a2ff50195084a87
3e0e80eeed9a5f17230cd5094229cabb3d47392b85144fdf70718fd0517d337c
746ba1dd4d0cba0c8ec664eed9fb8057abee976ec87012f4ba04fede59f3962d
629d728595f2372b093e9c4aef276f675c12d94b5dfd7355d4f463f2e991f961
36e642bc537d2642e36a8c41d54e3b8783d3fed05a9e6c6cb87c4e742fdb6872
d115170abf40b6f9c0ee12a4ab40301c1c98dfdea7fca638475e443d591a572a
93280f29695739016d8823e738d6e3ae97933483bd9a14ba39e9eeefa8ec34df
518c17298630aa8e92268b7489a28d13c0f58f56d571a3e57b5ace0a46a7bed6
31ad69a5e957662795c04cc0ab883628bad7fc78ebbc3a92537d05167ed3d7b0
7206d59f6e18363a0621a763e61473edb9cb049292fdab59d437b678c90eaf31
4c1de35eb798e318f83500930a486f7f416a36daa0f570bbfbf277694ce7a7ae
b7f23eab0514b3dc2423a8c8821cc1ca0e688a9bcad39545843bbf29a3e78a79
3f7766aaf42525d449e504400f6742b2d70507ab1e7cf4d57a699f9fded9d0b9
5a3cf0197269a0888cc48069c219f60867f426b93b49b24a38dca71126e5cc2f
5902ebcdfe06cef005b1ed8fe5908644ef9f51474e8eb84401141d27c901a1b1
61b1c96d6dc297edb2f81160bc0312f38c30f51aae350658c6639dd8989cea75
298bb32bd4a14ae3813a6b4e368340bbdd032dfcdc6bbe7473b929618fd7b5dd
fddf2b1684270a99c77bfc3cb0606a5e9a64754abb441570c266d645bf1dda4c
b02b56b34400da6d957bbdf90ca624cf364b1fcff304c9722270e25fc645694f
6279d0e1d9510322096f2a3e1b202e0e8e36b8588483c2232d90c1cb7412846f
37479be89e1780b5c8774c9477eb5257736b2500d664750bbcbe697b24701169
4e32bb34047812222f32cd243a35b26be94725f24fb2d4f3cefe27200535d893
98246044f2cec9df31611d8bc0f0e26e74796451e3c154b9b1ae33aacee63b19
156220dd576a651a96de0daf053f4d9a56a58127887e98a3866ff9ece3a6e653
94d4abc5037fb89390ebb58dd2515119801f852a327a553d8b4a3737b66946b2
cfbb4994f6afab56b87c632cee3deb4438128de91958f8f6f1f8e6dd9eba234b
842ba2de7c63378fc0d7ca17865a34f8dff64a241421d9a355e0531688a45fa1
b07e0fde24d144ac41f5a16e05df28d33bd05adff0a5f4391a71cd5e7bcac56f
f6a1816435301761abf4743f81ba0df95bc0ca95e301422b0aa56517bda4e8ed
e405b801899878a6add76889a78be20eabd1718de36818a455ec908250353041
877236ebe38fc649a79b909f35da7591f79f4fa8628c8a0ce38d4c0c733418ee
d88165f303f54407b98bcb6451340179514884465b3c6e66047af1ce6ee1aa4c
716ae5839168f545b5f87d51accf5736d27ccabc5c437064b13acc31ca6e8a59
a3bb7ef4485444d7b8c5f2b9f8725e9a9fc84d46a8277c279e68c2b901797671
e202a54c0e51fe6c3dcde71cf3d275a9e76406fde6786a3634c9c91fd1a3828c
a38d5975ebd524fc9de3b86e59f0a59d44647265c136d3d10d9aee4236fd7f90
9ecc54f4399016548c6eb4e396755960e36ae1f0c9e0256e7251c0ebe60eda6a
c3731b6be600da64ecc269bf920632b52c6e21e0d252efe6d1901450fb06231b
f847b6a9d56f36e377a2c9fd0e41ccc1fce4210a6bf2840034777e01fe27e9e5
ec0a3a701d2f9e2439f7273b0de4dd9a02e2ed8021afbebdcc986912e7211147
c9356ae91c505e914b1a3473311224f620cd5e0d2e3cc5b2c8c8e2c94ea50be8
5d96b25ab33f36a03468480917ad7d3980402f0a8e61d84719a128ecfc39c071
bb561d60bb4ffbae1a0f2acfe5f51a1ef39e4e14ed9fec266f1fb9f72af86a1e
8647f66face162d508a8a70b693c96acb0594a92373228f85d90a2b2f1a5ff03
639637d68ff70b31d4ae20843cf79f0aa4d9fa1881753f14e763941d344261e7
e87d85fb40dc7e35d3c9bec3d787a69148840ced8e9d9b8380ad1cb9c30ef011
5efaafa39dd9c9bc55b2dca689cb3bbe25d9110d5cbbf42e83b0eb0e9715ddcd
6000db3374cc1c64e7b4a0f4627af30283d96a0b708073fd3675ae3b293c699d
cce6aacba62e9a4dc90cd5aa8b820eacb2093bb7bab107bbec194da45982d81d
93f158e6cf48e7b9f76f1864bbb3bcafe149cdc426ce1e05913cb87930ffbb23
1b00336d0cc2fa3caa12f8416b675de40ab0e2add2f71bc563ad68d19ae93d80
82c3c4ac19e4438d78e903ad7bf0449e9a46002d037787af6d2d0958b800f917
40710ba05cb4f99510af5f1fb20369d71a2689c81300ac62d03adc1390af1ca4
2e2691d4d5f33dd31dbe934041cf856c3e5fbcb73b7cd51d85edb8f75aa4e650
e65b57da77a1792b304804c088053a41d6dedeed04e5e460402331775f6f6ab0
2f3244f65a74272a12843ef1967c274ab36477370d478eb362598700aee4972c
6c05f146ce3e822c52e87a1962ff3abcfd1297b853e46e68a7ba286210ffc4d0
c83fb0fc18c0aec8844cd7212ef59b4642ca97b45c328a47ff4607ea4455693a
176ff25ce7f3f21a78a212100e5c23e0d03f61ab255f3da7fe65655ff269cab5
3b93e4674255a3de4bf99e12e1273d5b61cdcc60688c2d773017089a0d2c8c09
8bd6290aabc5985a2698ee027ac7e0a8b7648bb9da1a041ea45664774c589d81
1c8607f79c7bbefadf34e53d7f1922f2efe8393fcc69fceaa1eb894ee92f98db
483053a57c3194cdabad68cfa14012895dde2b2ac383c9d1ed5ecfa6ca227894
4f53638fc97ab238c78ffebe9c6bdd9ee62ab391f59d24a48f7cd081cc5d7173
505e6973fa27d4680dc49fe9e06376d598072cfbb4364d67b40932289b95b011
f469760e136e96efddb18bdf175557996d1cafe9d668dcfaddbbf03b39cbbc8d
b885ae66faacce979714d803dd4111b0cd427a1ae5d4e93c31014362e05c1521
fdb954e9965dc06e3ed97dfd961882444b72a7dedcab59670be167e23153c729
ea8a300840ed7cd85f173d288c5a062b4a20fe257203a224b8fbb84cda0cc0f2
906bd74c76d5706c8eb7a554cff8e568e6adb37e1844ee40a0cf4bca4d951cca
0369f540d7458b50838c7c811397fbb87973a5adaaaad43825aca0108fcaa6a3
51c35682fd1820bcfb57adec68463c35449a7f185839a02e09f945a1218029b6
60225171c0d98d76fa9a1c3d04de129dd67168d5782f27c38e5a36602297de12
daf222ed902d8e05a9a4327bdee4eefede5cbd4365eb5d60ec5ba1f6fc034432
d3e86dce702b406278f38f1d42d426db327c6cd41a37c61a113a798acb02ac7f
04ed9bb3c3af2343edd67c16313f0a2a2e10a54fb1bb01f949b5f3d0d95def2f
29f640e49d607a2594228001d7305a582b964ae33d05bb6dcb6683bebf152414
089de0ff9a5916edfeb205b7b7bc084fa3015ea139f5baef2371fb1905d7b9a2
6d4e09fa602ba6faa5659179cfe3092221c2eb811a9519aebc0da6d591a99db0
64bfdc7feeec613534c61ef4d043725a7cf330474e257c9ade9b31252acc2d24
489a794a0d0e4788f4f24b3dc5846ce3001ed046205080aa8b7ed6d9306ffb25
f539cba9ed3724adb0f6af8d29f7d841f88749b919bcb1cae5ef4c273c7a6ddd
086753e510c8a04271fa421bc4e9b4d9057679e0e1a78ab9b49b71277354d5eb
49f5746b0a4f319db32ca6f8484a4ffd532acb6740e59a75d31ed3d088d23d27
001e04946fd47a7bd0360b32732b1b0f688fb5a6a283db895d1d22a5911dc494
747ed83887d6b218cd9c4ebe780f56199d1454d44ddb343ffd9cc3cbb3ad1e2a
c08f46a461bd0c630559dacfc70b7d1dcabdc04236d6c95a4ec71c42a8e61bc0
706a55261434434440cb660bb5e116fc3e05755f6938ccf7029af9947cf54175
0088764a0369b06004f9521210c3bc42dd9acbe68651d250307acbc6dbdb984a
69f5d12295d84612ce2a23ca28322621121c34a1bc551b6b6aa36e6fa20f5501
00b3aa42208f5b0ef1a10f3db8c281b38bbcd229d140c0ae54050dcf3988bd2c
9da130381581b5d1e1e0ef1678ebc90ce50033c427fbf172bacabf25b70f83b1
fe1e400b3390ff3b91342252e3b7c9180fbe042fb0eabc3dcac60230e1943e5b
648c23f747ca89f2be036818962fab1219a7820aee1e5ab64189b053ff16f41a
6e73b52b2c11fe732f36d4b4a8ebb36d491313136ee78c59a4f4b4e2cb24fcb0
299baee24cfd85a9e87b63ce5b41c61fca39a11507f47eec3dd57f7d0df145e6
1f4c3e33cf4bf820ec4c70342f481b1c87d757315c4ef2b0fb811dfa5144685c
47ed8ea9a86a968899d140e3757d45d4eb5494499409fd8778a5407b7f06e84d
6228b474aab4edc74077ef9edeef914a835b971edcce7b74b80b9a1ae5b0c87a
292297f8ffe288c4d85e135a7fc7ed0f56503b3ddbfa949c6f7c8da0384b804e
0c2bb8c6ace86dfe2fd5c93b69d060e70c04ad2617b4c903a43a37324467e69a
43899f220a29a2747c1f49f599d916a276c700bec695bea188728d8763dbcd80
d477e5cdddd76f1d67719930ddddc52b902dcf57e9d5f401e62fcb11b218f476
e596f444c52404515ac1d3925a56ad90ef25a7153b1df06f11de12c7c17a9355
22b5fdbf6b1b38173f303b641a28bc79473cab1467bc177f9f21e1609bd4fe03
1f00a378f32a48d279573bc34e01bd95462d7e602b9d455948418e90d0faf8fe
ea0733219c6533e6a71456d212fe8114502de7aa277d85fbe0d9ddc45a412e04
911fc91ab4f1ad47aec999a8145ee6bda6a948bf7e3459115aae09fd41b97498
40fcbc06a4ef9bc2df38411fc0d19eec6b3561bc048ab695ad0b90c098a1561d
25240f8d0328bd9625b7aa20d9d21f1b6d3bc9d618dc77c300305777596e0235
f358f5171b9c7de75d6d1247b62e078a5774955a5d0ae6fdc4bdcaac932a6c53
839f39d52af70c8b438128fb361bb5aedac54b6bb9cce48f47f9c8951557ec58
f97a751415594b8e43b78827e623f71528404f97218b6b5908adaca64fd966b4
77f41397f63957b835dddbc9253bf235008b96cf34c4f3aa1606f4657cd496cb
2710b0c3f091a313573cd6eff8b3cd05f19255eadc03e70d6d6e6f79e4a3a191
6ebc67d4fb1c79fd875babc3275d27c551a4a6376ae0d2c49b78220df8ed121e
9c1b9acc4b4bfa11f745a3882a3854c31c86ed31f57c34cd293fccf98039a589
13a47c47f2da5aaaed07d2784fff1a2a611ab1d0ab80386f0d89b811f8a4a04d
e103734a9c7dc0e84d38bac48554ceade9ef8d089a50fb0dd7ced5a35aa7cd79
68902a2ead9ce82d4eccf7a3b2e5b0695741c682e3240ab2b2603e15e228f8fb
4c15199e7a489411b69ea5b09dad2027e2cb5d73a7d6af8f606b88e91e8626a7
7faa5563ccf5f978c88cd15e7c90124fc5433c35f045e8915f48962de439a508
03c6a2ae46a6568da1f5e396417c5c9ba271473a2bd1e5fdcdc413867f72519d
5ea7e8c9edc905c4eb1e6864484306e9b0dbd3f15fe31403c9880489abb4e662
e39677a5ac257c223cac0151913a2affb9f044eb67bfface1584c674b359c6de
dca9412db912a810f5eed30991927735d6e0f5ea70ea5804cc32bb191e040cc6
ccde6a83ef046deecd489e3bc56f796bf55cc8920d54418824372b86d8593f0c
eae1e897543f7bbc80bcedec01daf7f6a1e6dff828351f3364aa467aef646f9f
b0319600fc1e119d2aeb4adb33aa836adaad3ac4bd2084dadd73b36fe696948d
38f94d3615d4c01a2bfef9a361768f02c827bb84e6d2d68078504e38278540b7
a2a0eb61edfe302d4d75e7dbdc74e423b3022ea495cdf18338e8c2fa072087e2
76be73c76af7a4aaac55a4306afdddfe4e62ea2aaa3e7bdbd1387face2ecedd8
384861b5c00bab820b03b3c9b88adc2b4897dba699e79e35c063b9f30c1e0b60
f3a82af5d27628f0ca5c25f9ea1baf5cf3940b42a496f6498e9d8d7c2a5218e2
56ac7910f7af5f944a13bc9e4bf7f69964313ab6a27b68bcd883b5cb2bb96f7a
73cd2c5810e065710d65258075cd550031c1192ffa4eb69def51f089cf5ec8fa
92ac99959308fd44805ef5db368baf017837fcfbc439cc25a44de9563898eece
76d664d269ba738f6bbcfcfde6d83a52400f1628c88962b2eb61d73d6c0f1244
be0984d5c4c5e903b0d9f28416e80249d65e7c477337a91508f9dbd5e5913b0b
2f35d7928bcf1cfcf518b2cf608f5d6b9193236046a8299a8fec2b0885effe3e
cc43dfc7888b9b1b5fbc4d7a2bfe527d3243ecf996cdba93bd1e5939f64d602c
2e729ead79651b028ece1a268daa0fe59fd769e43edc55a8731957bd688105ee
6c7e285adaae0dc9f1dff9c127e2d693836dc6d5a359a55ad6ae34e7ff2c72c4
14350a02d74a9931dab1e2978d67c9902b43e4522acdb5a361c324206dd3a3e0
10062f04f1b8a5b97f10915ff5e36aaddc0ae01ab302073ee3afb49ee1b9d340
44b622a71e94fbca780040b16d5448ae065dbaa87bcc6fa25ecb2a7b61d3be93
55dbdaf4cff38a8eda6001ce3a11248199a63e43ecc460adebfd45dfef8b3efb
acad19c31cc3c834724d1c75d5d2b560e97e0da0be8d345260c422b150a601e1
a8783aaeb99919dc70b72b3f10f5570c48e0197de67eb9f59393bcc3c8c27364
af12d50ed012734d08aba23525bb91ca7c38ceaf2c3e50d0f8120ec541bb6ccb
fc84392f86e9e3defd819abd02518882036e676aa5f2931a4a93194a0ca95e55
06d70fbea0af39932f50c3601d1d6128195e429e6360ae6438b7662c8edd5cc3
876b878585119b0add818048ecfb9a53d453b4e911770230adc578c4e8875afb
9b622400335672c844722a0f75dfa4011cbe50ee268278b1bf52f61c6f49991f
747f8095bea04e727274e7d1f267a110aaa832509f8ee3957275ca3fe5d70390
c14a41e3a9c3fd6e822e801b1237dc34de1486505e09446a692b1529e513b7e5
ad42b2959bc5a9f24068d6cfac8d244f3889833545e238e4cac00deda12d72f8
2e70dbd5dbfcbd51c5151b5c5dd0589eabd7542e1be9f187767f194edf10dc80
b3c693df515289ad4c0018c5c7bdfb065bc7c820a320e002d50693139fd99fbb
d3a004ba2dde05b00ea9ea08bffe867f0d35bd63201ddd6c6926e348dda9bf9b
37e359547a9949f1de6a6c1b8850ba0cdfece364ee969ea81a355c7d9d558563
f43bea3be5937031ce8cbba1024447fbc965acad0c539c36db9348cc29d62638
1ee01aaf3d413b01875048dee86e21ea99a3e441e179da819f07f6ffd876c204
fc0b7ca79a5933e2525fea6442ba524eebfec7c04948620c626de4d64da699d8
b6cef9233916b977a11eab0d0e080c53e9fbf7854e472e0a1f267a9e8ca9e6ec
0b7731ea791ffca0349ff82ad091191d74f4c04ed08a2fb493d738f1d82d479a
d8e42faa7e2e21f333306b3a05d448634ef9b1cd4148050af6b2761fa25a71e1
a965eb24a19e67212395beef8e101a49a3e7dedcc86e85cd3d80e13681ff443b
37789a9ee0322b152d85b25d4041562543339e7a03bf560f880d466880ed9edb
a87596e9a50ace0da0403f277a4ff529b127779bc5eb7f99aa3d0e1cc46bd289
2c7275b646f755e61932bdcdedaea9c5262e9e4dd3f5eaf17b46799caf8f7691
f33780280e60abf707af735d220c036247771bf9d66dd8904aa5f6f23874cd24
1c182a1bf1606e83af2c89b8af8c8c37195e184842cd9e7a1d011536a430a695
12cc683817adf4060b1f88fce6876cbcb3a608b2b54ff8271d22a19d07076cba
aca869622818b62444a18449febc05d293cf27c5f2361c69c4af85ff3a3ad30f
b0731392eb597eb550e0df3b44bf0926dadd3158da668c9f98f84aa2cac61bb0
3ca1aa2a36cba1e092fb1aa45c71c59501493703dd0cd8644940f752ca7610d4
1914637932b2e8c1e119f6e26f3240edcb96cb8e61dd0203201704fa8396b53e
c311604f44cdee80fd3da608b8b070b81a5fef98be31b3ac498532f3e7e1b743
4e8dcab9d574e22bcac3383f1e6e3ff80b87d9bf00ba082d0802a5e57955b057
34777f230d977b1a57b561c80ce81042d003dcff5f82db00b3420523eea841de
079c78dd2e0257546fe96efc5a02f8e82a405f41987a7f121d624ecfdb390ed5
414a3c5aee29adeea2a7f5ac5f572259f2340e3dd9c4494117ea9aec14f44355
1f1259118e4ceb3b24ece0d929cb95e5bfe8456f435d66a0bfc5ff2e91314285
f0d6855a4191226bbeee8d8162da8f5a68ecb102b70e121d00f21a89b9e7d75b
20e40ddd0fa3542bec181034362853acc47c3b7e849c7288063ae02812e8c365
a86381be762a24d0468e4f40bb89093670c52657c7f7101aff298aa08de4bc0c
ef793bb6e0121d8a7bde487d3b6937d5b3f428ff0352c14eeb8f9c59d0c49c7e
4a3d2a10b3f777d8bb95b980997120a8da73efdeee2f7f1319cba8f293d3f702
8574ad1b3071738fc7560ceab76834615c1d39b375c80c5e4bb5808b060782a7
80e500f2498656ee9c39834d13be98e941538aa02207053cf807f91083c4830b
5bef3c0b19128d6a018e7a9db899f6e4140d7b12183cad7713bc1da587a842f4
2f6061dcd41734f619462754030dae534ee38fccc3a3333e2a7cfe1df64c34b1
2224ff9ef62f6d21f4f1a4e2815db655ee49a1288f414964e3bbddb7e36d82c9
52da6fa52436d4111526b2ce9e2cc849bf0bef40a87f71fa34b303141194c02e
6298f36dc0d4f25300fef8a603cfc334c821a854ae071c94fc8aa0988cbbe7b4
8489d71f4bc57c9d48d34c71acda0539c9bee413a201f95b9d3291f853b5dcd7
6b679ddd5f5a03f471754d5a219354c038cfaf55bde78c727b0948ad155c3860
333561631fcb5f6c2b379a3cfecd031f25af1574fc308ec4d595666768196398
90d34339685b15653ebadb6a3274153c6f0f02fdb50965b6fd00a00b41260ce0
ae7ba0978d5784f256b5982a8e35b2e1a221d7040d4de21a6ef32d79d8373777
1cc2f7052fc21017cc8c96ad7f6085395a84476a16bec18abacd04f24b9b0c4d
f3ab3edaf33a1877cafde5b98d414b93c8e502b018656bdc6af5ce3940eefe72
8c11ce1690091a69fb4c7bcb57ab5e21c3e30b57758b9c2c55c03b00cc3f64ed
3176566dabff0aa8ee78d288a8e6f87523509550499507f095b4184aa6d6b44a
b7ac0991262ba404463a160f119e9a757b228af828c59aa1ae8994932fbe18b0
902d2b0ab5841b577d81ca8a4c6b1041ca7e1c227e0f5b4ebe7ee266db1f9fb3
8510b92ae2ca7198c25fc862567e502992a1782a5d1a6d504d4c8a62aa0e302b
3a9aa9179e94862f909d0bf81c887bf25d1c485727dc09cf6734983febf760f5
0f35d043c429fb67c38aa9c4e96601790825b8ed197a3ac767c10cf058815e61
0c9026879435dae277a814607299e00f83f200ee2a6d63942eb10f4fe714a37a
6a11c0102293c5b62a266e463081c32b5740607ade676ab9aac1ce41dbe38bc0
35a92567bcc3369d484cc6cf70f1fa33311c3ddbeba86c027f87aafaf115adbd
581c44a65ddbdcf0c9fccae182e9289e43a5facd045064f0d61ec780c8a10290
5dc1a0b4aa0813fb009113b067c3669078e0e9307effd11146d30d644eb06d55
11510378b6f0836573867b2618af949f6017664d00258fa8d9a9cbba4dc2c596
66209578733eb358d5f20878529fade79330f6d69181ce2857418d45691f12bc
0d9c92a000e22dead5ea587613d825251e27d34021bd94fed752d9142c746cf8
3f8f245d34b848cd68d6803f0296e8abada240ca6b4c7b5f63631ae976c96dc3
12827ff135d52cd1235d6811705de142b952a79efcc9a67985fb9ba9a24d5cf6
cad7f2937d14ecf60669969fb6809f9fe8c83d9bd9d71cad5264bb8f04112b9f
769159935d59a4e29c4e97a96bc40020abc647d9c07f3b293526478449ad5f97
3cb7762ed18fc9369ba477d7d60029b33c3492fad8f946fb10028877b3939d29
f85a42e2cc7c73aed9fb0163903a716cf6d63f4dbbb393151eb9f5ac405b87c9
ae2638b548816c1d0e7b53177908217e9b31e62b8d55ac6283277eac5197b329
689ea5f688fd5456fb72438ceb9582d89ba8f0a9d8205456952b831e0e81b913
68a285faddae33e2043f6026f2e998e31e2d62565613fc4aab410e75db529652
d4a422b63aaace6c172fa5e81be152d62c4d7a74419428e220412aeed102aea2
64e5dbb970ea64309cc7104f98cbe532a2222075103a14eac2377e1e937608a7
5fd0692f6f57bd0e2c13cd31496895e15de680deedf9eb3ec5e4ec944c4ed688
e4a1cb7eac1edd98ce0bd6ce66c3208b52989eba32074f709c307e9846aa0bda
387d1fd2aff90ab88ccd046e3ee1e7ada1643a3d383ddf50bbbce943ca888bc5
b100409d6b0c6ca450613407387b5fb28c51130c55de734bfb7243d8e3079fb7
219dac137de26631bf133f47fe4e8783af520301be734f104a65a7a767399cf6
60de4e6738074b48a043b987df57b2df1d8d09bd270313be6cf689a477cd49db
d2ec9be5c6bdf2eed4f8f64e37d5dafe41d4f1f5967df195e210a4701812a498
7fe58a66aedba95ada3cd1a7e0c577b497dadb4eefabe786a458582f7d122deb
9a68c8d8b735d847880a838941e8c3d62c172bcff9bc36219e22db294acc1fc4
ea8ae2f7e1ad53fd9203b777c4241482560c6971562a616aaf957d2eb96ce192
8eea3e5a18329ab1a526077dffd54e9a8c358193febdcc3f94d0562113a6dd12
22ffbc802f88ae8fb9091a99eb2fb3f3f88b2927c73c3785eca9be60b5a3f211
263f49cd79b2b1a181143d834cae4db27eb5bf8496bfdcd21bfdf060420a5b49
e2f1d174d2839191f46f1d91f9cfa4291f5f8125d398b6746d25707d9b1809d3
dfd3d9946028365023c4c623247e09f754e66b7e27eab9914c6127799c1608ab
b00621b90e6e732f57a3743224f6ead7a326ec52c597b7cc114a235ee5bee0e2
598d4ce1dcbf92cf7bbd2b41ee1cfbadbfbd272538023770c3c726ccac5e5ee6
68aaf1aa9ff3e2d4be041e282cbcee79dfe72d127c0b01f098cf4144f8744b30
65fc9d7995633d28c19d49ebfd2b80ce02e5ec289674c5ff2771a9a79ab866d1
b26a9ce30fcf4989d4773c54b51c449a9417cbffea9be44273f1a5bf1d579e9d
780328de0d7610a92809e750223270d9bcec3066eef9251498d1eb0f0b84f584
3b1f41aa4faff36ee70c91bad3e08c64fb86fef02dcdd6f36a78d65c6b1111a5
166240837a5f8290f43c897e6e65a17fe3c5ec6189ac7fc93aa22a64db92d3f2
0002a4c0df62d671f68026ecacc51e804c44b3b4dcf190f7191638f9a53ad66b
49f7168d0c5bbd1546789f041e3bd3e206dfaa6da14abb6c0bec5509ae66f5cc
f54bb32593fe5449e7aef1ed5e5355795b55e289c51fe9f3cdd79ce459550af1
2965811ba39c392e7aabc0c00ea2595ffb67d4cfaecce492dc00d3ac5a231faf
10ad54e39ba3af0ea505f05bb3ad60f51f17d20eb52eebdf836110ac24810fe3
27c99cab418ef996871654e5daf6c2364a0bf5d23aa9355b2bded33b1912af8a
68e6e6831f97ed2b0a603c93005c6749cf487ea2f00fe07088aa07b7ba0b7674
393f95573bb9bf1b31182dc24a61795b39fefbccc72d23e2c793866aae8264f8
bbe4fc7694328ca5fdc8243b0a4249f488431c52b550e04811a28d1c96700344
538657e259f7d52ea08bed538bde11e83abaff5a06e6b81c97963c8a7167cdc1
c6c43b53608dbd7ed307e378e77a76617286d27d86ab92a9a7adcc9be142b691
d4b5cb2835d3c88c7e890ed8ce42b84c9e6789da4848e67e905409d3070ab2ca
f6f663354bf21a296b650aba358483e274fa1d7f25006c978822067d8ba58daf
326996146c1e150f58b47003a5a24591a40a16a4e75a92dbd0df73a320d64485
13b02488b74717d6f0ab29919e330002e0ea0d0ec25d589b98c1c9e1f44a64cb
fde7a6b35f6e72ab455f663f0f9945eb82e19901cf16229f82d32d7c8843111c
f146357bc5d8339362ad07c844c8c8fbc8252b4dd3a38bbd606bc1a4921bf6ea
28f58f84656b21794401e15ef63cbd852c4f53d798ab16d3753d2fe3a4ed1835
8950b00849e58ad4581f371a71829eae854a1222e7e77021ef20e1e176290dad
aa2784b8302c764ebfc0af0fc7b77fa5eaaf45a6122899e3a9be3e8d238a72e0
e78cfe4a8e348c7bdb1b3da187c028da37128f3c98d1b83d5a755d405da8f729
50dbb66cdf45dccfa9129f38cd678972757c7cbf07d226f92865ece617331459
d098cd93eb2be841d0cbc0e2eacf08bbe760e3805e38abbf6eb0091a4eb06705
5bc62d4dd2eb2dd100e301db16060a0b0a9f8e3a831b0dd672d8980a356dc3a6
59e6fd90d92572e46037c023f9abe5f24d86d2fce8a505cc62e3a3a4125ba224
390f877f3685f90208ac69ea036c537704f3415f29273c1ce8b1f68f3e391d6f
d5caae39b7778754c62195b3d55766af07fb66ceafc61a39c6fbda277e7561db
43eaa0cf58a5c9a2507471ad4d9288664859f8adf9c72e03482cedc5aa5a4c31
5990b080e346e64a69d79b7cfc9f85a41c2d4a971b257c68d2ff33e81716e9ba
eba5073c66e5d445264d8775c744d7c9669e059745ec825be521eec0c6fad0dd
fa0915c1a44a6d0bc450bbbbf018b4ddd0700be86ea79daec78b95f73b54d907
9cab3314504d7e73faf79ce2eefa02e04b884b9d3802ac060410ae1665bdbfe7
b3bfcea97ef2fc861008705bf4be78aa69ba987b16d705aff98c6e57ff560476
49da3dcc47a539bde6d634fc4409ee6c8ee7369f76f77d287e35df955be7bdc0
e54d371cdbc67aae1e1de738b5597ead2628311f9308ca01ee345530da202b9f
24b0d2a4ab8f400fc4df382687205e261f2f40df617e9788ee2bd730e025ce9c
15d8d83ee4ee9ab4a1e06a5549ddd9b6676e2185c7ec6da6370e8e879f2d8f46
d666d65a75c6f11016c3bafe768b1dd0f20f5d4016b150bcc464e9ead79bdf19
3d4b8c58cfc96f248ef929ca493ff2d82575a977c3e5ff591f994f860aeb04a9
b4d0319a8f9459c5ebc7b29e2b97a333659d92d4597e0bad084ae3e62cd7442b
a17e5cfd4547136a2250b3b2791504bedf0ca2b79894c7261f537db9f8a767a2
69c64d69d594cfd26b9c7243fed4cf0dbd4b33a67212653f7471541494bbf408
65fdeed06356aff9da3e8c35fa866e98a7becf33a50a9a42e47e5938d087583d
14af95d8522c53ef3b827d633bb544a7e30a72a2b0e9e1059c3154ca42eea7be
b086c4f726c4fd996c18ffaa2a0f382092f86bfb55292b2a584b176bb3fefac3
b43ed5d6b28b0e9d1d9eae076ca765f8c22f6586abee531d37e2ad5049f62745
5ededdde9e5942dd19577ba17dd209fb91a61e236c03145c18742000639d86c0
ff49dc036699db1e150818a1c10d2c1697ffbadb16c80bc7ca94050e9cd561aa
b16602980afe969d03a9f9bfc4bb2680f71297276e7e37d6eb73235a2edbdd9e
0523e1cdf0ccec75e0fd1c989c819494b335d6d44253df146531914f1ec54219
298ba188d1c4fca95773398cfc2c1ff2bc46bb6822419baa8f474ae54a59c951
ba5eef93f7c675c9150147d8c4f6e54ec03f10769550a2b35d7b3861f34fa8d0
54e025f4c17709f784b427c6c216cd564dc05abd4a5fd687c015decd34821d3f
cc820f0a1caf5402eb316394c41ecc1767a6cc17e7dcf3c696258eabf5285b94
251093c5eb3b657fb4deb9852d59f86ba365345df188e02d90001298fcce0e97
92457c8bbd27ab00bde422dee7608b1280d62827108e4e31c7677d4ff62648c8
3bfe0ec50d23cecb247dee8c9ff536a6e7f0f7751f1b69b1420194a6803f156f
0860e299159f2f43788ed462a0032b1e08761341e78f497fec203a6b545a6a67
00b60447f92c4b5fff0d43767d229c6493afe2abfb1562e6f7da7be96b9e80b1
60ca2be3d7f5287494c131ff5778f7f7be17d3ef147bf707325ad275280107f4
07c4428a2f5e76792834c941cf5f96b5f207027ac8a64987df054fd82c9fa630
d2d75cdad92a53886fc7b2d53b5b7b3ce396c248a78ecbd61c5774996ea9005f
6ec64d10b5dd4d0a9c925bcef44f4b6dd5e9e700516c67dcab37bb55a3ca1210
ed61d2224c1ff21fb9a1e2fcec3b474a1fee378f194cc765a2aede5f9d06bec8
63de894cf3ead624b9ae9f28eb1e24824d53efcac14921b25c2a917e3c9faa89
3fea238326cf3c7cefe0b2295e6afa8d9074e0660ac16015ff646523392880b2
15a161fc0dddf0ce24fc8ccbf7a015d33dcc1e0084a0020fba74bda481006ca6
46a561bf90b2d4cbf3168d4af34e6259dd24f8f17c00cb6f035137762370667a
48bd5b5745e5db73177a1d89626553245af3728f6ef6814da9b73df7a8469309
00441b3dc67e5096b9f100c4c6d83766e4f868b02a1d3d94180e5260929f939c
d997df978d95bc26020bdd3d8d369c74f023b316dc72178752c2b9ba270bae70
caa0c1aa746eab959a81c1d78fc97a9d8300732ddf2889b0e52afd2e2bad4daa
c737a4e9c91a7c6eb82d0131af3b37ff8b76a9b78a5c322e22fbedcb161e963e
04259184156f5f49b3b1bf776e203368d46414b303ba537bdd35056d6fd6af26
7a2832c4a3d11078ec12bcd6b77845c23674d9e744ea17264e0965f2c23a920c
fc96e67bd635acf9b091d61ad35a12ae9df7a959c535629b053efbfbb46b9f28
fcad04a1db03c5899421f86c62e16f79943dcc8beed52546d97f3032f41ca08c
a853b78d0dd7c906866146bfa7d5b972eba63f89a32c68e00e0a02dbf15fc2e2
663c378d947c0ac75d5e0b0fca9b749dc8e29b3505ea4f99531c6130a1a02ab4
ef85f6960a0732e5fbb8163957bd69de38de62106220ec07dd651e749213a0de
141c52ab45962ed57b402c092981a75415fe6ac2ebe958cb21da694f613a477d
ba371cb85202bf58e7c5243fd9e0d5e87debae8c87cdebb51c3c7a543d161b30
1afd69efd78c489820966262c6d87254a1cf5c18d1641b006efa095180a23ed3
5dd8c1679f387dea32c0f58c81b7151384dbab6f5021c6ac38c92e624343cd82
30d09bccc38c7f970ff7ffab26afdae6a45d051304fffc3ba4abc4e3c7af90d2
4a008a59e57a7b55d2e6655c8a071cd5a0d03c58bf878dcdd2f9468f071ffccb
b02ca13ee125a30fff7990d1cdeb63184f15ef929612eb752b3e7b2bcc86cb25
07b04c28da13a993ba64c0eff287186c5b964f2ad46207d9724b3fe2a470f432
78cbeb2a450c82db03d98027cedf2562b0345081322bf7b5f8c9687b7b1f17d8
970269365580d10dff76a8644b7e22012724c935bff159e166f94132f89fd9e1
e5fd11523d67c62daa746e81ce1e3347b667490f5ddc30d38147c39cdcdb07b0
1a6f10272ad165f60ea565f9547bfd645e5b924e7a5307aa7eb59a140c84d17d
644d3eba295350547166b93f5ff5a4dd607404337f4f68bc4a9360b25301e896
28885b08b91db9f143d973a4a00c61a8dcc9f4273d70358e424aeab1077f9ee4
0ce0452cb6f3223f0c11d437fc29a70f0904ede56eceb510083108d9f88c739d
a52a50c42223ac5dced0654dc1586f948d296c2c4f5339145709a7aba4ac29b7
c3b806cc9a769ab8247da18cecbfc19267109e38cb99a37f384e448eb501e9f7
4381fc5f12c0dd6217acb5156a3654a8c6dd60dc4ac4c15f55d105d5248f52d3
b62ca03c8b350041be86c81842871703a5634f261e875f7785f953915b2e6330
8c8cf90886ac44f28d5a4c76983e7bd30febed76d7aadb350bad484dc54265ee
aa62eaf6f591868ac3899629e2952032604b6e220edc3995495cf43e7cd6e3e6
26adecbde74b76b3383e7bb24eca630e68d741ad9caf4804bbcd56374cb0717b
9fc887901db4d8fe3fc5c02f5f8a8cc29b453cad4201f4a11ef0cdef4665084c
7b362fdb7bc7677abc3325fbebdcbc7df43107ef67d432c29d719a548270a38e
2ebd95411846ccc9b10013b5fd2bb5b72f75d32758cb0670be6ad8a68cb58cde
afd4d813445072665997b752c8428488d5485a0eeed01e4c84fb501b0443c836
60fe1c01c263f902ccee6929e12d29adb5f578440a6b2f1b26788cb97f4bebd3
05dbdd0c73c9e972ea5eebdf6d59ba1a08c1944760147051b78bbbcbf1956236
c403416fb87b665d64fce46662edf45240e610cbd343ade03cf733aa48abf46f
7a28b0c7bcdbd7ea5f8c408cf89bef06092b02de516cdb936f877f8f383f7a07
6d1d6043c5b7ff922b1de4739df30ae2c0d6ffd97cc3ba77a1b5243fe616bfae
b2586e5362c8aca08e6fa70feba83b2c51215f98bb693a6f7d3df700529766d4
8c2a8181d4cc35fb1d75e190ac227ae188991a3c7b928d17ef3d48a8e3613b8d
24266d9e20397f2002cef9f3f77af59317503ec7c55651a1553cd81db93b228a
b464d9033fa9d6bea19c61b479e99bb421032bd86ff01c23ee80f305a0e50754
2d254db14f8099e8cd45d3c7fc0b1dd82f0041cca9bf5fe8d755dd871edc6476
a142f5ca10e17f2ee2179b4e4a7e1650037a4594d87b653e14ce1d494576ca81
3a767e8124470ed33b347f8dc2a082e33046326474a969fce5e67a2b2e8a7569
2f07a4a0108b159238646a8d8a1f159b2b93b17a6bff4c8a570a95b933d23a12
3d9fb0cbd9e5644052148a1ca6c39c3b87fb00235e0d14f15843be1ee4cd4283
cf1c2274a885ca372d8a37f677bd26b036b9bb717d812ab8f96ae28be0e171dd
bd756bd75b95ba32e89367ffaf996229c895e3c9e92d5313bcde4930066f38da
451b5b19a4745614b8b292da6de0f70cc23302dc95f57d58f187ac46b8c1839a
2f30f0a01ac1e6f630055eedb00ad4786ff51d0871eaa8ff06bcff0a609db411
83584bbfef204d61b0a81aa35dc11c456d45187be9ba0eac3621316f693bd454
7b5e4a5a501ceb285ba919bfbb74c8e77e9a9e0ef90ece1a161a6f1637dd0505
449ee346f37a6691c3d08a099e72f5d64a089009818a7078573813e29d7c9c4c
1d516506959eba78e1982864deb955b0037c74d60380ca5cf1348025e7c17c93
e48c46b2a5f728ca37b6cbae736d1b380b2e5c98a804863a1d1d809ff0853e38
7eeb8165a24fc584636bcdeef4cc172cf9ae88ddde0ee952975cc75fb680d1f0
52a6f1fd98241d443466cf62c79ffca5d7402d0e838c4ba9bf3f0cd736bbe4d3
414adeb84119397e5c522a7057c7f7cba8cd0d10d04653fb04f6e245397238ed
afd7b623ff3274f4efe391aa3ff8bf0d0898123c86338bc8541188cf585e675c
3e3d181700899dde3fe06b851622ec35eee60c0d1edeb77b3957d506d131eea5
bd803d4481de7ae66a89a4cb50b8c19d6a3fd2c9d5226c282d28fc5581a33b7d
a1820631583ddacba157198ed89ca788f051a016a075040b6f05c8a34da269b0
6a07479b2c4894e061079f1ecd51fa801fa47d895280476372d8ec5ea5af6aea
490ab20c77b72abf49079957e7fb70db2c33d6c3f8af2ccfc09e8f8f0d5fe184
08a9d5b35029c199381c7572ee9ef3e854e0ac21fa23f27d1eaa3d8199b2f3db
84b8c3a0102805067eb69c4a080fcb0ffebf698e13d3a4c23f72a667b25cac8c
6a8f8bd18fa31057de9d0f46ebc9a775f5ce4fb1435760b8fb60d1ed99435a63
13e88ae4bffb8106cfb364d4033765eb78cbe30faaec724c4fafa52d6fe97d44
86823d3842b6400c765f5db87e2467251fcfc9316a497c8ce60f1b9c777c9e87
334377b6b7cc8b73814e6b8d2460cad88b975ffa42feef2b42ba400b2624580d
213ed4a4c0178decf9feca757f2558daef6210e0513d9af9a6e80cb5419e57b4
26cdbdf52695fafbcfa71c58fb0efcf0711b4962309dc04da0afee2bfcde18cf
b3c7e4c443b0f19404a62d2e60b27b128e84a19701ba15d7a17ad4fcb467821f
47ff70b69d1060d3660c029bfe7f15d1257680eba44c41ccae3821d7a8323c91
0e206ccc3e3b69be42b7339dd987893e4e05a47b09af13efd3747110cd4c15f9
43b0ac3c7c10caa0db6ccc70d7a91287efad5f25ee62cde39a2751d9f841226d
991862d658fe6ae88e844e678084204707f741afb5b1d2593b7bd56f5c7714ea
cb5adfa457b13c3ae354c2560e2b2b0370a1876f18e758c77aaf8f69225b894c
a091f286ad0475ea0bad9e17db08ce4f4cfe2dd0d84d977f57b8f4c3eabbeff7
4b064babf3ad577a4b932294e5629284e5e620756f20f42d454150ce64f6a2d0
5ad29541e64bedddb6e624db2743a0c5c0f36ead6193fc51aea581d3ca30be2b
19600188863a42b03d94b9484f6c6972d28838bcf22667dbca19c8cf056244d8
2491813481aee256f6a317d0a54c3937f44e21608367e5d13e848e2f72f1a09d
41aaf613c6e43ee9a9b97f8a9802ff0e199c377685778d13b813e764526f2d29
3e798af9ca851feb57b4e8b90ab74e8bbb261daded031978ef2f954c22133910
5e02f998dfafe7be55115e3e0b8f60ae605f42dddd2133ea2d0bb76daddb851f
0c29e1602dc70fed7ba6a92164389c99096ce60f737dfb1a0dfbc405ab8f3f0c
223f564eb46862e1559f9c7702dc7dace10b0e6ede1a536cb871105959b858f8
571175fec05a39752ed4a4fa55f144f8a590b9bfdab45f18474c16ba345398d9
36c0ff3fc4d489e09c3099d1e09f8fe1ac6fb9df8ec1fa812496601e29b49d41
37642d8239e89d2c47cf9065fb78fee71b2be616521061ad4f3f351d7b729d4c
0d5f1d51a53d6b4b4339daf3c53c0b152a853cd60ba047259372355b669d941a
17b37d9252b4ad088ca120eae44eed754bc27bfbf8332160bebb083e47033d5e
ff44b71abdee73f8650cd57e578ad7290bbfedacaa8bfddfed8b6bb19cf0378b
902ae219af79f3cb9758ee79e0db553c811bfc7d7d79e5062b31d96f588df467
bc23f561477f3fe7e0dcf5bf282ce754c3a07cfedce81d1a948cd7da07d97c88
d377108dde64967409431101107411422e094383d295b2c90cd0d4ebd11feaac
735efcd019f657aec77e827364b6bb7d8744c3eac01801888d7cbd5d877487aa
4f659abddd331b7b26023d207bd7c91dc511ae19b529b12a4811de983964ee84
11c0e0cde000f0eca2026963016fd2a291ca2a2f79d0aa92d4003ff65f4fde4e
2e1276de2c5799b7c76aa14fd293aa24e57d4f6faaa294ef064f32e1d0cbfd50
9128e10b34c049db4cc16def70a230c9fe495a178a2d108c9fe2adfaa56ab930
d1d103b06d7a799f48e16bbce187bb3890745116a3e33ccc57630186f0abca01
6f3ba205c9b05115238986bd7eb57b101a4cd6d507b658b79cef7215b0687fe1
cb9d834e854e4dda8fe585265ca528709bff9a182d9a95ffc48367d50fa4db4f
f786ae21579af17b33d21999ac8289284b70258588a963db8cb94d7fddfa4627
fb3385d2847ad848af1b349bbc9cd83606288ca10e1d6e0d637278e25ad8dfbf
257588d3ce9b0fbf9ea096765984a20d2f869ec8db74d0e3e1f0d7a75fb1a924
639dad81346ce481ae9b2a1febedd3fc6782e35eb67d22883a0d27597bdcd7ab
482dd6025ac1d272a996e4e10fb9bd6a7c6216628e068629ae3f2c3f21bd1232
f80d9b2634a2ca988c0aaaef7b2b173e9d3c9d1232c2c66a6f4c05f9e5ca2c9f
b5e7f5ec52cf3fc9a0cf92bbb86653df3f1b2c55f68dca3040c1fbf58e72fb06
18c8af1f4b5dacb3e929138ac2de2a2d528a650bcb963270985961b127321306
28e3127711a4800df54cbb7ca5b09c38f85d729c05658ba281aef22b0d37925d
2819bb428ef67c8b62e8481a6cf80d9b4b8ae1b9116517ba0eab299021a67e7b
2c662c55a5c690706b742561536252aede1ba6d8fe9d4c2370ea547f3710c405
d7116de057bc7c577c36534ff91ae315ad1a384ef232be46fab35ab50ac5fffa
aadbf624e6c8c8c14ee3b7c41e8da68b36ce8b571d2d7cfba88b28a0fb8ad197
e8b5fc412c06b020abfc73ca618c96b0e9971fda76c0652c287cdc1eba4f4408
377decfdcf3130cd63e64cca8cd479c576402028127ba9639242bc5223c9bf3c
eaebff73f26644a5fb214fa3fd2c1c5428293bf6e5b13a9e30944486144b5041
5013bf985673c81205ed95caa8a6e531fd66035e57ed4cd9abf2040dd07ac45f
287ba4ab0d99785d28855d621443ebf44be39414858356abc1c61c01fb2cb33c
db6ffd92ce726df5ecfae09d1e11a16be09fc6a4b6ca658cf6bb98c7dfb246e9
e7e2cc09c232cede6290b73ce32214b1a714f2f4daeebfccf59c790f7f782300
e65751d65dc34bee5ac324877532987d7b6b3f4909ad5ba31c46edf332a314db
9690c16f0225bdedce0202f5f92e6925fafcb37c99fb8c8539b54448d4461008
f604b1ce0b857fa2e69a4f2f100d2e940345d04713815fa0ea56561476026eb0
0605522fdc7f7ef7d87eabb8a08788604785039ede36ba8e9f32ff643d0db645
20cf0ca03633baaa1138b639bd0eb9174c06d1254dcba303faba0ab26f47d451
7ece82ef3ff9846744e0132599fe1621546d0466606a1c7d4dd0335848b5e53e
58ad491846a535e12166b6773769fec31e69e4e2b61c4a09d931e3af05b0c9fa
a80a6644d011bdc4c1bca66cad60ac5d258f116d1e2f8b07025ca18599d59f73
6a4f6467d84d57d2a18496b98edaf3f02d548467146adb5be662d72ab20e9fc4
337446f4614449d86cc450968417ac2ed530cc9d5b43a8e75a5f3b6e3551180b
775ba25e35c113ec2daf34a978d1e1e64baef45fe6b2b00e54c4860adf91196b
21800ec18f94a5cd7218e376863585d4df3c1aac058689e11341b2912a231de5
4749908de5e8b1cf299fe2bdf2d23e2a298dcf1a31a3506ae3d2ad9b7224b52a
ef387ad59b31f3cf3efbc10999f3593666d89e2b8f0b5302f4c5484d0843ac9c
9fbb7206c800a828d71d91ee51a070eadd59e3ddcd9c80a50fd80a0da6224926
7fd805cb651b019f08d2c46e576d0078562e06e49f542622d47605e827398198
6f8e0779f5a1af229dbd71d1a50314b496699e0795591cba1fdccc9403d022ea
27b45f9945ec1ece9d728d0768955d2c56aa915aab56dd7f78c90a40051463dc
9324b0b8c89400daa3ae7f380a72bd0f427b99bcfe3c10af5b9e625651ae1779
eff34d43c7f4b4c4b6d7b324a4877e8be171271fd6bbc196cb6eb92fb9a17bd8
4eb9369e626a05487ee699d0739a79ddf11e85b5ef1ee5fe5047fcecf2ee3ead
ef40218656c672a63333efbf0f9935d850bdfd3c3d0a1bad44a2b327cfc7df2c
bb6f0b6b99510a5a458223dd3e5df0f6993f1810518c4483f2f5b034aa24b681
a9dacc87766efb84d7d4d2badde0ba7fa2c032d8f6c0e31e9b9b33f180cabf93
56b28275056fcd34cfc362032d6d3516b5d81539ffd7f965b3f8a3cbcd381505
f56e3c6447909640bc339c65a05689425dc9d43ffc727374ea6d28c66730b10e
7b27c0cb260ec721b637d245b7def4023f7093bdf63d8619aebcf56febac2b37
208b0a873d7315512a31edecd8bcb999ec0127bd9d73af67f85de99bbcd84786
6de963162ce0e4c6b4ad2d2433f6d26cf6c83297c7f482d14878933ca6db51ff
5179e0e308fd4b985bf6afcbd847ef9d10d324f5724cf4e7da591bb8eb1f5f51
cf547026cfeee0e6f6022df789f571aba8325da7b25ec1759dba9417ed8c983d
3511e6f94ec9821b392e59000619821f1b83124a3b692cc62d6a586a63ca65cf
f4460ea16325ed296c26db6534a46ff63a4785f40d5bb1adac1c2ea255e262c3
2943e717adbb3bfef2ea3e1c822bc22652b8b403049253649079955ffec43f5c
8441ad156df085f536d520ead27df6d470abdf07466f30deddfce90bbed7cc46
d28c79b0ff4621638f760d99fffb55927a5daffd47873fc4a9ea5bfa3c9abf8d
aff65e6410d0a39edb37e2599d135aca0656aa6c79b9eb6c4eb39e7a6aa63340
c8fbaea37da75360dc66b0017e941c7532a35928fe5a659e696f8a556b64d317
2b073012ef676fc4549bbfe3f58ca7a7f78450fcff0666e0af4a4575623a06ef
0c59fe65c5f7766909a28aea343e4e7c6a175c57343ebade8f9ba5e3731e2d0b
e272493d28ca7cd94095aef71031983fbbfcd5391ba337dd5ed64c9e98ab9af2
4fa4bf2c3215318fd2f70954b763bac3a344687e0ecf15ec6f0dc5e92b3cbfbb
6643226b023f679ba32f2786ae5048c839267e0c54c24ce6b460ab3cb5e9e9a6
c5b3ec7926c85f64ff1e198840d18217dd30ccadf404e6b04e9ecfe1c154e4a5
3a1c2d3aaf318c29216e6153670a18a7954fdc72061b9d339a2433ebbb728ccf
3237dc8145630c0f36d2224c74072d283383bdee90f133b6164221d625aa34f2
11edc08323fd21f0915f46e69af4f1c6dd9b9bbe1dcc2fef81d485ad211a9395
4caf9025fd3542cefbec4602450da7a54941ba6d4c3f7acec423b851788c5418
876ff21fe2fe83e4846a9e25dac8e49105f7298c82ebdf45179ed59ab2a039e9
cf823410a9ac77ca9072602a75a66c78613c8870e9f4cd81371385f221a79385
8df48c87ab39fce39249452b6c47492b6df8f0c2a6104fe24adef4a9fbcc0fe4
e7b8baf6e161403c371fc22559f3cdc75a172b88f381ad8bba275e937c704979
9106e99eb2f087703156b26837ee61174a38f3605eb7a7a37f08eade9bf38f2b
b22f549f3cbae29e5f254e258d52ba2a6e7b617cb2c4eb008b5ed118531a5be9
d71654fe2de4ae107ab1cee16b76bf60abc404e93e2e8c8bdf1b4baa5216c732
33ff322bff06817c2d4ef0c00f97d75c61fd17e4d8fee68def97ad2bd9001fc6
cbde875bd1ce8575b363e3d88881192394d9e884f9bc92f8970b5e6479ee7a40
dd5465dda1522a92db58c06b6399fac8cc1ac92941a26ea662e637e34eca1d9a
7fb2cb21da1a6ad8a6cf744857f8e12831a35a642a04c7d7bc63f53b648d6f6c
d0ce96da91653398dfbfc3deba18d3254fe0d23ae786520fb4cf604c2b526f5a
~~~

# Changes Since -00
{:numbered="false"}

RFC Editor: please remove this section before publication.

* Follows draft-ietf-cose-sphincs-plus-13: the check that the last 64
  bytes of priv equal pub and the rejection of a key that fails a
  check ({{keys}}); the alg of a key identifying which of the two
  algorithms is used ({{keys}}); keys identified for HashSLH-DSA not
  used with these algorithms ({{parameter-sets}}); the recommendation
  to use the hedged variant and one variant per key pair ({{signing}}); the
  randomness requirements at n = 32 ({{security}}).
* The measurement uses SLH-DSA keys generated for the run, with hedged
  signing only, and replaces the figures of -00, which signed with the
  test-vector keys ({{measurements}}).
* The test vectors are unchanged.
