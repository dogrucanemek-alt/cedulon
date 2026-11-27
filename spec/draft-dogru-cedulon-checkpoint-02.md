---
title: "Cedulon Checkpoints: Epoch Witnesses and Transparency"
abbrev: Cedulon Checkpoints
docname: draft-dogru-cedulon-checkpoint-02
date: 2026-11-26
category: info
ipr: trust200902
area: sec
workgroup:
keyword:
  - Cedulon
  - checkpoint
  - witness
  - SCITT
stand_alone: true
smart_quotes: false
pi:
  - toc
  - tocindent
  - sortrefs
  - symrefs
  - comments
author:
  -
    ins: E. C. Dogru
    name: Emek Can Dogru
    org: VERAX TEKNOLOJI LIMITED SIRKETI
    country: Turkey
    email: e.dogru@cedulon.com
normative:
  RFC2119:
  RFC8174:
  RFC6838:
  RFC8949:
  RFC9052:
  RFC9162:
  RFC9942:
  RFC9943:
  CEDULON-CORE:
    title: "Spend Receipts and Payment Rail Reconciliation for AI Agents"
    author:
      - ins: E. C. Dogru
        name: Emek Can Dogru
    date: 2026
    seriesinfo:
      Internet-Draft: draft-dogru-cedulon-core-06
    target: https://datatracker.ietf.org/doc/draft-dogru-cedulon-core/06/
---

--- abstract

This document specifies epoch checkpoints, the transparency witness
and the anchoring of checkpoints for the Cedulon audit layer. The
object an audit hashes is the bare checkpoint COSE_Sign1. Registering
a SCITT Signed Statement remains allowed (`MUST-T11-14`) and that
outer statement is not the object the audit matches. The spend receipt, rail-extract reconciliation
and trust-root rules live in the companion Cedulon Core document.
A verifier that pins a witness key and holds a usable issuer root can
detect a withheld or rolled-back checkpoint from a body that answers to
that root (`MUST-T11-16`); without those pins the suppression guarantee
is conditional.

--- middle

# Introduction

The core document {{CEDULON-CORE}} defines the spend receipt and the
reconciliation of those receipts against an authenticated rail extract.
That result says nothing about whether the issuer published a complete
checkpoint chain for the same window. This document states that chain,
the witness that makes suppression visible, and the two media types
those objects carry. "This revision" means the working tree whose
packages are prepared at 0.19.0 and are not the 0.18.0 release on
npm; `docs/UPGRADING.md` in that tree lists the differences.
{{CEDULON-CORE}} targets draft-dogru-cedulon-core-06. That
Internet-Draft is not in the IETF archive until the two drafts are
submitted together. This revision does not claim that post. The
audit procedure is the Verification algorithm of {{CEDULON-CORE}}.

# Terminology

{::boilerplate bcp14-tagged}

## The witness root {#witness-root}

{{witness}} describes what a transparency witness adds. An inclusion
receipt checked against the key it carries says that key signed the
statement. It does not say the log is internally consistent. A receipt
with index equal to tree size equal to 1 verifies at tier 1 while the
proof is rejected. A log is cheap to invent.

A verifier MUST obtain the transparency service's public key out of
band and MUST verify inclusion receipts against it (`MUST-T11-15`).
Inclusion receipts that cannot be checked that way MUST NOT be used
as evidence, in either direction: they cannot establish that a
checkpoint was anchored, and they cannot establish that one was
withheld. A verifier SHOULD report that it left them out.

A log holds statements from everyone who uses it. A statement held by
a pinned log MUST additionally answer to the issuer root before it
counts as something that issuer published (`MUST-T11-16`); otherwise
another user's epoch, sitting in a shared log, reads as this issuer
publishing two checkpoints for one epoch. Without a usable issuer
pin there is no issuer root to answer to: a witness body MUST NOT
produce a withholding or equivocation verdict. A body that binds a
statement this chain does not present is reported as
`witness-entry-unattributable` and makes the guarantee conditional; a
body that binds a presented checkpoint is not an accusation and raises
no separate finding.

Anchoring and withholding are different claims and need different
evidence. Establishing that the witness signed a statement hash needs
only that hash. Log membership is tier 2. Establishing that an issuer withheld one needs to
know whose statement it is, which an inclusion receipt carrying no
statement body cannot say. Such a receipt MUST NOT be used to report
a withheld checkpoint, and MUST NOT be silently discarded either: a
real withholding must not be buried by removing the body
(`MUST-T11-17`).

## Checkpoint claims {#redaction}

An epoch checkpoint MUST be COSE_Sign1-signed with the header profile
in {{CEDULON-CORE}} (COSE Profile) and MUST bind all of the following
(`MUST-T11-1`):

epoch, `startMs`, `endMs`, `receiptCount`, `chainHeadHash`,
`totals`, and `prevCheckpointHash`. A further signed label is
ignored. The witness payload is the other rule: an unknown label
there does not verify.

The checkpoint window is half-open `[startMs, endMs)`
(`MUST-T11-7`). `receiptCount` MUST equal the number of receipts
(settled and aborted) whose `timestampMs` falls in that window.
`chainHeadHash` MUST equal `receiptHash` of the last receipt in that
window - the last link, in issuer order (the `prevReceiptHash` chain,
as step 6 of {{CEDULON-CORE}} defines it), of the chain
inside the window, not the last one presented or the latest
`timestampMs` - or null if the placed chain fragment inside the
window is empty (`MUST-T11-2`). A receipt that cannot be placed is
still a diagnostic record of step 2. One that sits at exact `endMs`
is `receipt-chain-break` and `window-coverage`. Moved inside the
window, it is counted, and a null head is accepted when that placed
fragment is empty. Giving the unplaceable receipt's hash as the head
is `checkpoint-head-mismatch`. An empty epoch's
`chainHeadHash` is null. It does not carry the previous receipt
head, and it does not mean an unplaceable receipt is the head. An issuer that needs that cut presents the checkpoint that
holds the receipt head. The empty-anchor example is this case only:
the first receipt is bound to an old head, and the intermediate
epochs are also presented. If that first receipt is bound to an old
head, an empty anchor alone is `receipt-chain-break`. Making an old
full checkpoint the sole anchor drops adjacency. A full anchor plus
the intermediate empty checkpoint on the main chain clears the chain
and head findings. Where `totals`
is present it MUST sum only receipts with `outcome` = `settled`; the
one permitted absence is the signed redaction below. On the
diagnostic path only `outcome` equal to `aborted` is excluded from
the total. Empty text, the number 0, and unrecognized text still
enter and can cause `checkpoint-total-mismatch`. `aborted` does not.

An issuer that publishes a checkpoint without its totals MUST encode
`totals` as null in the signed payload (`MUST-T11-12`). An empty map
is an honest zero for an empty window and is not a redaction. Because
the redaction is inside the signature, it cannot be added to, or
removed from, a checkpoint after signing.

A verifier MUST NOT accept a redaction asserted anywhere but the
signed payload (`MUST-T11-13`). A presentation-layer flag alongside
a checkpoint is chosen by whoever presents it, which is the party
under audit; honouring such a flag would let that party switch off
the totals comparison for a checkpoint whose signed totals are wrong.
The structural claims (epoch, `startMs`, `endMs`, `receiptCount`,
`chainHeadHash`, `prevCheckpointHash`) MUST NOT be redacted: a
checkpoint missing any of them does not decode, and a verifier MUST
treat it as a failed checkpoint rather than as a redacted one.

## Genesis and continuity {#genesis}

Without an anchor, the checkpoint with the lowest epoch in the working
set of {{CEDULON-CORE}} (Verification algorithm), which under a usable
pinned issuer key is the attested set, is the genesis checkpoint of
the chain and its `prevCheckpointHash` MUST be null, and a presented
checkpoint outside the working set does not change which checkpoint
that is, whatever its epoch. The attested set is the presented
checkpoints that verify under a usable pinned issuer key, as
{{CEDULON-CORE}} (The issuer root) defines that set. A window under
audit usually does not begin a stream, so an audit MAY instead
present an anchor, as the audit procedure of {{CEDULON-CORE}}
describes: the issuer-signed checkpoint immediately preceding the
checkpoint with the lowest epoch in the working set. An anchor is
used only under a usable pinned issuer key, so that working set is
the attested set. A presented checkpoint outside the working set is
not the checkpoint the anchor precedes, whatever its epoch: it cannot
make an anchor adjacent, and it cannot make a valid anchor
non-adjacent. The anchor is resolved
against the issuer root like any checkpoint, and it is valid only
when, in addition, its `epoch` is one less than that checkpoint's,
its `endMs` equals that checkpoint's `startMs`, and
that checkpoint's `prevCheckpointHash` equals the SHA-256 of the
anchor's COSE bytes. With a valid anchor the checkpoint with the
lowest epoch in the working set is not a genesis checkpoint: its
`prevCheckpointHash` is checked against the anchor rather than against
null. An anchor that is not valid anchors nothing. One that answers to
the issuer root and still does not meet the checkpoint with the lowest
epoch in the working set is reported as
`window-coverage`, identified by `anchor` (`MUST-T11-20`); what is
reported for an anchor that does not answer to the issuer root is
stated in {{CEDULON-CORE}}. The anchor's own window is not audited;
what happened before it is the business of the audit of that earlier
window.

Epoch numbers of the working set of {{CEDULON-CORE}} MUST be
consecutive integers. Adjacent windows of that set MUST satisfy
`next.startMs = prev.endMs` (`MUST-T11-8`).

A later checkpoint that omits a prefix of earlier epochs (prefix
deletion) is not always dependent on an external witness. Removing a
previous checkpoint while keeping the next one's signed link is
`checkpoint-total-mismatch`, identified by `checkpoint-chain-0`,
with no witness. Re-signing the next checkpoint as a new genesis
passes. External evidence is required to detect a self-consistent
history that begins with that new genesis (`MUST-T11-9`). Without that
witness, T11 guarantees about suppression are **conditional**.

A verifier that
holds witness receipts for the period under audit compares what
the witness recorded against what the chain presented, and reports
the difference under its own name ({{witness}}). A witness that holds
a checkpoint the presented chain omits is not the same condition as
a chain that leaves a gap in its own coverage, and the two MUST NOT
be reported under one identifier (`MUST-T11-11`). The first says
evidence is being withheld; the second says the evidence shown is
incomplete. An operator who cannot tell them apart cannot tell an
incomplete record from a concealed one.

## The transparency witness {#witness}

The log entry, the candidate entry, and the object whose hash is
taken are the same bytes: the bare checkpoint COSE_Sign1. A SCITT
Signed Statement whose payload is that COSE object, content type
`application/cedulon-checkpoint+cbor`, remains a registration a
deployment MAY make (`MUST-T11-14`, {{anchoring}}). This audit does
not match that outer statement. What comes back, and what it proves,
is stated as two named tiers.

**Tier 1 - the witness receipt.** The witness returns a co-signature
over the statement hash of what it recorded: a COSE_Sign1 whose
payload binds the statement hash, the entry index, the witness's
tree head, the tree size, and the algorithm name. Verifying it
establishes that the witness signed those fields, and nothing more;
in particular it does not establish membership in an append-only log.
The receipt is a signature over a statement rather than a proof of log
membership.
Tier 2 performs the {{RFC9162}} tree operations this profile states.
It does not require the {{RFC9942}} receipt wire (the `vds` value
395, the `vdp` value 396, or that document's Merkle-root payload)
and it does not require the {{RFC9943}} CWT `iss` and `sub` claims.
No adapter in this profile turns a Cedulon envelope into that wire.

On the wire the witness receipt is a COSE_Sign1 under {{CEDULON-CORE}} (COSE Profile),
signed by the witness key, with content type
`application/cedulon-inclusion+cbor` ({{iana-inclusion}}). Its payload
is a deterministic CBOR map carrying five entries and is not a CWT
claim set: label `1` is the statement hash, label `2` the entry index,
label `3` the tree head, label `4` the tree size (the number of leaves
at issuance, an unsigned integer), label `5` the algorithm name (text,
`rfc9162-sha256`). The two hashes are text strings holding the
lowercase hexadecimal of a 32-octet SHA-256. The statement hash is
SHA-256 of the bare checkpoint COSE_Sign1 octets, not of an outer
SCITT Signed Statement. The entry index is an unsigned integer in
the range 0 to 2^53-1. Both hash strings MUST match the hash-claim
grammar of {{CEDULON-CORE}} (exactly 64 lowercase hexadecimal
characters). A value outside that grammar does not verify.
A new issuer MUST emit the five entries. A payload from the -00
revision with exactly three entries still verifies when the unsigned
copies of `alg` and `treeSize` are absent. That verification does not
bind an old SCITT outer Signed Statement hash to the inner
checkpoint. Outer COSE octets used as the candidate can pass tier 2
while the inner checkpoint is `checkpoint-not-anchored` and
`witness-entry-unattributable`. Inner octets used as the candidate
drop tier 2. Anchoring needs the inner checkpoint hash.
`legacyTree` names the form and can be true when `ok` is false,
including under a broken pin. A -00 receipt that verifies is not, by
that fact, an anchor of the inner checkpoint.
`verifyInclusionDetailed` reports `legacyTree` for that walk. The
audit report adds no finding and no warning for the mark. Any other
entry count, or an unknown
label among the entries, does not verify. The map carries no statement body: a
receipt that travels with the body carries it beside the COSE object,
not inside it ({{witness-root}}, `MUST-T11-17`). A receipt whose
content type is another value does not verify. A five-entry payload
that lacks one of those entries, or carries one of another type, does
not verify. The three-entry payload is the exception named above.
The content type is the check {{CEDULON-CORE}} (COSE Profile) makes on every
object of this profile.

When the witness issues under {{RFC9162}}, the receipt may also carry
`leafHash` beside the COSE object, the hash of one 0x00 byte followed
by the statement octets, per {{RFC9162}} Section 2.1.1. That field is
not an entry of the signed payload map. `leafHash` is checked only
at tier 2. A tier-1 receipt with a broken `leafHash` still anchors.
When `leafHash` is present at tier 2 on a five-entry receipt the
verifier recomputes it and compares; the proof can pass without it.
A three-entry receipt does not compare `leafHash`. A five-entry receipt carries
all five unsigned copies, and a missing copy does not verify:
`statementHash`, `index`, and `treeHead` MUST equal signed labels 1,
2, and 3, and `alg` and `treeSize` MUST equal signed labels 5 and 4.
A three-entry receipt MUST omit the unsigned `alg` and `treeSize`
copies. An omitted receipt is not evidence of withholding and is not
given its own finding when a usable witness pin is configured.
On a five-entry receipt, `proof.treeSize` MUST equal signed label 4
and `proof.alg` is required. On the three-entry legacy receipt,
`proof.alg` and `proof.treeSize` are absent: a present `treeSize`,
including null, does not verify. The legacy leaf is the statement
hash with no prefix, and the leaf index MUST be strictly less than
2 raised to the sibling count. The signature is checked against the key the receipt
carries, and that key's SubjectPublicKeyInfo MUST equal the pinned
witness key; a pin alone, with a different carried key, does not
verify. On a five-entry receipt, verification is against the signed
tree head at the signed tree size, and the leaf index MUST be
strictly less than that tree size. Checkpoint numeric claims and the witness index are
integers in 0 to 2^53-1. The signed tree size and an {{RFC9162}}
proof size are integers in 1 to 2^32-1. The -00 revision
described a different tree: leaves and interior nodes carried no
prefix, and a level with an odd count paired its last node with
itself. A receipt that names an unknown `alg` does not verify.
The audit reads the proof on the tier-2 input. A valid proof carried
on a witness receipt is not read by the audit. `inclusionProof` is
not a field of the Spend Receipt, and a proof carried on a Spend
Receipt is not read either.

A verifier MAY be given witness receipts for the period under audit.
It is a distinct input from the presented checkpoint chain, and
supplying it is optional: a verifier given none performs the same
steps, and reports the same findings, that it would if this input did
not exist (`MUST-T11-10`). Supplying an empty set is not the same as
supplying none. An empty list is a supplied list. Where that list is
supplied and the tier-2 input was not, including when zero receipts
verified, the warning `witness-inclusion-not-exercised` names that
presentation. An empty list beside a tier-2 pair does not raise it.
It does not by itself fail the audit, and it does not prove that a
witness was queried or that the log is empty. Version 0.18.0 raised
that warning only for a non-empty list. Absence of the list means
the verifier was not given one. It does not prove that no witness
was consulted. A tier-2 input of `{}`, `[]`, or a one-member object
is `witness-inclusion-invalid`. `layer2` values null, `""`, `0`, and
false count as not supplied, and with a list they yield
`witness-inclusion-not-exercised`. The supplied object names
`candidateStatementHex` and `inclusionProof`. The candidate hex is
non-empty, even-length, and lowercase; an uppercase candidate is
refused. A sibling hash is 64 lowercase hexadecimal characters. The
two-character string `aa` does not verify. A 64-character sibling
does. A missing or
wrong-type member is `witness-inclusion-invalid`.

A receipt binds a statement hash, not a statement. The body is not
carried by the receipt and a verifier will often not hold it. Two
levels of checking follow from that, and they are not the same
(`MUST-T11-10`).

Every receipt MUST have its signature verified before it counts for
anything. That is what establishes the hash as one the service signed
for, and it is all that comparing recorded hashes against presented
ones requires: the verifier computes the statement hash of each
presented checkpoint itself.

A receipt accompanied by the statement body carries more, and MUST be
checked further before that body is relied on. The body's statement
hash MUST equal the hash the receipt binds, and the body MUST itself
verify as a checkpoint. Verification includes the hash-claim grammar:
`chainHeadHash` and `prevCheckpointHash` are 64 lowercase hexadecimal
characters or null, and a body outside that grammar does not verify.
A body that fails either check proves nothing
and MUST be ignored rather than counted, while the receipt it came
with remains usable for the hash comparison. Equivocation is the case
that needs a body, because it compares claims rather than hashes.

**Tier 2 - log membership.** A verifier MAY additionally be given,
for one recorded statement, the candidate entry and an inclusion
proof. The candidate is the bare checkpoint COSE_Sign1, the same
bytes as the log entry. The audit does not check that those octets
are a checkpoint; it compares the octets with the receipt. When both are present, the verifier MUST
verify log membership (`MUST-T11-18`). A five-entry receipt uses the
Merkle Tree Hash and inclusion-proof verification of {{RFC9162}}
Sections 2.1.1 and 2.1.3, as consumed by the receipt verification of
{{RFC9942}} Section 5.2.1: the leaf of the walk is `HASH(0x00 ||
candidate)`, each interior node is `HASH(0x01 || left || right)`, and
the proof carries the tree size at issuance. A payload from the -00
revision with exactly three entries, and a proof that omits `alg` and
`treeSize`, is the legacy walk: the leaf is the statement hash with
no 0x00 prefix, and `verifyInclusionDetailed` sets `legacyTree`. The
audit report does not add a finding or a warning for a verified
legacy walk. Accept only when the candidate's statement hash
(SHA-256 of the candidate octets), the proof's leaf index, and the
reproduced root are all equal to the statement hash, entry index, and
tree head of one witness receipt that verifies under the pinned
witness key. The RFC 9162 leaf hash is distinct from
the statement hash; matching the signed statement hash is a separate
check from reproducing the root from the 0x00-prefixed leaf.
Reproducing a root is deliberately not sufficient on its own: the
exact match against a witness-signed receipt is required. A pair that
fails this check, or a tier-2 input missing either member,
MUST be reported as a failing finding; the identifier
`witness-inclusion-invalid` names it.

The five-entry inclusion proof is an audit path: the leaf index, the
tree size, and the sibling hashes from the leaf up to the root, as
{{RFC9162}} Section 2.1.3 defines. That tree separates leaves from
interior nodes by the 0x00 and 0x01 prefixes of Section 2.1.1, so a
single leftover leaf is not paired with itself. The three-entry
proof is not that walk. It has no tree size, its leaf is the
statement hash with no prefix, and a present `proof.treeSize`,
including null, does not verify.

Where witness receipts are supplied and this pair is not, tier 2 was
not exercised, and the report MUST say so rather than letting the
tier pass silently (`MUST-T11-19`); the identifier
`witness-inclusion-not-exercised` names it, as a warning: a
receipt list was supplied and log membership was not proven. The
witness is not, by that warning, said to have attested anything. An
empty list supplied beside a tier-2 pair does not raise the warning;
the tier-2 walk reports its own result. A pair that verifies is silent, like every other passing
check in the algorithm.

What tier 1 establishes, and what it does not, is worth stating
plainly. It establishes that the service signed for that statement.
Whether the statement is a member of the log at one signed tree size
is tier 2's question, answered only where tier 2's inputs were
supplied and verified. Tier 2 is that one membership. It is not an
append-only history and it carries no consistency proof. Whether the
log has ever equivocated remains a property of the service and its
own proofs. A verifier that treats a tier-1
receipt alone as proof of log membership is claiming more than the
receipt carries.

## Verification algorithm {#verification}

A verifier MUST perform all of these steps and MUST report every
finding they produce (`MUST-T11-2`), except that the checkpoint-chain
walk reports only the first break in epoch order, and the equivocation
check reports the first added epoch that has more than one hash.
Coverage checkpoints are added in presentation order, then verified
witness bodies in list order. Presentation `[10, 1, 1', 10']` can
report epoch 10. An anchor receipt can still equivocate with a
different checkpoint at the same epoch even when it does not produce
`checkpoint-withheld`.
`MUST-T11-2` is the count and the head, not the identity of that
first-break rule. The steps are numbered
for reference, not to require an evaluation order: no step
short-circuits another, and an implementation may evaluate them in any
order that produces the same set of findings.

The data dependencies are named, because "any order" read naively
would break them. Step 5 decides which witness receipts, and which
statement bodies, survive checking; steps 4 and 6 consume what
survives. Step 1 decides which checkpoints verified, and step 4 compares
only those together with what step 5 admitted. An implementation
that ran a consumer against an unchecked producer would not produce
the same set of findings, so those orders are not among the
permitted ones.

These steps consume products of {{CEDULON-CORE}} (Verification
algorithm and Terminology): the coverage set and the diagnostic set
that the issuer-pin step decides. They do not consume the `ref`
index that step 7 of {{CEDULON-CORE}} builds. Totals, count, and
head checks compare a checkpoint only against receipts of the same
set; continuity checks (genesis, epoch succession, window adjacency)
consume the diagnostic set; settlement coverage consumes the
coverage set. The chain walk that defines issuer order is step 6 of
{{CEDULON-CORE}}. Which of the three pin states - a usable pin, no
pin, or a pin that cannot be read - selects which set is in
{{reference-behaviour}}. A fail-severity finding
these steps produce is a finding step 11 of {{CEDULON-CORE}} treats as
failing the audit (`MUST-T10-4`).

When a step names an identifier in backticks, that identifier
SHOULD be used for the condition in diagnostic output. The
normative requirement is the behaviour: report the condition,
identified by the `ref` or other handle given in the step. The
identifiers are not an interoperability surface.

1. Decode each checkpoint. Reject a failed signature, and reject a
   `kid` that does not match the key obtained for the checkpoint
   issuer, on the same terms as a receipt (`MUST-T4-8`). Require
   `receiptCount`, `chainHeadHash`, and `totals` to match the
   receipts of the same set (coverage or diagnostic) in
   `[startMs, endMs)` as defined above (`MUST-T11-2`); under a usable
   issuer pin, a receipt step 4 of {{CEDULON-CORE}} rejected is not
   among them, or a forged receipt could satisfy a checkpoint count.
   With no usable issuer pin, a receipt whose signature does not
   verify can still be read and can satisfy the count. An empty coverage set
   MUST NOT make those checks report a mismatch against diagnostic
   checkpoints.    The identifier `checkpoint-total-mismatch`
   SHOULD be used for a wrong `receiptCount`
   or totals that disagree. A main checkpoint that does not verify
   is not that comparison. The codes for a flipped signature, a
   `coseHex` the decoder refuses, and a checkpoint signed by another
   key, under each pin state, are {{diagnostic-results}}.
   The identifier `checkpoint-head-mismatch` SHOULD be used for a
   `chainHeadHash` that is not the last link, in issuer order
   (step 6 of {{CEDULON-CORE}}), of the chain inside `[startMs, endMs)` - "last
   receipt" binds to the chain, not to presentation or to
   `timestampMs`. If the
   signed `totals` is null, the verifier
   cannot perform the totals comparison for that checkpoint. It
   MUST report that the comparison was skipped and MUST treat the
   completeness guarantee as conditional; the absence of a
   comparison is not a passed comparison (`MUST-T11-12`). The
   identifier `checkpoint-totals-redacted` SHOULD be used for this
   condition. `receiptCount` and `chainHeadHash` MUST still be
   checked. A checkpoint that fails verification MUST NOT be
   treated as redacted, whatever it claims about its own totals.
2. Every chained receipt MUST fall in exactly one checkpoint
    window. A gap or double count MUST be reported as a window
    coverage failure (`MUST-T11-7`, `MUST-T11-8`). The identifier
    `window-coverage` SHOULD be used for this condition. The check
    runs against the windows of the working set of {{CEDULON-CORE}}
    (the diagnostic set of its Terminology). Epoch succession and
    window adjacency of that set are checks of this step. A window
    whose `endMs` is less than its `startMs`, or equal to it, is not
    this finding by itself: an empty audit accepts those bounds, and
    they do not produce `window-coverage`. The check
    is fail-closed: a
    receipt that falls under none of them is this failure - including
    every receipt when no checkpoint of the working set was presented,
    and receipts after the last closed
    checkpoint's `endMs`. The text names that last state an **open
    epoch**, and it is auditable only when the checkpoint that closes
    it is issued; the name explains why the finding fired, it does not
    soften it. Nothing about an absent checkpoint is silent:
    uncovered evidence surfaces as a finding rather than as a gap
    in the report.
    A receipt the walk cannot place is a diagnostic record of this
    step. At exact `endMs` it is `receipt-chain-break` and
    `window-coverage`. Inside the window it is counted, and a null
    head is accepted when the placed fragment is empty. Naming that
    receipt's hash as the head is `checkpoint-head-mismatch`.
3. Walk the checkpoints of the working set in epoch order.
    `prevCheckpointHash` MUST equal the SHA-256 of the previous
    checkpoint COSE bytes. For the
    checkpoint with the lowest epoch in the working set of
    {{CEDULON-CORE}} it MUST equal the anchor's checkpoint hash where a
    valid anchor is presented; a presented checkpoint outside that set
    does not change which checkpoint that is. Without a valid anchor the
    checkpoint with the lowest epoch in the working set is a genesis
    checkpoint and its `prevCheckpointHash` MUST be null ({{genesis}},
    `MUST-T11-4`, `MUST-T11-20`). The identifier
    `checkpoint-total-mismatch` SHOULD be used for a broken chain,
    which is the fourth condition its table row names.
4. If two successfully verified checkpoints share an epoch number
    and have different hashes, the verifier MUST report
    equivocation (`MUST-T11-3`). The identifier `equivocation`
    SHOULD be used for this condition. The checkpoints compared
    here are those of the working set of {{CEDULON-CORE}} **together
    with** any whose statement body verifies under a usable issuer
    root (`MUST-T11-16`) on a verified witness receipt (step 5).
    For this comparison that working set is the coverage set. It is
    empty when a stated issuer pin cannot be read, so two checkpoints
    of one epoch do not equivocate in that state. With no issuer pin
    at all, the coverage set has the same members as the diagnostic set
    of {{CEDULON-CORE}} and they can. A
    coverage set that satisfies `MUST-T11-8` (step 2) cannot raise
    this finding on its own, because its epochs are consecutive and
    no two of its members share an epoch. A copy recorded by a
    witness is where the second one is found.
5. If witness receipts were supplied, verify them against the
    out-of-band witness key ({{witness-root}}); receipts that
    cannot be checked that way are not evidence in either direction
    and are omitted (`MUST-T11-15`). The identifier
    `unauthenticated-witness` names the case where no usable witness
    pin is configured. A receipt that fails under a usable pin is
    omitted without that code and without a per-receipt finding.
    Discard any whose signature fails (`MUST-T11-10`). A surviving
    receipt whose statement body verifies against the issuer root is
    a statement that issuer published; one that does not verify under
    a usable issuer root is not evidence that this issuer published
    it. An unverified body has no owner this step may name, and it
    is not this issuer equivocating (`MUST-T11-16`).
    Where no usable issuer pin was supplied, no body answers to an
    issuer root: such a body MUST NOT enter the equivocation pool or
    produce a withheld-checkpoint finding. A body that binds a
    statement this chain does not present is reported as
    `witness-entry-unattributable` instead; a body that binds a
    presented checkpoint raises no separate finding. The survivors are the
    recorded statement hashes used in step 6. Where a receipt also carries
    the statement body, discard that body unless its statement hash
    equals the one the receipt binds and it verifies as a
    checkpoint; the surviving bodies are what step 4 compares.
    Discarding a body does not discard its receipt.
    This is tier 1 of {{witness}}. Where the tier-2 pair - the
    bare checkpoint COSE_Sign1 and an inclusion proof - was
    also supplied, verify it as {{witness}} states: apply the proof
    to the leaf of the form in use, `HASH(0x00 || candidate)` for a
    five-entry receipt and the statement hash with no prefix for a
    three-entry receipt, and accept only on an exact match
    with a witness-signed receipt (`MUST-T11-18`); a pair that fails,
    or a tier-2 input missing either member, is `witness-inclusion-invalid`
    and the audit MUST fail. Where witness receipts were supplied
    and no tier-2 pair was, report `witness-inclusion-not-exercised`
    as a warning (`MUST-T11-19`): a receipt list was supplied, and
    log membership was not proven. The warning does not say the
    witness attested the statement hash. An empty list beside a
    tier-2 pair does not raise it.
6. Compare the surviving witness records against the presented
    chain (`MUST-T11-11`). For each checkpoint of the working set
    with no surviving record, report that it is not anchored; the
    identifier `checkpoint-not-anchored` SHOULD be used. It requires
    a supplied list and a usable witness pin. A broken receipt under
    that pin is this code together with
    `witness-inclusion-not-exercised`, not `unauthenticated-witness`.
    `unauthenticated-witness` requires a supplied list and no usable
    pin. An anchor
    is presented for `checkpoint-withheld` and for the unattributable count. It is not checked
    for `checkpoint-not-anchored`, and verification under the usable
    issuer pin is enough for both: the other three conditions of
    {{genesis}} are not required here. The anchor's window is not
    this audit. This is a
    warning: a witness may have been configured after the
    checkpoint was issued, and an operator's own gap is not
    evidence of concealment. For each surviving record whose
    statement body verifies under a usable issuer root
    (`MUST-T11-16`) and whose statement is absent from the
    presented chain, report that a recorded checkpoint was
    withheld; the identifier `checkpoint-withheld` SHOULD be used.
    This is a finding and the audit MUST fail.
    The presented chain for that comparison is the working set plus
    an anchor that verifies under the usable issuer pin: such an
    anchor is not `checkpoint-withheld`.
    Its receipt can still fail the audit as `equivocation` when that
    anchor's epoch is presented beside a different checkpoint of the
    same epoch. A record that
    carries no statement body, or whose body does not verify, cannot
    say whose statement it binds. Only a record with no counterpart
    in the working set or an anchor that verifies under the usable issuer pin is counted, and those
    records share one warning; a body-less record whose hash matches
    a presented checkpoint is anchored and is not that warning. It
    MUST NOT produce a withheld finding. The warning makes the guarantee
    conditional, because a real withholding must not be buried by
    removing the body (`MUST-T11-17`). Such a record still
    establishes anchoring in the first half of this step: proving
    that the witness signed that statement hash needs only the hash.
    Log membership is tier 2. The verifier
    MUST NOT report a withheld checkpoint as a window coverage
    failure (`MUST-T11-11`).

## Finding codes

The identifiers below are for diagnostic output. They are not an
interoperability surface. The codes the core algorithm can produce
are listed in {{CEDULON-CORE}} (Finding codes). A condition that
makes the audit fail is a finding. A condition that only makes the
completeness guarantee conditional is a warning. Warnings MUST still
appear in operator-facing output (`MUST-T10-14`).

| Code | Effect | Meaning |
|---|---|---|
| checkpoint-total-mismatch | audit fails | Totals, count, signature, or checkpoint chain failed. A decoder refusal can ride on this code. An anchor the decoder refused, and an anchor whose presented hash is outside the grammar, are {{diagnostic-results}}. With no usable pin the anchor anchors nothing, its decoder refusal is not named, and its presented hash claims are still held to the grammar. Under a usable pin a main checkpoint that does not verify never reaches the totals comparison ({{diagnostic-results}}). A pin-matching anchor with no following checkpoint is `window-coverage`, identified by `anchor`. `malformed-amount` is reported even when the signed totals are null |
| checkpoint-head-mismatch | audit fails | `chainHeadHash` is not the last link, in issuer order, of the chain inside the window, or the expected head could not be computed at all because the last receipt on the chain refused canonical encoding; the refusal is named and is not a signature verdict |
| equivocation | audit fails | Two distinct hashes for one epoch |
| window-coverage | audit fails | Gap, overlap, or non-adjacent / non-consecutive windows; also an anchor that does not meet the checkpoint with the lowest epoch in the working set, identified by `anchor` ({{genesis}}) |
| unauthenticated-witness | conditional | A witness list was supplied and no usable witness pin could be read. A bad signature is discarded and is not this code. A readable pin that matches no receipt is not this code; if nothing else anchors the checkpoint the result can be `checkpoint-not-anchored` |
| witness-entry-unattributable | conditional | The witness holds a statement this chain does not present and that cannot be attributed to it: it carries no body, a body that is not the statement the receipt signed, a body that does not verify, a body whose issuer cannot be tied to a usable issuer root, or, when no usable issuer pin was supplied, a body binding a statement this chain does not present |
| checkpoint-withheld | audit fails | A witness receipt whose body verifies under a usable issuer root (`MUST-T11-16`) binds a checkpoint the presented chain does not contain |
| checkpoint-not-anchored | guarantee conditional | A witness list was supplied, a usable witness pin was held, and no surviving record matches this checkpoint. A broken receipt under that pin is this code together with `witness-inclusion-not-exercised`, not `unauthenticated-witness` |
| checkpoint-totals-redacted | guarantee conditional | The checkpoint was signed with `totals` null, so the totals comparison could not be made |
| witness-inclusion-invalid | audit fails | Tier 2 failed even when a root matches: the candidate hash, the index, the size, the algorithm, or the pin. Also a tier-2 input missing either member (`MUST-T11-18`). The audit does not check that the candidate octets are a checkpoint |
| witness-inclusion-not-exercised | conditional | Witness receipts were supplied and no tier-2 pair was, so log membership was not proven (`MUST-T11-19`). The code says nothing about whether any of those receipts verified: it is reported on presentation, and an unverifiable inclusion receipt reaches it alongside `unauthenticated-witness` only when no usable witness pin is held |

### Diagnostic results {#diagnostic-results}

With no usable pin the anchor anchors nothing, its decoder refusal is not named, and its presented hash claims are still held to the grammar. An anchor row is an empty epoch beside a following checkpoint whose `prevCheckpointHash` is null, with no extract. A presented hash and the same hash re-signed are both measured, for the anchor and for the main checkpoint. A checkpoint row is also a flipped signature, a `coseHex` the decoder refuses, and a checkpoint signed by another key, each under the three pin states, with the extract that covers its window. The columns are a row number, the object, `ok`, and the guarantee. The member, the pin, the value, and the codes follow the table, one entry per row.

<!-- cedulon:generated-diagnostic-cells -->

| # | Object | ok | guarantee |
|---|---|---|---|
| 1 | Anchor | true | conditional |
| 2 | Anchor | false | conditional |
| 3 | Anchor | false | conditional |
| 4 | Anchor | false | conditional |
| 5 | Anchor | false | conditional |
| 6 | Anchor | false | conditional |
| 7 | Anchor | false | conditional |
| 8 | Anchor | true | conditional |
| 9 | Anchor | true | conditional |
| 10 | Anchor | false | conditional |
| 11 | Anchor | false | conditional |
| 12 | Anchor | true | conditional |
| 13 | Anchor | true | conditional |
| 14 | Anchor | false | conditional |
| 15 | Anchor | false | conditional |
| 16 | Anchor | false | conditional |
| 17 | Anchor | false | conditional |
| 18 | Anchor | false | conditional |
| 19 | Anchor | false | conditional |
| 20 | Anchor | false | conditional |
| 21 | Epoch checkpoint | false | unconditional |
| 22 | Epoch checkpoint | false | conditional |
| 23 | Epoch checkpoint | false | conditional |
| 24 | Epoch checkpoint | false | unconditional |
| 25 | Epoch checkpoint | true | unconditional |
| 26 | Epoch checkpoint | false | conditional |
| 27 | Epoch checkpoint | false | conditional |
| 28 | Epoch checkpoint | false | conditional |
| 29 | Epoch checkpoint | false | conditional |
| 30 | Epoch checkpoint | false | conditional |
| 31 | Epoch checkpoint | false | conditional |
| 32 | Epoch checkpoint | true | conditional |
| 33 | Epoch checkpoint | false | conditional |
| 34 | Epoch checkpoint | false | conditional |
| 35 | Epoch checkpoint | false | conditional |
| 36 | Epoch checkpoint | false | conditional |
| 37 | Epoch checkpoint | false | conditional |
| 38 | Epoch checkpoint | false | conditional |
| 39 | Epoch checkpoint | false | conditional |
| 40 | Epoch checkpoint | false | conditional |
| 41 | Epoch checkpoint | false | conditional |

1
: Member: `anchor`. Pin: issuer usable. Value: absent.
: Findings: -.
: Warnings: `unauthenticated-extract`.

2
: Member: `anchor`. Pin: issuer usable. Value: sound.
: Findings: `window-coverage` (anchor).
: Warnings: `unauthenticated-extract`.

3
: Member: `chainHeadHash`. Pin: issuer usable. Value: presented ZZ, signed uppercase.
: Findings: `issuer-key-mismatch` (anchor), `malformed-chain-head-hash` (anchor).
: Warnings: `unauthenticated-extract`.

4
: Member: `prevCheckpointHash`. Pin: issuer usable. Value: presented uppercase, signed uppercase.
: Findings: `issuer-key-mismatch` (anchor), `malformed-prev-checkpoint-hash` (anchor).
: Warnings: `unauthenticated-extract`.

5
: Member: `coseHex`. Pin: issuer usable. Value: presented uppercase.
: Findings: `checkpoint-total-mismatch` (anchor).
: Warnings: `unauthenticated-extract`.

6
: Member: `claims`. Pin: issuer usable. Value: number.
: Findings: `issuer-key-mismatch` (anchor).
: Warnings: `unauthenticated-extract`.

7
: Member: `anchor`. Pin: issuer usable. Value: empty object.
: Findings: `issuer-key-mismatch` (anchor), `malformed-chain-head-hash` (anchor), `malformed-prev-checkpoint-hash` (anchor).
: Warnings: `unauthenticated-extract`.

8
: Member: `anchor`. Pin: issuer none. Value: absent.
: Findings: -.
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`.

9
: Member: `anchor`. Pin: issuer none. Value: sound.
: Findings: -.
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

10
: Member: `chainHeadHash`. Pin: issuer none. Value: presented ZZ, signed uppercase.
: Findings: `malformed-chain-head-hash` (anchor).
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

11
: Member: `prevCheckpointHash`. Pin: issuer none. Value: presented uppercase, signed uppercase.
: Findings: `malformed-prev-checkpoint-hash` (anchor).
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

12
: Member: `coseHex`. Pin: issuer none. Value: presented uppercase.
: Findings: -.
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

13
: Member: `claims`. Pin: issuer none. Value: number.
: Findings: -.
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

14
: Member: `anchor`. Pin: issuer none. Value: empty object.
: Findings: `malformed-chain-head-hash` (anchor), `malformed-prev-checkpoint-hash` (anchor).
: Warnings: `unauthenticated-extract`, `unauthenticated-issuer`, `unauthenticated-issuer` (anchor).

15
: Member: `anchor`. Pin: issuer unreadable. Value: absent, sound.
: Findings: `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

16
: Member: `chainHeadHash`. Pin: issuer unreadable. Value: presented ZZ, signed uppercase.
: Findings: `malformed-chain-head-hash` (anchor), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

17
: Member: `prevCheckpointHash`. Pin: issuer unreadable. Value: presented uppercase, signed uppercase.
: Findings: `malformed-prev-checkpoint-hash` (anchor), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

18
: Member: `coseHex`. Pin: issuer unreadable. Value: presented uppercase.
: Findings: `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

19
: Member: `claims`. Pin: issuer unreadable. Value: number.
: Findings: `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

20
: Member: `anchor`. Pin: issuer unreadable. Value: empty object.
: Findings: `malformed-chain-head-hash` (anchor), `malformed-prev-checkpoint-hash` (anchor), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `unauthenticated-extract`.

21
: Member: `checkpoint`. Pin: issuer usable. Value: one receipt, absent.
: Findings: `window-coverage`.
: Warnings: `counterparty-unbound`.

22
: Member: `chainHeadHash`. Pin: issuer usable. Value: one receipt, signed uppercase; one receipt, presented ZZ; two receipts, signed uppercase.
: Findings: `issuer-key-mismatch` (epoch-0), `malformed-chain-head-hash` (epoch-0), `window-coverage`.
: Warnings: `counterparty-unbound`.

23
: Member: `prevCheckpointHash`. Pin: issuer usable. Value: one receipt, signed abcd; one receipt, presented uppercase.
: Findings: `issuer-key-mismatch` (epoch-0), `malformed-prev-checkpoint-hash` (epoch-0), `window-coverage`.
: Warnings: `counterparty-unbound`.

24
: Member: `checkpoint`. Pin: issuer usable. Value: two presented, sound over one.
: Findings: `checkpoint-head-mismatch` (epoch-0-head), `checkpoint-total-mismatch` (epoch-0, epoch-0-count).
: Warnings: `counterparty-unbound`.

25
: Member: `checkpoint`. Pin: issuer usable. Value: two receipts, sound.
: Findings: -.
: Warnings: `counterparty-unbound`.

26
: Member: `coseHex`. Pin: issuer usable. Value: one receipt, flipped signature; one receipt, uppercase.
: Findings: `issuer-key-mismatch` (epoch-0), `window-coverage`.
: Warnings: `counterparty-unbound`.

27
: Member: `checkpoint`. Pin: issuer usable. Value: one receipt, signed by another key.
: Findings: `issuer-key-mismatch` (epoch-0), `window-coverage`.
: Warnings: `counterparty-unbound`.

28
: Member: `checkpoint`. Pin: issuer none. Value: one receipt, absent.
: Findings: `window-coverage`.
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

29
: Member: `chainHeadHash`. Pin: issuer none. Value: one receipt, signed uppercase; one receipt, presented ZZ; two receipts, signed uppercase.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0), `malformed-chain-head-hash` (epoch-0).
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

30
: Member: `prevCheckpointHash`. Pin: issuer none. Value: one receipt, signed abcd; one receipt, presented uppercase.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0), `malformed-prev-checkpoint-hash` (epoch-0).
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

31
: Member: `checkpoint`. Pin: issuer none. Value: two presented, sound over one.
: Findings: `checkpoint-head-mismatch` (epoch-0-head), `checkpoint-total-mismatch` (epoch-0, epoch-0-count).
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

32
: Member: `checkpoint`. Pin: issuer none. Value: two receipts, sound; one receipt, signed by another key.
: Findings: -.
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

33
: Member: `coseHex`. Pin: issuer none. Value: one receipt, flipped signature.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0).
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

34
: Member: `coseHex`. Pin: issuer none. Value: one receipt, uppercase.
: Findings: `checkpoint-total-mismatch` (epoch-0), `window-coverage`.
: Warnings: `counterparty-unbound`, `unauthenticated-issuer`.

35
: Member: `checkpoint`. Pin: issuer unreadable. Value: one receipt, absent.
: Findings: `settlement-without-receipt`, `trust-key-unreadable`, `window-coverage`.
: Warnings: `counterparty-unbound`.

36
: Member: `chainHeadHash`. Pin: issuer unreadable. Value: one receipt, signed uppercase; one receipt, presented ZZ; two receipts, signed uppercase.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0), `malformed-chain-head-hash` (epoch-0), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `counterparty-unbound`.

37
: Member: `prevCheckpointHash`. Pin: issuer unreadable. Value: one receipt, signed abcd; one receipt, presented uppercase.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0), `malformed-prev-checkpoint-hash` (epoch-0), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `counterparty-unbound`.

38
: Member: `checkpoint`. Pin: issuer unreadable. Value: two presented, sound over one.
: Findings: `checkpoint-head-mismatch` (epoch-0-head), `checkpoint-total-mismatch` (epoch-0, epoch-0-count), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `counterparty-unbound`.

39
: Member: `checkpoint`. Pin: issuer unreadable. Value: two receipts, sound; one receipt, signed by another key.
: Findings: `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `counterparty-unbound`.

40
: Member: `coseHex`. Pin: issuer unreadable. Value: one receipt, flipped signature.
: Findings: `checkpoint-total-mismatch` (checkpoint-chain-0, epoch-0), `settlement-without-receipt`, `trust-key-unreadable`.
: Warnings: `counterparty-unbound`.

41
: Member: `coseHex`. Pin: issuer unreadable. Value: one receipt, uppercase.
: Findings: `checkpoint-total-mismatch` (epoch-0), `settlement-without-receipt`, `trust-key-unreadable`, `window-coverage`.
: Warnings: `counterparty-unbound`.

<!-- /cedulon:generated-diagnostic-cells -->

# SCITT Anchoring {#anchoring}

A Receipt Issuer or relying party MAY construct a SCITT Signed
Statement whose payload is either the Spend Receipt COSE object or a
privacy profile ({{CEDULON-CORE}} (Privacy Considerations)) and register it with a Transparency
Service {{RFC9943}}. The service returns a COSE receipt
{{RFC9942}}. Embedding that receipt yields a Transparent Statement.
Cedulon does not define a new transparency algorithm.

An epoch checkpoint MUST be registrable on the same terms
(`MUST-T11-14`), as `SHOULD-T11-5` asks. Its Signed Statement carries
the checkpoint COSE_Sign1 object as the payload and
`application/cedulon-checkpoint+cbor` as the content type, which is
among the media types {{iana}} asks to have registered and which,
until then, is a placeholder like the rest. Nothing else about
registration differs from a receipt.

# Security Considerations {#security}

Checkpoint suppression and rollback are the subject of this section.

MUST-T11-1 (the checkpoint label set) and MUST-T11-12 (totals
conditionality) are defined in the core document {{CEDULON-CORE}}.
The remaining T11 identities are defined here.

| ID | Requirement |
|---|---|
| MUST-T11-2 | Verifiers MUST reject a checkpoint whose signature fails, whose totals do not match settled receipts in the declared window, whose `receiptCount` is wrong, or whose `chainHeadHash` is not the hash of the last in-window receipt in issuer order (the `prevReceiptHash` chain). Where the signed totals are null, MUST-T11-12 governs instead: there is no total to disagree with, the comparison is reported as skipped, and the count and chain-head checks still apply. |
| MUST-T11-3 | Two verified checkpoints for the same epoch with different hashes MUST be reported as equivocation. The checkpoints compared are the coverage set of {{CEDULON-CORE}} together with those whose statement body verifies under a usable issuer root (`MUST-T11-16`) on a verified witness receipt. Coverage checkpoints are added in presentation order, then verified witness bodies in list order. The reported epoch is the first added epoch with more than one hash. An anchor can still equivocate when it does not produce `checkpoint-withheld`. That set is empty when a stated issuer pin cannot be read. With no issuer pin, it has the same members as the diagnostic set of {{CEDULON-CORE}}. A coverage set that satisfies MUST-T11-8 cannot raise it on its own, because its epochs are consecutive. |
| MUST-T11-4 | A broken checkpoint hash chain MUST fail verification. |
| SHOULD-T11-5 | Checkpoints SHOULD be registered with a Transparency Service when one is configured. |
| MAY-T11-6 | A test deployment MAY use an in-process append-only log as the witness. |
| MUST-T11-7 | Checkpoint windows MUST be half-open `[startMs, endMs)`. Every chained receipt MUST fall in exactly one window. |
| MUST-T11-8 | Checkpoint epochs of the working set of {{CEDULON-CORE}} MUST be consecutive and adjacent windows of that set MUST meet at `endMs = next.startMs`. |
| MUST-T11-9 | A prefix removed while the next checkpoint keeps its signed link is `checkpoint-total-mismatch` without a witness. A self-consistent history that begins as a new genesis is detectable as suppression only with an external transparency witness. A report MUST NOT be read as settling suppression when no witness was consulted ({{reference-behaviour}}). |
| MUST-T11-10 | Witness receipts are an optional, separate input. A verifier given none MUST behave as it did without this input. A receipt MUST have its signature verified before it counts for anything. Where a receipt also carries the statement body, that body MUST NOT be relied on unless its statement hash equals the one the receipt binds and it verifies as a checkpoint; a discarded body does not discard its receipt. |
| MUST-T11-11 | A receipt whose statement body verifies under a usable issuer root (`MUST-T11-16`) and that binds a checkpoint absent from the presented chain MUST be reported as a withheld checkpoint, and MUST NOT be reported as a window coverage failure. A checkpoint of the working set with no verified receipt, where a witness was supplied, MUST be reported and makes the guarantee conditional. An anchor is not checked. |
| MUST-T11-13 | A redaction asserted outside the signed payload MUST NOT be honoured, and structural claims MUST NOT be redacted. A checkpoint that fails verification MUST NOT be treated as redacted. |
| MUST-T11-14 | An epoch checkpoint MUST be registrable as a Signed Statement carrying the checkpoint COSE object with content type `application/cedulon-checkpoint+cbor`. |
| MUST-T11-15 | A verifier MUST obtain the transparency service public key out of band and MUST verify inclusion receipts against it. Receipts that cannot be checked that way MUST NOT be used as evidence in either direction, and the verifier SHOULD report that they were left out. |
| MUST-T11-16 | A statement held by a pinned log MUST additionally verify against the issuer root before it counts as something that issuer published, so that another user's epoch in a shared log is not read as equivocation by this issuer. Without a usable issuer pin, a witness body MUST NOT produce a withholding or equivocation verdict. A body that binds a statement this chain does not present MUST be reported as unattributable; a body that binds a presented checkpoint is not an accusation and MUST NOT raise a separate finding. |
| MUST-T11-17 | An inclusion receipt carrying no statement body MUST NOT be used to report a withheld checkpoint, because it cannot say whose statement it binds. It MUST NOT be discarded silently either: a real withholding must not be buried by removing the body. |
| MUST-T11-18 | Where a candidate checkpoint COSE_Sign1 and an inclusion proof are both supplied, a verifier MUST verify log membership. A five-entry receipt uses the Merkle Tree Hash and inclusion-proof verification of RFC 9162 Sections 2.1.1 and 2.1.3, as consumed by RFC 9942 Section 5.2.1, and the walk's leaf is the hash of one 0x00 byte followed by the candidate. A three-entry -00 payload whose proof omits `alg` and `treeSize` uses the legacy walk: the leaf is the statement hash with no 0x00 prefix, and `verifyInclusionDetailed` reports `legacyTree`. The audit report adds no finding for that mark. Accept only when the candidate's statement hash, the proof's leaf index, and the reproduced root exactly match the statement hash, entry index, and tree head of a witness receipt that verifies under the pinned witness key. Root reproduction alone is not acceptance. A pair that fails, or a tier-2 input missing either member, MUST be reported as a failing finding. The audit does not check that the candidate octets are a checkpoint. |
| MUST-T11-19 | Where witness receipts are supplied and the tier-2 pair is not, the report MUST state that log membership was not exercised rather than passing the tier silently. |
| MUST-T11-20 | Where an audit presents an anchor, the checkpoint with the lowest epoch in the working set of {{CEDULON-CORE}} MUST be chained to the anchor's checkpoint hash rather than to null only when the anchor is valid: it answers to the issuer root of {{CEDULON-CORE}}, its `epoch` is one less than that checkpoint's, its `endMs` equals that checkpoint's `startMs`, and that checkpoint's `prevCheckpointHash` equals the anchor's checkpoint hash. An anchor is used only under a usable pinned issuer key, where the working set is the attested set. A presented checkpoint outside the working set, whatever its epoch, does not change which checkpoint that is. An anchor that is not valid MUST anchor nothing. One that answers to the issuer root and fails any of the other three conditions MUST be reported as `window-coverage`, identified by `anchor`. |

Issuer self-attestation:
: A Receipt Issuer that also produces the only copy of the extract
  can omit settlements. Completeness holds only against an
  extract the verifier obtained from the rail or from a rail
  signature.

Key rotation and revocation:
: `kid` identifies the verification key. This -02 does not specify
  a revocation list. The audit receives the pin set the holder
  presents now. Removing a key from that set is the holder's job.
  Verifiers MUST pin the issuer keys they accept.

Timestamp trust:
: `timestampMs` is issuer-asserted. Window assignment uses that
  field. A lying issuer can slide a receipt between windows.
  External timestamping of receipts is out of scope for this revision; the
  checkpoint witness covers checkpoints, not receipt
  timestamps.

Collusion:
: If the rail operator and the issuer collude, they can publish a
  matching extract and receipt set that hides a real-world
  settlement. Cedulon does not detect extract-external agreement.

Reversal, refund, and partial settlement:
: State machines for reversal, refund, and partial settlement are
  out of scope for this revision.

# Reference behaviour {#reference-behaviour}

The algorithm above names the findings. This section names the sets
those findings read, so two implementations do not invent a fourth
set.

A usable issuer pin attests objects that verify under it. No pin at
all uses the diagnostic set: presented objects whose signatures are
checked against the keys they carry. A pin that cannot be read
attests nothing. The receipt chain walk then walks an empty coverage list,
so some decoder refusals are never named. The walk reports the first
break and stops. More than ten foreign receipts collapse under one
`issuer-key-mismatch`, and the individual refusal names are not
repeated.

On this revision a pinless working set drops only named decoder
refusals. A checkpoint that can be read and whose signature fails
can still supply a window, and the one with the lowest epoch can
stop the chain walk. Version 0.18.0 put presented checkpoints into
that set directly and did not carry the wide refusal list, so a
broken checkpoint could be the first chain break and the next
genesis link might not be reported.

Equivocation starts from the coverage set. That set is empty when
the pin cannot be read, even though the diagnostic checks still run.
Two checkpoints of the same epoch from two issuers can be
`equivocation` when no pin is given. Only the first checkpoint-chain
break, in epoch order, and the equivocation epoch that entered the
pool first are reported. The equivocation
pool uses checkpoints whose signature and presentation are valid
even when the count, the head, or the totals fail.

The witness list is not filtered by epoch, window, account, or
stream. An anchor that verifies under the usable issuer pin is part of the presented chain for
`checkpoint-withheld`, as step 6 states. Its receipt can still fail the audit as `equivocation`. The
same COSE bytes inside a broken presentation envelope can still
source `checkpoint-withheld`, because that body is not the anchor
and is not in the working set. An invalid `chainHeadHash` grammar on
a witness-only body does not verify as a checkpoint and does not
source `checkpoint-withheld`. The top-level and anchor reports of that grammar, under each pin state, are {{diagnostic-results}}. 0.18.0 accepted such an
anchor; the report carried the malformed-hash finding and, for a head
outside the grammar where the following window held a receipt, `receipt-chain-break` and
`checkpoint-head-mismatch` on the following window, and only when the
broken value was signed and matches the presented copy. Changing only
the JSON copy made the anchor and the main checkpoint
`issuer-key-mismatch`. The old head and chain codes appeared on
re-signed cases. A top-level
`prevCheckpointHash` outside the grammar was `checkpoint-total-mismatch`
on the chain walk. A top-level `chainHeadHash` outside the grammar was
`checkpoint-head-mismatch`.

`receiptCount` and the totals use the diagnostic in-window records.
On that path only `outcome` equal to `aborted` is excluded. Empty
text, the number 0, and unrecognized text still enter the total and
can cause `checkpoint-total-mismatch`. A receipt that verifies is
still summed only when `outcome` is `settled`.
A receipt that failed its signature and can still be read can
satisfy the count when no pin is held. The head uses only the
segment the `prevReceiptHash` walk placed. Step 2 also applies
window coverage to receipts that walk could not place. Totals
compare the exact decimal text, so the text `01` is not the text
`1`.

Step 6 reads the diagnostic set. When the issuer pin cannot be read
and a usable witness pin is held, a presented checkpoint with no
surviving record is still `checkpoint-not-anchored`, and a record that matches one is not
counted as unattributable. 0.18.0 gave step 6 the attested set, which
is empty there. Step 6 anchors a checkpoint whose hash matches a surviving record.
Only an unattributable record with no counterpart in the working set
or the anchor of step 6 is counted, and those records share one
warning. Matching hashes
still anchor.

A checkpoint, or one receipt, does not give freshness and does not
give a complete log. `guarantee` equal to `unconditional` is the
core T10 field. It can be unconditional with a verified extract and
no witness.

Where no issuer pin is usable, this revision ignores a pinless
anchor. The chain break is reported only when the chain depends on
that ignored anchor, and a genesis chain does not break. Its presented hash claims are
still held to the grammar, and its decoder refusal is not named
({{diagnostic-results}}). Version 0.18.0 used a
valid-looking pinless anchor. This revision does not derive
`checkpoint-withheld` or `equivocation` from a witness body without
a usable issuer pin. Version 0.18.0 did. Version 0.18.0 also
classified some transport refusals differently from this revision;
the names in the table of this document are the names this revision
reports.

The sections an implementer of the core document needs for these
rules are its Verification algorithm, its Terminology, its issuer
root, and its Finding codes, in the core-06 text this bibliography
pins.

# Changes since -01 {#changes-01}

- The hashed witness object is the bare checkpoint COSE_Sign1; a SCITT Signed Statement remains registrable and is not that object.
- Tier 2 is the RFC 9162 walk this profile states, not the RFC 9942 receipt wire and not RFC 9943 CWT iss and sub.
- Witness hash strings use the 64-lowercase-hex grammar, and the statement hash is SHA-256 of the bare checkpoint COSE.
- New issuers emit five payload entries; a -00 three-entry payload still verifies when the unsigned alg and treeSize copies are absent. `verifyInclusionDetailed` sets `legacyTree`. The audit report does not.
- The carried witness key must equal the pin, and the signature is checked against the carried key.
- Unsigned statementHash, index, and treeHead must equal the signed labels. On a five-entry receipt, proof tree size must equal signed label 4, the unsigned `alg` and `treeSize` copies are required, and proof alg is required. A three-entry receipt omits those copies. A legacy proof omits `alg` and `treeSize`; a present `treeSize`, including null, does not verify. `leafHash` is checked only when present, and only on a five-entry receipt at tier 2.
- A further signed checkpoint label is ignored. An unknown label on the witness payload does not verify.
- "This revision" is the working tree whose packages are prepared at 0.19.0 and are not the 0.18.0 release on npm. The differences are listed in `docs/UPGRADING.md`.
- The audit reads the tier-2 input's proof. A proof carried on a witness receipt is not read.
- Numeric claims and the witness index are 0 to 2^53-1. Signed tree size and an RFC 9162 proof size are 1 to 2^32-1, and on that five-entry form the leaf index must be less than the tree size. A legacy proof has no tree size; its leaf index must be less than 2 raised to the sibling count.
- An empty witness list warns witness-inclusion-not-exercised when no tier-2 input was supplied, including when zero receipts verified, and that warning does not fail the audit; 0.18.0 warned only on a non-empty list.
- A tier-2 input missing either member is witness-inclusion-invalid. The audit does not check that the candidate is a checkpoint.
- unauthenticated-witness is a supplied list and no usable witness pin, not a bad signature and not a readable pin that simply matches nothing.
- The checkpoint steps do not consume the core ref index; epoch succession and window adjacency are stated in step 2.
- endMs less than or equal to startMs is not window-coverage by itself.
- A body that does not verify under the issuer root has no owner the witness step may name.
- A main checkpoint that does not verify, an anchor the decoder refused, and a presented hash outside the grammar are {{diagnostic-results}}. With no usable pin the anchor anchors nothing, its decoder refusal is not named, and its presented hash claims are still held to the grammar. A pin-matching anchor with no follower is `window-coverage`. A valid in-window amount whose checkpoint redacts totals yields only `checkpoint-totals-redacted`. An invalid in-window amount (`""`, a number, or `01`) yields `malformed-amount` and the other total code even when the signed total is null. A tier-2 failure is reported despite a matching root.
- Revocation is the pin-set holder's job; the audit sees the pin set it is given.
- An empty epoch does not carry the previous receipt head.
- The three pin states select different sets; the chain walk reports the first break; more than ten foreign receipts collapse under one issuer-key-mismatch.
- A readable signature-failed checkpoint can still supply a pinless window; 0.18.0 did not apply the wide refusal list.
- Equivocation starts from the coverage set. Coverage checkpoints are added in presentation order, then verified witness bodies in list order. The reported epoch is the first added epoch with more than one hash. An anchor can still equivocate when it does not produce checkpoint-withheld. Two issuers can pair when no pin is given.
- The witness list is not filtered by epoch, window, account, or stream. An anchor that verifies under the usable issuer pin is presented for checkpoint-withheld (step 6) and is not checked for checkpoint-not-anchored. A broken envelope can still source checkpoint-withheld. A witness-only body outside the hash grammar does not verify and does not source checkpoint-withheld. The finding codes for a top-level or anchor hash outside the grammar, under each pin state, are {{diagnostic-results}}. 0.18.0 accepted such an anchor; the report carried the malformed-hash finding and, for a head outside the grammar where the following window held a receipt, receipt-chain-break and checkpoint-head-mismatch on the following window. A top-level prevCheckpointHash outside the grammar was checkpoint-total-mismatch on the chain walk. A top-level chainHeadHash outside the grammar was checkpoint-head-mismatch. Those head and chain findings occur only when the broken value was signed and matches the presented copy. Changing only the JSON copy made the anchor and the main checkpoint `issuer-key-mismatch`, and that checkpoint does not verify. Re-signing the broken value so it matches the presented copy makes the checkpoint verify, and the head or chain finding appears.
- Count and totals use diagnostic in-window records and exact decimal text; the head uses the placed chain segment.
- Step 6 still anchors matching hashes; unattributable records with no counterpart in the working set or the anchor of step 6 share one warning.
- Tier 2 is membership at one signed tree size, not an append-only history.
- A checkpoint or one receipt is not freshness and is not a complete log; an unconditional T10 guarantee can stand with no witness.
- A pinless anchor is ignored on this revision and was used by 0.18.0; withholding and equivocation from a witness body require a usable issuer pin. The anchor's presented hash claims are still held to the grammar, and its decoder refusal is not named ({{diagnostic-results}}).
- MUST-T11-9 is stated as core-06 states it: a report is not to be read as settling suppression when no witness was consulted.
- {{CEDULON-CORE}} is a normative reference pinned to draft-dogru-cedulon-core-06.

# IANA Considerations {#iana}

This document requests the registration of two media types in the
"Media Types" registry {{RFC6838}}, in the standards tree.
Registration in the standards tree requires IETF approval; the
provisional registration procedure of {{RFC6838}} Section 5.2.1 is
available to an Internet-Draft in the meantime.
The names are the same names the core document {{CEDULON-CORE}}
uses for these objects.

## application/cedulon-checkpoint+cbor {#iana-checkpoint}

Type name:
: application

Subtype name:
: cedulon-checkpoint+cbor

Encoding considerations:
: binary. A COSE_Sign1 structure {{RFC9052}} in deterministic CBOR
  {{RFC8949}}, untagged, as
  profiled in {{redaction}} and {{CEDULON-CORE}} (COSE Profile); the same object is
  the payload of the Signed Statement {{anchoring}} registers.

Security considerations:
: See {{security}} of this document. A checkpoint does not by itself
  carry the suppression guarantee for its window. `guarantee` equal
  to `unconditional` is the core T10 field and can be unconditional
  with a verified extract and no witness ({{reference-behaviour}}). Its evidentiary
  weight depends on a pinned issuer key ({{CEDULON-CORE}} (The issuer root)) and never on
  the key it carries; where no such key is held the signature is still
  checked against the carried key, which establishes internal
  consistency only.

Interoperability considerations:
: As for application/cedulon-receipt+cbor; the labels are those of
  the checkpoint table in {{CEDULON-CORE}} (Claim labels), and `totals` signed as
  null is a redaction, not a malformed claim.

Published specification:
: This document, {{redaction}}.

Applications that use this media type:
: As for application/cedulon-receipt+cbor, and transparency witnesses
  that co-sign or register checkpoints.

Required parameters, optional parameters, fragment identifier considerations, additional information, contact, intended usage, restrictions on usage, author, change controller:
: As for application/cedulon-receipt+cbor.

## application/cedulon-inclusion+cbor {#iana-inclusion}

Type name:
: application

Subtype name:
: cedulon-inclusion+cbor

Encoding considerations:
: binary. A COSE_Sign1 structure in deterministic CBOR, untagged, as
  profiled in {{CEDULON-CORE}} (COSE Profile), whose payload is the five-entry map
  {{witness}} states: statement hash, entry index, tree head, tree size,
  algorithm name.

Security considerations:
: See {{security}} of this document. A witness receipt verified under
  the key it carries establishes that the key signed that statement
  and nothing about which log; it carries evidentiary
  weight only under a witness key held out of band ({{witness-root}},
  `MUST-T11-15`). Tier 1 is that signed statement and an anchor by a
  matching hash. It is not log membership: a five-entry receipt can
  verify at tier 1 while its inclusion proof is rejected. Tier 2 is one
  membership at one signed tree size, not an append-only history and
  not a consistency proof ({{witness}}). Membership needs the
  candidate statement and an inclusion proof beside the receipt.

Interoperability considerations:
: As for application/cedulon-receipt+cbor, except that the payload is
  not a CWT claim set: its five labels are local to the map and are
  stated, with their types, in {{witness}}.

Published specification:
: This document, {{witness}}.

Applications that use this media type:
: Transparency witnesses that co-sign the statements they record, and
  verifiers that hold witness receipts for a period under audit.

Required parameters, optional parameters, fragment identifier considerations, additional information, contact, intended usage, restrictions on usage, author, change controller:
: As for application/cedulon-receipt+cbor.
