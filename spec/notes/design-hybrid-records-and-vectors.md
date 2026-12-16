# Hybrid records and shared vectors

Input for a later draft. This note is not a posted draft.

This note decides two things beyond what 0.23.0 delivers:

- A. Every record the audit or a dispute relies on can be signed with
  Ed25519 + ML-DSA-87 and verified under a hybrid policy.
- B. A verifier outside the TypeScript reference can check the new
  records, both in this repository (`interop/pq`, `tools/pq-interop`)
  and in the separate `cedulon-verifiers` repository.

Every statement about current behaviour cites a file and line. Cedulon
citations are at `53ccc08` (0.23.0). The first, second, and third
revisions of this note changed only this file, so the line numbers hold
at their commits too. `cedulon-verifiers` citations are at `70e3640`, the tip of
the draft branch `verif-utf16`, as read for the first revision. That
repository was not read again for the second, third, or fourth
revision. Its parent `7ae5512` is the draft
branch `verif-erasure`. Its main branch `5620b8d` was read by the review
of the first revision, which is the source for what this note says
about it.

"Measured" means run on 14 December 2026 with Node 24.22.3 against the
0.23.0 packages built from this tree. Library facts for other languages
are from the documentation and the published sources named where they
are used. Standards are cited by section, as read on 14 December 2026.

Changes in the fifth revision, after the review of the fourth:

- A3 defines `HybridManifest`. A4's input omits the inherited
  `manifest?: SignedManifest` and declares
  `manifest?: SignedManifest | HybridManifest`, and A7's input inherits
  that member. The A4 and A7 acceptance tests present a real hybrid
  manifest.
- B1 builds the sealed record facts from
  `verifyDisclosureRecordWithPair`, because `DisclosureRecordFacts.pair`
  holds Node `KeyObject`s, which JSON cannot carry. The B2b acceptance
  test opens a vector file read from disk.
- A sealed vector is checked in two stages. `openSealedDisclosure`
  gives the end-to-end result and the opened receipts.
  `openEncrypt0` gives the plaintext of each sealed object. One record
  can carry several sealed objects. No 0.23.0 API changes.
- A4 and A7 pass `input.presentationAudience` as the `aud` of
  `verifyHybridHolderPresentation`, with tests for a missing and a
  different audience.
- D2 chooses between two stated IANA options.
- A8's refusal of a lone surrogate is named as the exception to the
  compatibility promise of A4, with the calls it affects.
- The review's answers to the fourth revision's questions are recorded
  as decided.

Changes in the fourth revision, after the review of the third:

- The holder presentation has its own type, `HybridBlindedPresentation`
  (part A6). The receipt unions of `auditHybrid` (A4) and
  `auditWindowsHybrid` (A7) include it, and the A7 type test presents
  one. The new verifier is `verifyHybridHolderPresentation`, a name the
  code does not use yet.
- The dispute trust validates `roots` as a container and requires a
  `HybridPolicy` for each pair it holds. A trust or records member held
  by a getter is refused without calling the getter, as `ownData` reads.
- B1 states, per record type, how a vector's JSON becomes the arguments
  of its verify function: the pin files, the `HybridPolicyConfig`, the
  `createHybridPolicy` call, and the argument order.
- The holder PQ half's content type and the profile's departures from
  the SD-CWT draft are explained. The KBT label rule is a separate
  verification path, and `verifyPqHalf` keeps its result.
- The signer count is eleven throughout. The A.6 acceptance names the
  five `Export` checks and the languages that run the `Decap` check.
- The open question of the third revision and the review's proposals
  are decided.

Changes in the third revision, after the review of the second:

- The holder's ML-DSA-87 key leaves `cnf`. `cnf` keeps the one Ed25519
  key, as RFC 8747 section 3.1 requires. The ML-DSA-87 key gets a
  separate claim, -71101, as that section allows. The KBT stays the
  one SD-CWT Key Binding Token, and the holder PQ half is not a KBT.
- `auditWindowsHybrid` takes a new `HybridWindowsInput`. The note
  states how the last attested checkpoint carries across windows.
- The hybrid dispute takes its trust as a second argument. A trust
  member in the input is refused by name, and the A1 test says the same.
- V3 goes ahead in Go, Rust, and Java with a stated per-open rule for
  A.6. Python waits for a maintained library.
- B1 defines the shared vector base that B2a and B2b use.
- The three open questions of the second revision are decided.

Changes in the second revision, after the review of the first:

- A hybrid extract keeps every member a 0.23.0 auditor and the time
  anchor read. Its post-quantum half is a sibling member.
- The HPKE suite is measured in the four languages. V3 has a written
  acceptance and does not close for a language that lacks the suite.
- The holder key and its Key Binding Token get a hybrid form (part A6),
  and the note states what a hybrid audit guarantees.
- The decision profile refusal is corrected to the measured 0.23.0
  results.
- `interop/pq/v2` vectors each carry their own reference result. Part
  B2 is split into B2a (dispute) and B2b (HPKE).
- The maintainer's decisions on the open questions are written in as
  decisions.

## Records the audit and the dispute read

"Needs hybrid" means that a forger who can make an Ed25519 signature can
change an audit result or a dispute result by forging this record alone,
even when every hybrid record is intact.

| Record | Content type | Signer | Signed at `53ccc08` | Read by | Needs hybrid | Why |
| --- | --- | --- | --- | --- | --- | --- |
| Spend receipt | `application/cedulon-receipt+cbor` (`packages/cose/src/cose.ts:16`) | issuer | hybrid: `signHybridReceipt` (`packages/receipts/src/index.ts:741`, PQ half at `:752`) | audit (`packages/audit/src/index.ts:2938`) | already hybrid | — |
| Blinded receipt | `application/cedulon-receipt+sd-cwt` (`cose.ts:22`) | issuer | hybrid: `signHybridBlindedReceipt` (`packages/receipts/src/blinded.ts:687`). The PQ half covers the issued SD-CWT (`:695`). | audit | already hybrid | — |
| Checkpoint | `application/cedulon-checkpoint+cbor` (`cose.ts:39`) | issuer | hybrid: `signHybridCheckpoint` (`packages/checkpoint/src/checkpoint.ts:946`) | audit | already hybrid | — |
| Erasure record | `application/cedulon-erasure-record` (`cose.ts:51`) | issuer | hybrid only (`packages/receipts/src/erasure.ts:549`, both halves at `:523-524`) | audit (`packages/audit/src/erasure-review.ts:335`) | already hybrid | — |
| Disclosure record | `application/cedulon-disclosure-record` (`cose.ts:49`) | sender | hybrid only (`packages/receipts/src/dispute.ts:1063`, both halves at `:1037-1038`) | dispute (`packages/audit/src/dispute.ts:187-189`) | already hybrid | — |
| KEM key statement, key status, possession proof | `application/cedulon-kem-key`, `-kem-key-status`, `-kem-key-pop` (`packages/disclosure-hpke/src/suite.ts:62-64`) | recipient | hybrid only (`kem-statement.ts:169`, `kem-status.ts:110`, `pop.ts:334`) | sealing and opening | already hybrid | — |
| Sealed disclosure | `application/cedulon-sealed-disclosure` (`suite.ts:66`) | sender | hybrid only (`packages/disclosure-hpke/src/seal.ts:573`) | opening (`open.ts:110`) | already hybrid | — |
| Dispute opening | `application/cedulon-dispute-opening` (`cose.ts:47`) | issuer root, payee root, or arbiter | classic only: `signDisputeOpening` (`dispute.ts:886`, signature at `:809`) | dispute, through `verifyDisclosureRecord` | yes | The opening decides who may receive a claim (`spec/notes/disclosure-record.md:82-84`). A forged opening that names the forger as a party leads an honest sender to disclose to that party. |
| Recipient retention statement | `application/cedulon-recipient-retention` (`cose.ts:53`) | recipient | classic only: `signRecipientRetention` (`dispute.ts:1214`, signature at `:821`) | dispute (`packages/audit/src/dispute.ts:209`) | yes | It decides `recipient-claims-exceed-check` and the retention refusals (`disclosure-record.md:124-151`). The statement is kept for as long as the retention runs. |
| Rail extract | none: RFC 8785 JSON with a raw Ed25519 signature (`packages/x402-adapter/src/rail.ts:157-161`) | rail | classic only: `signRailExtract` (`rail.ts:148`) | audit (`packages/audit/src/index.ts:762-763`, `:3066`) and the extract time anchor (`packages/checkpoint/src/time-anchor.ts:822-828`) | yes | It is the settlement side of step 8. A forged extract can make unpaid receipts look settled. |
| Effect extract | none: RFC 8785 JSON with a raw Ed25519 signature (`packages/effect-extract/src/effect.ts:135-138`) | effect channel | classic only: `signEffectExtract` (`effect.ts:126`) | audit with the decision profile (`index.ts:759-760`) | yes, for a hybrid decision audit | The effect-side counterpart of the rail extract. |
| Trade manifest | `application/cedulon-manifest+cbor` (`cose.ts:40`) | manifest issuer | classic only: `signManifest` (`packages/manifest/src/index.ts:128`, signature at `:148`) | audit terms check (`index.ts:3273`) | yes | Its terms decide the terms findings. |
| Decision record | `application/cedulon-decision-record+cbor` (`cose.ts:44`) | decider | classic only: `signDecisionRecord` (`packages/core/src/decision-record.ts:178`, signature at `:191`) | decision profile (`index.ts:786`, `:3457`; `packages/audit/src/profiles/decision.ts:12`) | yes, for a hybrid decision audit | It is the decision side's receipt. |
| Witness inclusion envelope | `application/cedulon-inclusion+cbor` (`cose.ts:41`) | witness (log) | classic only (`packages/checkpoint/src/transparency.ts:407`) | audit witness check (`index.ts:2137-2140`); the hybrid audit keeps it classic (`packages/audit/src/hybrid-audit.ts:33`) | yes, for the witness check | It is what shows a checkpoint was logged. A forged envelope makes a checkpoint the log never saw look witnessed. |
| Payee countersignature | `application/cedulon-countersign+cbor` (`cose.ts:45`) | payee | classic only: `counterSign` (`packages/receipts/src/index.ts:509`, signature at `:536`) | audit countersign check (`index.ts:2318`, `:2332`, `:2354`) | yes | It decides `countersign-bad` and `countersign-key-mismatch`. |
| Holder Key Binding Token | `application/kb+cwt` (`cose.ts:24`) | holder | classic only (`blinded.ts:443-452`) | presentation check (`blinded.ts:550-552`), which decides whether the audit reads the receipt's claims (`index.ts:457-467`) | yes, for the claim "every record hybrid" | See "What a hybrid audit guarantees" and "Hybrid holder key". |
| Decision token | `application/cedulon-decision+cbor` (`cose.ts:42`) | policy engine | classic only (`packages/core/src/decision-token.ts:87`) | execution path (`packages/core/src/policy.ts:128`) | no, out of scope | See "Decision token" below. |
| OpenTimestamps anchor | none: a hash path to a block header | — | no signature | audit (`index.ts:4593`) | not applicable | It holds no signature that could be made hybrid. |

At `53ccc08` a hybrid audit first refuses an input that is not plain
data as `presented-object-malformed` with detail `not-data`
(`hybrid-audit.ts:286`). It then refuses `issuerTrust` (`:288`) and any
`profile` (`:289`, detail `hybrid-profile`). The exported
`DECISION_PROFILE` holds functions: 11 of its 14 members (measured). So a
hybrid audit given `profile: DECISION_PROFILE` gives `not-data`. A spread
copy keeps the functions and also gives `not-data`. A plain copy (a
JSON round trip, or `{ id: "decision" }`) gives `hybrid-profile`. All
four results are measured. The hybrid audit verifies receipts,
checkpoints, the anchor checkpoint, and the checkpoints attached to
inclusion receipts. It passes every other member to the classic audit
as presented (`:302-313`).

### Decision token

The decision token stays classical and is out of scope. It is not
audit evidence. The guard checks it at execution time against the
engine key (`policy.ts:128`), refuses it after its expiry (`:129`), and
by default issues it with a 60-second life (`:107`). The audit reads the
decision record, which this note makes hybrid. The threat this profile
answers is a forgery made after the fact. An expired token forged later
gives nothing, because nothing accepts it after its expiry. A forger who
can break Ed25519 within the token's life is a different threat, and
then every classic key on the execution path is exposed, not just this
one. Revisit the token when a hybrid execution path is in scope.

## What a hybrid audit guarantees

The adversary is a forger who can make any Ed25519 signature but no
ML-DSA-87 signature.

At 0.23.0, `audit(input, policy)` guarantees against that forger:

- Every receipt, checkpoint, anchor checkpoint, and checkpoint attached
  to an inclusion receipt that the classic audit counts carries both
  halves of a pair the caller pinned (`hybrid-audit.ts:377-388`). The
  forger cannot add, remove, or change a signed claim of any of them.
- Every erasure record is hybrid only (`erasure.ts:609-610`).

It does not guarantee anything the classic audit decides from a member
that stays classic. That forger can change these results:

- the settlement and effect findings, by forging an extract;
- the terms findings, by forging a manifest;
- the witness findings, by forging an inclusion envelope;
- `countersign-bad` and `countersign-key-mismatch`, by forging a
  countersignature;
- which blinded receipts the audit reads, by forging a Key Binding Token.

On the last point, a refused presentation keeps none of the receipt's
redactable claims (`index.ts:452-456`). Acceptance is the holder's
Ed25519 signature over the presentation (`blinded.ts:550-552`). Measured:
a hybrid blinded receipt presented for the auditor's audience gives
only the expected findings (`receipt-without-settlement`,
`window-coverage`). The same receipt presented for another audience
gives `issuer-key-mismatch` and the `malformed-*-hash` findings, because
its claims are not read. A forger of the holder key can make a
presentation for this auditor from a credential it saw elsewhere, with
its own `iat` or `cti`. It can reveal any subset of the disclosures it
holds. It cannot change a claim value: the issuer's hybrid signature
covers the issued SD-CWT and its disclosure digests (`blinded.ts:695`).

The OpenTimestamps anchor rests on SHA-256 and the pinned block headers,
not on a signature. It is outside this guarantee and outside this
threat.

So a 0.23.0 hybrid audit's `ok: true` means: the receipts and
checkpoints are authentic against that forger, and every finding that
depends on a classic member holds only against an adversary who cannot
forge Ed25519.

In 0.24.0, `auditHybrid` moves a record type from the second list to the
first when the caller gives a pair for it. The holder binding moves when
the caller asks for it. With `strict`, every presented record type must
be hybrid, and the audit is refused otherwise (see "Hybrid audit with
record pairs"). The claim "every record hybrid" rests on `strict` and on
nothing else. Under `strict`, `ok: true` means that no finding depends
on an Ed25519 signature alone. The report does not list which types
were hybrid. Without `strict`, the caller knows that from the `records`
it passed.

## A. Decisions

### One rule for every record made hybrid

1. Each record keeps its 0.23.0 classic form and gains a hybrid form
   under a new name, the way `signHybridReceipt` sits beside
   `signReceiptJson`. No 0.23.0 function changes its result for any
   input. This is the same rule `spec/notes/disclosure-encryption.md:460-474`
   applies. The one exception is decided below: `createHybridPolicy`
   refuses a lone surrogate in `issuerId`. It reaches every 0.23.0
   call that passes a caller's configuration to `createHybridPolicy`,
   `audit(input, policy)` among them. "`issuerId` with a lone UTF-16
   surrogate" lists those calls.
2. A standalone COSE record (opening, retention statement, manifest,
   decision record) uses the existing wrapper
   `{ hybrid: 1, receipt: <classic object>, pqCoseHex }`. The PQ half is
   an ML-DSA-87 COSE_Sign1 over the same payload as the classic half; its
   protected header binds the whole classic COSE_Sign1 octets through a
   SHA-384 pair digest, as for receipts (`packages/receipts/src/index.ts:752`). The member is named
   `receipt` because it names the pair role, as it does for the
   disclosure and erasure records (`dispute.ts:1172`, `erasure.ts:609`).
3. A signature that 0.23.0 readers find at a fixed place in an object
   gains a sibling member, and the object keeps every member 0.23.0
   reads:
   - the countersignature: `counterPqCoseHex` beside `counterCoseHex`;
   - the witness envelope: `witnessPqCoseHex` beside the inclusion
     receipt's `coseHex` (`packages/checkpoint/src/transparency.ts:39`);
   - the rail and effect extracts: `pqCoseHex` beside `signature`;
   - the Key Binding Token: `holderPqCoseHex` beside the presentation's
     `coseHex`.

   A wrapper would move those members.
4. Both halves carry the record's own content type. Where the record
   already has one, it is unchanged. The extracts have no classic
   content type: their PQ half carries a new one.
5. Hashes that bind one record to another stay over the classic
   octets. `openingHash` (`dispute.ts:264-266`), `disclosureHash` and
   `disclosureRecordHash` (`:268-270`) are unchanged. A 0.23.0
   disclosure record can therefore reference a hybrid opening.
6. Each verifier takes the signer's pair as a `HybridPolicy` argument
   from the caller and uses its `receipt` role pairs, as the disclosure
   record, the erasure record, and the sealed disclosure already do
   (`dispute.ts:1172`, `erasure.ts:609`,
   `packages/disclosure-hpke/src/open.ts:110`). A policy, pair, or key
   carried in the presented input is refused by name. The classic half's
   own `publicKeyPem` is not such a key: it is part of the 0.23.0 record,
   unsigned and informative, and the classic verifier does not decide by
   it either. The keys taken
   from evidence are the holder's. Both are read from the credential
   after the issuer's pair has verified it. The Ed25519 key comes from
   `cnf`, as 0.23.0 reads it (`blinded.ts:314-327`). The ML-DSA-87 key
   comes from claim -71101 ("Hybrid holder key").
7. Both halves are compared. Where two records must come from one
   signer (the opener and the opening's verifying key, the recipient
   and the retention signer), the full Ed25519 + ML-DSA-87 pair must
   match. A matching Ed25519 thumbprint alone is not a match.
8. Every `pqCoseHex`, `counterPqCoseHex`, `witnessPqCoseHex`, and
   `holderPqCoseHex` counts toward the hybrid hex budget
   (`hybrid-audit.ts:25`) and toward the per-envelope cap
   (`HYBRID_HEX_MAX`, `packages/cose/src/pq-cose.ts:51`) before it is
   scanned.
9. A record signer's `HybridPolicy` keeps both pair lists:
   `createHybridPolicy` requires them (`packages/cose/src/pq-policy.ts:189-190`),
   and a record signer repeats its pair in `checkpointPairs`. The
   record verifiers read only the `receipt` role.

### A classic record under a hybrid policy

When the verifier holds a pair for a record type, a classic record of
that type is refused as `pq-signature-missing` with detail
`legacy-object`. A record that is hybrid in form but whose PQ half is
missing is `pq-signature-missing` with detail `pq-absent`. Which of
the two applies is decided by the object's own shape, so one input has
one result:

- Wrapper forms (`{ hybrid: 1, receipt, pqCoseHex }`: dispute opening,
  retention statement, manifest, decision record): a bare
  0.23.0 object with no wrapper is `legacy-object`; a wrapper whose
  `pqCoseHex` is absent or the empty string is `pq-absent`.
- Sibling forms, where the hybrid object is the 0.23.0 object with one
  more member (`pqCoseHex` on the rail and effect extracts,
  `counterPqCoseHex` on the payee countersignature, `witnessPqCoseHex`
  on the witness envelope; item 3 above): the object without that
  member is exactly the 0.23.0 classic form (for the extracts
  `{ body, signature, publicKeyPem }`, `packages/x402-adapter/src/rail.ts:134-138`,
  `packages/effect-extract/src/effect.ts:25-29`), so it is
  `legacy-object`; the member present as the empty string is
  `pq-absent`.
- The hybrid holder: the signed credential decides. A credential
  without claim -71101 is `legacy-object`; a credential with claim
  -71101 whose presentation has no `holderPqCoseHex`, or an empty one,
  is `pq-absent`.

These are the receipt rules of draft-dogru-cedulon-pq-hybrid-01
(`spec/draft-dogru-cedulon-pq-hybrid-01.md:277`, `:284`, `:761`) and the
details the hybrid layer gives today (`pq-cose.ts:546`, `:568`).

Neither case is accepted with a warning. The classic half of every
hybrid record is itself a valid classic record. If a classic record
passed with a warning, stripping the ML-DSA half would only produce a
warning, and the hybrid policy would protect nothing.

When the verifier holds no pair for a record type, the record goes
through the 0.23.0 path with the 0.23.0 result, unless `strict` is set.
That is how an auditor checks records signed before 0.24.0.

### API per record

| Record | Sign (new) | Verify (new) | Content type of the PQ half | Pair |
| --- | --- | --- | --- | --- |
| Dispute opening | `signHybridDisputeOpening(claims, signer, pqSigner)` in `@cedulon/receipts` | `verifyHybridDisputeOpening(opening, roots, heldReceiptHashes)` | `application/cedulon-dispute-opening`, both halves | `roots: HybridDisputeRoots = { issuer: HybridPolicy; payee?: HybridPolicy; arbiter?: HybridPolicy }` |
| Recipient retention | `signHybridRecipientRetention(claims, signer, pqSigner)` | `verifyHybridRecipientRetention(statement, disclosure, recipientPolicy)` | `application/cedulon-recipient-retention`, both halves | the recipient's `HybridPolicy` |
| Rail extract | `signHybridRailExtract(body, privateKeyPem, publicKeyPem, pqSigner)` in `@cedulon/x402-adapter` | `verifyHybridRailExtract(extract, railPolicy)` | `application/cedulon-rail-extract+json`, new `CTY_RAIL_EXTRACT` in `@cedulon/cose`. The classic half stays a raw signature. | the rail's `HybridPolicy` |
| Effect extract | `signHybridEffectExtract(body, privateKeyPem, publicKeyPem, pqSigner)` in `@cedulon/effect-extract` | `verifyHybridEffectExtract(extract, effectPolicy)` | `application/cedulon-effect-extract+json`, new `CTY_EFFECT_EXTRACT`. The classic half stays a raw signature. | the channel's `HybridPolicy` |
| Trade manifest | `signHybridManifest(body, signer, pqSigner)` in `@cedulon/manifest` | `verifyHybridManifest(evidence, manifestPolicy)` | `application/cedulon-manifest+cbor`, both halves | the manifest issuer's `HybridPolicy` |
| Decision record | `signHybridDecisionRecord(claims, signer, pqSigner)` in `@cedulon/core` | `verifyHybridDecisionRecord(evidence, policy)` | `application/cedulon-decision-record+cbor`, both halves | the decider's pair: the hybrid audit's second argument |
| Witness envelope | `MemoryTransparencyService#registerHybrid(statementHex, pqSigner)` in `@cedulon/checkpoint` | `verifyHybridInclusionEnvelope(receipt, witnessPolicy)` | `application/cedulon-inclusion+cbor`, both halves | the witness's `HybridPolicy` |
| Payee countersignature | `counterSignHybrid(signed, payeeSigner, payeePqSigner, expectedIssuerKeyPem?, deliveredHash?)` in `@cedulon/receipts` | `verifyHybridCounterSignature(signed, payeePolicy)` | `application/cedulon-countersign+cbor`, both halves | the payee's `HybridPolicy` |
| Blinded receipt with a hybrid holder | `signHybridHolderBlindedReceipt(claims, signer, holder, pqSigner, options?)` and `presentHybridBlindedReceipt(issued, disclosures, holder, holderPq, opts)` in `@cedulon/receipts` | `verifyHybridHolderPresentation(evidence, policy, aud)` | `application/kb+cwt` for the holder's PQ half. The issuer's halves are unchanged. | the issuer's pair from `policy`; the holder's pair from the verified credential: `cnf` member 1 and claim -71101 |

The verify functions return the hybrid result shape, a code and a
detail, as `verifyHybridBlindedReceipt` does (`blinded.ts:723-728`). They
do not throw. A wrong type or shape is a named refusal.

`HybridVerifyResult` (`packages/cose/src/pq-cose.ts:53-66`) has a closed
list of eight codes and none of the dispute codes. The 0.23.0 dispute
verifiers have two result contracts (`packages/receipts/src/dispute.ts:201-203`,
`:239-241`): an opening returns `{ ok: true, claims, openingHash }` or
`{ ok: false, code }`; a retention statement returns
`{ ok: true, claims }` or `{ ok: false, code, claims? }`. The retention
refusal keeps `claims` on the two disclosure-bound refusals,
`retention-until-exceeded` and `retention-claim-undisclosed`, whose
signed statement the report still reads (`packages/audit/src/dispute.ts:83`,
`:209-232`). A1 keeps both contracts and adds `detail`:

- `HybridOpeningVerifyResult`: `{ ok: true, claims, openingHash }` or
  `{ ok: false, code, detail }`, returned by
  `verifyHybridDisputeOpening`;
- `HybridRetentionVerifyResult`: `{ ok: true, claims }` or
  `{ ok: false, code, detail, claims? }`, returned by
  `verifyHybridRecipientRetention`. `claims` is set on a refusal exactly
  when 0.23.0 sets it: on the two disclosure-bound refusals, and only
  after both halves of the statement verified.

`code` stays a `string`, as in 0.23.0: one of `HybridVerifyResult`'s
codes for a refusal of the hybrid layer, or the 0.23.0 dispute code by
its 0.23.0 name (`dispute-shape`, `opener-mismatch`,
`opening-unverified`, `recipient-not-party`, `retention-record-hash`,
`retention-signature`, `retention-until-exceeded`,
`retention-claim-undisclosed`, and the others the 0.23.0 path gives),
or `dispute-trust-not-input`. `detail` is the hybrid layer's detail,
or the empty string for a dispute code.

The reports keep the 0.23.0 conversion (`packages/audit/src/dispute.ts:79-83`,
`:209-232`). A refusal becomes `refused: code` with `findings: []`
through `refused()`; no finding is added for a refusal. A
disclosure-bound refusal whose statement lists a claim that no opened
check reads becomes the finding `recipient-claims-exceed-check`
(`ok: false`, unconditional) and is not `refused`; any other
disclosure-bound refusal is `refused` with its code. Measured on
0.23.0: a statement 1 ms past its limit, all of whose claims the opened
checks read, gives `retention-until-exceeded` with `claims` from the
verifier, and `refused: "retention-until-exceeded"` with empty `findings`
in the report; a statement listing a claim that is not disclosed and
that no opened check reads gives `retention-claim-undisclosed` from the
verifier, and the finding `recipient-claims-exceed-check` in the report. The hybrid dispute
reports give the same results for the same hybrid evidence.

### Hybrid extracts keep the 0.23.0 members

A hybrid extract is the 0.23.0 extract with one more member:
`{ body, signature, publicKeyPem, pqCoseHex }`. `signature` stays the raw
Ed25519 signature over the RFC 8785 octets of `body` (`rail.ts:157-160`,
`effect.ts:135-138`). A 0.23.0 auditor reads `body`, `signature` and
`publicKeyPem` for the current, next and previous extract
(`index.ts:3066`, `:3753`, `:3811`, through `:771-782`). The time anchor
reads the same members (`index.ts:4755`; `time-anchor.ts:822-828`). It
commits to SHA-256 of the RFC 8785 encoding of
`{ body, signature, spki }` (`time-anchor.ts:841-852`), so the classic
signature is part of the anchored octets.

The PQ half, `pqCoseHex`, is an ML-DSA-87 COSE_Sign1 laid out as
`signPqCoseSign1` lays out a receipt's (`pq-cose.ts:834-845`):

- the payload is the RFC 8785 octets of `body`, the octets `signature`
  covers;
- the protected header holds `alg` -50, the extract's new content type,
  `kid`, and the `cedulon-pair` header;
- the pair digest is SHA-384 of the anchored extract octets that
  `anchoredExtractOctets` returns (`time-anchor.ts:850-852`), so the
  PQ half binds the classic signature and the carried key, as a
  receipt's pair digest binds the classic COSE_Sign1 with its
  signature.

`signPqCoseSign1` reads the payload from a classic COSE_Sign1 (`:834`),
which an extract lacks, so A3 adds the extract variant in
`@cedulon/cose`.

Measured, with the PQ half built as above (4968 octets for a one-row
body):

| Check on 0.23.0 | Classic extract | The same plus `pqCoseHex` | The first revision's form `{ body, publicKeyPem, pqCoseHex }` |
| --- | --- | --- | --- |
| `verifyRailExtract(x, pin)` | `true` | `true` | `false` |
| `anchoredExtractOctets(x)` | octets | the same octets | `null` |
| `audit(input)` report | — | identical JSON | `extract-key-mismatch`, warning `settlement-comparison-skipped` |
| `audit(input, policy)` report | — | identical JSON | the same refusal |

So one object serves 0.23.0 auditors and 0.24.0 auditors. A 0.23.0
auditor ignores `pqCoseHex` and checks the extract as before. The time
anchor needs no change and anchors one set of octets per extract,
whether hybrid or not. The anchor proves that the classic octets
existed by the block time. The PQ half needs no anchor of its own: a
forger without the rail's ML-DSA key cannot make one, early or late.

`verifyHybridRailExtract(extract, railPolicy)` takes one own-data
snapshot of the four members. It checks `body` with the 0.23.0 shape
rule, and checks `signature` under the pair's Ed25519 half, which must
be the carried key. It checks `pqCoseHex` under the pair's ML-DSA half,
with the content type and pair digest above, and requires the PQ payload
to equal the RFC 8785 octets of the snapshot's `body`, the comparison
`tools/pq-interop/runner/presented.go:282` already makes for receipt claims.
`trust.publicKeyPem` keeps its 0.23.0 meaning in the audit.

### The hybrid manifest type

A hybrid manifest is a standalone COSE record, so it takes the wrapper
of rule 2. A3 exports its type from `@cedulon/manifest`, beside
`SignedManifest` (`packages/manifest/src/index.ts:40-46`):

```ts
/** A3: a Trade Manifest with its ML-DSA-87 half over the classic COSE_Sign1 octets. */
export type HybridManifest = {
  hybrid: 1;
  receipt: SignedManifest;
  pqCoseHex: string;
};
```

`signHybridManifest` returns it, and `verifyHybridManifest` takes it,
typed `unknown` as every verifier here.

`HybridAuditInput` (`packages/audit/src/hybrid-audit.ts:43-51`) does not
omit `manifest`, so it keeps `AuditInput`'s
`manifest?: SignedManifest` (`packages/audit/src/index.ts:2508`). A
`HybridManifest` lacks `body`, `signature`, `publicKeyPem`, `encoding`,
and `coseHex`, which `SignedManifest` requires. Measured with `tsc`
(TypeScript 5.9.3, the repository's `strict` configuration) on a
`HybridManifest` as `manifest`, with the receipts left empty:

| Input type | `HybridManifest` | `SignedManifest` |
| --- | --- | --- |
| `HybridAuditInput` | TS2739 | compiles |
| A4's input as the fourth revision wrote it (no `manifest` in its `Omit`) | TS2739 | compiles |
| A7's input built from that | TS2739 | compiles |
| A4's input with `manifest` in its `Omit` and redeclared below | compiles | compiles |
| A7's input built from that | compiles | compiles |

The first three rows gave three TS2739 errors, exit 2. A4 and A7
therefore declare the member themselves. `HybridAuditInput` and
`audit(input, policy)` are unchanged.

### Hybrid holder key

At 0.23.0 the holder key is an Ed25519 COSE_Key in the credential's
`cnf` (CWT claim 8, member 1: `blinded.ts:264-270`). `sub` is that key's
identity (`:314-327`). The verifier reads `cnf` member 1 and no other
(`:319`). The Key Binding Token is an Ed25519 COSE_Sign1 by the holder
that carries the issued SD-CWT in its protected header (`:443-452`).

The design relies on these documents:

- RFC 8747, section 3.1: "The "cnf" claim value MUST represent only a
  single proof-of-possession key." If an application needs more keys
  in one CWT, it can "use other claim names (in addition to "cnf") to
  hold the additional proof-of-possession key information". Such claims
  "could use the same syntax and semantics as the "cnf" claim". The
  same section requires that confirmation members an implementation
  does not understand be ignored.
- RFC 8392, section 3: claims an implementation does not understand
  MUST be ignored. Section 9.1.1: claim keys less than -65536 are
  private use.
- draft-ietf-spice-sd-cwt-09, which the blinded receipt follows
  (`blinded.ts:2`):
  - The SD-CWT payload MUST include `cnf` for the holder's key
    (section 6).
  - A KBT is "signed using the private key corresponding to the key in
    the cnf claim". It carries `typ` 294 or `application/kb+cwt`, and
    the SD-CWT in `kcwt` (section 8.1). "Profiles of this specification
    MAY define additional semantics" (section 8.1).
  - The verifier extracts the confirmation key from `cnf` and validates
    the KBT with it (section 9, steps 4 and 5).
- RFC 9964: the AKP key type (kty 7, `pub` label -1) and ML-DSA-87
  (`alg` -50).
- RFC 9052, section 3.1: the content type header gives the content type
  of the payload.

What follows the standards is the key binding: one key in `cnf`, one
KBT signed by it, a second key under its own claim name. The Cedulon
profile as a whole is not the draft's wire format, and this note does
not change that. The profile uses the untagged four-element COSE_Sign1,
because the draft's tag 18 would not pass the pq-hybrid wrapper. It
returns the disclosures to the holder beside the issued octets instead
of carrying them in the unprotected header at issuance
(`spec/notes/blinded-receipt.md:37-44`). The hybrid holder adds no
further departure.

So `cnf` holds one key, and the one KBT is signed by that key. The
second revision's two keys in one `cnf` break RFC 8747. A second KBT
signed with ML-DSA-87 breaks the SD-CWT draft, because its key is not
the `cnf` key. A verifier that follows section 9 refuses it. A
standards-compatible binding exists: the ML-DSA-87 key goes in a
separately named claim, as RFC 8747 section 3.1 describes, and the
holder adds a signature that is not a KBT. The holder key is therefore
made post-quantum, as the maintainer prefers.

Design, decided for 0.24.0:

- Credential.
  - `cnf` is unchanged: member 1, the holder's Ed25519 COSE_Key, is its
    one key.
  - The issued payload gains claim -71101, named `pq-cnf`, with the
    syntax and semantics of `cnf` (RFC 8747 section 3.1). It is a map
    whose only member is 1: the holder's ML-DSA-87 public key as an AKP
    COSE_Key (kty 7, `alg` -50, `pub` label -1; RFC 9964).
  - -71101 is a private-use claim key (RFC 8392 section 9.1.1). It is
    below -65536, like the other Cedulon labels
    (`spec/notes/disclosure-encryption.md:140`). No label of the -711xx
    block is used in this repository. pq-hybrid-02 specifies the claim.
    A private-use value is not registered: the IANA CWT Claims registry
    leaves values below -65536 to private use. D2 chooses one of two
    options:
    1. -71101 stays a private-use label. pq-hybrid-02 says so and asks
       IANA for nothing.
    2. pq-hybrid-02 asks IANA for a label from an assignable range of
       the registry (RFC 8392 section 9.1), not for -71101. It then
       states a migration rule: which label a credential carries before
       and after the assignment, whether a verifier still reads -71101
       after it, and the refusal of a credential that carries both
       labels.
  - The claim is always in the clear. 0.23.0 refuses a disclosure for a
    label that is not redactable as `disclosure-structural`
    (`blinded.ts:590`, measured below), so the claim cannot be redacted.
  - `sub` is unchanged: the holder's identity stays the Ed25519 key's,
    as a dispute party stays an Ed25519 thumbprint.
  - Both issuer halves cover the issued octets, so the issuer's hybrid
    signature binds both holder keys.
- Issuer API: `signHybridHolderBlindedReceipt(claims, signer, holder, pqSigner, options?)`.
  `holder` is `{ ed25519Spki, mlDsa87Spki }`. `signHybridBlindedReceipt`
  is unchanged.
- The KBT is the one SD-CWT KBT. `presentHybridBlindedReceipt` makes it
  exactly as `presentBlindedReceipt` does, signed by the `cnf` key.
- Holder PQ half. `presentHybridBlindedReceipt` then signs
  `holderPqCoseHex`: an ML-DSA-87 COSE_Sign1 laid out as
  `signPqCoseSign1` lays out a receipt's (`pq-cose.ts:834-845`).
  - Its payload is the KBT's payload.
  - Its content type is `application/kb+cwt`, the KBT's (rule 4).
    The holder PQ half is not itself a KBT, and the content type does
    not claim that it is. RFC 9052 section 3.1 ties the content type to
    the payload. The payload is the KBT's claim set, octet for octet,
    and the KBT already labels that payload `application/kb+cwt`
    (`blinded.ts:446`, `CTY_KBT` at `packages/cose/src/cose.ts:24`).
    Both halves therefore name the same payload with the same type, as
    every other hybrid pair does. The 0.23.0 hybrid layer requires the
    classic and the PQ half to carry the one content type the verifier
    expects for the record (`pq-cose.ts:743-746`), so one type for both
    halves keeps that check unchanged. What makes a KBT is the `typ` and the `kcwt` in its
    protected header (SD-CWT draft section 8.1), and the PQ half
    carries neither.
  - Its pair digest is SHA-384 of the KBT octets. It therefore binds the
    audience, the time claim, and the presented SD-CWT with its
    disclosures.

  It carries no `typ` and no `kcwt`, so it is not a KBT: a verifier that
  follows section 9 finds no SD-CWT in it. It proves possession of the
  `pq-cnf` key: the additional semantics that section 8.1 of the
  SD-CWT draft leaves to a profile.
- Carriage. `holderPqCoseHex` sits beside `coseHex` in the presented
  classic object:
  `{ hybrid: 1, receipt: { encoding: "cose", coseHex, holderPqCoseHex }, pqCoseHex }`.
  It does not go on the wrapper: a 0.23.0 hybrid verifier refuses an
  extra wrapper member as `pq-suite-mismatch` with detail
  `wrapper-members` (`pq-cose.ts:541-559`, measured).
- Type. That object is not a `HybridReceipt`: `HybridReceipt.receipt`
  is a `SignedReceipt` (`packages/receipts/src/index.ts:730-734`), whose
  `claims`, `signature`, and `publicKeyPem` are required
  (`index.ts:85-93`). A presentation has none of them. A6 therefore
  exports a type of its own from `@cedulon/receipts`:

  ```ts
  /** A blinded presentation with the issuer's PQ half. The holder's PQ
   * half sits beside `coseHex`. It is optional in the type so that a
   * presentation from a 0.23.0 wallet is refused by name, as
   * `pq-signature-missing` / `pq-absent`. */
  export type HybridBlindedPresentation = {
    hybrid: 1;
    receipt: { encoding: "cose"; coseHex: string; holderPqCoseHex?: string };
    pqCoseHex: string;
  };
  ```

  A4 and A7 add it to their receipt unions ("Hybrid audit with record
  pairs, strict, and the decision profile").
- Verification. `verifyHybridHolderPresentation(evidence, policy, aud)`
  takes a `HybridBlindedPresentation` (typed `unknown`, as every
  verifier here) and runs every check of `verifyHybridBlindedReceipt`,
  including the KBT under the `cnf` key. The name is new. The code
  already has an internal `verifyHybridBlindedPresentation`
  (`packages/receipts/src/blinded.ts:740`), which the package entry does
  not export and which `verifyHybridBlindedReceiptStructured` calls
  (`index.ts:647-652`). The new verifier does not reuse that name, so a
  search for either finds one function. It then reads claim -71101 from the verified
  credential's payload. It never reads that key from a disclosure, from
  `cnf`, or from the presented object. It verifies `holderPqCoseHex`
  under that key. It checks the content type, the payload against the
  KBT's payload, the pair digest over the KBT octets, and a `kid` equal
  to the key's. Its refusals use the codes of `HybridFinding`
  (`hybrid-audit.ts:54-58`) with the details the hybrid layer gives:
  - a credential without claim -71101: `pq-signature-missing` /
    `legacy-object`. This includes a credential whose ML-DSA-87 key is
    only a member of `cnf`: the verifier reads `cnf` member 1 and
    nothing else, as 0.23.0 does;
  - a claim -71101 that is not a map whose only member, 1, is an AKP
    ML-DSA-87 COSE_Key: `pq-suite-mismatch` / `holder-key`;
  - a missing or empty `holderPqCoseHex`: `pq-signature-missing` /
    `pq-absent`;
  - a bad signature: `pq-signature-bad` / `pq-verify`;
  - a wrong content type: `pq-suite-mismatch` / `content-type`;
  - a payload other than the KBT's: `pq-suite-mismatch` / `payload`;
  - a wrong pair digest: `pq-suite-mismatch` / `pair-digest`;
  - a wrong `kid`: `issuer-key-mismatch` / `kid`.

  The holder PQ half is checked on a verification path of its own.
  Its classic half is the KBT, whose `typ` and `kcwt` the 0.23.0 label
  rule refuses (measured below). A6 adds a KBT label rule that admits
  `typ` 294 and `kcwt` in the classic half, and only that path applies
  it. `verifyPqHalf` (`pq-cose.ts:409-430`) is exported today and keeps
  its rule: called on the holder PQ half it still returns
  `pq-suite-mismatch` / `protected-label`, as at 0.23.0. A6 has a
  compatibility test for that result.

  In an audit the finding `id` is `receipts[<i>].holder`.

What 0.23.0 does with it was measured with Node 24.22.3 on the packages
built from this tree. The setup: the credential of
`tests/helpers/blinded-present.ts` was re-issued with claim -71101 beside
an unchanged `cnf`. The holder PQ half was signed by the 0.23.0
`signPqCoseSign1` with `CTY_KBT`. The measurements of the second
revision were of the `cnf` member form, which is withdrawn. These
replace them:

| 0.23.0 party | Input | Result |
| --- | --- | --- |
| wallet: `presentBlindedReceipt` | the credential with claim -71101 | presents; signs the KBT only |
| verifier: `verifyBlindedReceipt` | that presentation | `ok` |
| verifier: `verifyBlindedReceipt` | that presentation with one more disclosure, for label -71101 | `disclosure-structural` |
| verifier: `verifyHybridBlindedReceipt` | that presentation with the issuer's PQ half, with and without `holderPqCoseHex` beside `coseHex` | `ok` both |
| `audit(input)` and `audit(input, policy)` | that presentation, with and without `holderPqCoseHex` | identical JSON. `ok`, no finding and no warning, as for the same receipt issued without the claim. |
| `verifyHybridBlindedReceipt` | `holderPqCoseHex` on the wrapper | `pq-suite-mismatch` / `wrapper-members` |
| `verifyPqHalf(x, holderPolicy, "receipt", CTY_KBT)` | the holder PQ half with the presentation as its classic half, under the holder's pair | `pq-suite-mismatch` / `protected-label` |

A 0.23.0 verifier therefore ignores the claim, as RFC 8392 section 3
requires for a claim it does not understand. It also ignores
`holderPqCoseHex`. It keeps its 0.23.0 result and its holder assurance
(Ed25519). A 0.24.0 verifier that requires the hybrid holder refuses a
presentation from a 0.23.0 wallet as `pq-signature-missing` /
`pq-absent`.

The last row corrects the second revision, which said that every
primitive exists at 0.23.0. Signing works. Verification does not: in a
classic half, the 0.23.0 hybrid layer allows only `alg`, `crit`, the
content type, `kid`, and the pair label, plus `typ` and `sd_alg` for a
blinded receipt (`pq-cose.ts:760-793`). The KBT's `typ` and `kcwt`
(`blinded.ts:443-452`) fall outside that set.

Sizes, measured, with every disclosure presented:

- The issued credential grows from 717 to 3326 octets with claim -71101.
- The presentation grows from 1025 to 3634 octets.
- The holder PQ half is 4771 octets.

All are below `CBOR_MAX_BYTES` (65 536, `packages/cose/src/cbor.ts:173`)
and `HYBRID_HEX_MAX` (`pq-cose.ts:51`).

No reason was found that this cannot be done in 0.24.0. Three things
are new and are part A6:

- the AKP COSE_Key encoding and decoding for ML-DSA-87 (no AKP code at
  `53ccc08`);
- a label rule for a KBT as the classic half, which admits `typ` 294 and
  `kcwt` there and nowhere else. It is used only by the holder PQ half's
  verification path; `verifyPqHalf` keeps its 0.23.0 rule;
- claim -71101, written into pq-hybrid-02 with the other hybrid
  signatures.

### Dispute with a hybrid opening and retention

`verifyDispute` and `verifyDisputeStructured` are unchanged
(`packages/audit/src/dispute.ts:86`, `:100`). Their input carries the
trust: `DisputeInput` holds `pins` and `policy` beside the evidence
(`dispute.ts:38-45`), and the inner path reads both from it
(`:180-181`). The hybrid form takes its trust as a second argument
instead, as `auditHybrid` takes `policy` and `records`.

Decided contract: the trust is a separate argument. New beside the
0.23.0 functions in `@cedulon/audit`:
`verifyDisputeHybrid(input, trust)` and
`verifyDisputeHybridStructured(input, trust)`.

- `input` is `HybridDisputeInput = { opening, disclosure, retention?, heldReceiptHashes }`.
  These are the presented records and the caller's held receipt
  hashes, as in `DisputeInput` (`dispute.ts:38-45`).
  `heldReceiptHashes` stays in the input, where 0.23.0 callers already
  put it. It is not evidence: the caller supplies it from the receipts
  the caller holds, and no presented record can add to it. It is not
  trust either: it names receipts, not keys or pairs, so it is not one
  of the names `dispute-trust-not-input` refuses.
- `trust` is `HybridDisputeTrust = { roots, policy, recipientPolicy? }`:
  - `roots` is `HybridDisputeRoots`.
  - `policy` is the sender's pair, as today.
  - `recipientPolicy` is the recipient's pair. It is a `HybridPolicy`
    built by `createHybridPolicy`, never a pair read from a KEM
    statement or any other presented object. It is required when
    `retention` is present. Otherwise the dispute is refused as
    `retention-signature`.
- `trust` is read once, before any evidence, with the read of `ownData`
  (`packages/audit/src/hybrid-audit.ts:81-84`): an own data property's
  value is taken; a getter is never called. Each step below refuses as
  `hybrid-policy-invalid`, in this order:
  1. `trust` is not a plain object (an object whose prototype is
     `Object.prototype` or `null`).
  2. `trust` has an own key, string or symbol (`Reflect.ownKeys`),
     other than `roots`, `policy`, and `recipientPolicy`.
  3. A member of `trust` named above is an accessor, or is a
     non-enumerable own data member. The getter is not called. `ownData`
     alone reads an accessor as absent and takes a non-enumerable data
     member's value; here both are refused instead, so that a getter cannot
     make a required pair look absent and a member hidden from enumeration
     cannot carry a pair that a listing of the input does not show. The presented wrapper is read by the same
     rule (a non-enumerable member is `wrapper-members`).
  4. `roots` is absent, or is not a plain object. `roots` is a
     container, `HybridDisputeRoots`, not a policy: it is read with the
     same three rules, and its own members may be `issuer`, `payee`,
     and `arbiter` only.
  5. `roots.issuer` is absent, or any of `roots.issuer`, `roots.payee`
     when present, `roots.arbiter` when present, `policy`, and
     `recipientPolicy` when present is not a `HybridPolicy` that
     `createHybridPolicy` built: `instanceof HybridPolicy` and
     `isPinnedPolicy` (`packages/cose/src/pq-policy.ts:75`, `:123-124`),
     the test every hybrid verifier makes (`pq-cose.ts:281`).
     `isPinnedPolicy` is not exported from `@cedulon/cose` today
     (`packages/cose/src/index.ts:91-99`; measured: TS2305 from another
     package). A1 adds it to those exports, and A4 uses the same export.

  A member with the value `undefined` counts as absent. The values
  read are kept, and no later step reads `trust` or `roots` again.
- An input member named `pins`, `roots`, `policy`, or `recipientPolicy`
  refuses the dispute as `dispute-trust-not-input` before any evidence
  is verified. This holds for an own member and for one on the
  prototype chain, found as `presentOnChain` finds `profile`
  (`hybrid-audit.ts:86`, `:289`). It holds whatever the value is, also
  when it is the very object `trust` holds. The rule is the one
  `erasure-policy-not-input` follows (`hybrid-audit.ts:317`). The
  dispute report carries a refusal code and no detail
  (`packages/audit/src/dispute.ts:30-36`), so the code names the cause.
  A1 adds the name to the refusal names of
  `spec/notes/disclosure-record.md`.
- `opener` must be the thumbprint of the Ed25519 half of the pair that
  verified the opening. A party stays an Ed25519 SPKI thumbprint, so
  the opening's claims do not change.

New in `@cedulon/disclosure-hpke`:
`verifyDisputeSealedHybrid(input, trust, sealed, options)`. It runs
`verifyDisputeHybridStructured(input, trust)` the way
`verifyDisputeSealed(input, sealed, options)`
(`packages/disclosure-hpke/src/dispute-sealed.ts:187-191`) runs
`verifyDisputeStructured` (`spec/notes/disclosure-encryption.md:466-471`).
The KEM statement stays under the caller's `kemPins`
(`packages/disclosure-hpke/src/dispute-sealed.ts:56-57`).

The A1 acceptance tests in "Parts and releases" test this contract.

### Hybrid audit with record pairs, strict, and the decision profile

`audit(input, policy)` keeps its 0.23.0 result for every input, with
one exception: a `policy` whose `issuerId` holds a lone UTF-16
surrogate is refused from 0.24.0, because the call passes `policy` to
`createHybridPolicy` (`packages/audit/src/index.ts:2918-2926`) and A8
changes that function ("`issuerId` with a lone UTF-16 surrogate"). The
promise includes `not-data` for `profile: DECISION_PROFILE` and for any copy that
keeps its functions, and `hybrid-profile` for a plain copy (measured
above).

New beside it in `@cedulon/audit`: `auditHybrid(input, policy, records)`.
`input` is `HybridRecordsAuditInput` (below). `policy` is the same `HybridPolicyConfig` that `audit` takes
(`index.ts:2938`). `records` is
`HybridRecordOptions = { rail?, effect?, manifest?, witness?, payee?, holder?, strict? }`.
The five pair members are each a `HybridPolicy`. `holder` and `strict`
are each the literal `true`. When a member is present:

- `rail` or `effect`: `extract`, `nextExtract`, and `previousExtract`
  must be hybrid extracts under that pair.
- `manifest`: `manifest` must be a hybrid manifest under that pair.
- `witness`: every inclusion receipt must carry `witnessPqCoseHex`
  under that pair.
- `payee`: every receipt with a `counterCoseHex` must carry
  `counterPqCoseHex` under that pair.
- `holder`: every blinded presentation must carry a hybrid holder
  binding ("Hybrid holder key").
- `strict`: every record type the input presents must have its member.
  `strict` implies `holder`. A presented type without its member
  refuses the audit before any evidence is verified, as an invalid
  policy does (`index.ts:2926`): the finding is
  `presented-object-malformed`, with `id` `records.<member>` (for
  example `records.rail`) and detail `strict-unpaired`. Receipts and
  checkpoints are always paired by `policy`. The decision record is
  paired by `policy` under the decision profile.

The input type. `audit(input, policy)` takes `HybridAuditInput`
(`hybrid-audit.ts:43-51`), whose receipts are `HybridSpendReceipt`
(`:30`): a `HybridReceipt` or a `SignedReceipt`. Neither fits the
records A2, A3, and A6 add. Measured with `tsc` (TypeScript 5.9.3,
`strict`) against the 0.23.0 declarations built from this tree: a
holder presentation given as a `HybridReceipt`, as a
`HybridSpendReceipt`, and in the `receipts` of a `HybridAuditInput`
gives three TS2322 errors, exit 2, each because `receipt` lacks
`claims`, `signature`, and `publicKeyPem`. `auditHybrid` therefore takes
a new type:

```ts
/** A2: the PQ half of the payee's countersignature beside `counterCoseHex`. */
export type HybridCounterSignedReceipt = Omit<HybridReceipt, "receipt"> & {
  receipt: SignedReceipt & { counterPqCoseHex?: string };
};
/** A2: the PQ half of the witness envelope beside the receipt's `coseHex`. */
export type HybridWitnessedInclusionReceipt = HybridInclusionReceipt & { witnessPqCoseHex?: string };

/** Every receipt form a hybrid records audit reads. */
export type HybridRecordReceipt = HybridSpendReceipt | HybridCounterSignedReceipt | HybridBlindedPresentation;

export type HybridRecordsAuditInput = Omit<
  HybridAuditInput,
  "receipts" | "inclusionReceipts" | "extract" | "previousExtract" | "nextExtract" | "manifest"
> & {
  receipts: HybridRecordReceipt[];
  inclusionReceipts?: HybridWitnessedInclusionReceipt[];
  extract?: HybridPresentedExtract;
  previousExtract?: HybridPresentedExtract;
  nextExtract?: HybridPresentedExtract;
  /** A3: a hybrid manifest, or a classic one so that a stripped manifest is refused by name. */
  manifest?: SignedManifest | HybridManifest;
};
```

`HybridPresentedExtract` is the extract union of A3 ("Hybrid audit over
windows"), and `HybridManifest` is A3's wrapper ("The hybrid manifest
type"). The sibling members are optional in the type so that a
stripped record is refused by name. With the same compiler, this type
accepts a `HybridReceipt`, a countersigned receipt, a holder
presentation, and a presentation without `holderPqCoseHex` in one
`receipts` list, with a witnessed inclusion receipt and a hybrid rail
extract. It refuses a presentation with `encoding: "json"`. Exit 0.
`manifest` is measured above ("The hybrid manifest type").
`HybridAuditInput` and `audit(input, policy)` are unchanged.

The manifest in the run. With `records.manifest`, the hybrid layer
verifies `manifest` once with `verifyHybridManifest(manifest,
records.manifest)`. A classic `SignedManifest` there is
`pq-signature-missing` / `legacy-object` with `id` `manifest`. The
classic audit receives the accepted wrapper's `receipt`, the classic
half, as `manifest`, and checks it under `manifestTrust` as at 0.23.0.
A refused manifest does not reach the classic audit. Without
`records.manifest` and without `strict`, the classic path reads
`manifest` as 0.23.0 does, whatever its form. With `strict`, a
presented `manifest` without `records.manifest` is
`records.manifest` / `strict-unpaired`.

The holder's audience. `verifyHybridHolderPresentation(evidence,
policy, aud)` takes `aud` from `input.presentationAudience`, the member
0.23.0 already declares (`packages/audit/src/index.ts:2602-2605`) and
hands to the classic check of each blinded receipt (`index.ts:3012`).
The member is read once, from the copy of the input the hybrid layer
already makes, and that one value goes to every holder verification and
to the classic audit. With it absent, the holder verification refuses
as `verifyHybridBlindedReceipt` does: `pq-suite-mismatch` / `kbt-aud`
(`packages/receipts/src/blinded.ts:843-848`). A KBT for another audience
gives the same code and detail (`blinded.ts:543`, `:849-850`). The
finding `id` is `receipts[<i>].holder`, and the presentation does not
reach the classic audit. No audience is taken from the evidence or from
`records`.

A record that fails is reported with the hybrid finding codes that
exist today (`hybrid-audit.ts:54-58`). The `id` names the member and the
index, for example `inclusionReceipts[2]` or `receipts[5].counter`. No
finding code is added. `findingObjectVersion` and the 103 codes stay.
Without `strict`, a member of `records` that is absent leaves that
record type on the 0.23.0 classic path.

`records` is read once, before any evidence, under the contract of the
dispute trust ("Dispute with a hybrid opening and retention"): the read
of `ownData`, no getter called, an accessor member refused. Refusals:

- `records` is not a plain object, has an own key other than the seven
  members, holds a member as an accessor, a pair member is not a
  `HybridPolicy` built by `createHybridPolicy`, or `holder` or `strict`
  is present and not `true`: `presented-object-malformed`, `id`
  `records`, detail `hybrid-policy-invalid`, as an invalid `policy` is
  (`index.ts:2926`).
- An input member named `records`: `presented-object-malformed`, detail
  `record-pairs-not-input`. This follows the rule
  `erasure-policy-not-input` already follows (`hybrid-audit.ts:317`).

The decision profile joins through `auditHybrid` and through `auditWindowsHybrid`. The order of
checks keeps both 0.23.0 refusals for every value that is not accepted:

1. The own `profile` member is read once. If it is the exported
   `DECISION_PROFILE` object itself (`packages/audit/src/profiles/decision.ts:12`),
   it is set aside before the plain-data check of the rest.
2. Otherwise the 0.23.0 order runs. Any value holding a function,
   including a spread copy and `SPEND_PROFILE`, is `not-data`
   (`hybrid-audit.ts:286`). Any other `profile` is `hybrid-profile`
   (`:289`). A `profile` found only on the prototype chain is refused
   as at 0.23.0 (`presentOnChain`, `:289`), even when it is the exported
   object.

Under the decision profile:

- `receipts` are hybrid decision records under the receipt pairs of
  the second argument, which pins the decider.
- Checkpoints are under that argument's checkpoint pairs.
- A classic decision record is `pq-signature-missing` with detail
  `legacy-object`, exactly as a classic spend receipt is in a spend
  hybrid audit.
- The effect extract follows `records.effect`.

`issuerTrust` stays refused.

### Hybrid audit over windows

`auditWindows` gets a hybrid form in 0.24.0.
`auditWindows(input)` is unchanged (`index.ts:6028-6089`). New beside it:
`auditWindowsHybrid(input, policy, records)`. `policy` and `records` are
those of `auditHybrid`, read once for the run.

`input` cannot be the 0.23.0 `WindowsInput`
(`packages/audit/src/windows.ts:76-86`), because its window members are
classic only: `receipts` is `PresentedRecord[]` and `checkpoints` is
`SignedCheckpoint[]` (`:70-74`). This was measured with `tsc --noEmit`
(TypeScript 5.9.3) against the built 0.23.0 declarations. A window
holding a `HybridReceipt` and a `HybridCheckpoint` gives two errors,
exit 2:

- TS2322: `HybridReceipt` is not assignable to `PresentedRecord`;
- TS2739: `HybridCheckpoint` lacks `claims`, `publicKeyPem`,
  `encoding`, and `coseHex`.

The input is therefore a new type. It is built from A4's
`HybridRecordsAuditInput`, itself built from `HybridAuditInput`
(`packages/audit/src/hybrid-audit.ts:74-82`, and `:105-118` for
`HybridRecordsAuditInput`), the way `WindowsInput` is
built from `AuditInput`:

```ts
/** One window of a hybrid run. Classic objects are accepted so that a
 * stripped or legacy half is refused by name. */
export type HybridWindowInput = {
  receipts: HybridRecordReceipt[];
  checkpoints: HybridSpendCheckpoint[];
  extract: HybridPresentedExtract;
};

export type HybridWindowsInput = Omit<
  HybridRecordsAuditInput,
  "receipts" | "checkpoints" | "extract" | "previousExtract" | "nextExtract" | "settlements"
> & {
  windows: HybridWindowInput[];
};
```

- `HybridSpendCheckpoint` is the type at `hybrid-audit.ts:46`, and
  `HybridRecordReceipt` is A4's receipt union (`:92-97`), which holds
  `HybridSpendReceipt` (`:45`), the countersigned receipt, and the
  holder presentation `HybridBlindedPresentation` (A6). A7 exports
  `HybridSpendReceipt` and `HybridSpendCheckpoint`.
- `HybridPresentedExtract` is
  `PresentedExtract | HybridRailExtract | HybridEffectExtract`. The last
  two are the extract types A3 adds: `SignedRailExtract & { pqCoseHex: string }`
  and its effect twin.
- From `HybridRecordsAuditInput` the type keeps the hybrid
  `anchorCheckpoint`, the witnessed `inclusionReceipts`, the
  `manifest?: SignedManifest | HybridManifest` that A4 declares, and
  `presentationAudience`, and A5's `profile?: typeof DECISION_PROFILE`
  (`hybrid-audit.ts:117`), so the decision profile reaches the run through
  the types as it reaches `auditHybrid` (see "The decision profile over
  windows" below). It has no `issuerTrust`.
- Measured with the same compiler (`strict`): with the types of A2, A3,
  A4, and A6 written out, this type accepts two windows of hybrid
  receipts, countersigned receipts, holder presentations, checkpoints,
  and hybrid rail extracts, plus a hybrid anchor and a witnessed
  inclusion receipt. It refuses an `issuerTrust` member. Exit 0.

The run:

- Each window runs the `auditHybrid` hybrid layer, with the same pairs
  and the same `strict`. A window's findings keep their `window` index.
- Bounds: the window count and every per-window count are checked
  before the first window is read. The hybrid hex budget is charged
  across the whole run, not per window.
- Each object is verified once per run:
  - the anchor;
  - each window's receipts and checkpoints;
  - each checkpoint attached to `inclusionReceipts`, a run member that
    `auditWindows` hands to every window (`windows.ts:226`);
  - each window's extract, which is also a neighbour's
    `previousExtract` or `nextExtract` (`windows.ts:232-233`).

  Each window's classic audit receives the classic objects the hybrid
  layer accepted.
- The run-level checks of `auditWindows`, such as tiling and the time
  anchors, run on those accepted classic objects.
- The empty-evidence refusal (`hybrid-evidence-empty`,
  `hybrid-audit.ts:805-815`) applies to the run, not to each window. A run
  is refused only when no window and no run member carries evidence.
- The erasure pair is the second argument, as in the hybrid audit. An
  input `erasurePolicy`, which `auditWindows` reads from the input
  (`index.ts:6034-6035`), is `erasure-policy-not-input` here.
- The manifest is a run member: `auditWindows` hands `input.manifest`
  to every window (`windows.ts:224-225`). Under `records.manifest` the
  hybrid layer verifies it once per run, as A4 does, and every window's
  classic audit receives the accepted classic half. A refusal is one
  finding with `id` `manifest` and no `window` index.
- The holder's audience is `input.presentationAudience`, read once for
  the run. It is the `aud` of every window's
  `verifyHybridHolderPresentation` and goes to every window's classic
  audit, as `auditWindows` passes it (`windows.ts:237`). A missing or
  different audience is `pq-suite-mismatch` / `kbt-aud` with `id`
  `receipts[<i>].holder` and the window's index, as in A4.

The checkpoint carried across windows. At 0.23.0, window i > 0 anchors
on the `lastAttestedCheckpoint` of window i-1 (`windows.ts:244-247`).
That is the checkpoint of highest epoch in that window's coverage set
(`index.ts:4358-4361`, over the coverage set of `:3544-3548`). In the hybrid run:

- Window 0 anchors on the run's `anchorCheckpoint`. The hybrid layer
  verifies it once under the checkpoint pairs, with id `anchor`, as
  `audit(input, policy)` does (`hybrid-audit.ts:953-958`).
- Window i > 0 anchors on the `lastAttestedCheckpoint` of window i-1, as
  at 0.23.0. That checkpoint is the classic half of a checkpoint the
  hybrid layer accepted in window i-1, so it already has the hybrid
  assurance. It is not verified again. It goes to window i's classic
  audit as its anchor and does not pass through the hybrid layer a
  second time. That layer would refuse a classic object as
  `legacy-object`.
- A checkpoint the hybrid layer refused never reaches a classic audit,
  so it never becomes the next window's anchor. When window i-1 keeps no
  checkpoint, window i has no anchor, as at 0.23.0 (`windows.ts:245`).
- A window has no anchor member of its own (`WindowInput`,
  `windows.ts:70-74`), so the next window's anchor cannot be presented.

#### The run, step by step

This part fixes the algorithm of `auditWindowsHybrid` before any code is
written. Line references are at commit `ff27b42`, the base of A7. The
facts marked "measured" are printed by `tests/helpers/hybrid-windows-facts.ts`
(`node --experimental-strip-types tests/helpers/hybrid-windows-facts.ts`
after `npm run build:packages`), one JSON line per fact. It counts verifier
calls with a load hook on the built packages, as
`tests/helpers/count-receipt-hash.ts` counts `receiptHash`.

Measured at `ff27b42`:

1. `run-order`. `runWindows` reads every window's extract for the tiling
   check (`windows.ts:204-212`, `tilingDetail` at `:99-121`) before the
   first window is walked: six reads of `body` over three windows. Each
   window then reads its own extract again for its trust bounds
   (`trustForWindow`, `:124-148`) and is walked. Window i receives
   `windows[i-1].extract` and `windows[i+1].extract` as its neighbours, and
   its anchor, only when the walk reaches it (`:218-265`): window 0 gets
   `anchorCheckpoint`, window i > 0 gets the `lastAttestedCheckpoint` that
   the walk of window i-1 returned. That checkpoint is chosen at the end
   of the classic walk (`index.ts:4358-4361`). The cross-window clash checks
   and then the run's time anchors come after the walk. (Read, not
   measured: with erasure records under a `HybridPolicy`, `auditWindows`
   gathers the time anchors before the walk, `index.ts:6048-6068`, and the
   cache at `index.ts:5021-5045` gives the later call the same notes.)
2. `hex-budget`. Two layer calls share one
   `createHybridRun({ emptyEvidence: "report" })`. Window 0 presents a
   receipt, a checkpoint, the anchor, one witnessed inclusion receipt with
   its attached body, the hybrid manifest, its extract, and window 1's
   extract as `nextExtract`. Window 1 presents the same inclusion list, the
   same manifest, its extract, and window 0's extract as `previousExtract`,
   and receives window 0's checkpoint as `carriedAnchor`.
   - Window 0 charged 82,006 hex characters. Its verifier calls were
     `verifyHybridManifest` 1, `verifyHybridRailExtract` 2,
     `verifyHybridInclusionEnvelope` 1, and `pqVerify` (ML-DSA) 5.
   - Window 1 charged 50,906, with 0 calls of each verifier. 50,906 is the
     sum of what window 1 holds: manifest 10,324, inclusion envelope 10,376,
     attached body 10,540, and the two extracts' PQ halves, 9,912 and 9,754.
     The same input charges 50,906 in a fresh run too.
   - So the shared run verifies a run member once but charges it at each
     layer call. The carried anchor is not charged: `chargeHexBudget`
     charges only the input's own anchor (`hybrid-audit.ts:841-845`).
3. `manifest-findings`. One classic manifest (the `receipt` of a
   `HybridManifest`) under `records.manifest` goes to three layer calls of
   one run. It gives three `pq-signature-missing` / `manifest` /
   `legacy-object` findings, one per call, from one `verifyHybridManifest`
   call.
4. `missing-extract`.
   - Under `records.rail`, a classic extract is refused
     (`pq-signature-missing` / `extract` / `legacy-object`), and the layer's
     classic input then has no `extract` (`hybrid-audit.ts:615-628`).
   - `auditWindows` over three valid classic windows gives `ok: true` and
     3 window reports.
   - The same run with window 2's extract absent gives `ok: false`, 0 window
     reports, and one finding: `presented-object-malformed` / `input` with
     the safety-net detail (`index.ts:6084-6087`). Window 1's extract absent
     gives the same. The `legacy-object` finding of the refused extract would
     be lost.

Facts 5 to 9 of the helper (`format-windows-count`, `extract-precheck`,
`erasure-presence`, `zero-window-evidence`, `data-objects-bound`) are cited
where the rule that uses them is stated below.

`runWindows` therefore cannot simply follow `prepareHybridLayer`. Every
extract enters the tiling check before any window is walked. The neighbours
and the carried checkpoint are built during the walk. The carried
checkpoint is known only when the previous walk ends. And the erasure
review needs the time anchors before the walk. The run has five phases.
`prepareHybridLayer` is split at the end of its input checks
(`hybrid-audit.ts:739-858`). The run calls those checks once, on the run
input. It calls the verdict steps that follow them (`:861-1062`) for each
window and for the run members. There is no second verification path.

**(a) Run pre-checks.** None of these decodes, hashes or verifies anything
of any window. Each refusal is a run report with `ok: false`, `windows: []`,
and its one finding with no `window`, as `refusedReport` is for one audit
(`index.ts:2889`). The order:

1. `policy`: `createHybridPolicy` once, refused as `runHybridAudit` refuses
   it (`index.ts:2937-2946`).
2. `records`: `readHybridRecordOptions` once (`hybrid-audit.ts:292-333`).
3. The run input, in A4's order (`hybrid-audit.ts:739-786`), applied once to
   the whole input:
   - a `records` member gives `record-pairs-not-input`;
   - an own `profile` that is the exported `DECISION_PROFILE` is set aside;
   - `isPlainData` runs over the whole input, every window included, and
     fails as `not-data`. An `erasurePolicy` that is not plain data, such as
     a `HybridPolicy`, is therefore `not-data`, as in A4. The walk's own
     bounds (`hybrid-audit.ts:427-428`) then count the whole run, since it is
     one walk. The object bound keeps its `>` rule (`:458`): a run of exactly
     `DATA_OBJECTS_MAX` (4,000,000) distinct objects passes the walk, and a
     run of one more is `audit-too-large` (`hybrid-objects 4000001 > 4000000`),
     thrown before any verification (`:427-436,448-463`). Measured
     (`data-objects-bound`, through `auditHybrid`, whose walk A7 runs once over
     the run input): 4,000,000 objects give a report with `pqVerify` 1, and
     4,000,001 throw that message with every verifier counter at 0;
   - `issuerTrust` gives `hybrid-issuer-trust`;
   - any other `profile` gives `hybrid-profile`, as does one that only
     `Object.prototype` holds;
   - `windows` not an own array gives `windows` / `not-array`. A window's
     `receipts` or `checkpoints` not an own array gives
     `windows[<i>].receipts` / `not-array` or `windows[<i>].checkpoints` /
     `not-array`;
   - an own `erasurePolicy` on the run copy gives `erasurePolicy` /
     `erasure-policy-not-input`.
4. The audience: the run copy's own `presentationAudience`, read once
   (`hybrid-audit.ts:887`). It is the `aud` of every window and the
   `presentationAudience` of every window's classic input.
5. The bounds (see "Bounds" below). A bound is thrown as `audit-too-large`.
   An extract whose `body` cannot be read is refused there by name, before
   its rows are counted (see "Bounds").
6. Without `strict`, the empty-evidence refusal over the run
   (`hybrid-audit.ts:815`).
7. The hex budget over the whole run (see "Bounds").
8. `strict` over the run, then, under `strict`, the empty-evidence refusal
   (`hybrid-audit.ts:847-858`).

This keeps A4's order (bounds, empty evidence, charge, `strict`), lifted
from one input to the run.

The empty-evidence refusal applies to the run. `hybrid-evidence-empty`
(`input`) is given when no window has a receipt or a checkpoint, and the
run has no anchor and no attached inclusion body (`hybrid-audit.ts:805-809`).
An extract or a manifest alone is no evidence, as in A4. A run with zero
windows, no anchor and no attached inclusion body is refused this way. A run
with zero windows and an anchor, or with an attached inclusion body, has
evidence: it passes this check, goes on to (b) to (e), and gives the tiling
finding "no windows were presented", as at 0.23.0. Measured
(`zero-window-evidence`): the layer over an input whose only evidence is one
attached inclusion body, under `records.witness`, gives `ok: true` and
`empty: false`; the same input with an empty inclusion list is refused as
`hybrid-evidence-empty` / `input`.

**(b) The hybrid verdicts.** One pass after (a), before any classic walk,
in this order:

1. The anchor, with id `anchor`.
2. Each window, in index order:
   - its receipts (`receipts[<j>]`), with `.counter` under `records.payee`
     and `.holder` under `records.holder`;
   - its checkpoints (`checkpoints[<j>]`);
   - its own extract (`extract`), under `records.rail`, or under
     `records.effect` with the decision profile.
3. The inclusion receipts: each witness envelope (`inclusionReceipts[<k>]`)
   and each attached wrapper body (`inclusionReceipts[<k>].checkpoint`).
4. The manifest (`manifest`).

Each object is verified once in the run. Its charge was made in (a). The
verdicts stay in the run's caches (`pqVerdicts`, `recordVerdicts`,
`hybrid-audit.ts:200-205`). The same object presented again, for example
one receipt object in two windows, gets the cached verdict without a
second verification. A window's verdict step gets only that window's own
`extract`. A neighbour member is never handed to the layer: a neighbour's
extract is the other window's `extract`, and it was already judged there.

**(c) The accepted classic sets.** From the verdicts of (b), for each
window i:

- `R_i`: the accepted classic receipts. A refused receipt is left out, and
  a refused countersignature is stripped (`hybrid-audit.ts:893-917`).
- `C_i`: the accepted classic checkpoints.
- `E_i`: the accepted classic extract. It is none when the layer refused the
  extract or the window presents none. Without the extract's pair, the
  extract is taken as presented, as in A4.

For the run:

- `A`: the accepted anchor, or none.
- `W`: the inclusion list without the entries the witness pair refused,
  with each wrapper body replaced by its accepted classic half, or
  stripped (`hybrid-audit.ts:966-1027`).
- `M`: the classic half of the accepted manifest, or none.

These sets are all the run-level checks receive. The tiling check reads
the `E_i`. The neighbours of window i are `E_(i-1)` and `E_(i+1)`. The time
anchors read the `C_i` and the present `E_i`, each with its window index.

**(d) The sequential classic walk.** For i = 0 to n-1, in order:

1. The anchor. Window 0 takes `A`. Window i > 0 takes the
   `lastAttestedCheckpoint` that the walk of window i-1 returned
   (`index.ts:4358-4361`). That checkpoint is in `C_(i-1)`, so the hybrid
   layer accepted it, and it is not verified again. When it is none, window i
   has no anchor (`windows.ts:245`). A checkpoint the layer refused is never
   in `C_(i-1)`, so it never becomes an anchor.
2. The inclusion use. `V_i` is `C_i`, plus window i's anchor, plus the
   accepted wrapper bodies of `W`. A classic attached body, one that is not a
   wrapper, is kept as presented in window i when its COSE octets equal
   those of a checkpoint in `V_i`, as the layer decides today
   (`hybrid-audit.ts:924-945,1002-1015`). Otherwise it is stripped for window
   i. The run's verdict on the inclusion object is cached once in (b). Its
   use is decided here, for each window. A body accepted in window 2 is
   therefore not refused there, and it is not used in window 0.
3. The classic input of window i, built as `runWindows` builds it
   (`windows.ts:220-241`). It holds `R_i`, `C_i`, `E_i`, `W` with the
   bodies of step 2, `M`, the neighbours from (c), the trust from the
   extract rule below, the audience, and `issuerTrust` set to the policy's
   Ed25519 keys (`hybrid-audit.ts:1053`). Then `auditDetailedWalk` runs on it.
4. Window i's report is `withHybridFindings` of that walk's report, with
   window i's findings and its submitted receipt count
   (`index.ts:2913-2927`).

`runWindows` takes this through one new optional member of `WindowsDeps`,
which only `auditWindowsHybrid` passes. It holds the `E_i` and a step that
turns window i's input into steps 2 and 3. Without that member,
`runWindows` is the 0.23.0 code path, and `auditWindows(input)` keeps its
report, its safety net included.

**(e) The run checks and the merge.** After the walk, the run-level checks
of `runWindows` (`windows.ts:267-404`) run on the accepted sets: the
settlement rows across edges, the cross-window clashes, the boundary
resolution (with the gap rule below), and the time anchors. The erasure
run-end warnings follow. Then the findings are merged by the ownership
rules below.

**`strict` over the run.** Presence is decided over the whole run:

- the extract of any window, of the kind the profile selects;
- the run's manifest;
- the witness list, when it is not a list or has an entry;
- a countersigned receipt in any window.

The first unpaired member, in the order of `strictUnpaired`
(`hybrid-audit.ts:414-425`), refuses the run as `records.<member>` /
`strict-unpaired` before any verification. Today this check is made per
layer call (`hybrid-audit.ts:847-859`). The run makes it once. Test: an
unpaired extract in the last window refuses the run, and every verifier
counter stays at 0, the first window's included.

**A refused or missing extract.** This follows from the rule that the
run-level checks run on the accepted classic objects:

- A window whose extract the layer refused keeps its index, its report and
  its finding (`extract`, `window` i). Its `E_i` is none. A window that
  presents no extract has `E_i` none and no finding of its own; the tiling
  finding names it.
- Tiling. When any `E_i` is none, tiling fails as `extract-scope-mismatch` /
  `windows`, with detail `window <i> has no accepted extract` for the lowest
  such i, and no other tiling comparison runs. `tilingOk` is then false, so
  every window gets the broken-tile trust (`windows.ts:138-145`): no stated
  run bounds, and no bounds taken from a broken sequence. When every `E_i`
  is present, `tilingDetail` runs on them as today.
- Neighbours. Window i's `previousExtract` is `E_(i-1)` and its `nextExtract`
  is `E_(i+1)`, each left out when none. Windows i-1 and i+1 are not each
  other's neighbours: indexes are never compacted.
- Boundary resolution. An edge of window i is inner only when the adjacent
  window exists and its `E` is present (`isInner`, `windows.ts:321`). An
  edge that faces a gap is outer. A row deferred there keeps its
  `boundary-deferred` warning. It is neither resolved nor hardened into
  `settlement-without-receipt`.
- Time anchors. `timeAnchorsForRun` receives the accepted sets with their
  original indexes: every `C_i` with window i, and an extract slot for each
  present `E_i` (`index.ts:5035-5037` already skips a window without an
  extract). So the time anchors of the accepted checkpoints of a gap window
  are kept. An extract anchor whose digest matches only a refused extract
  matches no slot. It stays `time-anchor-digest-mismatch` with
  `window: null` (`index.ts:4866-5008`, at `:4987-4992`).
- The run is not `ok`.
- A refused extract never reaches the safety net
  (`index.ts:6084-6087`). Test: the `missing-extract` run of the helper
  under `records.rail`, with the gap in the middle and at the end, gives
  3 window reports, `legacy-object` with `window` 2 (or 1), the tiling
  finding, `ok: false`, and no `presented-object-malformed` / `input`.

**Who owns a finding.**

- Run findings. They carry no `window` and appear once per run, in front of
  the run's `findings`, in this order:
  - the anchor (`anchor`);
  - each witness refusal (`inclusionReceipts[<k>]`);
  - each refused wrapper body (`inclusionReceipts[<k>].checkpoint`);
  - each classic body that matches no checkpoint the run accepted
    (`inclusionReceipts[<k>].checkpoint`, `legacy-object` or
    `classic-hex-too-long`);
  - the manifest (`manifest`).
- Window findings carry `window: i`:
  - a receipt (`receipts[<j>]`, `.counter`, `.holder`);
  - a checkpoint (`checkpoints[<j>]`);
  - the window's own extract (`extract`).

  Each one is in window i's report, in front of its findings in the A4
  form. It also appears once in the run's `findings` with `window: i`, after
  the run findings and before the run-level findings of `runWindows`.
  `Finding` has no `window` field; the run report's field
  (`windows.ts:88-97`) carries it.
- A window's use of an inclusion body is decided per window, in step (d)2.
  A classic body that matches a checkpoint the run accepted in another
  window is stripped in window i without a finding: it is used where it
  belongs. A body that matches no accepted checkpoint is a fact about the
  run member, so it is the single run finding above, not one finding per
  window.
- An extract handed to a neighbour does not repeat its refusal. The
  refusal is the finding of the window that presents the extract. The
  neighbours only see that `E_i` is none.
- `ok`, `guarantee`, `summary` and `submitted`, as A4 sets them
  (`index.ts:2913-2927`):
  - Each window report with a window finding has `ok: false` and
    `guarantee: "conditional"`, a summary over its merged findings in the
    words of the run's profile, and `counts.receipts.submitted` equal to
    the receipts window i presented, refused ones included.
  - The run has `ok: false` when any run or window finding exists or a
    window is not `ok`.
  - The run's `guarantee` is `"conditional"` when any `pq-*` finding exists
    in the run. Otherwise it is `reportGuarantee` as today. That function
    does not make a `pq-*` finding conditional by itself
    (`index.ts:5050-5064`).
  - Each finding is counted once, in the report and in `formatWindows`
    alike: a window finding is counted from its window report, never again
    from its copy in the run's `findings`.

**Counting each finding once.** At `ff27b42` three places add the length of
the run's `findings` to the lengths of the window reports' `findings`:
`runWindows` for the run's `guarantee` and `summary` (`windows.ts:404-409`),
`appendErasureRun` for the same two after the erasure review
(`index.ts:5950-5964`), and `formatWindows` for its `result` line
(`index.ts:5848-5865`, the sum at `:5850`). Measured
(`format-windows-count`): a report whose one window finding is also copied
into the run's `findings` with `window: 0` prints `fail findings=2` on its
`result` line; the same report without the copy prints `fail findings=1`. A7a
counts each finding once this way:

- `auditWindowsHybrid` makes each copy itself, as a frozen object of own
  data properties with `window: i`, and records it in one module-level
  `WeakMap` from the copy to the window finding it copies. Nothing else
  writes that map.
- One count replaces the three sums: the run's `findings` and every window
  report's `findings`, less each run finding that the map holds and whose
  window finding is, by object identity, in
  `report.windows[<window>].findings`. It matches by identity, never by
  code, `id` or `detail`. `guarantee`, `summary` and the `result` line read
  this count.
- A classic report holds no copy, so the count equals today's sum:
  `auditWindows(input)` keeps its `guarantee` and `summary`, and
  `formatWindows` prints today's lines for it. A7d compares both.
- A report rebuilt from JSON has new objects that the map does not hold, so
  `formatWindows` counts its copies again. The count is right for the report
  object `auditWindowsHybrid` returns.

**The erasure run context.** There is one `ErasureRun` per run, built after
(c) and before (d), when `!erasureListAbsent(presentedRecords)`
(`erasure-review.ts:272-274`). `presentedRecords` is `presentErasureRecords`
(`:281-298`) of the run copy's own `erasureRecords`, read once: the value and
the test `auditWindows` uses (`index.ts:6034-6038`). A7a gave
`windows-erasure-deferred` for this same value. That deferral is no longer
given: the value opens this run context. The base
contract is wider than a list that is not empty:

- `erasureRecords` is "one erasure record, or a list of them", and an empty
  list is the same as leaving the field off (`index.ts:2621-2628`).
- `erasureListAbsent` holds only for `undefined` and an empty array; `null`
  is a presented value (`erasure-review.ts:272-274`).
- `presentErasureRecords` returns a value that is not an array as it was
  taken (`:281-298`), and the review reads such a value as one record
  (`recordsOf`, `:431-440`).
- Without a run context, every walk reviews the records on its own
  (`:640-656`), so a value left out of the run context would be reviewed
  once per window.

So a single record, `null`, and a list with an element each open the run;
a field left off and `[]` do not. Measured (`erasure-presence`,
`auditWindows` with zero windows and a `HybridPolicy` as `erasurePolicy`):
the field left off and `[]` give only the tiling finding; `null`, `{}` and
`[{}]` each give the tiling finding and `erasure-record-invalid` /
`erasureRecords` with no `window`.

The run context holds:

- `usable`, from one `reviewPresentedErasure` of the records. Its pins are
  the policy's Ed25519 issuer keys, and its pair is the policy, the second
  argument, which A4 attaches for the review (`hybrid-audit.ts:827-838`).
- `boundMs` and `clockMs`, from the run copy's `trustedNowMs`, read once.
- `blockTimesMs`: the verified block times of the time anchors over the
  accepted sets of (c).
- `scope`, empty when the run starts, which every walk fills.
- `deferUnmatched: true`.

It is bound to every window's classic input (`bindErasureRun`), so no walk
reviews the records again or warns on its own (`erasure-review.ts:640-656`,
`:672`). After the walk, `unmatchedErasureWarnings(run.usable, run.scope)`
gives the run-end warnings, once. `appendErasureRun` adds them, with the
review's findings (`index.ts:5948`), as `auditWindows` does
(`index.ts:6048-6083`). The records are a run member and are charged once,
as `erasureChargeItems` charges them (`hybrid-audit.ts:533-538`).

**Bounds.**

- `AUDIT_MAX_WINDOWS = 256` is exported beside the other `AUDIT_MAX_*`
  constants (`index.ts:2659-2665`). It bounds `auditWindowsHybrid` only.
  `auditWindows` keeps its 0.23.0 behaviour, with no window bound. The
  constant is listed in `docs/LIMITS.md` and checked by
  `tests/limits-doc.test.ts`.
- Every count is checked before the first verification, in this order:
  1. the window count (`windows 257 > 256`);
  2. each window, in index order, through the checks of `assertAuditBounds`
     (`index.ts:2756-2795`): receipts, checkpoints, its extract's rows. The
     rows are counted only from an extract whose `body` can be read (see
     "An extract whose body cannot be read" below);
  3. the run members, once: inclusion receipts (`AUDIT_MAX_INCLUSIONS`),
     the time anchors (`index.ts:2797`), the extract anchors
     (`index.ts:2812`), and the erasure records (`ERASURE_RECORD_MAX`,
     `erasure-review.ts:17`).
- An extract whose body cannot be read. `assertAuditBounds` counts an
  extract's rows with `extractRows` (`index.ts:2769-2770`), which reads
  `x.body.settlements` or `x.body.effects` directly (`index.ts:755-759`), and
  that happens before the hybrid extract verdict (`hybrid-audit.ts:1029-1030`).
  The run therefore checks first, with no truthiness test (the test at
  `index.ts:2769` is A4's, and A4 keeps it). Window i's own `extract` member
  that is absent, or whose value is `undefined`, is a missing extract. Any
  other value is presented: when it is not an object, or its own `body` is
  not an object (absent, `null` or a primitive), the run is refused at that
  point of the bound order: `presented-object-malformed`, `id`
  `windows[<i>].extract`, detail `extract-body-not-object`, as a run report
  of (a) (`ok: false`, `windows: []`, no `window`, no deferral). So `null`,
  `false`, `0` and `""` are refused this way. This holds under every
  combination of the extract's pair and `strict`: the body check is a count
  check, and the order is the counts and this check, then empty evidence and
  the hex budget, then `strict`, then (b). Nothing is verified, and the
  safety net (`index.ts:6084-6087`) is not reached. `auditHybrid` keeps its
  A4 results for these values, which stay as its regression tests: with the
  rail pair the layer gives `pq-suite-mismatch` / `extract` / `wrapper-type`,
  and under `strict` without the pair `records.rail` / `strict-unpaired`
  comes first. A `body` that is an
  object is counted as today, rows absent counting 0 (`?? []`), and its
  extract goes on to the verdict of (b). So every `E_i` that reaches tiling
  (`windows.ts:99-121`) and the trust (`:124-148`) has an object `body`.
  Measured (`extract-precheck`, a classic rail extract under `records.rail`,
  with a hybrid checkpoint as evidence): without `body`, the layer with no
  bounds gives `pq-signature-missing` / `extract` / `legacy-object`, while
  `auditHybrid` with its real bounds gives the safety net
  `presented-object-malformed` / `input` with every verifier counter at 0;
  `body: null` and the extract `5` give the same safety net; `body: {}` passes
  the count check and gives `legacy-object` / `extract`.
- The hex budget (`HYBRID_AUDIT_HEX_BUDGET`, 67,108,864 characters) is
  charged over the whole run, also before the first verification:
  - each run member once: the anchor, each inclusion receipt with its
    attached body, the manifest, and each erasure record;
  - each window's receipts, checkpoints, and its own extract's `pqCoseHex`,
    once, with that window.
  - A neighbour's extract is the other window's extract, and it is not
    charged again.
  - An object the caller presents twice, such as one receipt object in two
    windows, is charged twice, as A4 charges a receipt listed twice.
- Tests:
  - 256 windows pass, and 257 give `audit-too-large`;
  - the last window over a per-window bound leaves every verifier counter
    at 0;
  - a run exactly at the budget passes, and one character more is
    `audit-too-large`. The run at the budget holds neighbour extracts, so it
    would fail if they were charged again.

**The holder cache.** The verdict of
`verifyHybridHolderPresentation(evidence, policy, aud)` depends on three
inputs: the presentation, the issuer pair (the policy), and the audience.
That is why A4 does not keep it (`hybrid-audit.ts:892-899`).

- A run reads the policy and the audience once, so within a run only the
  presentation varies. The run keeps one holder verdict per presentation
  object.
- "Verified once" counts calls of `verifyHybridHolderPresentation`: one per
  presentation object per run. The issuer-envelope check that it makes
  inside (`blinded.ts:855-864,1022`) belongs to that one call and is not
  counted again. The issuer PQ half that the layer checks first (`take`,
  `hybrid-audit.ts:893`) is one entry of `pqVerdicts`, as for any receipt.
- The cache belongs to the run and holds the run's one audience, so a
  verdict never crosses audiences or runs. `auditHybrid` still keeps no
  holder verdict.
- One presentation object in two windows gets one holder verification. It
  is charged in each window, and when the holder refuses it, the refusal is
  a finding in each window, because each window presents it.
- Tests count the calls with a load hook on the built `@cedulon/receipts`,
  not by the size of a cache.

**The decision profile over windows.** The decision profile joins through
`auditWindowsHybrid` as it joins through `auditHybrid`. The hybrid
`audit(input, policy)` still refuses it. The classic `audit(input)` and
`auditWindows(input)` take it over classic records, as at 0.23.0. A5's
pieces carry over to the run (`hybrid-audit.ts:92-97,105-117,744-757,865-869`):

- The run input's own `profile` is read once (`setsDecisionProfile`,
  `hybrid-audit.ts:491-495`).
- Every window reads its receipts as decision records
  (`CTY_DECISION_RECORD`) under the receipt pairs of `policy`, and its
  extract as an effect extract under `records.effect`. `strict` asks for
  `records.effect`.
- A classic decision record is `legacy-object` with its window. A spread
  copy of `DECISION_PROFILE` is `not-data`, and a plain copy is
  `hybrid-profile`. Both refuse the run.
- The window reports and the run summary use the decision words.
  `DECISION_PROFILE` is chosen as `runHybridAudit` chooses it
  (`index.ts:2960-2961`) and handed to `runWindows` as `input.profile`,
  which reads it at `windows.ts:353,405`.

**The implementation parts.** The parts ran as A7a, A7b, then A7c and A7d
side by side: A7b started on A7a's branch, A7c on A7b's, and A7d on A7a's.
A7d was merged onto a branch based on A7b's, A7c was then merged onto that branch, and
A7d's comparison ran again there. In each part, every new test was red on that part's base before the
change and green after it, or is named as a control that was already green,
and each listed mutation turns a test red.

**Deferred features.** A feature left to a later part is refused with
`presented-object-malformed` and a fixed detail. One rule fixes what such a
report holds: every deferral is decided after (b), and its finding is added
to the findings that A4's steps give.

- (a) comes first and returns early, as today. A run that (a) refuses gives
  that one refusal and no deferral (`hybrid-audit.ts:324`, `:744-757`), and a
  bound stays thrown. No deferral is decided in (a).
- When (a) passes, (b) runs in full, under the profile the run selects
  (`hybrid-audit.ts:865-869`). Each deferral is then decided on the verdicts
  of (b). Every deferral that applies adds one finding, in the order of the
  table below. (c) to (e) do not run.
- The run finding for a classic inclusion body that matches no accepted
  checkpoint is decided on the verdicts of (b) too: the checkpoints a run
  accepts are `A`, every `C_i`, and the accepted wrapper bodies of `W`, and
  every carried anchor is in a `C_i`. It is one of the findings of (b) here.
- The report has `ok: false`, `windows: []`, `warnings: []` and
  `resolved: 0`. Its `findings` are those of (b) in the order of "Who owns a
  finding" (the run findings, then each window finding with `window: i`),
  then the deferral findings, with no `window`. No window report exists, so
  each finding is in the report once. `guarantee` is `"conditional"` when any
  finding is `pq-*`, and otherwise `reportGuarantee([], findings)`: the rule
  of `refusedReport` (`index.ts:2889-2896`), over the list. The summary counts
  each finding once.
- A deferral never replaces an A4 finding (`:898-905`, `:1029-1047`), and no
  A4 finding is left out because a deferral applies.

| Detail | `id` | Applies when, after (b) | Given in | Removed in |
|---|---|---|---|---|
| `windows-decision-deferred` | `profile` | the own `profile` is `DECISION_PROFILE` | A7a, A7b | A7c |
| `windows-erasure-deferred` | `erasureRecords` | `!erasureListAbsent(presentedRecords)`, the test of "The erasure run context" | A7a | A7b |
| `windows-extract-deferred` | `windows[<i>].extract` | some `E_i` is none: the layer refused window i's extract, or window i presents none; for the lowest such i | A7a | A7b |
| `windows-holder-deferred` | `windows[<i>].receipts[<j>].holder` | under `records.holder` or `strict`, a holder presentation whose issuer pair (b) accepted, whatever the holder's own verdict; for the first, by window, then by receipt index | A7a, A7b | A7c |

No row of that table still applies. The expected report for each pair of an
A4 finding and a column follows. `F` is the A4 finding. `walk` means the
run goes on: window reports exist, `F` is kept, each window finding is
copied onto the run with its `window`, and no detail ends in `-deferred`.
An erasure column that walks also has one `erasure-record-invalid` /
`erasureRecords` with no `window`. An extract column that walks, and the
extract row in any column that walks, also has one `extract-scope-mismatch`
/ `windows` whose detail is `window 0 has no accepted extract`. A refusal
of (a) stays `[F]` with `windows: []`. A bound stays thrown.

A decision walk uses the decision words. A window whose accepted checkpoint
covers no decision record adds `checkpoint-total-mismatch`, and that
detail names decision records. A holder walk verifies each presentation
object once. A refusal stays on `receipts[<j>].holder` in each window that
presents it. A presentation the holder accepts is reconciled, so the window
can add `window-coverage` or `receipt-without-settlement`. The exact rows
are the ones the public tests assert.

| A4 finding | decision profile | erasure records | missing extract | holder |
|---|---|---|---|---|
| A refusal of (a): `hybrid-policy-invalid`, `record-pairs-not-input`, `not-data`, `hybrid-issuer-trust`, `hybrid-profile`, `not-array`, `erasure-policy-not-input`, `extract-body-not-object`, `hybrid-evidence-empty`, `strict-unpaired` | `[F]` | `[F]` | `[F]` | `[F]` |
| A bound, `audit-too-large` | thrown | thrown | thrown | thrown |
| `anchor` | walk | walk | walk | walk |
| `receipts[<j>]` or `receipts[<j>].counter`, window i | walk; a spend receipt under the decision profile is `receipts[<j>]` / `content-type`, and a classic countersignature on it is still `receipts[<j>].counter` / `legacy-object` | walk | walk | walk; a presentation its issuer pair refused is not verified, and when no other presentation in the run has an accepted issuer the holder verifier is not called |
| `receipts[<j>].holder`, window i (the issuer pair accepted, then the holder was refused) | not reached: the issuer pair refuses a spend holder presentation as `pq-suite-mismatch` / `receipts[0]` / `protected-label` with `window` 0, the holder verifier is not called, and the run then walks | walk | walk | walk |
| `checkpoints[<j>]`, window i | walk | walk | walk | walk |
| `extract`, window i | walk | walk | walk | walk |
| `inclusionReceipts[<k>]` or `inclusionReceipts[<k>].checkpoint` | walk | walk | walk | walk |
| `manifest` | walk | walk | walk | walk |

These finding orders are binding. Each is the hybrid finding, then the walk:

| Case | Findings |
|---|---|
| missing holder PQ half | the `.holder` finding (`pq-absent`), then the walk |
| wrong audience, with erasure records | the `.holder` finding (`kbt-aud`), then one `erasure-record-invalid` / `erasureRecords` |
| missing holder PQ half, with a refused extract | the `.holder` finding, then the `extract` finding, then `extract-scope-mismatch` / `windows` |
| the issuer pair refused, and no other presentation in the run has an accepted issuer | the issuer finding, no `.holder` finding, zero holder calls, then the walk |
| an accepted presentation beside one its issuer pair refused | the issuer finding, the accepted presentation verified once, no `.holder` finding, then the walk |

The table has 9 rows and 4 columns, 36 cells. Each is measured by a test
(`tests/hybrid-windows-precheck.test.ts` and
`tests/hybrid-windows-walk.test.ts`); the cell that cannot be reached is
tested as measured, never as an assumed acceptance.

The decision profile and a holder presentation cannot be one holder's
evidence: the issuer pair refuses the spend presentation first. One run
presents the decision profile with erasure records and a missing extract:
the findings of (b), then `extract-scope-mismatch` and
`erasure-record-invalid`, and the window adds `checkpoint-total-mismatch`.
Another presents a holder presentation with erasure records and a missing
extract: the findings of (b), then those two run findings, and the window
adds the classic findings of the accepted presentation. Both runs walk.

- **A7a: the run without gaps.**
  - Scope: the types and exports (`auditWindowsHybrid` returning
    `WindowsReport`, `HybridWindowInput`, `HybridWindowsInput`,
    `HybridSpendReceipt`, `HybridSpendCheckpoint`, `AUDIT_MAX_WINDOWS`);
    the split of `prepareHybridLayer`; phases (a) to (e) for runs whose
    every window has an accepted extract; receipts, payee countersignatures,
    checkpoints, the anchor and the carried checkpoint, witness envelopes,
    both inclusion decisions, and the manifest as one run finding; the
    ownership rules and the count of each finding once; the extract body
    check; the deferral rule. It also changes, together, the two statements
    of this note that the decision profile joins through `auditHybrid` only:
    "The decision profile joins through `auditHybrid` only" in "Hybrid
    audit with record pairs, strict, and the decision profile" (line 924 at
    `68f90b5`), and the "Decision record" row of "When hybrid signing and
    encryption are required" (line 1675 at `68f90b5`). Each then names
    `auditWindowsHybrid` as well. The windows run accepted the profile in
    A7c.
  - Tests:
    - the type test of the A7 row, `issuerTrust` TS2353, and the classic
      `WindowsInput` TS2322 and TS2739;
    - 256 and 257 windows;
    - `DATA_OBJECTS_MAX`: a run of exactly 4,000,000 distinct objects, spread
      over its windows, passes the walk bound; the same run with one object
      more is `audit-too-large` (`hybrid-objects 4000001 > 4000000`), with
      every verifier counter at 0;
    - the last window over a per-window bound, with counters at 0;
    - an extract whose `body` cannot be read (`body` absent, `body: null`,
      and the extract `5`) in the last window, through `auditWindowsHybrid`
      and its real count checks, not `noBounds`: `presented-object-malformed`
      / `windows[2].extract` / `extract-body-not-object`, every verifier
      counter at 0, and no `input` finding, with and without `records.rail`;
      beside it, `body: {}` passes the count check and gives `legacy-object`
      / `extract` with `window: 2` under `records.rail`;
    - the budget at the limit with neighbour extracts, and one character
      more;
    - `strict` unpaired in the last window, with counters at 0;
    - empty evidence over the run: evidence only in window 2 passes, and a
      run with none is refused once; a run of zero windows whose only
      evidence is an attached inclusion body gives the tiling finding, not
      `hybrid-evidence-empty`;
    - `erasurePolicy`, and a `HybridPolicy` there giving `not-data`;
    - the verification counts: the anchor 1, each receipt and checkpoint 1,
      each extract 1 though it is also a neighbour, each witness envelope 1,
      and the manifest 1;
    - the stripped checkpoint of window 0: `pq-signature-missing` in window
      0, and window 1 anchored on the last checkpoint window 0 accepted;
    - a classic manifest: one `legacy-object` with `id` `manifest` and no
      `window`; a hybrid manifest accepted;
    - an inclusion body used in window 2 and not in window 0; a body with
      no accepted checkpoint, reported once;
    - `ok`, `guarantee`, `summary` and `submitted` after a refusal;
    - one window finding counted once: the run's summary counts 1, and
      `formatWindows` prints `fail findings=1`; `formatWindows` of
      `auditWindows(input)` unchanged on the helper's inputs;
    - `windows-erasure-deferred` for a single record, `null` and `[{}]`, and
      no deferral for `[]` or the field left off;
    - every cell of the deferral table, and the run with several deferrals;
    - `auditWindows(input)` unchanged on the helper's inputs.
  - Mutations:
    - keeping the inherited `manifest?: SignedManifest`;
    - anchoring window i on a checkpoint the layer refused in window i-1;
    - verifying a run member once per window;
    - charging the hex budget per window, including a neighbour's extract;
    - applying `hybrid-evidence-empty` per window;
    - checking `strict` per window;
    - checking a window's bounds just before its own verification;
    - deciding the inclusion use on the run's set instead of `V_i`;
    - dropping the run copy with `window`;
    - leaving the run's guarantee to `reportGuarantee`;
    - counting a copy that the map holds again, as the sum of the two list
      lengths in `formatWindows` does today;
    - walking each window's data on its own, so the object count restarts
      per window;
    - counting an extract's rows before the body check;
    - deciding `windows-decision-deferred` or `windows-erasure-deferred`
      after (a), before (b).
- **A7b: gaps, time anchors and the erasure run.**
  - Scope: the rule for a refused or missing extract, and the erasure run
    context. It removes `windows-extract-deferred` and
    `windows-erasure-deferred`.
  - Tests:
    - the helper's `missing-extract` run, with the gap in the middle and at
      the end;
    - `boundary-deferred` at an edge that faces a gap;
    - the broken-tile trust;
    - the time anchor of an accepted checkpoint in a gap window;
    - an extract anchor on a refused extract, giving
      `time-anchor-digest-mismatch` with `window: null`;
    - one review of the erasure records, counted; the unmatched warnings
      once, at the end of the run; `scope` across windows;
    - a single erasure record gives the report of the one-element list that
      holds it: the same findings, warnings, `scope` and run-end warnings,
      from one review, counted;
    - `null` opens the run context and gives one `erasure-record-invalid` /
      `erasureRecords` with no `window`, as `{}` and `[{}]` do;
    - `[]` has no effect: the report equals the one without the field, and
      no review runs (counted 0).
  - Mutations:
    - compacting neighbours across a gap;
    - treating a gap edge as inner;
    - tiling that passes with a gap;
    - handing a refused extract to the time anchors;
    - an `ErasureRun` per window;
    - `deferUnmatched: false`;
    - opening the run context only for an array that is not empty.
- **A7c: the holder and the decision profile.**
  - Scope: the holder verdict per run, and the decision profile over
    windows. It removes `windows-holder-deferred` and
    `windows-decision-deferred`. It updates `packages/audit/README.md` and
    `docs/UPGRADING.md`, and each statement of report equality there states
    its conditions.
  - Tests:
    - the holder tests of the A7 row: accepted; `pq-absent`; and `kbt-aud`
      when the audience is absent or different, each with `id`
      `receipts[<j>].holder` and `window` 1, on a completed window report;
    - every former decision and holder cell, as the completed public report;
    - the holder calls, counted by a load hook;
    - decision records in two windows, `records.effect` and `strict`, a
      classic decision record, profile copies, and the decision words.
  - Mutations:
    - an `aud` other than `input.presentationAudience`;
    - a holder verdict kept across runs;
    - a holder verified per window;
    - `records.rail` in place of `records.effect`;
    - the spend words in a decision summary.
- **A7d: `auditWindows(input)` against 0.23.0.**
  - Scope: this part was written beside A7b, which changes `runWindows`,
    and merged onto a branch based on A7b's before A7c was; its check runs again on
    the branch that holds A7c. It covers the 101 direct
    `auditWindows` calls in 18 test files, not only
    `consecutive-windows.test.ts`.
  - Inputs: each call site's input is rebuilt for each version by the same
    builder code. An input with getters, prototypes or class instances (for
    example a `HybridPolicy` as `erasurePolicy`) is built once per version,
    never copied with `structuredClone`, which loses getters and prototypes.
  - Compared: `ok`, `guarantee`, the finding and warning codes, ids and
    windows, `resolved`, and every window report.
  - It also runs `tests/helpers/audit-compat-v0230.ts`: 204 compared, and 0
    differences besides the 2 known A8 differences.
  - Mutation: the comparator catches a real report difference. With
    `runWindows` changed to give window i > 0 no carried anchor
    (`windows.ts:244-247`), at least one of the 101 calls differs, and the
    comparator names the call and exits non-zero. Restored, it finds 0
    differences.

### `issuerId` with a lone UTF-16 surrogate

Decided: pq-hybrid-02 refuses a lone UTF-16 surrogate in `issuerId`.

Today, pq-hybrid-01 counts `issuerId` in UTF-16 code units and refuses
only units below U+0020 and U+007F
(`spec/draft-dogru-cedulon-pq-hybrid-01.md:569-570`). The reference does
the same (`packages/cose/src/pq-policy.ts:155-166`). Measured at 0.23.0,
`createHybridPolicy` returns:

- `ok` for `"\ud800"` and `"a\udc00b"`;
- `hybrid-policy-invalid` with detail `issuer-id` for `"\u0001"` and
  `"\u007f"`.

0.24.0 names a lone surrogate `hybrid-policy-invalid` with detail
`issuer-id`, the code and detail the other `issuerId` refusals give.
This is the one 0.24.0 change to a 0.23.0 result (rule 1). It is
therefore also the one exception to A4's promise that
`audit(input, policy)` keeps its 0.23.0 result for every input.
`audit(input)` and `auditWindows(input)` take no policy and are
unaffected. The calls it changes, each only for a configuration whose
`issuerId` holds a lone surrogate:

- `createHybridPolicy(config)`: `ok` at 0.23.0, `hybrid-policy-invalid`
  / `issuer-id` from 0.24.0.
- `audit(input, policy)`: it passes `policy` to `createHybridPolicy`
  before any evidence is read (`packages/audit/src/index.ts:2918-2926`).
  At 0.23.0 the audit runs. From 0.24.0 it is refused with the finding
  `presented-object-malformed`, `id` `policy`, detail
  `hybrid-policy-invalid`, as any other invalid policy is (`:2926`).
- Every verifier that takes a `HybridPolicy` the caller built: the
  caller's own `createHybridPolicy` call now refuses, so the verifier is
  never reached. The verifier itself is unchanged.

The internal `createHybridPolicy` calls of 0.23.0 pass fixed
`issuerId` text (`packages/checkpoint/src/checkpoint.ts:961`,
`packages/receipts/src/index.ts:758`, `packages/receipts/src/dispute.ts:1051`,
`packages/receipts/src/erasure.ts:537`,
`packages/disclosure-hpke/src/hybrid.ts:72`, `:101`) and are not
affected. The new `auditHybrid` and `auditWindowsHybrid` refuse such a
`policy` from their first release. A8's compatibility test asserts that
`audit(input, policy)` keeps its 0.23.0 report for every policy without
a lone surrogate, and gives the refusal above for one with it.
`docs/UPGRADING.md` lists the change for 0.24.0, with these calls.

Every reader then refuses the configuration with that code. The four
`cedulon-verifiers` readers differ today
(`vectors/generate-erasure.mjs:320-327` at `70e3640`):

- Python and Java keep the unit and accept. They add the check.
- Go's `encoding/json` turns it into U+FFFD, and the verifier accepts
  the substitute. The Go verifier reads policy text the way
  `tools/pq-interop/runner/jsjson.go:270-272` does and refuses. It MUST NOT
  substitute U+FFFD.
- Rust's `serde_json` refuses the file before the verifier runs. It
  reports `hybrid-policy-invalid`.

The shared files gain a lone-surrogate `issuerId` case once
pq-hybrid-02 states the rule.

Already settled by the drafts and the code, and unchanged:

- A signed CBOR text string cannot carry a lone surrogate. RFC 8949
  text is UTF-8, and the reference refuses to encode one
  (`packages/cose/src/cbor.ts:80-85`). Its decoder is fatal on
  ill-formed UTF-8 (`cbor.ts:51-59`). The Go tool refuses it as
  `cbor-invalid-text` (`tools/pq-interop/runner/cbor.go:229-230`). Every
  verifier MUST refuse such a payload. It MUST NOT replace the octets.
- `disputeId` must be well-formed (`packages/receipts/src/dispute.ts:282-286`,
  `:380-386`). Otherwise it is `dispute-shape`.
- A presented JSON claim with a lone surrogate fails the canonical
  comparison as `lone-surrogate`
  (`spec/draft-dogru-cedulon-core-08.md:1794-1804`). The Go tool keeps
  the unit, as `JSON.parse` does, and refuses it there
  (`tools/pq-interop/runner/jsjson.go:13-16`, `:564-566`).

### Where the records are specified

Decided:

- The records that no posted draft carries go into the next revision of
  the core draft, draft-dogru-cedulon-core-09. These are the erasure
  record, the dispute opening, the disclosure record, the retention
  statement, and the sealed disclosure with its KEM statements
  (`spec/notes/erasure-record.md:3`, `disclosure-record.md:3`,
  `disclosure-encryption.md:3`). core-09 is in `spec/` and is not
  posted: it is absent from `spec/submitted-drafts.sha256`, which lists
  core-08 (`:46-47`).
- The hybrid signature of every record of part A, the hybrid holder
  key, and the `issuerId` rule go into draft-dogru-cedulon-pq-hybrid-02.

### When hybrid signing and encryption are required

| Record type | Hybrid signing required | Encryption |
| --- | --- | --- |
| Receipt, blinded receipt, checkpoint | when the audit has a hybrid policy (`audit`, `auditHybrid`, `auditWindowsHybrid`) | none |
| Erasure record, disclosure record, KEM statements, sealed disclosure | always: they are hybrid only | the sealed disclosure is the encryption |
| Dispute opening, retention statement | when the caller uses `verifyDisputeHybrid` | none: they hold thumbprints, check names and hashes, not claim values |
| Rail extract, effect extract, manifest, witness envelope, countersignature | when the matching `records` member is given, or `strict` is set | none: they go to the auditor, who is entitled to them |
| Key Binding Token | when `records.holder` or `strict` is set, or the caller uses `verifyHybridHolderPresentation` | none |
| Decision record | when `auditHybrid` or `auditWindowsHybrid` runs with `DECISION_PROFILE` | none |

Disclosed claim values are encrypted when the verifier requires it,
by checking with `verifyDisputeSealed` or `verifyDisputeSealedHybrid`.
`verifyDispute` does not open sealed objects
(`spec/notes/disclosure-encryption.md:35-37`). A producer that signs
receipts hybrid SHOULD sign every record type in the table hybrid
from 0.24.0. An auditor that claims "every record hybrid" MUST run with
`strict`.

## B. Decisions

### Independent verifiers, measured

| Verifier | Where named | Run by CI | Verifies at `53ccc08` |
| --- | --- | --- | --- |
| `tools/pq-interop`, Go 1.27, standard library only | `tools/pq-interop/README.md:3-4` | yes: the `pq` job, `.github/workflows/posix-full.yml:52-84`, builds `tools/pq-interop-slh` and runs `npm run test:pq` (`package.json:39`) with `CEDULON_REQUIRE_PQ=1` and `CEDULON_REQUIRE_SLH=1` (`.github/workflows/posix-full.yml:77-84`). `tests/pq-json-differential.test.ts:553` builds the tool and compares verdicts (`:892`, `:899`). The other workflows install the same Go (`macos-full.yml:41-45`, `windows-full.yml:39-43`, `release.yml:96-100`). | hybrid receipts and checkpoints only (`main.go:196`, content types at `cose.go:21-22`, role at `cose.go:322-325`, claims at `presented.go:16-42` [now `tools/pq-interop/runner/`]) |
| `scitt-cose`, Python, a third-party runner at commit `233ad45` | `interop/scitt/README.md:146-149` | no. CI runs `npm run test:interop-scitt` (`posix-full.yml:50`), which is TypeScript only (`interop/scitt/README.md:143-144`). | the six cases of `interop/scitt/v1`, without `cedulon_inner_checkpoint` (`interop/scitt/README.md:153-158`) |
| An outside reviewer's Python environment (Python 3.14.4, cbor2 6.1.4, cryptography 50.0.1) | `docs/INTEROP_RUN.md:150-176`, `docs/EXTERNAL_REVIEW.md:185-190`, `docs/STATUS.md:1235-1237` | no: a recorded run | the Appendix A Ed25519 receipt vectors of draft-dogru-cedulon-04 and -05 |
| `cedulon-verifiers`: Python, Go, Rust, Java | nowhere in this repository: no file at `53ccc08` names `cedulon-verifiers` or `cedulon-verify`. R1 links it from `README.md` and `docs/STATUS.md`. | yes: its CI runs the four suites, as the review of the first revision found at `5620b8d` | 155 receipts, 133 checkpoints, 211 hybrid receipts, 102 CBOR decoder cases (`README.md:31`). The draft branch adds 75 erasure cases (`README.md:9`, `:33`). |

The published `cedulon-verify` packages are at PyPI 0.1.3, crates.io
0.1.2, Maven Central 0.1.1, and Go module v0.1.4 (measured by the
maintainer on 14 December 2026).

No erasure record, disclosure record, dispute opening, or sealed
disclosure is in `conformance/` or `interop/` at `53ccc08`. A
case-insensitive search of both trees for those record names finds
none.

What each verifier needs:

- `tools/pq-interop`: every record of part A, the erasure record, the
  disclosure record, the dispute chain, and the sealed disclosure. The
  vectors and changes follow.
- `scitt-cose`: nothing. None of these records is a SCITT statement or
  a SCITT receipt. The SCITT envelope stays classic.
- The recorded Python run: nothing. It is a record of a past run.
- `cedulon-verifiers`: the same records as `tools/pq-interop`, from the
  published reference packages. The vectors follow.

### HPKE MLKEM1024-P384 in the four languages

The sealed disclosure uses HPKE base mode with KEM 0x0051
(MLKEM1024-P384), KDF 0x0002 (HKDF-SHA384), and AEAD 0x0002
(AES-256-GCM) (`tests/disclosure-hpke-vectors.test.ts:92`). The AEAD
additional data is the COSE Enc_structure
(`packages/disclosure-hpke/src/encrypt0.ts:102`). The reference uses
the npm package `hpke` 1.1.10 (`packages/disclosure-hpke/package.json:48`,
`suite.ts:8`). Its A.6 test passes: `tests/disclosure-hpke-vectors.test.ts`,
13 tests, 13 pass (measured).

A language has the suite when a maintained library offers, through its
public API, the KEM, the KDF, the AEAD, and an open call that takes
`aad`. Measured from each library's documentation on 14 December 2026:

| Language | Library and version | KEM / KDF / AEAD | Open with `aad` | Available |
| --- | --- | --- | --- | --- |
| Go | standard library `crypto/hpke`, Go 1.27.5 (the newest release on go.dev/dl). Documentation: https://pkg.go.dev/crypto/hpke | `MLKEM1024P384()`, `HKDFSHA384()`, `AES256GCM()` | `NewRecipient(enc, k, kdf, aead, info)`, then `(*Recipient).Open(aad, ciphertext)`. The single-shot `Open` has no `aad`. | yes |
| Rust | crate `hpke` 0.15.3 (crates.io, updated 13 December 2026). Documentation: https://docs.rs/hpke/0.15.3/hpke/ | `kem::MlKem1024P384` (features `mlkem` and `nistp`), `kdf::HkdfSha384` (feature `hkdfsha2`), `aead::AesGcm256` | `single_shot_open(mode, sk, enc, info, ciphertext, aad)`; `setup_receiver` and `AeadCtxR::open` | yes |
| Java | Bouncy Castle `bcprov-jdk18on` 1.87 (the latest on Maven Central). Documentation: https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/hpke/HPKE.html | `HPKE.kem_MLKEM1024_P384` (0x0051), `kdf_HKDF_SHA384`, `aead_AES_GCM256` | `open(enc, skR, info, aad, ct, psk, pskId, pkS)`; `setupBaseR` for a context | yes. See the note below. |
| Java | the JDK, 26 and 27: `javax.crypto.spec.HPKEParameterSpec` | DHKEM only: `KEM_DHKEM_P_256_HKDF_SHA256` to `KEM_DHKEM_X448_HKDF_SHA512`. No ML-KEM KEM. | — | no; Bouncy Castle is the library |
| Python | `cryptography` 51.0.1 (PyPI, 4 December 2026), the library the review of the first revision ran. Documentation: https://cryptography.io/en/stable/hazmat/primitives/hpke/ | `KEM.MLKEM1024_P384`, `KDF.HKDF_SHA384`, `AEAD.AES_256_GCM` (HPKE added in 47.0.0) | no. `Suite.decrypt(ciphertext, private_key, info=b'')` and `Suite.encrypt(plaintext, public_key, info=b'')` take no `aad`. The documentation of 52.0.0-dev1 has the same signatures. The review found that a call with `aad` raises `TypeError` on 48.0.0. | no |
| Python | `pyhpke` 0.6.5 (PyPI, 16 July 2026) | DHKEM only | — | no |

On Bouncy Castle: the review of the first revision read the javadoc
class list, which does not name an MLKEM1024-P384 class. The 1.87 source
archive on Maven Central (`bcprov-jdk18on-1.87-sources.jar`) settles it:

- `HPKE.java:56` defines `kem_MLKEM1024_P384 = 0x0051`.
- `createKEM` returns `new MLKEMECHybridKEM(kemId)` for it
  (`HPKE.java:142-143`).
- `MLKEMECHybridKEM` is package-private, so the javadoc omits it. Its
  comment names draft-ietf-hpke-pq section 4 and
  draft-irtf-cfrg-concrete-hybrid-kems (`MLKEMECHybridKEM.java:28-40`).

What each language must still show is the A.6 known-answer test, run
there.

On Python: `cryptography` 51.0.1 also exposes no DeriveKeyPair for the
hybrid KEM. `MLKEM1024P384PrivateKey(mlkem_key, p384_key)` is built from
two keys, not from the 32-octet seed. Its API is single-shot, so only
sequence number 0 is reachable.

Decided, per language:

- Go, Rust, and Java go ahead with V3 now, on the libraries of the
  table.
- Python waits for a maintained library that offers the suite, with
  `aad`, through its public API. The Python verifier does not build
  HPKE from `cryptography` primitives. Such a build would be new
  cryptographic code in that repository, checked only by A.6.
- V3 closes only when all four languages pass.

Acceptance for V3, decided: in each language, the A.6 known-answer test
passes and an end-to-end sealed object opens to the expected plaintext.
In detail:

- A.6 is `tests/fixtures/hpke-pq-05-a6.json` (draft-ietf-hpke-pq-05,
  Appendix A.6), with the checks of `tests/disclosure-hpke-vectors.test.ts:106-172`:
  - `DeriveKeyPair(ikmR)` gives `pkRm` and `skRm` (`:106-118`);
  - the ten encryptions open in order in one recipient context, each
    with its own `aad` (`:134-144`);
  - an independent open of the first gives its plaintext (`:146-153`);
  - an independent open of the second fails, because a new context
    starts at sequence number 0 (`:155-161`);
  - the five `Export` checks (`:163-172`): one recipient context is set
    up from `enc` and `info`, the fixture holds exactly five exports,
    and for each the context's exporter, given the entry's
    `exporterContext` and `L`, returns its `exportedValue`. Each of the
    five is compared; a language passes this check only when all five
    match. V3's record names, per language, the library version and the
    public export call the check makes. The calls the libraries
    document: Go 1.27.5 `crypto/hpke`, `(*Recipient).Export`
    (https://pkg.go.dev/crypto/hpke#Recipient.Export); Rust `hpke`
    0.15.3, `AeadCtxR::export`; Java Bouncy Castle 1.87,
    `HPKEContext.export`. The Rust documentation page read is the
    crate's latest, not one pinned to 0.15.3, so V3's record confirms
    the call on 0.15.3 itself.

  Each check uses the library's public API. `Decap(enc)` giving
  `shared_secret` (`:127-132`) is required in TypeScript, where the
  reference already runs it. It is not required in Go, Rust, Java, or
  Python: the V3 acceptance in those languages uses only the HPKE
  calls of the table above, and does not reach below them to a KEM
  call. A wrong shared secret is still caught there, because the key
  schedule derives `key`, `base_nonce`, and `exporter_secret` from it:
  every open and every export of the checks above would fail. A
  language whose library exposes decapsulation through its public API
  may add the check; it then counts like the others.
- An independent open, the single-shot open of the reference test
  (`:146-161`), builds a new recipient context for that one open and
  passes the entry's own `aad`. Every A.6 entry carries a 7-octet `aad`,
  `Count-0` to `Count-9`, including the first two (measured from the
  fixture). An open call that takes no `aad` cannot run these checks.
  Per language:
  - Go: each independent open calls
    `hpke.NewRecipient(enc, k, kdf, aead, info)` for a new `Recipient`,
    then `(*Recipient).Open(aad, ciphertext)` once, with the entry's
    `aad` and `ct`. The in-order check makes one `Recipient` and calls
    `Open` ten times. The package-level
    `hpke.Open(k, kdf, aead, info, ciphertext)` opens "with no aad" (its
    documentation) and is not used for A.6.
  - Rust (`hpke` 0.15.3): each independent open calls
    `single_shot_open(&OpModeR::Base, &sk, &enc, info, ct, aad)`. Its
    documentation: "Does a setup_receiver and AeadCtxR::open in one
    shot". A new `setup_receiver` context with one
    `AeadCtxR::open(ct, aad)` is equivalent. The in-order check uses
    one context.
  - Java (Bouncy Castle 1.87): each independent open calls
    `HPKE.open(enc, skR, info, aad, ct, psk, pskId, pkS)` in base mode,
    without `psk`, `pskId`, or `pkS`. A new `setupBaseR(enc, skR, info)`
    context with one `HPKEContext.open(aad, ct)` is equivalent. The
    in-order check uses one context. Its `open` advances the sequence
    number on each call (the `HPKEContext` documentation).
  - Python: no open call with `aad` exists today (the table above).
- End to end: `sealed-v1.json` positive cases open, with the published
  recipient seed, to the stated plaintext, and each sealed negative is
  refused with its stated code.
- V3 does not close until all four languages pass. Until then:
  - the Python suite does not read `sealed-v1.json`, and marks none of
    its cases passed or skipped;
  - the `cedulon-verifiers` README shows sealed support in Python as
    pending, with the reason: no maintained library offers the suite
    with `aad`;
  - each of Go, Rust, and Java counts as verified for `sealed-v1.json`
    only when its own suite passes the A.6 checks and every sealed
    case. The README lists a language as verified from that point, and
    as pending before it. One language passing does not mark another;
  - no release states that `cedulon-verify` verifies sealed
    disclosures.

### `interop/pq/v2`, not additions to `v1`

`v1` stays frozen, byte for byte. The new vectors are `interop/pq/v2`.
Two posted drafts state the size of `v1`:

- `spec/draft-dogru-cedulon-pq-hybrid-00.md:627-628` says `SHA256SUMS`
  covers "the other 29 files".
- `spec/draft-dogru-cedulon-pq-hybrid-01.md:792-793` says 30, and `:916-917`
  records that the 30th, `neg-crit-empty.json`, was added after -00.
- The text versions say the same (`-00.txt:864`, `-01.txt:1032`,
  `-01.txt:1299`).
- Both drafts are in `spec/submitted-drafts.sha256:58-61`.
  `site/spec.html:45` and `README.md:22` link -01.

`interop/pq/v1/SHA256SUMS` lists 30 files. -00 already disagrees with
`v1` because `v1` changed once after -00 was posted. Adding files again
would make -01 false as well. A third-party verifier that pins
`v1/SHA256SUMS` keeps passing. `v1` also has one signer and the
`cedulon-pq-v1` seed labels (`interop/pq/v1/PROVENANCE.md:21-27`). `v2`
needs eleven signers. Part B1 adds a test that pins the SHA-256 of
`v1/SHA256SUMS`, so that a change to `v1` fails CI. pq-hybrid-02 names
`v2` for the records it adds.

### `v2` layout and generation

One directory per record: `interop/pq/v2/<record>/`. `SHA256SUMS` at the
`v2` root lists every other file under `v2`, by relative path with `/`
separators, sorted, LF line ends, written by `checksum -dir`.
`PROVENANCE.md` states the Go release, the commands, and the seeds, as
`v1/PROVENANCE.md:8-19` does.

Seeds are SHA-256 of these labels. No private key is stored.

- `cedulon-pq-v2 <signer> ed25519 seed` and
  `cedulon-pq-v2 <signer> ml-dsa-87 seed`, for each `<signer>` in
  `issuer`, `payee`, `arbiter`, `recipient`, `rail`, `effect`,
  `manifest`, `decider`, `witness`, `holder`, and `other`. Distinct keys
  per signer make a vector fail when a verifier accepts one signer's
  pair for another's record.
- `cedulon-pq-v2 kem recipient seed`: the 32-octet ML-KEM-1024-P384
  private seed of the recipient. Publishing the label publishes the
  key. That is deliberate: a verifier must open the sealed vector.
- `cedulon-pq-v2 kem ephemeral seed`: the generator's encapsulation
  randomness (see Reproducibility).

Pins are `v2/pins/<signer>.json`, in the format of `v1/go-pins.json`.

Commands, from the repository root, with the cache variables of
`tools/pq-interop/README.md:34-37`:

```text
go run -C tools/pq-interop . generate -set v2 -out ../../interop/pq/v2
go run -C tools/pq-interop . verify -record <record> -receipt <file> -pins <pins dir>
go run -C tools/pq-interop . dispute -case <file> -pins <dir>
go run -C tools/pq-interop . sealed -case <file> -pins <dir>
go run -C tools/pq-interop . checksum -dir ../../interop/pq/v2
```

`generate` without `-set` writes `v1` byte for byte as today.

### `v2` vectors: each states its own result

The records are `erasure-record`, `disclosure-record`,
`dispute-opening`, `recipient-retention`, `rail-extract`,
`effect-extract`, `manifest`, `decision-record`, `inclusion`,
`countersign`, and `blinded-holder`. Each vector file carries its own
input and its own `expected` member. There is no shared error matrix:
two records refuse the same kind of change with different codes, as
measured below.

`expected` holds:

- for a single record: `{ verdict, code? }`. `verdict` is `accepted` or
  `refused`. `code` is the refusal code. A `detail` is stated only when
  the reference verify function returns one: the hybrid result shape of
  part A does, and the 0.23.0 `verifyErasureRecord` and
  `verifyDisclosureRecord` do not (`erasure.ts:85-87`,
  `dispute.ts:205`).
- for a dispute chain: the report the reference gives, with `ok`,
  `guarantee`, `refused`, the finding codes, and the warning codes.
- for a sealed case: `{ verdict: "opened", receipts, plaintexts }` or
  `{ verdict: "refused", code }`. One disclosure record can carry
  several sealed objects, one per listed receipt, so both lists have
  one entry per object:
  - `receipts` is the `receipts` member of the result of
    `openSealedDisclosure` (`packages/disclosure-hpke/src/open.ts:72-79`):
    `{ receiptHash, claims }` per listed receipt, in the order of the
    record's `receiptHashes`, each claim `{ name, key, value, disclosed }`
    (`HybridBlindedClaim`, `packages/receipts/src/blinded.ts:149-157`).
    That result has no plaintext: `openSealedDisclosure` decodes the
    plaintext and returns only the verified receipt facts
    (`open.ts:218-227`);
  - `plaintexts` is `{ receiptHash, plaintextHex }` per sealed object,
    in the order of `input.evidence.sealed`, which in a positive file is
    the order of the record's `receiptHashes`: the octets `openEncrypt0`
    returns for that object (`encrypt0.ts:78`, `:355`).

  B1 states how each of the two is computed ("The shared `v2` base",
  item 5). Neither needs a change to a 0.23.0 API.

The generator writes `expected` by running the TypeScript reference on
the file, through the verify function the file names. A test fails when
a committed `expected` differs from the reference result. The Go
generator's check table records the Go detail separately, as
`tools/pq-interop/runner/main.go:780-799` does for `v1`. For `v2` it is the
`checks` member of each `v2Records` row (`tools/pq-interop/runner/v2.go:184-185`):
the Go code and detail of every file the generator writes.
`generate -set v2` runs it on each record directory it writes
(`tools/pq-interop/runner/v2.go:483-494`), and `go test` runs it on the committed files.

A `disclosure-record` vector carries everything `verifyDisclosureRecord`
reads (`dispute.ts:1107-1113`), not the record alone:

- in `evidence`, `record`;
- in `evidence`, `opening`: the classic opening object, with `claims`,
  `coseHex`, `publicKeyPem`, and `signature`;
- in `caller`, `roots`: the signer names of the three PEM lists of
  `DisputeRoots` (`dispute.ts:195-199`);
- in `caller`, `heldReceiptHashes`;
- in `caller`, `policy`: the reference to the sender's pins.

B1 item 3 ("The shared `v2` base") turns these into the five arguments.

The verifier checks the record's pair (`:1172-1173`), then the signed
payload (`:1177-1180`). It then checks the opening against the roots and
the held hashes (`:1181-1184`), the recipient against the opening and
the roots (`:1188-1190`), and each disclosed receipt against the held
hashes (`:1194-1198`). Measured: without the opening the result is
`opening-unverified`; without roots, `dispute-shape`; with another
issuer's roots, `opening-unverified`; with an empty held list,
`opening-unverified`.

The mutations each record directory holds, and the 0.23.0 reference
results measured for the two records 0.23.0 already signs hybrid:

| File | Change from the positive | `erasure-record`: `verifyErasureRecord` | `disclosure-record`: `verifyDisclosureRecord` |
| --- | --- | --- | --- |
| `positive.json` | none | accepted | accepted |
| `node-positive.json` | signed by the Node reference, hedged | accepted | accepted |
| `neg-pq-absent.json` | `pqCoseHex` removed | `pq-signature-missing` | `dispute-shape`: the snapshot requires a string (`dispute.ts:939`, `:1170-1171`) |
| `neg-pq-empty.json` | `pqCoseHex` is `""` | `pq-signature-missing` | `pq-signature-missing` |
| `neg-legacy.json` | the classic object alone, no wrapper | `erasure-shape` (`erasure.ts:585`) | `dispute-shape` |
| `neg-pq-signature.json` | the last octet of the ML-DSA signature changed | `pq-signature-bad` | `pq-signature-bad` |
| `neg-content-type.json` | both halves signed again with `application/cedulon-receipt+cbor` | `erasure-shape` (`erasure.ts:588-589`) | `pq-suite-mismatch` |
| `neg-pair-digest.json` | the PQ half's pair digest over other octets, signed again, as `v1/neg-digest.json` | `pq-suite-mismatch` | `pq-suite-mismatch` |
| `neg-unpinned-pair.json` | signed by the `other` pair | `unpinned-signer`: the root check runs first (`erasure.ts:601`) | `issuer-key-mismatch` |
| `neg-mixed-pair.json` | the Ed25519 half from one pair, the ML-DSA half from another; the policy pins both pairs | `issuer-key-mismatch` | `issuer-key-mismatch` |
| `neg-claims.json` | the presented `claims` carry a member, `unsigned`, that the signed payload does not | `erasure-shape` (`erasure.ts:592-593`) | accepted: the seven named members of the presented claims (`disputeId`, `recipient`, `receiptHashes`, `claims`, `createdMs`, `retentionUntilMs`, `openingHash`) are compared with the signed payload and any other member is ignored (`dispute.ts:462-494`, `:1018-1032`, `:1172`). A named member that differs, such as `createdMs` one above or below the signed value, is `pq-suite-mismatch`; tests check that in TypeScript and Go, not a file |

For the records of part A, the same files are generated when the part
lands, and `expected` is what that part's reference returns. The intent
for each is:

- `neg-legacy.json` (records with a 0.23.0 classic form):
  `pq-signature-missing` / `legacy-object`. For a sibling form this
  is the object with the sibling member removed;
- `neg-pq-absent.json`: `pq-signature-missing` / `pq-absent`. For a
  wrapper form this is the wrapper with `pqCoseHex` removed; for a
  sibling form it is the sibling member set to the empty string, since
  the object with the member removed is `neg-legacy.json`.

A part whose reference gives another result changes its design or this
note, not the vector.

The erasure record and the disclosure record keep the 0.23.0 results
in the table above in 0.24.0 (rule 1). The `v2` files record them.
Decided: aligning the disclosure record's results with the erasure
record's would change disclosure behaviour. That change waits for a
version later than 0.24.0, with its own note and its own
`docs/UPGRADING.md` entry, as the `issuerId` change has for 0.24.0.

Record-specific files:

| File | Content | Expected (the reference result, recorded) |
| --- | --- | --- |
| `erasure-record/neg-unsorted.json` | `receiptHashes` not sorted | `erasure-shape` (measured) |
| `disclosure-record/neg-no-opening.json` | the opening removed | `opening-unverified` (measured) |
| `disclosure-record/neg-other-roots.json` | the issuer root of another key | `opening-unverified` (measured) |
| `disclosure-record/neg-unheld.json` | an empty held list | `opening-unverified` (measured) |
| `dispute-opening/neg-parties-unsorted.json` | `parties` not sorted | `dispute-shape` |
| `dispute-opening/neg-opener.json` | `opener` is not the verifying key's thumbprint | `opener-mismatch` |
| `rail-extract/neg-signature-removed.json` | the hybrid extract without `signature` | `pq-signature-missing` / `legacy-object`; a 0.23.0 auditor gives `extract-key-mismatch` |
| `rail-extract/neg-payload.json` | the PQ payload is not the RFC 8785 octets of `body` | `pq-suite-mismatch` |
| `blinded-holder/neg-classic-holder.json` | a credential without claim -71101 | `pq-signature-missing` / `legacy-object` |
| `blinded-holder/neg-holder-in-cnf.json` | the holder's ML-DSA-87 key as a second `cnf` member, the second revision's form, and no claim -71101 | `pq-signature-missing` / `legacy-object` |
| `blinded-holder/neg-holder-key.json` | claim -71101 holds an Ed25519 COSE_Key | `pq-suite-mismatch` / `holder-key` |
| `blinded-holder/neg-holder-absent.json` | a presentation from a 0.23.0 wallet | `pq-signature-missing` / `pq-absent` |
| `blinded-holder/neg-holder-on-wrapper.json` | `holderPqCoseHex` on the wrapper | `pq-suite-mismatch` / `wrapper-members` (measured on 0.23.0) |
| `dispute/positive.json` | hybrid opening, disclosure record, hybrid retention, held receipt hashes | report: accepted, unconditional |
| `dispute/no-retention.json` | the same without retention | report: accepted, conditional, warning `recipient-retention-unstated` |
| `dispute/neg-opening-hash.json` | `openingHash` of another opening | report: refused, `opening-unverified` |
| `dispute/neg-recipient.json` | recipient is not a party, the opener, or the arbiter | report: refused, `recipient-not-party` |
| `dispute/neg-opening-stripped.json` | the opening without its ML-DSA half, under hybrid roots | report: refused, `pq-signature-missing` |
| `dispute/neg-retention-hash.json` | `disclosureHash` of another record | report: refused, `retention-record-hash` |
| `dispute/neg-retention-signer.json` | retention naming the recipient, signed by the `other` pair, which `trust.recipientPolicy` does not pin | report: refused, `retention-signature` |
| `dispute/claims-exceed.json` | retention lists a claim no opened check reads | report: finding `recipient-claims-exceed-check`, unconditional |
| `sealed/positive.json` | a disclosure record listing two receipts, its opening, the roots and held hashes that verify it, the KEM statement hash, the recipient seed label, and one sealed object per listed receipt | opened; both receipts equal to `receipts`, and each object's plaintext equal to its `plaintexts` entry |
| `sealed/neg-pq-absent.json` | sealed object without its ML-DSA half | `pq-signature-missing` |
| `sealed/neg-ciphertext.json` | one ciphertext octet changed, signed again | `disclosure-open-failed` |
| `sealed/neg-aad.json` | sealed under another record hash | `disclosure-open-failed` |
| `sealed/neg-kid.json` | `kid` is not the recipient | `disclosure-kid` |
| `sealed/neg-statement-hash.json` | `kemStatementHash` of another statement | `disclosure-statement-hash` |
| `sealed/neg-alg.json` | `alg` other than -65601 | `disclosure-alg` |
| `sealed/neg-detached.json` | nil ciphertext | `disclosure-encoding` |
| `sealed/positive-holder.json` | a disclosure record listing one receipt that names claim -71101, sealed as the compact triple `[presentation, detachedIssuerHalf, holderPqHalf]` | opened; the receipt equal to `receipts`, and the plaintext equal to its `plaintexts` entry |
| `sealed/neg-holder-missing.json` | the same receipt as a two-element plaintext, without the holder half | `pq-signature-missing` |
| `sealed/neg-holder-changed.json` | the compact triple with one holder-half octet changed | `pq-signature-bad` |
| `sealed/neg-issuer-payload.json` | the compact triple whose issuer half carries a three-octet payload instead of `null` | `disclosure-encoding` |

The `dispute` and `sealed` names are the refusal names of
`spec/notes/disclosure-record.md` and of
`packages/disclosure-hpke/src/refusal.ts:7-77`. The HPKE suite's first
check is the published draft-ietf-hpke-pq-05 A.6 known-answer test,
already in `tests/fixtures/hpke-pq-05-a6.json`. `v2` does not copy it.
The Go test reads that file.

### The shared `v2` base (part B1)

B1 lands the tooling that every `v2` directory uses, before B2a and
B2b. B2a, B2b, and B3 add records to it. Apart from the `dispute` and
`sealed` subcommands, they add no tooling of their own.

1. Keys. One Go function derives every `v2` key from the seed labels of
   "`v2` layout and generation": the eleven signer pairs and the two KEM
   seeds. It writes `v2/pins/<signer>.json`. A later part takes its keys
   from it by signer name and adds no label.
2. File format. Every `v2` vector file is one JSON object with four
   members:
   - `record`: the record directory;
   - `verify`: the reference function that decides the case, for
     example `verifyDisclosureRecord`;
   - `input`: everything that function reads, in two members:
     `evidence`, the presented objects, and `caller`, what the caller
     of the function supplies (pin references, held receipt hashes,
     `aud`, the KEM seed label);
   - `expected`: one of the three forms of "`v2` vectors: each states
     its own result".

   B1 defines the three forms and the comparison of each. Its own files
   use the single-record form. B2a's files use the report form and
   B2b's the sealed form.
3. From JSON to the verifier's arguments. A `HybridPolicy` is a runtime
   object. `createHybridPolicy` registers it in a module-private table
   (`packages/cose/src/pq-policy.ts:70-92`), and every hybrid verifier
   accepts only an object in that table (`isPinnedPolicy`, `:123-124`;
   `pq-cose.ts:281`). A policy therefore cannot be stored in a vector.
   Measured on 0.23.0 with `interop/pq/v1/go-hybrid-receipt.json` and
   `verifyHybridReceipt`:

   | Policy argument | Result |
   | --- | --- |
   | `createHybridPolicy(config)`, config from `v1/go-pins.json` as below | `ok` |
   | `JSON.parse(JSON.stringify(policy))` of that policy | `hybrid-policy-invalid` / `policy` |
   | `Object.create(HybridPolicy.prototype)` | `hybrid-policy-invalid` / `policy` |
   | `createHybridPolicy` on a JSON round trip of the config | `ok` |
   | `createHybridPolicy` with the pin file objects as the pairs | refused: `hybrid-pin-invalid` / `pair-entry` |

   The vector holds references, and one TypeScript module of B1 turns
   them into arguments. The `expected` script and the differential test
   both call it, so the function sees the same arguments in both.
   - A pin file is `v2/pins/<signer>.json`, in the format of
     `v1/go-pins.json`: `{ ed25519SpkiPem, mlDsa87SpkiPem }`, both
     strings, no other member. It is read with `readPresentedJson`, as
     the differential test reads `v1` pins
     (`tests/pq-json-differential.test.ts:858-868`).
   - A pin becomes a `HybridPin` by renaming, never by passing the file
     object: `{ ed25519Spki: ed25519SpkiPem, mlDsa87Spki: mlDsa87SpkiPem }`
     (`HybridPin`, `pq-policy.ts:7-10`). The last row above is why.
   - A policy reference is `{ issuerId, pins }`: `issuerId` a string,
     `pins` a list of one or more signer names. It becomes the
     `HybridPolicyConfig` (`pq-policy.ts:12-17`)
     `{ mode: "hybrid", issuerId, receiptPairs, checkpointPairs }`,
     where both pair lists are the renamed pins in the listed order
     (rule 9 of part A), and then `createHybridPolicy(config)`. A
     refusal there fails the test with the file's name; it is never a
     verdict. `neg-mixed-pair.json` lists two signers.
   - A root reference is a list of signer names. It becomes the list of
     their `ed25519SpkiPem` strings, in the listed order: the PEM lists
     of `DisputeRoots` (`packages/receipts/src/dispute.ts:195-199`) and
     the erasure record's `issuerRootPem` (`erasure.ts:578-582`).
   - A KEM pin reference is a list of signer names. It becomes a
     `HybridPin[]` as above, for `kemPins`, which is a pin list and not
     a policy (`packages/disclosure-hpke/src/dispute-sealed.ts:56-57`).
   - A seed reference is a label from "`v2` layout and generation". It
     becomes the 32 octets of SHA-256 of its UTF-8 octets, a
     `Uint8Array`.
   - Every other `caller` member and every `evidence` member is passed
     as parsed, unchanged.

   Per record type, the function and its arguments in order. `p(x)` is
   the policy built from reference `x`, `r(x)` the root list, `k(x)` the
   KEM pins, `s(x)` the seed, `e` is `input.evidence`, and `c` is
   `input.caller`:

   | `record` | `verify` | Arguments, in order |
   | --- | --- | --- |
   | `erasure-record` | `verifyErasureRecord` (`erasure.ts:578-582`) | `e.record`, `r(c.issuerRoots)`, `p(c.policy)` |
   | `disclosure-record` | `verifyDisclosureRecord` (`dispute.ts:1107-1113`) | `e.record`, `e.opening`, `p(c.policy)`, `{ issuerRootPem: r(c.roots.issuer), payeeRootPem: r(c.roots.payee), arbiterPem: r(c.roots.arbiter) }`, `c.heldReceiptHashes` |
   | `dispute-opening` | `verifyHybridDisputeOpening` | `e.opening`, `{ issuer: p(c.roots.issuer), payee: p(c.roots.payee), arbiter: p(c.roots.arbiter) }` with `payee` and `arbiter` only when the file names them, `c.heldReceiptHashes` |
   | `recipient-retention` | `verifyHybridRecipientRetention` | `e.statement`, `e.disclosure`, `p(c.recipientPolicy)` |
   | `rail-extract`, `effect-extract` | `verifyHybridRailExtract`, `verifyHybridEffectExtract` | `e.extract`, `p(c.policy)` |
   | `manifest` | `verifyHybridManifest` | `e.manifest`, `p(c.policy)` |
   | `decision-record` | `verifyHybridDecisionRecord` | `e.record`, `p(c.policy)` |
   | `inclusion` | `verifyHybridInclusionEnvelope` | `e.receipt`, `p(c.policy)` |
   | `countersign` | `verifyHybridCounterSignature` | `e.receipt`, `p(c.policy)` |
   | `blinded-holder` | `verifyHybridHolderPresentation` | `e.presentation`, `p(c.policy)` (the issuer's pair), `c.aud` |
   | `dispute` (B2a) | `verifyDisputeHybrid` | `{ opening: e.opening, disclosure: e.disclosure, retention: e.retention, heldReceiptHashes: c.heldReceiptHashes }` with `retention` only when the file has it; then `{ roots, policy: p(c.policy), recipientPolicy: p(c.recipientPolicy) }`, `roots` built as for `dispute-opening`, `recipientPolicy` only when the file names it |
   | `sealed` (B2b) | `openSealedDisclosure` (`packages/disclosure-hpke/src/open.ts:136`) | one object (`open.ts:57-70`): `{ record: f, recordPolicy: p(c.recordPolicy), receiptPolicy: p(c.receiptPolicy), kemStatementHash: c.kemStatementHash, recipientPrivateKey: s(c.recipientSeed), sealed: e.sealed }`, where `f` is the record facts built below from `e.record`, `e.opening`, `c.roots`, and `c.heldReceiptHashes` |

   The sealed record facts. `openSealedDisclosure` takes
   `DisclosureRecordFacts` (`packages/disclosure-hpke/src/seal.ts:48-59`),
   not a disclosure record. Its `pair` is a `HybridVerifiedPair` whose
   `edKey` and `pqKey` must be public Node `KeyObject`s
   (`seal.ts:164-169`, `:235-246`). JSON cannot carry a `KeyObject`. The
   fourth revision passed `e.record` as parsed; the review measured that
   with a two-receipt case: `disclosure-encoding`, detail
   `record.pair.edKey is not a public KeyObject`. B1 therefore builds
   the facts from a verification, the way `verifyDisputeSealed` builds
   them from its verified dispute (`dispute-sealed.ts:142-161`):
   - `v = verifyDisclosureRecordWithPair(e.record, e.opening, p(c.recordPolicy),
     { issuerRootPem: r(c.roots.issuer), payeeRootPem: r(c.roots.payee), arbiterPem: r(c.roots.arbiter) },
     c.heldReceiptHashes)` (`packages/receipts/src/dispute.ts:1130-1136`,
     exported at `packages/receipts/src/index.ts:863`). The policy is the
     same object that is passed as `recordPolicy`, built once for the
     file. A refusal fails the test with the file's name; it is never a
     verdict.
   - `f` is a frozen plain object with own data members, all from `v`:
     `recipient` is `v.claims.recipient`; `disclosureRecordHash` is the
     lowercase hex SHA-256 of `v.coseBytes`, the value
     `disclosureRecordHash` computes (`dispute.ts:268-270`);
     `receiptHashes` is `v.claims.receiptHashes`; `claims` is one
     `{ receiptHash, claims }` row per row of `v.claims.claims`; `pair`
     is `{ edKey: v.pair.edKey, pqKey: v.pair.pqKey }`
     (`dispute.ts:220-229`). Nothing is read from `e.record` a second
     time.

   The objects the module builds are plain objects with own data
   members. A `caller` member the table does not name for the record,
   a missing one it names, or an `evidence` member it does not name
   fails the test; it is never a verdict. The Go subcommands read the
   same members by the same names, and take the pin files from the
   `-pins` directory.
4. Generation. `generate -set v2` runs one generator per record
   directory, from one table in the Go tool. A part adds a row to it.
   Files are written with sorted keys and LF line ends.
   `v2/PROVENANCE.md` is written from the same table, so each record
   states its signers and seeds.
5. Expected results. One TypeScript script writes `expected` by calling
   the function that `verify` names on `input`. The test calls the same
   function and fails when a committed `expected` differs.

   A sealed file is checked in two stages, both with exported 0.23.0
   functions and no change to them:
   1. End to end: `openSealedDisclosure` on the arguments of the table.
      `{ ok: true, receipts }` gives `verdict` `opened` and `receipts`;
      a refusal gives `verdict` `refused` and its `code`.
   2. Plaintext, for an `opened` file only: for each `e.sealed[i]`, the
      verified payload, which is the COSE_Encrypt0 octets, is taken as
      the first stage of `openSealedDisclosure` takes it
      (`open.ts:107-124`):
      `verifyHybridEnvelopeWithPair(e.sealed[i], p(c.recordPolicy), "receipt", CTY_SEALED_DISCLOSURE, check)`,
      where `check` copies the payload and returns `null`
      (`packages/cose/src/index.ts:83`; `CTY_SEALED_DISCLOSURE` and
      `openEncrypt0` are exported at
      `packages/disclosure-hpke/src/index.ts:5`, `:48`). Then
      `openEncrypt0(payload, { recipientPrivateKey: s(c.recipientSeed), kid: f.recipient, kemStatementHash, receiptHash, externalAad })`
      (`encrypt0.ts:64-75`, `:355`), with `kemStatementHash` the 32
      octets of `c.kemStatementHash`, `receiptHash` the 32 octets of
      `f.receiptHashes[i]`, and `externalAad` the 32 octets of
      `f.disclosureRecordHash`. A positive file therefore presents its
      sealed objects in the order of the record's `receiptHashes`, and
      `plaintexts[i]` is `{ receiptHash: f.receiptHashes[i], plaintextHex }`,
      with the `plaintext` in lowercase hex. A refusal in this stage
      fails the test with the file's name.

   The script writes both lists, and the test compares both. The
   positive file's two sealed objects show that each object is opened
   and compared on its own.
6. Checksums. `checksum -dir` walks the tree recursively and writes
   `v2/SHA256SUMS`. A test pins the SHA-256 of `v1/SHA256SUMS`.
7. Differential test. `tests/pq-json-differential.test.ts` walks `v2`
   recursively. For each file it runs two checks:
   - the TypeScript function that `verify` names;
   - the Go subcommand for `record`: `verify -record` for B1 and B3,
     `dispute` for B2a, `sealed` for B2b.

   Both must give `expected`. For a sealed file, TypeScript gives all of
   it, through the two stages of item 5. Go gives `verdict`, `code`,
   and `plaintexts`; it does not decode the claims of the presentation
   inside, so `receipts` is compared in TypeScript only, and the Go
   check table records that, as it records the Go detail. The
   record-to-subcommand table is in one place in the test, and a part
   adds a row.
8. Reproducibility. The `pq` job regenerates `v2` into a temporary
   directory. It compares the bytes of every file the Reproducibility
   table marks byte-reproduced, and the verdicts of the others. A part
   adds its files' class to that table. B2b's measurement decides the
   class of `v2/sealed`.
9. CI. From B1, a missing Go under `CEDULON_REQUIRE_PQ=1` fails the
   differential test, and the completeness check of
   `tests/pq-cose.test.ts:444-458` covers `v2` recursively.

### Changes to `tools/pq-interop`

- `verify` gains `-record <record>`. The default is `receipt`, which
  behaves as today. With another record, `-pins` names the `v2/pins`
  directory, and the signer names in the file's `caller` select the
  pin files in it (B1 item 3). `-role` keeps its meaning (`tools/pq-interop/runner/main.go:572`). A
  record other than `receipt` or `checkpoint` uses the `receipt` pair
  role. `-role checkpoint` with such a record is a usage error
  (exit 2).
- Content types: the constants at `tools/pq-interop/runner/cose.go:21-22` gain the record
  types. The check at `tools/pq-interop/runner/cose.go:309-344` selects by record.
- Claims: `tools/pq-interop/runner/presented.go` gains one CBOR decoder per record, with the
  labels of `spec/notes/disclosure-record.md:25-32`, `:65-73`,
  `:115-122`, and the erasure labels -70901 to -70905. Each decoder
  compares with `sameJCS` (`tools/pq-interop/runner/presented.go:282`) where the reference
  compares presented claims. For `disclosure-record` it compares the
  seven named members of the presented claims with the signed payload
  and ignores any other member, as the reference does
  (`dispute.ts:462-494`, `:1018-1032`; in Go `tools/pq-interop/runner/record.go:926-928`,
  `tools/pq-interop/runner/presented.go:909-911`). It applies the rules each note states for
  the record alone: sorted and unique arrays, the text bounds, and the
  label set.
- `-record disclosure-record` reads `opening` from `evidence`, and
  `roots`, `heldReceiptHashes`, and `policy` from `caller` and runs the checks of
  `dispute.ts:1170-1198` in that order.
- Sibling signatures: `-record countersign` reads `counterCoseHex` and
  `counterPqCoseHex` from a receipt. `-record inclusion` reads
  `coseHex` and `witnessPqCoseHex`. `-record rail-extract` and
  `-record effect-extract` read `body`, `signature`, `publicKeyPem`,
  and `pqCoseHex`, and form the anchored octets for the pair digest.
  `-record blinded-holder` reads the presentation and
  `holderPqCoseHex`. It takes the holder's ML-DSA-87 key from claim
  -71101 of the credential that the issuer's pair verified, never from
  `cnf`.
- `dispute` (B2a) checks the chain: opening, record, and retention, each
  under its pins, then `openingHash`, `disputeId`, the recipient's
  membership, the claim scope against the control-field table, and
  `disclosureHash`.
- `sealed` (B2b) first verifies the disclosure record with its opening,
  roots, and held hashes, as `verify -record disclosure-record` does,
  and takes the recipient, the record hash, the listed receipts, and
  the pair from that verification, never from the file as parsed. It
  then checks the hybrid signature of each sealed object under that
  pair, opens it with the recipient seed, and compares each object's
  plaintext with its `plaintexts` entry. HPKE
  uses `crypto/hpke` from the standard library: Go 1.27.5 documents
  `MLKEM1024P384()`, `HKDFSHA384()`, `AES256GCM()`, and
  `(*Recipient).Open(aad, ciphertext)`, as measured above. The tool
  still downloads no module (`tools/pq-interop/README.md:3-4`).
- `tests/pq-json-differential.test.ts` gains each `v2` file, on the
  base of B1. It runs
  the TypeScript verifier for the record and the Go binary, and
  asserts that both give the verdict and code of the file's own
  `expected`.
- `tests/pq-cose.test.ts:444-458` gains the same completeness check
  for `v2`, recursive.
- The CI command that accepts `v2` is the one that accepts `v1`:
  `npm run test:pq` with `CEDULON_REQUIRE_PQ=1` and `CEDULON_REQUIRE_SLH=1` in the `pq` job
  (`.github/workflows/posix-full.yml:81-84`). Today the differential
  test skips when Go is absent (`tests/pq-json-differential.test.ts:558-561`),
  even under `CEDULON_REQUIRE_PQ=1`. Only that variable fails a missing
  ML-DSA runtime (`:554-557`). The job installs Go
  (`posix-full.yml:64-69`). From B1, a missing Go under
  `CEDULON_REQUIRE_PQ=1` fails the test.

### `cedulon-verifiers` vectors

The repository's rule is that its verifiers implement the posted
drafts (`README.md:3-7` at `70e3640`). The erasure record, the dispute
records, and the sealed disclosure go into core-09, and their hybrid
signatures into pq-hybrid-02 (decided above). Until those are posted,
its README states that these records follow the named notes
(`spec/notes/erasure-record.md`, `disclosure-record.md`,
`disclosure-encryption.md`). Part V1 writes that sentence.

Files in `vectors/`, each with a `format` and a `reference` block, as
`erasure-v1.json:2` has. Every case states its own expected result
(verdict, code, and for dispute cases the report), written by running
the published reference on it:

| File | Generated from | Cases |
| --- | --- | --- |
| `erasure-v1.json` | the published `@cedulon/cose`, `@cedulon/core`, `@cedulon/receipts` 0.23.0 | The 75 draft ids, each with the verdict and code the published reference gives on it. The draft was never published, so the format stays `cedulon-verifier-vectors/erasure/1`. |
| `dispute-v1.json` | published 0.23.0 | the disclosure record alone, each case with its opening, roots, and held hashes, then dispute chains: classic opening, hybrid record, classic retention. One case per refusal name in `disclosure-record.md`, plus `recipient-retention-unstated` and `recipient-claims-exceed-check`. |
| `sealed-v1.json` | published `@cedulon/disclosure-hpke` 0.23.0 | the sealed cases above, the recipient seed label, and a copy of the A.6 known-answer test with its source stated, since that repository cannot read this one's fixtures |
| `hybrid-records-v1.json` | published 0.24.0 | the matrix above for the records 0.24.0 makes hybrid, the hybrid holder, and the hybrid dispute chain |
| `SHA256SUMS` | the `checksum` rule of `interop/pq` | every vector file |

The erasure generator has to change before regeneration. It pins
0.22.0-named tarballs and the unreleased commit `a4a5d45`
(`vectors/generate-erasure.mjs:11-16` at `70e3640`). It installs them
outside `vectors/package.json` (`:1-4`, `:29`). Its output names that
reference (`:434-441`). Regeneration pins the published 0.23.0 packages
in `vectors/package.json` and the lockfile, and adds the generator to
`npm run generate`.

Each verifier must reach each case's stated verdict. On a refusal it
must give the stated code (`README.md:39`). For dispute cases, the
whole stated report must match: `ok`, `guarantee`, the refusal, and the
code sets. For sealed cases it must open to the stated plaintext, or
refuse with the stated code. The commands that accept the vectors are
the four suites (`README.md:73-100`), which that repository's CI runs:

```text
cd python && python -m pytest -o pythonpath=src
cd go && go test ./...
cd rust && cargo test
cd java && mvn -B test
```

The libraries for `sealed-v1.json` are those of the HPKE table: Go
`crypto/hpke`, Rust `hpke` 0.15.3, Java Bouncy Castle 1.87. Python has
none today. It waits for a maintained library and uses no hand-written
HPKE (decided in "HPKE MLKEM1024-P384 in the four languages"). V3 closes
when all four suites pass.

## Reproducibility

Measured: the Node reference seals one input twice into two different
objects of 2868 octets each. Both open to the input plaintext. HPKE
encapsulation draws fresh randomness in every library above:

- Python's `Suite.encrypt` "generates a fresh ephemeral key pair" on
  each call (its documentation);
- Bouncy Castle draws from `CryptoServicesRegistrar.getSecureRandom()`
  (`MLKEMECHybridKEM.java:115`);
- Rust's `setup_sender_with_rng` takes a caller's RNG;
- Go's `crypto/hpke` draws from the crypto randomness that
  `testing/cryptotest.SetGlobalRandom(t, seed)` can make deterministic,
  for one test only (https://pkg.go.dev/testing/cryptotest).

A.6 is byte-exact on the recipient side only: it fixes `enc`, so
decapsulation, the key schedule, and every opening are deterministic.

| Vector | Bytes reproduced | How it is checked |
| --- | --- | --- |
| `interop/pq/v1`, Go-signed | yes. FIPS 204 deterministic signing, seeds from labels (`v1/PROVENANCE.md:3-6`). | unchanged. B1 pins the digest of `v1/SHA256SUMS`. |
| `interop/pq/v1/node-hybrid-receipt.json` | no, hedged (`v1/PROVENANCE.md:16-19`) | verdict only |
| `interop/pq/v2`, Go-signed records, dispute chains | yes. `SignDeterministic` with an empty context, as `tools/pq-interop/README.md:6-9` states for `v1`, and deterministic Ed25519. | the `pq` job regenerates `v2` into a temporary directory and compares every byte with the committed files |
| `interop/pq/v2/*/node-positive.json` | no, hedged | Go and TypeScript verdicts |
| `interop/pq/v2/sealed` | not across languages: encapsulation is randomized. B2b measures first whether the Go generator, run as a test under `SetGlobalRandom` with the `kem ephemeral seed`, writes the same bytes twice on the pinned Go release. | The vector states that the plaintext and the verification result are compared, not the bytes. If B2b's measurement holds, the `pq` job also compares the regenerated bytes on that Go release. `SHA256SUMS` covers the committed bytes in either case. |
| `cedulon-verifiers` `vectors/*.json` | no. The Node reference signs hedged (`generate-erasure.mjs:183` at `70e3640`), and HPKE encapsulation is random (measured above). | Regeneration must keep each case id and its stated result. A test compares those, not bytes. Sealed cases compare the plaintext and the verification result. `SHA256SUMS` fixes what a release tested. |
| A.6 known-answer test | yes, on the recipient side | byte comparison of `pkRm`, `skRm`, each plaintext, and each export |

## Parts and releases

Each part is one reviewable change. Each new test is red on the base
before the part's change.

| Part | Repository | Content | Tests red first |
| --- | --- | --- | --- |
| A1 | Cedulon | hybrid dispute opening and retention; `verifyDisputeHybrid(input, trust)`, `verifyDisputeHybridStructured(input, trust)`, `verifyDisputeSealedHybrid(input, trust, sealed, options)`; the refusal name `dispute-trust-not-input` | the new names are not exported, and `isPinnedPolicy` is not exported from `@cedulon/cose`. A stripped hybrid opening under hybrid roots is not `pq-signature-missing`. `verifyHybridDisputeOpening` on a classic opening does not return `pq-signature-missing` with detail `legacy-object`. A mixed-pair opening is accepted. `openingHash` of a hybrid opening equals its classic octets' hash. The trust is the second argument: the same pairs in `trust` are accepted. A `recipientPolicy`, `policy`, `roots`, or `pins` member on the input, own or inherited, is `dispute-trust-not-input`, also when its value is the `HybridPolicy` that `trust` holds. A retention without `trust.recipientPolicy` is `retention-signature`. `roots` as a container: `{ issuer, payee, arbiter }` of `HybridPolicy` values is accepted, and so is `{ issuer }` alone; `roots` that is itself a `HybridPolicy`, is not a plain object, lacks `issuer`, or has another member is `hybrid-policy-invalid`. Each of `roots.issuer`, `roots.payee`, `roots.arbiter`, `policy`, and `recipientPolicy` given a plain object or a JSON round trip of a policy is `hybrid-policy-invalid`, one case per member. A getter on any member of `trust` or of `roots` is never called (its call count stays 0), and the dispute is `hybrid-policy-invalid`, before any evidence is read. Compatibility: `verifyDispute`, `verifyDisputeStructured`, and `verifyDisputeSealed` give the 0.23.0 report on the 0.23.0 inputs. |
| A2 | Cedulon | hybrid countersignature and witness envelope | the new names. `counterPqCoseHex` stripped. The witness pair of another signer. A 0.23.0 receipt with `counterCoseHex` keeps its 0.23.0 classic result. |
| A3 | Cedulon | hybrid rail extract, effect extract, manifest; `CTY_RAIL_EXTRACT`, `CTY_EFFECT_EXTRACT`; `HybridRailExtract`, `HybridEffectExtract`, `HybridManifest`; the extract PQ half in `@cedulon/cose` | the new names. A type test: a `HybridManifest` from `signHybridManifest` does not compile as the `manifest` of `HybridAuditInput` (TS2739), and a `SignedManifest` does. `verifyHybridManifest` accepts that manifest under its pair and refuses the classic `SignedManifest` as `pq-signature-missing` / `legacy-object`. A hybrid extract keeps `body`, `signature`, and `publicKeyPem`, and `verifyRailExtract` and `audit` give the same result with and without `pqCoseHex`. `anchoredExtractOctets` is the same with and without it. The pair digest is SHA-384 of those octets. A PQ payload that differs from the RFC 8785 octets of `body` is refused. A hybrid extract without `signature` is refused. Under the rail's and the channel's pair: an extract with `pqCoseHex` removed is `pq-signature-missing` / `legacy-object`, and the same extract with `pqCoseHex: ""` is `pq-signature-missing` / `pq-absent`. |
| A4 | Cedulon | `auditHybrid` with `HybridRecordOptions` for A2, A3, and A6, and `strict` | each member present: a classic record is `pq-signature-missing` / `legacy-object` with the named `id`. With `strict`, a presented type without its member is `records.<member>` / `strict-unpaired`, before any verification. `records` on the input is `record-pairs-not-input`. A getter on a member of `records` is never called (call count 0), and the audit is `presented-object-malformed` / `hybrid-policy-invalid`. A type test: a holder presentation, a countersigned receipt, and a `HybridReceipt` compile in the `receipts` of `HybridRecordsAuditInput`, and the holder presentation still does not compile in `HybridAuditInput`. In the same type test a `HybridManifest` and a `SignedManifest` each compile as `manifest` of `HybridRecordsAuditInput`. A run test with a real hybrid manifest from `signHybridManifest` under `records.manifest`: it is accepted, and the classic audit checks its classic half under `manifestTrust`; the same input with the classic `SignedManifest` is `pq-signature-missing` / `legacy-object` with `id` `manifest`; with `strict` and no `records.manifest` it is `records.manifest` / `strict-unpaired`. The holder's audience, under `records.holder`: a real holder presentation with `presentationAudience` equal to its KBT's `aud` is accepted; with `presentationAudience` absent it is `pq-suite-mismatch` / `kbt-aud` with `id` `receipts[<i>].holder`; with a different `presentationAudience` it is the same finding. `holder: 1` is `hybrid-policy-invalid`. Each PQ hex member is charged to the hex budget. `audit(input, policy)` gives the 0.23.0 report on every 0.23.0 input whose policy `issuerId` holds no lone surrogate (A8 is the exception). |
| A5 | Cedulon | hybrid decision record; `DECISION_PROFILE` in `auditHybrid` | a decision audit through `auditHybrid` is refused today. Through `auditHybrid`: a spread copy of `DECISION_PROFILE` is `not-data`, and a plain copy is `hybrid-profile`. A classic decision record is `legacy-object`. `audit(input, policy)` still gives `not-data` for `DECISION_PROFILE` and `hybrid-profile` for a plain copy. |
| A6 | Cedulon | hybrid holder key: the AKP COSE_Key for ML-DSA-87; claim -71101 beside an unchanged `cnf`; the KBT label rule on the holder PQ half's own verification path; `HybridBlindedPresentation`; `signHybridHolderBlindedReceipt`, `presentHybridBlindedReceipt`, `verifyHybridHolderPresentation` | the new names. A presentation from `presentBlindedReceipt` is `pq-absent` under the new verifier. A credential without claim -71101 is `legacy-object`, also when the ML-DSA-87 key is a second `cnf` member. A claim -71101 holding an Ed25519 key is `holder-key`. The `cnf` of a credential from `signHybridHolderBlindedReceipt` has member 1 only. A holder PQ half by another ML-DSA key is refused. A holder PQ half whose payload is not the KBT's is `payload`. `holderPqCoseHex` on the wrapper is `wrapper-members`. Compatibility: `presentBlindedReceipt`, `verifyBlindedReceipt`, `verifyHybridBlindedReceipt`, `verifyHybridBlindedReceiptStructured`, and `audit` give the 0.23.0 result on a hybrid-holder credential and presentation. `verifyPqHalf(x, holderPolicy, "receipt", CTY_KBT)` on the holder PQ half still gives `pq-suite-mismatch` / `protected-label`. |
| A7 | Cedulon | `auditWindowsHybrid` with `HybridWindowsInput` and `HybridWindowInput`; the export of `HybridSpendReceipt` and `HybridSpendCheckpoint` | the new names. A type test: hybrid receipts, a holder presentation (`HybridBlindedPresentation` with `holderPqCoseHex`), checkpoints, anchor, and extracts in two windows compile under `HybridWindowsInput`, and `issuerTrust` does not. A run test with a real holder presentation, from `signHybridHolderBlindedReceipt` and `presentHybridBlindedReceipt`, in window 1 under `records.holder`: it is accepted, and the same presentation without `holderPqCoseHex` is `pq-signature-missing` / `pq-absent` with `id` `receipts[<i>].holder` and `window` 1. The same presentation with `presentationAudience` absent, and with a different `presentationAudience`, is `pq-suite-mismatch` / `kbt-aud` with `id` `receipts[<i>].holder` and `window` 1. A real hybrid manifest from `signHybridManifest` under `records.manifest` compiles as the run's `manifest`, is verified once for the run (counted), and is accepted; the classic `SignedManifest` there is one `legacy-object` finding with `id` `manifest`. A classic extract in window 2 under `records.rail` is `legacy-object` with `window` 2. Window 1 anchors on the last checkpoint that window 0 accepted. If that checkpoint is stripped of its PQ half, window 0 reports `pq-signature-missing` for it, and window 1 does not anchor on it. A checkpoint is verified once per run, counted. `erasurePolicy` on the input is `erasure-policy-not-input`. `auditWindows(input)` gives the 0.23.0 report on every 0.23.0 input. |
| A8 | Cedulon | `createHybridPolicy` refuses a lone surrogate in `issuerId` | `"\ud800"` and `"a\udc00b"` are accepted today (measured). After the part each is `hybrid-policy-invalid` / `issuer-id`, and so is a trailing high surrogate. A well-formed surrogate pair is still accepted. `audit(input, policy)` with such a policy is `presented-object-malformed` / `policy` / `hybrid-policy-invalid` after the part, and keeps its 0.23.0 report with a well-formed `issuerId`. `docs/UPGRADING.md` names `createHybridPolicy` and `audit(input, policy)` as the changed calls. |
| B1 | Cedulon | the shared `v2` base ("The shared `v2` base"): keys and pins, the file format with its three `expected` forms, the generator table, the `expected` script, recursive `checksum`, the differential test table, the reproducibility check, the CI rule. On that base: `interop/pq/v2` for the erasure and disclosure records, and `-record` | `verify -record erasure-record` is a usage error today. `v2/SHA256SUMS` is absent. The `v1/SHA256SUMS` digest is pinned. Each file's `expected` equals the reference result, and a changed `expected` fails. A file without `record`, `verify`, `input`, or `expected` fails. Regenerated bytes that differ from a byte-reproduced file fail. The eleven signer seeds give eleven distinct pairs. The `disclosure-record` files carry opening, roots, and held hashes. The argument table covers every `record` of the `v2` vectors, and a file whose `caller` lacks a member the table names, or carries one it does not name, fails. Every policy is built by `createHybridPolicy` from its reference; a JSON round trip of a built policy, passed to the verify function, is `hybrid-policy-invalid`. The `expected` comparison of the sealed form has both stages of item 5, and a file whose `plaintexts` or `receipts` differ from the reference fails. A missing Go under `CEDULON_REQUIRE_PQ=1` fails. |
| B2a | Cedulon | on the B1 base: the `dispute` subcommand and `v2/dispute` (after A1 and B1) | each file's stated report, in Go and in TypeScript |
| B2b | Cedulon | on the B1 base: the `sealed` subcommand with `crypto/hpke`, `v2/sealed`, A.6 in Go, and the `SetGlobalRandom` reproducibility measurement (after B1) | the A.6 known-answer test in Go first, with the per-open rule: a new `Recipient` and `Open(aad, ciphertext)` with the entry's `aad` for each independent open. Each sealed file's stated code, or its `receipts` and `plaintexts`. The positive test reads `v2/sealed/positive.json` from disk with `readPresentedJson`, builds the record facts from `verifyDisclosureRecordWithPair`, and opens both sealed objects: `ok`, two receipts equal to `receipts`, and each `openEncrypt0` plaintext equal to its entry. The same file with `e.record` passed as parsed is `disclosure-encoding` (the fourth revision's form, red). The measurement's result written into `v2/PROVENANCE.md`. |
| B3 | Cedulon | on the B1 base: `v2` for the records of A1 to A6 | each file's stated result, after A1 to A6 |
| D1 | Cedulon | draft-dogru-cedulon-core-09 carries the erasure record, the dispute records, and the sealed disclosure | a test that the revision has a section and the content type of each record fails today. `tests/draft-identity.test.ts` checks the revision's docname. |
| D2 | Cedulon | draft-dogru-cedulon-pq-hybrid-02: the hybrid signature of every record of part A, the hybrid holder key with claim -71101, the `issuerId` rule, `interop/pq/v2`. D2 chooses one of the two IANA options of "Hybrid holder key": -71101 stays a private-use label, or the draft requests a label from an assignable range of the CWT Claims registry and states the migration rule from -71101. The draft states the choice. | the same, after A1 to A8 and B1 to B3 |
| R1 | Cedulon | release 0.24.0; `README.md` and `docs/STATUS.md` link `cedulon-verifiers` | `docs/UPGRADING.md` 0.24.0 with the `issuerId` change, the new exports, version bump, the two links. The launchers `cedulon` and `cedulon-mcp` depend on `^0.23.0`, which does not accept 0.24.0 (`docs/UPGRADING.md:9-12`). A launcher release beside it is a separate publish. |
| V1 | `cedulon-verifiers` | regenerate `erasure-v1.json` from 0.23.0, generator in `npm run generate`, `SHA256SUMS`, the README sentence on notes | the regenerated ids, verdicts, and codes equal the draft's 75. A test fails when the `reference` block names `a4a5d45`. |
| V2 | `cedulon-verifiers` | `dispute-v1.json` in four verifiers | all four suites fail on the new file before the change |
| V3 | `cedulon-verifiers` | `sealed-v1.json`: Go, Rust, and Java now. Python when a maintained Python library offers the suite with `aad`, with no hand-written HPKE. The record of the part names, per language, the library version and the `Export` call. | in each language, the A.6 known-answer test first, with that language's per-open rule ("HPKE MLKEM1024-P384 in the four languages"), then every sealed case. Each language counts as verified only when its own suite passes. Until Python can open sealed objects, the README shows sealed support in Python as pending. V3 closes only when all four languages pass. |
| V4 | `cedulon-verifiers` | `hybrid-records-v1.json` from published 0.24.0 | the same, after R1 |
| VR1 | `cedulon-verifiers` | the next minor version of each `cedulon-verify` package, after V1 and V2: 0.2.0 on PyPI (from 0.1.3), crates.io (from 0.1.2), and Maven Central (from 0.1.1), and Go module v0.2.0 (from v0.1.4). It does not wait for V3. | each package's own release check |
| VR2 | `cedulon-verifiers` | the next minor version of the four packages after each later part closes: V4 after R1; V3 when all four languages pass, in the four packages at once | each package's own release check |

Order:

- These can start now: V1; V2; V3 in Go, Rust, and Java, which use
  published 0.23.0; A8; B1; D1.
- B1 comes before B2a, B2b, and B3. A1 also comes before B2a.
- A2, A3 and A6 come before A4, then A5, then A7.
- A1 to A6 come before B3.
- A1 to A8 and B1 to B3 come before D2, and D2 before R1.
- R1 comes before V4.
- VR1 comes after V1 and V2 and does not wait for V3.
- V3 in Python waits for a maintained library. V3 closes, and its VR2
  release follows, when all four languages pass.
- V4's VR2 release does not wait for V3 (decided question 4).

Mutations that must turn each part's tests red:

- accepting a classic record under a pair;
- comparing only the Ed25519 half;
- hashing the wrapper instead of the classic octets;
- reading a pair from the input;
- reading `recipientPolicy` from the dispute input instead of `trust`;
- calling a getter of `trust`, `roots`, or `records` instead of refusing
  it;
- checking `roots` itself as a `HybridPolicy`, or not checking one of
  its members;
- applying the KBT label rule in `verifyPqHalf`;
- in B1, passing a pin file object as a `HybridPin` without renaming
  its members;
- in B1, passing the parsed disclosure record to `openSealedDisclosure`
  instead of the facts built from `verifyDisclosureRecordWithPair`;
- in B1, comparing a sealed file's plaintexts against the first sealed
  object only, or with another object's `receiptHash`;
- in A4 and A7, keeping the inherited `manifest?: SignedManifest`;
- in A4 and A7, passing an `aud` other than `input.presentationAudience`
  to `verifyHybridHolderPresentation`;
- dropping `signature` from a hybrid extract;
- computing the extract pair digest over `body` instead of the anchored
  octets;
- accepting `holderPqCoseHex` on the wrapper;
- reading the holder's ML-DSA-87 key from `cnf` instead of claim -71101;
- anchoring window i on a checkpoint the hybrid layer refused in window
  i-1;
- running the profile identity check after the plain-data check;
- letting `strict` pass a presented type without its member;
- in Go, selecting the content type by role instead of by record;
- in Go, opening the first A.6 entry with an empty `aad`, or the second
  on the `Recipient` of the in-order check.

## Open questions

The three questions of the second revision are decided:

1. Python and V3. The Python verifier waits for a maintained library
   that offers HPKE MLKEM1024-P384 with `aad`. It does not build HPKE
   from `cryptography` primitives. Go, Rust, and Java go ahead. V3
   closes only when all four pass ("HPKE MLKEM1024-P384 in the four
   languages").
2. VR before V3 closes. V1 and V2 are published independently of V3,
   in VR1.
3. The disclosure record's 0.23.0 refusals, which differ from the
   erasure record's on the same changes, stay in 0.24.0. A change of
   disclosure behaviour waits for a version later than 0.24.0 ("`v2`
   vectors: each states its own result").

The questions of the third revision are decided, as its review
proposed:

4. V4 and V3. V4 is published after R1 and does not wait for V3.
   `hybrid-records-v1.json` holds no sealed case, so V4 does not depend
   on HPKE, which is the reason V1 and V2 do not wait either.
5. `dispute-trust-not-input` stays a refusal code of its own. It is not
   folded into `dispute-shape`: the dispute report carries a code and
   no detail (`packages/audit/src/dispute.ts:30-36`), so only a code of
   its own names the cause.
6. `heldReceiptHashes` stays in `HybridDisputeInput`, as in
   `DisputeInput`. The caller supplies it from the receipts it holds
   ("Dispute with a hybrid opening and retention").
7. The IANA question of claim -71101 is decided in D2, between the two
   options of "Hybrid holder key": keep -71101 as a private-use label
   below -65536, or request a label from an assignable range with a
   migration rule. A private-use value is not itself registered.
8. Until Python can open sealed objects, the `cedulon-verifiers`
   README shows sealed support in Python as pending. Each of Go, Rust,
   and Java counts as verified only when its own tests pass ("HPKE
   MLKEM1024-P384 in the four languages").

The questions of the fourth revision are decided, as its review
answers them:

9. `Decap` is required in TypeScript and optional in Go, Rust, and
   Java ("HPKE MLKEM1024-P384 in the four languages").
10. V3's record names, per language, the library version and the
    `Export` call it uses (the same section).
11. Unknown members of `trust`, `roots`, and `records` are refused, as
    `hybrid-policy-invalid`: the explicit contract of the new API
    ("Dispute with a hybrid opening and retention"; "Hybrid audit with
    record pairs, strict, and the decision profile").
12. The holder's `aud` in an audit is `input.presentationAudience`
    (A4, A7).

No question is open in this revision.
