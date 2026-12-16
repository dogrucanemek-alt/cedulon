# Optional SLH-DSA checkpoint signature

Input for a later draft. This note is not a posted draft.

A hybrid checkpoint carries an Ed25519 half and an ML-DSA-87 half
(`spec/draft-dogru-cedulon-pq-hybrid-01.md`). This note decides how it
can carry an optional third signature, made with SLH-DSA-SHA2-256s or
SLH-DSA-SHAKE-256s (FIPS 205), and how a verifier whose policy asks for
that signature checks it. It changes no code. Parts S1 to S6 at the end
build it.

Every statement about current behaviour cites a file and line at
`c82c81e`. "0.24.0" means the code at that commit. It is the 0.24.0 work
before its release, and its `package.json` files still say 0.23.0.
"Measured" means run on 15 December 2026 on one machine: Node 24.22.3
with OpenSSL 3.5.9 (`process.versions.openssl`), the OpenSSL command
line 3.5.8, and Go 1.27.5 linux/amd64. The packages were built from this
tree with `npm run build:packages`. "Measurements" at the end gives the
method. A number that was not measured is marked "not measured".

The two algorithm values are those of the individual draft
draft-dogru-cose-slh-dsa-256s-00: -65537 for SLH-DSA-SHA2-256s and
-65538 for SLH-DSA-SHAKE-256s, both private use. That draft's Security
Considerations state the rule this note follows. An optional signature
helps only a verifier whose policy requires it, and the policy and the
key come from the verifier's configuration, never from the object.

## Decisions in brief

| # | Question | Decision |
| --- | --- | --- |
| 1 | Where the signature lives | In a separate object, `CheckpointSlhSignature`, presented beside the hybrid checkpoint. The checkpoint stays byte for byte as 0.24.0 signs it. |
| 2 | What it signs, how it is bound | The classic payload. A protected label `cedulon-slh-pair` holds SHA-384 of the exact classic COSE_Sign1. |
| 3 | Algorithms and keys | -65537 and -65538, pure SLH-DSA, empty context. An AKP key with a 64-octet `pub`, pinned as SPKI in a new policy member `checkpointSlh`. A stated migration rule for assigned values. |
| 4 | Policy | Absent: no finding. `checkpointSlh.required` requires the signature. A present object that fails is refused even when not required. The existing five hybrid finding codes are used, with new `slh-` details only. |
| 5 | Production | `signCheckpointSlh(checkpoint, slhSigner)`, separate from `signHybridCheckpoint`. Measured cost and size below. |
| 6 | Vectors | `interop/pq/v2/checkpoint-slh`, written once by the TypeScript reference. Go checks everything except the SLH-DSA signature itself with its standard library. The signature check needs a separate implementation. |
| 7 | Parts | S1 to S6, each with its red-first tests and mutations. |

## 1. Where the third signature lives

### What 0.24.0 does with each placement

Measured. The call is listed with each row. In every audit row, the base
run already has one finding, `extract-scope-mismatch` on `windows`
(window 0 has no accepted extract, because no extract was presented).
"Adds" is relative to that run.

| Placement | Call | 0.24.0 result |
| --- | --- | --- |
| none (the hybrid checkpoint as signed) | `verifyHybridCheckpoint(cp, policy)` | `{ ok: true }` |
| new wrapper member `slhCoseHex` | `verifyHybridCheckpoint` | `pq-suite-mismatch` / `wrapper-members` |
| the same with `hybrid: 2` | `verifyHybridCheckpoint` | `pq-suite-mismatch` / `wrapper-version` |
| member on the inner classic checkpoint object | `verifyHybridCheckpoint` | `{ ok: true }` |
| member on the classic checkpoint | `verifyCheckpoint(classic, pinnedKey)` | `true`, and `checkpointHash` is unchanged |
| wrapper member, window checkpoint | `auditWindowsHybrid` | adds `pq-suite-mismatch` / `checkpoints[0]` / `wrapper-members`, window 0 |
| wrapper member, anchor | `auditWindowsHybrid` | adds `pq-suite-mismatch` / `anchor` / `wrapper-members`, no window |
| member on the inner classic object | `auditWindowsHybrid` | adds nothing |
| new member on a window, or on the run input | `auditWindowsHybrid` | adds nothing |
| new member in `records` | `auditWindowsHybrid` | `presented-object-malformed` / `records` / `hybrid-policy-invalid` |
| new member in the policy configuration | `createHybridPolicy` | `hybrid-policy-invalid` / `config-shape` |
| the same | `auditWindowsHybrid` | `presented-object-malformed` / `policy` / `hybrid-policy-invalid` |
| wrapper member | `checkHybridPresentedForm` | `unlisted-member` `slhCoseHex` on `checkpoints[0]` |
| member on the inner classic object | `checkHybridPresentedForm`, `checkPresentedForm` | `unlisted-member` `slhCoseHex` on `checkpoints[0]`, in both |
| new input member beside `checkpoints` | `checkHybridPresentedForm` | no problem |

The wrapper member is refused by the member loop of `openWrapper`
(`packages/cose/src/pq-cose.ts:556-561`):

```ts
const allowed = new Set(["hybrid", roleKey, "pqCoseHex"]);
for (const key of Object.keys(evidence)) {
  if (!allowed.has(key)) {
    return { ready: false, result: fail("pq-suite-mismatch", "wrapper-members") };
  }
}
```

A version other than 1 is refused three lines before it (`:550-552`).
Every hybrid checkpoint path in the audit opens the wrapper with the
same function through `verifyPqHalf` (`packages/audit/src/hybrid-audit.ts:1054`).
That covers the window checkpoints (`:1146`), the anchor (`:1160`), and
the wrapper bodies of inclusion receipts (`:1238`). The presented-form
checks list the members of the classic object, and an unlisted member
is a problem (`packages/audit/src/presented-form.ts:121`, `:305`).

### Options

1. A new member of the hybrid checkpoint wrapper. Every 0.24.0 hybrid
   verifier refuses a checkpoint that carries it, as a window
   checkpoint, as the anchor, and as an inclusion body. Suppose a signer
   adds the member to a checkpoint that 0.24.0 accepts today. That
   checkpoint keeps the same classic octets and the same
   `checkpointHash`, but 0.24.0 now refuses it. A version 2 wrapper is
   refused in the same way, as `wrapper-version`. Excluded: no
   checkpoint that 0.24.0 accepts today may become refused.
2. A member on the inner classic checkpoint object. This is the sibling
   form of the countersignature and the witness envelope
   (`packages/cose/src/pq-sibling.ts:10-14`). The 0.24.0 verifiers accept
   it, but both presented-form checks report `unlisted-member`. So a
   0.24.0 presented-form check of the same checkpoint goes from no
   problem to a problem. The member would also travel with the classic
   object wherever that object goes: the classic audit receives it by
   reference (`hybrid-audit.ts:1059-1061`), and every copy embedded as an
   inclusion body carries the 60,254 hex characters of section 5.
   Excluded.
3. A separate object that names the checkpoint by digest. This is the
   chosen option. The hybrid checkpoint does not change, and 0.24.0
   verifies it as it does today. A 0.24.0 audit that receives the new
   list as an input member adds no finding for it (measured above), so
   its findings are those of the run without the list. A 0.24.0 caller
   also cannot ask for the check by mistake. The configuration that asks
   for it is refused by the 0.24.0 `createHybridPolicy` as `config-shape`
   (`packages/cose/src/pq-policy.ts:202-207`), so a policy that requires
   the third signature never runs silently on a verifier that cannot
   check it.

### The object

```json
{ "slh": 1, "slhCoseHex": "<lowercase hex of an untagged COSE_Sign1>" }
```

In TypeScript: `type CheckpointSlhSignature = { slh: 1; slhCoseHex: string }`.

The object follows the rules of the hybrid wrapper
(`spec/draft-dogru-cedulon-pq-hybrid-01.md:256-286`). It has exactly
these two own enumerable string keys. An accessor is refused without
being called. Each member is read once as own data, and `slh` is the
number 1. A value that is not an object, an extra member, or an
accessor is `pq-suite-mismatch` / `slh-members`. An `slh` other than 1
is `pq-suite-mismatch` / `slh-version`. An `slhCoseHex` that is absent,
undefined, or empty is `pq-signature-missing` / `slh-absent`. An
`slhCoseHex` that is not a string is `pq-signature-bad` /
`slh-hex-type`.

The object names its checkpoint only through the signed digest in
`cedulon-slh-pair` (section 2). It has no unsigned locator: a verifier
finds the checkpoint from the signed digest, so a presented field that
no signature covers never selects the checkpoint.

## 2. What it signs and how it is bound

The signature is an untagged COSE_Sign1: a CBOR array of four items with
an empty unprotected map, as the PQ half is
(`spec/draft-dogru-cedulon-pq-hybrid-01.md:313-357`). Its payload is the
same octets as the classic payload, which the ML-DSA-87 half also
carries. The protected header carries:

- label 1 (`alg`): -65537 or -65538;
- label 3 (content type): `application/cedulon-checkpoint+cbor`;
- label 4 (`kid`): the leading 8 octets of SHA-256 of the SLH-DSA key's
  canonical SubjectPublicKeyInfo DER, the rule of the other two halves;
- the text label `cedulon-slh-pair`: an array of three items. They are
  the integer 1, the array `[-19, alg]` (where `alg` equals label 1),
  and SHA-384 of the entire presented classic COSE_Sign1, signature
  included. These are the original classic octets, not a re-encoding;
- optionally `crit` (label 2), under the rule of the PQ half.

Any other protected label is refused. `cedulon-slh-pair` is not an
integer label and cannot appear in `crit`, as for `cedulon-pair`.

The signature is pure SLH-DSA (FIPS 205), not HashSLH-DSA. It is made
over the COSE `Sig_structure` (RFC 9052, section 4.4) with empty
external additional authenticated data and an empty context string.
Measured for both parameter sets in Node: a signature made with the
context `"x"` does not verify with the empty context, and it verifies
with `"x"`. So the context is part of what verifies, and the empty
context is the rule.

The binding follows `cedulon-pair`. The pair label holds SHA-384 of the
classic octets (`pq-cose.ts:764-765`), and `pairProblem` checks its
shape, then the digest (`pq-cose.ts:893-909`). The new label is bound to
the classic octets only, for three reasons:

- The classic octets are the checkpoint's identity. `checkpointHash` and
  the chain links are computed from them
  (`spec/draft-dogru-cedulon-pq-hybrid-01.md:305-310`).
- ML-DSA-87 signing is hedged (`interop/pq/v2/PROVENANCE.md:20-23`), so
  one checkpoint can have two valid ML-DSA halves. An object bound to
  one of them would be refused next to the other.
- The value `[-19, alg]` names the octets the object is bound to and
  its own algorithm, as `[-19, -50]` does for the pair.

The verifier checks the object only after the hybrid checkpoint has
passed under the policy's pair. All three signatures are therefore over
one payload, and both bound halves name the same classic octets.

### Refusals of the object, in order

These checks run after the nine hybrid steps of
`spec/draft-dogru-cedulon-pq-hybrid-01.md:359-436`. A failure returns at
its step.

| Step | Check | Code | Detail |
| --- | --- | --- | --- |
| S1 | object shape (section 1) | as listed there | `slh-members`, `slh-version`, `slh-absent`, `slh-hex-type` |
| S2 | `slhCoseHex` longer than `HYBRID_HEX_MAX` (131072 UTF-16 code units, `pq-cose.ts:51`), before any scan | `pq-signature-bad` | `slh-hex-too-long` |
| S3 | hex characters | `pq-signature-bad` | `slh-hex-odd`, `slh-hex-not-lowercase`, `slh-hex-not-hex` |
| S4 | COSE decode, including the empty unprotected map | `pq-signature-bad` | `slh-` followed by the decoder's detail |
| S5 | profile: labels, then `alg` in {-65537, -65538}, then the content type, then payload equality, then the binding's shape, then its digest | `pq-suite-mismatch` | `slh-protected-label`, `slh-pair-missing`, `slh-alg`, `slh-content-type`, `slh-payload`, `slh-pair-value`, `slh-pair-digest` |
| S6 | no pinned SLH-DSA key with this `kid` | `issuer-key-mismatch` | `slh-kid` |
| S7 | the pinned key's parameter set is not the one `alg` names | `pq-suite-mismatch` | `slh-key-alg` |
| S8 | signature length other than 29,792 octets | `pq-signature-bad` | `slh-signature-length` |
| S9 | SLH-DSA verification fails or throws | `pq-signature-bad` | `slh-verify` |

Every detail of the object starts with `slh-`. That way a result names
the object even where no `id` does: `verifyHybridCheckpoint` returns a
code and a detail only.

## 3. Algorithms and keys

Measured with `generateKeyPairSync` and `KeyObject.export` in Node
24.22.3:

| | SLH-DSA-SHA2-256s | SLH-DSA-SHAKE-256s |
| --- | --- | --- |
| COSE `alg` (private use) | -65537 | -65538 |
| Node key type | `slh-dsa-sha2-256s` | `slh-dsa-shake-256s` |
| public key (`raw-public`) | 64 octets | 64 octets |
| JWK export | `kty` `AKP`, `alg` `SLH-DSA-SHA2-256s`, `pub` | `kty` `AKP`, `alg` `SLH-DSA-SHAKE-256s`, `pub` |
| SPKI DER | 82 octets | 82 octets |
| SPKI prefix before the 64 octets | `3050300b0609608648016503040318034100` | `3050300b060960864801650304031e034100` |
| PKCS#8 DER | 150 octets | 150 octets |
| signature | 29,792 octets | 29,792 octets |

The key is an AKP COSE_Key (kty 7) with `alg` and `pub` (label -1).
`pub` is 64 octets: PK.seed followed by PK.root. An SPKI built from the
18-octet prefix and the 64-octet `pub` imports in Node as the matching
key type (measured). Policy pins take the canonical SPKI, as PEM or
canonical padded base64, as `HybridPin` does (`pq-policy.ts:7-10`). The
AKP form is the one the draft and the vector pin files carry. Where a
file gives both forms, the verifier compares the AKP `pub` with the last
64 octets of the SPKI.

### The key role in the hybrid policy

```ts
type HybridSlhPin = { readonly slhDsaSpki: string };

type HybridPolicyConfig = {
  readonly mode: "hybrid";
  readonly issuerId: string;
  readonly receiptPairs: readonly HybridPin[];
  readonly checkpointPairs: readonly HybridPin[];
  readonly checkpointSlh?: {
    readonly pins: readonly HybridSlhPin[];
    readonly required?: true;
  };
};
```

`createHybridPolicy` (`pq-policy.ts:192-244`) adds `checkpointSlh` to
the allowed members of step 1 (`:202`). Without `checkpointSlh`, the
0.24.0 path runs unchanged: the same members, the same reads, the same
probe, and the same imports. With it, the checks run in this order:

1. After both pair roles (the 0.24.0 step 2), `checkpointSlh` is read
   once as own data. It must be a plain object with own data members
   `pins` and, optionally, `required`, and no other own enumerable
   string key. Anything else, including an accessor, which is not
   called, is `hybrid-policy-invalid` / `slh-config`. A `required` that
   is not the literal `true` is `hybrid-policy-invalid` /
   `slh-required`.
2. `pins` holds 1 to 32 entries (`HYBRID_PAIR_MAX`, `pq-policy.ts:5`).
   Otherwise it is `hybrid-pin-invalid` / `slh-pin-count`. Each entry
   has exactly one own member, `slhDsaSpki`; otherwise it is
   `slh-pin-members`. Each value is the canonical SPKI of one of the two
   parameter sets, within the pin bounds; otherwise it is `slh-spki`.
   Two different DERs with the same `kid` are `slh-kid-ambiguous`. The
   same DER may repeat, as for pairs.
3. After the ML-DSA-87 verification probe (the 0.24.0 step 3), an
   SLH-DSA verification probe runs for each configured parameter set.
   A failure is `pq-unsupported-runtime` / `slh-runtime`, and no SLH
   pin is imported.
4. The SLH pins are imported. A native key type other than the expected
   one is `hybrid-pin-invalid` / `slh-spki-type`.

The policy holds the SLH keys in its private pin map, beside the pairs
(`pq-policy.ts:75`). It does not expose them, and `classicIssuerKeys` is
unchanged. The role is a role of its own. An SLH key never verifies an
Ed25519 or ML-DSA-87 half, and a pair key never verifies an SLH object.
The role covers checkpoints only. Receipts get no third signature in
this note.

On the audit entry these refusals are reported as the 0.24.0 refusals
are (`packages/audit/src/index.ts:2962-2967`).
`hybrid-pin-invalid` becomes `trust-key-unreadable` / `issuer` /
`hybrid-pin-invalid`. `hybrid-policy-invalid` becomes
`presented-object-malformed` / `policy` / `hybrid-policy-invalid`.
`pq-unsupported-runtime` keeps its code.

Runtimes: Node 24.22.3 generates, signs, and verifies both parameter
sets (measured). Other Node versions were not measured. The probe of
step 3 refuses a runtime that cannot verify.

### Migration when IANA assigns values

-65537 and -65538 are in the private-use range, which IANA never
assigns, so neither value can come to mean another registered
algorithm. Another deployment may use the same private values for
something else. For that reason the content type and the pinned key
also decide (S5, S7). The rule:

1. Until IANA assigns values, signers write -65537 or -65538. Verifiers
   accept exactly these two.
2. The release that adopts the assigned values makes signers write the
   assigned value. Verifiers of that release and later ones accept, for
   each parameter set, both its assigned value and its private-use
   value, with no end date. A checkpoint stays evidence for years, and
   its issuer may no longer be able to sign it again.
3. The `alg` inside `cedulon-slh-pair` must equal label 1. An object
   that mixes an assigned value and a private-use value is
   `slh-pair-value`.
4. The pin and the `kid` do not change, because the SPKI identifies the
   parameter set by its NIST object identifier (the prefixes above), not
   by the COSE value.
5. The vectors gain files with the assigned values in the adopting
   release. The private-use files stay.

## 4. Policy

| Policy | Object | `verifyHybridCheckpoint` | Audit |
| --- | --- | --- | --- |
| no `checkpointSlh` | any, or none | not read; the 0.24.0 result | not read; the 0.24.0 report |
| `checkpointSlh`, not required | absent | `{ ok: true }` | no finding |
| | valid | `{ ok: true }` | no finding |
| | fails S1 to S9 | that refusal | that finding on the object; the checkpoint stays accepted |
| `checkpointSlh`, `required: true` | absent | `pq-signature-missing` / `slh-absent` | `slh-absent` on the checkpoint, which is refused |
| | valid | `{ ok: true }` | no finding |
| | fails S1 to S9 | that refusal | that finding on the object, and `slh-absent` on the checkpoint, which is refused |

When the third signature is not required, a refused object leaves its
checkpoint accepted. The audit does the same with a refused
countersignature: it is reported, and a receipt that its own pair
accepted stays (`hybrid-audit.ts:1121-1131`). The finding stays in the
report, and the guarantee rule of `index.ts:3092` applies to it as to
every other hybrid finding.

A verifier with no `checkpointSlh` cannot tell a valid object from an
invalid one, so it does not read the object. Its report is then the
0.24.0 report, as the rule for callers who do not use a new feature
requires.

### `verifyHybridCheckpoint`

`verifyHybridCheckpoint(evidence, policy, slh?)` (`packages/checkpoint/src/checkpoint.ts:985-989`)
gains an optional third argument. The argument is read once, and only
when the policy has `checkpointSlh`. Steps S1 to S9 run after the nine
hybrid steps. Success stays `{ ok: true }`. Under a policy that requires
the signature, the two-argument call is `slh-absent`, so a caller that
does not know about the new argument fails closed.

The requirement belongs to the policy, not to an option of each call,
so that every hybrid checkpoint path that takes the policy applies it:
`verifyHybridCheckpoint`, `auditHybrid`, and `auditWindowsHybrid`
(window checkpoints, the anchor, and inclusion bodies).
`signHybridCheckpoint` builds its own self-check policy without
`checkpointSlh` (`checkpoint.ts:961-966`) and does not change.
`verifyPqHalf` (`pq-cose.ts:409-437`) does not change either: it answers
the ML-DSA-87 question only. The audit calls the SLH check as a separate
function in `@cedulon/cose`, which `verifyHybridCheckpoint` also calls,
so there is one reading and one set of refusals.

### The audit

Input members. Each is read only when the policy has `checkpointSlh`,
as own data of the copy the layer already makes:

- `HybridWindowInput.checkpointSlh?: CheckpointSlhSignature[]`, the
  objects for that window's checkpoints (`hybrid-audit.ts:1341-1345`);
- `HybridWindowsInput.anchorCheckpointSlh?: CheckpointSlhSignature`,
  for `anchorCheckpoint` (`:1348-1353`);
- `checkpointSlh?` and `anchorCheckpointSlh?` on
  `HybridRecordsAuditInput` for `auditHybrid` (`:106-118`).

Phase (a) of `prepareHybridWindowsLayer` (`hybrid-audit.ts:1473`), only
when `checkpointSlh` is configured:

- A window's `checkpointSlh` is absent or a list. Another value is
  refused as the layer refuses a window's `checkpoints` that is not a
  list, with the member's name.
- A list holds at most `AUDIT_MAX_CHECKPOINTS` entries (256,
  `index.ts:2688`). The bound is checked before element 0 is read. A
  longer list throws `audit-too-large`, as the checkpoint bound does.
- Each `slhCoseHex` that is a string is charged to the run's hex budget
  (`HYBRID_AUDIT_HEX_BUDGET`, `hybrid-audit.ts:41`) in the same pass.

Phase (b), for each window in order: its receipts, its checkpoints
(`judgeCheckpoints`, `hybrid-audit.ts:1138`), its SLH objects, then its
extract. The anchor's object follows `judgeAnchor` (`:1155`). For each
object j:

1. S1 to S5 give the digest. The window's index by SHA-384 of the
   classic octets of its accepted checkpoints is built once, and only
   when objects are presented or the signature is required. An object
   whose digest names no accepted checkpoint of its own window is
   `pq-suite-mismatch` / `slh-pair-digest`.
2. Two or more objects with different `slhCoseHex` that name the same
   checkpoint are each `pq-suite-mismatch` / `slh-duplicate`, and none
   of them is verified. Identical `slhCoseHex` strings count as one
   object: they are not `slh-duplicate`, and the object is verified
   once. Each index where it appears keeps its own result: an object
   that fails has its finding at every one of those indexes, and a
   valid object that is repeated adds no finding. So the result does
   not depend on the order of the list.
3. S6 to S9 run under the policy's SLH pins. Each object is verified
   once per run: the verdict is kept under the policy, the classic hex,
   and the SLH hex, as `pqVerdicts` keeps the ML-DSA-87 verdicts
   (`hybrid-audit.ts:191-211`).
4. When the signature is required, each accepted checkpoint of the
   window that has no accepted object is `pq-signature-missing` /
   `slh-absent`. It is removed from the window's accepted checkpoints
   and from their hexes. It is then not handed to the classic walk, and
   the next window does not anchor on it. This is the rule for a
   checkpoint stripped of its PQ half
   (`spec/notes/design-hybrid-records-and-vectors.md:2631`).
5. When the signature is required, an inclusion receipt's wrapper body
   (`hybrid-audit.ts:1233-1256`) is accepted only if its classic octets
   are those of a checkpoint that the run accepted with its object.
   Otherwise it is `pq-signature-missing` / `slh-absent`. When the
   signature is not required, inclusion bodies are judged as in 0.24.0.

Where `auditWindowsHybrid` reports each finding:

| Finding | `id` | `window` |
| --- | --- | --- |
| an object of window k refused at S1 to S9, or as `slh-duplicate` | `checkpointSlh[j]` | k |
| a checkpoint of window k without an accepted object, when required | `checkpoints[i]` | k |
| the anchor's object refused | `anchorCheckpointSlh` | none, as the anchor's own findings (measured above) |
| the anchor without an accepted object, when required | `anchor` | none |
| an inclusion body without one, when required | `inclusionReceipts[i].checkpoint` | none |

Order within a window: the 0.24.0 findings of its receipts and
checkpoints come first. Then the object findings follow in index order
j, then `slh-absent` in checkpoint index order i, then the extract
findings. In the run, the anchor's SLH findings come right after the
anchor's own findings (the `anchor` role of `orderRunFindings`,
`hybrid-audit.ts:1192`).

All codes are the five hybrid finding codes
(`hybrid-audit.ts:148-152`), which `hybridFindingOf` maps unchanged
(`:579-594`). No code is added to `FINDING_CODES` (`index.ts:190-294`).
The JSON schema enum and `docs/FINDING_OBJECT.md` therefore do not
change. The new values are details only.

## 5. Where it is produced

In `@cedulon/cose`:

- `type SlhSigner = { readonly alg: -65537 | -65538; readonly publicKeyPem: string; sign(bytes: Uint8Array): Uint8Array }`.
- `pemSlhSigner(privateKeyPem, publicKeyPem)` accepts a `PRIVATE KEY`
  PEM whose DER is the 150-octet PKCS#8 of one parameter set. The text
  is at most 512 characters, checked before import. The imported type
  must be the parameter set that `alg` names, and the derived SPKI must
  equal the supplied public key. The thrown names are those of
  `pemPqSigner`: `cose-key-type` and `cose-key-mismatch`.
- `signSlhCoseSign1(classicCoseBytes, slhSigner, expectedContentType)`
  follows `signPqCoseSign1` (`pq-cose.ts:917-935`). It reads the
  classic payload with the checks of `classicPayload` (`:994-1012`) and
  computes SHA-384 of the classic octets. It then calls the signer,
  which must return 29,792 octets (otherwise `slh-signer-failed`), and
  returns the object only after the signature verifies under the
  declared key.

In `@cedulon/checkpoint`:
`signCheckpointSlh(checkpoint: HybridCheckpoint, slhSigner: SlhSigner): CheckpointSlhSignature`.
It opens the wrapper with the 0.24.0 opener and signs the classic
octets. The pair is not verified, because no policy is given. The
returned object's SLH signature has been verified, and the hybrid
checkpoint is not changed.

It is not a fourth parameter of `signHybridCheckpoint`, for three
reasons:

- That function's return type, `HybridCheckpoint`
  (`checkpoint.ts:936-940`), would change.
- A synchronous signing takes 584 or 1,159 ms (below), and that blocks
  the event loop.
- A separate call lets an issuer add the third signature later, or in a
  worker, to checkpoints already published, without changing them.

### Cost on this machine

Medians are measured: 11 signings and 101 verifications of one
checkpoint's `Sig_structure`, every call counted, with no warm-up call
left out.

| Algorithm | sign, median of 11 (min to max) | verify, median of 101 (min to max) |
| --- | --- | --- |
| SLH-DSA-SHA2-256s | 583.58 ms (572.12 to 629.98) | 0.754 ms (0.711 to 1.108) |
| SLH-DSA-SHAKE-256s | 1,158.68 ms (1,153.17 to 1,228.74) | 1.621 ms (1.549 to 1.714) |
| ML-DSA-87, for comparison | 0.734 ms | 0.242 ms |
| Ed25519, for comparison | 0.035 ms | 0.100 ms |

The ML-DSA-87 and Ed25519 rows sign the same payload under a protected
header that is an empty map. They are a scale only. From these
medians, an SLH-DSA-SHA2-256s verification costs 3.1 times an ML-DSA-87
verification, and an SLH-DSA-SHAKE-256s verification 6.7 times. A window
of 256 checkpoints adds 193.0 ms (SHA2) or 415.0 ms (SHAKE) of
verification. These are products of the medians; no such run was
timed.

### Size per checkpoint

Measured on the hybrid checkpoint of epoch 1 over one receipt
(classic COSE_Sign1 318 octets, payload 195 octets):

| Item | Size |
| --- | --- |
| hybrid checkpoint as JSON text, without the third signature | 11,023 characters, of which `pqCoseHex` is 9,904 |
| SLH protected header | 131 octets |
| SLH COSE_Sign1 (either parameter set) | 30,127 octets: signature 29,792, payload 195, header 131, CBOR framing 9 |
| `slhCoseHex` | 60,254 characters |
| the separate object as JSON text | 60,279 characters, 5.47 times the hybrid checkpoint |

From these sizes:

- `slhCoseHex` fits the per-envelope cap `HYBRID_HEX_MAX` of 131,072.
- One object as its own JSON text fits `PRESENTED_JSON_MAX_BYTES`
  (262,144, `packages/cose/src/presented-json.ts:10`). One JSON text
  cannot hold five such objects.
- The run's hex budget of 67,108,864 characters holds 1,113 objects on
  their own. Counting each checkpoint's own hex as well (636 + 9,904 +
  60,254 = 70,794 characters), it holds 947 SLH-signed checkpoints per
  run. A run above that is `audit-too-large`.
- One window at the 256-checkpoint bound uses 18,123,264 characters.

## 6. Vectors and independent checking

The directory is `interop/pq/v2/checkpoint-slh/`, with `record`
`checkpoint-slh` and `verify` `verifyHybridCheckpoint`. Each file uses
the `v2` format: `record`, `verify`, `input` with `caller` and
`evidence`, and `expected`. The evidence is
`{ checkpoint, slh? }`. The caller's policy is
`{ issuerId, pins: ["issuer"], slhPins?, slhRequired? }`. B1's argument
table gains `slhPins` and `slhRequired` for this record.

| File | Policy | Object | `expected` |
| --- | --- | --- | --- |
| `positive-sha2.json` | `slhPins: ["issuer-slh-sha2"]` | valid, -65537 | accepted |
| `positive-shake.json` | `slhPins: ["issuer-slh-shake"]` | valid, -65538 | accepted |
| `absent.json` | SHA2 pin, not required | none | accepted |
| `unconfigured.json` | no `slhPins` | the object of `positive-sha2.json` with one signature octet changed | accepted: not read |
| `neg-required-absent.json` | SHA2 pin, `slhRequired: true` | none | `pq-signature-missing` / `slh-absent` |
| `neg-signature-sha2.json` | SHA2 pin, not required | one signature octet changed | `pq-signature-bad` / `slh-verify` |
| `neg-signature-shake.json` | SHAKE pin, not required | one signature octet changed | `pq-signature-bad` / `slh-verify` |
| `neg-wrong-key.json` | SHA2 pin | signed by `other-slh-sha2` | `issuer-key-mismatch` / `slh-kid` |
| `neg-key-alg.json` | SHA2 pin | `alg` -65538 under the SHA2 key's `kid` | `pq-suite-mismatch` / `slh-key-alg` |
| `neg-pair-digest.json` | SHA2 pin | bound to another checkpoint's classic octets | `pq-suite-mismatch` / `slh-pair-digest` |
| `neg-pair-value.json` | SHA2 pin | `[-19, -65538]` in the label, `alg` -65537 | `pq-suite-mismatch` / `slh-pair-value` |
| `neg-payload.json` | SHA2 pin | payload of another checkpoint, digest of this one | `pq-suite-mismatch` / `slh-payload` |
| `neg-signature-length.json` | SHA2 pin | 29,791 signature octets | `pq-signature-bad` / `slh-signature-length` |
| `neg-members.json` | SHA2 pin | an extra member | `pq-suite-mismatch` / `slh-members` |

Keys. Each SLH key is derived from three labels:
`cedulon-pq-v2 <signer> <parameter set> sk.seed`, `... sk.prf`, and
`... pk.seed`, each hashed with SHA-256. The 96 octets go to
`openssl genpkey -algorithm SLH-DSA-SHA2-256s -pkeyopt hexseed:<96 octets>`
(or `SLH-DSA-SHAKE-256s`). Measured with the OpenSSL 3.5.8 command line:

- Two runs with one seed give the same key.
- The PKCS#8's 128 private octets are SK.seed, SK.prf, PK.seed, and
  PK.root, in that order.
- The public key is PK.seed followed by PK.root.
- Node imports the key.

`pins/issuer-slh-sha2.json`, `pins/issuer-slh-shake.json`, and
`pins/other-slh-sha2.json` each hold `slhDsaSpkiPem` and
`akpCoseKeyHex`. `PROVENANCE.md` lists the labels and the SHA-256 of
each SPKI DER, as it does for the pairs.

Signatures. Node's SLH-DSA signing is hedged: 11 signatures of one
message under one key were 11 distinct values (measured). The OpenSSL
3.5.8 command line with `-pkeyopt deterministic:1` produced a signature
that neither `openssl pkeyutl -verify` (exit status 1) nor Node
verifies. A default signature from the command line verifies in both.
No reproducible SLH-DSA signature is therefore available on this
machine. The files are written once by a Node script, which writes only
a file that is absent, as `node-positive.json` is written
(`interop/pq/v2/PROVENANCE.md:20-23`). They are pinned in `SHA256SUMS`
and have the reproducibility class of `node-positive.json`: verified,
not regenerated. The hybrid checkpoint inside them is signed by Node
with the `v2` `issuer` pair from its seeds. `expected` is written by
`tools/pq-interop/v2-expected.ts` from the TypeScript reference.

### The Go runner

The Go standard library has no SLH-DSA. Measured with Go 1.27.5:
`go list std` names no package containing `slh`, and
`go doc crypto/slhdsa` exits 1 with "not in std".
`x509.ParsePKIXPublicKey` refuses both SPKIs with
"x509: unknown public key algorithm".

With the standard library, `verify -record checkpoint-slh` can check
every step except S9:

- the object's members, version, and hex;
- the COSE decode, the labels, `alg`, the content type, and payload
  equality;
- the shape of `cedulon-slh-pair` and its SHA-384 digest
  (`crypto/sha512`);
- the `kid` as SHA-256 of the SPKI DER (`crypto/sha256`), reading the
  SPKI by its two fixed 18-octet prefixes instead of `crypto/x509`;
- that the AKP `pub` equals the SPKI's last 64 octets;
- the key's parameter set against `alg`, and the signature length;
- the absent and required outcomes.

That decides every file except the four whose result depends on S9:
`positive-sha2.json`, `positive-shake.json`, `neg-signature-sha2.json`,
and `neg-signature-shake.json`. For those four, the runner exits with a
new status, 3: structure checked, SLH-DSA signature not checked. The
0.24.0 runner's statuses are 0, 1, and 2. The differential test accepts
status 3 for those four files only, and only when `CEDULON_REQUIRE_SLH`
is unset. With `CEDULON_REQUIRE_SLH=1`, status 3 fails, as a missing Go
fails under `CEDULON_REQUIRE_PQ=1`.

Checking S9 needs a separate SLH-DSA implementation, for example the
`sign/slhdsa` package of `github.com/cloudflare/circl`. This note did not
fetch or test it: the Go module cache on this machine is empty, and the
runner is built with `GOPROXY=off` from the standard library only
(`interop/pq/v2/PROVENANCE.md:9-10`). The check would live in a separate
Go module, so that the existing runner keeps that rule, with the
dependency pinned and vendored so that `GOPROXY=off` still builds. The
`openssl` command line is not an independent check: Node 24.22.3 uses
OpenSSL 3.5.9, and the command line is OpenSSL 3.5.8, the same
implementation family.

## 7. Parts and order

Each part is one reviewable change. Each new test is red on the base
before the part's change.

| Part | Content | Tests red first | Mutations that must turn them red |
| --- | --- | --- | --- |
| S1 | `@cedulon/cose`: `CheckpointSlhSignature`, the SLH-DSA SPKI kinds, `checkpointSlh` in `HybridPolicyConfig` and `createHybridPolicy`, the SLH probe, the object check S1 to S9, `SlhSigner`, `pemSlhSigner`, `signSlhCoseSign1` | The new names are not exported. A configuration with `checkpointSlh` is `config-shape` today (measured) and is accepted after the part. Each policy refusal has its detail: `slh-config`, including a getter on `checkpointSlh`, `pins`, or `required` that is never called (count 0); `slh-required` for `required: "yes"`; `slh-pin-count` for 0 and 33 pins; `slh-spki` for an Ed25519 or ML-DSA-87 SPKI; `slh-kid-ambiguous` through the kid seam. Each of S1 to S9 has one input that reaches it. A signature made with context `"x"` is `slh-verify`. A configuration without `checkpointSlh` gives the same reads (counted) and the same policy behaviour as 0.24.0. | accepting a `required` other than `true`; skipping the digest compare; hashing the wrapper or the object instead of the classic octets; selecting the key by `kid` without checking its parameter set; accepting 29,791 octets; signing or verifying with a non-empty context; reading a key from the object |
| S2 | `@cedulon/checkpoint`: `verifyHybridCheckpoint(evidence, policy, slh?)`, `signCheckpointSlh` | The new name is not exported. Under a required policy, the two-argument call is `slh-absent`. Under a policy without `checkpointSlh`, the third argument is never read (getter count 0), and the result equals the 0.24.0 result on the same inputs. A signed object verifies. After `signCheckpointSlh`, `coseHex`, `pqCoseHex`, and `checkpointHash` are unchanged. Checkpoint A's object presented with checkpoint B is `slh-pair-digest`. With `pqCoseHex` stripped and a valid object, the result is `pq-signature-missing` / `pq-absent`: the pair comes first. A signer callback returning 29,791 octets throws `slh-signer-failed`. | running the SLH check before the pair; accepting an absent object under a required policy; reading the argument without `checkpointSlh`; binding to `pqCoseHex` |
| S3 | `@cedulon/audit`: the input members, phases (a) and (b), and the findings of section 4, in `auditHybrid` and `auditWindowsHybrid` | A type test: `checkpointSlh` compiles in `HybridWindowInput`, and `anchorCheckpointSlh` in `HybridWindowsInput`. A run of three windows where window 1's object fails, not required: one finding `checkpointSlh[0]`, window 1, and the checkpoint stays. The same run, required: also `slh-absent` on `checkpoints[0]`, window 1, and window 2 does not anchor on it. An anchor object; an inclusion body under a required policy; `slh-duplicate`; a list of 257 entries is `audit-too-large` with a getter at index 0 never called; the hex budget is charged; each object is verified once per run (counted); reversing a list gives the same verdicts. Without `checkpointSlh`, the report equals the base build's report on the same inputs, with and without the lists, compared as `tests/audit-windows-v0230.test.ts` compares with 0.23.0. | anchoring on a checkpoint refused for `slh-absent`; dropping the finding when not required; refusing the checkpoint when not required; matching an object against another window's checkpoints; verifying an object twice; reading the lists without `checkpointSlh`; bounding after element 0 is read |
| S4 | `interop/pq/v2/checkpoint-slh`, the pin files, `PROVENANCE.md`, `SHA256SUMS`, the Node writer, `v2-expected.ts`, Go `verify -record checkpoint-slh` with status 3 | `verify -record checkpoint-slh` is a usage error on the base (measured: `unknown -record "checkpoint-slh"`, exit status 2). Each file's `expected` equals the reference, and a changed `expected` fails. The Go result matches `expected` on the ten files it decides, and is status 3 on the four others. With `CEDULON_REQUIRE_SLH=1`, status 3 fails. Each pin file's AKP `pub` equals its SPKI tail. | Go hashing the object instead of the classic octets; Go skipping the SPKI prefix check; Go exiting 0 instead of 3 for an unchecked signature; the differential test accepting 3 under `CEDULON_REQUIRE_SLH=1` |
| S5 | the Go S9 check in a separate module, after the decision on the dependency | The four S9 files are status 3 without the module, then 0 or 1 with `slh-verify` as `expected` states. | verifying with a non-empty context; HashSLH-DSA instead of pure SLH-DSA; skipping the verification call |
| S6 | the draft text: the object, the binding, the policy, the migration rule, the vectors | A test that the revision names `cedulon-slh-pair`, -65537, -65538, and the `slh-` details fails today. `tests/draft-identity.test.ts` checks the docname. | none: text only |

Order:

- S1, then S2, then S3.
- S4 after S2, because `expected` needs the reference. S5 after S4.
- S6 after S1 to S4.
- S3 changes the files that parts A4 and A7 of
  `spec/notes/design-hybrid-records-and-vectors.md` built, and starts
  after them.

## Open questions

1. A verifier without `checkpointSlh` does not read presented objects
   (section 4). Should it instead refuse them as unverifiable? This note
   keeps the 0.24.0 report for such a caller.
2. Should `strict` refuse presented objects when the policy pins no SLH
   key? This note leaves `strict` unchanged.
3. The Go S9 check needs a third-party module. Should it go into a
   separate, vendored module in this repository, or wait for
   `cedulon-verifiers`?
4. Should S6 be part of draft-dogru-cedulon-pq-hybrid-02 (part D2), or
   of the individual SLH-DSA draft?
5. The migration rule keeps the private-use values accepted with no end
   date. Should a later release be able to refuse them?

## Measurements

The measurement code imports the built packages and
`tests/helpers/pq-audit-corpus.ts`. `roles()` gives the keys, and
`openedWindow(keys)` gives a hybrid receipt, an anchor, and the
checkpoint of epoch 1. The placement rows of section 1 call
`verifyHybridCheckpoint`, `verifyCheckpoint`, `checkpointHash`,
`auditWindowsHybrid`, `createHybridPolicy`, `checkHybridPresentedForm`,
and `checkPresentedForm` on copies of those objects with the named
member added (value `"00"`). The windows input is
`{ windows: [{ receipts: [receipt], checkpoints: [checkpoint] }], anchorCheckpoint: anchor }`.

The SLH-DSA rows use `generateKeyPairSync("slh-dsa-sha2-256s")` and
`generateKeyPairSync("slh-dsa-shake-256s")`. They sign
`sigStructure(header, payload)`, where `payload` is the checkpoint's
classic payload and `header` is the protected header of section 2.
Each signing and verification is timed with `process.hrtime.bigint()`:
11 calls of `sign(null, tbs, privateKey)` and 101 calls of
`verify(null, tbs, publicKey, signature)`. The median is the middle of
the sorted values. Sizes come from `encodeCoseSign1` with that header
and signature.

The key derivation and command-line signing rows use
`openssl genpkey -algorithm <set> -pkeyopt hexseed:<96 octets>`, then
`openssl pkeyutl -sign -rawin`, with and without
`-pkeyopt deterministic:1`, and `openssl pkeyutl -verify -rawin`. The
Go rows use `go list std`, `go doc crypto/slhdsa`, and a program that
calls `x509.ParsePKIXPublicKey` on both SPKIs. Every command exited 0,
except `go doc crypto/slhdsa` and the failed verification, which exited
1.

## Binding decisions after the independent review

The review of this note found no blocker and three gaps. These sentences
bind the parts; where they differ from the sections above, they win.

1. Without `checkpointSlh`, generic input validation MUST remain
   unchanged and no SLH-specific processing SHALL occur: the input walk
   that checks every member as data (`hybrid-audit.ts:464-495,907`)
   keeps its current result, including `not-data` with no getter call.
   When `checkpointSlh` is configured, the length of the SLH object list
   MUST be checked against its bound before any element is inspected,
   so that `audit-too-large` comes before any element read.
2. The audit MUST distinguish provisional PQ-layer acceptance from final
   checkpoint acceptance. Final acceptance requires the classic
   verification that the classic walk performs, the ML-DSA-87 half, and
   every signature the policy requires. The SLH check runs on a
   checkpoint the PQ layer accepted; its result counts only when the
   classic walk also accepts that checkpoint.
3. The hybrid overload of `audit(input, policy)` MUST enforce
   `checkpointSlh` under the same rules as `auditHybrid`, and its input
   type MUST expose the corresponding evidence members. It uses the same
   `runHybridAudit` path (`index.ts:2976-3039`); S3 tests both entries.
4. An optional SLH object that is present and fails leaves the
   checkpoint in place, and the report is `ok: false` with
   `guarantee: "conditional"`.
5. The binding by SHA-384 of the exact classic COSE bytes is deliberate.
   The same classic checkpoint may be presented with different valid
   ML-DSA-87 signatures. The binding gives no uniqueness of time or of
   presentation.
6. A test that expects `slh-pair-digest` uses the same payload in both
   objects; with different payloads the first refusal is `slh-payload`.
7. The migration rule keeps the private-use values accepted. It states
   nothing about later releases.
8. The open questions are decided: a verifier without `checkpointSlh`
   does not read presented objects and keeps its 0.24.0 report; `strict`
   is unchanged; the Go S9 check lives in a separate module in this
   repository that vendors `github.com/cloudflare/circl` v1.6.5, so the
   main Go runner keeps the standard library only; S6 goes into
   draft-dogru-cedulon-pq-hybrid-02, and the COSE algorithm
   registrations stay in the separate individual draft.
9. Parts, as split after the review: S1a (policy and key: the SPKI
   kinds, `checkpointSlh` in `HybridPolicyConfig` and
   `createHybridPolicy`, the SLH probe), S1b (the object and its
   signatures: `CheckpointSlhSignature`, the checks S1 to S9,
   `SlhSigner`, `pemSlhSigner`, `signSlhCoseSign1`), S2, S3a (input
   members and bounds, both audit entries), S3b (decision and report),
   S4a (vectors and the Node writer), S4b (the Go checks without S9),
   S5 (the Go S9 module), S6 (draft text, with a test that the
   normative text names `cedulon-slh-pair`, -65537, -65538 and every
   `slh-` detail).
