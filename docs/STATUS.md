# Status

`npm run test:pre-release` is green on three hosted runners, where CI
runs the full pre-release suite as a non-root user and asserts every case:
433 of 433, none skipped, on Linux, macOS and Windows alike, at commit
448ef39 on 31 August 2026. `npx tsc --noEmit` is silent; `npm run audit`
exits 0 and the four bypass demos fail as designed. The four POSIX-mode
cases that used to skip on Windows now measure the DPAPI wrap of the
issuer key on that host, and the hosted Windows runner may create
symbolic links, so nothing skips there; on a Windows machine without that
privilege the four symbolic-link cases skip with a stated reason rather
than returning silently, so a local green run names what it did not
cover. The CI sentence above is the last hosted count; it is not restated
as a new total here. Between a version bump and its publish,
`npm run test:all` also carries one deliberate red - the gate that
refuses to call a prepared version published; `npm run
test:pre-release` is the green one until the publish. `docs/RUN_AS_VERIFIER.md`
carries the exact output of each demo, and part of the suite checks that file
against what the commands actually print.

Those demos run on fixtures. `npm run demo:live` does not: it reads a real
Base Sepolia USDC window over an RPC endpoint and reconciles it against a
receipt chain. A 128-settlement window was read from the live chain and every
one of the 128 came back as `settlement-without-receipt`, at
`guarantee	conditional` - a chain read is not a signed extract from the rail
operator. That is the whole of what runs against a real rail today: reading.
Nothing here holds a wallet or signs a transaction.

`draft-dogru-cedulon` is posted on the IETF datatracker through `-09`
(6 September 2026; `-08` was 2 September), alongside the companion decision profile,
`draft-dogru-cedulon-decision-profile-04` (5 October 2026), and the two
`-00` direction seeds. The split family is posted as well:
`draft-dogru-cedulon-core`, `-checkpoint` and `-threats` at `-00` on
17 September 2026, the core at `-01` on 22 September 2026, which is
the revision that first names the second implementation, and the core at
`-02` on 30 September 2026 (datatracker date, submission 169737), which
moves that entry to Verax 0.4.1. The posted `-01` bytes are the Author
Tools render of `spec/draft-dogru-cedulon-core-01.md`, SHA-256
`000a344cf450d1eafd27e6df1c4ed400d6433fe08c3bbd2fe89d2d821e9e404d`
in the IETF archive; the posted `-02` bytes are the render of
`spec/draft-dogru-cedulon-core-02.md`, SHA-256
`16c8081b086404790d6bf9fdf8a5d687a0317ab84c2210f73e3352b7d17c606f`.
The core at `-03` was posted on 2 October 2026 (submission 169801) and
moves the entry to Verax 0.4.2; the posted `-03` bytes are the render of
`spec/draft-dogru-cedulon-core-03.md`, SHA-256
`cac47317f1a9001254762e33968ef2452c5c6a24431650ee9613da37f95a3e3e`.
The core at `-04` was posted on 7 October 2026 (submission 169944) and
moves the entry to Verax 0.4.6; the posted `-04` bytes are the render of
`spec/draft-dogru-cedulon-core-04.md`, SHA-256
`3553ea5fa4c1f568eaedaf7aec54f105a635aec5adb7eb82cf7f8932ac811309`.
The repository is archived at `10.5281/zenodo.22099792`. The core packages
carry no runtime dependencies; `@cedulon/mcp-server` depends only on the
official MCP SDK.

`0.25.0` is published on npm across all ten packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `94b61f0`, and it is what an
installed package now answers. Measured from the published packages rather
than from this tree, on 17 December 2026: a clean install of
`@cedulon/mcp-server@0.25.0` in an empty folder pulls nine `@cedulon`
packages, all at `0.25.0`, and `FINDING_CODES` has 103 entries, as in 0.24.0.
`@cedulon/disclosure-hpke` is the tenth published package, at `0.25.0`
(`latest`), with dist-tag `bootstrap` still at `0.23.0-bootstrap.0`, and that
install does not pull it. A clean install of all ten at `0.25.0` passes
`npm audit signatures` with a verified attestation for each of the ten.
A clean install of `@cedulon/mcp-server@0.25.0` answers `initialize` reporting `0.25.0`.
The MCP Registry lists `0.25.0` with `isLatest` true, and the GitHub
release carries the desktop bundle with its SHA-256 in the notes; the bundle
downloaded from the release hashes to that value. The tagged run published,
registered and attached the bundle in one pass; its post-release job failed
because this page still named 0.24.0 as published. The tag `launchers-v1.12.0`
was pushed on 16 December 2026 at 21:09 UTC, and `launchers.yml` staged 1.12.0
for `cedulon` and `cedulon-mcp`, each depending on `@cedulon/mcp-server`
`^0.25.0`. A staged version reaches `latest` only after a maintainer approves
it; 1.12.0 was approved, and on 17 December 2026 npm's `latest` for both is
1.12.0, which depends on `@cedulon/mcp-server` `^0.25.0`. A launcher release
is a separate publish. The difference is listed in the 0.25.0 section
of `docs/UPGRADING.md`.

`0.24.0` is published on npm across all ten packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `9b834ae`, and it is what an
installed package answered until 0.25.0. Measured from the published packages rather
than from this tree, on 15 December 2026: a clean install of
`@cedulon/mcp-server@0.24.0` in an empty folder pulls nine `@cedulon`
packages, all at `0.24.0`, and `FINDING_CODES` has 103 entries, as in 0.23.0.
`@cedulon/disclosure-hpke` is the tenth published package, at `0.24.0`
(`latest`), with dist-tag `bootstrap` still at `0.23.0-bootstrap.0`, and that
install does not pull it. A clean install of all ten at `0.24.0` passes
`npm audit signatures` with a verified attestation for each of the ten.
A clean install of `@cedulon/mcp-server@0.24.0` answers `initialize` reporting `0.24.0`.
The MCP Registry lists `0.24.0` with `isLatest` true, and the GitHub
release carries the desktop bundle with its SHA-256 in the notes; the bundle
downloaded from the release hashes to that value. The tagged run published,
registered and attached the bundle in one pass; its post-release job failed
because this page still named 0.23.0 as published. It adds the hybrid records beside
a hybrid bundle (`auditHybrid`, `auditWindowsHybrid`), the hybrid decision
record, the hybrid dispute opening and recipient retention, the hybrid
countersignature and witness envelope, the hybrid rail extract, effect
extract and trade manifest, and the hybrid holder key, and
`createHybridPolicy` refuses an `issuerId` that holds a lone UTF-16
surrogate. On 16 December 2026 npm's `latest` for the launchers `cedulon`
and `cedulon-mcp` is 1.11.0, published through `launchers.yml` with staged
publishing, and each depends on `@cedulon/mcp-server` `^0.24.0`. 1.9.0 and
1.10.0 are not published. A launcher release is a separate publish. The
difference is listed in the 0.24.0 section of `docs/UPGRADING.md`.

`0.23.0` is published on npm across all ten packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `53ccc08`, and it is what an
installed package answered until 0.24.0. Measured from the published packages rather
than from this tree, on 15 December 2026: a clean install of
`@cedulon/mcp-server@0.23.0` in an empty folder pulls nine `@cedulon`
packages, all at `0.23.0`, and `FINDING_CODES` has 103 entries.
`@cedulon/disclosure-hpke` is the tenth published package, at `0.23.0`
(`latest`), with dist-tag `bootstrap` at `0.23.0-bootstrap.0`, and that
install does not pull it. A clean install of `@cedulon/mcp-server@0.23.0` answers `initialize` reporting `0.23.0`. The MCP Registry lists `0.23.0`
with `isLatest` true, and the GitHub release carries the desktop bundle
with its SHA-256 in the notes; the bundle downloaded from the release
hashes to that value. It adds erasure records and disclosure encryption.
The launchers `cedulon` and `cedulon-mcp` at 1.10.0 depend on `^0.23.0`
and are not published. The difference is listed in the 0.23.0 section of
`docs/UPGRADING.md`.

`0.22.1` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `f019a81`, and it is what an
installed package answered until 0.23.0. Measured from the published packages rather
than from this tree, on 14 December 2026: a clean install of
`@cedulon/mcp-server@0.22.1` in an empty folder pulls nine `@cedulon`
packages, all at `0.22.1`, and `FINDING_CODES` has 99 entries, as in 0.22.0.
From a clean install of `@cedulon/checkpoint@0.22.1`, a checkpoint signed with
an empty totals map and presented with `totals: []` does not verify, and an
array carrying the signed currency entry does not verify either; 0.22.0
accepted both, 0.21.0 refused both. A different amount was refused in every
version. The MCP Registry lists `0.22.1` with `isLatest` true, and the GitHub
release carries the desktop bundle with its SHA-256 in the notes; the bundle
downloaded from the release hashes to that value. The tagged run published,
registered and attached the bundle in one pass; its post-release job was red
by design until this page named 0.22.1 as published. It adds no API; the
difference is listed in the 0.22.1 section of `docs/UPGRADING.md`.

`0.22.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `98d6014`, and it is what an
installed package answered until 0.22.1. Measured from the published packages rather
than from this tree, on 12 December 2026: a clean install of
`@cedulon/mcp-server@0.22.0` in an empty folder pulls nine `@cedulon`
packages, all at `0.22.0`, and `FINDING_CODES` has 99 entries, six more than
0.21.1: `identifier-scope-unstated`, `identifier-scope-global`,
`timing-audience-exceeded`, `disclosure-absent`,
`recipient-retention-unstated`, and `recipient-claims-exceed-check`. A clean
install of `@cedulon/audit@0.22.0` exports `verifyDispute` and
`formatWindows`. The MCP Registry lists `0.22.0` with `isLatest` true, and the
GitHub release carries the desktop bundle with its SHA-256 in the notes; the
bundle downloaded from the release hashes to that value. The tagged run
published, registered and attached the bundle in one pass; its post-release
job was red by design until this page named 0.22.0 as published. 0.22.0 adds
the blinded spend receipt (SD-CWT), the dispute opening, disclosure record
and retention statement, scoped identifiers and a timing audience, and an
OpenTimestamps anchor for a signed extract. An OpenTimestamps proof may be
supplied for a presented extract as `extractAnchors`, with `otsProofHex` and
`requireExtractAnchor`. The proof commits to SHA-256 of the RFC 8785
encoding of the body, the signature and the carried key's
SubjectPublicKeyInfo, not to the body alone. The window end is the
signed `windowEndMs`. The same `time-anchor-*` codes are reused. A finding bound to a
presented extract is `extract:` plus account, rail and window. A
malformed hex proof, an unreadable proof header, and an unmatched
digest use `id: "time-anchor"`. More than 256 such anchors is
`audit-too-large` on `extractAnchors`. An audit that does not pass
these options is unchanged. Extract anchors add no finding code. The
differences are listed in the 0.22.0 section of `docs/UPGRADING.md`, which
is the release notes.

`0.21.1` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `0b74ade`, and it is what an
installed package answered until 0.22.0. Measured from the published packages rather
than from this tree, on 12 December 2026: a clean install of
`@cedulon/mcp-server@0.21.1` in an empty folder pulls nine `@cedulon`
packages, all at `0.21.1`, and `FINDING_CODES` has 93 entries, as in 0.21.0.
In a clean install of `@cedulon/audit@0.21.1`, `audit(input, undefined)`
returns `presented-object-malformed` with detail `hybrid-policy-invalid`. The
MCP Registry lists `0.21.1` with `isLatest` true, and the GitHub release
carries the desktop bundle with its SHA-256 in the notes; the bundle
downloaded from the release hashes to that value. The tagged run published,
registered and attached the bundle in one pass; its post-release job was red
by design until this page named 0.21.1 as published. 0.21.1 adds no API and
fixes four things in 0.21.0: an explicit undefined policy argument is refused,
time proofs bind to the signed checkpoint and cover only when they verify, an
empty or non-text `otsProofHex` is malformed, and a pinned verifier reads the
carried key once. The differences are listed in the 0.21.1 section of
`docs/UPGRADING.md`, which is the release notes.

`0.21.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `c01a377`, and it is what an
installed package answered until 0.21.1. Measured from the published packages rather
than from this tree, on 8 December 2026: a clean install of
`@cedulon/audit@0.21.0` and `@cedulon/mcp-server@0.21.0` in an empty folder
pulls nine `@cedulon` packages, all at `0.21.0`. `FINDING_CODES` has 93
entries in those published packages: the 62 of 0.20.1, then the 31
time-anchor, retention and count-audience codes after
`pq-unsupported-runtime`. `verifyCheckpointTimeAnchor` is a function and
`AUDIT_MAX_CHECKPOINTS` is 256. In that install, `reviewCheckpointRetention`
reports `retention-before-window-end` for a retention instant one
millisecond before `endMs`, `retention-short` for one millisecond short of
`endMs` plus a 90-day dispute period, nothing at either boundary,
`retention-unstated` when `requireRetention` is set and the claim is absent,
and `count-audience-exceeded` for a `public` reader of an `auditor`
checkpoint; `checkpointClaimRefusal` refuses `countAudience: "future-role"`
with `count-audience-invalid`. The MCP Registry lists `0.21.0` with
`isLatest` true, and the GitHub release carries the desktop bundle with its
SHA-256 in the notes; the bundle downloaded from the release hashes to that
value. The tagged run published, registered and attached the bundle in one
pass; its post-release job was red by design until this page named 0.21.0
as published. The release notes are the 0.21.0 section of
`docs/UPGRADING.md`, which still said that this tree was not a published
release; that sentence was removed from the notes and from that section on
8 December. The changes since 0.20.1 are listed there: optional checkpoint
claims `retentionUntilMs` (-70108), `disputePeriodMs` (-70109) and
`countAudience` (-70110), an OpenTimestamps proof per checkpoint as
`timeAnchor.otsProofHex` with `requireTimeAnchor`, and at most 256 anchors.
A checkpoint without the new claims, audited without the new options, gives
the same results. `npm run example:worked` re-runs the worked example.

The launchers `cedulon` and `cedulon-mcp` 1.8.0 depend on `^0.21.0`. They
were published by hand on 8 December from the same tarballs that were first
installed in an empty folder, where each started the server, which answered
`initialize` with `0.21.0` and listed five tools; npm returns the same
SHA-1 for each tarball and marks 1.8.0 as `latest`. 1.6.0 and 1.7.0, named in
the 0.19.0 and 0.20.0 paragraphs below, were prepared and never published, so
until 1.8.0 the `latest` launchers on npm were 1.5.0, which depend on
`^0.18.0`.

`0.20.1` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `76dffd5`, and it is what an
installed package answered until 0.21.0. Measured from the published packages rather
than from this tree, on 6 December 2026: a clean install of
`@cedulon/audit@0.20.1` and `@cedulon/mcp-server@0.20.1` in an empty folder
pulls nine `@cedulon` packages, all at `0.20.1`. In clean installs of
`@cedulon/cose`, a protected header with an empty `crit` array is accepted
by 0.20.0 and refused by 0.20.1 with `cose-protected-header`; the same header
without `crit`, or with `crit` naming `kid`, is accepted by both.
`createHybridPolicy` and `verifyHybridEnvelope` are functions, and
`FINDING_CODES` has 62 entries in those published packages. The MCP Registry lists `0.20.1` with
`isLatest` true, and the GitHub release carries the desktop bundle with its
SHA-256 in the notes; the bundle downloaded from the release hashes to that
value. The tagged run published, registered and attached the bundle in one
pass; its post-release job was red by design until this page named 0.20.1
as published. The changes since 0.20.0 are listed in the 0.20.1 section of
`docs/UPGRADING.md`: `createHybridPolicy` refuses two different DER keys
that share a key identifier in one algorithm across the receipt role and the
checkpoint role, and an empty COSE `crit` array is refused.

`0.20.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `c374c5c`, and it is what an
installed package answered until 0.20.1. Measured from the published packages rather
than from this tree, on 5 December 2026: a clean install of
`@cedulon/audit@0.20.0` and `@cedulon/mcp-server@0.20.0` in an empty folder
pulls nine `@cedulon` packages, all at `0.20.0`. A clean install of
`@cedulon/audit@0.20.0` and `@cedulon/cose@0.20.0` in an empty folder has
`createHybridPolicy` and `verifyHybridEnvelope` as functions, and
`FINDING_CODES` has 62 entries, ending with `pq-signature-missing`,
`pq-signature-bad`, `pq-suite-mismatch` and `pq-unsupported-runtime`, and
including `duplicate-nonce`. The MCP Registry lists `0.20.0` with `isLatest`
true, and the GitHub release carries the desktop bundle with its SHA-256 in
the notes; the bundle downloaded from the release hashes to that value. The
tagged run published, registered and attached the bundle in one pass; its
post-release job was red by design until this page named 0.20.0 as published.
The changes since 0.19.0 are listed in the 0.20.0
section of `docs/UPGRADING.md`. In short: a failed
re-submission keeps an indeterminate payment indeterminate (`MUST-T12-4`),
`resolveIndeterminate` accepts only a rail extract that verifies under the
supplied rail key, `duplicate-nonce` is a new finding, and hybrid Ed25519
and ML-DSA-87 signatures are opt-in. An audit called with no policy
argument or with `{ mode: "classic" }` does not use the hybrid layer.
The launchers `cedulon` and `cedulon-mcp` move to 1.7.0 and depend on
`^0.20.0`. `release.yml` publishes the nine `@cedulon/*` packages and
does not publish the launchers; 1.7.0 is a separate publish. The 1.6.0
launchers depend on `^0.19.0`, which does not accept 0.20.0.

`0.19.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `b0ef2d8`, and it is what an
installed package answered until 0.20.0. Measured from the published packages rather
than from this tree, on 28 November 2026: a clean install of
`@cedulon/audit@0.19.0` and `@cedulon/mcp-server@0.19.0` in an empty folder
pulls nine `@cedulon` packages, all at `0.19.0`. The MCP Registry lists
`0.19.0` with `isLatest` true, and the GitHub release carries the desktop
bundle with its SHA-256 in the notes; the bundle downloaded from the release
hashes to that value. The tagged run published, registered and attached the
bundle in one pass; its post-release job was red by design until this page
named 0.19.0 as published. `counts.receipts.attested` counts only the receipts that
verify under a usable pinned issuer key, and is 0 when no issuer pin is
stated or the stated pin cannot be read; coverage is reported beside it as
`counts.receipts.covering`. Without a usable issuer pin, a log entry
verified under a usable witness pin that does not bind a presented checkpoint
is the conditional warning `witness-entry-unattributable` instead of a failing
`checkpoint-withheld` or `equivocation`. A witness that only verifies the
presented checkpoint raises neither. With no usable witness pin, when
inclusion receipts are supplied, the report carries
`unauthenticated-witness` and does not carry
`witness-entry-unattributable`. A checkpoint the usable pin rejects
leaves the coverage set. A presented object refused by name is not coverage,
and a named body refusal skips settlement comparison. An `anchorCheckpoint`
anchors only under a usable issuer root. `inclusionReceipts: []` reports
`witness-inclusion-not-exercised` when no tier-2 input was supplied; beside a
tier-2 input the empty list does not raise that warning. A negative uint claim
and a second hex spelling of a receipt, manifest or token no longer verify,
and `canonical` refuses a non-finite number as `non-finite-number`. A settled
receipt with a null rail ref also reports `receipt-without-settlement` when
that receipt enters the extract comparison and is in scope: no issuer pin is
stated and the receipt is not refused by name, or the receipt verifies under
a usable pin, and either no extract was presented or an accepted extract's
window contains the receipt. A receipt
whose timestamp sits outside an accepted extract's window reports
`settled-without-ref` and no `receipt-without-settlement`. When a stated
rail pin refuses the extract, comparison is skipped, so the report carries
`settled-without-ref` and no `receipt-without-settlement`.
`docs/UPGRADING.md` describes each change in its own paragraph. The launchers
`cedulon` and `cedulon-mcp` move to 1.6.0 and depend on `^0.19.0`.
`release.yml` publishes the nine `@cedulon/*` packages and does not publish
the launchers; 1.6.0 is a separate publish. A `^0.18.0` range does not accept
0.19.0, so 1.5.0 keeps installing 0.18.0. Unchanged, and named
here because the gate reads this version's own paragraph: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a usable issuer pin the departure is a
finding that fails the audit, and without a pin the same departure is a
warning that does not by itself fail it; and `requestHash` is still the
SHA-256 of the six-field canonical document in lowercase hex, the digest the
posted core-04 names in Section 9 (MUST-T6-1).

`0.18.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `98405c1`, and it is what an
installed package answered until 0.19.0. It comes out of a line-by-line review of the audit and
checkpoint packages and of a public question about checkpoint order. `audit`
and `auditWindows` return one fixed failing report with
`presented-object-malformed` instead of throwing on evidence or configuration
they cannot read, and on a presented `settlements` or `inclusionReceipts` that
is not a list; `audit-too-large` still throws. `formatAudit` prints tagged
lines and escapes the text it did not write. Checkpoint verification reads
`coseHex` only as whole lowercase hex and refuses integers that are negative
or not safe. `audit` walks the checkpoint chain in epoch order, raises
`checkpoint-withheld` without an issuer pin only for a key that also signed a
presented checkpoint, and accepts a tier-2 inclusion only under a pinned
witness key. New inclusion receipts from the in-process log sign the RFC 9162
tree; three-entry receipts still verify. The unsigned body beside an inclusion
receipt must hash to the statement the receipt signed, a witness pin with no
readable key does not count as configured, and the signed inclusion payload is
read strictly. `docs/UPGRADING.md` describes each change in its own paragraph.
Measured from the published packages rather than from this tree, on
12 November 2026: a clean install of `@cedulon/audit@0.18.0` and
`@cedulon/mcp-server@0.18.0` in an empty folder pulls nine `@cedulon`
packages, all at `0.18.0`; in that install an audit given `settlements: 0`, a
null item in `receipts`, or `issuerTrust: {}` returns `ok: false` with a
conditional guarantee and the single finding `presented-object-malformed`, an
`auditWindows` run with no window and `inclusionReceipts: 0` returns the same
finding, an audit over 4,097 receipts still throws `audit-too-large: receipts
4097 > 4096; split the window` with `code` `audit-too-large`, and
`formatAudit` prints `summary`, `result`, `finding` and `guarantee` lines,
each opened by its tag. The MCP Registry lists `0.18.0` with `isLatest` true,
and the GitHub release carries the desktop bundle with its SHA-256 in the
notes; the bundle downloaded from the release hashes to that value. The
tagged run published, registered and attached the bundle in one pass; its
post-release job was red by design until this page named 0.18.0 as published.
The launchers `cedulon` and `cedulon-mcp` move to 1.5.0 and depend on
`^0.18.0`: a `^0.17.0` range does not accept 0.18.0, so 1.4.0 kept
installing 0.17.0. `release.yml` does not publish the launchers;
`cedulon@1.5.0` and `cedulon-mcp@1.5.0` were published by hand on 12 November
2026; npm's shasum for each equals that of the tarball installed into an empty
folder and run before publishing, and npm now marks 1.5.0 as `latest` for
both. Measured from npm in an empty folder: both install
`@cedulon/mcp-server@0.18.0`, and each launcher starts the server and its
`initialize` reports `0.18.0`. Unchanged, and named here because the gate reads
this version's own paragraph: `audit()` reports `manifest-terms-mismatch` with
the split 0.6.0 introduced, where with a usable issuer pin the departure is a
finding that fails the audit, and without a pin the same departure is a
warning that does not by itself fail it; and `requestHash` is still the
SHA-256 of the six-field canonical document in lowercase hex, the digest the
posted core-04 names in Section 9 (MUST-T6-1).

`0.17.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `85ecee2`, and it was what an
installed package answered until 0.18.0. It comes out of an independent run of 0.15.0 on
Base mainnet USDC. `@cedulon/base-extract` names the rail from the USDC contract
(`base-sepolia-usdc` or `base-usdc`), checks `eth_chainId` against it, and
takes the extract window from the requested block range instead of the
transfers it found, refusing a missing boundary block and an inverted range.
A receipt inside the requested range but outside the transfers' span, out of
scope under 0.16.0, is in scope. `audit-too-large` names the axis, the count
and the bound and carries `code`; the bounds are unchanged. With settlement
rows and no rail extract, `unauthenticated-extract` says no extract was
supplied. `docs/UPGRADING.md` lists each change under its own letter.
`@cedulon/base-extract` is not one of the published packages, so its changes
ship in the repository at the `v0.17.0` tag. Measured from the published
packages rather than from this tree, on 31 October 2026: a clean install of
`@cedulon/audit@0.17.0` and `@cedulon/mcp-server@0.17.0` in an empty folder
pulls nine `@cedulon` packages, all at `0.17.0`; in that install an audit over
4,097 receipts throws `audit-too-large: receipts 4097 > 4096; split the
window` with `code` `audit-too-large`, and an audit of settlement rows with no
rail extract warns that no rail extract was supplied. The MCP Registry listed
`0.17.0` with `isLatest` true until 0.18.0, and the GitHub release carries the desktop
bundle with its SHA-256 in the notes; the bundle downloaded from the release
hashes to that value. The tagged run published, registered and attached the
bundle in one pass; its post-release job was red by design until this page
named 0.17.0 as published. The launchers `cedulon` and `cedulon-mcp` move to
1.4.0 and depend on `^0.17.0`: a `^0.16.0` range does not accept 0.17.0, so
1.3.0 kept installing 0.16.0. `release.yml` does not publish the launchers;
`cedulon@1.4.0` and `cedulon-mcp@1.4.0` were published by hand on 31 October
2026; npm's shasum for each equals that of the tarball installed into an empty
folder and run before publishing, and npm marked 1.4.0 as `latest` for
both until 1.5.0. Measured from npm in an empty folder: both install
`@cedulon/mcp-server@0.17.0`, and each launcher starts the server and its
`initialize` reports `0.17.0`. Unchanged, and named here because the gate
reads this version's own paragraph: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail it;
and `requestHash` is still the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted core-04 names in Section 9 (MUST-T6-1).

`0.16.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `e937371`, and it was what an
installed package answered until 0.17.0. It moves verdicts both ways. `audit()` defers an unmatched
row or receipt at all four edges of the window, takes a `previousExtract` and
an `anchorCheckpoint`, and lets an adjacent extract carry a deferred receipt
only through a row in its facing band with the receipt's amount and currency.
It compares a countersignature's `deliveredHash` only for a receipt that names
the presented manifest. A Spend Receipt that is not COSE does not verify and
covers no settlement (`receipt-not-cose`), and the JSON helpers are
deprecated. Under an issuer pin, a checkpoint whose carried key was swapped
stays attested with `carried-key-mismatch` instead of failing or dropping out
of the equivocation comparison. The rail pin takes a list of keys.
`auditWindows`, `checkPresentedForm`, `presentedInRange` and the `needs` of a
deferral are new. `docs/UPGRADING.md` lists each change under its own letter.
Measured from the published packages rather than from this tree, on 26 October
2026: a clean install of `@cedulon/mcp-server@0.16.0` in an empty folder pulls
nine `@cedulon` packages, all at `0.16.0`, and answers `initialize` reporting
`0.16.0`; in that install `auditWindows` is exported, a Spend Receipt signed in
the JSON encoding does not verify, and one signed in COSE does. The MCP
Registry listed `0.16.0` with `isLatest` true until 0.17.0, and the GitHub release carries
the desktop bundle with its SHA-256 in the notes; the bundle downloaded from
the release hashes to that value. The tagged run published, read back,
registered and attached the bundle in one pass; its post-release job was red
by design until this page named 0.16.0 as published. The launchers `cedulon`
and `cedulon-mcp` move to 1.3.0 and depend on `^0.16.0`: a `^0.15.0` range
does not accept 0.16.0, so 1.2.0 kept installing 0.15.0. `release.yml` does
not publish the launchers; `cedulon@1.3.0` and `cedulon-mcp@1.3.0` were
published by hand on 26 October 2026; npm's shasum for each equals that of the
tarball installed into an empty folder and run before publishing, and npm
marked 1.3.0 as `latest` for both until 1.4.0. Measured from npm in an empty folder: both
install `@cedulon/mcp-server@0.16.0`, and each launcher starts the server and
its `initialize` reports `0.16.0`. Unchanged, and named
here because the gate reads this version's own paragraph: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that does
not by itself fail it; and `requestHash` is still the SHA-256 of the six-field
canonical document in lowercase hex, the digest the posted core-04 names in
Section 9 (MUST-T6-1).

`0.15.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `065f713`, and it was what an
installed package answered until 0.16.0. It refuses things 0.14.0 accepted. `@cedulon/mcp-server`
refuses a state file it cannot read instead of starting empty with a new key,
and a `reload()` that fails leaves the session as it was; it no longer takes
the state lock from a holder that is still writing it; a rail that throws,
other than with the two messages the suite uses to stand for a dead process,
leaves the payment indeterminate in the live session; and an empty extract
releases an indeterminate payment only if its window covers every submit since
the reserve. `@cedulon/core`'s `release` takes the time the reserve was made,
so a reserve given back after its window rolled no longer refunds the next
window. `@cedulon/x402-adapter` refuses a payment to anyone other than the
payee a manifest names, on the gated and the unguarded path.
`docs/UPGRADING.md` lists each change under its own letter. Measured from the
published packages rather than from this tree, on 16 October 2026: a clean
install of `@cedulon/mcp-server@0.15.0` in an empty folder pulls nine
`@cedulon` packages, all at `0.15.0`, answers `initialize` reporting `0.15.0`,
and its session refuses a directory as its state path with
`cedulon-state-unreadable`. The MCP Registry listed `0.15.0` with `isLatest`
true until 0.16.0, and the GitHub release carries the desktop bundle with its SHA-256 in
the notes; the bundle downloaded from the release hashes to that value. The
tagged run published, read back, registered and attached the bundle in one
pass; its post-release job was red by design until this page named 0.15.0 as
published, and the MCP Registry check, which now runs in that job and not
before the tag, was red with it for the same reason. The launchers `cedulon`
and `cedulon-mcp` move to 1.2.0 and depend on `^0.15.0`: a `^0.14.0` range does
not accept 0.15.0, so 1.1.0 kept installing 0.14.0. `release.yml` does not
publish the launchers; `cedulon@1.2.0` and `cedulon-mcp@1.2.0` were published by
hand on 16 October 2026; npm's shasum for each equals that of the tarball
installed into an empty folder and run before publishing, and npm now marks
1.2.0 as `latest` for both. Measured from npm in an
empty folder: both install `@cedulon/mcp-server@0.15.0`, and each launcher
starts the server and its `initialize` reports `0.15.0`. Unchanged, and named
here because the gate reads this version's own paragraph: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail it; and
`requestHash` is still the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted core-04 names in Section 9 (MUST-T6-1).

`0.14.0` is published on npm across all nine packages, each with a SLSA v1
provenance attestation and reporting `gitHead` `1cf81cd`, and it was what an
installed package answered until 0.15.0. It refuses things 0.13.1 accepted.
`@cedulon/cose` reads one encoding per value, so a second spelling of a signed
receipt no longer verifies under a second `receiptHash`, and it refuses a key
that is not Ed25519 and a protected header that names a critical parameter.
`@cedulon/audit` no longer lets a following extract for another account, rail
or window close a deferred receipt, keys payee approval to the receipt rather
than its nonce, compares checkpoint totals by currency, and reports an amount
outside the grammar as `malformed-amount` instead of throwing or summing it.
`docs/UPGRADING.md` lists each change under its own letter. Measured from the
published packages rather than from this tree, on 15 October 2026: a clean
install of `@cedulon/mcp-server@0.14.0` in an empty folder pulls nine
`@cedulon` packages, all at `0.14.0`, answers `initialize` reporting `0.14.0`,
and its `@cedulon/cose` refuses the non-shortest head `18 01` as
`cbor-non-deterministic`. The MCP Registry listed `0.14.0` with `isLatest`
true until 0.15.0, and the GitHub release carries the desktop bundle with its SHA-256 in
the notes. The tagged run published, read back, registered and attached the
bundle in one pass, the first under the workflow as #30 left it; its
post-release job was red by design until this page named 0.14.0 as published. The unscoped
launchers `cedulon` and `cedulon-mcp` moved to 1.1.0 with 0.14.0: 1.0.0
depends on `@cedulon/mcp-server@^0.13.0`, `@cedulon/mcp-server@0.13.1` does not
export the `package.json` subpath the launcher resolves, and `cedulon@1.0.0`
installs but, when run, stops with "cannot resolve" and exits 1. `release.yml` does not publish the
launchers; `cedulon@1.1.0` and `cedulon-mcp@1.1.0` were published by hand on
15 October 2026, and npm marked 1.1.0 as `latest` for both until 1.2.0. Measured from
npm in an empty folder: both install `@cedulon/mcp-server@0.14.0`, and each
launcher starts the server and its `initialize` reports `0.14.0`. Unchanged, and named
here because the gate reads this version's own paragraph: `audit()` reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that does
not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted core-04
names in Section 9 (MUST-T6-1).

`0.13.1` is published on npm across all nine packages, and it was what an
installed package answered until 0.14.0. It changes no source and no behaviour: the diff
against 0.13.0 is version fields, an `UPGRADING` section and this paragraph. It
exists because `server.json` named the GitHub repository as the project website,
and the MCP registry will not accept a correction under a version number it
already holds, so the correction cost a version. Measured from the published
packages rather than from this tree, on 11 September 2026: a clean install of
`@cedulon/mcp-server@0.13.1` in an empty folder pulls nine `@cedulon` packages,
`@cedulon/audit@0.13.1` among them, and answers `initialize` reporting
`0.13.1`; `@cedulon/checkpoint@0.13.1` exports `strictHexBytes`. The MCP
Registry listing answered `0.13.1` with `isLatest` true until 0.14.0, and its `websiteUrl` is
`https://cedulon.com` — the entry named the GitHub repository until this
release. The desktop bundle for this version is described where the bundle is
described, further down, rather than a second time here. The
tagged run went red after npm had taken all nine packages, because the readback
waited a fixed fifteen seconds while npm's own output said the package may take
a few minutes to appear; the registry steps and the release job were skipped and
the entry had to be pushed by hand. The workflow now polls against a shared
bound, and carries a `finish` dispatch mode that completes a half-published
version without writing to npm; that mode produced this release, skipping the
registry publish because the entry was already listed. Unchanged, and named here
because the gate reads this version's own paragraph: `audit()` reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail it;
and `requestHash` is still the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted draft does not name.

`0.13.0` is published on npm, with a provenance attestation, and it was what a
reader got from an installed package until 0.13.1: the decision profile, the second
population on the reconciler that `docs/UPGRADING.md` describes under its
heading, sections A to E. Checked from the published packages rather than
from this tree: a clean install of `@cedulon/mcp-server@0.13.0` in an empty
folder pulls nine `@cedulon` packages, `@cedulon/audit@0.13.0` among them
depending on `@cedulon/effect-extract`, and answers `initialize` reporting
`0.13.0`. All nine packages answer `0.13.0`, each with a SLSA v1
attestation, and each reporting `gitHead` `3637b62`; `@cedulon/effect-extract`
went out through its trusted publisher this time, with provenance, unlike
its first publish by hand the day before. The tagged run (5 September
2026, 22:50 to 22:57 UTC) was the first to run the nine-package loop behind
the pre-flight step, the first whose MCP Registry step ran and succeeded
(the listing answered `0.13.0`, `isLatest` true, from the workflow's own
OIDC login), and the first whose bundle job produced the release: it failed
once, ten seconds after the publish, because the registry's metadata said
`0.13.0` while the tarballs of `x402-adapter` and `audit` were not yet
served (404 for about eight minutes), and it succeeded on a rerun once they
were. The readback step asks `npm view` for the version and not for the
tarball; that gap is the next thing to close in the workflow. The
post-release job was red on the tagged run by design, because this file
still named `0.12.0`; this is the repair, and nothing was republished.
What it changes: `audit()` reads every presented document as the profile's
record and row types and never by the shape of the body; a Decision Record
signed below the signer's rules verifies false; a row of a different class
under a matching hash is `effect-class-mismatch`. Measured in this tree:
the spend golden file is unchanged byte for byte, and `MatchCounts.aborted`
counts deny and defer. Not measured: a live bridge log, an effect signer
that is not a test key, and policy-document binding (`terms()` returns
empty); unproven until a reader who did not write the branch runs the
cases against a measured log. The behaviour carried forward is unchanged:
an audit still reports `manifest-terms-mismatch` with the split 0.6.0
introduced, where with a usable issuer pin the departure is a finding that
fails the audit, and without a pin the same departure is a warning that
does not by itself fail it; and `requestHash` is still the SHA-256 of the
six-field canonical document in lowercase hex, the digest the posted `-03`
named a hash for without naming the octets.

`0.12.0` was the release before it, published on npm with a provenance
attestation. Checked from the published packages
rather than from this tree: a clean install of `@cedulon/mcp-server@0.12.0` in
an empty folder answers `initialize` reporting `0.12.0`, and the
`@cedulon/checkpoint@0.12.0` it installs exports `strictHexBytes` and no longer
mentions `verifyInclusionReceipt`. All eight packages answer `0.12.0`, each with
a SLSA v1 attestation, and each reporting `gitHead` `abd7abc`. The tagged run
published all eight, read them back, and then failed its own post-release
check because this file still named `0.11.0` as the published version; this
is the repair, and nothing was republished. That check sat in the publish job
ahead of the MCP Registry and bundle steps, so on this first tag neither ran:
the registry entry was pushed by hand and the bundle was built and attached
by hand, as recorded below, and the check now has a job of its own so it can
be red without blocking them; that arrangement is unproven until the next tag
runs it. What it adds: `verifyInclusionEnvelope` (the envelope check) and
`verifyInclusion(receipt, candidateHex, witnessKey)` (coverage of the bytes
the caller holds, MUST-T11-18), `strictHexBytes` and `validInclusionProof`,
which a clean install of 0.11.0 does not have; `verifyInclusionReceipt` is
gone. What it changes: a call that meant coverage has to present the
candidate bytes and a proof, and a candidate, `coseHex` or registered
statement that is not lowercase, even-length, non-empty hex is refused rather
than partly decoded; a proof whose index does not resolve to the root is
refused, and a malformed one is false from the verifier and
`witness-inclusion-invalid` from the audit, never an exception. The behaviour
carried forward is unchanged: an audit still
reports `manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit, and
without a pin the same departure is a warning that does not by itself fail
it; and `requestHash` is still the SHA-256 of the six-field canonical
document in lowercase hex, the digest the posted `-03` named a hash for
without naming the octets.

The tree is ahead of npm in one way that matters for the next tag. The
decision profile brought a ninth public package, `@cedulon/effect-extract`,
at `0.12.0` in the workspace and never published: `npm view` answers 404
on 5 September 2026. `@cedulon/audit` on the default branch imports it at
runtime, so an audit published from this tree would not install until
effect-extract is on npm ahead of it. Two things hid that. The release
workflow's publish loops were typed by hand at eight packages, and the
post-release guard that compares every public package with npm read the
404 as "offline" and skipped, on every run, green. Both are repaired: the
loops are compared with the workspace by a test, a 404 fails the guard by
name, and the workflow now asks npm whether every package exists before it
sends anything, because a package that has never been published cannot go
out through trusted publishing (the publisher is configured on a settings
page the package has only after a first publish). The first publish of
effect-extract was therefore a step by hand, and it is done:
`@cedulon/effect-extract@0.12.0` went to npm on 4 September 2026 at
21:59 UTC from the author's login, without a provenance attestation, with
`gitHead` `9955382` (the tree that repaired the release path, not
`abd7abc`, which the other eight carry). Checked from the registry rather
than from this tree: `npm view` answers `0.12.0` with shasum
`6fc71529cafb442c47339af31412b21fd62cbcca`, a clean install in an empty
folder imports it and lists its seven exports, and `test:post-release` is
green on all nine. The ninth package's trusted publisher was then
configured on npmjs.com (GitHub Actions, `dogrucanemek-alt/cedulon`,
`release.yml`, `npm publish` allowed), read back from the package's
settings page on 5 September 2026; the pre-flight step passes, and
whether the tagged run publishes that package with provenance like the
other eight is unproven until a tag runs it.

`0.11.0` was the release before it, published on npm with a provenance
attestation. Checked from the published packages
rather than from this tree: a clean install of `@cedulon/mcp-server@0.11.0` in
an empty folder answers `initialize` reporting `0.11.0`, lists five tools, and
names `counts` in the descriptions of `cedulon_audit` and
`cedulon_export_ledger`; a clean `npm pack @cedulon/audit@0.11.0` carries the
`unreconciled` and `carried` classes and the gate that keeps a refused
extract's window from sieving the population. All eight packages answer
`0.11.0`, each with a SLSA v1 attestation whose build definition names
`refs/tags/v0.11.0` and `.github/workflows/release.yml`, and each reporting
`gitHead` `bad56de`. The tagged run published all eight and then failed its
own post-release check, because this file still named `0.10.0` as the
published version; this is the repair, and nothing was republished. What it
adds: a `counts` member on `AuditReport`, the finding object, the
`cedulon_audit` result and the ledger export, and two `counts` lines on the
printed report, which a clean install of 0.10.0 does not have. What it
changes: the report now publishes the class every receipt and row
landed in (submitted, attested, in scope, aborted, settled; matched, deferred,
carried into the next window, unmatched, repeated, unreconciled), numbers the
reconciliation already computed on its way to the findings. It refuses
nothing that used to pass; one input reads differently, a receipt object
presented twice in one array, which the issuer-chain walk used to fold into
one occurrence and now counts as two, so its findings name the duplicate. A
refused extract no longer sieves the receipts with the window it declared:
on that path every attested receipt is in the population and every settled
one is `unreconciled`. Round 5 of
`docs/EXTERNAL_REVIEW.md` found that two rows rightly leave a window's
accounting without a finding, a closing-edge receipt the next window names
and an aborted receipt, and that a reader could not tell such a window from
one that held none; both are closed by the member. No requirement in posted
`-08` asks for class counts, so no split is registered in
`conformance/counted-splits.ts`; the posted text lacks a rule the code has,
not the other way round. The behaviour carried forward is unchanged: an audit
still reports `manifest-terms-mismatch` with the split 0.6.0 introduced,
where with a usable issuer pin the departure is a finding that fails the
audit and without a pin the same departure is a warning that does not by
itself fail it; and `requestHash` is still the SHA-256 of the six-field
canonical document in lowercase hex, the digest the posted `-03` named a hash
for without naming the octets.

`0.10.0` was the release before it, published on npm with a provenance
attestation. Checked from the published packages
rather than from this tree: a clean install of `@cedulon/mcp-server@0.10.0` in
an empty folder answers `initialize` reporting `0.10.0` and lists `extract` on
`cedulon_audit`, and a clean `npm pack @cedulon/x402-adapter@0.10.0` carries
`malformed-extract-window`. All eight packages answer `0.10.0`, each with a
SLSA v1 attestation whose build definition names `refs/tags/v0.10.0` and
`.github/workflows/release.yml`, and each reporting `gitHead` `7b1c362`. The
tagged run published all eight and then failed its own post-release check,
because this file still named `0.9.0` as the published version; this is the
repair, and nothing was republished. What it adds: an `extract` input to
`cedulon_audit` on the MCP server and a `scope` member to that tool's result,
which a clean install of 0.9.0 does not have. What it changes: an audit asked over a rail
extract the caller presents runs over that document rather than the server's
own ledger, refuses rows added beside it as `extra-settlements-with-extract`,
and names the account, rail and window it was computed over, the member
`AuditReport` and the finding object have carried since 0.8.0; over the
server's own ledger the result names no scope, because none was declared.
`cedulon_export_ledger` is unchanged. Posted `-07` described the MCP result as
carrying no scope field and said the widening ships with the package that
carries it; this is that package, and `-08`, posted on 2 September 2026 after
it, widens `MUST-T10-19` to name it and states the window rule, so no split is
registered in `conformance/counted-splits.ts`. The
behaviour carried forward is unchanged: an audit still reports
`manifest-terms-mismatch` with the split 0.6.0 introduced, where with a
usable issuer pin the departure is a finding that fails the audit and
without a pin the same departure is a warning that does not by itself fail
it; and `requestHash` is still the SHA-256 of the six-field canonical
document in lowercase hex, the digest the posted `-03` named a hash for
without naming the octets.

`0.9.0` was the release before it, published on npm with a provenance
attestation. Checked from the published package
rather than from this tree: a clean `npm pack @cedulon/audit@0.9.0` in an empty
folder carries the `extractRejected` gate and the `settlement-comparison-skipped`
warning. All eight packages answer `0.9.0`, each with a SLSA v1 attestation whose
build definition names `refs/tags/v0.9.0`, and each reporting `gitHead`
`9228b6e`. What it changes: an
extract a stated rail pin refuses no longer supplies a settlement finding.
Until this version the audit reported `extract-key-mismatch` and then
reconciled that refused document's rows anyway, so a body the verifier had
rejected could still name `settlement-mismatch` against an honest receipt or
report money as unaccounted for. `MUST-T10-20` closes it on the reasoning
`MUST-T8-9` already gives for a refused Trade Manifest: a charge that no key
stands behind is one a forged document can invent. The skipped comparison is
reported rather than silent, as `settlement-comparison-skipped`, the one new
member of `FINDING_CODES`. The behaviour carried forward is unchanged: an audit
still reports `manifest-terms-mismatch` with the split 0.6.0 introduced, where
with a usable issuer pin the departure is a finding that fails the audit and
without a pin the same departure is a warning that does not by itself fail it;
and `requestHash` is still the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted `-03` named a hash for without naming the
octets. `-07`, posted on 2 September 2026, states this rule and the scope
rules 0.8.0 added, so `conformance/counted-splits.ts` carries no living
split: the two that stood against posted `-06` closed with it.

`0.8.0` was the release before it, published on npm with a provenance
attestation. Checked from the published package
rather than from this tree: a clean `npm pack @cedulon/audit@0.8.0` in an empty
folder carries `unstated-audit-scope`, the `AuditScope` type, and the repaired
unpinned-witness warning. The release step that verifies the registry answered
red on the way out: six packages reported the new version and `audit` was still
serving `0.7.0` two seconds after its own publish returned success. That was
read-after-write propagation, not a failed publish - all eight answer `0.8.0`
now - and the step it exposed asked once with no retry, so it now asks again
with a bound. What it changes: an audit
declares the settlement path it was computed over, not only the period. A
verifier that pins a rail key but names no account and no rail now gets
`unstated-audit-scope` and a conditional guarantee, on the same reasoning that
made an unstated period conditional; and a report computed over an extract
names the account, rail and window that extract declared, in the
operator-facing text and in the returned finding object both, while a report
with no extract has no declared population to name. An account that can settle on a second rail has a
settlement path no presented extract covers, and until this bump a balanced
line could not be told apart from one that covered every path. The posted `-06`
stated neither requirement: that was a living split, registered as
`V-T10-18-unstated-audit-scope` in `conformance/counted-splits.ts` until
`-07`, posted on 2 September 2026, stated both. Behaviour carried forward unchanged:
`manifest-terms-mismatch` keeps its split - with a usable issuer pin the walk
is the attested set and the departure is a finding, without a pin the same
departure is a warning that does not by itself fail the audit - and
`requestHash` is the SHA-256 of the six-field canonical document in lowercase
hex, the digest the posted `-03` named a hash for without naming.

`0.7.0` was the release before this one, and the first with a provenance
attestation: it was built and sent by the tagged `release.yml` run rather than
from anyone's laptop, so a reader can check where the bytes came from as well
as what they do. `0.8.0` carries the same attestation. What it changes: an amount is
checked as text at every boundary before anything parses it, so `"01"` is
answered `malformed-amount` rather than reinterpreted as `1` and printed back
as `"1"`, and `signManifest` holds the grammar `signReceipt` has always held.
Verification answers `false` for bytes it cannot read and never throws; the
name of a refusal (`cbor-too-large`, `cbor-too-deep`, `cbor-duplicate-key`) is
asked of the bytes through `coseDecodeRefusal`, after an interim shape that
rethrew those names left a 65KB checkpoint able to crash `audit()`. Behaviour
carried forward unchanged: `manifest-terms-mismatch` keeps its split - with a
usable issuer pin the walk is the attested set and the departure is a finding,
without a pin the same departure is a warning that does not by itself fail the
audit - and `requestHash` is the SHA-256 of the six-field canonical document in
lowercase hex, the digest the posted `-03` named a hash for without naming.

`0.6.0` was the release before it. It names
the CBOR refuse codes (`cbor-eof`, `cbor-too-deep`, `cbor-too-large`,
`cbor-unsupported`, `cbor-duplicate-key`) and the audit input bound
(`audit-too-large`) that used to surface as a `RangeError` or an
unbounded walk. It also narrows `manifest-terms-mismatch`: with a
usable issuer pin the walk is the attested set and the charge is a
finding; without a pin the same departure is a warning and does not by
itself fail the audit. It also binds `requestHash` as SHA-256 of the
six-field canonical document (lowercase hex); the posted draft names a
hash but not the digest.

Checked from the published packages rather than from this tree: a clean install
of `@cedulon/audit@0.6.0` in an empty folder reports no terms finding for a
receipt the pinned issuer key does not attest, reports the same departure as a
warning when no issuer key is pinned, and still reports a finding and `ok:
false` for a departure the pinned key does attest. A clean install of
`@cedulon/core@0.6.0` returns a 64-character lowercase hex digest from
`requestHashOf`, matching the value the conformance run records.

Ten packages are published on npm at `0.25.0`, so the server runs without a
clone: `npx -y @cedulon/mcp-server`. 0.5.0 carries `MUST-T4-17` and
`MUST-T8-9`, and it breaks: an audit that used to return a clean
unconditional result over a receipt carrying the hash of terms it departs from
now reports `manifest-terms-mismatch` and fails. Checked from the published
package rather than from this tree: a clean install of `@cedulon/audit@0.5.0`
in an empty folder reports that finding for a receipt of 99 against a manifest
of 1, with the guarantee still unconditional, because every root was supplied
and the statement being made is not in doubt. 0.3.0 was the breaking release and
`docs/UPGRADING.md` says what breaks and why; the short version is that a
verifier which kept the old behaviour would keep reporting a clean audit over a
forged receipt. 0.3.1 breaks nothing further: it repairs three defects an
independent runner found on Linux, and a fourth found while repairing them.
0.4.0 does break: the payment path refuses a presented Trade Manifest that no
supplied key attributes, where it used to settle against the key the manifest
carried. The same release adds that fifth trust root to the audit path, which
reports rather than refuses, and names the external-rail bound on T12 in the
draft. The extract-evidence exits from `indeterminate` are built and red-then-green: authenticated presence settles late, authenticated full-window absence releases the authority. The reversing-entry branch of `MUST-T12-4` still has no evidence object, so T12-4 is executed for the extract branch and open for the reversal branch.

Checked from npm rather than from this tree: a clean install of
`@cedulon/mcp-server@0.22.1` answers `initialize` reporting `0.22.1`, lists
five tools, and names `counts` on `cedulon_audit` and `cedulon_export_ledger`;
the install pulls nine `@cedulon` packages, and `@cedulon/audit@0.21.0`
declares `@cedulon/effect-extract` among its dependencies, which
`@cedulon/audit@0.12.0` did not. A clean install of
`@cedulon/checkpoint@0.21.0` exports `strictHexBytes`,
`validInclusionProof`, `verifyInclusionEnvelope`, `verifyInclusion`,
`checkpointHash` (new in 0.16.0) and, new in 0.18.0, `verifyInclusionDetailed`
and `rfc9162Root`, and nothing named `verifyInclusionReceipt`; a clean pack of `@cedulon/audit@0.12.0`
reads its layer-2 candidate through `strictHexBytes` and its proof through
`validInclusionProof`, and still carries the
`unreconciled` and `carried` classes 0.11.0 added and the gate that keeps a
refused extract's window from sieving the population. A clean pack of
`@cedulon/audit@0.11.0` in an empty folder carries the
`unreconciled` and `carried` classes this version adds and the gate that keeps
a refused extract's window from sieving the population, and still carries the
`extractRejected` gate that stops a refused extract supplying a settlement
finding and the `settlement-comparison-skipped` warning that says the
reconciliation did not run, which 0.9.0 added. The release before this one,
0.10.0, added `extract` on `cedulon_audit` and the `malformed-extract-window`
refusal, which a clean pack of `@cedulon/x402-adapter@0.11.0` still carries.
The release before that carried
`unstated-audit-scope`, the `AuditScope` type on the report and the finding
object, and the unpinned-witness warning that no longer says a check ran on a
branch that runs none. The one before those answered its own three: an oversized
checkpoint comes back as a finding naming `cbor-too-large` instead of taking
the audit down, an extract carrying a non-finite number verifies false and
leaves the guarantee conditional instead of throwing, and both `signManifest`
and `signReceipt` refuse an amount spelled `01`. The same
check against the 0.5.0 packages found that the
installed `dist/session.js` refuses a lock it cannot take with a reason rather
than an exception and checks the state path before reading its fingerprint, and
that the
installed `@cedulon/audit` carries the finding codes that round added -
`issuer-key-mismatch`, `countersign-key-mismatch`, `countersign-missing`,
`witness-entry-unattributable` and the three `unauthenticated-*` warnings.
`padNonce` is gone from the installed `@cedulon/receipts`, and `verifyReceipt`
and `verifyInclusionReceipt` took the key to check against. 0.12.0 (prepared,
not published) splits that surface into `verifyInclusionEnvelope` and
`verifyInclusion`. `0.2.x` predates all
of it and `0.1.0` predates `-01` as well.

Every tool the server exposes carries a title and the hint that applies to it:
four read-only, and `cedulon_spend`, which appends a receipt and is therefore
neither destructive nor idempotent. All five declare `openWorldHint: false`,
which is a measurement rather than a claim: this package and the six it depends
on contain no HTTP client and no socket, and their only dependency outside the
project is the MCP SDK. A test reads those annotations off the wire, so a tool
added without them fails the suite instead of failing a review.

Identity on this server is the process boundary, said plainly so nobody reads
more into it. The stdio transport runs as the user who started the process;
that account is the principal, and there is no in-band authentication - a
username or token field would authenticate nothing the OS has not already
decided, and building one would suggest a separation the transport cannot
provide. The roles the protocol names are key possession, not accounts:

| Role | Holds | Can |
|---|---|---|
| Issuer | the receipt signing key (this server's state file) | sign receipts and checkpoints |
| Payee | a countersigning key | countersign a receipt it accepts |
| Witness | a witness key | co-sign checkpoints for transparency |
| Decision (PDP) | a decision-token key | sign Decision Tokens |
| Manifest publisher | a manifest key | sign Trade Manifests |
| Auditor | public pins only, no secret | verify and audit, on a machine the issuer does not control |
| Operator | the OS account owning the state file | start and stop the server; is the principal |

The auditor row is the product's whole claim, so it is worth repeating: an
auditor holds nothing secret and runs elsewhere. Two issuers must not share one
state file - `MUST-T12-3` makes that failure loud rather than silent - and a
multi-tenant server would be a different product with a database and row-level
isolation, deliberately not this one.

`@cedulon/base-extract` and `@cedulon/mcp-guard` are not published and are
marked `private`, so a workspace publish skips them rather than relying on
this sentence staying true. Both build to `dist` like the other packages;
they are packable and unpublished. `demo:live` imports `base-extract`.

`npm run mcpb` packs the released package into an `.mcpb` bundle for one-click
desktop install. The 0.25.0 bundle was built and unpacked: its manifest states
`0.25.0` and the server inside it installs `@cedulon/mcp-server@^0.25.0`. Every
`@cedulon` package inside it reads `0.25.0`, nine of them, with no older copy left beside them.
It is attached to the GitHub release `v0.25.0` as `cedulon-0.25.0.mcpb`,
4,328,674 bytes, SHA-256
`d3f603ddbf1b0056217875fafffc6b40f73137f778eb12092884ff3c0b7c7ce0`, built and
attached by the tagged run's release job, and the release notes carry that
digest; on 17 December it was downloaded back from the release, hashed the
same, and unpacked for the counts above.
The 0.24.0 bundle was built and unpacked: its manifest states
`0.24.0` and the server inside it installs `@cedulon/mcp-server@^0.24.0`. Every
`@cedulon` package inside it reads `0.24.0`, nine of them, with no older copy left beside them.
It is attached to the GitHub release `v0.24.0` as `cedulon-0.24.0.mcpb`,
4,238,789 bytes, SHA-256
`21969d7d155f4ff2cd4bd2a22dcc8568fcf9b0ac08591a67c109d93b9495c475`, built and
attached by the tagged run's release job, and the release notes carry that
digest; on 15 December it was downloaded back from the release, hashed the
same, and unpacked for the counts above.
The 0.23.0 bundle was built and unpacked: its manifest states
`0.23.0` and the server inside it installs `@cedulon/mcp-server@^0.23.0`. Every
`@cedulon` package inside it reads `0.23.0`, nine of them, with no older copy left beside them.
It is attached to the GitHub release `v0.23.0` as `cedulon-0.23.0.mcpb`,
4,194,940 bytes, SHA-256
`cbfae7a0e5a6b7fd4c38132a7590e1d6b92e3bdac91d3ae0f4d42dd364d9056a`, and the
release notes carry that digest; on 15 December it was downloaded back
through the GitHub CLI, hashed the same, and unpacked for the counts above.
The 0.22.1 bundle was built and unpacked: its manifest states
`0.22.1` and the server inside it installs `@cedulon/mcp-server@^0.22.1`. Every
`@cedulon` package inside it reads `0.22.1`, nine of them, with no older copy left beside them.
It is attached to the GitHub release `v0.22.1` as `cedulon-0.22.1.mcpb`,
4,173,291 bytes, SHA-256
`24d785fc836a3975bd787563f997a246dbd5bc460dc647a65488541c549781a7`, built and
attached by the tagged run's release job; on 14 December it was downloaded back
through the GitHub CLI, hashed the same, and unpacked for the counts above. The builder installs the published version rather than the
working tree, so it refuses to build a version npm does not have; that is what
keeps the bundle honest about what a user receives.

The 0.13.1 bundle is attached to the GitHub release `v0.13.1` as
`cedulon-0.13.1.mcpb`, 3,968,632 bytes, SHA-256
`fa14e51f15e365ce164b9b3b3593d1375c6bc1146eccdeb17f3af21bdd039c72`, built and
attached by the `finish` dispatch run rather than by the tagged run, which died
at the npm readback before its release job could start. On 11 September the
asset was downloaded back through the GitHub CLI, unpacked, and every
`@cedulon` package inside it read `0.13.1`. The 0.13.0 bundle before it was
`cedulon-0.13.0.mcpb`, 3,877,165 bytes, SHA-256
`b705d792ec15839d083b30a7c5095e39a20148461b179c89496da2e810cb5ee3`, built and
attached by the tagged run's release job (on its rerun) rather than by hand,
and the release notes, taken from the 0.13.0 section of `docs/UPGRADING.md`
by `scripts/release-notes.ts`, carry that digest. On 5 September the asset
was downloaded back through the GitHub CLI and hashed the same. The 0.12.0
bundle before it, `cedulon-0.12.0.mcpb` (3,861,094 bytes, SHA-256
`2bbb9972a5af93f9db22fdcfa1c26a769d4a185e6ab47cab1d475edae1ded851`), was
built and attached by hand on 3 September and downloaded back twice.
The release was created by hand, as `v0.11.0` had been (3,859,661 bytes,
`ebaa32f0…069e67`): `release.yml` carried a job for it on the `v0.12.0` tag,
but that job never started, because the post-release check ahead of it in the
publish job failed as it does on every tagged run. The check has its own job
now, and the bundle job is unproven until the next tag runs it.

The bundle's manifest declares its privacy policy at
<https://cedulon.com/privacy.html>, which is also linked from the README that
ships inside the package. A missing or incomplete privacy policy is an outright
rejection from the Anthropic connector directory, so a test checks the manifest
declaration, the HTTPS scheme, and the shipped README together. The desktop
extension submission form was filed twice: on 27 August 2026 with the 0.2.4
bundle, and on 3 September 2026 with the 0.12.0 bundle, the second filed as
a new submission rather than as an update to the first. Anthropic states that
it does not respond to every submission; as of 3 September it has not
responded to either, and this sentence said nothing had been submitted until
that day, which was wrong for a week.

Smithery lists the server as `dogrucanemek/cedulon` since 3 September 2026
(release `9cc8b89c`, published with `@smithery/cli` 4.11.1 from a bundle). The
bundle it holds is the 0.12.0 bundle with one difference: the manifest's
`tools` list is removed and `tools_generated` is set, 3,860,925 bytes, SHA-256
`21f34d9250c8351df6cf88146f0824add165a5502d306afbacf2fedb0aba4afd`. The
reason is a disagreement between two specifications: the CLI copies the
manifest's `tools` entries into a server card that requires an `inputSchema`
on each, and the MCPB manifest validator refuses an `inputSchema` on a tool
entry, so a manifest that lists its tools cannot be published there and a
manifest that could be published is not a valid bundle; the tools list was
the thing to drop. Read back from the listing the same day, before anything
was typed into its settings: no description and no tools were shown, the
score read 28/100, and the hosted URL the publish command printed answered
404. The card is what the CLI sent, name and version; it is not what the
server exposes. The description, homepage and repository were then entered
by hand in the listing's settings, after which the page showed them and the
score read 52/100; the tools are still not listed there, because nothing
the CLI sends carries them. The `v0.12.0` GitHub release carries the
unaltered bundle.

The server is listed on Glama at `dogrucanemek-alt/cedulon`. License and
quality both grade A, Install Server is active, and the release listed there is
0.5.0. That number moves when Glama is actually updated, not when npm is, and it
sat at 0.2.3 for three releases: anyone installing from that listing was getting
the payment path from before 0.4.0 refused an unattributable manifest. Glama
builds from its own spec rather than the `Dockerfile` here, and it builds the
commit it last synced rather than the one on the remote, so the head is worth
checking before a build and not after. The 0.5.0 build ran against `5b080e6`,
started, and listed five tools.

The server is listed in the MCP Registry as `io.github.dogrucanemek-alt/cedulon`,
where `0.25.0` is the current version (`isLatest`), read back from the registry
API rather than from the publish command's own output, on 17 December 2026.
That entry's `publishedAt` is 16 December 2026 at 21:07 UTC, pushed by the
tagged run's own registry step. The `0.24.0`
entry before it has `publishedAt` 15 December 2026 at 20:22 UTC, the `0.23.0`
entry before that has `publishedAt` 14 December 2026 at 15:53 UTC, the `0.22.1`
entry before that has `publishedAt` 14 December 2026 at 00:51 UTC, and the
`0.22.0` entry before that was pushed by the tagged run's own registry step
through its OIDC login, on 12 December at 10:12 UTC, in the same run that
published the nine packages to npm and read them back. The `0.21.1` entry before it was pushed the same way on
11 December at 23:11 UTC, the `0.21.0` entry on 8 December at 14:26 UTC, the `0.20.1` entry on 6 December at 14:18 UTC, the `0.20.0` entry on 5 December at 12:37 UTC, the `0.19.0` entry on 28 November at 22:19 UTC, the `0.18.0` entry on
12 November at 10:45 UTC, the `0.17.0` entry on
31 October at 13:26 UTC, the `0.16.0` entry on
26 October at 00:23 UTC, the `0.15.0` entry on 16 October at 09:01 UTC, and the `0.14.0` entry on 15 October at 14:20 UTC. Before that, `0.13.1` was pushed by hand, hours
after `0.13.1` reached npm, because the tagged run died at the readback and
never got to its registry step; the `finish` dispatch mode then found the
version already listed and skipped the publish rather than failing on it. The
entry before that was `0.13.0`, on 5 September at
about 23:00 UTC, pushed by the tagged run's own registry step through its
OIDC login, minutes after `0.13.0` had gone to npm: the first tag on which
that step ran. On 3 September the `0.12.0` entry had been pushed by hand,
forty minutes after the npm publish, because the post-release check then sat
ahead of the registry step and failed as it does on every tagged run; the
check has its own job now and the step ran. `server.json` is the entry it
was published from, and the listing names `@cedulon/mcp-server` at the same
`0.16.0`. On that
reading the two channels are in step. The `0.11.0` listing had been pushed by
hand the same way on 2 September at 23:59 UTC. The search endpoint
answered a stale version for a short while after an earlier publish returned;
the versions endpoint is what settles it, and a reader checking the listing
right after a publish should ask that one.

That is a dated observation and not a claim about now. The listing moves whenever
someone runs `mcp-publisher`, this page is not notified when they do, and an
earlier revision of this paragraph asserted the listing could not have moved
between two readings. It could, and it did: the entry sat at `0.7.0` for two
releases and then caught up in one push. What is stated here is the reading and
its date; whether the numbers still agree is a question for the registry, and
`tests/published-as.test.ts` asks it rather than trusting this sentence. That
test asks two things and keeps them apart: whether the version this page names
was ever served, which holds at this commit forever, and whether it is the one
served today, which a pinned commit cannot promise. At a commit the listing has
moved past, the second reports "this pin is fine, the world moved" instead of a
failure; a checkout whose own version is the one being served still fails when
this page names the one before it. Nicholas Templeman reproduced `da7bf9b` on 5
September, after 0.13.0 shipped, and got the red that told him nothing about
which of the two had failed; that is the run this distinction comes from.

`release.yml` still sends packages to npm from the tag. It also carries an
MCP Registry step (`mcp-publisher login github-oidc` then `publish`) after the
npm readback; the post-release check has a job of its own. The step ran on the
0.13.0, 0.14.0, 0.15.0 and 0.16.0 tags. When a tagged run stops before it, the entry is pushed
by `finish` mode or by hand and can lag behind npm - it spent half a day on
`0.6.0` while npm served `0.7.0` - so when the numbers differ, this paragraph
is where both get named. Earlier listings: `0.2.1` announced itself as `0.2.0`
over `initialize`, because the version was written out a second time in the
source; `0.2.2` replaced that. `tests/release-manifest.test.ts` and the version
check in `tests/mcp-server.test.ts` compare those declarations against each
other.

Round 1 of external review is folded in, and the normative points it produced
are written into `spec/draft-dogru-cedulon-01.md`, posted on the datatracker
as rev 01. See `docs/EXTERNAL_REVIEW.md` for the findings and what changed.

Round 2 produced `spec/draft-dogru-cedulon-02.md`, posted as rev 02. Two
readers showed that the checkpoint carried the T11 guarantee while nothing
registered it or read it back: the anchoring section profiled only the receipt,
no verification step consumed a transparency receipt, equivocation could not
fire against a chain its own rules make consecutive, and a window total had no
redaction rule. `MUST-T11-10` through `MUST-T11-14` close those, and
`MUST-T9-5` carries the window total into the privacy requirements.

Round 3 came from a static review by an outside reader and was measured rather
than repeated: each claim was reproduced with a probe before any code moved.
The heaviest was a complete bypass. `MUST-T10-8` says a rail extract must be
verified against a key supplied out of band, "not against a key the extract
carries" - but that lesson had been applied to the rail extract alone. Receipts,
checkpoints, decision tokens and transparency inclusion receipts were still
verified against the key travelling inside them, so an attacker who never
touched the issuer key could mint their own, sign a receipt for an unauthorised
settlement, and the audit reported nothing at all.

`audit()` now takes `issuerTrust` and `witnessTrust` beside `trust`, and
`verifyReceipt`, `verifyCheckpoint`, `verifyDecisionToken` and
`verifyInclusionReceipt` each took the key to check against as an optional
argument. 0.12.0 (prepared, not published) replaces that last name with
`verifyInclusionEnvelope` (envelope) and `verifyInclusion` (candidate bytes). A receipt that does not answer to the pinned issuer is reported as
`issuer-key-mismatch` and is not counted as coverage, so the settlement it named
stays reported. An audit given no issuer or witness key says so
(`unauthenticated-issuer`, `unauthenticated-witness`) instead of reaching an
unconditional guarantee. The same round closed a policy limit with no lower
bound, an `allowedTools` list a caller could skip by omitting the field, a nonce
padding that made two different requests share one receipt nonce, and a state
file that stored the signing key with no mode and no atomic write.

Round 4 is the first one filed against posted archive bytes rather
than a working tree. A reader ran the -04 Appendix A vectors against
the exact datatracker bytes before reading, confirmed both signatures
and byte-for-byte re-encoding, and then filed a first-failure list:
eight points where an independent implementation could no longer be
built from the text, one question, and three mechanical defects. The
sharpest was an appendable countersignature that could fail an honest
audit - the same lesson `MUST-T8-9` already encoded, missed one object
over. The repairs landed in two waves on master (eleven commits to
`94f07e9`, two more to `c263834`), every guard red before its fix, and
`spec/draft-dogru-cedulon-05.md` carries the text side; see
`docs/EXTERNAL_REVIEW.md` Round 4 for the per-item record.

A second pass over the same round, prompted by an independent reader, found that
half a fix is its own failure mode. Setting a forged receipt aside for matching
was not enough while the totals, the head and the chain still walked the whole
submitted list: one receipt from a key the verifier had already rejected wrote
"the checkpoint lied" and "the chain is broken" against an honest issuer, and
noise like that argues for switching the pin off. The same shape appeared in the
witness: an unpinned inclusion receipt could carry a rival body for an epoch and
have the honest issuer reported for equivocating. Both now reason only over what
the pinned roots attest. `payeeTrust` closes the countersignature, which travels
beside the issuer signature without being covered by it; `issuerTrust` accepts a
list of keys so an honest rotation does not read as a wall of findings; and the
policy engine now checks a decision token against the key it signs with rather
than the key the token carries.

A third pass, again from the same reader, found the same shape once more, and
one of them inside the fix itself. An issuer pin nothing could be read from left
every submitted receipt attested, so a forged receipt counted as coverage again
and the report closed on "the pin is broken" while the naked settlement went
unmentioned - a broken setting granting trust instead of withholding it. One
mistyped key in a rotation list no longer discards the others. The
countersignature and redaction checks, and the witness's withheld check, now read
the attested set like everything else.

A fourth pass answered the same question again. An unreadable pin correctly
attests nothing, but it was also taking the receipts' own defects down with it -
a duplicate rail ref and a settled receipt with no ref are facts about the
submitted set, not claims about who signed it. A transparency entry with its
body removed accused whoever was under audit whenever no issuer key was pinned.
And naming a payee key created an expectation that deleting the countersignature
silently cancelled, so an attacker could remove their own failed forgery and the
report went back to unconditional.

That fix in turn re-opened the door it had just closed, one layer down: asking
the self-consistency question of everything submitted let an attacker mint a
receipt claiming a rail ref the honest issuer already used, and the duplicate was
reported against the honest set. It is asked of the accepted receipts now, and of
everything only when there is no accepted set to speak of.

A fifth pass found the swing had moved rather than stopped. Scoping the
self-consistency question to the accepted set silenced what a rejected receipt
says about itself, so those two questions are now separated by what they accuse:
a defect keyed by the offending receipt is always reported, a clash keyed by a
shared rail ref only among receipts the verifier accepts. Requiring a body before
a log entry may accuse anyone had silenced a real withholding as soon as the body
was stripped, so an entry nobody can attribute is now a warning rather than
nothing. And an unreadable issuer pin was cancelling the payee expectation it had
nothing to do with.

The state file got the rest of that pass. Comparing the file against what the
session last saw does not survive two writers that both read first: ten
concurrent pairs lost six receipts with both sides reporting success. The compare
and the write are under an exclusive lock now. `stateProtection` walks the whole
path rather than the immediate parent, since a grandparent anyone can write lets
the parent be renamed away with the key in it, and symlinks are refused at every
save rather than only at startup. The live receipt issuer signs through a
`Signer` (`pemSigner`); the state file still stores the PEM pair.

The sharpest finding of the whole round came from that lock rather than from the
audit engine. The server settled, appended the receipt, and saved - so a save
that failed left the rail ledger holding a settlement whose receipt existed only
in memory. Restart, and it is a settlement with no receipt: the exact condition
this project exists to make impossible, produced by the server itself. Settling
and saving now happen under one lock, and a spend whose record cannot be written
is refused before any money moves.

Holding the settle and the save under one lock was not enough on its own: an I/O
failure still left the payment complete in memory with the disk unchanged, and
the next successful save wrote out a payment the caller had been told failed. The
operation is now undone as a unit - receipt, ledger row, nonce and payment slot -
and refused with a reason the operator can act on. `reload()` ends the
wedged-after-conflict state. `cedulon_audit` takes the trust roots, without which
it was checking this server's records against this server's own key.

Two platform facts are recorded rather than papered over. The state file mode is
0600 where the filesystem honours it and has no effect on Windows or on mounts
that ignore POSIX modes, so `stateProtection` is now read back off the file
instead of inferred from `process.platform` - it said `owner-only` over a
world-readable file on a Windows drive mounted in WSL. And two servers sharing a
state path used to lose a receipt to whichever renamed last; a save over a state
the session did not produce now fails loudly. `stateProtection` also reads the
containing directory, distinguishes an absent file from an unprotected one, and
the server refuses a state path that is a symlink.

The spec side of this is closed in `-03`, written after the code it describes,
which is the order that was got wrong once already. `MUST-T10-8` now has its
counterpart for receipts and checkpoints (`MUST-T4-9`), for decision tokens
(`MUST-T6-6`) and for inclusion receipts (`MUST-T11-15`). That draft is posted
on the IETF datatracker.

On Windows the issuer private key is written as a CurrentUser DPAPI blob
(`keys.receiptPrivateDpapi`); the rest of the state file stays clear.
`stateProtection` reports `encrypted-at-rest` only after the file is
re-read as a blob and this process has unprotected it and signed with it.
A blob that cannot be opened is `cedulon-state-key-unreadable` and does
not mint a replacement key. POSIX still writes the PEM. macOS Keychain
is not built. The hosted Windows job's last published count is unchanged
in the opening paragraph until that job is measured again.

Not measured on this host: a second Windows user reading the file, and
PID reuse on a stale lock. `demo:unguarded` remains the intentional hole.

## Second implementation (Verax)

The living draft's Implementation Status names a second
implementation. Same author as this document; not an independent
implementation.

Verax is an MCP body at <https://github.com/verax-ai/verax>.
`@verax-ai/body` and `@verax-ai/proxy` consume `@cedulon/cose`,
`@cedulon/core`, `@cedulon/effect-extract` and `@cedulon/checkpoint`,
and `@verax-ai/proxy` also consumes `@cedulon/audit` and
`@cedulon/x402-adapter`, all at `@cedulon/*` 0.16.0, to write signed
decision records, effect extracts and checkpoints and to explain a
window. `@cedulon/x402-adapter` is used for its types; there is no
live x402 rail.

The packages `@verax-ai/body`, `@verax-ai/proxy` and
`@verax-ai/inventory` are on npm at 0.11.0
(<https://www.npmjs.com/package/@verax-ai/body>,
<https://www.npmjs.com/package/@verax-ai/proxy>,
<https://www.npmjs.com/package/@verax-ai/inventory>). The MCP
Registry name is `io.github.verax-ai/verax`. The archived release is
<https://doi.org/10.5281/zenodo.22811593>.

Maturity is research and pilot. Witnesses are self or same-org. One
live spend row has been reconciled against a card statement: 10.00 TRY
on 6 September 2026, a charge made by hand after the rail deferred it
and an operator approved it. That statement carried dates without
times and the rule named no descriptor, so the row was matched on the
wide date window by amount, currency and class; a settled rather than
a pending row is unproven, as is a statement holding several rows of
one amount. A tenant boundary has not been exercised with two live
customers. License: Apache-2.0. Contact: the author of
draft-dogru-cedulon.

Version compatibility: Verax 0.11.0 depends on `@cedulon/*` 0.16.0.
Those packages are not claimed to implement a posted revision: 0.14.0,
0.15.0 and 0.16.0 each changed verifier behaviour after
draft-dogru-cedulon-09 was posted, as `docs/UPGRADING.md` records, and
no posted revision describes the result.

What Verax itself has not proven is recorded in that repository's
`docs/STATUS.md`, not here.

## Resolution draft

`draft-dogru-cedulon-resolution-00` specifies the record that closes a
Decision Profile deferral: a Resolution Record, signed by the Decider,
naming the deferral it resolves, the operator who approved it and the
channel the approval arrived through. It registers no media type and
defines no `MUST-T<n>-<m>` identity. Requirements are `MUST-RS-1`
through `MUST-RS-9`, the same family shape as the decision profile's
`MUST-DP-<n>`.

`MUST-RS-1` through `MUST-RS-8` are implemented. `MUST-RS-9` is not implemented:
the counts exist per deferral; there is no report that states them over a
declared window.

## The reader record behind each revision

`-10` moved this account out of the draft's Implementation Status
section, which had grown to carry it revision by revision. It lives
here because it changes when a reader writes, not when the protocol
does, and correcting it should not need a new revision of the draft.
The draft keeps the measured figures and the claims they support.

Every revision has been driven by what a reader found rather than by a
plan.

- `-01` closed a bypass of the completeness claim and a gap about which
  key an extract is checked against.
- `-02` repaired a defect reported against `-01` and independently
  confirmed by a second reader: the object carrying the T11 guarantee
  was neither profiled for registration nor read during verification.
- `-03` answered a question asked against the posted `-02`: should the
  profile accept a pinned witness key and report an absent or
  mismatched pin explicitly. `-02` already required a verifier to take
  the public key from an authenticated channel and to reject a `kid`
  that did not match it; what it did not carry was the verification
  algorithm, the separate root inputs, and the error semantics.
  Following that question into the implementation found the same
  omission for the Spend Receipt, the epoch checkpoint and the Decision
  Token. T12 came from no reader and no adversary: it was found while
  writing the task for one of them, in the ordering the implementation
  itself used.
- `-04` answered a first-failure list filed by an independent reader who
  ran the Appendix A vectors against the exact archive bytes of the
  posted `-03` before reading the text: eight points where an
  implementation could no longer be built from the text alone, one
  question, and three mechanical defects. Eighteen decision points were
  read out of `-03` by someone working from the words alone, and eight
  of them had two defensible answers; five of those eight were the same
  defect in different clothes.
- `-05` added two decoder rules, each the named refusal of a surface
  the posted `-04` left implicit, and turned the placeholder table of
  its IANA section into registration requests. The outside run that
  produced the list recorded its own conditions: Linux x86_64, Python
  3.14.4, cbor2 6.1.4, cryptography 50.0.1, against archive bytes
  SHA-256 `661755c600aede25451ce3a67df4a45d0d964c7b9196dc725dd310723eb8a49f`.
  Reading the posted `-05`, the same reader rebuilt the regenerated
  receipt vector from the text alone and obtained the published 307
  octets byte for byte, SHA-256
  `0f1fe8859faf25de906b08142674f1270656d8ea7bfc00853c2fc6e9d3f5a10b`,
  against archive bytes SHA-256
  `fc8962b3daeed9f8e5b1c2b7d26d605c14873d9de1cbf35743ce59af2c7aa62e`.
  That reader had read parts of the public repository and its package
  metadata, says so, and for that reason does not describe the pass as
  clean-room.
- `-06` and `-07` came from readers implementing from the posted text.

The requirements `-03` and `-04` added came out of five adversarial
rounds against the implementation, each asking a reviewer to break the
code rather than read it, with the reviewer barred from changing it.
Four of those rounds found a defect inside the previous round's repair
rather than in the original code, which is why neither this file nor
the draft describes the result as settled.

The CI sentence in the draft has been corrected once per reader who
measured it. An independent runner reported the first platform
distinction back from a Linux run after the text claimed otherwise, and
a reader re-running the frozen claims pointed out that an earlier
wording, "the whole suite", counted a post-release job that the
pre-release run deliberately excludes.

Independent verifiers in Python, Go, Rust and Java check the shared vectors without the `@cedulon` packages (<https://github.com/dogrucanemek-alt/cedulon-verifiers>); sealed disclosure is verified in Go, Rust and Java, and is pending in Python.

To reproduce any of the above, see `docs/RUN_AS_VERIFIER.md`.
