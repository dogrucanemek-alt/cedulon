package runner

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// v2Signers is every v2 signer, in the order the pins and PROVENANCE.md list
// them. Distinct keys per signer make a vector fail when a verifier accepts
// one signer's pair for another's record.
var v2Signers = []string{
	"issuer", "payee", "arbiter", "recipient", "rail", "effect",
	"manifest", "decider", "witness", "holder", "other",
}

const (
	// The recipient's 32-octet ML-KEM-1024-P384 private seed. Publishing the
	// label publishes the key, so that a verifier can open the sealed vectors.
	v2KemRecipientLabel = "cedulon-pq-v2 kem recipient seed"
	// The generator's encapsulation randomness.
	v2KemEphemeralLabel = "cedulon-pq-v2 kem ephemeral seed"
)

func v2EdLabel(signer string) string { return "cedulon-pq-v2 " + signer + " ed25519 seed" }
func v2MLLabel(signer string) string { return "cedulon-pq-v2 " + signer + " ml-dsa-87 seed" }

// v2Signer is one signer's pair, both halves derived from its two labels.
type v2Signer struct {
	name   string
	edPriv ed25519.PrivateKey
	edPub  ed25519.PublicKey
	edSPKI []byte
	mlPriv *mldsa.PrivateKey
	mlSPKI []byte
	pins   pinsJSON
}

// v2Keys holds every v2 key. A part takes its keys from here by signer name
// and adds no label.
type v2Keys struct {
	signers      []*v2Signer
	byName       map[string]*v2Signer
	kemRecipient []byte
	kemEphemeral []byte
}

// deriveV2Keys derives the eleven signer pairs and the two KEM seeds. Each
// seed is SHA-256 of its label; no private key is stored.
func deriveV2Keys() (*v2Keys, error) {
	keys := &v2Keys{byName: map[string]*v2Signer{}}
	seenEd := map[string]string{}
	seenML := map[string]string{}
	for _, name := range v2Signers {
		edPriv := ed25519.NewKeyFromSeed(seed(v2EdLabel(name)))
		edPub := edPriv.Public().(ed25519.PublicKey)
		edSPKI, err := ed25519SPKI(edPub)
		if err != nil {
			return nil, fmt.Errorf("%s ed25519: %w", name, err)
		}
		mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed(v2MLLabel(name)))
		if err != nil {
			return nil, fmt.Errorf("%s ml-dsa-87: %w", name, err)
		}
		mlSPKIBytes, err := mlSPKI(mldsa.MLDSA87(), mlPriv.PublicKey().Bytes())
		if err != nil {
			return nil, fmt.Errorf("%s ml-dsa-87: %w", name, err)
		}
		if len(mlSPKIBytes) != mlDSA87SPKI {
			return nil, fmt.Errorf("%s ml-dsa-87 SPKI length", name)
		}
		edHex := hex.EncodeToString(edSPKI)
		mlHex := hex.EncodeToString(mlSPKIBytes)
		if prev, dup := seenEd[edHex]; dup {
			return nil, fmt.Errorf("signers %s and %s share an Ed25519 key", prev, name)
		}
		if prev, dup := seenML[mlHex]; dup {
			return nil, fmt.Errorf("signers %s and %s share an ML-DSA-87 key", prev, name)
		}
		seenEd[edHex] = name
		seenML[mlHex] = name
		s := &v2Signer{
			name:   name,
			edPriv: edPriv,
			edPub:  edPub,
			edSPKI: edSPKI,
			mlPriv: mlPriv,
			mlSPKI: mlSPKIBytes,
			pins:   pinsJSON{Ed25519SpkiPem: pemPublic(edSPKI), MlDsa87SpkiPem: pemPublic(mlSPKIBytes)},
		}
		keys.signers = append(keys.signers, s)
		keys.byName[name] = s
	}
	keys.kemRecipient = seed(v2KemRecipientLabel)
	keys.kemEphemeral = seed(v2KemEphemeralLabel)
	return keys, nil
}

// signer returns the named signer's keys, or an error for a name that is not
// a v2 signer.
func (k *v2Keys) signer(name string) (*v2Signer, error) {
	s, ok := k.byName[name]
	if !ok {
		return nil, fmt.Errorf("%q is not a v2 signer", name)
	}
	return s, nil
}

// v2Generator is one row of the v2 table: one record directory under v2.
type v2Generator struct {
	// record is the directory under v2 and the files' `record` member.
	record string
	// signers are the signer names whose keys sign or pin the files.
	signers []string
	// seeds are the KEM seed labels the files use.
	seeds []string
	// write writes the record's files into dir, which generate has created.
	// generate does not remove files.
	write func(dir string, keys *v2Keys) error
	// checks is the record's check table: one row per file write writes.
	checks []v2Check
	// reports is the check table of a record whose files state a report
	// (the dispute chains), in place of checks.
	reports []v2ReportCheck
}

// v2Check is one row of a record's check table: a file the generator writes
// and what the Go check gives for it. The file's `expected` holds the
// reference's verdict and code; the Go detail, printed on stderr, is held
// here, as the v1 check table of generate holds it. An empty code is an
// acceptance, with an empty detail. `opened` is a sealed file that opens:
// it has neither a code nor a detail, and its verdict is "opened".
type v2Check struct {
	file   string
	code   string
	detail string
	opened bool
}

func (c v2Check) verdict() string {
	if c.opened {
		return "opened"
	}
	if c.code == "" {
		return "accepted"
	}
	return c.code + " (" + c.detail + ")"
}

// v2ReportCheck is one row of a dispute chain's check table: a file the
// generator writes, the whole report Go gives for it, and the Go detail
// printed on stderr: the cause of a refusal, or the claims of the findings.
// An accepted report has no detail.
type v2ReportCheck struct {
	file   string
	report v2Report
	detail string
}

func (c v2ReportCheck) same(o v2ReportCheck) bool {
	return c.file == o.file && c.report.same(o.report) && c.detail == o.detail
}

func (c v2ReportCheck) verdict() string {
	if c.detail == "" {
		return c.report.String()
	}
	return c.report.String() + " (" + c.detail + ")"
}

// v2NodePositive is the file the Node reference writes into each record
// directory after generate (sign-node-vector.ts); it has no check row.
const v2NodePositive = "node-positive.json"

// v2Records is the generator table. `generate -set v2` runs one row per
// record directory, and PROVENANCE.md is written from it. A part that adds a
// record directory adds its row here.
var v2Records = []v2Generator{
	{record: "erasure-record", signers: []string{"issuer", "other"}, write: writeErasureRecords, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "erasure-shape", "record", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "erasure-shape", "classic content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "unpinned-signer", "no issuer root verifies the classic half", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "erasure-shape", "claims members", false},
		{"neg-unsorted.json", "erasure-shape", "payload receiptHashes order", false},
	}},
	{record: "disclosure-record", signers: []string{"issuer", "recipient", "other"}, write: writeDisclosureRecords, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "dispute-shape", "record", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "dispute-shape", "record", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "", "", false},
		{"neg-no-opening.json", "opening-unverified", "dispute-shape", false},
		{"neg-other-roots.json", "opening-unverified", "unpinned-signer", false},
		{"neg-unheld.json", "opening-unverified", "receipt-unheld", false},
	}},
	{record: "dispute-opening", signers: []string{"issuer", "payee", "recipient", "other"}, write: writeDisputeOpenings, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-signature-missing", "legacy-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "", "", false},
		{"neg-parties-unsorted.json", "dispute-shape", "opening payload", false},
		{"neg-opener.json", "opener-mismatch", "opener", false},
	}},
	{record: "recipient-retention", signers: []string{"issuer", "recipient", "other"}, write: writeRecipientRetentions, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-signature-missing", "legacy-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "", "", false},
	}},
	{record: "manifest", signers: []string{"manifest", "other"}, write: writeManifests, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-signature-missing", "legacy-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "", "", false},
	}},
	{record: "decision-record", signers: []string{"decider", "other"}, write: writeDecisionRecords, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-signature-missing", "legacy-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "pq-suite-mismatch", "claims", false},
	}},
	{record: "rail-extract", signers: []string{"rail", "other"}, write: writeRailExtracts, checks: siblingChecks(
		v2Check{"neg-claims.json", "pq-suite-mismatch", "payload", false},
		v2Check{"neg-signature-removed.json", "pq-signature-missing", "legacy-object", false},
		v2Check{"neg-payload.json", "pq-suite-mismatch", "payload", false},
	)},
	{record: "effect-extract", signers: []string{"effect", "other"}, write: writeEffectExtracts, checks: siblingChecks(
		v2Check{"neg-claims.json", "pq-suite-mismatch", "unknown-effect-field-unsigned", false},
	)},
	{record: "inclusion", signers: []string{"issuer", "witness", "other"}, write: writeInclusions, checks: siblingChecks(
		v2Check{"neg-claims.json", "", "", false},
	)},
	{record: "countersign", signers: []string{"issuer", "payee", "other"}, write: writeCountersigns, checks: siblingChecks(
		v2Check{"neg-claims.json", "", "", false},
	)},
	{record: "blinded-holder", signers: []string{"issuer", "holder", "other"}, write: writeBlindedHolders, checks: []v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-suite-mismatch", "presented-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "protected-label", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-claims.json", "pq-suite-mismatch", "disclosure-digest-mismatch", false},
		{"neg-classic-holder.json", "pq-signature-missing", "legacy-object", false},
		{"neg-holder-in-cnf.json", "pq-signature-missing", "legacy-object", false},
		{"neg-holder-key.json", "pq-suite-mismatch", "holder-key", false},
		{"neg-holder-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-holder-on-wrapper.json", "pq-suite-mismatch", "wrapper-members", false},
	}},
	{record: "dispute", signers: []string{"issuer", "payee", "recipient", "other"}, write: writeDisputeChains, reports: disputeChecks},
	{record: "sealed", signers: []string{"issuer", "recipient", "holder"}, seeds: []string{v2KemRecipientLabel, v2KemEphemeralLabel}, write: writeSealedRecords, checks: sealedChecks},
}

// siblingChecks is the check table of a sibling form (countersign,
// inclusion, and the two extracts): the positive file, the design note's
// changes, neg-claims.json's row, and the record's own rows after it. The
// absent half of a sibling form is the member as the empty string, so
// neg-pq-absent.json and neg-pq-empty.json give the same result.
func siblingChecks(claims v2Check, own ...v2Check) []v2Check {
	return append([]v2Check{
		{"positive.json", "", "", false},
		{"neg-pq-absent.json", "pq-signature-missing", "pq-absent", false},
		{"neg-pq-empty.json", "pq-signature-missing", "pq-absent", false},
		{"neg-legacy.json", "pq-signature-missing", "legacy-object", false},
		{"neg-pq-signature.json", "pq-signature-bad", "pq-verify", false},
		{"neg-content-type.json", "pq-suite-mismatch", "content-type", false},
		{"neg-pair-digest.json", "pq-suite-mismatch", "pair-digest", false},
		{"neg-unpinned-pair.json", "issuer-key-mismatch", "kid", false},
		{"neg-mixed-pair.json", "issuer-key-mismatch", "kid", false},
		claims,
	}, own...)
}

var v2RecordName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

var v2FileName = regexp.MustCompile(`^[a-z0-9-]+\.json$`)

func checkV2Table(rows []v2Generator) error {
	signers := map[string]bool{}
	for _, name := range v2Signers {
		signers[name] = true
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if !v2RecordName.MatchString(row.record) || row.record == "pins" {
			return fmt.Errorf("v2 record directory %q", row.record)
		}
		if seen[row.record] {
			return fmt.Errorf("v2 record %q has two rows", row.record)
		}
		seen[row.record] = true
		for _, s := range row.signers {
			if !signers[s] {
				return fmt.Errorf("v2 record %q names signer %q", row.record, s)
			}
		}
		for _, label := range row.seeds {
			if label != v2KemRecipientLabel && label != v2KemEphemeralLabel {
				return fmt.Errorf("v2 record %q names seed %q", row.record, label)
			}
		}
		if row.write == nil {
			return fmt.Errorf("v2 record %q has no generator", row.record)
		}
		if len(row.checks) == 0 && len(row.reports) == 0 {
			return fmt.Errorf("v2 record %q has no check table", row.record)
		}
		if len(row.checks) != 0 && len(row.reports) != 0 {
			return fmt.Errorf("v2 record %q has two check tables", row.record)
		}
		files := map[string]bool{}
		for _, c := range row.reports {
			if !v2FileName.MatchString(c.file) || c.file == v2NodePositive || files[c.file] {
				return fmt.Errorf("v2 record %q check row %q", row.record, c.file)
			}
			files[c.file] = true
			if err := checkV2Report(c); err != nil {
				return fmt.Errorf("v2 record %q check row %q: %w", row.record, c.file, err)
			}
		}
		for _, c := range row.checks {
			if !v2FileName.MatchString(c.file) || c.file == v2NodePositive || files[c.file] {
				return fmt.Errorf("v2 record %q check row %q", row.record, c.file)
			}
			files[c.file] = true
			if c.opened {
				if c.code != "" || c.detail != "" {
					return fmt.Errorf("v2 record %q check row %q: an opened file has neither a code nor a detail", row.record, c.file)
				}
			} else if (c.code == "") != (c.detail == "") {
				return fmt.Errorf("v2 record %q check row %q: a refusal has a code and a detail, an acceptance neither", row.record, c.file)
			}
		}
	}
	return nil
}

// checkV2Report is the shape of a report row: the guarantee is conditional
// or unconditional; an accepted report has no refusal, no finding, and no
// detail; a refused one is conditional with no finding or warning; a report
// that is not ok without a refusal has findings; and a refusal or a finding
// has a detail.
func checkV2Report(c v2ReportCheck) error {
	r := c.report
	switch {
	case r.guarantee != "conditional" && r.guarantee != "unconditional":
		return fmt.Errorf("guarantee %q", r.guarantee)
	case r.ok && (r.refused != "" || len(r.findings) != 0 || c.detail != ""):
		return fmt.Errorf("an accepted report has neither a refusal, a finding, nor a detail")
	case r.refused != "" && (r.guarantee != "conditional" || len(r.findings) != 0 || len(r.warnings) != 0):
		return fmt.Errorf("a refused report is conditional, with no finding or warning")
	case !r.ok && r.refused == "" && len(r.findings) == 0:
		return fmt.Errorf("a report that is not ok has a refusal or a finding")
	case !r.ok && c.detail == "":
		return fmt.Errorf("a refusal or a finding has a detail")
	}
	return nil
}

// checkV2Files runs `verify -record` in Go on every file of the record's
// check table in dir and compares the code and the detail with the table;
// `sealed` and `dispute` for those records, a dispute file's whole report
// included. Every file in dir has a row, except node-positive.json in a
// single-record directory.
func checkV2Files(row v2Generator, dir, pinsDir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, c := range row.checks {
		listed[c.file] = true
	}
	for _, c := range row.reports {
		listed[c.file] = true
	}
	// Only a single-record directory holds the Node reference's file; the
	// dispute and sealed directories list every file they hold.
	nodeSigned := row.record != "dispute" && row.record != "sealed"
	for _, e := range entries {
		if !(nodeSigned && e.Name() == v2NodePositive) && !listed[e.Name()] {
			return fmt.Errorf("%s/%s has no row in the check table", row.record, e.Name())
		}
	}
	for _, c := range row.reports {
		got, err := checkDisputeFile(filepath.Join(dir, c.file), pinsDir)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", row.record, c.file, err)
		}
		if !got.same(c) {
			return fmt.Errorf("%s/%s: Go gives %s, the check table states %s", row.record, c.file, got.verdict(), c.verdict())
		}
	}
	for _, c := range row.checks {
		var got v2Check
		if row.record == "sealed" {
			var err error
			got, err = checkSealedFile(filepath.Join(dir, c.file), pinsDir)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", row.record, c.file, err)
			}
		} else {
			ref, err := verifyRecordFile(row.record, filepath.Join(dir, c.file), pinsDir)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", row.record, c.file, err)
			}
			got = v2Check{file: c.file}
			if ref != nil {
				got.code, got.detail = ref.code, ref.detail
			}
		}
		if got != c {
			return fmt.Errorf("%s/%s: Go gives %s, the check table states %s", row.record, c.file, got.verdict(), c.verdict())
		}
	}
	return nil
}

// generateV2 writes the pins, every record directory of the table,
// PROVENANCE.md, and SHA256SUMS into out. After writing a record directory it
// runs the record's check table on it.
func generateV2(out string) error {
	if err := checkV2Table(v2Records); err != nil {
		return err
	}
	keys, err := deriveV2Keys()
	if err != nil {
		return err
	}
	pinsDir := filepath.Join(out, "pins")
	if err := os.MkdirAll(pinsDir, 0o755); err != nil {
		return err
	}
	for _, s := range keys.signers {
		if err := writeJSON(filepath.Join(pinsDir, s.name+".json"), s.pins); err != nil {
			return err
		}
	}
	for _, row := range v2Records {
		dir := filepath.Join(out, row.record)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := row.write(dir, keys); err != nil {
			return fmt.Errorf("v2 %s: %w", row.record, err)
		}
		if err := checkV2Files(row, dir, pinsDir); err != nil {
			return fmt.Errorf("v2 %s: %w", row.record, err)
		}
	}
	if err := os.WriteFile(filepath.Join(out, "PROVENANCE.md"), []byte(provenanceV2(keys, v2Records)), 0o644); err != nil {
		return err
	}
	return writeChecksums(out)
}

var goRelease = regexp.MustCompile(`^go[0-9]+\.[0-9]+`)

var goPatch = regexp.MustCompile(`^go1\.\d+\.\d+`)

// sealedGoVersion is the Go version that sealed the files, patch included.
// runtime.Version is "go1.27.0" here. The pq job compares sealed bytes only
// when its own `go version` has this same patch.
func sealedGoVersion() string {
	v := runtime.Version()
	if i := strings.IndexByte(v, ' '); i >= 0 {
		v = v[:i]
	}
	if m := goPatch.FindString(v); m != "" {
		return m
	}
	return v
}

// goReleaseLine is the Go release without its patch number. ML-DSA signing
// with SignDeterministic and Ed25519 signing are deterministic by their
// standards, so the bytes do not depend on the patch release or the platform,
// and PROVENANCE.md must not either: the pq job regenerates it and compares
// the bytes.
func goReleaseLine() string {
	v := runtime.Version()
	if m := goRelease.FindString(v); m != "" {
		return "Go " + strings.TrimPrefix(m, "go")
	}
	return "Go " + v
}

func provenanceV2(keys *v2Keys, rows []v2Generator) string {
	lines := []string{
		"# PQ interop v2",
		"",
		"Reference vectors for the Cedulon hybrid records. Private keys are not",
		"stored: every key is derived from SHA-256 of a label below. Each vector",
		"file states its own result in its `expected` member.",
		"",
		"## Tool",
		"",
		"- " + goReleaseLine() + " (`go` line of `tools/pq-interop/go.mod`), standard library only",
		"- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/hpke",
		"",
		"From the repository root, in this order:",
		"",
		"1. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -set v2 -out ../../interop/pq/v2`",
		"2. `node --experimental-strip-types tools/pq-interop/sign-node-vector.ts`",
		"3. `node --experimental-strip-types tools/pq-interop/v2-expected.ts interop/pq/v2`",
		"4. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v2`",
		"",
		"`generate` writes the pins, each record directory of its table, this file,",
		"and `SHA256SUMS`. The second command writes `node-positive.json` in each",
		"single-record directory (not `dispute` or `sealed`): the positive file's",
		"record signed again by the Node reference with the same",
		"pair. Its ML-DSA-87 signature is hedged, so the command writes only a file",
		"that is absent, and a second run does not reproduce it. The third command",
		"writes each file's `expected` member from the TypeScript reference.",
		"`checksum` lists every other file under `v2`, by relative path with `/`",
		"separators, sorted, LF line ends.",
		"",
		"## Seeds",
		"",
		"Each seed is SHA-256 of the UTF-8 octets of its label.",
		"",
		"| Signer | Ed25519 seed label | ML-DSA-87 seed label |",
		"| --- | --- | --- |",
	}
	for _, s := range keys.signers {
		lines = append(lines, "| `"+s.name+"` | `"+v2EdLabel(s.name)+"` | `"+v2MLLabel(s.name)+"` |")
	}
	lines = append(lines,
		"",
		"- KEM recipient: `"+v2KemRecipientLabel+"`, the 32-octet ML-KEM-1024-P384",
		"  private seed of the recipient. Publishing the label publishes the key,",
		"  so that a verifier can open the sealed vectors.",
		"- KEM ephemeral: `"+v2KemEphemeralLabel+"`, the generator's encapsulation",
		"  randomness.",
		"",
		"## Pins",
		"",
		"`pins/<signer>.json` holds `ed25519SpkiPem` and `mlDsa87SpkiPem`, the",
		"format of `v1/go-pins.json`.",
		"",
		"| Signer | Ed25519 SPKI DER SHA-256 | ML-DSA-87 SPKI DER SHA-256 |",
		"| --- | --- | --- |",
	)
	for _, s := range keys.signers {
		lines = append(lines, "| `"+s.name+"` | "+hex.EncodeToString(sha256Sum(s.edSPKI))+" | "+hex.EncodeToString(sha256Sum(s.mlSPKI))+" |")
	}
	lines = append(lines, "", "## Records", "")
	if len(rows) == 0 {
		lines = append(lines, "No record directory yet.")
	}
	for i, row := range rows {
		if i > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "### `"+row.record+"`", "")
		lines = append(lines, "- signers: "+codeList(row.signers))
		lines = append(lines, "- seeds: "+codeList(row.seeds))
		if row.record == "sealed" {
			lines = append(lines, sealedProvenance(sealedGoVersion())...)
		}
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

func codeList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = "`" + item + "`"
	}
	return strings.Join(quoted, ", ")
}
