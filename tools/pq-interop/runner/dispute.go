package runner

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The dispute chains of v2: verifyDisputeHybrid
// (packages/audit/src/dispute-hybrid.ts) on a v2/dispute vector file. The
// chain is the hybrid opening under the hybrid roots, the disclosure record
// under the policy with that opening, and the recipient's hybrid retention
// statement under the caller's recipientPolicy, bound to the verified
// record's classic octets. The result is the report, in the form `expected`
// states for a dispute chain.

var disputeRow = recordRow{
	verify:   "verifyDisputeHybrid",
	evidence: []string{"opening", "disclosure", "retention"},
	caller: map[string]string{
		"heldReceiptHashes": "value", "roots": "hybrid-roots",
		"policy": "policy", "recipientPolicy": "policy",
	},
	optional: []string{"recipientPolicy"},
}

// v2Report is a dispute report in the form its file's `expected` states: ok,
// guarantee, the refusal code ("" when the report has none), and the finding
// and warning codes in report order.
type v2Report struct {
	ok        bool
	guarantee string
	refused   string
	findings  []string
	warnings  []string
}

// refusedReport is refused of packages/audit/src/dispute.ts.
func refusedReport(code string) v2Report {
	return v2Report{guarantee: "conditional", refused: code}
}

func (r v2Report) same(o v2Report) bool {
	return r.ok == o.ok && r.guarantee == o.guarantee && r.refused == o.refused && sameList(r.findings, o.findings) && sameList(r.warnings, o.warnings)
}

// MarshalJSON writes the report with sorted keys; `refused` only when the
// report has one, and both code lists as arrays, empty ones included.
func (r v2Report) MarshalJSON() ([]byte, error) {
	list := func(codes []string) []string {
		if codes == nil {
			return []string{}
		}
		return codes
	}
	return json.Marshal(struct {
		Findings  []string `json:"findings"`
		Guarantee string   `json:"guarantee"`
		OK        bool     `json:"ok"`
		Refused   string   `json:"refused,omitempty"`
		Warnings  []string `json:"warnings"`
	}{list(r.findings), r.guarantee, r.ok, r.refused, list(r.warnings)})
}

func (r v2Report) String() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return err.Error()
	}
	return string(raw)
}

// disputeOutcome is a chain's report and the Go detail: the cause of the
// refusal, or the claims of the findings; empty for an accepted report.
type disputeOutcome struct {
	report v2Report
	detail string
}

func refusedOutcome(code, detail string) disputeOutcome {
	return disputeOutcome{report: refusedReport(code), detail: detail}
}

// disputeCmd is `dispute -case <file> -pins <dir>`. stdout is the report as
// one JSON object. The exit status follows the report's `ok`: 0 when ok is
// true, 1 when it is false, for a refusal and for a report with findings
// alone. A usage error, a file that is not a dispute vector, or pins that
// cannot be read exit 2 with nothing on stdout. The Go detail is on stderr.
func disputeCmd(args []string) int {
	fs := flag.NewFlagSet("dispute", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("case", "", "v2 dispute vector file")
	pins := fs.String("pins", "", "v2 pins directory")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *file == "" || *pins == "" {
		fmt.Fprintf(os.Stderr, "usage: pq-interop dispute -case <v2 dispute vector file> -pins <v2 pins directory>\n")
		return 2
	}
	out, err := verifyDisputeFile(*file, *pins)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 2
	}
	raw, err := json.Marshal(out.report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 2
	}
	fmt.Println(string(raw))
	if out.detail != "" {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", out.detail)
	}
	if out.report.ok {
		return 0
	}
	return 1
}

// checkDisputeFile is the dispute chain's row of the check table for one file.
func checkDisputeFile(path, pinsDir string) (v2ReportCheck, error) {
	out, err := verifyDisputeFile(path, pinsDir)
	if err != nil {
		return v2ReportCheck{}, err
	}
	return v2ReportCheck{file: filepath.Base(path), report: out.report, detail: out.detail}, nil
}

// verifyDisputeFile reads the vector file and its pins and returns the
// chain's report, or an error when there is no report.
func verifyDisputeFile(filePath, pinsDir string) (disputeOutcome, error) {
	if info, err := os.Stat(pinsDir); err != nil || !info.IsDir() {
		return disputeOutcome{}, unusable("-pins %s is not a directory", pinsDir)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return disputeOutcome{}, unusable("%s", err.Error())
	}
	evidence, caller, err := readRecordVector(raw, "dispute", disputeRow)
	if err != nil {
		return disputeOutcome{}, err
	}
	pins := pinReader{dir: pinsDir, read: map[string]*pinPair{}, texts: map[string]pinsJSON{}}
	roots, arbiter, err := pins.hybridRoots(caller)
	if err != nil {
		return disputeOutcome{}, err
	}
	policy, err := pins.policy(caller, "policy")
	if err != nil {
		return disputeOutcome{}, err
	}
	// The recipient's pair comes from the caller only; the evidence cannot
	// carry it (readRecordVector refuses any other evidence member).
	var recipientPolicy []*pinPair
	if caller.has("recipientPolicy") {
		if recipientPolicy, err = pins.policy(caller, "recipientPolicy"); err != nil {
			return disputeOutcome{}, err
		}
	}
	held, _ := caller.get("heldReceiptHashes")
	return disputeChain(evidence, roots, arbiter, policy, recipientPolicy, held), nil
}

// disputeChain is verifyDisputeHybrid after its trust and input reads: the
// record with its hybrid opening (verifyDisclosureRecordWithHybridOpening),
// then, when the evidence has a retention statement, the statement under
// recipientPolicy against the verified record's classic octets, and the
// report of retentionReport (packages/audit/src/dispute.ts).
func disputeChain(evidence *jsonObject, roots [][]*pinPair, arbiter []*pinPair, policy, recipientPolicy []*pinPair, held jsVal) disputeOutcome {
	if !evidence.has("opening") || !evidence.has("disclosure") {
		return refusedOutcome("dispute-shape", "evidence")
	}
	opening, _ := evidence.get("opening")
	record, _ := evidence.get("disclosure")
	thumbs := make([]string, len(arbiter))
	for i, pair := range arbiter {
		thumbs[i] = pairThumbprint(pair)
	}
	// A hybrid opening that does not verify keeps its own code.
	hybridOpening := func(held map[string]bool) (openingClaims, string, *refusal) {
		return hybridOpeningUnder(opening, true, roots, held, ctyDisputeOpening)
	}
	facts, ref := verifyDisclosureUnder(record, true, policy, held, ctyDisclosureRecord, hybridOpening, thumbs)
	if ref != nil {
		return refusedOutcome(ref.code, ref.detail)
	}
	if !evidence.has("retention") {
		return disputeOutcome{report: v2Report{ok: true, guarantee: "conditional", warnings: []string{"recipient-retention-unstated"}}}
	}
	if recipientPolicy == nil {
		return refusedOutcome("retention-signature", "no recipientPolicy")
	}
	statement, _ := evidence.get("retention")
	recordHex := hex.EncodeToString(facts.coseBytes)
	signed, ref := hybridRetentionAgainst(statement, true, func() (string, bool) { return recordHex, true }, recipientPolicy, ctyRecipientRetention)
	// A statement no pair of recipientPolicy signed is retention-signature.
	if ref != nil && ref.code == "issuer-key-mismatch" {
		return refusedOutcome("retention-signature", ref.code+" "+ref.detail)
	}
	return retentionOutcome(facts.opening, signed, ref)
}

// boundRefusals are BOUND_REFUSALS of packages/audit/src/dispute.ts: the
// retention refusals that still carry the signature-checked statement.
var boundRefusals = map[string]bool{"retention-until-exceeded": true, "retention-claim-undisclosed": true}

// retentionOutcome is retentionReport of packages/audit/src/dispute.ts. A
// claim of the signed statement that no check of the verified opening reads
// is the finding recipient-claims-exceed-check, also on a bound refusal; the
// report is then not ok, unconditional, and has no refusal.
func retentionOutcome(opening openingClaims, signed *retentionStatement, ref *refusal) disputeOutcome {
	if ref != nil && (!boundRefusals[ref.code] || signed == nil) {
		return refusedOutcome(ref.code, ref.detail)
	}
	if signed == nil {
		return refusedOutcome("dispute-shape", "statement")
	}
	readable := map[string]bool{}
	for _, check := range opening.checks {
		for _, name := range disputeCheckClaims[check] {
			readable[name] = true
		}
	}
	var findings, unread []string
	for _, name := range signed.claims {
		if !readable[name] {
			findings = append(findings, "recipient-claims-exceed-check")
			unread = append(unread, name)
		}
	}
	if len(findings) > 0 {
		return disputeOutcome{report: v2Report{guarantee: "unconditional", findings: findings}, detail: "claims " + strings.Join(unread, ", ")}
	}
	if ref != nil {
		return refusedOutcome(ref.code, ref.detail)
	}
	opened := map[string]bool{}
	for _, check := range opening.checks {
		opened[check] = true
	}
	for _, check := range signed.checks {
		if !opened[check] {
			return refusedOutcome("retention-check-not-opened", check)
		}
	}
	return disputeOutcome{report: v2Report{ok: true, guarantee: "unconditional"}}
}
