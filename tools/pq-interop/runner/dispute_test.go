package runner

import (
	"path/filepath"
	"strings"
	"testing"
)

func disputeDir() string { return filepath.Join(v2Dir, "dispute") }

func TestDisputeCheckTableNamesTheEightChainFiles(t *testing.T) {
	want := []string{
		"positive.json", "no-retention.json", "neg-opening-hash.json", "neg-recipient.json",
		"neg-opening-stripped.json", "neg-retention-hash.json", "neg-retention-signer.json", "claims-exceed.json",
	}
	row := v2Row(t, "dispute")
	if len(row.checks) != 0 || len(row.reports) != len(want) {
		t.Fatalf("dispute has %d check rows and %d report rows", len(row.checks), len(row.reports))
	}
	for i, c := range row.reports {
		if c.file != want[i] {
			t.Errorf("report row %d is %s, not %s", i, c.file, want[i])
		}
	}
	if err := checkV2Files(row, disputeDir(), filepath.Join(v2Dir, "pins")); err != nil {
		t.Fatal(err)
	}
}

// Each field of a report row, changed on its own, fails the committed files.
func TestDisputeCheckTableRefusesEachChangedReportField(t *testing.T) {
	row := v2Row(t, "dispute")
	changes := map[string]func(c *v2ReportCheck){
		"ok":        func(c *v2ReportCheck) { c.report.ok = !c.report.ok },
		"guarantee": func(c *v2ReportCheck) { c.report.guarantee = "conditional" },
		"refused":   func(c *v2ReportCheck) { c.report.refused = "retention-claim-undisclosed" },
		"findings":  func(c *v2ReportCheck) { c.report.findings = nil },
		"warnings":  func(c *v2ReportCheck) { c.report.warnings = []string{"recipient-retention-unstated"} },
		"detail":    func(c *v2ReportCheck) { c.detail = "claims amount" },
	}
	for field, change := range changes {
		changed := row
		changed.reports = append([]v2ReportCheck(nil), row.reports...)
		found := 0
		for i := range changed.reports {
			if changed.reports[i].file == "claims-exceed.json" {
				change(&changed.reports[i])
				found++
			}
		}
		if found != 1 {
			t.Fatalf("claims-exceed.json has %d report rows", found)
		}
		err := checkV2Files(changed, disputeDir(), filepath.Join(v2Dir, "pins"))
		if err == nil || !strings.Contains(err.Error(), "dispute/claims-exceed.json: Go gives ") {
			t.Errorf("%s changed: got %v", field, err)
		}
	}
}

func TestDisputeReportFormWritesRefusedOnlyWhenPresent(t *testing.T) {
	cases := []struct {
		report v2Report
		want   string
	}{
		{v2Report{ok: true, guarantee: "unconditional"}, `{"findings":[],"guarantee":"unconditional","ok":true,"warnings":[]}`},
		{refusedReport("retention-signature"), `{"findings":[],"guarantee":"conditional","ok":false,"refused":"retention-signature","warnings":[]}`},
		{v2Report{guarantee: "unconditional", findings: []string{"recipient-claims-exceed-check"}}, `{"findings":["recipient-claims-exceed-check"],"guarantee":"unconditional","ok":false,"warnings":[]}`},
	}
	for _, c := range cases {
		if got := c.report.String(); got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
}

func TestDisputeCheckTableRefusesAMalformedReportRow(t *testing.T) {
	bad := []v2ReportCheck{
		{"positive.json", v2Report{ok: true, guarantee: "always"}, ""},
		{"positive.json", v2Report{ok: true, guarantee: "unconditional", refused: "dispute-shape"}, ""},
		{"positive.json", v2Report{ok: true, guarantee: "unconditional"}, "a detail"},
		{"positive.json", v2Report{guarantee: "unconditional", refused: "dispute-shape"}, "x"},
		{"positive.json", v2Report{guarantee: "conditional"}, "x"},
		{"positive.json", refusedReport("dispute-shape"), ""},
		{v2NodePositive, v2Report{ok: true, guarantee: "unconditional"}, ""},
	}
	for _, c := range bad {
		rows := []v2Generator{{record: "dispute", write: writeDisputeChains, reports: []v2ReportCheck{c}}}
		if err := checkV2Table(rows); err == nil {
			t.Errorf("%s %s (%s): accepted", c.file, c.report.String(), c.detail)
		}
	}
	both := []v2Generator{{record: "dispute", write: writeDisputeChains, reports: disputeChecks, checks: []v2Check{{"positive.json", "", "", false}}}}
	if err := checkV2Table(both); err == nil || !strings.Contains(err.Error(), "two check tables") {
		t.Errorf("checks and reports: got %v", err)
	}
}

// The exit status follows the report's ok: a finding-only report is not ok.
func TestDisputeCmdExitStatus(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	for file, want := range map[string]int{
		"positive.json": 0, "no-retention.json": 0, "neg-recipient.json": 1, "claims-exceed.json": 1,
	} {
		if got := disputeCmd([]string{"-case", filepath.Join(disputeDir(), file), "-pins", pins}); got != want {
			t.Errorf("%s: exit %d, want %d", file, got, want)
		}
	}
	for _, args := range [][]string{
		{"-case", filepath.Join(disputeDir(), "positive.json")},
		{"-case", filepath.Join(v2Dir, "dispute-opening", "positive.json"), "-pins", pins},
		{"-case", filepath.Join(disputeDir(), "positive.json"), "-pins", filepath.Join(v2Dir, "no-such-pins")},
	} {
		if got := disputeCmd(args); got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
}
