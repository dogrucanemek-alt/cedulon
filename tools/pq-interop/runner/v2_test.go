package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v2Dir is the committed v2 directory.
var v2Dir = filepath.Join("..", "..", "..", "interop", "pq", "v2")

func v2Row(t *testing.T, record string) v2Generator {
	t.Helper()
	for _, row := range v2Records {
		if row.record == record {
			return row
		}
	}
	t.Fatalf("v2Records has no row for %s", record)
	return v2Generator{}
}

func TestV2CheckTableGivesTheCommittedFiles(t *testing.T) {
	if err := checkV2Table(v2Records); err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(v2Dir, "pins")
	for _, row := range v2Records {
		if err := checkV2Files(row, filepath.Join(v2Dir, row.record), pins); err != nil {
			t.Error(err)
		}
	}
}

func TestV2CheckTableRefusesAnotherDetail(t *testing.T) {
	row := v2Row(t, "disclosure-record")
	changed := row
	changed.checks = append([]v2Check(nil), row.checks...)
	found := 0
	for i := range changed.checks {
		if changed.checks[i].file == "neg-other-roots.json" {
			changed.checks[i].detail = "receipt-unheld"
			found++
		}
	}
	if found != 1 {
		t.Fatalf("neg-other-roots.json has %d check rows", found)
	}
	err := checkV2Files(changed, filepath.Join(v2Dir, row.record), filepath.Join(v2Dir, "pins"))
	if err == nil || !strings.Contains(err.Error(), "disclosure-record/neg-other-roots.json: Go gives opening-unverified (unpinned-signer)") {
		t.Fatalf("another detail: got %v", err)
	}
}

func TestV2CheckTableRefusesAMissingFileAndAFileWithoutARow(t *testing.T) {
	row := v2Row(t, "erasure-record")
	pins := filepath.Join(v2Dir, "pins")
	dir := t.TempDir()
	if err := checkV2Files(row, dir, pins); err == nil || !strings.Contains(err.Error(), "erasure-record/"+row.checks[0].file+": ") {
		t.Fatalf("a missing file: got %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(v2Dir, row.record, "positive.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkV2Files(row, dir, pins); err == nil || !strings.Contains(err.Error(), "erasure-record/extra.json has no row in the check table") {
		t.Fatalf("a file without a row: got %v", err)
	}
}

func TestV2CheckTableRefusesARowForNodePositiveAndATwiceListedFile(t *testing.T) {
	for _, extra := range []v2Check{{v2NodePositive, "", "", false}, {"positive.json", "", "", false}} {
		rows := append([]v2Generator(nil), v2Records...)
		rows[0].checks = append(append([]v2Check(nil), rows[0].checks...), extra)
		if err := checkV2Table(rows); err == nil || !strings.Contains(err.Error(), "check row") {
			t.Errorf("%s: got %v", extra.file, err)
		}
	}
}

func TestV2CheckTableRefusesANodePositiveFileInTheDisputeDirectory(t *testing.T) {
	row := v2Row(t, "dispute")
	src := filepath.Join(v2Dir, row.record)
	dir := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkV2Files(row, dir, filepath.Join(v2Dir, "pins")); err != nil {
		t.Fatalf("the committed dispute files: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(src, "positive.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, v2NodePositive), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkV2Files(row, dir, filepath.Join(v2Dir, "pins")); err == nil || !strings.Contains(err.Error(), "dispute/"+v2NodePositive+" has no row in the check table") {
		t.Fatalf("a node-positive.json in the dispute directory: got %v", err)
	}
}
