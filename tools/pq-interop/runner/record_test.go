package runner

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

var presentedCreatedMs = regexp.MustCompile(`"createdMs": ([0-9]+)`)

// disclosureCreatedMsMoved writes disclosure-record/positive.json with its
// presented createdMs moved by delta and returns the path. The signed payload
// and both signatures are those of the positive file, so only the comparison
// of the named presented members can refuse it.
func disclosureCreatedMsMoved(t *testing.T, delta int64) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(v2Dir, "disclosure-record", "positive.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := presentedCreatedMs.FindAllSubmatchIndex(raw, -1)
	if len(found) != 1 {
		t.Fatalf("positive.json states createdMs %d times, not once", len(found))
	}
	start, end := found[0][2], found[0][3]
	ms, err := strconv.ParseInt(string(raw[start:end]), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	moved := append([]byte{}, raw[:start]...)
	moved = append(moved, strconv.FormatInt(ms+delta, 10)...)
	moved = append(moved, raw[end:]...)
	path := filepath.Join(t.TempDir(), "created-ms.json")
	if err := os.WriteFile(path, moved, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// The seven named members of a disclosure record's presented claims are
// compared with the signed payload; another member is ignored.
func TestDisclosureRecordComparesTheNamedPresentedClaims(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	cases := []struct {
		name string
		path string
		code string
	}{
		{"positive", filepath.Join(v2Dir, "disclosure-record", "positive.json"), ""},
		{"an extra unsigned member", filepath.Join(v2Dir, "disclosure-record", "neg-claims.json"), ""},
		{"createdMs + 1", disclosureCreatedMsMoved(t, 1), "pq-suite-mismatch"},
		{"createdMs - 1", disclosureCreatedMsMoved(t, -1), "pq-suite-mismatch"},
	}
	for _, c := range cases {
		ref, err := verifyRecordFile("disclosure-record", c.path, pins)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		switch {
		case c.code == "" && ref != nil:
			t.Errorf("%s: refused %s (%s), want accepted", c.name, ref.code, ref.detail)
		case c.code != "" && ref == nil:
			t.Errorf("%s: accepted, want %s (claims)", c.name, c.code)
		case c.code != "" && (ref.code != c.code || ref.detail != "claims"):
			t.Errorf("%s: refused %s (%s), want %s (claims)", c.name, ref.code, ref.detail, c.code)
		}
	}
}

// The pair that verifies a hybrid opening, retention statement, manifest or
// decision record comes from the caller's pins, and the opener and the
// retention thumbprint are compared with that pair: a presented publicKeyPem
// of another key is not read.
func TestHybridRecordsDoNotReadThePresentedPublicKey(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	other, err := os.ReadFile(filepath.Join(pins, "other.json"))
	if err != nil {
		t.Fatal(err)
	}
	otherPem := regexp.MustCompile(`"ed25519SpkiPem": ("[^"]*")`).FindSubmatch(other)
	if len(otherPem) != 2 {
		t.Fatal("pins/other.json has no ed25519SpkiPem")
	}
	presentedPem := regexp.MustCompile(`"publicKeyPem": "[^"]*"`)
	for _, record := range []string{"dispute-opening", "recipient-retention", "manifest", "decision-record"} {
		raw, err := os.ReadFile(filepath.Join(v2Dir, record, "positive.json"))
		if err != nil {
			t.Fatal(err)
		}
		// Keys are sorted, so the record's own classic half is the last one
		// stated (the retention file states its disclosure record's first).
		found := presentedPem.FindAllIndex(raw, -1)
		if len(found) == 0 {
			t.Fatalf("%s/positive.json states no publicKeyPem", record)
		}
		at := found[len(found)-1]
		swapped := append([]byte{}, raw[:at[0]]...)
		swapped = append(swapped, []byte(`"publicKeyPem": `)...)
		swapped = append(swapped, otherPem[1]...)
		swapped = append(swapped, raw[at[1]:]...)
		path := filepath.Join(t.TempDir(), "swapped.json")
		if err := os.WriteFile(path, swapped, 0o644); err != nil {
			t.Fatal(err)
		}
		ref, err := verifyRecordFile(record, path, pins)
		if err != nil {
			t.Fatalf("%s: %v", record, err)
		}
		if ref != nil {
			t.Errorf("%s: a presented publicKeyPem of the other key: refused %s (%s), want accepted", record, ref.code, ref.detail)
		}
	}
}
