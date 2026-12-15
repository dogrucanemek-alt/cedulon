package main

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/cryptotest"
)

func sealedTemp(t *testing.T) (string, string, *v2Keys) {
	t.Helper()
	keys, err := deriveV2Keys()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	pins := filepath.Join(root, "pins")
	if err := os.MkdirAll(pins, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range keys.signers {
		if err := writeJSON(filepath.Join(pins, s.name+".json"), s.pins); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "sealed")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSealedRecords(dir, keys); err != nil {
		t.Fatal(err)
	}
	return dir, pins, keys
}

func TestSealedDirectoryMatchesItsCheckTable(t *testing.T) {
	dir, pins, _ := sealedTemp(t)
	row := v2Row(t, "sealed")
	if err := checkV2Files(row, dir, pins); err != nil {
		t.Fatal(err)
	}
	out, err := openSealedFile(filepath.Join(dir, "positive.json"), pins)
	if err != nil {
		t.Fatal(err)
	}
	if out.ref != nil || len(out.plaintexts) != 2 {
		t.Fatalf("positive: %+v", out.ref)
	}
	for _, plain := range out.plaintexts {
		raw, err := hex.DecodeString(plain.hex)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) == 0 || len(raw)%1024 != 0 {
			t.Fatalf("plaintext %s is %d octets", plain.hash, len(raw))
		}
	}
}

func TestSealedFilesRepeatUnderTheSameSeed(t *testing.T) {
	dirA, _, keys := sealedTemp(t)
	dirB := filepath.Join(t.TempDir(), "sealed")
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSealedRecords(dirB, keys); err != nil {
		t.Fatal(err)
	}
	for _, c := range sealedChecks {
		a, err := os.ReadFile(filepath.Join(dirA, c.file))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dirB, c.file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s differs across two generations", c.file)
		}
	}
}

func TestSealedCheckTableMissesAFile(t *testing.T) {
	dir, pins, _ := sealedTemp(t)
	if err := os.Remove(filepath.Join(dir, "neg-detached.json")); err != nil {
		t.Fatal(err)
	}
	row := v2Row(t, "sealed")
	if err := checkV2Files(row, dir, pins); err == nil {
		t.Fatal("a missing sealed file matched the check table")
	}
}

// Two full generations with hpke.NewSender under SetGlobalRandom, including the
// third seal (neg-aad). Their eight files match each other and the generator.
// On the Go patch PROVENANCE.md records, that file's sealed section is this
// measurement's statement.
func TestEightFilesRepeatUnderSetGlobalRandom(t *testing.T) {
	keys, err := deriveV2Keys()
	if err != nil {
		t.Fatal(err)
	}
	seed := v2SealedSeed(keys.kemEphemeral)
	normal := filepath.Join(t.TempDir(), "generator")
	if err := os.MkdirAll(normal, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSealedRecords(normal, keys); err != nil {
		t.Fatal(err)
	}
	first, n1 := sealedUnderNewSender(t, keys, seed)
	second, n2 := sealedUnderNewSender(t, keys, seed)
	if n1 != 3 || n2 != 3 {
		t.Fatalf("encapsulations %d and %d", n1, n2)
	}
	if len(sealedChecks) != 8 {
		t.Fatalf("sealed files: %d", len(sealedChecks))
	}
	sawAAD := false
	for _, c := range sealedChecks {
		if c.file == "neg-aad.json" {
			sawAAD = true
		}
		a, err := os.ReadFile(filepath.Join(first, c.file))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(second, c.file))
		if err != nil {
			t.Fatal(err)
		}
		g, err := os.ReadFile(filepath.Join(normal, c.file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s differs across two NewSender generations", c.file)
		}
		if !bytes.Equal(a, g) {
			t.Fatalf("%s from NewSender under SetGlobalRandom differs from the generator", c.file)
		}
	}
	if !sawAAD {
		t.Fatal("neg-aad.json is not one of the eight files")
	}
	version := sealedGoVersion()
	claim := strings.Join(sealedProvenance(version), "\n")
	for _, part := range []string{"SetGlobalRandom", "NewSender", "eight files", v2KemEphemeralLabel, version} {
		if !strings.Contains(claim, part) {
			t.Fatalf("measured statement missing %q", part)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "interop", "pq", "v2", "PROVENANCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("sealed-go: "+version)) && !bytes.Contains(raw, []byte(claim)) {
		t.Fatal("PROVENANCE.md does not record this measurement")
	}
}

func sealedUnderNewSender(t *testing.T, keys *v2Keys, seed uint64) (string, int) {
	t.Helper()
	calls := 0
	armed := false
	dir := filepath.Join(t.TempDir(), "sealed")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	err := writeSealedRecordsWith(dir, keys, func(pub hpke.PublicKey, aad, plaintext []byte) ([]byte, []byte, error) {
		if !armed {
			cryptotest.SetGlobalRandom(t, seed)
			armed = true
		}
		calls++
		return sealWithNewSender(pub, aad, plaintext)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir, calls
}
