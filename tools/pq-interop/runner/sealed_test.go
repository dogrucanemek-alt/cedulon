package runner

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
// third seal (neg-aad) and the four compact plaintexts after it. Their twelve
// files match each other and the generator. On the Go patch PROVENANCE.md
// records, that file's sealed section is this measurement's statement.
func TestTwelveFilesRepeatUnderSetGlobalRandom(t *testing.T) {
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
	if n1 != 7 || n2 != 7 {
		t.Fatalf("encapsulations %d and %d", n1, n2)
	}
	if len(sealedChecks) != 12 {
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
		t.Fatal("neg-aad.json is not one of the twelve files")
	}
	version := sealedGoVersion()
	claim := strings.Join(sealedProvenance(version), "\n")
	for _, part := range []string{"SetGlobalRandom", "NewSender", "twelve files", v2KemEphemeralLabel, version} {
		if !strings.Contains(claim, part) {
			t.Fatalf("measured statement missing %q", part)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "interop", "pq", "v2", "PROVENANCE.md"))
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

func openCompactFile(t *testing.T, name string) *sealedOutcome {
	t.Helper()
	dir, pins, _ := sealedTemp(t)
	out, err := openSealedFile(filepath.Join(dir, name), pins)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The compact holder file opens to one plaintext, a padded compact triple.
func TestCompactHolderFileOpens(t *testing.T) {
	opened := openCompactFile(t, "positive-holder.json")
	if opened.ref != nil || len(opened.plaintexts) != 1 {
		t.Fatalf("positive-holder: %+v", opened.ref)
	}
	raw, err := hex.DecodeString(opened.plaintexts[0].hex)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || len(raw)%1024 != 0 || len(raw) > sealedPlainMax {
		t.Fatalf("compact plaintext is %d octets", len(raw))
	}
	top, err := decodeCbor(raw)
	if err != nil || top.kind != kindMap {
		t.Fatalf("compact plaintext: %v", err)
	}
	arr, ok := mapInt(top, -71011)
	if !ok || arr.kind != kindArr || len(arr.arr) != 3 {
		t.Fatal("positive-holder plaintext is not the compact triple")
	}
}

// A two-element plaintext of a receipt that names claim -71101 is the missing holder half.
func TestMissingHolderHalfIsPqSignatureMissing(t *testing.T) {
	out := openCompactFile(t, "neg-holder-missing.json")
	if out.ref == nil || out.ref.code != "pq-signature-missing" || out.ref.detail != "pq-absent" {
		t.Fatalf("neg-holder-missing: %+v", out.ref)
	}
}

// A holder half whose last octet differs does not verify under the key claim -71101 names.
func TestChangedHolderHalfIsPqSignatureBad(t *testing.T) {
	out := openCompactFile(t, "neg-holder-changed.json")
	if out.ref == nil || out.ref.code != "pq-signature-bad" || out.ref.detail != "pq-verify" {
		t.Fatalf("neg-holder-changed: %+v", out.ref)
	}
}

// An issuer half that stores a payload other than null is not the detached half.
func TestNonNullIssuerPayloadIsDisclosureEncoding(t *testing.T) {
	out := openCompactFile(t, "neg-issuer-payload.json")
	if out.ref == nil || out.ref.code != "disclosure-encoding" || out.ref.detail != "detached" {
		t.Fatalf("neg-issuer-payload: %+v", out.ref)
	}
}

func compactBuilt(t *testing.T) compactReceipt {
	t.Helper()
	keys, err := deriveV2Keys()
	if err != nil {
		t.Fatal(err)
	}
	issuer, holder, recipient := keys.byName["issuer"], keys.byName["holder"], keys.byName["recipient"]
	built, err := buildCompactReceipt(issuer, holder, thumbOf(recipient))
	if err != nil {
		t.Fatal(err)
	}
	return built
}

// The compact receipt names claim -71101, and its detached issuer half rebuilds to the signed half.
func TestCompactReceiptRebuildsTheIssuerHalf(t *testing.T) {
	built := compactBuilt(t)
	if !presentationNamesHolderPq(built.kbt) {
		t.Fatal("the compact receipt does not name claim -71101")
	}
	detached, err := detachIssuerHalf(built.issuerPq)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, ok := rebuildIssuerHalf(built.kbt, detached)
	if !ok || !bytes.Equal(rebuilt, built.issuerPq) {
		t.Fatal("the detached issuer half did not rebuild to the signed half")
	}
	positive, err := encodeSealedArray([][]byte{built.kbt, detached, built.holderPq})
	if err != nil {
		t.Fatal(err)
	}
	if len(positive)%1024 != 0 || len(positive) > sealedPlainMax {
		t.Fatalf("compact plaintext is %d octets", len(positive))
	}
}

// A two-element array is the plaintext the existing sealed files already use.
func TestTwoElementEncoderMatchesThePlaintext(t *testing.T) {
	built := compactBuilt(t)
	two, err := encodeSealedArray([][]byte{built.kbt, built.issuerPq})
	if err != nil {
		t.Fatal(err)
	}
	same, err := encodeSealedPlaintext(built.kbt, built.issuerPq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(two, same) {
		t.Fatal("the two-element encoder differs from the sealed plaintext")
	}
}

// The issuer half with its full payload makes a plaintext of 17408 octets, over the limit.
func TestFullIssuerPayloadIsOverThePlaintextLimit(t *testing.T) {
	built := compactBuilt(t)
	full, err := sealedArraySize([][]byte{built.kbt, built.issuerPq, built.holderPq})
	if err != nil {
		t.Fatal(err)
	}
	if full != 17408 || full <= sealedPlainMax {
		t.Fatalf("full payload plaintext is %d octets", full)
	}
}

// Three payload octets stay under the limit, and the opener does not treat them as the detached null.
func TestSmallIssuerPayloadStaysUnderTheLimit(t *testing.T) {
	built := compactBuilt(t)
	carried, err := issuerHalfWithPayload(built.issuerPq, []byte{0x01, 0x02, 0x03})
	if err != nil {
		t.Fatal(err)
	}
	small, err := encodeSealedArray([][]byte{built.kbt, carried, built.holderPq})
	if err != nil {
		t.Fatal(err)
	}
	if len(small) > sealedPlainMax {
		t.Fatalf("small payload plaintext is %d octets", len(small))
	}
	if _, ok := rebuildIssuerHalf(built.kbt, carried); ok {
		t.Fatal("a non-null issuer payload was accepted as detached")
	}
}
