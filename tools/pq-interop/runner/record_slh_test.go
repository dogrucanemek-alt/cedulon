package runner

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// slhSignatureFiles are the checkpoint-slh files whose result depends on the
// SLH-DSA signature itself, which the standard library cannot verify.
var slhSignatureFiles = []string{"positive-sha2.json", "positive-shake.json", "neg-signature-sha2.json", "neg-signature-shake.json"}

func slhFileExpected(t *testing.T, path string) (verdict, code, detail string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Expected struct {
			Verdict string `json:"verdict"`
			Code    string `json:"code"`
			Detail  string `json:"detail"`
		} `json:"expected"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Expected.Verdict, doc.Expected.Code, doc.Expected.Detail
}

// The ten files whose result does not depend on the SLH-DSA signature give
// their expected verdict, code and detail, with exit status 0 or 1.
func TestCheckpointSlhDecidesTheTenStructureFiles(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	files, err := filepath.Glob(filepath.Join(v2Dir, "checkpoint-slh", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	decided := 0
	for _, path := range files {
		if contains(slhSignatureFiles, filepath.Base(path)) {
			continue
		}
		decided++
		verdict, code, detail := slhFileExpected(t, path)
		ref, err := verifyRecordFile("checkpoint-slh", path, pins)
		if err != nil {
			t.Errorf("%s: no verdict: %v", filepath.Base(path), err)
			continue
		}
		got := "accepted"
		if ref != nil {
			got = "refused " + ref.code + " / " + ref.detail
		}
		want := "accepted"
		if verdict == "refused" {
			want = "refused " + code + " / " + detail
		}
		if got != want {
			t.Errorf("%s: Go gives %s, the file states %s", filepath.Base(path), got, want)
		}
		status := 0
		if verdict == "refused" {
			status = 1
		}
		if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false); st != status {
			t.Errorf("%s: exit status %d, want %d", filepath.Base(path), st, status)
		}
	}
	if decided != 10 {
		t.Errorf("%d files decided without the SLH-DSA signature, want 10", decided)
	}
}

// The four files whose result depends on the SLH-DSA signature pass every
// other step and exit 3: structure checked, signature not checked. None is
// reported as accepted or refused.
func TestCheckpointSlhExitsThreeWhereOnlyTheSignatureIsLeft(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	for _, name := range slhSignatureFiles {
		path := filepath.Join(v2Dir, "checkpoint-slh", name)
		ref, err := verifyRecordFile("checkpoint-slh", path, pins)
		if err != errSlhUnchecked || ref != nil {
			t.Errorf("%s: refusal %v, error %v; want the unchecked signature", name, ref, err)
		}
		if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false); st != 3 {
			t.Errorf("%s: exit status %d, want 3", name, st)
		}
	}
}

// checkpoint-slh reads the checkpoint pairs: -role checkpoint is its own
// role, and -role receipt is a usage error.
func TestCheckpointSlhUsesTheCheckpointPairRole(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	path := filepath.Join(v2Dir, "checkpoint-slh", "absent.json")
	if st := verifyRecordCmd("checkpoint-slh", path, pins, "checkpoint", true, false); st != 0 {
		t.Errorf("-role checkpoint: exit status %d, want 0", st)
	}
	if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", true, false); st != 2 {
		t.Errorf("-role receipt: exit status %d, want 2", st)
	}
}

// slhPinsWith copies the v2 pins directory and rewrites the SLH-DSA pin
// issuer-slh-sha2 through change, which gets the SPKI DER and the AKP hex.
func slhPinsWith(t *testing.T, change func(der []byte, akp string) ([]byte, string)) string {
	t.Helper()
	src := filepath.Join(v2Dir, "pins")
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
	raw, err := os.ReadFile(filepath.Join(src, "issuer-slh-sha2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pin map[string]string
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pin["slhDsaSpkiPem"]))
	if block == nil {
		t.Fatal("issuer-slh-sha2.json: no PEM block")
	}
	der, akp := change(append([]byte{}, block.Bytes...), pin["akpCoseKeyHex"])
	pin["slhDsaSpkiPem"] = pemPublic(der)
	pin["akpCoseKeyHex"] = akp
	out, err := json.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "issuer-slh-sha2.json"), out, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// An SLH-DSA pin is read by its fixed 18-octet SPKI prefix: the SHAKE prefix
// under the SHA2 pin, a prefix with one OID octet changed, or an AKP pub that
// is not the SPKI's last 64 octets is not a usable pin (exit 2, no verdict).
// The unchanged copy still reaches the signature step.
func TestCheckpointSlhPinsAreReadByTheirSpkiPrefix(t *testing.T) {
	path := filepath.Join(v2Dir, "checkpoint-slh", "positive-sha2.json")
	other, err := os.ReadFile(filepath.Join(v2Dir, "pins", "other-slh-sha2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var otherPin map[string]string
	if err := json.Unmarshal(other, &otherPin); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		change func(der []byte, akp string) ([]byte, string)
		status int
		stderr string
	}{
		{"unchanged", func(der []byte, akp string) ([]byte, string) { return der, akp }, 3, ""},
		{"the SHAKE prefix", func(der []byte, akp string) ([]byte, string) {
			return append(append([]byte{}, slhSpkiPrefixes[slhShake]...), der[18:]...), akp
		}, 2, "slhDsaSpkiPem"},
		{"one OID octet changed", func(der []byte, akp string) ([]byte, string) {
			der[14] ^= 0x01
			return der, akp
		}, 2, "slhDsaSpkiPem"},
		{"the AKP of another key", func(der []byte, akp string) ([]byte, string) {
			return der, otherPin["akpCoseKeyHex"]
		}, 2, "akpCoseKeyHex"},
	}
	for _, c := range cases {
		pins := slhPinsWith(t, c.change)
		if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false); st != c.status {
			t.Errorf("%s: exit status %d, want %d", c.name, st, c.status)
		}
		_, err := verifyRecordFile("checkpoint-slh", path, pins)
		if c.stderr != "" && (err == nil || !strings.Contains(err.Error(), c.stderr)) {
			t.Errorf("%s: error %v, want one naming %s", c.name, err, c.stderr)
		}
	}
}

// The binding is SHA-384 of the classic octets the hybrid steps verified:
// the committed object's digest is that value, and not the digest of the
// object or of the PQ half.
func TestCheckpointSlhBindsTheClassicOctets(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(v2Dir, "checkpoint-slh", "positive-sha2.json"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := parsePresented(raw)
	if err != nil {
		t.Fatal(err)
	}
	input, _ := root.obj.get("input")
	evidence, _ := input.obj.get("evidence")
	checkpoint, _ := evidence.obj.get("checkpoint")
	slh, _ := evidence.obj.get("slh")
	nested, pqHex, ref := roleWrapper(checkpoint, true, "checkpoint")
	if ref != nil {
		t.Fatal(ref.detail)
	}
	classic, _ := decodeHexStrict(classicHexOf(nested))
	pq, _ := decodeHexStrict(pqHex)
	text, _ := slh.obj.get("slhCoseHex")
	object, _ := decodeHexStrict(text.s)
	opened, err := openRecordCoseBound(object, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	pair, _ := mapText(opened.header, slhPairLabel)
	if len(pair.arr) != 3 {
		t.Fatal("no cedulon-slh-pair")
	}
	for _, c := range []struct {
		name  string
		bytes []byte
		bound bool
	}{{"the classic octets", classic, true}, {"the object", object, false}, {"the PQ half", pq, false}} {
		if got := bytesEqual(pair.arr[2].bstr, sha384(c.bytes)); got != c.bound {
			t.Errorf("%s: bound %v, want %v", c.name, got, c.bound)
		}
	}
}

// The object's hex is read as readHex reads it: the length in UTF-16 code
// units first, then its parity, the case, and the digits.
func TestCheckpointSlhHexRefusals(t *testing.T) {
	cases := []struct{ in, want string }{
		{strings.Repeat("00", hybridHexMax/2), ""},
		{strings.Repeat("00", hybridHexMax/2+1), "hex-too-long"},
		{strings.Repeat("\U0001F600", hybridHexMax/2+1), "hex-too-long"},
		// 70,000 code units in 140,000 octets: within the bound.
		{strings.Repeat("é", 70000), "hex-not-hex"},
		{strings.Repeat("é", 65537), "hex-odd"},
		{"abc", "hex-odd"},
		{"\U0001F600", "hex-not-hex"},
		{"AB", "hex-not-lowercase"},
		{"ÉÉ", "hex-not-lowercase"},
		{"0g", "hex-not-hex"},
	}
	for _, c := range cases {
		if _, got := slhHex(c.in); got != c.want {
			t.Errorf("%.12q (%d octets): %q, want %q", c.in, len(c.in), got, c.want)
		}
	}
}

// slhCall is one call of an SlhVerifier.
type slhCall struct {
	kind                       string
	public, message, signature []byte
}

// withSlhVerifier installs a verifier that records each call and answers
// answer, and removes it when the test ends.
func withSlhVerifier(t *testing.T, answer bool) *[]slhCall {
	t.Helper()
	calls := &[]slhCall{}
	slhVerify = func(kind string, public, message, signature []byte) bool {
		*calls = append(*calls, slhCall{kind, append([]byte(nil), public...), append([]byte(nil), message...), append([]byte(nil), signature...)})
		return answer
	}
	t.Cleanup(func() { slhVerify = nil })
	return calls
}

// slhPinPublic is the last 64 octets of the SPKI DER of pins/<name>.json.
func slhPinPublic(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(v2Dir, "pins", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var pin struct {
		SlhDsaSpkiPem string `json:"slhDsaSpkiPem"`
	}
	if err := json.Unmarshal(raw, &pin); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pin.SlhDsaSpkiPem))
	if block == nil || len(block.Bytes) != slhSPKILen {
		t.Fatalf("%s: not an SLH-DSA SPKI", name)
	}
	return block.Bytes[slhSPKILen-slhPublicLen:]
}

// slhObjectToBeSigned is the Sig_structure of the file's SLH-DSA object:
// "Signature1", its protected header, the empty external_aad, and its payload.
func slhObjectToBeSigned(t *testing.T, path string) ([]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Input struct {
			Evidence struct {
				Slh struct {
					SlhCoseHex string `json:"slhCoseHex"`
				} `json:"slh"`
			} `json:"evidence"`
		} `json:"input"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	octets, err := decodeHexStrict(doc.Input.Evidence.Slh.SlhCoseHex)
	if err != nil {
		t.Fatal(err)
	}
	h, err := openRecordCoseBound(octets, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return sigStructure(h.protected, h.payload), h.signature
}

// With an SlhVerifier, S9 calls it once, after S8, with the pinned key's
// parameter set and public key (not the object's), the object's ToBeSigned
// octets, and its signature; its yes is acceptance.
func TestCheckpointSlhVerifierGetsThePinnedKeyAndTheToBeSigned(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	for _, c := range []struct{ file, pin, kind string }{
		{"positive-sha2.json", "issuer-slh-sha2", slhSha2},
		{"positive-shake.json", "issuer-slh-shake", slhShake},
	} {
		calls := withSlhVerifier(t, true)
		path := filepath.Join(v2Dir, "checkpoint-slh", c.file)
		ref, err := verifyRecordFile("checkpoint-slh", path, pins)
		if err != nil || ref != nil {
			t.Fatalf("%s: refusal %v, error %v; want acceptance", c.file, ref, err)
		}
		if len(*calls) != 1 {
			t.Fatalf("%s: %d verifier calls, want 1", c.file, len(*calls))
		}
		got := (*calls)[0]
		tbs, sig := slhObjectToBeSigned(t, path)
		if got.kind != c.kind {
			t.Errorf("%s: kind %q, want %q", c.file, got.kind, c.kind)
		}
		if !bytesEqual(got.public, slhPinPublic(t, c.pin)) {
			t.Errorf("%s: the public key is not the pinned SPKI's last 64 octets", c.file)
		}
		if !bytesEqual(got.message, tbs) || !strings.HasPrefix(string(got.message), "\x84\x6aSignature1") {
			t.Errorf("%s: the message is not the object's Sig_structure", c.file)
		}
		if !bytesEqual(got.signature, sig) || len(got.signature) != slhSigLen {
			t.Errorf("%s: the signature is not the object's %d octets", c.file, slhSigLen)
		}
		if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false); st != 0 {
			t.Errorf("%s: exit status %d, want 0", c.file, st)
		}
	}
}

// A signature the SlhVerifier refuses is pq-signature-bad / slh-verify,
// exit status 1, for each of the four files that reach S9.
func TestCheckpointSlhVerifierRefusalIsSlhVerify(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	calls := withSlhVerifier(t, false)
	for _, name := range slhSignatureFiles {
		path := filepath.Join(v2Dir, "checkpoint-slh", name)
		ref, err := verifyRecordFile("checkpoint-slh", path, pins)
		if err != nil || ref == nil || ref.code != "pq-signature-bad" || ref.detail != "slh-verify" {
			t.Errorf("%s: refusal %v, error %v; want pq-signature-bad / slh-verify", name, ref, err)
		}
		if st := verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false); st != 1 {
			t.Errorf("%s: exit status %d, want 1", name, st)
		}
	}
	if len(*calls) != 2*len(slhSignatureFiles) {
		t.Errorf("%d verifier calls, want %d", len(*calls), 2*len(slhSignatureFiles))
	}
}

// The ten files decided before S9 give the same result with an SlhVerifier
// as without one, and never call it, whatever it would answer.
func TestCheckpointSlhVerifierIsNotCalledBeforeS9(t *testing.T) {
	pins := filepath.Join(v2Dir, "pins")
	files, err := filepath.Glob(filepath.Join(v2Dir, "checkpoint-slh", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		ref    *refusal
		err    error
		status int
	}
	run := func(path string) result {
		ref, err := verifyRecordFile("checkpoint-slh", path, pins)
		return result{ref, err, verifyRecordCmd("checkpoint-slh", path, pins, "receipt", false, false)}
	}
	same := func(a, b result) bool {
		return a.err == b.err && a.status == b.status && (a.ref == nil) == (b.ref == nil) && (a.ref == nil || *a.ref == *b.ref)
	}
	decided := 0
	for _, path := range files {
		if contains(slhSignatureFiles, filepath.Base(path)) {
			continue
		}
		decided++
		without := run(path)
		for _, answer := range []bool{true, false} {
			calls := withSlhVerifier(t, answer)
			with := run(path)
			slhVerify = nil
			if len(*calls) != 0 {
				t.Errorf("%s: %d verifier calls, want 0", filepath.Base(path), len(*calls))
			}
			if !same(with, without) {
				t.Errorf("%s: %+v with a verifier answering %v, %+v without", filepath.Base(path), with, answer, without)
			}
		}
	}
	if decided != 10 {
		t.Errorf("%d files decided before S9, want 10", decided)
	}
}
