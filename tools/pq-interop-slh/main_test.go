package main

import (
	"bytes"
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cedulon.local/pq-interop/runner"
	"github.com/cloudflare/circl/sign/slhdsa"
)

var v2Dir = filepath.Join("..", "..", "interop", "pq", "v2")

// slhSignatureFiles are the checkpoint-slh files whose result depends on the
// SLH-DSA signature itself: the standard-library runner exits 3 on them.
var slhSignatureFiles = []string{"positive-sha2.json", "positive-shake.json", "neg-signature-sha2.json", "neg-signature-shake.json"}

// result is one run of the tool: exit status, stdout, and stderr.
type result struct {
	status         int
	stdout, stderr string
}

// runVerify runs `verify -record checkpoint-slh` on path in this process,
// with slh as the runner's SlhVerifier.
func runVerify(t *testing.T, path string, slh runner.SlhVerifier) result {
	t.Helper()
	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	savedOut, savedErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdout, stderr
	status := runner.Main([]string{"verify", "-record", "checkpoint-slh", "-receipt", path, "-pins", filepath.Join(v2Dir, "pins")}, slh)
	os.Stdout, os.Stderr = savedOut, savedErr
	if err := stdout.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stderr.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errText, err := os.ReadFile(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	return result{status, string(out), string(errText)}
}

// expectedRun is the run the file's expected states: exit status 0 and the
// accepted verdict, or exit status 1, the refusal code on stdout, and the
// code and detail on stderr.
func expectedRun(t *testing.T, path string) result {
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
	e := doc.Expected
	if e.Verdict == "accepted" {
		return result{0, "{\"verdict\":\"accepted\"}\n", ""}
	}
	return result{1, "{\"code\":\"" + e.Code + "\",\"verdict\":\"refused\"}\n", "pq-interop: " + e.Code + ": " + e.Detail + "\n"}
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// The four files the standard-library runner leaves at exit status 3 get
// their expected verdict with the SLH-DSA verification: the positives are
// accepted, and the changed signature octet is pq-signature-bad /
// slh-verify.
func TestTheFourSignatureFilesAreDecided(t *testing.T) {
	for _, name := range slhSignatureFiles {
		path := filepath.Join(v2Dir, "checkpoint-slh", name)
		if without := runVerify(t, path, nil); without.status != 3 || without.stdout != "" {
			t.Errorf("%s: without the SLH-DSA verification %+v, want exit status 3 and nothing on stdout", name, without)
		}
		got, want := runVerify(t, path, verifySlh), expectedRun(t, path)
		if got != want {
			t.Errorf("%s: %+v, the file states %+v", name, got, want)
		}
	}
}

// The ten other files are decided before the SLH-DSA verification: their
// status, stdout, and stderr equal the standard-library runner's, which give
// their expected.
func TestTheTenOtherFilesGiveTheStandardLibraryResult(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(v2Dir, "checkpoint-slh", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	others := 0
	for _, path := range files {
		name := filepath.Base(path)
		if contains(slhSignatureFiles, name) {
			continue
		}
		others++
		got, without := runVerify(t, path, verifySlh), runVerify(t, path, nil)
		if got != without {
			t.Errorf("%s: %+v, the standard-library runner %+v", name, got, without)
		}
		if want := expectedRun(t, path); got != want {
			t.Errorf("%s: %+v, the file states %+v", name, got, want)
		}
	}
	if others != 10 {
		t.Errorf("%d other files, want 10", others)
	}
}

// testKey is an SLH-DSA key of the parameter set id from a fixed test seed
// (SK.seed, SK.prf, and PK.seed), and its public key's 64 octets.
func testKey(t *testing.T, id slhdsa.ID) (*slhdsa.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x5a}, 96)), id)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return &priv, public
}

// sign signs message with key, as pure SLH-DSA with context, or as
// HashSLH-DSA over SHA-512 with the empty context when preHash is set.
func sign(t *testing.T, key *slhdsa.PrivateKey, message, context []byte, preHash bool) []byte {
	t.Helper()
	m := slhdsa.NewMessage(message)
	if preHash {
		ph, err := slhdsa.NewPreHashWithHash(crypto.SHA512)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ph.Write(message); err != nil {
			t.Fatal(err)
		}
		if m, err = ph.BuildMessage(); err != nil {
			t.Fatal(err)
		}
	}
	sig, err := slhdsa.SignDeterministic(key, m, context)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// verifySlh accepts pure SLH-DSA with the empty context under the named
// parameter set only. Each refusal is an input a signer or a caller could
// produce: another context, HashSLH-DSA, the other parameter set, another
// message, a kind outside the two, a short public key.
func TestVerifySlhEdgeCases(t *testing.T) {
	message := []byte("\x84\x6aSignature1 a ToBeSigned stand-in")
	key, public := testKey(t, slhdsa.SHA2_256s)
	pure := sign(t, key, message, nil, false)
	t.Run("pure SLH-DSA with the empty context verifies", func(t *testing.T) {
		if !verifySlh("slh-dsa-sha2-256s", public, message, pure) {
			t.Error("refused")
		}
	})
	t.Run("a signature with the context x is refused", func(t *testing.T) {
		if verifySlh("slh-dsa-sha2-256s", public, message, sign(t, key, message, []byte("x"), false)) {
			t.Error("accepted")
		}
	})
	t.Run("a HashSLH-DSA signature of the same message is refused", func(t *testing.T) {
		if verifySlh("slh-dsa-sha2-256s", public, message, sign(t, key, message, nil, true)) {
			t.Error("accepted")
		}
	})
	t.Run("the SHA2 signature under the SHAKE parameter set is refused", func(t *testing.T) {
		if verifySlh("slh-dsa-shake-256s", public, message, pure) {
			t.Error("accepted")
		}
	})
	t.Run("one message octet changed is refused", func(t *testing.T) {
		changed := append([]byte(nil), message...)
		changed[len(changed)-1] ^= 1
		if verifySlh("slh-dsa-sha2-256s", public, changed, pure) {
			t.Error("accepted")
		}
	})
	t.Run("a kind outside the two is refused", func(t *testing.T) {
		if verifySlh("slh-dsa-sha2-128s", public, message, pure) {
			t.Error("accepted")
		}
	})
	t.Run("a 63-octet public key is refused", func(t *testing.T) {
		if verifySlh("slh-dsa-sha2-256s", public[:63], message, pure) {
			t.Error("accepted")
		}
	})
	t.Run("a SHAKE key and signature verify under the SHAKE parameter set only", func(t *testing.T) {
		shakeKey, shakePublic := testKey(t, slhdsa.SHAKE_256s)
		sig := sign(t, shakeKey, message, nil, false)
		if !verifySlh("slh-dsa-shake-256s", shakePublic, message, sig) {
			t.Error("refused under SHAKE")
		}
		if verifySlh("slh-dsa-sha2-256s", shakePublic, message, sig) {
			t.Error("accepted under SHA2")
		}
	})
}
