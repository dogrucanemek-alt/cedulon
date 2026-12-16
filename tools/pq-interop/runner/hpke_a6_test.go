package runner

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// a6Vector is draft-ietf-hpke-pq-05 Appendix A.6. Each independent open uses
// a new recipient, and Open is called with that entry's aad.
type a6Vector struct {
	Mode    int    `json:"mode"`
	KemID   uint16 `json:"kemId"`
	KdfID   uint16 `json:"kdfId"`
	AeadID  uint16 `json:"aeadId"`
	Info    string `json:"info"`
	IkmR    string `json:"ikmR"`
	PkRm    string `json:"pkRm"`
	SkRm    string `json:"skRm"`
	Enc     string `json:"enc"`
	Entries []struct {
		Sequence int    `json:"sequenceNumber"`
		Pt       string `json:"pt"`
		Aad      string `json:"aad"`
		Ct       string `json:"ct"`
	} `json:"encryptions"`
	Exports []struct {
		Context string `json:"exporterContext"`
		L       int    `json:"L"`
		Value   string `json:"exportedValue"`
	} `json:"exports"`
}

func a6Fixture(t *testing.T) (a6Vector, hpke.KEM, hpke.KDF, hpke.AEAD, hpke.PrivateKey) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "hpke-pq-05-a6.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v a6Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	kem := hpke.MLKEM1024P384()
	kdf := hpke.HKDFSHA384()
	aead := hpke.AES256GCM()
	priv, err := kem.DeriveKeyPair(mustHex(v.IkmR))
	if err != nil {
		t.Fatal(err)
	}
	return v, kem, kdf, aead, priv
}

func (v a6Vector) recipient(t *testing.T, priv hpke.PrivateKey, kdf hpke.KDF, aead hpke.AEAD) *hpke.Recipient {
	t.Helper()
	r, err := hpke.NewRecipient(mustHex(v.Enc), priv, kdf, aead, mustHex(v.Info))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestA6SuiteAndKeyPair(t *testing.T) {
	v, kem, kdf, aead, priv := a6Fixture(t)
	if v.Mode != 0 || kem.ID() != 0x0051 || kdf.ID() != 0x0002 || aead.ID() != 0x0002 {
		t.Fatalf("suite mode %d kem %d kdf %d aead %d", v.Mode, kem.ID(), kdf.ID(), aead.ID())
	}
	if v.KemID != kem.ID() || v.KdfID != kdf.ID() || v.AeadID != aead.ID() {
		t.Fatalf("vector ids kem %d kdf %d aead %d", v.KemID, v.KdfID, v.AeadID)
	}
	pub := priv.PublicKey().Bytes()
	if hex.EncodeToString(pub) != v.PkRm {
		t.Fatalf("public key differs from pkRm")
	}
	sk, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk) != v.SkRm {
		t.Fatalf("private key differs from skRm")
	}
}

func TestA6OpensTenInOneRecipient(t *testing.T) {
	v, _, kdf, aead, priv := a6Fixture(t)
	if len(v.Entries) != 10 {
		t.Fatalf("encryptions: %d", len(v.Entries))
	}
	r := v.recipient(t, priv, kdf, aead)
	for i, e := range v.Entries {
		if e.Sequence != i {
			t.Fatalf("sequence %d", e.Sequence)
		}
		pt, err := r.Open(mustHex(e.Aad), mustHex(e.Ct))
		if err != nil {
			t.Fatalf("sequence %d: %v", i, err)
		}
		if !bytes.Equal(pt, mustHex(e.Pt)) {
			t.Fatalf("sequence %d plaintext", i)
		}
	}
}

func TestA6IndependentOpenUsesTheEntryAAD(t *testing.T) {
	v, _, kdf, aead, priv := a6Fixture(t)
	first := v.Entries[0]
	r := v.recipient(t, priv, kdf, aead)
	pt, err := r.Open(mustHex(first.Aad), mustHex(first.Ct))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, mustHex(first.Pt)) {
		t.Fatal("first plaintext")
	}
	second := v.recipient(t, priv, kdf, aead)
	if _, err := second.Open(mustHex(v.Entries[1].Aad), mustHex(v.Entries[1].Ct)); err == nil {
		t.Fatal("a new recipient opened the second ciphertext")
	}
}

func TestA6FirstRefusesAnEmptyAAD(t *testing.T) {
	v, _, kdf, aead, priv := a6Fixture(t)
	r := v.recipient(t, priv, kdf, aead)
	if _, err := r.Open(nil, mustHex(v.Entries[0].Ct)); err == nil {
		t.Fatal("empty aad opened the first ciphertext")
	}
}

// The second ciphertext opens on the recipient that has just opened the
// first: the counter is 1. A check that waits until all ten have been opened
// also refuses, so it does not show this.
func TestA6SecondOpensAtCounterOne(t *testing.T) {
	v, _, kdf, aead, priv := a6Fixture(t)
	r := v.recipient(t, priv, kdf, aead)
	if _, err := r.Open(mustHex(v.Entries[0].Aad), mustHex(v.Entries[0].Ct)); err != nil {
		t.Fatal(err)
	}
	pt, err := r.Open(mustHex(v.Entries[1].Aad), mustHex(v.Entries[1].Ct))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, mustHex(v.Entries[1].Pt)) {
		t.Fatal("second plaintext")
	}
}

func TestA6Exports(t *testing.T) {
	v, _, kdf, aead, priv := a6Fixture(t)
	if len(v.Exports) != 5 {
		t.Fatalf("exports: %d", len(v.Exports))
	}
	r := v.recipient(t, priv, kdf, aead)
	for i, e := range v.Exports {
		got, err := r.Export(string(mustHex(e.Context)), e.L)
		if err != nil {
			t.Fatalf("export %d: %v", i, err)
		}
		if hex.EncodeToString(got) != e.Value {
			t.Fatalf("export %d", i)
		}
	}
}
