package runner

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"testing"
	"testing/cryptotest"
)

func TestDeterministicSealMatchesSetGlobalRandom(t *testing.T) {
	kem := hpke.MLKEM1024P384()
	priv, err := kem.NewPrivateKey(seed(v2KemRecipientLabel))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	kdf := hpke.HKDFSHA384()
	aead := hpke.AES256GCM()
	n := binary.BigEndian.Uint64(seed(v2KemEphemeralLabel)[:8])
	msg := []byte("cedulon sealed plaintext")
	aad := bytes.Repeat([]byte{0x11}, 40)

	cryptotest.SetGlobalRandom(t, n)
	enc1, sender, err := hpke.NewSender(pub, kdf, aead, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct1, err := sender.Seal(aad, msg)
	if err != nil {
		t.Fatal(err)
	}
	enc1b, senderb, err := hpke.NewSender(pub, kdf, aead, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct1b, err := senderb.Seal(aad, msg)
	if err != nil {
		t.Fatal(err)
	}

	r := newSealedRandom(n)
	enc2, ct2, err := sealMLKEM1024P384(pub, r, aad, msg)
	if err != nil {
		t.Fatal(err)
	}
	enc2b, ct2b, err := sealMLKEM1024P384(pub, r, aad, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc1, enc2) || !bytes.Equal(ct1, ct2) {
		t.Fatalf("first seal differs from NewSender under SetGlobalRandom (enc %d/%d ct %d/%d)", len(enc1), len(enc2), len(ct1), len(ct2))
	}
	if !bytes.Equal(enc1b, enc2b) || !bytes.Equal(ct1b, ct2b) {
		t.Fatal("second seal differs from NewSender under SetGlobalRandom")
	}
	recip, err := hpke.NewRecipient(enc2, priv, kdf, aead, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := recip.Open(aad, ct2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatal("opened plaintext")
	}
}
