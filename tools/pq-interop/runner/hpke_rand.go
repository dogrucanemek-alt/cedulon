package runner

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	mathrand "math/rand/v2"
	"sync"

	"crypto/hpke"
)

// sealedRandom is the reader testing/cryptotest.SetGlobalRandom installs for a
// uint64 seed: ChaCha8, with the seed little-endian in the first eight octets.
// The linker does not allow this program to set the DRBG testing hook, so the
// generator reads this stream itself. P-384 key generation and the 32 ML-KEM
// octets are taken in the order crypto/hpke encapsulation takes them.
type sealedRandom struct {
	sync.Mutex
	r *mathrand.ChaCha8
}

func (s *sealedRandom) Read(b []byte) (int, error) {
	s.Lock()
	defer s.Unlock()
	return s.r.Read(b)
}

// newSealedRandom returns that reader for seed. seed is
// binary.BigEndian.Uint64 of the first eight octets of the KEM ephemeral seed.
func newSealedRandom(seed uint64) io.Reader {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:8], seed)
	return &sealedRandom{r: mathrand.NewChaCha8(key)}
}

// v2SealedSeed is the uint64 SetGlobalRandom would take for the v2 ephemeral seed.
func v2SealedSeed(ephemeral []byte) uint64 {
	if len(ephemeral) < 8 {
		panic("pq-interop: kem ephemeral seed is shorter than 8 octets")
	}
	return binary.BigEndian.Uint64(ephemeral[:8])
}

const (
	p384SeedLen = 48
	mlkemRand   = 32
	hpkeKemID   = 0x0051
	hpkeKdfID   = 0x0002
	hpkeAeadID  = 0x0002
)

// sealMLKEM1024P384 seals one plaintext in base mode with an empty info, the
// suite of a sealed disclosure. enc is the encapsulated key and ct the
// ciphertext. rand is read only for the encapsulation.
func sealMLKEM1024P384(pub hpke.PublicKey, rand io.Reader, aad, plaintext []byte) (enc, ct []byte, err error) {
	shared, enc, err := encapsulateMLKEM1024P384(pub, rand)
	if err != nil {
		return nil, nil, err
	}
	key, nonce, err := hpkeBaseKeys(shared, nil)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return enc, gcm.Seal(nil, nonce, plaintext, aad), nil
}

// sealWithNewSender seals with crypto/hpke.NewSender in base mode and an empty
// info. Encapsulation randomness is the process reader. A test installs
// testing/cryptotest.SetGlobalRandom before the first call and leaves that
// stream in place for the later calls.
func sealWithNewSender(pub hpke.PublicKey, aad, plaintext []byte) (enc, ct []byte, err error) {
	enc, sender, err := hpke.NewSender(pub, hpke.HKDFSHA384(), hpke.AES256GCM(), nil)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sender.Seal(aad, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return enc, ct, nil
}

// encapsulateMLKEM1024P384 is crypto/hpke hybrid encapsulation for MLKEM1024-P384:
// a P-384 ephemeral key, then 32 octets for ML-KEM, then SHA3-256 of the
// draft's combiner. The P-384 seed is rejected and drawn again when it is not
// a valid scalar, as GenerateKey does, including the 0x42 mix on the second octet.
func encapsulateMLKEM1024P384(pub hpke.PublicKey, rand io.Reader) (shared, enc []byte, err error) {
	raw := pub.Bytes()
	if len(raw) != mlkem.EncapsulationKeySize1024+97 {
		return nil, nil, errors.New("hpke: public key length")
	}
	pq, err := mlkem.NewEncapsulationKey1024(raw[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, nil, err
	}
	recip, err := ecdh.P384().NewPublicKey(raw[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, nil, err
	}
	var skE *ecdh.PrivateKey
	for range 128 {
		seed := make([]byte, p384SeedLen)
		if _, err := io.ReadFull(rand, seed); err != nil {
			return nil, nil, err
		}
		seed[1] ^= 0x42
		skE, err = ecdh.P384().NewPrivateKey(seed)
		if err == nil {
			break
		}
		skE = nil
	}
	if skE == nil {
		return nil, nil, errors.New("hpke: no P-384 scalar")
	}
	ssT, err := skE.ECDH(recip)
	if err != nil {
		return nil, nil, err
	}
	ctT := skE.PublicKey().Bytes()
	m := make([]byte, mlkemRand)
	if _, err := io.ReadFull(rand, m); err != nil {
		return nil, nil, err
	}
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(pq, m)
	if err != nil {
		return nil, nil, err
	}
	h := sha3.New256()
	h.Write(ssPQ)
	h.Write(ssT)
	h.Write(ctT)
	h.Write(recip.Bytes())
	h.Write([]byte("MLKEM1024-P384"))
	return h.Sum(nil), append(ctPQ, ctT...), nil
}

// hpkeBaseKeys is the base-mode key schedule for this suite: the AEAD key and
// the sequence-0 nonce. info is the HPKE info, empty for a sealed disclosure.
func hpkeBaseKeys(sharedSecret, info []byte) (key, nonce []byte, err error) {
	sid := hpkeSuiteID()
	pskIDHash, err := hpkeExtract(sid, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, nil, err
	}
	infoHash, err := hpkeExtract(sid, nil, "info_hash", info)
	if err != nil {
		return nil, nil, err
	}
	ks := make([]byte, 0, 1+len(pskIDHash)+len(infoHash))
	ks = append(ks, 0)
	ks = append(ks, pskIDHash...)
	ks = append(ks, infoHash...)
	secret, err := hpkeExtract(sid, sharedSecret, "secret", nil)
	if err != nil {
		return nil, nil, err
	}
	key, err = hpkeExpand(sid, secret, "key", ks, 32)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = hpkeExpand(sid, secret, "base_nonce", ks, 12)
	if err != nil {
		return nil, nil, err
	}
	return key, nonce, nil
}

func hpkeSuiteID() []byte {
	out := make([]byte, 0, 10)
	out = append(out, []byte("HPKE")...)
	out = binary.BigEndian.AppendUint16(out, hpkeKemID)
	out = binary.BigEndian.AppendUint16(out, hpkeKdfID)
	out = binary.BigEndian.AppendUint16(out, hpkeAeadID)
	return out
}

func hpkeExtract(suiteID, salt []byte, label string, inputKey []byte) ([]byte, error) {
	ikm := make([]byte, 0, 7+len(suiteID)+len(label)+len(inputKey))
	ikm = append(ikm, []byte("HPKE-v1")...)
	ikm = append(ikm, suiteID...)
	ikm = append(ikm, label...)
	ikm = append(ikm, inputKey...)
	return hkdf.Extract(sha512.New384, ikm, salt)
}

func hpkeExpand(suiteID, randomKey []byte, label string, info []byte, length uint16) ([]byte, error) {
	labeled := make([]byte, 0, 2+7+len(suiteID)+len(label)+len(info))
	labeled = binary.BigEndian.AppendUint16(labeled, length)
	labeled = append(labeled, []byte("HPKE-v1")...)
	labeled = append(labeled, suiteID...)
	labeled = append(labeled, label...)
	labeled = append(labeled, info...)
	return hkdf.Expand(sha512.New384, randomKey, string(labeled), int(length))
}

// keep hash imported as the type hkdf's constructor uses, so a mismatch fails here.
var _ func() hash.Hash = sha512.New384
