package runner

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"crypto/mldsa"
)

const (
	ctyReceipt    = "application/cedulon-receipt+cbor"
	ctyCheckpoint = "application/cedulon-checkpoint+cbor"
	pairLabel     = "cedulon-pair"
	algEd25519    = -19
	algMLDSA44    = -48
	algMLDSA65    = -49
	algMLDSA87    = -50
	edSigLen      = 64
	mlDSA87SigLen = 4627
	mlDSA87RawLen = 2592
	mlDSA65RawLen = 1952
	mlDSA44RawLen = 1312
	edSPKILen     = 44
	mlDSA87SPKI   = 2614
	mlDSA65SPKI   = 1974
	mlDSA44SPKI   = 1334
)

// The record types of packages/cose/src/cose.ts. A dispute opening is
// classic only; it is read inside a disclosure-record file.
const (
	ctyErasureRecord    = "application/cedulon-erasure-record"
	ctyDisclosureRecord = "application/cedulon-disclosure-record"
	ctyDisputeOpening   = "application/cedulon-dispute-opening"
	ctySealedDisclosure = "application/cedulon-sealed-disclosure"
	ctyBlindedReceipt   = "application/cedulon-receipt+sd-cwt"
	ctyKBT              = "application/kb+cwt"
	ctyKemKey           = "application/cedulon-kem-key"
)

// The content types of the records of parts A1, A3 and A5 that v2 covers.
const (
	ctyRecipientRetention = "application/cedulon-recipient-retention"
	ctyManifest           = "application/cedulon-manifest+cbor"
	ctyDecisionRecord     = "application/cedulon-decision-record+cbor"
)

var edSPKIPrefix = mustHex("302a300506032b6570032100")
var mlDsa87SpkiPrefix = mustHex("30820a32300b060960864801650304031303820a2100")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func kidOf(spki []byte) []byte {
	sum := sha256.Sum256(spki)
	return sum[:8]
}

func sha384(b []byte) []byte {
	sum := sha512.Sum384(b)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

func protectedHeader(alg int64, kid []byte, contentType string, pair []byte) []byte {
	return protectedHeaderCrit(alg, kid, contentType, pair, nil, false, nil)
}

func protectedHeaderCrit(alg int64, kid []byte, contentType string, pair []byte, crit []int64, includeCrit bool, extra [][2][]byte) []byte {
	kvs := [][2][]byte{
		{encodeInt(1), encodeInt(alg)},
		{encodeInt(3), encodeText(contentType)},
		{encodeInt(4), encodeBstr(kid)},
	}
	if includeCrit {
		items := make([][]byte, len(crit))
		for i, n := range crit {
			items[i] = encodeInt(n)
		}
		kvs = append(kvs, [2][]byte{encodeInt(2), encodeArray(items)})
	}
	if pair != nil {
		kvs = append(kvs, [2][]byte{encodeText(pairLabel), pair})
	}
	kvs = append(kvs, extra...)
	return encodeMap(kvs)
}

func pairValue(algs [2]int64, digest []byte) []byte {
	return encodeArray([][]byte{
		encodeInt(1),
		encodeArray([][]byte{encodeInt(algs[0]), encodeInt(algs[1])}),
		encodeBstr(digest),
	})
}

func sigStructure(protected, payload []byte) []byte {
	return encodeArray([][]byte{
		encodeText("Signature1"),
		encodeBstr(protected),
		encodeBstr(nil),
		encodeBstr(payload),
	})
}

func encodeSign1(protected, payload, signature []byte) []byte {
	return encodeArray([][]byte{
		encodeBstr(protected),
		{0xa0},
		encodeBstr(payload),
		encodeBstr(signature),
	})
}

func ed25519SPKI(raw ed25519.PublicKey) ([]byte, error) {
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("ed25519 raw length")
	}
	manual := append(append([]byte{}, edSPKIPrefix...), raw...)
	fromX509, err := x509.MarshalPKIXPublicKey(raw)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(manual, fromX509) {
		return nil, errors.New("ed25519 SPKI from crypto/x509 is not the canonical envelope")
	}
	parsed, err := x509.ParsePKIXPublicKey(manual)
	if err != nil {
		return nil, err
	}
	got, ok := parsed.(ed25519.PublicKey)
	if !ok || !bytesEqual([]byte(got), []byte(raw)) {
		return nil, errors.New("crypto/x509 did not return the Ed25519 public key")
	}
	return manual, nil
}

func mlSPKI(params mldsa.Parameters, raw []byte) ([]byte, error) {
	wantRaw, wantSPKI, oidLast, ok := mlSizes(params)
	if !ok || len(raw) != wantRaw {
		return nil, fmt.Errorf("ml-dsa raw length %d", len(raw))
	}
	manual, err := canonicalMLSPKI(raw, oidLast)
	if err != nil {
		return nil, err
	}
	if len(manual) != wantSPKI {
		return nil, fmt.Errorf("ml-dsa SPKI length %d", len(manual))
	}
	key, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		return nil, err
	}
	fromX509, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	if !bytesEqual(manual, fromX509) {
		return nil, fmt.Errorf("ml-dsa SPKI from crypto/x509 differs from the canonical envelope (%d vs %d)", len(fromX509), len(manual))
	}
	parsed, err := x509.ParsePKIXPublicKey(manual)
	if err != nil {
		return nil, err
	}
	got, ok := parsed.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("crypto/x509 parsed %T", parsed)
	}
	if !bytesEqual(got.Bytes(), raw) {
		return nil, errors.New("crypto/x509 public key bytes differ")
	}
	return manual, nil
}

func mlSizes(params mldsa.Parameters) (raw, spki int, oidLast byte, ok bool) {
	switch params {
	case mldsa.MLDSA87():
		return mlDSA87RawLen, mlDSA87SPKI, 0x13, true
	case mldsa.MLDSA65():
		return mlDSA65RawLen, mlDSA65SPKI, 0x12, true
	case mldsa.MLDSA44():
		return mlDSA44RawLen, mlDSA44SPKI, 0x11, true
	default:
		return 0, 0, 0, false
	}
}

// canonicalMLSPKI is the PKIX envelope with the parameter-set OID, absent
// parameters, and a bit string of unused-bits zero. The whole encoding is
// checked, not a search for the OID somewhere inside the key.
func canonicalMLSPKI(raw []byte, oidLast byte) ([]byte, error) {
	oid := derTLV(0x06, []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidLast})
	alg := derTLV(0x30, oid)
	bit := derTLV(0x03, append([]byte{0x00}, raw...))
	return derTLV(0x30, append(alg, bit...)), nil
}

func derTLV(tag byte, content []byte) []byte {
	return append(append([]byte{tag}, derLen(len(content))...), content...)
}

func derLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n <= 0xff {
		return []byte{0x81, byte(n)}
	}
	if n <= 0xffff {
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

func signMLDSA(sk *mldsa.PrivateKey, message []byte, context string) ([]byte, error) {
	opts := &mldsa.Options{Context: context}
	if opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("ml-dsa options are not pure")
	}
	return sk.SignDeterministic(message, opts)
}

type half struct {
	protected []byte
	payload   []byte
	signature []byte
	header    cborVal
}

func openSign1(cose []byte) (half, error) {
	return openSign1Bound(cose, maxString)
}

// openSign1Bound is decodeCoseSign1WithSignatureBound of cose.ts: openSign1
// with sigMax as the bound of the signature octets. The protected header and
// the payload keep the string bound of every other string.
func openSign1Bound(cose []byte, sigMax int) (half, error) {
	top, err := decodeCborStringBound(cose, max(sigMax, maxString))
	if err != nil {
		return half{}, err
	}
	if top.kind != kindArr || len(top.arr) != 4 {
		return half{}, errors.New("cose-sign1-length")
	}
	if top.arr[0].kind != kindBstr || top.arr[2].kind != kindBstr || top.arr[3].kind != kindBstr {
		return half{}, errors.New("cose-sign1-types")
	}
	if top.arr[1].kind != kindMap || len(top.arr[1].pairs) != 0 {
		return half{}, errors.New("cose-sign1-unprotected")
	}
	if len(top.arr[0].bstr) > maxString || len(top.arr[2].bstr) > maxString {
		return half{}, errors.New("cbor-too-large")
	}
	header, err := decodeCbor(top.arr[0].bstr)
	if err != nil {
		return half{}, err
	}
	if header.kind != kindMap {
		return half{}, errors.New("cose-protected-header")
	}
	return half{
		protected: top.arr[0].bstr,
		payload:   top.arr[2].bstr,
		signature: top.arr[3].bstr,
		header:    header,
	}, nil
}

func headerInt(h cborVal, key int64) (int64, error) {
	v, ok := mapInt(h, key)
	if !ok || (v.kind != kindUint && v.kind != kindNint) {
		return 0, errors.New("cose-protected-header")
	}
	return v.asInt(), nil
}

func headerText(h cborVal, key int64) (string, error) {
	v, ok := mapInt(h, key)
	if !ok || v.kind != kindText {
		return "", errors.New("cose-protected-header")
	}
	return v.text, nil
}

func headerBstr(h cborVal, key int64) ([]byte, error) {
	v, ok := mapInt(h, key)
	if !ok || v.kind != kindBstr {
		return nil, errors.New("cose-protected-header")
	}
	return v.bstr, nil
}

// contentTypeOf is the content type both halves of a record carry, by
// record: `receipt` and `checkpoint` for the v1 roles, and the v2 records.
func contentTypeOf(record string) (string, bool) {
	switch record {
	case "receipt":
		return ctyReceipt, true
	case "checkpoint":
		return ctyCheckpoint, true
	case "erasure-record":
		return ctyErasureRecord, true
	case "disclosure-record":
		return ctyDisclosureRecord, true
	case "dispute-opening":
		return ctyDisputeOpening, true
	case "recipient-retention":
		return ctyRecipientRetention, true
	case "manifest":
		return ctyManifest, true
	case "decision-record", "decision-record-classic", "decision-record-sha512":
		return ctyDecisionRecord, true
	case "countersign":
		return ctyCountersign, true
	case "inclusion":
		return ctyInclusion, true
	case "rail-extract":
		return ctyRailExtract, true
	case "effect-extract":
		return ctyEffectExtract, true
	case "blinded-holder":
		return ctyBlindedReceipt, true
	case "checkpoint-slh", "checkpoint-sha512":
		return ctyCheckpoint, true
	default:
		return "", false
	}
}

// verifyHybrid checks the two presented envelopes. It rebuilds each
// Sig_structure from the protected header bytes and payload bytes it just
// parsed. A sigStructureHex field on the JSON is never read.
func verifyHybrid(classic, pq []byte, edRaw ed25519.PublicKey, pqKey *mldsa.PublicKey, role string) error {
	left, err := openSign1(classic)
	if err != nil {
		return fmt.Errorf("classic: %w", err)
	}
	right, err := openSign1(pq)
	if err != nil {
		return fmt.Errorf("pq: %w", err)
	}
	if err := exactLabels(left.header, false); err != nil {
		return fmt.Errorf("classic header: %w", err)
	}
	if err := exactLabels(right.header, true); err != nil {
		return fmt.Errorf("pq header: %w", err)
	}
	algL, err := headerInt(left.header, 1)
	if err != nil {
		return err
	}
	algR, err := headerInt(right.header, 1)
	if err != nil {
		return err
	}
	ctL, err := headerText(left.header, 3)
	if err != nil {
		return err
	}
	ctR, err := headerText(right.header, 3)
	if err != nil {
		return err
	}
	kidL, err := headerBstr(left.header, 4)
	if err != nil {
		return err
	}
	kidR, err := headerBstr(right.header, 4)
	if err != nil {
		return err
	}
	wantCT, ok := contentTypeOf(role)
	if !ok {
		return errors.New("role")
	}
	if algL != algEd25519 || algR != algMLDSA87 {
		return errors.New("algorithm")
	}
	if ctL != wantCT || ctR != wantCT {
		return errors.New("content-type")
	}
	if !bytesEqual(left.payload, right.payload) {
		return errors.New("payload")
	}
	pair, ok := mapText(right.header, pairLabel)
	if !ok || !pairMatches(pair, sha384(classic)) {
		return errors.New("pair-digest")
	}
	edSPKI, err := ed25519SPKI(edRaw)
	if err != nil {
		return err
	}
	pqSPKI, err := mlSPKI(mldsa.MLDSA87(), pqKey.Bytes())
	if err != nil {
		return err
	}
	if !bytesEqual(kidL, kidOf(edSPKI)) || !bytesEqual(kidR, kidOf(pqSPKI)) {
		return errors.New("kid")
	}
	if len(left.signature) != edSigLen || len(right.signature) != mlDSA87SigLen {
		return errors.New("signature-length")
	}
	tbsL := sigStructure(left.protected, left.payload)
	tbsR := sigStructure(right.protected, right.payload)
	if !ed25519.Verify(edRaw, tbsL, left.signature) {
		return errors.New("ed25519")
	}
	if err := mldsa.Verify(pqKey, tbsR, right.signature, &mldsa.Options{}); err != nil {
		return fmt.Errorf("ml-dsa: %w", err)
	}
	return nil
}

func exactLabels(header cborVal, pq bool) error {
	if err := checkCrit(header); err != nil {
		return err
	}
	allowed := map[string]struct{}{
		string(encodeInt(1)): {},
		string(encodeInt(2)): {},
		string(encodeInt(3)): {},
		string(encodeInt(4)): {},
	}
	if pq {
		allowed[string(encodeText(pairLabel))] = struct{}{}
	}
	for _, p := range header.pairs {
		var id string
		if p.key.kind == kindUint || p.key.kind == kindNint {
			id = string(encodeInt(p.key.asInt()))
		} else if p.key.kind == kindText {
			id = string(encodeText(p.key.text))
		} else {
			return errors.New("label")
		}
		if _, ok := allowed[id]; !ok {
			return errors.New("label")
		}
	}
	if pq {
		if _, ok := mapText(header, pairLabel); !ok {
			return errors.New("pair-missing")
		}
	}
	return nil
}

// checkCrit accepts the same protected crit header Node's decodeProtectedHeader
// accepts: a non-empty array of 1, 3 and 4, each present once. An absent crit
// is fine. An empty array is cose-protected-header (RFC 9052 Section 3.1).
func checkCrit(header cborVal) error {
	crit, ok := mapInt(header, 2)
	if !ok {
		return nil
	}
	if crit.kind != kindArr || len(crit.arr) == 0 {
		return errors.New("cose-protected-header")
	}
	understood := map[int64]struct{}{1: {}, 3: {}, 4: {}}
	seen := map[int64]struct{}{}
	for _, label := range crit.arr {
		if label.kind != kindUint && label.kind != kindNint {
			return errors.New("cose-protected-header")
		}
		n := label.asInt()
		if _, ok := understood[n]; !ok {
			return errors.New("cose-protected-header")
		}
		if _, ok := seen[n]; ok {
			return errors.New("cose-protected-header")
		}
		seen[n] = struct{}{}
		if _, present := mapInt(header, n); !present {
			return errors.New("cose-protected-header")
		}
	}
	return nil
}

func pairMatches(v cborVal, digest []byte) bool {
	if v.kind != kindArr || len(v.arr) != 3 {
		return false
	}
	if v.arr[0].kind != kindUint || v.arr[0].uint != 1 {
		return false
	}
	algs := v.arr[1]
	if algs.kind != kindArr || len(algs.arr) != 2 {
		return false
	}
	if algs.arr[0].asInt() != algEd25519 || algs.arr[1].asInt() != algMLDSA87 {
		return false
	}
	if v.arr[2].kind != kindBstr || !bytesEqual(v.arr[2].bstr, digest) {
		return false
	}
	return true
}

// hybridHexMax matches Node HYBRID_HEX_MAX (2 * CBOR_MAX_BYTES). The cap is
// applied before any character scan or decode.
const hybridHexMax = 2 * maxBytes

var errHexTooLong = errors.New("hex-too-long")

func decodeHexField(s, tooLong string) ([]byte, error) {
	if len(s) > hybridHexMax {
		return nil, errors.New(tooLong)
	}
	return decodeHexStrict(s)
}

func decodeHexStrict(s string) ([]byte, error) {
	if len(s) > hybridHexMax {
		return nil, errHexTooLong
	}
	if len(s) == 0 || len(s)%2 != 0 {
		return nil, errors.New("hex")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			return nil, errors.New("hex")
		}
	}
	return hex.DecodeString(s)
}

func pemPublic(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// spkiTextMax matches Node SPKI_TEXT_MAX. Length is refused before PEM decode.
const spkiTextMax = 4096

func spkiFromPEM(text, kind string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("spki-encoding")
	}
	if len(text) > spkiTextMax {
		return nil, errors.New("spki-bound")
	}
	var der []byte
	var err error
	if strings.HasPrefix(text, "-----BEGIN ") {
		der, err = pemDerStrict(text, "PUBLIC KEY")
	} else {
		der, err = canonicalBase64(text)
	}
	if err != nil {
		return nil, errors.New("spki-encoding")
	}
	if !canonicalSpki(der, kind) {
		return nil, errors.New("spki-der")
	}
	return der, nil
}

func canonicalSpki(der []byte, kind string) bool {
	switch kind {
	case "ed25519":
		return len(der) == edSPKILen && bytes.HasPrefix(der, edSPKIPrefix)
	case "ml-dsa-87":
		return len(der) == mlDSA87SPKI && bytes.HasPrefix(der, mlDsa87SpkiPrefix)
	case slhSha2, slhShake:
		return len(der) == slhSPKILen && bytes.HasPrefix(der, slhSpkiPrefixes[kind])
	default:
		return false
	}
}

// pemDerStrict is the TypeScript PEM rule: the first line is the BEGIN line,
// body lines are canonical base64, and a leading text line is not skipped.
func pemDerStrict(text, label string) ([]byte, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 3 {
		return nil, errors.New("spki-encoding")
	}
	if lines[0] != "-----BEGIN "+label+"-----" || lines[len(lines)-1] != "-----END "+label+"-----" {
		return nil, errors.New("spki-encoding")
	}
	body := lines[1 : len(lines)-1]
	if len(body) == 0 {
		return nil, errors.New("spki-encoding")
	}
	for _, line := range body {
		if line == "" {
			return nil, errors.New("spki-encoding")
		}
	}
	if len(body) > 1 {
		for i := 0; i < len(body)-1; i++ {
			if len(body[i]) != 64 {
				return nil, errors.New("spki-encoding")
			}
		}
		if len(body[len(body)-1]) > 64 {
			return nil, errors.New("spki-encoding")
		}
	}
	return canonicalBase64(strings.Join(body, ""))
}

func canonicalBase64(text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("spki-encoding")
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return nil, errors.New("spki-encoding")
	}
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(der) != text {
		return nil, errors.New("spki-encoding")
	}
	return der, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}
