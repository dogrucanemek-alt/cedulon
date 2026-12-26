package runner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"unicode/utf8"
)

// SHA-512 profile verifiers for the three v3 record kinds:
//   - decision-record-classic: verifyDecisionRecord (packages/core/src/decision-record.ts)
//     and decisionRecordHashSha512(record) === sha512
//   - decision-record-sha512: verifyHybridDecisionRecordSha512 (@cedulon/core/sha512)
//   - checkpoint-sha512: verifyHybridCheckpointSha512 (@cedulon/checkpoint/sha512)
//
// Pair version 2 ([2, [-19, -50], SHA-512(classic)]) applies only to the two
// hybrid SHA-512 kinds; the kind named by -record decides the pair version and
// hash grammar, never the presented object.

const (
	transitionKindMaxUTF8 = 128
	hybridPairMax         = 32
	coseHdrKcwt           = 13
	coseHdrTyp            = 16
	coseHdrSdAlg          = 170
)

// validIssuerID matches issuerOk of packages/cose/src/pq-policy.ts:
// 1 to 256 UTF-16 code units, well-formed (no lone surrogate), and no
// U+0000..U+001F or U+007F control character.
func validIssuerID(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	units := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		if r >= 0x10000 {
			units += 2
		} else {
			units++
		}
		if units > 256 {
			return false
		}
	}
	return units >= 1
}

func sha512Sum(b []byte) []byte {
	sum := sha512.Sum512(b)
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// isSha512Hex reports whether s is exactly 128 lowercase hexadecimal digits.
// Checked byte by byte so no trailing line feed or upper-case digit can pass.
func isSha512Hex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// pairValueVersion2 encodes [2, [algs[0], algs[1]], digest].
func pairValueVersion2(algs [2]int64, digest []byte) []byte {
	return encodeArray([][]byte{
		encodeInt(2),
		encodeArray([][]byte{encodeInt(algs[0]), encodeInt(algs[1])}),
		encodeBstr(digest),
	})
}

// pairProblemVersion2 is pairProblemVersion2 of packages/cose/src/pq-cose.ts.
// The required pair version is fixed to 2 by the caller, never taken from the
// header. Returns "" when the pair is valid, or the refusal detail otherwise.
func pairProblemVersion2(v cborVal, classic []byte) string {
	if v.kind != kindArr || len(v.arr) != 3 {
		return "pair-value"
	}
	algs := v.arr[1]
	if algs.kind != kindArr || len(algs.arr) != 2 || !isInt(algs.arr[0], algEd25519) || !isInt(algs.arr[1], algMLDSA87) {
		return "pair-value"
	}
	ver := v.arr[0]
	if ver.kind != kindUint || (ver.uint != 1 && ver.uint != 2) {
		return "pair-value"
	}
	got := v.arr[2]
	if got.kind != kindBstr {
		return "pair-value"
	}
	if ver.uint == 1 {
		if len(got.bstr) == 48 {
			return "pair-version"
		}
		return "pair-value"
	}
	if len(got.bstr) != 64 {
		return "pair-value"
	}
	if !bytesEqual(got.bstr, sha512Sum(classic)) {
		return "pair-digest"
	}
	return ""
}

// signPQVersion2 signs the ML-DSA-87 half with pair version 2 and SHA-512 over classic.
func signPQVersion2(priv *mldsa.PrivateKey, spki, payload, classic []byte, contentType string) ([]byte, error) {
	return signPQCustomPair(priv, spki, payload, contentType, pairValueVersion2([2]int64{algEd25519, algMLDSA87}, sha512Sum(classic)))
}

// signPQCustomPair signs the ML-DSA-87 half with the given encoded cedulon-pair value.
func signPQCustomPair(priv *mldsa.PrivateKey, spki, payload []byte, contentType string, pair []byte) ([]byte, error) {
	header := protectedHeader(algMLDSA87, kidOf(spki), contentType, pair)
	tbs := sigStructure(header, payload)
	sig, err := signMLDSA(priv, tbs, "")
	if err != nil {
		return nil, err
	}
	return encodeSign1(header, payload, sig), nil
}

// decodeCborSha512 is decodeCbor of packages/cose/src/cbor.ts: deterministic
// CBOR with two-octet simple values 32..255 (and simple < 32 refused as
// cbor-non-deterministic).
func decodeCborSha512(b []byte) (cborVal, error) {
	return decodeCborSha512Walk(b, maxString, false)
}

// decodeCborSha512CheckpointPayload is decodeCborSha512CheckpointPayload of
// packages/cose/src/cbor.ts: a duplicate key inside the map at label -70113
// of the top-level payload map returns checkpoint-transition-invalid.
func decodeCborSha512CheckpointPayload(b []byte) (cborVal, error) {
	return decodeCborSha512Walk(b, maxString, true)
}

type sha512Reader struct {
	b                           []byte
	i                           int
	strMax                      uint64
	classifyTransitionDuplicate bool
}

func decodeCborSha512Walk(b []byte, strMax uint64, classifyTransitionDuplicate bool) (cborVal, error) {
	if len(b) > maxBytes {
		return cborVal{}, errors.New("cbor-too-large")
	}
	r := sha512Reader{b: b, strMax: strMax, classifyTransitionDuplicate: classifyTransitionDuplicate}
	v, err := r.val(0, false)
	if err != nil {
		return cborVal{}, err
	}
	if r.i != len(r.b) {
		return cborVal{}, errors.New("cbor-trailing")
	}
	again, err := encodeVal(v)
	if err != nil {
		return cborVal{}, err
	}
	if !bytes.Equal(again, b) {
		return cborVal{}, errors.New("cbor-non-deterministic")
	}
	return v, nil
}

func (r *sha512Reader) remaining() uint64 {
	if r.i < 0 || r.i > len(r.b) {
		return 0
	}
	return uint64(len(r.b) - r.i)
}

func (r *sha512Reader) take(n uint64) ([]byte, error) {
	if n > r.remaining() {
		return nil, errors.New("cbor-eof")
	}
	s := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

func (r *sha512Reader) readLength(ai byte) (uint64, error) {
	if ai < 24 {
		return uint64(ai), nil
	}
	switch ai {
	case 24:
		b, err := r.take(1)
		if err != nil {
			return 0, err
		}
		return uint64(b[0]), nil
	case 25:
		b, err := r.take(2)
		if err != nil {
			return 0, err
		}
		return uint64(b[0])<<8 | uint64(b[1]), nil
	case 26:
		b, err := r.take(4)
		if err != nil {
			return 0, err
		}
		return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), nil
	case 27:
		b, err := r.take(8)
		if err != nil {
			return 0, err
		}
		v := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
			uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
		if v > maxSafe {
			return 0, errors.New("cbor-too-large")
		}
		return v, nil
	default:
		return 0, errors.New("cbor-indefinite")
	}
}

func (r *sha512Reader) val(depth int, insideTransition bool) (cborVal, error) {
	if depth > maxDepth {
		return cborVal{}, errors.New("cbor-too-deep")
	}
	if r.i >= len(r.b) {
		return cborVal{}, errors.New("cbor-eof")
	}
	ib := r.b[r.i]
	r.i++
	major := ib >> 5
	ai := ib & 31
	if ib == 0xf4 {
		return cborVal{kind: kindBool, tf: false}, nil
	}
	if ib == 0xf5 {
		return cborVal{kind: kindBool, tf: true}, nil
	}
	if ib == 0xf6 {
		return cborVal{kind: kindNull}, nil
	}
	if major == 7 && ai == 24 {
		if r.i >= len(r.b) {
			return cborVal{}, errors.New("cbor-eof")
		}
		simple := r.b[r.i]
		r.i++
		if simple < 32 {
			return cborVal{}, errors.New("cbor-non-deterministic")
		}
		return cborVal{kind: kindSimple, uint: uint64(simple)}, nil
	}
	if major > 5 {
		return cborVal{}, errors.New("cbor-unsupported")
	}
	n, err := r.readLength(ai)
	if err != nil {
		return cborVal{}, err
	}
	switch major {
	case 0:
		return cborVal{kind: kindUint, uint: n}, nil
	case 1:
		if n >= maxSafe {
			return cborVal{}, errors.New("cbor-too-large")
		}
		return cborVal{kind: kindNint, uint: n}, nil
	case 2, 3:
		if n > r.strMax {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining() {
			return cborVal{}, errors.New("cbor-eof")
		}
		s, err := r.take(n)
		if err != nil {
			return cborVal{}, err
		}
		if major == 2 {
			return cborVal{kind: kindBstr, bstr: s}, nil
		}
		if !utf8.Valid(s) {
			return cborVal{}, errors.New("cbor-invalid-text")
		}
		return cborVal{kind: kindText, text: string(s)}, nil
	case 4:
		if n > maxElements {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining() {
			return cborVal{}, errors.New("cbor-eof")
		}
		arr := make([]cborVal, 0, int(n))
		for i := uint64(0); i < n; i++ {
			item, err := r.val(depth+1, insideTransition)
			if err != nil {
				return cborVal{}, err
			}
			arr = append(arr, item)
		}
		return cborVal{kind: kindArr, arr: arr}, nil
	default:
		if n > maxElements {
			return cborVal{}, errors.New("cbor-too-large")
		}
		if n > r.remaining()/2 {
			return cborVal{}, errors.New("cbor-eof")
		}
		pairs := make([]cborPair, 0, int(n))
		seen := map[string]struct{}{}
		payloadMap := r.classifyTransitionDuplicate && depth == 0
		for i := uint64(0); i < n; i++ {
			key, err := r.val(depth+1, insideTransition)
			if err != nil {
				return cborVal{}, err
			}
			valInside := insideTransition || (payloadMap && isInt(key, -70113))
			val, err := r.val(depth+1, valInside)
			if err != nil {
				return cborVal{}, err
			}
			id, err := encodeVal(key)
			if err != nil {
				return cborVal{}, err
			}
			if _, ok := seen[string(id)]; ok {
				if insideTransition {
					return cborVal{}, errors.New("checkpoint-transition-invalid")
				}
				return cborVal{}, errors.New("cbor-duplicate-key")
			}
			seen[string(id)] = struct{}{}
			pairs = append(pairs, cborPair{key: key, val: val})
		}
		return cborVal{kind: kindMap, pairs: pairs}, nil
	}
}

// openRecordCoseSha512 is openCose of packages/cose/src/pq-cose.ts: exact
// named decode refusals including cbor-not-array before cose-sign1-length.
func openRecordCoseSha512(b []byte) (recordHalf, error) {
	top, err := decodeCborSha512(b)
	if err != nil {
		return recordHalf{}, err
	}
	if top.kind != kindArr {
		return recordHalf{}, errors.New("cbor-not-array")
	}
	if len(top.arr) != 4 {
		return recordHalf{}, errors.New("cose-sign1-length")
	}
	if top.arr[0].kind != kindBstr || top.arr[2].kind != kindBstr || top.arr[3].kind != kindBstr {
		return recordHalf{}, errors.New("cose-sign1-types")
	}
	if top.arr[1].kind != kindMap || len(top.arr[1].pairs) != 0 {
		return recordHalf{}, errors.New("cose-sign1-unprotected")
	}
	if len(top.arr[0].bstr) > maxString || len(top.arr[2].bstr) > maxString {
		return recordHalf{}, errors.New("cbor-too-large")
	}
	header, err := decodeCborSha512(top.arr[0].bstr)
	if err != nil {
		return recordHalf{}, err
	}
	if header.kind != kindMap {
		return recordHalf{}, errors.New("cose-protected-header")
	}
	if err := checkCrit(header); err != nil {
		return recordHalf{}, err
	}
	alg, err := headerInt(header, 1)
	if err != nil {
		return recordHalf{}, err
	}
	cty, err := headerText(header, 3)
	if err != nil {
		return recordHalf{}, err
	}
	kid, err := headerBstr(header, 4)
	if err != nil {
		return recordHalf{}, err
	}
	return recordHalf{
		half: half{
			protected: top.arr[0].bstr,
			payload:   top.arr[2].bstr,
			signature: top.arr[3].bstr,
			header:    header,
		},
		alg: alg,
		cty: cty,
		kid: kid,
	}, nil
}

// labelProblemSha512 follows labelProblem of packages/cose/src/pq-cose.ts in
// full, both halves and exact check order: a classic half presenting the
// receipt content type with typ (16) or kcwt (13) is refused before the loop,
// and under the blinded receipt content type typ (16) and sd_alg (170) are
// skipped inside the loop.
func labelProblemSha512(header cborVal, pq bool) string {
	contentType, hasCty := cborText(header, 3)
	if !pq && hasCty && contentType == ctyReceipt {
		_, hasTyp := mapInt(header, coseHdrTyp)
		_, hasKcwt := mapInt(header, coseHdrKcwt)
		if hasTyp || hasKcwt {
			return "protected-label"
		}
	}
	blinded := hasCty && contentType == ctyBlindedReceipt
	sawPair := false
	for _, p := range header.pairs {
		if p.key.kind == kindUint || p.key.kind == kindNint {
			n := p.key.asInt()
			if n == 1 || n == 2 || n == 3 || n == 4 {
				continue
			}
			if blinded && (n == coseHdrTyp || n == coseHdrSdAlg) {
				continue
			}
		}
		if p.key.kind == kindText && p.key.text == pairLabel {
			sawPair = true
			if !pq {
				return "classic-pair-label"
			}
			continue
		}
		return "protected-label"
	}
	if pq && !sawPair {
		return "pair-missing"
	}
	return ""
}

// readHexSha512 is readHex of packages/cose/src/pq-cose.ts.
func readHexSha512(s, tooLong string) ([]byte, string) {
	n := jsLength(s)
	if n > hybridHexMax {
		return nil, tooLong
	}
	if n%2 != 0 {
		return nil, "hex-odd"
	}
	if !jsLowercase(s) {
		return nil, "hex-not-lowercase"
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, "hex-not-hex"
	}
	return b, ""
}

// verifyRecordEnvelopeSha512 follows verifyHybridInner / openHalves (pair
// version 2) of packages/cose/src/pq-cose.ts in exact order, returning the
// exact code and detail of each refusal.
func verifyRecordEnvelopeSha512(classicHex, pqHex, cty string, pairs []*pinPair, claims func(payload []byte) *refusal) (*pinPair, []byte, *refusal) {
	if jsLength(pqHex) > hybridHexMax {
		return nil, nil, refuse("pq-signature-bad", "pq-hex-too-long")
	}
	if classicHex == "" {
		return nil, nil, refuse("pq-suite-mismatch", "classic-hex-absent")
	}
	classicBytes, problem := readHexSha512(classicHex, "classic-hex-too-long")
	if problem != "" {
		return nil, nil, refuse("pq-suite-mismatch", problem)
	}
	classic, err := openRecordCoseSha512(classicBytes)
	if err != nil {
		return nil, nil, refuse("pq-suite-mismatch", err.Error())
	}
	pqBytes, problem := readHexSha512(pqHex, "pq-hex-too-long")
	if problem != "" {
		return nil, nil, refuse("pq-signature-bad", problem)
	}
	pq, err := openRecordCoseSha512(pqBytes)
	if err != nil {
		return nil, nil, refuse("pq-signature-bad", err.Error())
	}
	if problem := labelProblemSha512(classic.header, false); problem != "" {
		return nil, nil, refuse("pq-suite-mismatch", problem)
	}
	if problem := labelProblemSha512(pq.header, true); problem != "" {
		return nil, nil, refuse("pq-suite-mismatch", problem)
	}
	if classic.alg != algEd25519 {
		return nil, nil, refuse("pq-suite-mismatch", "classic-alg")
	}
	if pq.alg != algMLDSA87 {
		return nil, nil, refuse("pq-suite-mismatch", "pq-alg")
	}
	if classic.cty != cty || pq.cty != cty {
		return nil, nil, refuse("pq-suite-mismatch", "content-type")
	}
	if !bytesEqual(classic.payload, pq.payload) {
		return nil, nil, refuse("pq-suite-mismatch", "payload")
	}
	pair, _ := mapText(pq.header, pairLabel)
	if problem := pairProblemVersion2(pair, classicBytes); problem != "" {
		return nil, nil, refuse("pq-suite-mismatch", problem)
	}
	if claims != nil {
		if ref := claims(classic.payload); ref != nil {
			return nil, nil, ref
		}
	}
	var found *pinPair
	for _, p := range pairs {
		if bytesEqual(classic.kid, kidOf(p.edSPKI)) && bytesEqual(pq.kid, kidOf(p.mlSPKI)) {
			found = p
			break
		}
	}
	if found == nil {
		return nil, nil, refuse("issuer-key-mismatch", "kid")
	}
	if len(pq.signature) != mlDSA87SigLen {
		return nil, nil, refuse("pq-signature-bad", "pq-signature-length")
	}
	if len(classic.signature) != edSigLen {
		return nil, nil, refuse("classic-signature-bad", "classic-signature-length")
	}
	if !ed25519.Verify(found.edRaw, sigStructure(classic.protected, classic.payload), classic.signature) {
		return nil, nil, refuse("classic-signature-bad", "classic-verify")
	}
	if err := mldsa.Verify(found.mlKey, sigStructure(pq.protected, pq.payload), pq.signature, &mldsa.Options{}); err != nil {
		return nil, nil, refuse("pq-signature-bad", "pq-verify")
	}
	return found, classicBytes, nil
}

// decisionRecordFromCborDecode is decisionRecordFromCbor /
// decisionRecordFromCborSha512: decodes the 13 labels without hash grammar
// or timestamp non-negativity (those belong to assertDecisionRecordClaims*).
func decisionRecordFromCborDecode(payload []byte) (map[string]jsVal, error) {
	m, err := decodeCborSha512(payload)
	if err != nil {
		return nil, err
	}
	if m.kind != kindMap {
		return nil, errors.New("cbor-not-map")
	}
	ts, okTs := cborNumber(m, -70510)
	if !okTs {
		return nil, errors.New("decision-record-uint")
	}
	decision, okDec := cborText(m, -70506)
	if !okDec || (decision != "allow" && decision != "deny" && decision != "defer") {
		return nil, errors.New("decision-record-decision")
	}
	out := map[string]jsVal{
		"timestampMs": {kind: jsNum, n: ts},
		"decision":    {kind: jsStr, s: decision},
	}
	for i, name := range decisionClaimNames {
		if name == "timestampMs" || name == "decision" {
			continue
		}
		v, ok := mapInt(m, int64(-70501-i))
		if decisionTextOrNull[name] {
			if ok && v.kind == kindNull {
				out[name] = jsVal{kind: jsNull}
			} else if ok && v.kind == kindText {
				out[name] = jsVal{kind: jsStr, s: v.text}
			} else {
				return nil, errors.New("decision-record-tstr-or-null")
			}
		} else {
			if ok && v.kind == kindText {
				out[name] = jsVal{kind: jsStr, s: v.text}
			} else {
				return nil, errors.New("decision-record-tstr")
			}
		}
	}
	return out, nil
}

func decisionHashFieldDetail(name string) string {
	switch name {
	case "requestHash":
		return "malformed-request-hash"
	case "policyHash":
		return "malformed-policy-hash"
	case "inputsHash":
		return "malformed-inputs-hash"
	case "effectHash":
		return "malformed-effect-hash"
	case "prevRecordHash":
		return "malformed-prev-record-hash"
	default:
		return "malformed-hash"
	}
}

// assertDecisionClaims checks assertDecisionRecordClaims (sha512=false) or
// assertDecisionRecordClaimsSha512 (sha512=true) in exact field order.
func assertDecisionClaims(decoded map[string]jsVal, sha512 bool) string {
	decision := decoded["decision"].s
	if decision != "allow" && decision != "deny" && decision != "defer" {
		return "decision must be allow, deny, or defer"
	}
	hashOK := func(s string) bool {
		if sha512 {
			return isSha512Hex(s)
		}
		return hashText.MatchString(s)
	}
	for _, field := range []struct {
		name     string
		nullable bool
	}{
		{"requestHash", false},
		{"policyHash", false},
		{"inputsHash", true},
		{"effectHash", true},
		{"prevRecordHash", true},
	} {
		v := decoded[field.name]
		if v.kind == jsNull && field.nullable {
			continue
		}
		if v.kind != jsStr || !hashOK(v.s) {
			return decisionHashFieldDetail(field.name)
		}
	}
	if !isUintClaim(decoded["timestampMs"].n) {
		return "decision-record-timestamp"
	}
	if decision == "allow" {
		ref := decoded["ref"]
		if ref.kind == jsNull || ref.s == "" {
			return "allow-requires-ref"
		}
		if decoded["effectHash"].kind == jsNull {
			return "allow-requires-effect-hash"
		}
		cls := decoded["effectClass"]
		if cls.kind == jsNull || cls.s == "" {
			return "allow-requires-effect-class"
		}
	} else if decoded["effectHash"].kind != jsNull {
		return "refusal-carries-effect-hash"
	}
	return ""
}

// verifyDecisionClassicVector is verifyDecisionRecord(record, issuerPem)
// followed by decisionRecordHashSha512(record) === expectedSha512.
func verifyDecisionClassicVector(record jsVal, present bool, issuerPem, expectedSha512 string) *refusal {
	if !present || record.kind != jsObj {
		return refuse("", "record")
	}
	coseVal, ok := record.obj.get("coseHex")
	if !ok || coseVal.kind != jsStr {
		return refuse("", "cose-hex")
	}
	if coseVal.s == "" {
		return refuse("", "cose-hex-empty")
	}
	if jsLength(coseVal.s)%2 != 0 || !jsLowercase(coseVal.s) {
		return refuse("", "cose-hex")
	}
	coseBytes, err := hex.DecodeString(coseVal.s)
	if err != nil {
		return refuse("", "cose-hex")
	}
	h, err := openRecordCoseSha512(coseBytes)
	if err != nil {
		return refuse("", "cose: "+err.Error())
	}
	if h.alg != algEd25519 {
		return refuse("", "alg")
	}
	der, err := spkiFromPEM(issuerPem, "ed25519")
	if err != nil {
		return refuse("", "issuer-key")
	}
	if !bytesEqual(h.kid, kidOf(der)) {
		return refuse("", "kid")
	}
	if h.cty != ctyDecisionRecord {
		return refuse("", "content-type")
	}
	rawKey := ed25519.PublicKey(der[len(edSPKIPrefix):])
	if len(h.signature) != edSigLen || !ed25519.Verify(rawKey, sigStructure(h.protected, h.payload), h.signature) {
		return refuse("", "signature")
	}
	decoded, err := decisionRecordFromCborDecode(h.payload)
	if err != nil {
		return refuse("", "payload: "+err.Error())
	}
	if problem := assertDecisionClaims(decoded, false); problem != "" {
		return refuse("", "claims: "+problem)
	}
	presented, ok := record.obj.get("claims")
	if !ok {
		return refuse("", "claims-absent")
	}
	decodedObj := &jsonObject{keys: append([]string(nil), decisionClaimNames...), vals: decoded}
	if !sameCanon(jsVal{kind: jsObj, obj: decodedObj}, presented) {
		return refuse("", "claims-mismatch")
	}
	if hex.EncodeToString(sha512Sum(coseBytes)) != expectedSha512 {
		return refuse("", "sha512")
	}
	return nil
}

// verifyHybridDecisionSha512Vector is verifyHybridDecisionRecordSha512 of
// @cedulon/core/sha512.
func verifyHybridDecisionSha512Vector(record jsVal, present bool, policy []*pinPair, cty string) *refusal {
	if !classicMembersOnly(record, present, signedDecisionMembers) {
		return refuse("pq-suite-mismatch", "wrapper-members")
	}
	nested, pqHex, ref := roleWrapper(record, present, "receipt")
	if ref != nil {
		return ref
	}
	claims := func(payload []byte) *refusal {
		signed, err := decisionRecordFromCborDecode(payload)
		if err != nil {
			return refuse("pq-suite-mismatch", "claims")
		}
		if problem := assertDecisionClaims(signed, true); problem != "" {
			return refuse("pq-suite-mismatch", problem)
		}
		presented, ok := nested.get("claims")
		if !ok || presented.kind != jsObj || len(presented.obj.keys) != len(decisionClaimNames) {
			return refuse("pq-suite-mismatch", "claims")
		}
		for _, name := range decisionClaimNames {
			v, ok := presented.obj.get(name)
			if !ok || !sameScalar(v, signed[name]) {
				return refuse("pq-suite-mismatch", "claims")
			}
		}
		return nil
	}
	_, _, ref = verifyRecordEnvelopeSha512(classicHexOf(nested), pqHex, cty, policy, claims)
	return ref
}

var transitionKeys = []string{"classicCount", "kind", "lastClassicSha512", "v"}

func checkPresentedTransition(v jsVal) bool {
	if v.kind != jsObj || len(v.obj.keys) != len(transitionKeys) {
		return false
	}
	for _, k := range v.obj.keys {
		if !contains(transitionKeys, k) {
			return false
		}
	}
	ver, _ := v.obj.get("v")
	if ver.kind != jsNum || ver.n != 1 {
		return false
	}
	kind, _ := v.obj.get("kind")
	if kind.kind != jsStr || len(kind.s) == 0 || !utf8.ValidString(kind.s) || len(kind.s) > transitionKindMaxUTF8 {
		return false
	}
	last, _ := v.obj.get("lastClassicSha512")
	if last.kind != jsNull {
		if last.kind != jsStr || !isSha512Hex(last.s) {
			return false
		}
	}
	count, _ := v.obj.get("classicCount")
	if count.kind != jsNum || !isUintClaim(count.n) {
		return false
	}
	return true
}

func transitionFromCborSha512(v cborVal) (map[string]any, error) {
	if v.kind != kindMap || len(v.pairs) != len(transitionKeys) {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	members := map[string]cborVal{}
	for _, p := range v.pairs {
		if p.key.kind != kindText || !contains(transitionKeys, p.key.text) {
			return nil, errors.New("checkpoint-transition-invalid")
		}
		members[p.key.text] = p.val
	}
	if len(members) != len(transitionKeys) {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	ver := members["v"]
	if ver.kind != kindUint || ver.uint != 1 {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	kind := members["kind"]
	if kind.kind != kindText || len(kind.text) == 0 || !utf8.ValidString(kind.text) || len(kind.text) > transitionKindMaxUTF8 {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	last := members["lastClassicSha512"]
	var lastVal any
	if last.kind == kindNull {
		lastVal = nil
	} else if last.kind == kindText && isSha512Hex(last.text) {
		lastVal = last.text
	} else {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	count := members["classicCount"]
	if count.kind != kindUint || count.uint > maxSafe {
		return nil, errors.New("checkpoint-transition-invalid")
	}
	return map[string]any{
		"v":                 float64(1),
		"kind":              kind.text,
		"lastClassicSha512": lastVal,
		"classicCount":      float64(count.uint),
	}, nil
}

func isCountAudience(s string) bool {
	return s == "public" || s == "parties" || s == "auditor"
}

func isIdentifierScope(s string) bool {
	return s == "interaction" || s == "domain" || s == "global"
}

// checkpointObjectSha512 is checkpointFromCborSha512 of
// packages/cose/src/checkpoint-sha512.ts. Returns "checkpoint-transition-invalid"
// on any transition fault (including duplicate keys inside label -70113), and
// another error for any other payload fault (mapped to "claims" by the caller).
func checkpointObjectSha512(payload []byte) (map[string]any, error) {
	v, err := decodeCborSha512CheckpointPayload(payload)
	if err != nil {
		return nil, err
	}
	if v.kind != kindMap {
		return nil, errors.New("cbor-not-map")
	}
	epoch, err := needUint(v, -70101)
	if err != nil {
		return nil, err
	}
	start, err := needUint(v, -70102)
	if err != nil {
		return nil, err
	}
	end, err := needUint(v, -70103)
	if err != nil {
		return nil, err
	}
	count, err := needUint(v, -70104)
	if err != nil {
		return nil, err
	}
	head, err := needTextOrNull(v, -70105)
	if err != nil {
		return nil, err
	}
	totals, err := needTotals(v, -70106)
	if err != nil {
		return nil, err
	}
	prev, err := needTextOrNull(v, -70107)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"epoch":              epoch,
		"startMs":            start,
		"endMs":              end,
		"receiptCount":       count,
		"chainHeadHash":      head,
		"totals":             totals,
		"prevCheckpointHash": prev,
	}
	if val, ok := mapInt(v, -70108); ok {
		if val.kind != kindUint && val.kind != kindNint {
			return nil, errors.New("retention-until-invalid")
		}
		out["retentionUntilMs"] = float64(val.asInt())
	}
	if val, ok := mapInt(v, -70109); ok {
		if val.kind != kindUint {
			return nil, errors.New("dispute-period-invalid")
		}
		out["disputePeriodMs"] = float64(val.uint)
	}
	if val, ok := mapInt(v, -70110); ok {
		if val.kind != kindText || !isCountAudience(val.text) {
			return nil, errors.New("count-audience-invalid")
		}
		out["countAudience"] = val.text
	}
	if val, ok := mapInt(v, -70111); ok {
		if val.kind != kindText || !isIdentifierScope(val.text) {
			return nil, errors.New("identifier-scope-invalid")
		}
		out["identifierScope"] = val.text
	}
	if val, ok := mapInt(v, -70112); ok {
		if val.kind != kindText || !isCountAudience(val.text) {
			return nil, errors.New("timing-audience-invalid")
		}
		out["timingAudience"] = val.text
	}
	if val, ok := mapInt(v, -70113); ok {
		tr, err := transitionFromCborSha512(val)
		if err != nil {
			return nil, err
		}
		out["transition"] = tr
	}
	return out, nil
}

// verifyHybridCheckpointSha512Vector is verifyHybridCheckpointSha512 of
// @cedulon/checkpoint/sha512 (without checkpointSlh).
func verifyHybridCheckpointSha512Vector(checkpoint jsVal, present bool, policy []*pinPair, cty string) *refusal {
	nested, pqHex, ref := roleWrapper(checkpoint, present, "checkpoint")
	if ref != nil {
		return ref
	}
	claims := func(payload []byte) *refusal {
		presented, ok := nested.get("claims")
		if !ok || presented.kind != jsObj {
			return refuse("pq-suite-mismatch", "claims")
		}
		// Matches checkpoint-sha512.ts:436: copyOwnData on an array totals fails
		// (non-enumerable length) with claims before hash grammar runs.
		if tot, hasTot := presented.obj.get("totals"); hasTot && tot.kind == jsArr {
			return refuse("pq-suite-mismatch", "claims")
		}
		headVal, hasHead := presented.obj.get("chainHeadHash")
		if !(hasHead && (headVal.kind == jsNull || (headVal.kind == jsStr && isSha512Hex(headVal.s)))) {
			return refuse("pq-suite-mismatch", "malformed-chain-head-hash")
		}
		prevVal, hasPrev := presented.obj.get("prevCheckpointHash")
		if !(hasPrev && (prevVal.kind == jsNull || (prevVal.kind == jsStr && isSha512Hex(prevVal.s)))) {
			return refuse("pq-suite-mismatch", "malformed-prev-checkpoint-hash")
		}
		if trVal, hasTr := presented.obj.get("transition"); hasTr {
			if !checkPresentedTransition(trVal) {
				return refuse("pq-suite-mismatch", "checkpoint-transition-invalid")
			}
		}
		decoded, err := checkpointObjectSha512(payload)
		if err != nil {
			if err.Error() == "checkpoint-transition-invalid" {
				return refuse("pq-suite-mismatch", "checkpoint-transition-invalid")
			}
			return refuse("pq-suite-mismatch", "claims")
		}
		if !sameJCS(decoded, presented) {
			return refuse("pq-suite-mismatch", "claims")
		}
		return nil
	}
	_, _, ref = verifyRecordEnvelopeSha512(classicHexOf(nested), pqHex, cty, policy, claims)
	return ref
}
