package runner

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"math"
	"regexp"
)

// The records parts A2, A3 and A6 made hybrid, checked the way their
// TypeScript references check them, with the same refusal codes:
// verifyHybridCounterSignature (packages/receipts/src/index.ts),
// verifyHybridInclusionEnvelope (packages/checkpoint/src/transparency.ts),
// verifyHybridRailExtract and verifyHybridEffectExtract (the extract
// envelope of packages/cose/src/pq-extract.ts with each package's shape
// rule), and verifyHybridHolderPresentation
// (packages/receipts/src/blinded.ts).

// siblingTrust are the member names that would carry trust in a presented
// sibling form (TRUST_MEMBERS of pq-sibling.ts); the form's own policy
// argument name is refused too.
var siblingTrust = []string{"policy", "receiptPairs", "checkpointPairs", "ed25519Spki", "mlDsa87Spki"}

// siblingForm is HybridSiblingForm: the members the verifier reads, the two
// halves among them, its policy argument's name, and the hex members bounded
// before any scan.
type siblingForm struct {
	members                            []string
	classicMember, pqMember, policyArg string
	bounded                            []string
}

var countersignedForm = siblingForm{
	members:       []string{"encoding", "coseHex", "counterCoseHex", "counterPqCoseHex"},
	classicMember: "counterCoseHex", pqMember: "counterPqCoseHex", policyArg: "payeePolicy",
	bounded: []string{"coseHex"},
}

var witnessedForm = siblingForm{
	members:       []string{"statementHash", "index", "treeHead", "issuerPublicKeyPem", "coseHex", "alg", "treeSize", "witnessPqCoseHex"},
	classicMember: "coseHex", pqMember: "witnessPqCoseHex", policyArg: "witnessPolicy",
}

// openSibling is openHybridSibling: the object's names, the bounded
// members, the classic member, the PQ member's presence and type, then both
// halves under one pinned pair with the record's content type. It returns the
// object and the pair that verified.
func openSibling(v jsVal, present bool, form siblingForm, pairs []*pinPair, cty string) (*jsonObject, *pinPair, *refusal) {
	if !present || v.kind != jsObj {
		return nil, nil, refuse("pq-suite-mismatch", "wrapper-type")
	}
	o := v.obj
	for _, key := range o.keys {
		if contains(siblingTrust, key) || key == form.policyArg {
			return nil, nil, refuse("pq-suite-mismatch", "wrapper-members")
		}
	}
	for _, name := range form.bounded {
		if s, ok := o.get(name); ok && s.kind == jsStr && len(s.s) > hybridHexMax {
			return nil, nil, refuse("pq-suite-mismatch", "classic-hex-too-long")
		}
	}
	classic, _ := o.get(form.classicMember)
	if classic.kind != jsStr || classic.s == "" {
		return nil, nil, refuse("pq-suite-mismatch", "classic-hex-absent")
	}
	pq, ok := o.get(form.pqMember)
	if !ok {
		return nil, nil, refuse("pq-signature-missing", "legacy-object")
	}
	if pq.kind == jsStr && pq.s == "" {
		return nil, nil, refuse("pq-signature-missing", "pq-absent")
	}
	if pq.kind != jsStr {
		return nil, nil, refuse("pq-signature-bad", "pq-hex-type")
	}
	pair, ref := verifyRecordEnvelope(classic.s, pq.s, cty, pairs, nil)
	return o, pair, ref
}

// verifyCountersignVector is verifyHybridCounterSignature(e.receipt,
// p(c.policy)): both halves of the countersignature under the payee's pair,
// then the 0.23.0 countersignature check under that pair's Ed25519 key.
func verifyCountersignVector(receipt jsVal, present bool, policy []*pinPair, cty string) *refusal {
	o, pair, ref := openSibling(receipt, present, countersignedForm, policy, cty)
	if ref != nil {
		return ref
	}
	if !countersignatureVerifies(o, pair, cty) {
		return refuse("classic-signature-bad", "classic-record")
	}
	return nil
}

// countersignatureVerifies is verifyCounterSignature(members, pinned key):
// the COSE encoding, the classic countersignature under the key and the
// record's content type, and its -70401 claim equal to the receipt's COSE
// octets. The issuer's signature is not verified, as the reference does not.
func countersignatureVerifies(o *jsonObject, pair *pinPair, cty string) bool {
	if enc, _ := o.get("encoding"); enc.kind != jsStr || enc.s != "cose" {
		return false
	}
	coseHex, _ := o.get("coseHex")
	counterHex, _ := o.get("counterCoseHex")
	if coseHex.kind != jsStr || coseHex.s == "" {
		return false
	}
	counter, err := recordHex(counterHex.s)
	if err != nil || !classicVerifies(counter, pemPublic(pair.edSPKI), cty) {
		return false
	}
	h, err := openSign1(counter)
	if err != nil {
		return false
	}
	m, err := decodeCbor(h.payload)
	if err != nil || m.kind != kindMap {
		return false
	}
	bound, ok := mapInt(m, countersignLbl)
	if !ok || bound.kind != kindBstr {
		return false
	}
	issuer, err := recordHex(coseHex.s)
	return err == nil && bytesEqual(bound.bstr, issuer)
}

// verifyInclusionVector is verifyHybridInclusionEnvelope(e.receipt,
// p(c.policy)): both halves of the envelope under the witness's pair, then
// verifyInclusionEnvelope under that pair's Ed25519 key.
func verifyInclusionVector(receipt jsVal, present bool, policy []*pinPair, cty string) *refusal {
	o, pair, ref := openSibling(receipt, present, witnessedForm, policy, cty)
	if ref != nil {
		return ref
	}
	if !inclusionEnvelopeVerifies(o, pair, cty) {
		return refuse("classic-signature-bad", "classic-record")
	}
	return nil
}

// inclusionEnvelopeVerifies is verifyInclusionEnvelope(members, pinned key):
// the presented key is the pinned one, the classic envelope verifies under
// it, and the presented statementHash, index and treeHead (and alg and
// treeSize for an RFC 9162 payload) are the signed ones.
func inclusionEnvelopeVerifies(o *jsonObject, pair *pinPair, cty string) bool {
	pem, _ := o.get("issuerPublicKeyPem")
	if pem.kind != jsStr {
		return false
	}
	alg, hasAlg := o.get("alg")
	if hasAlg && (alg.kind != jsStr || alg.s != rfc9162Alg) {
		return false
	}
	der, err := spkiFromPEM(pem.s, "ed25519")
	if err != nil || !bytesEqual(der, pair.edSPKI) {
		return false
	}
	coseHex, _ := o.get("coseHex")
	cose, err := decodeHexStrict(coseHex.s)
	if err != nil || !classicVerifies(cose, pem.s, cty) {
		return false
	}
	h, err := openSign1(cose)
	if err != nil {
		return false
	}
	m, err := decodeCbor(h.payload)
	if err != nil || m.kind != kindMap {
		return false
	}
	statement, okS := cborText(m, 1)
	head, okH := cborText(m, 3)
	index, okI := cborNumber(m, 2)
	if !okS || !okH || !okI || !hashText.MatchString(statement) || !hashText.MatchString(head) || !safeNonNegative(index) {
		return false
	}
	same := func(name string, want jsVal) bool {
		got, ok := o.get(name)
		return ok && got.kind == want.kind && got.s == want.s && got.n == want.n
	}
	if !same("statementHash", jsVal{kind: jsStr, s: statement}) || !same("index", jsVal{kind: jsNum, n: index}) || !same("treeHead", jsVal{kind: jsStr, s: head}) {
		return false
	}
	_, hasTreeSize := o.get("treeSize")
	switch len(m.pairs) {
	case 3:
		_, has4 := mapInt(m, 4)
		_, has5 := mapInt(m, 5)
		return !has4 && !has5 && !hasAlg && !hasTreeSize
	case 5:
		size, okSize := cborNumber(m, 4)
		signedAlg, okAlg := cborText(m, 5)
		if !okSize || !okAlg || !safeNonNegative(size) || size < 1 || size > 0xffffffff || signedAlg != rfc9162Alg {
			return false
		}
		return same("alg", jsVal{kind: jsStr, s: signedAlg}) && same("treeSize", jsVal{kind: jsNum, n: size})
	default:
		return false
	}
}

func safeNonNegative(n float64) bool { return n >= 0 && n <= maxSafe && n == math.Trunc(n) }

func safeInteger(v jsVal) bool {
	return v.kind == jsNum && math.Abs(v.n) <= maxSafe && v.n == math.Trunc(v.n)
}

// amountText is AMOUNT_RE of packages/core/src/types.ts.
var amountText = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// extractMembers are the four members of a hybrid extract.
var extractMembers = []string{"body", "signature", "publicKeyPem", "pqCoseHex"}

// verifyExtractVector is verifyHybridExtractEnvelope(e.extract,
// p(c.policy), cty, readClassic) in the reference's order: the four members,
// the extract's own shape (without pqCoseHex, or without signature, it is the
// classic form), the PQ text, the signature and carried key types, the body
// shape rule, the anchored octets, the PQ half's profile (labels, alg,
// content type, payload, pair digest over the anchored octets), the pair
// named by the carried key and the PQ kid, the lengths, then both signatures.
func verifyExtractVector(extract jsVal, present bool, policy []*pinPair, cty string, shape func(body jsVal, has bool) string) *refusal {
	if !present || extract.kind != jsObj {
		return refuse("pq-suite-mismatch", "wrapper-type")
	}
	o := extract.obj
	for _, key := range o.keys {
		if !contains(extractMembers, key) {
			return refuse("pq-suite-mismatch", "wrapper-members")
		}
	}
	pq, hasPQ := o.get("pqCoseHex")
	sig, hasSig := o.get("signature")
	if !hasPQ || !hasSig {
		return refuse("pq-signature-missing", "legacy-object")
	}
	if pq.kind == jsStr && pq.s == "" {
		return refuse("pq-signature-missing", "pq-absent")
	}
	if pq.kind != jsStr {
		return refuse("pq-signature-bad", "pq-hex-type")
	}
	if len(pq.s) > hybridHexMax {
		return refuse("pq-signature-bad", "pq-hex-too-long")
	}
	if sig.kind != jsStr {
		return refuse("classic-signature-bad", "classic-signature-type")
	}
	carried, _ := o.get("publicKeyPem")
	if carried.kind != jsStr {
		return refuse("issuer-key-mismatch", "carried-key")
	}
	carriedDER, err := spkiFromPEM(carried.s, "ed25519")
	if err != nil {
		return refuse("issuer-key-mismatch", "carried-key")
	}
	body, hasBody := o.get("body")
	if detail := shape(body, hasBody); detail != "" {
		return refuse("pq-suite-mismatch", detail)
	}
	payloadText, err := canon(body)
	if err != nil {
		return refuse("pq-suite-mismatch", err.Error())
	}
	payload := []byte(payloadText)
	sigBytes := nodeBase64(sig.s)
	anchored, err := canon(jsVal{kind: jsObj, obj: &jsonObject{
		keys: []string{"body", "signature", "spki"},
		vals: map[string]jsVal{
			"body":      body,
			"signature": {kind: jsStr, s: base64.StdEncoding.EncodeToString(sigBytes)},
			"spki":      {kind: jsStr, s: base64.StdEncoding.EncodeToString(carriedDER)},
		},
	}})
	if err != nil {
		return refuse("pq-suite-mismatch", "anchored-octets")
	}
	pqBytes, err := decodeHexStrict(pq.s)
	if err != nil {
		return refuse("pq-signature-bad", "pq "+err.Error())
	}
	half, err := openRecordCose(pqBytes)
	if err != nil {
		return refuse("pq-signature-bad", "pq "+err.Error())
	}
	if detail := extractLabels(half.header); detail != "" {
		return refuse("pq-suite-mismatch", detail)
	}
	if half.alg != algMLDSA87 {
		return refuse("pq-suite-mismatch", "pq-alg")
	}
	if half.cty != cty {
		return refuse("pq-suite-mismatch", "content-type")
	}
	if !bytesEqual(half.payload, payload) {
		return refuse("pq-suite-mismatch", "payload")
	}
	if pair, ok := mapText(half.header, pairLabel); !ok || !pairMatches(pair, sha384([]byte(anchored))) {
		return refuse("pq-suite-mismatch", "pair-digest")
	}
	var found *pinPair
	for _, p := range policy {
		if bytesEqual(kidOf(p.edSPKI), kidOf(carriedDER)) && bytesEqual(kidOf(p.mlSPKI), half.kid) {
			found = p
			break
		}
	}
	if found == nil || !bytesEqual(found.edSPKI, carriedDER) {
		return refuse("issuer-key-mismatch", "kid")
	}
	if len(half.signature) != mlDSA87SigLen {
		return refuse("pq-signature-bad", "pq-signature-length")
	}
	if len(sigBytes) != edSigLen {
		return refuse("classic-signature-bad", "classic-signature-length")
	}
	if !ed25519.Verify(found.edRaw, payload, sigBytes) {
		return refuse("classic-signature-bad", "classic-verify")
	}
	if err := mldsa.Verify(found.mlKey, sigStructure(half.protected, half.payload), half.signature, &mldsa.Options{}); err != nil {
		return refuse("pq-signature-bad", "pq-verify")
	}
	return nil
}

// extractLabels is the extract PQ half's label rule: exactly alg, content
// type, kid and cedulon-pair.
func extractLabels(header cborVal) string {
	sawPair := false
	for _, p := range header.pairs {
		if p.key.kind == kindText && p.key.text == pairLabel {
			sawPair = true
			continue
		}
		if (p.key.kind == kindUint) && (p.key.uint == 1 || p.key.uint == 3 || p.key.uint == 4) {
			continue
		}
		return "protected-label"
	}
	if !sawPair {
		return "pair-missing"
	}
	return ""
}

// nodeBase64 is Buffer.from(text, "base64"): both alphabets, characters
// outside them skipped, decoding stopped at the first "=", and a lone
// trailing character dropped.
func nodeBase64(text string) []byte {
	var vals []byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c >= 'A' && c <= 'Z':
			vals = append(vals, c-'A')
		case c >= 'a' && c <= 'z':
			vals = append(vals, c-'a'+26)
		case c >= '0' && c <= '9':
			vals = append(vals, c-'0'+52)
		case c == '+' || c == '-':
			vals = append(vals, 62)
		case c == '/' || c == '_':
			vals = append(vals, 63)
		case c == '=':
			i = len(text)
		}
	}
	var out []byte
	for i := 0; i+1 < len(vals); i += 4 {
		n := len(vals) - i
		if n > 4 {
			n = 4
		}
		var acc uint32
		for j := 0; j < 4; j++ {
			acc <<= 6
			if j < n {
				acc |= uint32(vals[i+j])
			}
		}
		chunk := []byte{byte(acc >> 16), byte(acc >> 8), byte(acc)}
		out = append(out, chunk[:n-1]...)
	}
	return out
}

// railShape is railExtractShapeRefusal and the RFC 8785 rule of the body.
func railShape(body jsVal, has bool) string {
	if !has || body.kind != jsObj {
		return "missing-extract-body"
	}
	o := body.obj
	for _, field := range []string{"accountId", "railId", "windowStartMs", "windowEndMs", "settlements"} {
		if !o.has(field) {
			return "missing-extract-" + field
		}
	}
	for _, field := range []string{"accountId", "railId"} {
		if v, _ := o.get(field); v.kind != jsStr {
			return "missing-extract-" + field
		}
	}
	start, _ := o.get("windowStartMs")
	end, _ := o.get("windowEndMs")
	for _, w := range []struct {
		name string
		v    jsVal
	}{{"windowStartMs", start}, {"windowEndMs", end}} {
		if w.v.kind != jsNum {
			return "missing-extract-" + w.name
		}
		if !safeInteger(w.v) {
			return "malformed-extract-" + w.name
		}
	}
	if end.n <= start.n {
		return "malformed-extract-window"
	}
	rows, _ := o.get("settlements")
	if rows.kind != jsArr {
		return "missing-extract-settlements"
	}
	for _, row := range rows.arr {
		if row.kind != jsObj {
			return "renamed-settlement-ref"
		}
		s := row.obj
		for _, field := range []string{"ref", "amount", "currency", "timestampMs"} {
			if !s.has(field) {
				return "renamed-settlement-" + field
			}
		}
		if v, _ := s.get("ref"); v.kind != jsStr {
			return "renamed-settlement-ref"
		}
		if v, _ := s.get("amount"); v.kind != jsStr || !amountText.MatchString(v.s) {
			return "renamed-settlement-amount"
		}
		if v, _ := s.get("currency"); v.kind != jsStr {
			return "renamed-settlement-currency"
		}
		ts, _ := s.get("timestampMs")
		if ts.kind != jsNum {
			return "renamed-settlement-timestampMs"
		}
		if !safeInteger(ts) {
			return "malformed-settlement-timestampMs"
		}
		if v, ok := s.get("beneficiary"); ok && v.kind != jsStr {
			return "malformed-settlement-beneficiary"
		}
	}
	if skew, ok := o.get("clockSkewMs"); ok && (!safeInteger(skew) || skew.n < 0) {
		return "malformed-extract-clockSkewMs"
	}
	return ""
}

var effectBodyFields = []string{"deciderId", "channelId", "windowStartMs", "windowEndMs", "effects"}

var effectRowFields = []string{"ref", "effectHash", "effectClass", "timestampMs", "actor"}

// effectShape is effectExtractShapeRefusal: no member outside the named
// ones, in the body and in each row.
func effectShape(body jsVal, has bool) string {
	if !has || body.kind != jsObj {
		return "missing-extract-body"
	}
	o := body.obj
	for _, key := range o.keys {
		if !contains(effectBodyFields, key) {
			return "unknown-effect-field-" + key
		}
	}
	for _, field := range effectBodyFields {
		if !o.has(field) {
			return "missing-extract-" + field
		}
	}
	for _, field := range []string{"deciderId", "channelId"} {
		if v, _ := o.get(field); v.kind != jsStr || v.s == "" {
			return "missing-extract-" + field
		}
	}
	start, _ := o.get("windowStartMs")
	end, _ := o.get("windowEndMs")
	if !safeInteger(start) {
		return "malformed-extract-windowStartMs"
	}
	if !safeInteger(end) {
		return "malformed-extract-windowEndMs"
	}
	if end.n <= start.n {
		return "malformed-extract-window"
	}
	rows, _ := o.get("effects")
	if rows.kind != jsArr {
		return "missing-extract-effects"
	}
	for _, row := range rows.arr {
		if row.kind != jsObj {
			return "renamed-effect-ref"
		}
		s := row.obj
		for _, key := range s.keys {
			if !contains(effectRowFields, key) {
				return "unknown-effect-field-" + key
			}
		}
		for _, field := range []string{"ref", "effectHash", "effectClass", "timestampMs"} {
			if !s.has(field) {
				return "renamed-effect-" + field
			}
		}
		if v, _ := s.get("ref"); v.kind != jsStr || v.s == "" {
			return "empty-effect-ref"
		}
		if v, _ := s.get("effectHash"); v.kind != jsStr || !hashText.MatchString(v.s) {
			return "malformed-effect-hash"
		}
		if v, _ := s.get("effectClass"); v.kind != jsStr || v.s == "" {
			return "renamed-effect-effectClass"
		}
		ts, _ := s.get("timestampMs")
		if !safeInteger(ts) {
			return "malformed-effect-timestampMs"
		}
		if v, ok := s.get("actor"); ok && v.kind != jsStr {
			return "malformed-effect-actor"
		}
		if ts.n < start.n || ts.n >= end.n {
			return "effect-outside-window"
		}
	}
	return ""
}

// blinded is one classification of classic COSE octets, as
// classifyBlindedClassic gives it: a KBT over an SD-CWT ("presentation"), an
// issued SD-CWT ("issued"), or neither; issued are the issued octets with an
// empty unprotected header.
type blinded struct {
	kind   string
	issued []byte
}

func classifyBlinded(b []byte) blinded {
	top, err := decodeCbor(b)
	if err != nil || top.kind != kindArr || len(top.arr) != 4 || top.arr[0].kind != kindBstr || top.arr[1].kind != kindMap ||
		top.arr[2].kind != kindBstr || top.arr[3].kind != kindBstr {
		return blinded{kind: "other"}
	}
	header, err := decodeCbor(top.arr[0].bstr)
	if err != nil || header.kind != kindMap {
		return blinded{kind: "other"}
	}
	typ, hasTyp := cborNumber(header, 16)
	cty, _ := cborText(header, 3)
	if hasTyp && typ == 294 && cty == ctyKBT {
		kcwt, ok := mapInt(header, 13)
		if !ok || kcwt.kind != kindArr || len(kcwt.arr) != 4 || kcwt.arr[0].kind != kindBstr || kcwt.arr[2].kind != kindBstr || kcwt.arr[3].kind != kindBstr {
			return blinded{kind: "other"}
		}
		return blinded{kind: "presentation", issued: encodeSign1(kcwt.arr[0].bstr, kcwt.arr[2].bstr, kcwt.arr[3].bstr)}
	}
	if (hasTyp && typ == 293) || cty == ctyBlindedReceipt {
		return blinded{kind: "issued", issued: encodeSign1(top.arr[0].bstr, top.arr[2].bstr, top.arr[3].bstr)}
	}
	return blinded{kind: "other"}
}

// blindedLabels is labelProblem of pq-cose.ts for a blinded receipt's
// envelope: a receipt content type with typ or kcwt is not a receipt; a
// blinded content type admits typ and sd_alg.
func blindedLabels(header cborVal, pq bool) string {
	cty, _ := cborText(header, 3)
	_, hasTyp := mapInt(header, 16)
	_, hasKcwt := mapInt(header, 13)
	if !pq && cty == ctyReceipt && (hasTyp || hasKcwt) {
		return "protected-label"
	}
	sawPair := false
	for _, p := range header.pairs {
		if p.key.kind == kindText && p.key.text == pairLabel {
			if !pq {
				return "classic-pair-label"
			}
			sawPair = true
			continue
		}
		if p.key.kind == kindUint && p.key.uint >= 1 && p.key.uint <= 4 {
			continue
		}
		if cty == ctyBlindedReceipt && p.key.kind == kindUint && (p.key.uint == 16 || p.key.uint == 170) {
			continue
		}
		return "protected-label"
	}
	if pq && !sawPair {
		return "pair-missing"
	}
	return ""
}

// verifyBlindedEnvelope is verifyHybridEnvelopeWithPair for a blinded
// receipt: the classic half is the issued SD-CWT a KBT carries, the label
// rule admits typ and sd_alg, typ must be the SD-CWT's and sd_alg SHA-256,
// and the payload must name cnf, iss and sub.
func verifyBlindedEnvelope(classicHex, pqHex, cty string, pairs []*pinPair) (*pinPair, *refusal) {
	if len(pqHex) > hybridHexMax {
		return nil, refuse("pq-signature-bad", "pq-hex-too-long")
	}
	if classicHex == "" {
		return nil, refuse("pq-suite-mismatch", "classic-hex-absent")
	}
	if len(classicHex) > hybridHexMax {
		return nil, refuse("pq-suite-mismatch", "classic-hex-too-long")
	}
	raw, err := decodeHexStrict(classicHex)
	if err != nil {
		return nil, refuse("pq-suite-mismatch", "classic "+err.Error())
	}
	classicBytes := raw
	if cty == ctyBlindedReceipt {
		if c := classifyBlinded(raw); c.kind != "other" {
			classicBytes = c.issued
		}
	}
	classic, err := openRecordCose(classicBytes)
	if err != nil {
		return nil, refuse("pq-suite-mismatch", "classic "+err.Error())
	}
	pqBytes, err := decodeHexStrict(pqHex)
	if err != nil {
		return nil, refuse("pq-signature-bad", "pq "+err.Error())
	}
	pq, err := openRecordCose(pqBytes)
	if err != nil {
		return nil, refuse("pq-signature-bad", "pq "+err.Error())
	}
	if detail := blindedLabels(classic.header, false); detail != "" {
		return nil, refuse("pq-suite-mismatch", detail)
	}
	if detail := blindedLabels(pq.header, true); detail != "" {
		return nil, refuse("pq-suite-mismatch", detail)
	}
	if classic.alg != algEd25519 {
		return nil, refuse("pq-suite-mismatch", "classic-alg")
	}
	if pq.alg != algMLDSA87 {
		return nil, refuse("pq-suite-mismatch", "pq-alg")
	}
	if classic.cty != cty || pq.cty != cty {
		return nil, refuse("pq-suite-mismatch", "content-type")
	}
	if cty == ctyBlindedReceipt {
		typ, okTyp := cborNumber(classic.header, 16)
		sdAlg, okAlg := cborNumber(classic.header, 170)
		if !okTyp || typ != 293 || !okAlg || sdAlg != -16 {
			return nil, refuse("pq-suite-mismatch", "protected-label")
		}
	}
	if !bytesEqual(classic.payload, pq.payload) {
		return nil, refuse("pq-suite-mismatch", "payload")
	}
	if pair, ok := mapText(pq.header, pairLabel); !ok || !pairMatches(pair, sha384(classicBytes)) {
		return nil, refuse("pq-suite-mismatch", "pair-digest")
	}
	m, err := decodeCborSimple(classic.payload)
	if err != nil || m.kind != kindMap {
		return nil, refuse("pq-suite-mismatch", "payload")
	}
	if cnf, ok := mapInt(m, 8); !ok || cnf.kind != kindMap {
		return nil, refuse("pq-suite-mismatch", "cnf")
	}
	if _, ok := cborText(m, 1); !ok {
		return nil, refuse("pq-suite-mismatch", "iss")
	}
	if _, ok := cborText(m, 2); !ok {
		return nil, refuse("pq-suite-mismatch", "iss")
	}
	var found *pinPair
	for _, p := range pairs {
		if bytesEqual(classic.kid, kidOf(p.edSPKI)) && bytesEqual(pq.kid, kidOf(p.mlSPKI)) {
			found = p
			break
		}
	}
	if found == nil {
		return nil, refuse("issuer-key-mismatch", "kid")
	}
	if len(pq.signature) != mlDSA87SigLen {
		return nil, refuse("pq-signature-bad", "pq-signature-length")
	}
	if len(classic.signature) != edSigLen {
		return nil, refuse("classic-signature-bad", "classic-signature-length")
	}
	if !ed25519.Verify(found.edRaw, sigStructure(classic.protected, classic.payload), classic.signature) {
		return nil, refuse("classic-signature-bad", "classic-verify")
	}
	if err := mldsa.Verify(found.mlKey, sigStructure(pq.protected, pq.payload), pq.signature, &mldsa.Options{}); err != nil {
		return nil, refuse("pq-signature-bad", "pq-verify")
	}
	return found, nil
}

// verifyHolderVector is verifyHybridHolderPresentation(e.presentation,
// p(c.policy), c.aud): the presented object and its receipt, the holder
// half's member, the issuer's two halves, the presentation under the
// issuer's keys and the caller's audience, then the holder's ML-DSA-87 key
// from claim -71101 of the payload the issuer's pair verified, never from
// cnf, and the holder's PQ half under it.
func verifyHolderVector(presentation jsVal, present bool, policy []*pinPair, aud jsVal, cty string) *refusal {
	if !present || presentation.kind != jsObj || presentation.obj.has("__proto__") {
		return refuse("pq-suite-mismatch", "presented-object")
	}
	inner, ok := presentation.obj.get("receipt")
	if !ok || inner.kind != jsObj || inner.obj.has("__proto__") {
		return refuse("pq-suite-mismatch", "presented-object")
	}
	holderHalf, hasHolder := inner.obj.get("holderPqCoseHex")
	if hasHolder && !(holderHalf.kind == jsStr && holderHalf.s == "") {
		if holderHalf.kind != jsStr {
			return refuse("pq-signature-bad", "pq-hex-type")
		}
		if len(holderHalf.s) > hybridHexMax {
			return refuse("pq-signature-bad", "pq-hex-too-long")
		}
	}
	nested, pqHex, ref := hybridWrapper(presentation, true)
	if ref != nil {
		return ref
	}
	if _, ref := verifyBlindedEnvelope(classicHexOf(nested), pqHex, cty, policy); ref != nil {
		return ref
	}
	kbt, err := decodeHexStrict(classicHexOf(nested))
	if err != nil {
		return refuse("pq-suite-mismatch", "classic-hex")
	}
	if classifyBlinded(kbt).kind != "presentation" {
		return refuse("pq-suite-mismatch", "missing-kbt")
	}
	if aud.kind != jsStr || aud.s == "" {
		return refuse("pq-suite-mismatch", "kbt-aud")
	}
	pins := make([][]byte, len(policy))
	for i, p := range policy {
		pins[i] = p.edSPKI
	}
	payload, code := verifyPresentation(kbt, aud.s, pins)
	if code != "" {
		return refuse("pq-suite-mismatch", code)
	}
	confirmation, ok := mapInt(payload, holderPqCnfLbl)
	if !ok {
		return refuse("pq-signature-missing", "legacy-object")
	}
	holderSPKI, holderKey := holderPqKey(confirmation)
	if holderKey == nil {
		return refuse("pq-suite-mismatch", "holder-key")
	}
	return verifyHolderHalf(kbt, holderHalf, hasHolder, holderSPKI, holderKey)
}

// holderPqKey is holderPqKeyFromConfirmation: a map whose only member, 1, is
// an AKP COSE_Key with exactly kty 7, alg -50 and a 2592-octet pub.
func holderPqKey(v cborVal) ([]byte, *mldsa.PublicKey) {
	if v.kind != kindMap || len(v.pairs) != 1 {
		return nil, nil
	}
	key, ok := mapInt(v, 1)
	if !ok || key.kind != kindMap || len(key.pairs) != 3 {
		return nil, nil
	}
	kty, okKty := cborNumber(key, 1)
	alg, okAlg := cborNumber(key, 3)
	pub, okPub := mapInt(key, -1)
	if !okKty || kty != 7 || !okAlg || alg != algMLDSA87 || !okPub || pub.kind != kindBstr || len(pub.bstr) != 2592 {
		return nil, nil
	}
	parsed, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub.bstr)
	if err != nil {
		return nil, nil
	}
	return append(append([]byte(nil), mlDsa87SpkiPrefix...), pub.bstr...), parsed
}

// verifyHolderHalf is verifyHolderPqHalf(kbt, holderPqCoseHex, holderKey):
// the half laid out as signPqCoseSign1(kbt, holderPq, CTY_KBT) lays it out,
// with the KBT label rule on the classic half, and its kid the holder key's.
func verifyHolderHalf(kbt []byte, half jsVal, has bool, holderSPKI []byte, holderKey *mldsa.PublicKey) *refusal {
	if !has || (half.kind == jsStr && half.s == "") {
		return refuse("pq-signature-missing", "pq-absent")
	}
	if half.kind != jsStr {
		return refuse("pq-signature-bad", "pq-hex-type")
	}
	if len(half.s) > hybridHexMax {
		return refuse("pq-signature-bad", "pq-hex-too-long")
	}
	classic, err := openRecordCose(kbt)
	if err != nil {
		return refuse("pq-suite-mismatch", "kbt "+err.Error())
	}
	pqBytes, err := decodeHexStrict(half.s)
	if err != nil {
		return refuse("pq-signature-bad", "pq "+err.Error())
	}
	pq, err := openRecordCose(pqBytes)
	if err != nil {
		return refuse("pq-signature-bad", "pq "+err.Error())
	}
	if detail := kbtLabels(classic.header); detail != "" {
		return refuse("pq-suite-mismatch", detail)
	}
	if err := exactLabels(pq.header, true); err != nil {
		return refuse("pq-suite-mismatch", "pq header: "+err.Error())
	}
	if classic.alg != algEd25519 {
		return refuse("pq-suite-mismatch", "classic-alg")
	}
	if pq.alg != algMLDSA87 {
		return refuse("pq-suite-mismatch", "pq-alg")
	}
	if classic.cty != ctyKBT || pq.cty != ctyKBT {
		return refuse("pq-suite-mismatch", "content-type")
	}
	if !bytesEqual(classic.payload, pq.payload) {
		return refuse("pq-suite-mismatch", "payload")
	}
	if pair, ok := mapText(pq.header, pairLabel); !ok || !pairMatches(pair, sha384(kbt)) {
		return refuse("pq-suite-mismatch", "pair-digest")
	}
	if !bytesEqual(pq.kid, kidOf(holderSPKI)) {
		return refuse("issuer-key-mismatch", "kid")
	}
	if len(pq.signature) != mlDSA87SigLen {
		return refuse("pq-signature-bad", "pq-signature-length")
	}
	if err := mldsa.Verify(holderKey, sigStructure(pq.protected, pq.payload), pq.signature, &mldsa.Options{}); err != nil {
		return refuse("pq-signature-bad", "pq-verify")
	}
	return nil
}

// kbtLabels is the label rule of a Key Binding Token as the classic half:
// the labels every classic half may carry, plus typ 294 and kcwt. Only the
// holder PQ half's path applies it.
func kbtLabels(header cborVal) string {
	for _, p := range header.pairs {
		if p.key.kind == kindText && p.key.text == pairLabel {
			return "classic-pair-label"
		}
		if p.key.kind == kindUint {
			switch p.key.uint {
			case 1, 2, 3, 4, 13:
				continue
			case 16:
				if p.val.kind == kindUint && p.val.uint == 294 {
					continue
				}
			}
		}
		return "protected-label"
	}
	return ""
}

var holderRedactableLabels = map[int64]string{-70001: "payer", -70002: "payee", -70003: "amount", -70004: "currency", -70008: "x402PaymentRef"}

// verifyPresentation is verifyBlindedPresentation of blinded.ts: the KBT,
// the issued SD-CWT under the first pin that verifies it, its identity and
// audience, the KBT's claims, the KBT under the cnf key, the disclosures
// against the redacted digests, and the claim grammar. It returns the issued
// payload the pin verified, or the refusal code.
func verifyPresentation(presentation []byte, aud string, pins [][]byte) (cborVal, string) {
	top, err := decodeCbor(presentation)
	if err != nil || top.kind != kindArr || len(top.arr) != 4 || top.arr[0].kind != kindBstr || top.arr[2].kind != kindBstr {
		return cborVal{}, "missing-kbt"
	}
	outerHeader, err := decodeCbor(top.arr[0].bstr)
	if err != nil || outerHeader.kind != kindMap {
		return cborVal{}, "missing-kbt"
	}
	kcwt, ok := mapInt(outerHeader, 13)
	if !ok || kcwt.kind != kindArr || len(kcwt.arr) != 4 || kcwt.arr[0].kind != kindBstr || kcwt.arr[2].kind != kindBstr ||
		kcwt.arr[3].kind != kindBstr || kcwt.arr[1].kind != kindMap {
		return cborVal{}, "missing-kbt"
	}
	issued := encodeSign1(kcwt.arr[0].bstr, kcwt.arr[2].bstr, kcwt.arr[3].bstr)
	var pin []byte
	for _, p := range pins {
		if classicVerifies(issued, pemPublic(p), ctyBlindedReceipt) {
			pin = p
			break
		}
	}
	if pin == nil {
		return cborVal{}, "issuer-signature"
	}
	payload, err := decodeCborSimple(kcwt.arr[2].bstr)
	if err != nil || payload.kind != kindMap {
		return cborVal{}, "issuer-signature"
	}
	inner, err := decodeCbor(kcwt.arr[0].bstr)
	if err != nil || inner.kind != kindMap {
		return cborVal{}, "issuer-signature"
	}
	typ, okTyp := cborNumber(inner, 16)
	sdAlg, okAlg := cborNumber(inner, 170)
	cty, okCty := cborText(inner, 3)
	if !okTyp || typ != 293 || !okAlg || sdAlg != -16 || !okCty || cty != ctyBlindedReceipt {
		return cborVal{}, "issuer-signature"
	}
	sub, okSub := cborText(payload, 2)
	if !okSub {
		return cborVal{}, "issuer-signature"
	}
	if iss, ok := cborText(payload, 1); !ok || iss != "cedulon:issuer:"+hex.EncodeToString(sha256Sum(pin)) {
		return cborVal{}, "issuer-signature"
	}
	if !audienceAdmits(payload, aud) {
		return cborVal{}, "kbt-aud"
	}
	kbtClaims, err := decodeCbor(top.arr[2].bstr)
	if err != nil || kbtClaims.kind != kindMap {
		return cborVal{}, "kbt-claims"
	}
	_, hasIss := mapInt(kbtClaims, 1)
	_, hasSub := mapInt(kbtClaims, 2)
	if hasIss || hasSub {
		return cborVal{}, "kbt-claims"
	}
	if got, ok := cborText(kbtClaims, 3); !ok || got != aud {
		return cborVal{}, "kbt-aud"
	}
	iat, hasIat := mapInt(kbtClaims, 6)
	cti, hasCti := mapInt(kbtClaims, 7)
	if hasIat == hasCti || (hasIat && iat.kind != kindUint) || (hasIat && iat.uint > maxSafe) || (hasCti && cti.kind != kindBstr) {
		return cborVal{}, "kbt-time"
	}
	holderDER := boundHolderKey(payload, sub)
	if holderDER == nil || !classicVerifies(presentation, pemPublic(holderDER), ctyKBT) {
		return cborVal{}, "kbt-cnf"
	}
	digests, ok := mapSimple(payload, redactedKeysLbl)
	if !ok || digests.kind != kindArr {
		return cborVal{}, "issuer-signature"
	}
	for _, d := range digests.arr {
		if d.kind != kindBstr || len(d.bstr) != 32 {
			return cborVal{}, "issuer-signature"
		}
	}
	listed := func(hash []byte) bool {
		for _, d := range digests.arr {
			if bytesEqual(d.bstr, hash) {
				return true
			}
		}
		return false
	}
	revealed := map[int64]cborVal{}
	if sd, ok := mapInt(kcwt.arr[1], 17); ok {
		if sd.kind != kindArr || len(sd.arr) == 0 {
			return cborVal{}, "sd-claims-empty"
		}
		seenDigest := map[string]bool{}
		for _, item := range sd.arr {
			if item.kind != kindBstr {
				return cborVal{}, "disclosure-digest-mismatch"
			}
			hash := sha256Sum(encodeBstr(item.bstr))
			if seenDigest[string(hash)] {
				return cborVal{}, "duplicate-disclosure"
			}
			seenDigest[string(hash)] = true
			decoded, err := decodeCbor(item.bstr)
			if err != nil || decoded.kind != kindArr || len(decoded.arr) == 0 {
				return cborVal{}, "disclosure-digest-mismatch"
			}
			if salt := decoded.arr[0]; salt.kind != kindBstr || len(salt.bstr) != 16 {
				return cborVal{}, "disclosure-digest-mismatch"
			}
			if len(decoded.arr) == 1 {
				if !listed(hash) {
					return cborVal{}, "disclosure-digest-mismatch"
				}
				continue
			}
			label := decoded.arr[2]
			if len(decoded.arr) != 3 || (label.kind != kindUint && label.kind != kindNint) {
				return cborVal{}, "disclosure-digest-mismatch"
			}
			key := label.asInt()
			if _, redactable := holderRedactableLabels[key]; !redactable {
				return cborVal{}, "disclosure-structural"
			}
			if _, clear := mapInt(payload, key); clear {
				return cborVal{}, "disclosure-structural"
			}
			if _, seen := revealed[key]; seen {
				return cborVal{}, "duplicate-disclosure"
			}
			if !listed(hash) {
				return cborVal{}, "disclosure-digest-mismatch"
			}
			revealed[key] = decoded.arr[1]
		}
	}
	return payload, presentationClaimsCode(payload, revealed)
}

// presentationClaimsCode is the claim grammar of verifyBlindedPresentation:
// the clear claims' types, each disclosed or clear business claim, then the
// value rules; "" when they hold.
func presentationClaimsCode(payload cborVal, revealed map[int64]cborVal) string {
	textOrNull := func(label int64) (cborVal, bool) {
		v, ok := mapInt(payload, label)
		return v, ok && (v.kind == kindText || v.kind == kindNull)
	}
	policy, okPolicy := textOrNull(-70005)
	manifest, okManifest := textOrNull(-70006)
	nonce, okNonce := textOrNull(-70010)
	prev, okPrev := textOrNull(-70011)
	outcome, okOutcome := textOrNull(-70012)
	noManifest, okNoManifest := mapInt(payload, -70007)
	timestamp, okTimestamp := mapInt(payload, -70009)
	if !okPolicy || policy.kind != kindText || !okManifest || !okNonce || nonce.kind != kindText || !okPrev ||
		!okOutcome || outcome.kind != kindText || (outcome.text != "settled" && outcome.text != "aborted") ||
		!okNoManifest || noManifest.kind != kindBool || !okTimestamp || (timestamp.kind != kindUint && timestamp.kind != kindNint) {
		return "issuer-signature"
	}
	var amount, x402 *cborVal
	for _, label := range []int64{-70001, -70002, -70003, -70004, -70008} {
		value, disclosed := revealed[label]
		if !disclosed {
			var clear bool
			value, clear = mapInt(payload, label)
			if !clear {
				continue
			}
		}
		v := value
		if label == -70008 {
			if v.kind != kindNull && v.kind != kindText {
				return "disclosure-digest-mismatch"
			}
			x402 = &v
			continue
		}
		if v.kind != kindText {
			return "disclosure-digest-mismatch"
		}
		if label == -70003 {
			amount = &v
		}
	}
	if timestamp.kind != kindUint || timestamp.uint > maxSafe {
		return "issuer-signature"
	}
	if len(nonce.text) < 16 {
		return "issuer-signature"
	}
	if noManifest.tf != (manifest.kind == kindNull) {
		return "issuer-signature"
	}
	if !hashText.MatchString(policy.text) || (manifest.kind == kindText && !hashText.MatchString(manifest.text)) ||
		(prev.kind == kindText && !hashText.MatchString(prev.text)) {
		return "issuer-signature"
	}
	if amount != nil && !amountText.MatchString(amount.text) {
		return "issuer-signature"
	}
	if outcome.text == "settled" && x402 != nil && x402.kind == kindNull {
		return "issuer-signature"
	}
	return ""
}

// audienceAdmits is audienceAdmits of blinded.ts on the issued aud claim:
// absent, the one audience, or a list of text audiences that holds it.
func audienceAdmits(payload cborVal, aud string) bool {
	v, ok := mapInt(payload, 3)
	if !ok {
		return true
	}
	if v.kind == kindText {
		return v.text == aud
	}
	if v.kind != kindArr {
		return false
	}
	found := false
	for _, item := range v.arr {
		if item.kind != kindText {
			return false
		}
		found = found || item.text == aud
	}
	return found
}

// boundHolderKey is boundHolder: cnf member 1 an Ed25519 OKP COSE_Key and
// sub that key's identity. It returns the key's SPKI DER.
func boundHolderKey(payload cborVal, sub string) []byte {
	cnf, ok := mapInt(payload, 8)
	if !ok || cnf.kind != kindMap {
		return nil
	}
	key, ok := mapInt(cnf, 1)
	if !ok || key.kind != kindMap {
		return nil
	}
	kty, okKty := cborNumber(key, 1)
	crv, okCrv := cborNumber(key, -1)
	raw, okRaw := mapInt(key, -2)
	if !okKty || kty != 1 || !okCrv || crv != 6 || !okRaw || raw.kind != kindBstr || len(raw.bstr) != 32 {
		return nil
	}
	der := append(append([]byte(nil), edSPKIPrefix...), raw.bstr...)
	if sub != "cedulon:holder:"+hex.EncodeToString(sha256Sum(der)) {
		return nil
	}
	return der
}

func mapSimple(v cborVal, n uint64) (cborVal, bool) {
	for _, p := range v.pairs {
		if p.key.kind == kindSimple && p.key.uint == n {
			return p.val, true
		}
	}
	return cborVal{}, false
}

// verifySiblingRecord runs the verifier of one record of parts A2, A3 and A6
// on its evidence, with the content type contentTypeOf selects for the record.
func verifySiblingRecord(record string, evidence, caller *jsonObject, policy []*pinPair, cty string) *refusal {
	switch record {
	case "rail-extract":
		extract, ok := evidence.get("extract")
		return verifyExtractVector(extract, ok, policy, cty, railShape)
	case "effect-extract":
		extract, ok := evidence.get("extract")
		return verifyExtractVector(extract, ok, policy, cty, effectShape)
	case "inclusion":
		receipt, ok := evidence.get("receipt")
		return verifyInclusionVector(receipt, ok, policy, cty)
	case "countersign":
		receipt, ok := evidence.get("receipt")
		return verifyCountersignVector(receipt, ok, policy, cty)
	default:
		presentation, ok := evidence.get("presentation")
		aud, _ := caller.get("aud")
		return verifyHolderVector(presentation, ok, policy, aud, cty)
	}
}
