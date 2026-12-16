package runner

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode"
	"unicode/utf8"
)

// The optional SLH-DSA signature of a hybrid checkpoint (record
// checkpoint-slh), checked the way verifyHybridCheckpoint
// (packages/checkpoint/src/checkpoint.ts) and verifyCheckpointSlh
// (packages/cose/src/slh-cose.ts) check it, with the same refusal codes. The
// Go standard library has no SLH-DSA, so the last step, the SLH-DSA
// verification itself (S9), is the SlhVerifier that Main is given. Without
// one, a file that passes every other step is reported as unchecked, never
// as accepted or refused.

const (
	slhSha2  = "slh-dsa-sha2-256s"
	slhShake = "slh-dsa-shake-256s"
	// The private-use COSE algorithm values of the two parameter sets.
	algSlhSha2  = -65537
	algSlhShake = -65538
	// slhPairLabel is the protected text label that binds the signature to
	// the classic COSE_Sign1.
	slhPairLabel = "cedulon-slh-pair"
	slhSigLen    = 29792
	slhPublicLen = 64
	slhSPKILen   = 82
	// slhPinMax is HYBRID_PAIR_MAX of pq-policy.ts, the bound on the pins of
	// checkpointSlh.
	slhPinMax = 32
	// coseKtyAKP is the COSE_Key type of an SLH-DSA key, with its pub at -1.
	coseKtyAKP = 7
)

// slhSpkiPrefixes are the two fixed 18-octet prefixes of an SLH-DSA SPKI,
// before its 64-octet public key, by parameter set (pq-spki.ts). An SLH-DSA
// SPKI is read by its prefix and its length: crypto/x509 does not parse it.
var slhSpkiPrefixes = map[string][]byte{
	slhSha2:  mustHex("3050300b0609608648016503040318034100"),
	slhShake: mustHex("3050300b060960864801650304031e034100"),
}

// v2SlhPins are the SLH-DSA pin files of the v2 pins directory and the
// parameter set each holds (V2_SLH_KEYS of tests/pq-v2-vectors.ts).
var v2SlhPins = map[string]string{
	"issuer-slh-sha2":  slhSha2,
	"issuer-slh-shake": slhShake,
	"other-slh-sha2":   slhSha2,
}

// SlhVerifier is step S9 of verifyCheckpointSlh: pure SLH-DSA (not
// HashSLH-DSA) with the empty context string, under the 64-octet public key
// of the parameter set kind ("slh-dsa-sha2-256s" or "slh-dsa-shake-256s"),
// of signature over message, the ToBeSigned octets (the Sig_structure of the
// object's COSE_Sign1). It reports whether the signature verifies.
type SlhVerifier func(kind string, public, message, signature []byte) bool

// slhVerify is the SlhVerifier Main was given; nil leaves S9 unchecked.
var slhVerify SlhVerifier

// errSlhUnchecked is the outcome of a checkpoint-slh file that passed every
// step but the SLH-DSA verification, with no SlhVerifier: no verdict, exit
// status 3.
var errSlhUnchecked = errors.New("checkpoint-slh: structure checked, SLH-DSA signature not checked: the Go standard library has no SLH-DSA")

// slhKindOfAlg is slhDsaKindOfAlg of pq-spki.ts.
func slhKindOfAlg(alg int64) (string, bool) {
	switch alg {
	case algSlhSha2:
		return slhSha2, true
	case algSlhShake:
		return slhShake, true
	default:
		return "", false
	}
}

func slhAlgOfKind(kind string) int64 {
	if kind == slhShake {
		return algSlhShake
	}
	return algSlhSha2
}

// slhKey is one pinned SLH-DSA key: its pin name, parameter set, SPKI DER,
// and kid, the leading 8 octets of SHA-256 of that DER.
type slhKey struct {
	name string
	kind string
	spki []byte
	kid  []byte
}

// slhRole is the checkpointSlh role of a policy: whether the signature is
// required, and the pinned keys in the listed order.
type slhRole struct {
	required bool
	keys     []*slhKey
}

// key is the role's key(kid) of pq-policy.ts: the pinned key whose kid is
// kid, or nil.
func (r *slhRole) key(kid []byte) *slhKey {
	for _, k := range r.keys {
		if bytesEqual(k.kid, kid) {
			return k
		}
	}
	return nil
}

// slhPolicy is p(x) of a checkpoint-slh file: `{ issuerId, pins, slhPins?,
// slhRequired? }`. The pairs are read as policy reads them. slhPins names
// SLH-DSA pin files, the pins of checkpointSlh, and slhRequired is its
// required. Without slhPins the role is nil: the configuration has no
// checkpointSlh. A reference the harness or createHybridPolicy refuses is not
// a verdict.
func (r *pinReader) slhPolicy(caller *jsonObject, member string) ([]*pinPair, *slhRole, error) {
	at := "input.caller." + member
	v, _ := caller.get(member)
	ref, err := exactMembers(v, at, []string{"issuerId", "pins", "slhPins", "slhRequired"}, []string{"slhPins", "slhRequired"})
	if err != nil {
		return nil, nil, err
	}
	pairs, err := r.pairsOf(ref, at)
	if err != nil {
		return nil, nil, err
	}
	required, hasRequired := ref.get("slhRequired")
	names, hasPins := ref.get("slhPins")
	if hasRequired && !hasPins {
		return nil, nil, unusable("%s.slhRequired: slhRequired without slhPins", at)
	}
	if !hasPins {
		return pairs, nil, nil
	}
	if names.kind != jsArr || len(names.arr) < 1 {
		return nil, nil, unusable("%s.slhPins: a list of one or more SLH-DSA pin names", at)
	}
	role := &slhRole{required: hasRequired}
	for i, item := range names.arr {
		if item.kind != jsStr {
			return nil, nil, unusable("%s.slhPins[%d]: not a v2 SLH-DSA pin", at, i)
		}
		key, err := r.slhKey(item.s, fmt.Sprintf("%s.slhPins[%d]", at, i))
		if err != nil {
			return nil, nil, err
		}
		role.keys = append(role.keys, key)
	}
	if hasRequired && (required.kind != jsBool || !required.b) {
		return nil, nil, unusable("%s: createHybridPolicy refuses it: hybrid-policy-invalid / slh-required", at)
	}
	if len(role.keys) > slhPinMax {
		return nil, nil, unusable("%s: createHybridPolicy refuses it: hybrid-pin-invalid / slh-pin-count", at)
	}
	return pairs, role, nil
}

// slhKey reads pins/<name>.json of an SLH-DSA key: exactly the strings
// slhDsaSpkiPem and akpCoseKeyHex. The SPKI is the canonical one of the
// name's parameter set, read by its fixed prefix, and the AKP COSE_Key's
// pub equals the SPKI's last 64 octets.
func (r *pinReader) slhKey(name, at string) (*slhKey, error) {
	kind, ok := v2SlhPins[name]
	if !ok {
		return nil, unusable("%s: %q is not a v2 SLH-DSA pin", at, name)
	}
	if k, ok := r.slh[name]; ok {
		return k, nil
	}
	file := "pins/" + name + ".json"
	raw, err := os.ReadFile(filepath.Join(r.dir, name+".json"))
	if err != nil {
		return nil, unusable("%s: %s", file, err.Error())
	}
	v, err := parsePresented(raw)
	if err != nil {
		return nil, unusable("%s: %s", file, err.Error())
	}
	obj, err := exactMembers(v, file, []string{"akpCoseKeyHex", "slhDsaSpkiPem"}, nil)
	if err != nil {
		return nil, err
	}
	pem, _ := obj.get("slhDsaSpkiPem")
	akp, _ := obj.get("akpCoseKeyHex")
	if pem.kind != jsStr || akp.kind != jsStr {
		return nil, unusable("%s: both members must be strings", file)
	}
	der, err := spkiFromPEM(pem.s, kind)
	if err != nil {
		return nil, unusable("%s: slhDsaSpkiPem: not the SPKI of an %s key (%s)", file, kind, err.Error())
	}
	pub, ok := akpPublic(akp.s, slhAlgOfKind(kind))
	if !ok {
		return nil, unusable("%s: akpCoseKeyHex: not an AKP COSE_Key with alg %d and a 64-octet pub", file, slhAlgOfKind(kind))
	}
	if !bytesEqual(pub, der[len(der)-slhPublicLen:]) {
		return nil, unusable("%s: akpCoseKeyHex: the AKP pub is not the SPKI's last 64 octets", file)
	}
	k := &slhKey{name: name, kind: kind, spki: der, kid: kidOf(der)}
	if r.slh == nil {
		r.slh = map[string]*slhKey{}
	}
	r.slh[name] = k
	return k, nil
}

// akpPublic is the pub of an AKP COSE_Key in lowercase hex: a map of exactly
// kty 7, alg, and a 64-octet pub at label -1.
func akpPublic(text string, alg int64) ([]byte, bool) {
	b, err := decodeHexStrict(text)
	if err != nil {
		return nil, false
	}
	key, err := decodeCbor(b)
	if err != nil || key.kind != kindMap || len(key.pairs) != 3 {
		return nil, false
	}
	kty, okKty := mapInt(key, 1)
	a, okAlg := mapInt(key, 3)
	pub, okPub := mapInt(key, -1)
	if !okKty || kty.kind != kindUint || kty.uint != coseKtyAKP {
		return nil, false
	}
	if !okAlg || a.kind != kindNint || a.asInt() != alg {
		return nil, false
	}
	if !okPub || pub.kind != kindBstr || len(pub.bstr) != slhPublicLen {
		return nil, false
	}
	return pub.bstr, true
}

// verifyCheckpointSlhVector is verifyHybridCheckpoint(e.checkpoint,
// p(c.policy), e.slh) up to the SLH-DSA verification: the nine hybrid steps
// under the checkpoint pairs with the checkpoint's claims check, then, under
// a policy with checkpointSlh, the absent and required outcomes and the
// object's steps S1 to S8 against the classic octets the hybrid steps
// verified. Under a policy without checkpointSlh the object is not read. It
// returns the refusal, or nil and unchecked true when only S9 is left and no
// SlhVerifier checks it; nil and false is acceptance.
func verifyCheckpointSlhVector(checkpoint jsVal, present bool, slh jsVal, slhPresent bool, policy []*pinPair, role *slhRole, cty string) (*refusal, bool) {
	nested, pqHex, ref := roleWrapper(checkpoint, present, "checkpoint")
	if ref != nil {
		return ref, false
	}
	claims := func(payload []byte) *refusal {
		if err := checkPresented("checkpoint", nested, payload); err != nil {
			return refuse("pq-suite-mismatch", err.Error())
		}
		return nil
	}
	_, classic, ref := verifyRecordEnvelopeClassic(classicHexOf(nested), pqHex, cty, policy, claims)
	if ref != nil {
		return ref, false
	}
	if role == nil {
		return nil, false
	}
	if !slhPresent {
		if role.required {
			return refuse("pq-signature-missing", "slh-absent"), false
		}
		return nil, false
	}
	return checkSlhObject(classic, slh, role, cty)
}

// checkSlhObject runs the steps S1 to S9 of verifyCheckpointSlh on a present
// object, in order, and returns at the first failure. classic are the
// classic COSE_Sign1 octets the hybrid steps verified. Without an
// SlhVerifier it stops after S8 and reports S9 as unchecked.
func checkSlhObject(classic []byte, v jsVal, role *slhRole, cty string) (*refusal, bool) {
	// S1: exactly the members slh and slhCoseHex, slh the number 1.
	if v.kind != jsObj || !onlyMembers(v.obj, "slh", "slhCoseHex") || !v.obj.has("slh") {
		return refuse("pq-suite-mismatch", "slh-members"), false
	}
	if version, _ := v.obj.get("slh"); version.kind != jsNum || version.n != 1 {
		return refuse("pq-suite-mismatch", "slh-version"), false
	}
	text, ok := v.obj.get("slhCoseHex")
	if !ok || (text.kind == jsStr && text.s == "") {
		return refuse("pq-signature-missing", "slh-absent"), false
	}
	if text.kind != jsStr {
		return refuse("pq-signature-bad", "slh-hex-type"), false
	}
	// S2 and S3: the length before any scan, then the characters.
	octets, problem := slhHex(text.s)
	if problem != "" {
		return refuse("pq-signature-bad", "slh-"+problem), false
	}
	// S4: an untagged COSE_Sign1 with an empty unprotected map. Only the
	// object's size bounds the signature here; S8 decides its length.
	opened, err := openRecordCoseBound(octets, maxBytes)
	if err != nil {
		return refuse("pq-signature-bad", "slh-"+err.Error()), false
	}
	// S5: the profile, then the binding to the classic octets.
	classicHalf, err := openRecordCose(classic)
	if err != nil {
		return refuse("pq-suite-mismatch", err.Error()), false
	}
	if problem := slhProfileProblem(opened, classicHalf.payload, classic, cty); problem != "" {
		return refuse("pq-suite-mismatch", problem), false
	}
	// S6: the key comes from the policy, named by the protected kid.
	key := role.key(opened.kid)
	if key == nil {
		return refuse("issuer-key-mismatch", "slh-kid"), false
	}
	// S7: the pinned key's parameter set is the one alg names.
	if kind, _ := slhKindOfAlg(opened.alg); kind != key.kind {
		return refuse("pq-suite-mismatch", "slh-key-alg"), false
	}
	// S8: the signature length.
	if len(opened.signature) != slhSigLen {
		return refuse("pq-signature-bad", "slh-signature-length"), false
	}
	// S9: the SLH-DSA verification, which needs an implementation the
	// standard library does not have, over the object's ToBeSigned octets
	// under the pinned key's public key, the SPKI's last 64 octets.
	if slhVerify == nil {
		return nil, true
	}
	if !slhVerify(key.kind, key.spki[len(key.spki)-slhPublicLen:], sigStructure(opened.protected, opened.payload), opened.signature) {
		return refuse("pq-signature-bad", "slh-verify"), false
	}
	return nil, false
}

// slhProfileProblem is slhProfileProblem of slh-cose.ts: the protected
// labels (alg, crit, content type, kid, and cedulon-slh-pair only), the pair
// label present, alg -65537 or -65538, the checkpoint content type, the
// classic payload, the binding's shape [1, [-19, alg], digest], and the
// digest: SHA-384 of the classic octets. crit was checked when the object
// was opened.
func slhProfileProblem(h recordHalf, classicPayload, classic []byte, cty string) string {
	sawPair := false
	for _, p := range h.header.pairs {
		if p.key.kind == kindUint || p.key.kind == kindNint {
			if n := p.key.asInt(); n >= 1 && n <= 4 {
				continue
			}
		}
		if p.key.kind == kindText && p.key.text == slhPairLabel {
			sawPair = true
			continue
		}
		return "slh-protected-label"
	}
	if !sawPair {
		return "slh-pair-missing"
	}
	if _, ok := slhKindOfAlg(h.alg); !ok {
		return "slh-alg"
	}
	if h.cty != cty {
		return "slh-content-type"
	}
	if !bytesEqual(h.payload, classicPayload) {
		return "slh-payload"
	}
	digest := sha384(classic)
	value, _ := mapText(h.header, slhPairLabel)
	if value.kind != kindArr || len(value.arr) != 3 || value.arr[0].kind != kindUint || value.arr[0].uint != 1 {
		return "slh-pair-value"
	}
	algs := value.arr[1]
	if algs.kind != kindArr || len(algs.arr) != 2 || !isInt(algs.arr[0], algEd25519) || !isInt(algs.arr[1], h.alg) {
		return "slh-pair-value"
	}
	got := value.arr[2]
	if got.kind != kindBstr || len(got.bstr) != len(digest) {
		return "slh-pair-value"
	}
	if !bytesEqual(got.bstr, digest) {
		return "slh-pair-digest"
	}
	return ""
}

// isInt is true when v is the CBOR integer n.
func isInt(v cborVal, n int64) bool {
	return (v.kind == kindUint || v.kind == kindNint) && v.asInt() == n
}

// slhHex is readHex of pq-cose.ts on slhCoseHex: the length in UTF-16 code
// units, as JavaScript counts it, against hybridHexMax before any scan of
// the characters (S2), then an even length, lowercase, and hex digits only
// (S3). It returns the octets, or the problem without the slh- prefix.
func slhHex(s string) ([]byte, string) {
	n := jsLength(s)
	if n > hybridHexMax {
		return nil, "hex-too-long"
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

// jsLength is the length of a JSON string as JavaScript counts it, in UTF-16
// code units, from the lead octet of each character; no character is
// checked. A lone surrogate the JSON reader kept as three WTF-8 octets is
// one unit.
func jsLength(s string) int {
	n := 0
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c < 0x80:
			i, n = i+1, n+1
		case c < 0xe0:
			i, n = i+2, n+1
		case c < 0xf0:
			i, n = i+3, n+1
		default:
			i, n = i+4, n+2
		}
	}
	return n
}

// jsLowercase is `s === s.toLowerCase()` for the strings that reach it: no
// character has a lowercase form other than itself. Octets that are not
// UTF-8 (a lone surrogate) have none.
func jsLowercase(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if unicode.ToLower(r) != r {
			return false
		}
	}
	return true
}
