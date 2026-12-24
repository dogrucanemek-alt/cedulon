package runner

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// verify -record <record>: one v2 vector file, checked the way the
// TypeScript reference function its `verify` member names checks it, with the
// same refusal codes. The file holds `record`, `verify`, `input` (`evidence`
// and `caller`) and `expected`; `expected` is not read. Pins come from the
// -pins directory, by the signer names in `caller`.
//
// stdout: {"verdict":"accepted"} (exit 0) or {"code":...,"verdict":"refused"}
// (exit 1), with the Go detail on stderr. A file that is not a usable vector
// for the record, or a pin file that cannot be read, is not a verdict: it
// exits 2 with nothing on stdout. A checkpoint-slh file that passes every
// step the standard library can check, all but the SLH-DSA verification, is
// not a verdict either: it exits 3 with nothing on stdout.

// recordRow is one v2 record this tool verifies: the reference function and
// the members its file may carry.
type recordRow struct {
	verify   string
	evidence []string
	// caller members by kind: "policy", "roots", "value", "dispute-roots"
	// (an object of three root lists), "hybrid-roots" (an object of policy
	// references: issuer, and payee and arbiter when the file names them), or
	// "slh-policy" (a policy reference that may add slhPins and slhRequired).
	caller map[string]string
	// optional are the caller members a file may leave out.
	optional []string
	// role is the pair role the reference reads; "" is the receipt role.
	role string
	// v3 selects the v3 signer list and v3 stdout format (including detail
	// where hasDetail is true). Existing v2 kinds leave both false so their
	// stdout and stderr do not change by an octet.
	v3        bool
	hasDetail bool
}

var recordRows = map[string]recordRow{
	"erasure-record": {
		verify:   "verifyErasureRecord",
		evidence: []string{"record"},
		caller:   map[string]string{"issuerRoots": "roots", "policy": "policy"},
	},
	"disclosure-record": {
		verify:   "verifyDisclosureRecord",
		evidence: []string{"record", "opening"},
		caller:   map[string]string{"policy": "policy", "roots": "dispute-roots", "heldReceiptHashes": "value"},
	},
	"dispute-opening": {
		verify:   "verifyHybridDisputeOpening",
		evidence: []string{"opening"},
		caller:   map[string]string{"roots": "hybrid-roots", "heldReceiptHashes": "value"},
	},
	"recipient-retention": {
		verify:   "verifyHybridRecipientRetention",
		evidence: []string{"statement", "disclosure"},
		caller:   map[string]string{"recipientPolicy": "policy"},
	},
	"manifest": {
		verify:   "verifyHybridManifest",
		evidence: []string{"manifest"},
		caller:   map[string]string{"policy": "policy"},
	},
	"decision-record": {
		verify:   "verifyHybridDecisionRecord",
		evidence: []string{"record"},
		caller:   map[string]string{"policy": "policy"},
	},
	"rail-extract": {
		verify:   "verifyHybridRailExtract",
		evidence: []string{"extract"},
		caller:   map[string]string{"policy": "policy"},
	},
	"effect-extract": {
		verify:   "verifyHybridEffectExtract",
		evidence: []string{"extract"},
		caller:   map[string]string{"policy": "policy"},
	},
	"inclusion": {
		verify:   "verifyHybridInclusionEnvelope",
		evidence: []string{"receipt"},
		caller:   map[string]string{"policy": "policy"},
	},
	"countersign": {
		verify:   "verifyHybridCounterSignature",
		evidence: []string{"receipt"},
		caller:   map[string]string{"policy": "policy"},
	},
	"blinded-holder": {
		verify:   "verifyHybridHolderPresentation",
		evidence: []string{"presentation"},
		caller:   map[string]string{"policy": "policy", "aud": "value"},
	},
	"checkpoint-slh": {
		verify:   "verifyHybridCheckpoint",
		evidence: []string{"checkpoint", "slh"},
		caller:   map[string]string{"policy": "slh-policy"},
		role:     "checkpoint",
	},
	"decision-record-classic": {
		verify:   "verifyDecisionRecord",
		evidence: []string{"record"},
		caller:   map[string]string{"issuer": "signer", "sha512": "value"},
		v3:       true,
	},
	"decision-record-sha512": {
		verify:    "verifyHybridDecisionRecordSha512",
		evidence:  []string{"record"},
		caller:    map[string]string{"policy": "policy"},
		v3:        true,
		hasDetail: true,
	},
	"checkpoint-sha512": {
		verify:    "verifyHybridCheckpointSha512",
		evidence:  []string{"checkpoint"},
		caller:    map[string]string{"policy": "policy"},
		role:      "checkpoint",
		v3:        true,
		hasDetail: true,
	},
}

// hybridRootNames are the members of a dispute opening's hybrid roots, in
// the order the reference tries them; issuer is required.
var hybridRootNames = []string{"issuer", "payee", "arbiter"}

// refusal is a verdict's refusal: the reference code and the Go detail.
type refusal struct {
	code   string
	detail string
}

func refuse(code, detail string) *refusal { return &refusal{code: code, detail: detail} }

// pinPair is one signer's pinned pair, from pins/<signer>.json.
type pinPair struct {
	name   string
	edSPKI []byte
	edRaw  ed25519.PublicKey
	mlSPKI []byte
	mlKey  *mldsa.PublicKey
}

// usageError is a run that gives no verdict.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func unusable(format string, args ...any) error { return usageError{msg: fmt.Sprintf(format, args...)} }

// verifyRecordCmd runs `verify -record <record>` for a v2 record. The flags
// were parsed by verifyCmd.
func verifyRecordCmd(record, filePath, pinsDir, role string, roleGiven, vector bool) int {
	row, ok := recordRows[record]
	if !ok {
		fmt.Fprintf(os.Stderr, "pq-interop: verify: unknown -record %q (receipt, erasure-record, disclosure-record, dispute-opening, recipient-retention, rail-extract, effect-extract, manifest, decision-record, inclusion, countersign, blinded-holder, checkpoint-slh, decision-record-classic, decision-record-sha512, checkpoint-sha512)\n", record)
		return 2
	}
	pairRole := row.role
	if pairRole == "" {
		pairRole = "receipt"
	}
	if roleGiven && role != pairRole {
		fmt.Fprintf(os.Stderr, "pq-interop: verify: -record %s uses the %s pair role; -role %s is not allowed\n", record, pairRole, role)
		return 2
	}
	set := "v2"
	if row.v3 {
		set = "v3"
	}
	if vector {
		fmt.Fprintf(os.Stderr, "pq-interop: verify: -vector names the v1 format; a -record file is a %s vector file\n", set)
		return 2
	}
	if filePath == "" || pinsDir == "" {
		fmt.Fprintf(os.Stderr, "usage: pq-interop verify -record %s -receipt <%s vector file> -pins <%s pins directory>\n", record, set, set)
		return 2
	}
	if row.v3 && v3AuditFileAt(filePath) {
		fmt.Fprintf(os.Stderr, "pq-interop: verify: %s\n", v3AuditFileMessage)
		return 2
	}
	ref, err := verifyRecordFile(record, filePath, pinsDir)
	if errors.Is(err, errSlhUnchecked) {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 3
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-interop: %s\n", err.Error())
		return 2
	}
	if ref == nil {
		fmt.Println(`{"verdict":"accepted"}`)
		return 0
	}
	if row.v3 {
		var body map[string]string
		if row.hasDetail {
			body = map[string]string{"verdict": "refused", "code": ref.code, "detail": ref.detail}
		} else {
			body = map[string]string{"verdict": "refused"}
		}
		out, err := json.Marshal(body)
		if err != nil {
			return fail(err)
		}
		fmt.Println(string(out))
		if row.hasDetail {
			fmt.Fprintf(os.Stderr, "pq-interop: %s: %s\n", ref.code, ref.detail)
		} else {
			fmt.Fprintf(os.Stderr, "pq-interop: refused: %s\n", ref.detail)
		}
		return 1
	}
	out, err := json.Marshal(map[string]string{"verdict": "refused", "code": ref.code})
	if err != nil {
		return fail(err)
	}
	fmt.Println(string(out))
	fmt.Fprintf(os.Stderr, "pq-interop: %s: %s\n", ref.code, ref.detail)
	return 1
}

// verifyRecordFile reads the vector file and its pins and returns the
// refusal, nil for acceptance, or an error when there is no verdict.
func verifyRecordFile(record, filePath, pinsDir string) (*refusal, error) {
	if info, err := os.Stat(pinsDir); err != nil || !info.IsDir() {
		return nil, unusable("-pins %s is not a directory", pinsDir)
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, unusable("%s", err.Error())
	}
	row := recordRows[record]
	evidence, caller, err := readRecordVector(raw, record, row)
	if err != nil {
		return nil, err
	}
	pins := pinReader{dir: pinsDir, read: map[string]*pinPair{}, texts: map[string]pinsJSON{}}
	if row.v3 {
		pins.signers = v3Signers
		pins.setName = "v3"
	}
	cty, _ := contentTypeOf(record)
	switch record {
	case "erasure-record":
		roots, err := pins.roots(caller, "issuerRoots")
		if err != nil {
			return nil, err
		}
		policy, err := pins.policy(caller, "policy")
		if err != nil {
			return nil, err
		}
		rec, _ := evidence.get("record")
		return verifyErasureVector(rec, evidence.has("record"), roots, policy, cty), nil
	case "disclosure-record":
		policy, err := pins.policy(caller, "policy")
		if err != nil {
			return nil, err
		}
		rootsVal, _ := caller.get("roots")
		var lists [3][]string
		for i, name := range []string{"issuer", "payee", "arbiter"} {
			lists[i], err = pins.roots(rootsVal.obj, name)
			if err != nil {
				return nil, unusable("input.caller.roots.%s", strings.TrimPrefix(err.Error(), "input.caller."))
			}
		}
		held, _ := caller.get("heldReceiptHashes")
		rec, _ := evidence.get("record")
		opening, _ := evidence.get("opening")
		_, ref := verifyDisclosureVector(rec, evidence.has("record"), opening, evidence.has("opening"), policy, lists, held, cty)
		return ref, nil
	case "dispute-opening":
		roots, _, err := pins.hybridRoots(caller)
		if err != nil {
			return nil, err
		}
		held, _ := caller.get("heldReceiptHashes")
		opening, ok := evidence.get("opening")
		return verifyHybridOpeningVector(opening, ok, roots, held, cty), nil
	case "recipient-retention":
		policy, err := pins.policy(caller, "recipientPolicy")
		if err != nil {
			return nil, err
		}
		statement, okStatement := evidence.get("statement")
		disclosure, okDisclosure := evidence.get("disclosure")
		return verifyHybridRetentionVector(statement, okStatement, disclosure, okDisclosure, policy, cty), nil
	case "manifest":
		policy, err := pins.policy(caller, "policy")
		if err != nil {
			return nil, err
		}
		manifest, ok := evidence.get("manifest")
		return verifyHybridManifestVector(manifest, ok, policy, cty), nil
	case "decision-record":
		policy, err := pins.policy(caller, "policy")
		if err != nil {
			return nil, err
		}
		rec, ok := evidence.get("record")
		return verifyHybridDecisionVector(rec, ok, policy, cty), nil
	case "rail-extract", "effect-extract", "inclusion", "countersign", "blinded-holder":
		policy, err := pins.policy(caller, "policy")
		if err != nil {
			return nil, err
		}
		return verifySiblingRecord(record, evidence, caller, policy, cty), nil
	case "checkpoint-slh":
		policy, slhRole, err := pins.slhPolicy(caller, "policy")
		if err != nil {
			return nil, err
		}
		checkpoint, ok := evidence.get("checkpoint")
		slh, slhOK := evidence.get("slh")
		ref, unchecked := verifyCheckpointSlhVector(checkpoint, ok, slh, slhOK, policy, slhRole, cty)
		if unchecked {
			return nil, errSlhUnchecked
		}
		return ref, nil
	case "decision-record-classic":
		issuerPem, err := pins.signerEdPem(caller, "issuer")
		if err != nil {
			return nil, err
		}
		shaVal, _ := caller.get("sha512")
		if shaVal.kind != jsStr {
			return nil, unusable("input.caller.sha512: not a string")
		}
		rec, ok := evidence.get("record")
		return verifyDecisionClassicVector(rec, ok, issuerPem, shaVal.s), nil
	case "decision-record-sha512":
		policy, err := pins.policyV3(caller, "policy")
		if err != nil {
			return nil, err
		}
		rec, ok := evidence.get("record")
		return verifyHybridDecisionSha512Vector(rec, ok, policy, cty), nil
	case "checkpoint-sha512":
		policy, err := pins.policyV3(caller, "policy")
		if err != nil {
			return nil, err
		}
		cp, ok := evidence.get("checkpoint")
		return verifyHybridCheckpointSha512Vector(cp, ok, policy, cty), nil
	}
	return nil, unusable("unknown record %q", record)
}

// hybridRoots reads the caller's hybrid roots: the policy of each root the
// file names, in the order issuer, payee, arbiter, and the arbiter's pairs,
// nil when the file names no arbiter.
func (r *pinReader) hybridRoots(caller *jsonObject) ([][]*pinPair, []*pinPair, error) {
	rootsVal, _ := caller.get("roots")
	var roots [][]*pinPair
	var arbiter []*pinPair
	for _, name := range hybridRootNames {
		if !rootsVal.obj.has(name) {
			continue
		}
		policy, err := r.policy(rootsVal.obj, name)
		if err != nil {
			return nil, nil, unusable("input.caller.roots.%s", strings.TrimPrefix(err.Error(), "input.caller."))
		}
		roots = append(roots, policy)
		if name == "arbiter" {
			arbiter = policy
		}
	}
	return roots, arbiter, nil
}

// readRecordVector checks the four members and the members the record's row
// names, as tests/pq-v2-vectors.ts reads them, and returns evidence and caller.
func readRecordVector(raw []byte, record string, row recordRow) (*jsonObject, *jsonObject, error) {
	root, err := parsePresented(raw)
	if err != nil {
		return nil, nil, unusable("vector file: %s", err.Error())
	}
	top, err := exactMembers(root, "", []string{"record", "verify", "input", "expected"}, nil)
	if err != nil {
		return nil, nil, err
	}
	if v, _ := top.get("record"); v.kind != jsStr || v.s != record {
		return nil, nil, unusable("record: the file is not a %s file", record)
	}
	if v, _ := top.get("verify"); v.kind != jsStr || v.s != row.verify {
		return nil, nil, unusable("verify: %s names %s", record, row.verify)
	}
	inputVal, _ := top.get("input")
	input, err := exactMembers(inputVal, "input", []string{"evidence", "caller"}, nil)
	if err != nil {
		return nil, nil, err
	}
	evidenceVal, _ := input.get("evidence")
	if evidenceVal.kind != jsObj {
		return nil, nil, unusable("input.evidence: not a JSON object")
	}
	for _, key := range evidenceVal.obj.keys {
		if !contains(row.evidence, key) {
			return nil, nil, unusable("input.evidence.%s: %s does not read it", key, row.verify)
		}
	}
	callerVal, _ := input.get("caller")
	names := make([]string, 0, len(row.caller))
	for name := range row.caller {
		names = append(names, name)
	}
	sort.Strings(names)
	caller, err := exactMembers(callerVal, "input.caller", names, row.optional)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		v, _ := caller.get(name)
		switch row.caller[name] {
		case "dispute-roots":
			if _, err := exactMembers(v, "input.caller."+name, hybridRootNames, nil); err != nil {
				return nil, nil, err
			}
		case "hybrid-roots":
			if _, err := exactMembers(v, "input.caller."+name, hybridRootNames, []string{"payee", "arbiter"}); err != nil {
				return nil, nil, err
			}
		}
	}
	return evidenceVal.obj, caller, nil
}

// exactMembers requires an object with every named member and no other.
func exactMembers(v jsVal, at string, names []string, optional []string) (*jsonObject, error) {
	where := func(key string) string {
		if at == "" {
			return key
		}
		return at + "." + key
	}
	if v.kind != jsObj {
		if at == "" {
			return nil, unusable("vector file: not a JSON object")
		}
		return nil, unusable("%s: not a JSON object", at)
	}
	for _, key := range v.obj.keys {
		if !contains(names, key) {
			return nil, unusable("%s: a member the format does not name", where(key))
		}
	}
	for _, key := range names {
		if !v.obj.has(key) && !contains(optional, key) {
			return nil, unusable("%s: a member the format names is absent", where(key))
		}
	}
	return v.obj, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// pinReader reads each named pin file of the -pins directory once.
type pinReader struct {
	dir     string
	read    map[string]*pinPair
	texts   map[string]pinsJSON
	signers []string
	setName string
	// slh holds the SLH-DSA pin files read; it is made on first use.
	slh map[string]*slhKey
}

func (r *pinReader) allowedSigners() ([]string, string) {
	if len(r.signers) > 0 {
		return r.signers, r.setName
	}
	return v2Signers, "v2"
}

func (r *pinReader) text(name, at string) (pinsJSON, error) {
	allowed, setName := r.allowedSigners()
	if !contains(allowed, name) {
		return pinsJSON{}, unusable("%s: %q is not a %s signer", at, name, setName)
	}
	if p, ok := r.texts[name]; ok {
		return p, nil
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, name+".json"))
	if err != nil {
		return pinsJSON{}, unusable("pins/%s.json: %s", name, err.Error())
	}
	v, err := parsePresented(raw)
	if err != nil {
		return pinsJSON{}, unusable("pins/%s.json: %s", name, err.Error())
	}
	obj, err := exactMembers(v, "pins/"+name+".json", []string{"ed25519SpkiPem", "mlDsa87SpkiPem"}, nil)
	if err != nil {
		return pinsJSON{}, err
	}
	ed, _ := obj.get("ed25519SpkiPem")
	ml, _ := obj.get("mlDsa87SpkiPem")
	if ed.kind != jsStr || ml.kind != jsStr {
		return pinsJSON{}, unusable("pins/%s.json: both members must be strings", name)
	}
	p := pinsJSON{Ed25519SpkiPem: ed.s, MlDsa87SpkiPem: ml.s}
	r.texts[name] = p
	return p, nil
}

func (r *pinReader) pair(name, at string) (*pinPair, error) {
	if p, ok := r.read[name]; ok {
		return p, nil
	}
	text, err := r.text(name, at)
	if err != nil {
		return nil, err
	}
	edDER, err := spkiFromPEM(text.Ed25519SpkiPem, "ed25519")
	if err != nil {
		return nil, unusable("pins/%s.json: ed25519SpkiPem: %s", name, err.Error())
	}
	mlDER, err := spkiFromPEM(text.MlDsa87SpkiPem, "ml-dsa-87")
	if err != nil {
		return nil, unusable("pins/%s.json: mlDsa87SpkiPem: %s", name, err.Error())
	}
	edParsed, err := x509.ParsePKIXPublicKey(edDER)
	if err != nil {
		return nil, unusable("pins/%s.json: %s", name, err.Error())
	}
	mlParsed, err := x509.ParsePKIXPublicKey(mlDER)
	if err != nil {
		return nil, unusable("pins/%s.json: %s", name, err.Error())
	}
	edRaw, okEd := edParsed.(ed25519.PublicKey)
	mlKey, okML := mlParsed.(*mldsa.PublicKey)
	if !okEd || !okML {
		return nil, unusable("pins/%s.json: not an Ed25519 and ML-DSA-87 pair", name)
	}
	p := &pinPair{name: name, edSPKI: edDER, edRaw: edRaw, mlSPKI: mlDER, mlKey: mlKey}
	r.read[name] = p
	return p, nil
}

func (r *pinReader) names(v jsVal, at string, min int) ([]string, error) {
	if v.kind != jsArr || len(v.arr) < min {
		return nil, unusable("%s: a list of signer names", at)
	}
	allowed, setName := r.allowedSigners()
	out := make([]string, len(v.arr))
	for i, item := range v.arr {
		if item.kind != jsStr || !contains(allowed, item.s) {
			return nil, unusable("%s[%d]: not a %s signer", at, i, setName)
		}
		out[i] = item.s
	}
	return out, nil
}

func (r *pinReader) signerEdPem(obj *jsonObject, member string) (string, error) {
	at := "input.caller." + member
	v, _ := obj.get(member)
	if v.kind != jsStr {
		return "", unusable("%s: not a string", at)
	}
	text, err := r.text(v.s, at)
	if err != nil {
		return "", err
	}
	return text.Ed25519SpkiPem, nil
}

// policyV3 enforces createHybridPolicy's issuerId and pin-count rules
// (packages/cose/src/pq-policy.ts) for v3 SHA-512 hybrid kinds only; existing
// v2 kinds keep pins.policy unchanged.
// createHybridPolicy also refuses two different keys of one algorithm sharing
// a kid; the four distinct v3 pin files cannot produce that collision.
func (r *pinReader) policyV3(caller *jsonObject, member string) ([]*pinPair, error) {
	at := "input.caller." + member
	v, _ := caller.get(member)
	ref, err := exactMembers(v, at, []string{"issuerId", "pins"}, nil)
	if err != nil {
		return nil, err
	}
	id, _ := ref.get("issuerId")
	if id.kind != jsStr || !validIssuerID(id.s) {
		return nil, unusable("%s.issuerId: invalid issuerId", at)
	}
	pinsVal, _ := ref.get("pins")
	names, err := r.names(pinsVal, at+".pins", 1)
	if err != nil {
		return nil, err
	}
	if len(names) > hybridPairMax {
		return nil, unusable("%s.pins: at most %d pins", at, hybridPairMax)
	}
	out := make([]*pinPair, len(names))
	for i, name := range names {
		if out[i], err = r.pair(name, at); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// policy is p(x): `{ issuerId, pins }`, the pinned pairs in the listed order.
// The receipt role is the only one a record verifier reads.
func (r *pinReader) policy(caller *jsonObject, member string) ([]*pinPair, error) {
	at := "input.caller." + member
	v, _ := caller.get(member)
	ref, err := exactMembers(v, at, []string{"issuerId", "pins"}, nil)
	if err != nil {
		return nil, err
	}
	return r.pairsOf(ref, at)
}

// pairsOf reads the issuerId and pins of the policy reference ref at at:
// the pinned pairs in the listed order.
func (r *pinReader) pairsOf(ref *jsonObject, at string) ([]*pinPair, error) {
	if id, _ := ref.get("issuerId"); id.kind != jsStr {
		return nil, unusable("%s.issuerId: not a string", at)
	}
	pinsVal, _ := ref.get("pins")
	names, err := r.names(pinsVal, at+".pins", 1)
	if err != nil {
		return nil, err
	}
	out := make([]*pinPair, len(names))
	for i, name := range names {
		if out[i], err = r.pair(name, at); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// roots is r(x): the Ed25519 SPKI PEM text of each named signer, in order.
func (r *pinReader) roots(obj *jsonObject, member string) ([]string, error) {
	at := "input.caller." + member
	v, _ := obj.get(member)
	names, err := r.names(v, at, 0)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(names))
	for i, name := range names {
		text, err := r.text(name, at)
		if err != nil {
			return nil, err
		}
		out[i] = text.Ed25519SpkiPem
	}
	return out, nil
}

// recordHalf is one COSE_Sign1 opened the way decodeCoseSign1 and
// decodeProtectedHeader open it: alg an integer, content type text, kid bytes.
type recordHalf struct {
	half
	alg int64
	cty string
	kid []byte
}

func openRecordCose(b []byte) (recordHalf, error) {
	return openRecordCoseBound(b, maxString)
}

// openRecordCoseBound is openRecordCose with sigMax as the bound of the
// signature octets (openCose of pq-cose.ts with its maxSignature).
func openRecordCoseBound(b []byte, sigMax int) (recordHalf, error) {
	h, err := openSign1Bound(b, sigMax)
	if err != nil {
		return recordHalf{}, err
	}
	if err := checkCrit(h.header); err != nil {
		return recordHalf{}, err
	}
	alg, err := headerInt(h.header, 1)
	if err != nil {
		return recordHalf{}, err
	}
	cty, err := headerText(h.header, 3)
	if err != nil {
		return recordHalf{}, err
	}
	kid, err := headerBstr(h.header, 4)
	if err != nil {
		return recordHalf{}, err
	}
	return recordHalf{half: h, alg: alg, cty: cty, kid: kid}, nil
}

// recordHex is hexToBytes: lowercase hex of even length; "" is no octets.
func recordHex(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	return decodeHexStrict(s)
}

// classicVerifies is verifyCoseSign1(bytes, pem, cty): the Ed25519 key of the
// PEM, its kid, the content type, and the signature.
func classicVerifies(bytes []byte, pem, cty string) bool {
	h, err := openRecordCose(bytes)
	if err != nil || h.alg != algEd25519 {
		return false
	}
	der, err := spkiFromPEM(pem, "ed25519")
	if err != nil {
		return false
	}
	if !bytesEqual(h.kid, kidOf(der)) || h.cty != cty {
		return false
	}
	raw := ed25519.PublicKey(der[len(edSPKIPrefix):])
	return ed25519.Verify(raw, sigStructure(h.protected, h.payload), h.signature)
}

// thumbprintOf is keyThumbprint: lowercase hex SHA-256 of the SPKI DER.
func thumbprintOf(pem string) (string, bool) {
	der, err := spkiFromPEM(pem, "ed25519")
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), true
}

// verifyRecordEnvelope is verifyHybridEnvelope on a record snapshot, in the
// reference's order: the PQ text, both halves opened, the profile (labels,
// algorithms, the content type of the record, the payload, the pair digest),
// the claims check, the pinned pair named by both kids, the signature
// lengths, then both signatures. It returns the pair that verified.
func verifyRecordEnvelope(classicHex, pqHex, cty string, pairs []*pinPair, claims func(payload []byte) *refusal) (*pinPair, *refusal) {
	pair, _, ref := verifyRecordEnvelopeClassic(classicHex, pqHex, cty, pairs, claims)
	return pair, ref
}

// verifyRecordEnvelopeClassic is verifyRecordEnvelope that also returns the
// classic COSE_Sign1 octets both halves were checked against, as
// verifyHybridEnvelopeWithClassic returns its classicOctets: the octets this
// call decoded from classicHex, bound by the pair label and verified under
// the classic signature.
func verifyRecordEnvelopeClassic(classicHex, pqHex, cty string, pairs []*pinPair, claims func(payload []byte) *refusal) (*pinPair, []byte, *refusal) {
	if pqHex == "" {
		return nil, nil, refuse("pq-signature-missing", "pq-absent")
	}
	if len(pqHex) > hybridHexMax {
		return nil, nil, refuse("pq-signature-bad", "pq-hex-too-long")
	}
	if classicHex == "" {
		return nil, nil, refuse("pq-suite-mismatch", "classic-hex-absent")
	}
	if len(classicHex) > hybridHexMax {
		return nil, nil, refuse("pq-suite-mismatch", "classic-hex-too-long")
	}
	classicBytes, err := decodeHexStrict(classicHex)
	if err != nil {
		return nil, nil, refuse("pq-suite-mismatch", "classic "+err.Error())
	}
	classic, err := openRecordCose(classicBytes)
	if err != nil {
		return nil, nil, refuse("pq-suite-mismatch", "classic "+err.Error())
	}
	pqBytes, err := decodeHexStrict(pqHex)
	if err != nil {
		return nil, nil, refuse("pq-signature-bad", "pq "+err.Error())
	}
	pq, err := openRecordCose(pqBytes)
	if err != nil {
		return nil, nil, refuse("pq-signature-bad", "pq "+err.Error())
	}
	if err := exactLabels(classic.header, false); err != nil {
		return nil, nil, refuse("pq-suite-mismatch", "classic header: "+err.Error())
	}
	if err := exactLabels(pq.header, true); err != nil {
		return nil, nil, refuse("pq-suite-mismatch", "pq header: "+err.Error())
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
	if pair, ok := mapText(pq.header, pairLabel); !ok || !pairMatches(pair, sha384(classicBytes)) {
		return nil, nil, refuse("pq-suite-mismatch", "pair-digest")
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

// recordSnapshot is the wrapper a record verifier reads: the PQ text and the
// five members of the classic object.
type recordSnapshot struct {
	pqHex        string
	claims       jsVal
	coseHex      string
	publicKeyPem string
	signature    string
}

// erasureSnapshot is snapshot() of erasure.ts: a plain object with only
// hybrid, receipt and pqCoseHex; hybrid 1; pqCoseHex a string when present;
// a receipt with only the five classic members, claims an object.
func erasureSnapshot(v jsVal) (recordSnapshot, bool) {
	if v.kind != jsObj || !onlyMembers(v.obj, "hybrid", "receipt", "pqCoseHex") || !v.obj.has("hybrid") || !v.obj.has("receipt") {
		return recordSnapshot{}, false
	}
	if h, _ := v.obj.get("hybrid"); h.kind != jsNum || h.n != 1 {
		return recordSnapshot{}, false
	}
	pqText := ""
	if pq, ok := v.obj.get("pqCoseHex"); ok {
		if pq.kind != jsStr {
			return recordSnapshot{}, false
		}
		pqText = pq.s
	}
	receipt, _ := v.obj.get("receipt")
	if receipt.kind != jsObj || !onlyMembers(receipt.obj, "claims", "coseHex", "publicKeyPem", "encoding", "signature") {
		return recordSnapshot{}, false
	}
	return classicMembers(receipt.obj, pqText, false)
}

// disclosureSnapshot is snapshotDisclosureRecord() of dispute.ts: it reads
// the named members only; pqCoseHex must be a string.
func disclosureSnapshot(v jsVal) (recordSnapshot, bool) {
	if v.kind != jsObj {
		return recordSnapshot{}, false
	}
	h, ok := v.obj.get("hybrid")
	pq, okPQ := v.obj.get("pqCoseHex")
	if !ok || h.kind != jsNum || h.n != 1 || !okPQ || pq.kind != jsStr {
		return recordSnapshot{}, false
	}
	receipt, _ := v.obj.get("receipt")
	if receipt.kind != jsObj {
		return recordSnapshot{}, false
	}
	return classicMembers(receipt.obj, pq.s, true)
}

// classicMembers reads claims (an object; an array too where arrayClaims, as
// `typeof [] === "object"`), coseHex, publicKeyPem, encoding "cose", and
// signature.
func classicMembers(o *jsonObject, pqHex string, arrayClaims bool) (recordSnapshot, bool) {
	claims, ok := o.get("claims")
	if !ok || !(claims.kind == jsObj || (arrayClaims && claims.kind == jsArr)) {
		return recordSnapshot{}, false
	}
	cose, okC := o.get("coseHex")
	pem, okP := o.get("publicKeyPem")
	enc, okE := o.get("encoding")
	sig, okS := o.get("signature")
	if !okC || cose.kind != jsStr || !okP || pem.kind != jsStr || !okE || enc.kind != jsStr || enc.s != "cose" || !okS || sig.kind != jsStr {
		return recordSnapshot{}, false
	}
	return recordSnapshot{pqHex: pqHex, claims: claims, coseHex: cose.s, publicKeyPem: pem.s, signature: sig.s}, true
}

func onlyMembers(o *jsonObject, names ...string) bool {
	for _, key := range o.keys {
		if !contains(names, key) {
			return false
		}
	}
	return true
}

// readRecordPayload is readClassic / readPayload: the hex bound, the octets,
// the COSE_Sign1, and the content type. It returns the octets and payload, or
// the decoder's error.
func readRecordPayload(coseHex, cty string) ([]byte, []byte, error) {
	if len(coseHex) > hybridHexMax {
		return nil, nil, errors.New("cbor-too-large")
	}
	b, err := recordHex(coseHex)
	if err != nil {
		return nil, nil, err
	}
	h, err := openRecordCose(b)
	if err != nil {
		return nil, nil, err
	}
	if h.cty != cty {
		return nil, nil, errors.New("content-type")
	}
	return b, h.payload, nil
}

// verifyErasureVector is verifyErasureRecord(e.record, r(c.issuerRoots),
// p(c.policy)) with the same codes.
func verifyErasureVector(record jsVal, present bool, issuerRoots []string, policy []*pinPair, cty string) *refusal {
	snap, ok := erasureSnapshot(record)
	if !present || !ok {
		return refuse("erasure-shape", "record")
	}
	bytes, payload, err := readRecordPayload(snap.coseHex, cty)
	if err != nil {
		if err.Error() == "cbor-too-large" {
			return refuse("cbor-too-large", "classic")
		}
		return refuse("erasure-shape", "classic "+err.Error())
	}
	signed, err := erasurePayloadClaims(payload)
	if err != nil {
		if err.Error() == "cbor-too-large" {
			return refuse("cbor-too-large", "payload")
		}
		return refuse("erasure-shape", "payload "+err.Error())
	}
	presented, err := erasurePresentedClaims(snap.claims)
	if err != nil {
		return refuse("erasure-shape", "claims "+err.Error())
	}
	if !sameErasureClaims(presented, signed) {
		return refuse("erasure-shape", "claims")
	}
	signerPem := ""
	for _, pem := range issuerRoots {
		if classicVerifies(bytes, pem, cty) {
			signerPem = pem
			break
		}
	}
	if signerPem == "" {
		return refuse("unpinned-signer", "no issuer root verifies the classic half")
	}
	thumb, ok := thumbprintOf(signerPem)
	if !ok {
		return refuse("erasure-shape", "issuer root")
	}
	if thumb != signed.signer {
		return refuse("signer-mismatch", "signer")
	}
	// The presented claims were compared with the signed payload above, so the
	// reference's claims check inside the envelope cannot refuse here.
	if _, ref := verifyRecordEnvelope(snap.coseHex, snap.pqHex, cty, policy, nil); ref != nil {
		return ref
	}
	return nil
}

// disclosureFacts is what a disclosure record's verification established.
// A refusal leaves it nil: the caller uses the refusal and not these fields.
type disclosureFacts struct {
	recipient     string
	disputeID     string
	coseBytes     []byte
	recordHash    []byte
	receiptHashes []string
	rows          []claimRow
	opening       openingClaims
	pair          *pinPair
}

// verifyDisclosureVector is verifyDisclosureRecord(e.record, e.opening,
// p(c.policy), roots, c.heldReceiptHashes) with the same codes, in the order
// of dispute.ts:1170-1198. On acceptance it returns the facts that verification
// established, including the pair.
func verifyDisclosureVector(record jsVal, present bool, opening jsVal, openingPresent bool, policy []*pinPair, roots [3][]string, heldVal jsVal, cty string) (*disclosureFacts, *refusal) {
	// A classic opening that does not verify is opening-unverified; the
	// opening's own code is the detail.
	classicOpening := func(held map[string]bool) (openingClaims, string, *refusal) {
		opened, openingHash, err := verifyOpening(opening, openingPresent, roots, held)
		if err != nil {
			return openingClaims{}, "", refuse("opening-unverified", err.Error())
		}
		return opened, openingHash, nil
	}
	var arbiter []string
	for _, pem := range roots[2] {
		if thumb, ok := thumbprintOf(pem); ok {
			arbiter = append(arbiter, thumb)
		}
	}
	return verifyDisclosureUnder(record, present, policy, heldVal, cty, classicOpening, arbiter)
}

// verifyDisclosureUnder is the disclosure record check that the classic and
// the hybrid opening share: the held list, both halves of the record under
// the policy, its signed payload, then the opening that verifyOpening checks
// (classic for verifyDisclosureRecord, hybrid for
// verifyDisclosureRecordWithHybridOpening), its hash against the record's
// openingHash, the dispute id, the recipient among the opener, the parties
// and the arbiter thumbprints, and each disclosed claim against the opening's
// rows and the control-field table.
func verifyDisclosureUnder(record jsVal, present bool, policy []*pinPair, heldVal jsVal, cty string, openingUnder func(held map[string]bool) (openingClaims, string, *refusal), arbiter []string) (*disclosureFacts, *refusal) {
	if heldVal.kind != jsArr {
		return nil, refuse("dispute-shape", "heldReceiptHashes")
	}
	held := map[string]bool{}
	for _, item := range heldVal.arr {
		if item.kind != jsStr {
			return nil, refuse("dispute-shape", "heldReceiptHashes")
		}
		held[item.s] = true
	}
	snap, ok := disclosureSnapshot(record)
	if !present || !ok {
		return nil, refuse("dispute-shape", "record")
	}
	claimsCheck := func(payload []byte) *refusal {
		if snap.claims.kind != jsObj {
			return refuse("pq-suite-mismatch", "claims")
		}
		decoded, err := disclosurePayloadClaims(payload, true)
		if err != nil {
			return refuse("pq-suite-mismatch", "claims "+err.Error())
		}
		presented, ok := plainDisclosureJS(snap.claims.obj)
		if !ok || !sameCanon(disclosureJS(decoded), presented) {
			return refuse("pq-suite-mismatch", "claims")
		}
		return nil
	}
	pair, ref := verifyRecordEnvelope(snap.coseHex, snap.pqHex, cty, policy, claimsCheck)
	if ref != nil {
		return nil, ref
	}
	classic, payload, err := readRecordPayload(snap.coseHex, cty)
	if err != nil {
		return nil, refuse(namedCode(err, "dispute-shape"), "record "+err.Error())
	}
	decoded, err := disclosurePayloadClaims(payload, false)
	if err != nil {
		return nil, refuse(namedCode(err, "dispute-shape"), "record "+err.Error())
	}
	opened, openingHash, ref := openingUnder(held)
	if ref != nil {
		return nil, ref
	}
	if !hashText.MatchString(decoded.openingHash) || decoded.openingHash != openingHash {
		return nil, refuse("opening-unverified", "openingHash")
	}
	if decoded.disputeID != opened.disputeID {
		return nil, refuse("dispute-id-mismatch", "disputeId")
	}
	allowed := map[string]bool{opened.opener: true}
	for _, p := range opened.parties {
		allowed[p] = true
	}
	for _, thumb := range arbiter {
		allowed[thumb] = true
	}
	if !allowed[decoded.recipient] {
		return nil, refuse("recipient-not-party", "recipient")
	}
	requested := map[string]map[string]bool{}
	for _, row := range opened.rows {
		names := map[string]bool{}
		for _, n := range row.names {
			names[n] = true
		}
		requested[row.hash] = names
	}
	readable := map[string]bool{}
	for _, check := range opened.checks {
		for _, name := range disputeCheckClaims[check] {
			readable[name] = true
		}
	}
	openedHashes := map[string]bool{}
	for _, h := range opened.receiptHashes {
		openedHashes[h] = true
	}
	for _, row := range decoded.rows {
		if !openedHashes[row.hash] || !held[row.hash] {
			return nil, refuse("receipt-unheld", row.hash)
		}
		for _, name := range row.names {
			switch {
			case structuralClaims[name]:
				return nil, refuse("structural-claim", name)
			case !requested[row.hash][name]:
				return nil, refuse("claim-not-requested", name)
			case !readable[name]:
				return nil, refuse("claim-outside-check", name)
			}
		}
	}
	hashes := append([]string(nil), decoded.receiptHashes...)
	rows := append([]claimRow(nil), decoded.rows...)
	for i := range rows {
		rows[i].names = append([]string(nil), decoded.rows[i].names...)
	}
	sum := sha256Sum(classic)
	return &disclosureFacts{
		recipient:     decoded.recipient,
		disputeID:     decoded.disputeID,
		coseBytes:     append([]byte(nil), classic...),
		recordHash:    append([]byte(nil), sum...),
		receiptHashes: hashes,
		rows:          rows,
		opening:       opened,
		pair:          pair,
	}, nil
}

// verifyOpening is verifyDisputeOpeningInner: the opening's signed payload
// equals its presented claims, a root verifies it, the root's thumbprint is
// the opener, and every listed receipt is held. It returns the signed claims
// and the opening hash.
func verifyOpening(v jsVal, present bool, roots [3][]string, held map[string]bool) (openingClaims, string, error) {
	if !present || v.kind != jsObj {
		return openingClaims{}, "", errors.New("dispute-shape")
	}
	cose, ok := v.obj.get("coseHex")
	claims, okClaims := v.obj.get("claims")
	if !ok || cose.kind != jsStr || !okClaims || (claims.kind != jsObj && claims.kind != jsArr) {
		return openingClaims{}, "", errors.New("dispute-shape")
	}
	bytes, payload, err := readRecordPayload(cose.s, ctyDisputeOpening)
	if err != nil {
		return openingClaims{}, "", err
	}
	decoded, err := openingPayloadClaims(payload)
	if err != nil {
		return openingClaims{}, "", err
	}
	if claims.kind != jsObj {
		return openingClaims{}, "", errors.New("dispute-shape")
	}
	presented, ok := plainOpeningJS(claims.obj)
	if !ok || !sameCanon(openingJS(decoded), presented) {
		return openingClaims{}, "", errors.New("dispute-shape")
	}
	signerPem := ""
	for _, list := range roots {
		for _, pem := range list {
			if signerPem == "" && classicVerifies(bytes, pem, ctyDisputeOpening) {
				signerPem = pem
			}
		}
	}
	if signerPem == "" {
		return openingClaims{}, "", errors.New("unpinned-signer")
	}
	if thumb, ok := thumbprintOf(signerPem); !ok || thumb != decoded.opener {
		return openingClaims{}, "", errors.New("opener-mismatch")
	}
	for _, h := range decoded.receiptHashes {
		if !held[h] {
			return openingClaims{}, "", errors.New("receipt-unheld")
		}
	}
	sum := sha256.Sum256(bytes)
	return decoded, hex.EncodeToString(sum[:]), nil
}

// namedCode is thrownCode: a kebab-case error message is the code.
func namedCode(err error, fallback string) string {
	msg := err.Error()
	if msg == "" {
		return fallback
	}
	for _, part := range strings.Split(msg, "-") {
		if part == "" {
			return fallback
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
				return fallback
			}
		}
	}
	return msg
}

func sameCanon(a, b jsVal) bool {
	left, err := canon(a)
	if err != nil {
		return false
	}
	right, err := canon(b)
	if err != nil {
		return false
	}
	return left == right
}
