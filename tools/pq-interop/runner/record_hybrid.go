package runner

import (
	"encoding/hex"
	"errors"
)

// The records parts A1, A3 and A5 made hybrid, checked the way their
// TypeScript references check them, with the same refusal codes:
// verifyHybridDisputeOpening and verifyHybridRecipientRetention
// (packages/receipts/src/dispute.ts), verifyHybridManifest
// (packages/manifest/src/index.ts) and verifyHybridDecisionRecord
// (packages/core/src/decision-record.ts). Each has the wrapper form
// `{ hybrid: 1, receipt: <classic>, pqCoseHex }`.

const (
	// disputeClaimsDepth is CLAIMS_DEPTH of dispute.ts: an object of rows, a
	// row, and its list of names.
	disputeClaimsDepth = 4
	// plainMaxElements is CBOR_MAX_ELEMENTS, the longest array a presented
	// claims copy holds.
	plainMaxElements = 4096
)

// hybridWrapper is openWrapper of pq-cose.ts for the receipt role: the
// wrapper's names and types, then the PQ text. It returns the classic half
// and the PQ text.
func hybridWrapper(v jsVal, present bool) (*jsonObject, string, *refusal) {
	return roleWrapper(v, present, "receipt")
}

// roleWrapper is openWrapper of pq-cose.ts for role, "receipt" or
// "checkpoint": the classic half is the member of that name.
func roleWrapper(v jsVal, present bool, role string) (*jsonObject, string, *refusal) {
	if !present || v.kind != jsObj {
		return nil, "", refuse("pq-suite-mismatch", "wrapper-type")
	}
	if err := checkWrapper(v.obj, role); err != nil {
		switch err.Error() {
		case "legacy-object", "pq-absent":
			return nil, "", refuse("pq-signature-missing", err.Error())
		case "pq-hex-type":
			return nil, "", refuse("pq-signature-bad", err.Error())
		default:
			return nil, "", refuse("pq-suite-mismatch", err.Error())
		}
	}
	nested, _ := v.obj.get(role)
	pq, _ := v.obj.get("pqCoseHex")
	return nested.obj, pq.s, nil
}

// classicHexOf is the classic half's coseHex as openHalves reads it: a value
// that is not a string is no octets (classic-hex-absent).
func classicHexOf(nested *jsonObject) string {
	if v, ok := nested.get("coseHex"); ok && v.kind == jsStr {
		return v.s
	}
	return ""
}

// plainWithin is plainCopy of dispute.ts: arrays at most plainMaxElements
// long, nested at most depth deep.
func plainWithin(v jsVal, depth int) bool {
	switch v.kind {
	case jsArr:
		if depth == 0 || len(v.arr) > plainMaxElements {
			return false
		}
		for _, item := range v.arr {
			if !plainWithin(item, depth-1) {
				return false
			}
		}
	case jsObj:
		if depth == 0 {
			return false
		}
		for _, key := range v.obj.keys {
			item, _ := v.obj.get(key)
			if !plainWithin(item, depth-1) {
				return false
			}
		}
	}
	return true
}

// disputeWrapper is readWrapper of dispute.ts: a presented value that is not
// an object is wrapper-type; a receipt member that is an object holds only
// the classic members claims, coseHex, publicKeyPem and signature, the last
// two strings, and claims within the plain-data bounds, or it is
// dispute-shape. The hybrid layer then reads the wrapper itself.
func disputeWrapper(v jsVal, present bool) *refusal {
	if !present || v.kind != jsObj {
		return refuse("pq-suite-mismatch", "wrapper-type")
	}
	receipt, ok := v.obj.get("receipt")
	if !ok || receipt.kind != jsObj {
		return nil
	}
	for _, key := range receipt.obj.keys {
		val, _ := receipt.obj.get(key)
		switch key {
		case "claims":
			if !plainWithin(val, disputeClaimsDepth) {
				return refuse("dispute-shape", "classic claims")
			}
		case "coseHex":
		case "publicKeyPem", "signature":
			if val.kind != jsStr {
				return refuse("dispute-shape", "classic "+key)
			}
		default:
			return refuse("dispute-shape", "classic member "+key)
		}
	}
	return nil
}

// payloadCode is the code readPayload of dispute.ts gives for a classic half
// that does not open: a content type other than the record's is
// dispute-shape, a named decoder error keeps its name.
func payloadCode(err error) string {
	if err.Error() == "content-type" {
		return "dispute-shape"
	}
	return namedCode(err, "dispute-shape")
}

// heldList is snapshotHeld of dispute.ts: an array of strings.
func heldList(v jsVal) (map[string]bool, bool) {
	if v.kind != jsArr {
		return nil, false
	}
	held := map[string]bool{}
	for _, item := range v.arr {
		if item.kind != jsStr {
			return nil, false
		}
		held[item.s] = true
	}
	return held, true
}

// pairThumbprint is the thumbprint of the Ed25519 half of the pair that
// verified both halves: SHA-256 of its SPKI DER, never a key the input carries.
func pairThumbprint(p *pinPair) string { return hex.EncodeToString(sha256Sum(p.edSPKI)) }

// verifyHybridOpeningVector is verifyHybridDisputeOpening(e.opening, roots,
// c.heldReceiptHashes): the held list, the wrapper, both halves under the
// roots in the order issuer, payee, arbiter, then the 0.23.0 grammar, the
// opener against the pair that verified, and the held receipts.
func verifyHybridOpeningVector(opening jsVal, present bool, roots [][]*pinPair, heldVal jsVal, cty string) *refusal {
	held, ok := heldList(heldVal)
	if !ok {
		return refuse("dispute-shape", "heldReceiptHashes")
	}
	_, _, ref := hybridOpeningUnder(opening, present, roots, held, cty)
	return ref
}

// hybridOpeningUnder is hybridOpeningUnder of dispute.ts: the wrapper, both
// halves under the roots in the order issuer, payee, arbiter, the 0.23.0
// grammar, the opener against the pair that verified, and the held receipts.
// On acceptance it returns the signed claims and the opening hash, SHA-256 of
// the classic COSE_Sign1 octets as lowercase hex.
func hybridOpeningUnder(opening jsVal, present bool, roots [][]*pinPair, held map[string]bool, cty string) (openingClaims, string, *refusal) {
	fail := func(ref *refusal) (openingClaims, string, *refusal) { return openingClaims{}, "", ref }
	if ref := disputeWrapper(opening, present); ref != nil {
		return fail(ref)
	}
	nested, pqHex, ref := hybridWrapper(opening, present)
	if ref != nil {
		return fail(ref)
	}
	classicHex := classicHexOf(nested)
	// A pair no root pins moves to the next root; any other refusal does not
	// depend on the root and is the result.
	var pair *pinPair
	ref = refuse("issuer-key-mismatch", "kid")
	for _, policy := range roots {
		pair, ref = verifyRecordEnvelope(classicHex, pqHex, cty, policy, nil)
		if ref == nil || ref.code != "issuer-key-mismatch" || ref.detail != "kid" {
			break
		}
	}
	if ref != nil {
		return fail(ref)
	}
	classic, payload, err := readRecordPayload(classicHex, cty)
	if err != nil {
		return fail(refuse(payloadCode(err), "opening classic "+err.Error()))
	}
	signed, err := openingPayloadClaims(payload)
	if err != nil {
		return fail(refuse(namedCode(err, "dispute-shape"), "opening payload"))
	}
	claims, ok := nested.get("claims")
	if !ok || claims.kind != jsObj {
		return fail(refuse("dispute-shape", "opening claims"))
	}
	presented, ok := plainOpeningJS(claims.obj)
	if !ok || !sameCanon(openingJS(signed), presented) {
		return fail(refuse("dispute-shape", "opening claims"))
	}
	if pairThumbprint(pair) != signed.opener {
		return fail(refuse("opener-mismatch", "opener"))
	}
	for _, h := range signed.receiptHashes {
		if !held[h] {
			return fail(refuse("receipt-unheld", h))
		}
	}
	return signed, hex.EncodeToString(sha256Sum(classic)), nil
}

// retentionStatement is the signed payload of a recipient retention
// statement (labels -70801..-70806).
type retentionStatement struct {
	thumbprint       string
	disputeID        string
	claims           []string
	retentionUntilMs float64
	checks           []string
	disclosureHash   string
}

// retentionPayloadClaims is retentionFromPayload of dispute.ts, with
// normalizeRetention and its order checks.
func retentionPayloadClaims(payload []byte) (retentionStatement, error) {
	labels := []int64{-70801, -70802, -70803, -70804, -70805, -70806}
	m, err := recordMap(payload, labels, "dispute-shape")
	if err != nil {
		return retentionStatement{}, err
	}
	id, ok := cborText(m, -70802)
	if !ok || id == "" {
		return retentionStatement{}, errors.New("retention-dispute-mismatch")
	}
	if !exactRecordLabels(m, labels) {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	thumb, ok1 := cborText(m, -70801)
	names, ok2 := cborTexts(m, -70803)
	until, ok3 := cborNumber(m, -70804)
	checks, ok4 := cborTexts(m, -70805)
	disclosureHash, ok5 := cborText(m, -70806)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	if !hashText.MatchString(thumb) {
		return retentionStatement{}, errors.New("malformed-thumbprint")
	}
	if err := disputeID(id, false); err != nil {
		return retentionStatement{}, err
	}
	if len(names) > recordMaxNames {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	for _, n := range names {
		if len(n) > 64 || !claimName.MatchString(n) {
			return retentionStatement{}, errors.New("dispute-shape")
		}
	}
	sortedNames, ok := sortedUnique(names)
	if !ok || len(names) > recordMaxRows {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	if !isUintClaim(until) {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	for _, c := range checks {
		if !textOK(c, 64) {
			return retentionStatement{}, errors.New("dispute-shape")
		}
		if _, known := disputeCheckClaims[c]; !known {
			return retentionStatement{}, errors.New("unknown-check")
		}
	}
	sortedChecks, ok := sortedUnique(checks)
	if !ok || len(checks) > recordMaxRows {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	if !hashText.MatchString(disclosureHash) {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	if !sameList(sortedNames, names) || !sameList(sortedChecks, checks) {
		return retentionStatement{}, errors.New("dispute-shape")
	}
	return retentionStatement{thumbprint: thumb, disputeID: id, claims: names, retentionUntilMs: until, checks: checks, disclosureHash: disclosureHash}, nil
}

// retentionJS is plainRetention of the signed claims, as JSON data.
func retentionJS(c retentionStatement) jsVal {
	return anyToJS(map[string]any{
		"thumbprint": c.thumbprint, "disputeId": c.disputeID, "claims": textsJS(c.claims),
		"retentionUntilMs": c.retentionUntilMs, "checks": textsJS(c.checks), "disclosureHash": c.disclosureHash,
	})
}

// plainRetentionJS is plainRetention of presented claims: the six named
// members only, claims and checks lists of strings. Another member is not
// compared.
func plainRetentionJS(v jsVal, present bool) (jsVal, bool) {
	if !present || v.kind != jsObj {
		return jsVal{}, false
	}
	out := &jsonObject{vals: map[string]jsVal{}}
	for _, k := range []string{"thumbprint", "disputeId", "claims", "retentionUntilMs", "checks", "disclosureHash"} {
		val, ok := v.obj.get(k)
		if !ok {
			return jsVal{}, false
		}
		if k == "claims" || k == "checks" {
			if _, isText := jsTexts(val); !isText {
				return jsVal{}, false
			}
		}
		out.keys = append(out.keys, k)
		out.vals[k] = val
	}
	return jsVal{kind: jsObj, obj: out}, true
}

// disclosureCoseHex is disclosureCoseHexOwn of dispute.ts: the disclosure's
// receipt.coseHex text; nothing else of the disclosure is read.
func disclosureCoseHex(v jsVal, present bool) (string, bool) {
	if !present || v.kind != jsObj {
		return "", false
	}
	receipt, ok := v.obj.get("receipt")
	if !ok || receipt.kind != jsObj {
		return "", false
	}
	cose, ok := receipt.obj.get("coseHex")
	if !ok || cose.kind != jsStr {
		return "", false
	}
	return cose.s, true
}

// verifyHybridRetentionVector is verifyHybridRecipientRetention(e.statement,
// e.disclosure, p(c.recipientPolicy)): the wrapper, both halves under the
// recipient's pair, the disclosure record's classic octets, then the 0.23.0
// retention checks on the signed values.
func verifyHybridRetentionVector(statement jsVal, present bool, disclosure jsVal, disclosurePresent bool, policy []*pinPair, cty string) *refusal {
	_, ref := hybridRetentionAgainst(statement, present, func() (string, bool) { return disclosureCoseHex(disclosure, disclosurePresent) }, policy, cty)
	return ref
}

// hybridRetentionAgainst is verifyHybridRecipientRetention with the
// disclosure record's classic COSE_Sign1 hex taken from disclosureHex, which
// is asked only after both halves of the statement verified. The statement's
// signed claims are returned on acceptance and with the two refusals that
// still carry them, retention-until-exceeded and retention-claim-undisclosed
// (retentionAgainst of dispute.ts); every other refusal returns none.
func hybridRetentionAgainst(statement jsVal, present bool, disclosureHex func() (string, bool), policy []*pinPair, cty string) (*retentionStatement, *refusal) {
	if ref := disputeWrapper(statement, present); ref != nil {
		return nil, ref
	}
	nested, pqHex, ref := hybridWrapper(statement, present)
	if ref != nil {
		return nil, ref
	}
	classicHex := classicHexOf(nested)
	pair, ref := verifyRecordEnvelope(classicHex, pqHex, cty, policy, nil)
	if ref != nil {
		return nil, ref
	}
	recordHex, ok := disclosureHex()
	if !ok {
		return nil, refuse("dispute-shape", "disclosure")
	}
	disclosedBytes, disclosedPayload, err := readRecordPayload(recordHex, ctyDisclosureRecord)
	if err != nil {
		return nil, refuse(payloadCode(err), "disclosure classic "+err.Error())
	}
	disclosed, err := disclosurePayloadClaims(disclosedPayload, false)
	if err != nil {
		return nil, refuse("dispute-shape", "disclosure payload "+err.Error())
	}
	_, payload, err := readRecordPayload(classicHex, cty)
	if err != nil {
		return nil, refuse(payloadCode(err), "statement classic "+err.Error())
	}
	signed, err := retentionPayloadClaims(payload)
	if err != nil {
		return nil, refuse(namedCode(err, "dispute-shape"), "statement payload")
	}
	claims, ok := nested.get("claims")
	presented, okPresented := plainRetentionJS(claims, ok)
	if !okPresented || !sameCanon(retentionJS(signed), presented) {
		return nil, refuse("dispute-shape", "statement claims")
	}
	if signed.disputeID != disclosed.disputeID {
		return nil, refuse("retention-dispute-mismatch", "disputeId")
	}
	if signed.thumbprint != disclosed.recipient {
		return nil, refuse("retention-thumbprint-mismatch", "recipient")
	}
	if pairThumbprint(pair) != signed.thumbprint {
		return nil, refuse("retention-thumbprint-mismatch", "signer")
	}
	if signed.disclosureHash != hex.EncodeToString(sha256Sum(disclosedBytes)) {
		return nil, refuse("retention-record-hash", "disclosureHash")
	}
	if signed.retentionUntilMs > disclosed.retentionUntilMs {
		return &signed, refuse("retention-until-exceeded", "retentionUntilMs")
	}
	names := map[string]bool{}
	for _, row := range disclosed.rows {
		for _, n := range row.names {
			names[n] = true
		}
	}
	for _, n := range signed.claims {
		if !names[n] {
			return &signed, refuse("retention-claim-undisclosed", n)
		}
	}
	return &signed, nil
}

// The members of the classic half inside a manifest and a decision record
// wrapper: SignedManifest and SignedDecisionRecord.
var (
	signedManifestMembers = []string{"body", "signature", "publicKeyPem", "encoding", "coseHex"}
	signedDecisionMembers = []string{"claims", "publicKeyPem", "encoding", "coseHex"}
)

// classicMembersOnly is plainManifestEvidence / plainDecisionEvidence: a
// wrapper (an object with hybrid) whose receipt is an object holds only the
// classic record's members. Any other shape goes to the hybrid layer, which
// names it.
func classicMembersOnly(v jsVal, present bool, names []string) bool {
	if !present || v.kind != jsObj || !v.obj.has("hybrid") {
		return true
	}
	receipt, ok := v.obj.get("receipt")
	if !ok || receipt.kind != jsObj {
		return true
	}
	return onlyMembers(receipt.obj, names...)
}

// manifestPayloadOK is manifestFromCbor: a map whose description, amount,
// currency, acceptanceCriteriaHash and cancelCondition are text, expiresAtMs
// a uint, ap2MandateHash text or null, and payee, when present, text.
func manifestPayloadOK(payload []byte) error {
	m, err := decodeCbor(payload)
	if err != nil {
		return err
	}
	if m.kind != kindMap {
		return errors.New("cbor-map")
	}
	exp, ok := cborNumber(m, -70206)
	if !ok || !isUintClaim(exp) {
		return errors.New("manifest-exp")
	}
	if ap2, ok := mapInt(m, -70207); !ok || (ap2.kind != kindNull && ap2.kind != kindText) {
		return errors.New("manifest-tstr-or-null")
	}
	if payee, ok := mapInt(m, -70208); ok && payee.kind != kindText {
		return errors.New("manifest-payee")
	}
	for _, label := range []int64{-70201, -70202, -70203, -70204, -70205} {
		if _, ok := cborText(m, label); !ok {
			return errors.New("manifest-tstr")
		}
	}
	return nil
}

// verifyHybridManifestVector is verifyHybridManifest(e.manifest,
// p(c.policy)): the classic members, the wrapper, then both halves with a
// payload that decodes as the manifest claim set. The unsigned body,
// signature copy and publicKeyPem are not read.
func verifyHybridManifestVector(manifest jsVal, present bool, policy []*pinPair, cty string) *refusal {
	if !classicMembersOnly(manifest, present, signedManifestMembers) {
		return refuse("pq-suite-mismatch", "wrapper-members")
	}
	nested, pqHex, ref := hybridWrapper(manifest, present)
	if ref != nil {
		return ref
	}
	claims := func(payload []byte) *refusal {
		if manifestPayloadOK(payload) != nil {
			return refuse("pq-suite-mismatch", "claims")
		}
		return nil
	}
	_, ref = verifyRecordEnvelope(classicHexOf(nested), pqHex, cty, policy, claims)
	return ref
}

// decisionClaimNames are the decision record's claims in the order of their
// labels, -70501 to -70513.
var decisionClaimNames = []string{
	"decider", "subject", "requestHash", "policyHash", "inputsHash", "decision", "reasonCode",
	"ref", "effectHash", "timestampMs", "nonce", "prevRecordHash", "effectClass",
}

// decisionTextOrNull names the claims a decision record may state as null.
var decisionTextOrNull = map[string]bool{"inputsHash": true, "ref": true, "effectHash": true, "prevRecordHash": true, "effectClass": true}

// decisionPayloadClaims is decisionRecordFromCbor and
// assertDecisionRecordClaims: the signed value of each claim, by name.
func decisionPayloadClaims(payload []byte) (map[string]jsVal, error) {
	m, err := decodeCbor(payload)
	if err != nil {
		return nil, err
	}
	if m.kind != kindMap {
		return nil, errors.New("cbor-map")
	}
	out := map[string]jsVal{}
	for i, name := range decisionClaimNames {
		v, ok := mapInt(m, int64(-70501-i))
		switch {
		case name == "timestampMs":
			n, okN := cborNumber(m, -70510)
			if !okN || !isUintClaim(n) {
				return nil, errors.New("decision-record-timestamp")
			}
			out[name] = jsVal{kind: jsNum, n: n}
		case ok && v.kind == kindText:
			out[name] = jsVal{kind: jsStr, s: v.text}
		case ok && v.kind == kindNull && decisionTextOrNull[name]:
			out[name] = jsVal{kind: jsNull}
		default:
			return nil, errors.New("decision-record-tstr")
		}
	}
	isNull := func(name string) bool { return out[name].kind == jsNull }
	decision := out["decision"].s
	if decision != "allow" && decision != "deny" && decision != "defer" {
		return nil, errors.New("decision-record-decision")
	}
	for _, name := range []string{"requestHash", "policyHash", "inputsHash", "effectHash", "prevRecordHash"} {
		if !(isNull(name) && decisionTextOrNull[name]) && !hashText.MatchString(out[name].s) {
			return nil, errors.New("malformed-" + name)
		}
	}
	if decision == "allow" {
		if isNull("ref") || out["ref"].s == "" || isNull("effectHash") || isNull("effectClass") || out["effectClass"].s == "" {
			return nil, errors.New("allow-requires-effect")
		}
	} else if !isNull("effectHash") {
		return nil, errors.New("refusal-carries-effect-hash")
	}
	return out, nil
}

// sameScalar is `===` of a presented JSON value and a signed string, number,
// or null.
func sameScalar(a, b jsVal) bool {
	if a.kind != b.kind {
		return false
	}
	switch a.kind {
	case jsStr:
		return a.s == b.s
	case jsNum:
		return a.n == b.n
	case jsNull:
		return true
	}
	return false
}

// verifyHybridDecisionVector is verifyHybridDecisionRecord(e.record,
// p(c.policy)): the classic members, the wrapper, then both halves with the
// claims check: the payload is a decision record, and the presented claims
// are exactly its thirteen names, each equal to the signed value.
func verifyHybridDecisionVector(record jsVal, present bool, policy []*pinPair, cty string) *refusal {
	if !classicMembersOnly(record, present, signedDecisionMembers) {
		return refuse("pq-suite-mismatch", "wrapper-members")
	}
	nested, pqHex, ref := hybridWrapper(record, present)
	if ref != nil {
		return ref
	}
	claims := func(payload []byte) *refusal {
		refused := refuse("pq-suite-mismatch", "claims")
		signed, err := decisionPayloadClaims(payload)
		if err != nil {
			return refused
		}
		presented, ok := nested.get("claims")
		if !ok || presented.kind != jsObj || len(presented.obj.keys) != len(decisionClaimNames) {
			return refused
		}
		for _, name := range decisionClaimNames {
			v, ok := presented.obj.get(name)
			if !ok || !sameScalar(v, signed[name]) {
				return refused
			}
		}
		return nil
	}
	_, ref = verifyRecordEnvelope(classicHexOf(nested), pqHex, cty, policy, claims)
	return ref
}
