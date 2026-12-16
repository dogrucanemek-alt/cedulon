package runner

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
)

// The single-record directories of v2: one positive file signed by the
// record's own pair and the changes of the design note's table,
// each signed again where the change needs it. `expected` is null here; the
// TypeScript reference writes it. node-positive.json, signed by the Node
// reference with a hedged ML-DSA-87 signature, is written by
// sign-node-vector.ts.

const (
	v2DisputeID    = "cedulon-pq-v2 dispute"
	v2IssuerID     = "cedulon-pq-v2 issuer"
	v2ErasedAtMs   = 1767225600000
	v2CreatedMs    = 1767225600000
	v2RetentionEnd = 1798761600000
)

// v2ReceiptHashes are the two listed receipts, sorted: SHA-256 of their labels.
func v2ReceiptHashes() []string {
	hashes := []string{
		hex.EncodeToString(seed("cedulon-pq-v2 receipt a")),
		hex.EncodeToString(seed("cedulon-pq-v2 receipt b")),
	}
	sort.Strings(hashes)
	return hashes
}

// v2Rows names two claims of the first receipt and one of the second.
func v2Rows(hashes []string) []claimRow {
	return []claimRow{{hash: hashes[0], names: []string{"amount", "payee"}}, {hash: hashes[1], names: []string{"amount"}}}
}

func thumbOf(s *v2Signer) string { return hex.EncodeToString(sha256Sum(s.edSPKI)) }

func textArray(list []string) []byte {
	items := make([][]byte, len(list))
	for i, s := range list {
		items[i] = encodeText(s)
	}
	return encodeArray(items)
}

func rowArray(rows []claimRow) []byte {
	items := make([][]byte, len(rows))
	for i, row := range rows {
		items[i] = encodeArray([][]byte{encodeText(row.hash), textArray(row.names)})
	}
	return encodeArray(items)
}

func rowsJSON(rows []claimRow) []any {
	out := make([]any, len(rows))
	for i, row := range rows {
		out[i] = map[string]any{"receiptHash": row.hash, "claims": row.names}
	}
	return out
}

func erasurePayload(c erasureClaims) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70901), textArray(c.receiptHashes)},
		{encodeInt(-70902), rowArray(c.rows)},
		{encodeInt(-70903), encodeInt(int64(c.erasedAtMs))},
		{encodeInt(-70904), encodeText(c.basis)},
		{encodeInt(-70905), encodeText(c.signer)},
	})
}

func erasureJSON(c erasureClaims) map[string]any {
	return map[string]any{
		"receiptHashes": c.receiptHashes, "claims": rowsJSON(c.rows),
		"erasedAtMs": int64(c.erasedAtMs), "basis": c.basis, "signer": c.signer,
	}
}

func disclosurePayload(c disclosureClaims) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70701), encodeText(c.disputeID)},
		{encodeInt(-70702), encodeText(c.recipient)},
		{encodeInt(-70703), textArray(c.receiptHashes)},
		{encodeInt(-70704), rowArray(c.rows)},
		{encodeInt(-70705), encodeInt(int64(c.createdMs))},
		{encodeInt(-70706), encodeInt(int64(c.retentionUntilMs))},
		{encodeInt(-70707), encodeText(c.openingHash)},
	})
}

func disclosureJSON(c disclosureClaims) map[string]any {
	return map[string]any{
		"disputeId": c.disputeID, "recipient": c.recipient, "receiptHashes": c.receiptHashes, "claims": rowsJSON(c.rows),
		"createdMs": int64(c.createdMs), "retentionUntilMs": int64(c.retentionUntilMs), "openingHash": c.openingHash,
	}
}

func openingPayload(c openingClaims) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70601), encodeText(c.disputeID)},
		{encodeInt(-70602), textArray(c.receiptHashes)},
		{encodeInt(-70603), encodeText(c.opener)},
		{encodeInt(-70604), textArray(c.parties)},
		{encodeInt(-70605), rowArray(c.rows)},
		{encodeInt(-70606), textArray(c.checks)},
	})
}

func openingJSON(c openingClaims) map[string]any {
	return map[string]any{
		"disputeId": c.disputeID, "receiptHashes": c.receiptHashes, "opener": c.opener,
		"parties": c.parties, "claims": rowsJSON(c.rows), "checks": c.checks,
	}
}

// classicObject is the classic member of a record or the opening: claims,
// the COSE_Sign1 hex, the signer's PEM, and the base64 signature copy.
func classicObject(claims map[string]any, classic []byte, signer *v2Signer, encoding bool) (map[string]any, error) {
	opened, err := openSign1(classic)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"claims":       claims,
		"coseHex":      hex.EncodeToString(classic),
		"publicKeyPem": signer.pins.Ed25519SpkiPem,
		"signature":    base64.StdEncoding.EncodeToString(opened.signature),
	}
	if encoding {
		out["encoding"] = "cose"
	}
	return out, nil
}

// classicForm builds a record's classic object from its presented claims,
// its COSE_Sign1 octets, and the signer of the classic half.
type classicForm func(claims map[string]any, classic []byte, signer *v2Signer) (map[string]any, error)

// withEncoding is the erasure and disclosure record form: the classic
// members and `encoding: "cose"`.
func withEncoding(claims map[string]any, classic []byte, signer *v2Signer) (map[string]any, error) {
	return classicObject(claims, classic, signer, true)
}

// signedRecord is one hybrid record: the classic half by ed, the PQ half by
// ml over the classic octets, both with content type cty.
func signedRecord(payload []byte, claims map[string]any, ed, ml *v2Signer, cty string) (map[string]any, []byte, error) {
	return signedForm(payload, claims, ed, ml, cty, withEncoding)
}

// signedForm is signedRecord with the classic object built by form.
func signedForm(payload []byte, claims map[string]any, ed, ml *v2Signer, cty string, form classicForm) (map[string]any, []byte, error) {
	classic, err := signClassic(ed.edPriv, ed.edSPKI, payload, cty)
	if err != nil {
		return nil, nil, err
	}
	pq, _, err := signPQ(ml.mlPriv, ml.mlSPKI, payload, classic, cty, algMLDSA87, [2]int64{algEd25519, algMLDSA87}, "")
	if err != nil {
		return nil, nil, err
	}
	receipt, err := form(claims, classic, ed)
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"hybrid": 1, "receipt": receipt, "pqCoseHex": hex.EncodeToString(pq)}, classic, nil
}

func policyRef(pins ...string) map[string]any {
	return map[string]any{"issuerId": v2IssuerID, "pins": pins}
}

func writeVector(dir, name, record, verify string, evidence, caller map[string]any) error {
	return writeJSON(filepath.Join(dir, name), map[string]any{
		"record":   record,
		"verify":   verify,
		"input":    map[string]any{"evidence": evidence, "caller": caller},
		"expected": nil,
	})
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// recordVariants are the changes the design note's table gives every record,
// from the positive record. signer names the pair that signs the record and
// that the caller pins; form builds its classic object; claimsMember is the
// member of that object that neg-claims.json changes. claimsFor builds the
// payload and the presented claims for a signer; evidence and caller build
// the file around the record.
type recordVariants struct {
	record, verify, cty  string
	signer, claimsMember string
	form                 classicForm
	claimsFor            func(s *v2Signer) ([]byte, map[string]any)
	evidence             func(record any) map[string]any
	caller               func(policy map[string]any) map[string]any
}

// put writes one file of the record around a record object.
func (rv recordVariants) put(dir, name string, record any, policy map[string]any) error {
	return writeVector(dir, name, rv.record, rv.verify, rv.evidence(record), rv.caller(policy))
}

// putSigned writes one file whose record is the payload and claims signed by
// the record's own pair, which the caller pins.
func (rv recordVariants) putSigned(dir, name string, keys *v2Keys, payload []byte, claims map[string]any) error {
	signer := keys.byName[rv.signer]
	record, _, err := signedForm(payload, claims, signer, signer, rv.cty, rv.form)
	if err != nil {
		return err
	}
	return rv.put(dir, name, record, policyRef(rv.signer))
}

func (rv recordVariants) write(dir string, keys *v2Keys) error {
	signer, other := keys.byName[rv.signer], keys.byName["other"]
	if signer == nil {
		return fmt.Errorf("%s: %q is not a v2 signer", rv.record, rv.signer)
	}
	payload, claims := rv.claimsFor(signer)
	positive, classic, err := signedForm(payload, claims, signer, signer, rv.cty, rv.form)
	if err != nil {
		return err
	}
	put := func(name string, record any, policy map[string]any) error { return rv.put(dir, name, record, policy) }
	issuerOnly := policyRef(rv.signer)
	if err := put("positive.json", positive, issuerOnly); err != nil {
		return err
	}
	absent := copyMap(positive)
	delete(absent, "pqCoseHex")
	if err := put("neg-pq-absent.json", absent, issuerOnly); err != nil {
		return err
	}
	empty := copyMap(positive)
	empty["pqCoseHex"] = ""
	if err := put("neg-pq-empty.json", empty, issuerOnly); err != nil {
		return err
	}
	if err := put("neg-legacy.json", positive["receipt"], issuerOnly); err != nil {
		return err
	}
	pqBytes, err := hex.DecodeString(positive["pqCoseHex"].(string))
	if err != nil {
		return err
	}
	pqBytes[len(pqBytes)-1] ^= 0x01
	changed := copyMap(positive)
	changed["pqCoseHex"] = hex.EncodeToString(pqBytes)
	if err := put("neg-pq-signature.json", changed, issuerOnly); err != nil {
		return err
	}
	receiptType, _, err := signedForm(payload, claims, signer, signer, ctyReceipt, rv.form)
	if err != nil {
		return err
	}
	if err := put("neg-content-type.json", receiptType, issuerOnly); err != nil {
		return err
	}
	badDigest := sha384(classic)
	badDigest[len(badDigest)-1] ^= 0x01
	pqDigest, _, err := signPQDigest(signer.mlPriv, signer.mlSPKI, payload, rv.cty, badDigest)
	if err != nil {
		return err
	}
	digest := copyMap(positive)
	digest["pqCoseHex"] = hex.EncodeToString(pqDigest)
	if err := put("neg-pair-digest.json", digest, issuerOnly); err != nil {
		return err
	}
	otherPayload, otherClaims := rv.claimsFor(other)
	unpinned, _, err := signedForm(otherPayload, otherClaims, other, other, rv.cty, rv.form)
	if err != nil {
		return err
	}
	if err := put("neg-unpinned-pair.json", unpinned, issuerOnly); err != nil {
		return err
	}
	mixed, _, err := signedForm(payload, claims, signer, other, rv.cty, rv.form)
	if err != nil {
		return err
	}
	if err := put("neg-mixed-pair.json", mixed, policyRef(rv.signer, "other")); err != nil {
		return err
	}
	// The presented claims carry a member the signed payload does not.
	unsigned := copyMap(claims)
	unsigned["unsigned"] = "not in the signed payload"
	presented := copyMap(positive)
	receipt := copyMap(positive["receipt"].(map[string]any))
	receipt[rv.claimsMember] = unsigned
	presented["receipt"] = receipt
	return put("neg-claims.json", presented, issuerOnly)
}

func erasureVariants() recordVariants {
	hashes := v2ReceiptHashes()
	claimsOf := func(c erasureClaims) ([]byte, map[string]any) { return erasurePayload(c), erasureJSON(c) }
	return recordVariants{
		record: "erasure-record", verify: "verifyErasureRecord", cty: ctyErasureRecord,
		signer: "issuer", claimsMember: "claims", form: withEncoding,
		claimsFor: func(s *v2Signer) ([]byte, map[string]any) {
			return claimsOf(erasureClaims{receiptHashes: hashes, rows: v2Rows(hashes), erasedAtMs: v2ErasedAtMs, basis: "subject-request", signer: thumbOf(s)})
		},
		evidence: func(record any) map[string]any { return map[string]any{"record": record} },
		caller: func(policy map[string]any) map[string]any {
			return map[string]any{"issuerRoots": []string{"issuer"}, "policy": policy}
		},
	}
}

func writeErasureRecords(dir string, keys *v2Keys) error {
	rv := erasureVariants()
	if err := rv.write(dir, keys); err != nil {
		return err
	}
	issuer := keys.byName["issuer"]
	hashes := v2ReceiptHashes()
	unsorted := erasureClaims{receiptHashes: []string{hashes[1], hashes[0]}, rows: v2Rows(hashes), erasedAtMs: v2ErasedAtMs, basis: "subject-request", signer: thumbOf(issuer)}
	payload, claims := erasurePayload(unsorted), erasureJSON(unsorted)
	record, _, err := signedRecord(payload, claims, issuer, issuer, ctyErasureRecord)
	if err != nil {
		return err
	}
	return writeVector(dir, "neg-unsorted.json", rv.record, rv.verify, rv.evidence(record), rv.caller(policyRef("issuer")))
}

// v2Disclosure is the disclosure the disclosure-record files carry: the
// classic opening the issuer signs, naming the recipient as its party, and
// the claims of the record the issuer signs for the recipient.
func v2Disclosure(keys *v2Keys) (map[string]any, disclosureClaims, error) {
	issuer, recipient := keys.byName["issuer"], keys.byName["recipient"]
	hashes := v2ReceiptHashes()
	opening := openingClaims{disputeID: v2DisputeID, receiptHashes: hashes, opener: thumbOf(issuer), parties: []string{thumbOf(recipient)}, rows: v2Rows(hashes), checks: []string{"manifest-terms"}}
	openingCose, err := signClassic(issuer.edPriv, issuer.edSPKI, openingPayload(opening), ctyDisputeOpening)
	if err != nil {
		return nil, disclosureClaims{}, err
	}
	openingObj, err := classicObject(openingJSON(opening), openingCose, issuer, false)
	if err != nil {
		return nil, disclosureClaims{}, err
	}
	disclosure := disclosureClaims{
		disputeID: v2DisputeID, recipient: thumbOf(recipient), receiptHashes: hashes, rows: v2Rows(hashes),
		createdMs: v2CreatedMs, retentionUntilMs: v2RetentionEnd, openingHash: hex.EncodeToString(sha256Sum(openingCose)),
	}
	return openingObj, disclosure, nil
}

// writeDisclosureRecords writes the disclosure-record files. The issuer opens
// the dispute and signs the record; the recipient is the party it names and
// the payee root.
func writeDisclosureRecords(dir string, keys *v2Keys) error {
	issuer := keys.byName["issuer"]
	hashes := v2ReceiptHashes()
	openingObj, disclosure, err := v2Disclosure(keys)
	if err != nil {
		return err
	}
	roots := func(issuerRoot string) map[string]any {
		return map[string]any{"issuer": []string{issuerRoot}, "payee": []string{"recipient"}, "arbiter": []string{}}
	}
	callerWith := func(policy map[string]any, issuerRoot string, held []string) map[string]any {
		return map[string]any{"policy": policy, "roots": roots(issuerRoot), "heldReceiptHashes": held}
	}
	rv := recordVariants{
		record: "disclosure-record", verify: "verifyDisclosureRecord", cty: ctyDisclosureRecord,
		signer: "issuer", claimsMember: "claims", form: withEncoding,
		claimsFor: func(*v2Signer) ([]byte, map[string]any) {
			return disclosurePayload(disclosure), disclosureJSON(disclosure)
		},
		evidence: func(record any) map[string]any { return map[string]any{"record": record, "opening": openingObj} },
		caller:   func(policy map[string]any) map[string]any { return callerWith(policy, "issuer", hashes) },
	}
	if err := rv.write(dir, keys); err != nil {
		return err
	}
	positive, _, err := signedRecord(disclosurePayload(disclosure), disclosureJSON(disclosure), issuer, issuer, ctyDisclosureRecord)
	if err != nil {
		return err
	}
	issuerOnly := policyRef("issuer")
	if err := writeVector(dir, "neg-no-opening.json", rv.record, rv.verify, map[string]any{"record": positive}, callerWith(issuerOnly, "issuer", hashes)); err != nil {
		return err
	}
	if err := writeVector(dir, "neg-other-roots.json", rv.record, rv.verify, rv.evidence(positive), callerWith(issuerOnly, "other", hashes)); err != nil {
		return err
	}
	return writeVector(dir, "neg-unheld.json", rv.record, rv.verify, rv.evidence(positive), callerWith(issuerOnly, "issuer", []string{}))
}
