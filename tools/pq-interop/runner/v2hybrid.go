package runner

import (
	"encoding/hex"
	"sort"
)

// The dispute-opening, recipient-retention, manifest and decision-record
// directories of v2: the records parts A1, A3 and A5 made hybrid, each in the
// wrapper form, signed by the record's own pair. Each directory holds the
// changes of the design note's table; the dispute opening adds its two
// record-specific files. `expected` is null here; the TypeScript reference
// writes it.

const (
	v2ManifestExpiresAtMs = 1798761600000
	v2DecisionTimestampMs = 1767225600000
)

// labelHex is lowercase hex SHA-256 of a label: a hash claim the files state.
func labelHex(label string) string { return hex.EncodeToString(seed(label)) }

// plainClassic is the classic dispute opening and retention statement form:
// claims, the COSE_Sign1 hex, the signer's PEM, and the signature copy, with
// no `encoding` member, which the dispute verifiers refuse.
func plainClassic(claims map[string]any, classic []byte, signer *v2Signer) (map[string]any, error) {
	return classicObject(claims, classic, signer, false)
}

// v2Parties are the opening's parties, sorted: the payee and the recipient.
func v2Parties(keys *v2Keys) []string {
	parties := []string{thumbOf(keys.byName["payee"]), thumbOf(keys.byName["recipient"])}
	sort.Strings(parties)
	return parties
}

func v2Opening(opener string, parties []string) openingClaims {
	hashes := v2ReceiptHashes()
	return openingClaims{disputeID: v2DisputeID, receiptHashes: hashes, opener: opener, parties: parties, rows: v2Rows(hashes), checks: []string{"manifest-terms"}}
}

// writeDisputeOpenings writes the dispute-opening files. The issuer opens the
// dispute; the caller's roots are the issuer's pair and the payee's, so a
// pair neither pins is refused after both roots were tried.
func writeDisputeOpenings(dir string, keys *v2Keys) error {
	parties := v2Parties(keys)
	held := v2ReceiptHashes()
	rv := recordVariants{
		record: "dispute-opening", verify: "verifyHybridDisputeOpening", cty: ctyDisputeOpening,
		signer: "issuer", claimsMember: "claims", form: plainClassic,
		claimsFor: func(s *v2Signer) ([]byte, map[string]any) {
			c := v2Opening(thumbOf(s), parties)
			return openingPayload(c), openingJSON(c)
		},
		evidence: func(record any) map[string]any { return map[string]any{"opening": record} },
		caller: func(policy map[string]any) map[string]any {
			return map[string]any{"roots": map[string]any{"issuer": policy, "payee": policyRef("payee")}, "heldReceiptHashes": held}
		},
	}
	if err := rv.write(dir, keys); err != nil {
		return err
	}
	issuer := thumbOf(keys.byName["issuer"])
	unsorted := v2Opening(issuer, []string{parties[1], parties[0]})
	if err := rv.putSigned(dir, "neg-parties-unsorted.json", keys, openingPayload(unsorted), openingJSON(unsorted)); err != nil {
		return err
	}
	// The issuer's pair signs an opening whose opener is the payee.
	opener := v2Opening(thumbOf(keys.byName["payee"]), parties)
	return rv.putSigned(dir, "neg-opener.json", keys, openingPayload(opener), openingJSON(opener))
}

// retentionPayload and retentionStatementJSON are the retention statement's
// signed payload (labels -70801..-70806) and its presented claims.
func retentionPayload(c retentionStatement) []byte {
	return encodeMap([][2][]byte{
		{encodeInt(-70801), encodeText(c.thumbprint)},
		{encodeInt(-70802), encodeText(c.disputeID)},
		{encodeInt(-70803), textArray(c.claims)},
		{encodeInt(-70804), encodeInt(int64(c.retentionUntilMs))},
		{encodeInt(-70805), textArray(c.checks)},
		{encodeInt(-70806), encodeText(c.disclosureHash)},
	})
}

func retentionStatementJSON(c retentionStatement) map[string]any {
	return map[string]any{
		"thumbprint": c.thumbprint, "disputeId": c.disputeID, "claims": c.claims,
		"retentionUntilMs": int64(c.retentionUntilMs), "checks": c.checks, "disclosureHash": c.disclosureHash,
	}
}

// writeRecipientRetentions writes the recipient-retention files. The
// recipient states its retention of the claims the disclosure record of
// disclosure-record/positive.json discloses, bound to that record's classic
// octets; its own pair signs the statement and the caller pins it.
func writeRecipientRetentions(dir string, keys *v2Keys) error {
	issuer := keys.byName["issuer"]
	_, disclosed, err := v2Disclosure(keys)
	if err != nil {
		return err
	}
	disclosure, disclosureCose, err := signedRecord(disclosurePayload(disclosed), disclosureJSON(disclosed), issuer, issuer, ctyDisclosureRecord)
	if err != nil {
		return err
	}
	disclosureHash := hex.EncodeToString(sha256Sum(disclosureCose))
	rv := recordVariants{
		record: "recipient-retention", verify: "verifyHybridRecipientRetention", cty: ctyRecipientRetention,
		signer: "recipient", claimsMember: "claims", form: plainClassic,
		claimsFor: func(s *v2Signer) ([]byte, map[string]any) {
			c := retentionStatement{
				thumbprint: thumbOf(s), disputeID: v2DisputeID, claims: []string{"amount", "payee"},
				retentionUntilMs: v2RetentionEnd, checks: []string{"manifest-terms"}, disclosureHash: disclosureHash,
			}
			return retentionPayload(c), retentionStatementJSON(c)
		},
		evidence: func(record any) map[string]any { return map[string]any{"statement": record, "disclosure": disclosure} },
		caller:   func(policy map[string]any) map[string]any { return map[string]any{"recipientPolicy": policy} },
	}
	return rv.write(dir, keys)
}

// manifestForm is the SignedManifest form: the presented body, the signature
// copy, the PEM, `encoding: "cose"`, and the COSE_Sign1 hex.
func manifestForm(body map[string]any, classic []byte, signer *v2Signer) (map[string]any, error) {
	out, err := classicObject(body, classic, signer, true)
	if err != nil {
		return nil, err
	}
	delete(out, "claims")
	out["body"] = body
	return out, nil
}

// v2ManifestTerms are the manifest's terms: no AP2 mandate (CBOR null in the
// payload, left out of the presented body) and no payee.
func v2ManifestTerms() ([]byte, map[string]any) {
	description, amount, currency, cancel := "cedulon-pq-v2 manifest", "2", "EUR", "cedulon-pq-v2 cancel condition"
	acceptance := labelHex("cedulon-pq-v2 acceptance criteria")
	payload := encodeMap([][2][]byte{
		{encodeInt(-70201), encodeText(description)},
		{encodeInt(-70202), encodeText(amount)},
		{encodeInt(-70203), encodeText(currency)},
		{encodeInt(-70204), encodeText(acceptance)},
		{encodeInt(-70205), encodeText(cancel)},
		{encodeInt(-70206), encodeInt(v2ManifestExpiresAtMs)},
		{encodeInt(-70207), encodeNull()},
	})
	body := map[string]any{
		"description": description, "amount": amount, "currency": currency,
		"acceptanceCriteriaHash": acceptance, "cancelCondition": cancel, "expiresAtMs": int64(v2ManifestExpiresAtMs),
	}
	return payload, body
}

// writeManifests writes the manifest files, signed by the manifest issuer's
// pair. The terms name no signer, so the other pair signs the same terms.
func writeManifests(dir string, keys *v2Keys) error {
	rv := recordVariants{
		record: "manifest", verify: "verifyHybridManifest", cty: ctyManifest,
		signer: "manifest", claimsMember: "body", form: manifestForm,
		claimsFor: func(*v2Signer) ([]byte, map[string]any) { return v2ManifestTerms() },
		evidence:  func(record any) map[string]any { return map[string]any{"manifest": record} },
		caller:    func(policy map[string]any) map[string]any { return map[string]any{"policy": policy} },
	}
	return rv.write(dir, keys)
}

// decisionForm is the SignedDecisionRecord form: claims, the PEM,
// `encoding: "cose"`, and the COSE_Sign1 hex, with no signature copy.
func decisionForm(claims map[string]any, classic []byte, signer *v2Signer) (map[string]any, error) {
	out, err := classicObject(claims, classic, signer, true)
	if err != nil {
		return nil, err
	}
	delete(out, "signature")
	return out, nil
}

// v2Decision is an allow decision by the named decider: its payload (labels
// -70501..-70513) and its thirteen presented claims, null where unset.
func v2Decision(decider string) ([]byte, map[string]any) {
	subject, reason, ref, nonce, class := "cedulon-pq-v2 subject", "policy-allow", "cedulon-pq-v2 effect ref", "cedulon-pq-v2 decision nonce", "payment"
	request, policy, effect := labelHex("cedulon-pq-v2 request"), labelHex("cedulon-pq-v2 policy"), labelHex("cedulon-pq-v2 effect")
	payload := encodeMap([][2][]byte{
		{encodeInt(-70501), encodeText(decider)},
		{encodeInt(-70502), encodeText(subject)},
		{encodeInt(-70503), encodeText(request)},
		{encodeInt(-70504), encodeText(policy)},
		{encodeInt(-70505), encodeNull()},
		{encodeInt(-70506), encodeText("allow")},
		{encodeInt(-70507), encodeText(reason)},
		{encodeInt(-70508), encodeText(ref)},
		{encodeInt(-70509), encodeText(effect)},
		{encodeInt(-70510), encodeInt(v2DecisionTimestampMs)},
		{encodeInt(-70511), encodeText(nonce)},
		{encodeInt(-70512), encodeNull()},
		{encodeInt(-70513), encodeText(class)},
	})
	claims := map[string]any{
		"decider": decider, "subject": subject, "requestHash": request, "policyHash": policy, "inputsHash": nil,
		"decision": "allow", "reasonCode": reason, "ref": ref, "effectHash": effect, "timestampMs": int64(v2DecisionTimestampMs),
		"nonce": nonce, "prevRecordHash": nil, "effectClass": class,
	}
	return payload, claims
}

// writeDecisionRecords writes the decision-record files, signed by the
// decider's pair; the decider claim is the thumbprint of the signing pair's
// Ed25519 key.
func writeDecisionRecords(dir string, keys *v2Keys) error {
	rv := recordVariants{
		record: "decision-record", verify: "verifyHybridDecisionRecord", cty: ctyDecisionRecord,
		signer: "decider", claimsMember: "claims", form: decisionForm,
		claimsFor: func(s *v2Signer) ([]byte, map[string]any) { return v2Decision(thumbOf(s)) },
		evidence:  func(record any) map[string]any { return map[string]any{"record": record} },
		caller:    func(policy map[string]any) map[string]any { return map[string]any{"policy": policy} },
	}
	return rv.write(dir, keys)
}
