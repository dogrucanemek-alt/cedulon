package runner

import "encoding/hex"

// The dispute chains of v2 (part B2a). The issuer opens the dispute with a
// hybrid opening that names the payee and the recipient, and signs the
// hybrid disclosure record for the recipient; the recipient signs a hybrid
// retention statement bound to that record's classic octets. The caller pins
// the issuer and the payee as the opening's roots, the issuer as the record's
// policy, and the recipient as recipientPolicy. Each refused file changes one
// link of the positive chain, signed again where the change needs it.

// disputeChecks is the dispute chain's check table, in the design note's order.
var disputeChecks = []v2ReportCheck{
	{"positive.json", v2Report{ok: true, guarantee: "unconditional"}, ""},
	{"no-retention.json", v2Report{ok: true, guarantee: "conditional", warnings: []string{"recipient-retention-unstated"}}, ""},
	{"neg-opening-hash.json", refusedReport("opening-unverified"), "openingHash"},
	{"neg-recipient.json", refusedReport("recipient-not-party"), "recipient"},
	{"neg-opening-stripped.json", refusedReport("pq-signature-missing"), "pq-absent"},
	{"neg-retention-hash.json", refusedReport("retention-record-hash"), "disclosureHash"},
	{"neg-retention-signer.json", refusedReport("retention-signature"), "issuer-key-mismatch kid"},
	{"claims-exceed.json", v2Report{guarantee: "unconditional", findings: []string{"recipient-claims-exceed-check"}}, "claims payer"},
}

func writeDisputeChains(dir string, keys *v2Keys) error {
	issuer, recipient, other := keys.byName["issuer"], keys.byName["recipient"], keys.byName["other"]
	held := v2ReceiptHashes()
	caller := map[string]any{
		"heldReceiptHashes": held,
		"roots":             map[string]any{"issuer": policyRef("issuer"), "payee": policyRef("payee")},
		"policy":            policyRef("issuer"),
		"recipientPolicy":   policyRef("recipient"),
	}
	put := func(name string, evidence map[string]any) error {
		return writeVector(dir, name, "dispute", "verifyDisputeHybrid", evidence, caller)
	}
	signedOpening := func(c openingClaims) (map[string]any, []byte, error) {
		return signedForm(openingPayload(c), openingJSON(c), issuer, issuer, ctyDisputeOpening, plainClassic)
	}
	opening, openingCose, err := signedOpening(v2Opening(thumbOf(issuer), v2Parties(keys)))
	if err != nil {
		return err
	}
	disclosed := disclosureClaims{
		disputeID: v2DisputeID, recipient: thumbOf(recipient), receiptHashes: held, rows: v2Rows(held),
		createdMs: v2CreatedMs, retentionUntilMs: v2RetentionEnd, openingHash: hex.EncodeToString(sha256Sum(openingCose)),
	}
	record := func(c disclosureClaims) (map[string]any, []byte, error) {
		return signedRecord(disclosurePayload(c), disclosureJSON(c), issuer, issuer, ctyDisclosureRecord)
	}
	// retention is the recipient's statement for the claims, bound to the
	// record octets, with both halves signed by signer.
	retention := func(signer *v2Signer, claims []string, recordCose []byte) (map[string]any, error) {
		c := retentionStatement{
			thumbprint: thumbOf(recipient), disputeID: v2DisputeID, claims: claims,
			retentionUntilMs: v2RetentionEnd, checks: []string{"manifest-terms"}, disclosureHash: hex.EncodeToString(sha256Sum(recordCose)),
		}
		statement, _, err := signedForm(retentionPayload(c), retentionStatementJSON(c), signer, signer, ctyRecipientRetention, plainClassic)
		return statement, err
	}
	retained := []string{"amount", "payee"}
	chain := func(opening, record, statement any) map[string]any {
		evidence := map[string]any{"opening": opening, "disclosure": record}
		if statement != nil {
			evidence["retention"] = statement
		}
		return evidence
	}

	positive, positiveCose, err := record(disclosed)
	if err != nil {
		return err
	}
	statement, err := retention(recipient, retained, positiveCose)
	if err != nil {
		return err
	}
	if err := put("positive.json", chain(opening, positive, statement)); err != nil {
		return err
	}
	if err := put("no-retention.json", chain(opening, positive, nil)); err != nil {
		return err
	}

	// The record names the hash of another opening: the same issuer, the
	// recipient as its only party.
	_, otherOpeningCose, err := signedOpening(v2Opening(thumbOf(issuer), []string{thumbOf(recipient)}))
	if err != nil {
		return err
	}
	otherHash := disclosed
	otherHash.openingHash = hex.EncodeToString(sha256Sum(otherOpeningCose))
	otherRecord, otherRecordCose, err := record(otherHash)
	if err != nil {
		return err
	}
	otherStatement, err := retention(recipient, retained, otherRecordCose)
	if err != nil {
		return err
	}
	if err := put("neg-opening-hash.json", chain(opening, otherRecord, otherStatement)); err != nil {
		return err
	}

	// The record discloses to the `other` signer, which is neither a party,
	// the opener, nor an arbiter.
	stranger := disclosed
	stranger.recipient = thumbOf(other)
	strangerRecord, strangerCose, err := record(stranger)
	if err != nil {
		return err
	}
	strangerStatement, err := retention(recipient, retained, strangerCose)
	if err != nil {
		return err
	}
	if err := put("neg-recipient.json", chain(opening, strangerRecord, strangerStatement)); err != nil {
		return err
	}

	// The opening without its ML-DSA-87 half; the record's openingHash, over
	// the classic octets, still matches it.
	stripped := copyMap(opening)
	delete(stripped, "pqCoseHex")
	if err := put("neg-opening-stripped.json", chain(stripped, positive, statement)); err != nil {
		return err
	}

	// The statement is bound to the record of neg-opening-hash.json.
	wrongHash, err := retention(recipient, retained, otherRecordCose)
	if err != nil {
		return err
	}
	if err := put("neg-retention-hash.json", chain(opening, positive, wrongHash)); err != nil {
		return err
	}

	// The statement names the recipient, but the `other` pair signs both
	// halves; recipientPolicy pins the recipient only.
	wrongSigner, err := retention(other, retained, positiveCose)
	if err != nil {
		return err
	}
	if err := put("neg-retention-signer.json", chain(opening, positive, wrongSigner)); err != nil {
		return err
	}

	// The statement retains `payer`, which manifest-terms, the opening's
	// only check, does not read.
	exceeding, err := retention(recipient, []string{"amount", "payer"}, positiveCose)
	if err != nil {
		return err
	}
	return put("claims-exceed.json", chain(opening, positive, exceeding))
}
