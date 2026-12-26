package runner

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// v3 audit files of interop/pq/v3. Go writes the envelopes; the TypeScript
// reference runs the audits and writes expected.

const (
	v3RecordAuditClassic = "range-audit-classic"
	v3RecordAuditSha512  = "range-audit-sha512"
	v3VerifyAudit        = "audit"
	v3VerifyAuditHybrid  = "auditHybrid"
	v3AuditFileMessage   = "the file is an audit file which the TypeScript reference runs"
)

type v3AuditCheck struct {
	file        string
	record      string
	description string
	result      string
}

// v3AuditChecks is the generator source for the nine audit files and the
// Audits table of PROVENANCE.md. Go does not run the audits.
var v3AuditChecks = []v3AuditCheck{
	{file: "neg-anchor-count.json", record: v3RecordAuditSha512, description: "range-start-full with no anchor records", result: `{"ok":false,"findings":[{"code":"checkpoint-total-mismatch","id":"anchor-count"},{"code":"checkpoint-total-mismatch","id":"anchor"},{"code":"checkpoint-head-mismatch","id":"anchor-head"}],"warnings":[],"guarantee":"conditional","anchorCoverage":"failed"}`},
	{file: "neg-no-effect.json", record: v3RecordAuditSha512, description: "range-start without extract, trust, or settlements", result: `{"ok":false,"findings":[{"code":"decision-without-effect","id":"cedulon-pq-v3-t-nonce"}],"warnings":[{"code":"unauthenticated-extract","id":"extract"}],"guarantee":"conditional","anchorCoverage":"passed"}`},
	{file: "neg-range-start.json", record: v3RecordAuditSha512, description: "range-start with prevRecordHash equal to the SHA-512 of c-0", result: `{"ok":false,"findings":[{"code":"receipt-chain-break","id":"cedulon-pq-v3-t-nonce"}],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}`},
	{file: "range-start-epoch0-full.json", record: v3RecordAuditSha512, description: "range 1 from k-t-epoch0-full with c-0 and c-last as anchor records", result: `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}`},
	{file: "range-start-full-unpinned.json", record: v3RecordAuditSha512, description: "range-start-full without an anchorIssuer pin", result: `{"ok":true,"findings":[],"warnings":[{"code":"unauthenticated-issuer","id":"anchorRecords"}],"guarantee":"conditional","anchorCoverage":"passed"}`},
	{file: "range-start-full.json", record: v3RecordAuditSha512, description: "range 1 from k-t-full with c-last as the anchor record", result: `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}`},
	{file: "range-start-genesis.json", record: v3RecordAuditSha512, description: "range 1 of the ledger that starts at t-genesis, from k-t-epoch0", result: `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}`},
	{file: "range-start.json", record: v3RecordAuditSha512, description: "range 1 from empty k-t with prevRecordHash equal to the SHA-512 of c-last", result: `{"ok":true,"findings":[],"warnings":[],"guarantee":"unconditional","anchorCoverage":"passed"}`},
	{file: "range0-tail.json", record: v3RecordAuditClassic, description: "classic audit of c-0 and c-last under k-last-short", result: `{"ok":false,"findings":[{"code":"window-coverage","id":"cedulon-pq-v3-c-last-nonce"}],"warnings":[{"code":"unauthenticated-extract","id":"extract"}],"guarantee":"conditional"}`},
}

func v3ProfileRef() map[string]any {
	return map[string]any{"$ref": "DECISION_PROFILE"}
}

func v3HybridPolicyConfig(issuer *v2Signer) map[string]any {
	pair := map[string]any{
		"ed25519Spki": issuer.pins.Ed25519SpkiPem,
		"mlDsa87Spki": issuer.pins.MlDsa87SpkiPem,
	}
	return map[string]any{
		"mode":            "hybrid",
		"issuerId":        v3IssuerID,
		"receiptPairs":    []any{pair},
		"checkpointPairs": []any{copyMap(pair)},
	}
}

func v3PinnedRecords(classic *v2Signer) map[string]any {
	return map[string]any{
		"identity":     "sha512",
		"anchorIssuer": map[string]any{"publicKeyPem": classic.pins.Ed25519SpkiPem},
	}
}

func v3UnpinnedRecords() map[string]any {
	return map[string]any{"identity": "sha512"}
}

func sha512OfCoseHex(coseHex string) (string, error) {
	raw, err := hex.DecodeString(coseHex)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sha512Sum(raw)), nil
}

func hybridClassicCoseHex(wrapper map[string]any, nested string) (string, error) {
	obj, ok := wrapper[nested].(map[string]any)
	if !ok {
		return "", fmt.Errorf("hybrid wrapper missing %s", nested)
	}
	hexText, ok := obj["coseHex"].(string)
	if !ok {
		return "", fmt.Errorf("hybrid wrapper %s missing coseHex", nested)
	}
	return hexText, nil
}

func hybridEpoch(wrapper map[string]any) (int64, error) {
	cp, ok := wrapper["checkpoint"].(map[string]any)
	if !ok {
		return 0, fmt.Errorf("hybrid checkpoint missing checkpoint")
	}
	claims, ok := cp["claims"].(map[string]any)
	if !ok {
		return 0, fmt.Errorf("hybrid checkpoint missing claims")
	}
	switch v := claims["epoch"].(type) {
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("hybrid checkpoint epoch type %T", claims["epoch"])
	}
}

func makeV3K1(anchor, record map[string]any, issuer *v2Signer) (map[string]any, error) {
	epoch, err := hybridEpoch(anchor)
	if err != nil {
		return nil, err
	}
	anchorHex, err := hybridClassicCoseHex(anchor, "checkpoint")
	if err != nil {
		return nil, err
	}
	recordHex, err := hybridClassicCoseHex(record, "receipt")
	if err != nil {
		return nil, err
	}
	prev, err := sha512OfCoseHex(anchorHex)
	if err != nil {
		return nil, err
	}
	head, err := sha512OfCoseHex(recordHex)
	if err != nil {
		return nil, err
	}
	claims := map[string]any{
		"epoch":              epoch + 1,
		"startMs":            int64(v3TTimestampMs),
		"endMs":              int64(v3ExtractEndMs),
		"receiptCount":       int64(1),
		"chainHeadHash":      head,
		"totals":             map[string]string{"allow": "1", "deny": "0", "defer": "0"},
		"prevCheckpointHash": prev,
	}
	k1, _, err := signHybridCheckpointV3(claims, issuer)
	return k1, err
}

func v3ExtractBody(extract map[string]any) (map[string]any, error) {
	body, ok := extract["body"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("extract missing body")
	}
	return body, nil
}

func v3TrustFromExtract(extractSigner *v2Signer, body map[string]any) map[string]any {
	return map[string]any{
		"publicKeyPem":  extractSigner.pins.Ed25519SpkiPem,
		"windowStartMs": body["windowStartMs"],
		"windowEndMs":   body["windowEndMs"],
		"accountId":     body["deciderId"],
		"railId":        body["channelId"],
	}
}

func writeV3AuditVector(dir, name, record, verify string, input map[string]any) error {
	return writeJSON(filepath.Join(dir, name), map[string]any{
		"record":   record,
		"verify":   verify,
		"input":    input,
		"expected": nil,
	})
}

func v3Sha512Call(inner, policy, records map[string]any) map[string]any {
	return map[string]any{
		"input":   inner,
		"policy":  policy,
		"records": records,
	}
}

func v3Range1Inner(receipt, k1, anchor map[string]any, anchorRecords []any, prev any, extract any, settlements []any, trust any) map[string]any {
	inner := map[string]any{
		"profile":          v3ProfileRef(),
		"receipts":         []any{receipt},
		"checkpoints":      []any{k1},
		"anchorCheckpoint": anchor,
		"anchorRecords":    anchorRecords,
		"prevRecordHash":   prev,
		"settlements":      settlements,
	}
	if extract != nil {
		inner["extract"] = extract
	}
	if trust != nil {
		inner["trust"] = trust
	}
	return inner
}

func writeV3AuditObjects(out string, keys *v3Keys) error {
	l, err := buildV3Ledger(keys)
	if err != nil {
		return err
	}
	classic := keys.byName["classic"]
	issuer := keys.byName["issuer"]
	extractSigner := keys.byName["extract"]
	policy := v3HybridPolicyConfig(issuer)
	pinned := v3PinnedRecords(classic)
	unpinned := v3UnpinnedRecords()

	body, err := v3ExtractBody(l.xT)
	if err != nil {
		return err
	}
	trust := v3TrustFromExtract(extractSigner, body)
	row := []any{l.xTEffectRow}

	k1KT, err := makeV3K1(l.kT, l.t, issuer)
	if err != nil {
		return err
	}
	k1KTFull, err := makeV3K1(l.kTFull, l.t, issuer)
	if err != nil {
		return err
	}
	k1Epoch0Full, err := makeV3K1(l.kTEpoch0Full, l.t, issuer)
	if err != nil {
		return err
	}
	k1Genesis, err := makeV3K1(l.kTEpoch0, l.tGenesis, issuer)
	if err != nil {
		return err
	}

	if err := writeV3AuditVector(out, "range0-tail.json", v3RecordAuditClassic, v3VerifyAudit, map[string]any{
		"input": map[string]any{
			"profile":     v3ProfileRef(),
			"receipts":    []any{l.c0, l.cLast},
			"checkpoints": []any{l.kLastShort},
			"issuerTrust": map[string]any{"publicKeyPem": classic.pins.Ed25519SpkiPem},
			"settlements": []any{},
		},
	}); err != nil {
		return err
	}

	rangeStart := v3Range1Inner(l.t, k1KT, l.kT, []any{}, l.cLastSha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "range-start.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(rangeStart, policy, pinned)); err != nil {
		return err
	}

	rangeStartFull := v3Range1Inner(l.t, k1KTFull, l.kTFull, []any{l.cLast}, l.cLastSha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "range-start-full.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(rangeStartFull, policy, pinned)); err != nil {
		return err
	}

	epoch0Full := v3Range1Inner(l.t, k1Epoch0Full, l.kTEpoch0Full, []any{l.c0, l.cLast}, l.cLastSha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "range-start-epoch0-full.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(epoch0Full, policy, pinned)); err != nil {
		return err
	}

	genesis := v3Range1Inner(l.tGenesis, k1Genesis, l.kTEpoch0, []any{}, nil, l.xT, row, trust)
	if err := writeV3AuditVector(out, "range-start-genesis.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(genesis, policy, unpinned)); err != nil {
		return err
	}

	unpinnedFull := v3Range1Inner(l.t, k1KTFull, l.kTFull, []any{l.cLast}, l.cLastSha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "range-start-full-unpinned.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(unpinnedFull, policy, unpinned)); err != nil {
		return err
	}

	negStart := v3Range1Inner(l.t, k1KT, l.kT, []any{}, l.c0Sha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "neg-range-start.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(negStart, policy, pinned)); err != nil {
		return err
	}

	negCount := v3Range1Inner(l.t, k1KTFull, l.kTFull, []any{}, l.cLastSha512, l.xT, row, trust)
	if err := writeV3AuditVector(out, "neg-anchor-count.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(negCount, policy, pinned)); err != nil {
		return err
	}

	negEffect := v3Range1Inner(l.t, k1KT, l.kT, []any{}, l.cLastSha512, nil, []any{}, nil)
	if err := writeV3AuditVector(out, "neg-no-effect.json", v3RecordAuditSha512, v3VerifyAuditHybrid, v3Sha512Call(negEffect, policy, pinned)); err != nil {
		return err
	}
	return nil
}

// v3IsAuditFile reports a v3 audit vector by its record and envelope, not by
// its file name.
func v3IsAuditFile(raw []byte) bool {
	root, err := parsePresented(raw)
	if err != nil || root.kind != jsObj {
		return false
	}
	rec, ok := root.obj.get("record")
	if !ok || rec.kind != jsStr {
		return false
	}
	if rec.s != v3RecordAuditSha512 && rec.s != v3RecordAuditClassic {
		return false
	}
	input, ok := root.obj.get("input")
	if !ok || input.kind != jsObj {
		return false
	}
	inner, ok := input.obj.get("input")
	return ok && inner.kind == jsObj
}

func v3AuditFileAt(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return v3IsAuditFile(raw)
}
