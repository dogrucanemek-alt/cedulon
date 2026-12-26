package runner

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// v3: the SHA-512 profile reference vectors under interop/pq/v3.
// Every key is derived from SHA-256 of a `cedulon-pq-v3` label; no key of v2
// is reused. All signatures are deterministic Ed25519 and FIPS 204
// deterministic ML-DSA-87.

var v3Signers = []string{"classic", "issuer", "recovery", "extract"}

func v3EdLabel(signer string) string { return "cedulon-pq-v3 " + signer + " ed25519 seed" }
func v3MLLabel(signer string) string { return "cedulon-pq-v3 " + signer + " ml-dsa-87 seed" }

const (
	v3IssuerID   = "cedulon-pq-v3 issuer"
	v3RecoveryID = "cedulon-pq-v3 recovery"

	v3C0TimestampMs       = 1767225600000
	v3CLastTimestampMs    = 1767225601000
	v3KLastEndMs          = 1767225602000
	v3TTimestampMs        = 1767225603000
	v3RotationTimestampMs = 1767225604000
	v3ExtractEndMs        = 1767225605000

	v3TransitionKind = "verax.hybrid-sha512"
)

type v3Keys struct {
	signers []*v2Signer
	byName  map[string]*v2Signer
}

// deriveV3Keys derives the v3 signer pairs from `cedulon-pq-v3` labels.
func deriveV3Keys() (*v3Keys, error) {
	keys := &v3Keys{byName: map[string]*v2Signer{}}
	seenEd := map[string]string{}
	seenML := map[string]string{}
	for _, name := range v3Signers {
		edPriv := ed25519.NewKeyFromSeed(seed(v3EdLabel(name)))
		edPub := edPriv.Public().(ed25519.PublicKey)
		edSPKI, err := ed25519SPKI(edPub)
		if err != nil {
			return nil, fmt.Errorf("v3 %s ed25519: %w", name, err)
		}
		mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed(v3MLLabel(name)))
		if err != nil {
			return nil, fmt.Errorf("v3 %s ml-dsa-87: %w", name, err)
		}
		mlSPKIBytes, err := mlSPKI(mldsa.MLDSA87(), mlPriv.PublicKey().Bytes())
		if err != nil {
			return nil, fmt.Errorf("v3 %s ml-dsa-87: %w", name, err)
		}
		if len(mlSPKIBytes) != mlDSA87SPKI {
			return nil, fmt.Errorf("v3 %s ml-dsa-87 SPKI length", name)
		}
		edHex := hex.EncodeToString(edSPKI)
		mlHex := hex.EncodeToString(mlSPKIBytes)
		if prev, dup := seenEd[edHex]; dup {
			return nil, fmt.Errorf("v3 signers %s and %s share an Ed25519 key", prev, name)
		}
		if prev, dup := seenML[mlHex]; dup {
			return nil, fmt.Errorf("v3 signers %s and %s share an ML-DSA-87 key", prev, name)
		}
		seenEd[edHex] = name
		seenML[mlHex] = name
		s := &v2Signer{
			name:   name,
			edPriv: edPriv,
			edPub:  edPub,
			edSPKI: edSPKI,
			mlPriv: mlPriv,
			mlSPKI: mlSPKIBytes,
			pins:   pinsJSON{Ed25519SpkiPem: pemPublic(edSPKI), MlDsa87SpkiPem: pemPublic(mlSPKIBytes)},
		}
		keys.signers = append(keys.signers, s)
		keys.byName[name] = s
	}
	return keys, nil
}

func v3Hash256(label string) string { return hex.EncodeToString(seed(label)) }
func v3Hash512(label string) string { return hex.EncodeToString(sha512Sum([]byte(label))) }

func decisionCbor(c map[string]any) []byte {
	encStrOrNull := func(v any) []byte {
		if v == nil {
			return encodeNull()
		}
		return encodeText(v.(string))
	}
	return encodeMap([][2][]byte{
		{encodeInt(-70501), encodeText(c["decider"].(string))},
		{encodeInt(-70502), encodeText(c["subject"].(string))},
		{encodeInt(-70503), encodeText(c["requestHash"].(string))},
		{encodeInt(-70504), encodeText(c["policyHash"].(string))},
		{encodeInt(-70505), encStrOrNull(c["inputsHash"])},
		{encodeInt(-70506), encodeText(c["decision"].(string))},
		{encodeInt(-70507), encodeText(c["reasonCode"].(string))},
		{encodeInt(-70508), encStrOrNull(c["ref"])},
		{encodeInt(-70509), encStrOrNull(c["effectHash"])},
		{encodeInt(-70510), encodeInt(c["timestampMs"].(int64))},
		{encodeInt(-70511), encodeText(c["nonce"].(string))},
		{encodeInt(-70512), encStrOrNull(c["prevRecordHash"])},
		{encodeInt(-70513), encStrOrNull(c["effectClass"])},
	})
}

func checkpointCborSha512(c map[string]any) []byte {
	encStrOrNull := func(v any) []byte {
		if v == nil {
			return encodeNull()
		}
		return encodeText(v.(string))
	}
	var totalsVal []byte
	if c["totals"] == nil {
		totalsVal = encodeNull()
	} else {
		tm := c["totals"].(map[string]string)
		kvs := make([][2][]byte, 0, len(tm))
		for k, v := range tm {
			kvs = append(kvs, [2][]byte{encodeText(k), encodeText(v)})
		}
		totalsVal = encodeMap(kvs)
	}
	kvs := [][2][]byte{
		{encodeInt(-70101), encodeInt(c["epoch"].(int64))},
		{encodeInt(-70102), encodeInt(c["startMs"].(int64))},
		{encodeInt(-70103), encodeInt(c["endMs"].(int64))},
		{encodeInt(-70104), encodeInt(c["receiptCount"].(int64))},
		{encodeInt(-70105), encStrOrNull(c["chainHeadHash"])},
		{encodeInt(-70106), totalsVal},
		{encodeInt(-70107), encStrOrNull(c["prevCheckpointHash"])},
	}
	if tr, ok := c["transition"].(map[string]any); ok {
		trMap := encodeMap([][2][]byte{
			{encodeText("classicCount"), encodeInt(tr["classicCount"].(int64))},
			{encodeText("kind"), encodeText(tr["kind"].(string))},
			{encodeText("lastClassicSha512"), encStrOrNull(tr["lastClassicSha512"])},
			{encodeText("v"), encodeInt(tr["v"].(int64))},
		})
		kvs = append(kvs, [2][]byte{encodeInt(-70113), trMap})
	}
	return encodeMap(kvs)
}

func classicCheckpointObj(claims map[string]any, classic []byte, signer *v2Signer) map[string]any {
	return map[string]any{
		"claims":       claims,
		"publicKeyPem": signer.pins.Ed25519SpkiPem,
		"encoding":     "cose",
		"coseHex":      hex.EncodeToString(classic),
	}
}

func signHybridDecisionV3(claims map[string]any, signer *v2Signer) (map[string]any, []byte, error) {
	payload := decisionCbor(claims)
	classic, err := signClassic(signer.edPriv, signer.edSPKI, payload, ctyDecisionRecord)
	if err != nil {
		return nil, nil, err
	}
	pq, err := signPQVersion2(signer.mlPriv, signer.mlSPKI, payload, classic, ctyDecisionRecord)
	if err != nil {
		return nil, nil, err
	}
	rec, err := decisionForm(claims, classic, signer)
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"hybrid": 1, "receipt": rec, "pqCoseHex": hex.EncodeToString(pq)}, classic, nil
}

func signHybridCheckpointV3(claims map[string]any, signer *v2Signer) (map[string]any, []byte, error) {
	payload := checkpointCborSha512(claims)
	classic, err := signClassic(signer.edPriv, signer.edSPKI, payload, ctyCheckpoint)
	if err != nil {
		return nil, nil, err
	}
	pq, err := signPQVersion2(signer.mlPriv, signer.mlSPKI, payload, classic, ctyCheckpoint)
	if err != nil {
		return nil, nil, err
	}
	cp := classicCheckpointObj(claims, classic, signer)
	return map[string]any{"hybrid": 1, "checkpoint": cp, "pqCoseHex": hex.EncodeToString(pq)}, classic, nil
}

func signEffectExtractV3(body map[string]any, signer *v2Signer) (map[string]any, error) {
	jcs, err := canon(anyToJS(body))
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(signer.edPriv, []byte(jcs))
	return map[string]any{
		"body":         body,
		"signature":    base64.StdEncoding.EncodeToString(sig),
		"publicKeyPem": signer.pins.Ed25519SpkiPem,
	}, nil
}

// v3Ledger holds the shared v3 objects, including the classic records and
// checkpoints (c-0, k-last, k-last-short) that are not written as files here.
// Single objects use it now, and later audit files take the exact same objects.
type v3Ledger struct {
	c0               map[string]any
	c0Bytes          []byte
	c0Sha256         string
	c0Sha512         string
	cLast            map[string]any
	cLastBytes       []byte
	cLastSha256      string
	cLastSha512      string
	kLast            map[string]any
	kLastClaims      map[string]any
	kLastBytes       []byte
	kLastSha512      string
	kLastShort       map[string]any
	kLastShortClaims map[string]any
	kLastShortByte   []byte
	kLastShort512    string

	kT                 map[string]any
	kTClaims           map[string]any
	kTFull             map[string]any
	kTFullClaims       map[string]any
	kTEpoch0           map[string]any
	kTEpoch0Claims     map[string]any
	kTEpoch0Full       map[string]any
	kTEpoch0FullClaims map[string]any

	t           map[string]any
	tClaims     map[string]any
	tBytes      []byte
	tSha512     string
	tGenesis    map[string]any
	rotation    map[string]any
	recovery    map[string]any
	xT          map[string]any
	xTEffectRow map[string]any
}

type v3CoveredDecision struct {
	claims map[string]any
	sha256 string
	sha512 string
}

// v3CheckpointSummary computes receiptCount, chainHeadHash, and decision
// totals directly from the decision records covered by a checkpoint, matching
// totalsFromDecisionRecords (packages/checkpoint/src/checkpoint.ts).
func v3CheckpointSummary(records []v3CoveredDecision, sha512Head bool) (int64, any, map[string]string) {
	var allow, deny, deferCount int64
	for _, r := range records {
		switch r.claims["decision"].(string) {
		case "allow":
			allow++
		case "deny":
			deny++
		case "defer":
			deferCount++
		}
	}
	var head any
	if len(records) > 0 {
		last := records[len(records)-1]
		if sha512Head {
			head = last.sha512
		} else {
			head = last.sha256
		}
	}
	return int64(len(records)), head, map[string]string{
		"allow": strconv.FormatInt(allow, 10),
		"deny":  strconv.FormatInt(deny, 10),
		"defer": strconv.FormatInt(deferCount, 10),
	}
}

// buildV3Ledger constructs the deterministic classic and SHA-512 ledger
// objects from keys for single objects now and audit files later.
func buildV3Ledger(keys *v3Keys) (*v3Ledger, error) {
	classic := keys.byName["classic"]
	issuer := keys.byName["issuer"]
	recovery := keys.byName["recovery"]
	extract := keys.byName["extract"]

	deciderClassic := thumbOf(classic)
	deciderIssuer := thumbOf(issuer)
	deciderRecovery := thumbOf(recovery)

	c0Claims := map[string]any{
		"decider":        deciderClassic,
		"subject":        "cedulon-pq-v3 classic subject 0",
		"requestHash":    v3Hash256("cedulon-pq-v3 c-0 request"),
		"policyHash":     v3Hash256("cedulon-pq-v3 c-0 policy"),
		"inputsHash":     nil,
		"decision":       "deny",
		"reasonCode":     "policy-deny",
		"ref":            nil,
		"effectHash":     nil,
		"timestampMs":    int64(v3C0TimestampMs),
		"nonce":          "cedulon-pq-v3-c-0-nonce",
		"prevRecordHash": nil,
		"effectClass":    nil,
	}
	c0Bytes, err := signClassic(classic.edPriv, classic.edSPKI, decisionCbor(c0Claims), ctyDecisionRecord)
	if err != nil {
		return nil, err
	}
	c0, err := decisionForm(c0Claims, c0Bytes, classic)
	if err != nil {
		return nil, err
	}
	c0Sha256 := hex.EncodeToString(sha256Sum(c0Bytes))
	c0Sha512 := hex.EncodeToString(sha512Sum(c0Bytes))

	cLastClaims := map[string]any{
		"decider":        deciderClassic,
		"subject":        "cedulon-pq-v3 classic subject 1",
		"requestHash":    v3Hash256("cedulon-pq-v3 c-last request"),
		"policyHash":     v3Hash256("cedulon-pq-v3 c-last policy"),
		"inputsHash":     nil,
		"decision":       "deny",
		"reasonCode":     "policy-deny",
		"ref":            nil,
		"effectHash":     nil,
		"timestampMs":    int64(v3CLastTimestampMs),
		"nonce":          "cedulon-pq-v3-c-last-nonce",
		"prevRecordHash": c0Sha256,
		"effectClass":    nil,
	}
	cLastBytes, err := signClassic(classic.edPriv, classic.edSPKI, decisionCbor(cLastClaims), ctyDecisionRecord)
	if err != nil {
		return nil, err
	}
	cLast, err := decisionForm(cLastClaims, cLastBytes, classic)
	if err != nil {
		return nil, err
	}
	cLastSha256 := hex.EncodeToString(sha256Sum(cLastBytes))
	cLastSha512 := hex.EncodeToString(sha512Sum(cLastBytes))

	c0Covered := v3CoveredDecision{claims: c0Claims, sha256: c0Sha256, sha512: c0Sha512}
	cLastCovered := v3CoveredDecision{claims: cLastClaims, sha256: cLastSha256, sha512: cLastSha512}

	kLastCount, kLastHead, kLastTotals := v3CheckpointSummary([]v3CoveredDecision{c0Covered, cLastCovered}, false)
	kLastClaims := map[string]any{
		"epoch":              int64(0),
		"startMs":            int64(v3C0TimestampMs),
		"endMs":              int64(v3KLastEndMs),
		"receiptCount":       kLastCount,
		"chainHeadHash":      kLastHead,
		"totals":             kLastTotals,
		"prevCheckpointHash": nil,
	}
	kLastBytes, err := signClassic(classic.edPriv, classic.edSPKI, checkpointCborSha512(kLastClaims), ctyCheckpoint)
	if err != nil {
		return nil, err
	}
	kLast := classicCheckpointObj(kLastClaims, kLastBytes, classic)
	kLastSha512 := hex.EncodeToString(sha512Sum(kLastBytes))

	kLastShortCount, kLastShortHead, kLastShortTotals := v3CheckpointSummary([]v3CoveredDecision{c0Covered}, false)
	kLastShortClaims := map[string]any{
		"epoch":              int64(0),
		"startMs":            int64(v3C0TimestampMs),
		"endMs":              int64(v3CLastTimestampMs),
		"receiptCount":       kLastShortCount,
		"chainHeadHash":      kLastShortHead,
		"totals":             kLastShortTotals,
		"prevCheckpointHash": nil,
	}
	kLastShortBytes, err := signClassic(classic.edPriv, classic.edSPKI, checkpointCborSha512(kLastShortClaims), ctyCheckpoint)
	if err != nil {
		return nil, err
	}
	kLastShort := classicCheckpointObj(kLastShortClaims, kLastShortBytes, classic)
	kLastShort512 := hex.EncodeToString(sha512Sum(kLastShortBytes))

	markTwo := func() map[string]any {
		return map[string]any{
			"v":                 int64(1),
			"kind":              v3TransitionKind,
			"lastClassicSha512": cLastSha512,
			"classicCount":      int64(2),
		}
	}
	markZero := func() map[string]any {
		return map[string]any{
			"v":                 int64(1),
			"kind":              v3TransitionKind,
			"lastClassicSha512": nil,
			"classicCount":      int64(0),
		}
	}

	kTCount, kTHead, kTTotals := v3CheckpointSummary(nil, true)
	kTClaims := map[string]any{
		"epoch":              int64(1),
		"startMs":            int64(v3KLastEndMs),
		"endMs":              int64(v3TTimestampMs),
		"receiptCount":       kTCount,
		"chainHeadHash":      kTHead,
		"totals":             kTTotals,
		"prevCheckpointHash": kLastSha512,
		"transition":         markTwo(),
	}
	kT, _, err := signHybridCheckpointV3(kTClaims, issuer)
	if err != nil {
		return nil, err
	}

	kTFullCount, kTFullHead, kTFullTotals := v3CheckpointSummary([]v3CoveredDecision{cLastCovered}, true)
	kTFullClaims := map[string]any{
		"epoch":              int64(1),
		"startMs":            int64(v3CLastTimestampMs),
		"endMs":              int64(v3TTimestampMs),
		"receiptCount":       kTFullCount,
		"chainHeadHash":      kTFullHead,
		"totals":             kTFullTotals,
		"prevCheckpointHash": kLastShort512,
		"transition":         markTwo(),
	}
	kTFull, _, err := signHybridCheckpointV3(kTFullClaims, issuer)
	if err != nil {
		return nil, err
	}

	kTEpoch0Count, kTEpoch0Head, kTEpoch0Totals := v3CheckpointSummary(nil, true)
	kTEpoch0Claims := map[string]any{
		"epoch":              int64(0),
		"startMs":            int64(v3C0TimestampMs),
		"endMs":              int64(v3TTimestampMs),
		"receiptCount":       kTEpoch0Count,
		"chainHeadHash":      kTEpoch0Head,
		"totals":             kTEpoch0Totals,
		"prevCheckpointHash": nil,
		"transition":         markZero(),
	}
	kTEpoch0, _, err := signHybridCheckpointV3(kTEpoch0Claims, issuer)
	if err != nil {
		return nil, err
	}

	kTEpoch0FullCount, kTEpoch0FullHead, kTEpoch0FullTotals := v3CheckpointSummary([]v3CoveredDecision{c0Covered, cLastCovered}, true)
	kTEpoch0FullClaims := map[string]any{
		"epoch":              int64(0),
		"startMs":            int64(v3C0TimestampMs),
		"endMs":              int64(v3TTimestampMs),
		"receiptCount":       kTEpoch0FullCount,
		"chainHeadHash":      kTEpoch0FullHead,
		"totals":             kTEpoch0FullTotals,
		"prevCheckpointHash": nil,
		"transition":         markTwo(),
	}
	kTEpoch0Full, _, err := signHybridCheckpointV3(kTEpoch0FullClaims, issuer)
	if err != nil {
		return nil, err
	}

	tRef := "cedulon-pq-v3-t-ref"
	tEffectHash := v3Hash512("cedulon-pq-v3 t effect")
	tEffectClass := "control"
	tClaims := map[string]any{
		"decider":        deciderIssuer,
		"subject":        "verax.transition",
		"requestHash":    v3Hash512("cedulon-pq-v3 t request"),
		"policyHash":     v3Hash512("cedulon-pq-v3 t policy"),
		"inputsHash":     nil,
		"decision":       "allow",
		"reasonCode":     "transition",
		"ref":            tRef,
		"effectHash":     tEffectHash,
		"timestampMs":    int64(v3TTimestampMs),
		"nonce":          "cedulon-pq-v3-t-nonce",
		"prevRecordHash": cLastSha512,
		"effectClass":    tEffectClass,
	}
	tRec, tBytes, err := signHybridDecisionV3(tClaims, issuer)
	if err != nil {
		return nil, err
	}
	tSha512 := hex.EncodeToString(sha512Sum(tBytes))

	tGenesisClaims := copyMap(tClaims)
	tGenesisClaims["prevRecordHash"] = nil
	tGenesis, _, err := signHybridDecisionV3(tGenesisClaims, issuer)
	if err != nil {
		return nil, err
	}

	rotationClaims := map[string]any{
		"decider":        deciderIssuer,
		"subject":        "verax.key-rotation",
		"requestHash":    v3Hash512("cedulon-pq-v3 rotation request"),
		"policyHash":     v3Hash512("cedulon-pq-v3 rotation policy"),
		"inputsHash":     nil,
		"decision":       "allow",
		"reasonCode":     "key-rotation",
		"ref":            "cedulon-pq-v3-rotation-ref",
		"effectHash":     v3Hash512("cedulon-pq-v3 rotation effect"),
		"timestampMs":    int64(v3RotationTimestampMs),
		"nonce":          "cedulon-pq-v3-rotation-nonce",
		"prevRecordHash": tSha512,
		"effectClass":    "control",
	}
	rotation, _, err := signHybridDecisionV3(rotationClaims, issuer)
	if err != nil {
		return nil, err
	}

	recoveryClaims := map[string]any{
		"decider":        deciderRecovery,
		"subject":        "verax.key-recovery",
		"requestHash":    v3Hash512("cedulon-pq-v3 recovery request"),
		"policyHash":     v3Hash512("cedulon-pq-v3 recovery policy"),
		"inputsHash":     nil,
		"decision":       "allow",
		"reasonCode":     "key-recovery",
		"ref":            "cedulon-pq-v3-recovery-ref",
		"effectHash":     v3Hash512("cedulon-pq-v3 recovery effect"),
		"timestampMs":    int64(v3RotationTimestampMs),
		"nonce":          "cedulon-pq-v3-recovery-nonce",
		"prevRecordHash": tSha512,
		"effectClass":    "control",
	}
	recoveryRec, _, err := signHybridDecisionV3(recoveryClaims, recovery)
	if err != nil {
		return nil, err
	}

	xTRow := map[string]any{
		"ref":         tRef,
		"effectHash":  tEffectHash,
		"effectClass": tEffectClass,
		"timestampMs": float64(v3TTimestampMs),
	}
	xTBody := map[string]any{
		"deciderId":     deciderIssuer,
		"channelId":     "verax.transition",
		"windowStartMs": float64(v3TTimestampMs),
		"windowEndMs":   float64(v3ExtractEndMs),
		"effects":       []any{xTRow},
	}
	xT, err := signEffectExtractV3(xTBody, extract)
	if err != nil {
		return nil, err
	}

	return &v3Ledger{
		c0:                 c0,
		c0Bytes:            c0Bytes,
		c0Sha256:           c0Sha256,
		c0Sha512:           c0Sha512,
		cLast:              cLast,
		cLastBytes:         cLastBytes,
		cLastSha256:        cLastSha256,
		cLastSha512:        cLastSha512,
		kLast:              kLast,
		kLastClaims:        kLastClaims,
		kLastBytes:         kLastBytes,
		kLastSha512:        kLastSha512,
		kLastShort:         kLastShort,
		kLastShortClaims:   kLastShortClaims,
		kLastShortByte:     kLastShortBytes,
		kLastShort512:      kLastShort512,
		kT:                 kT,
		kTClaims:           kTClaims,
		kTFull:             kTFull,
		kTFullClaims:       kTFullClaims,
		kTEpoch0:           kTEpoch0,
		kTEpoch0Claims:     kTEpoch0Claims,
		kTEpoch0Full:       kTEpoch0Full,
		kTEpoch0FullClaims: kTEpoch0FullClaims,
		t:                  tRec,
		tClaims:            tClaims,
		tBytes:             tBytes,
		tSha512:            tSha512,
		tGenesis:           tGenesis,
		rotation:           rotation,
		recovery:           recoveryRec,
		xT:                 xT,
		xTEffectRow:        xTRow,
	}, nil
}

type v3SingleCheck struct {
	file         string
	record       string
	goRun        bool
	code         string
	detail       string
	shapeRefusal string
	description  string
}

// v3SingleChecks is the single generator source for the 18 single-object files:
// what each file is, what the Go runner gives for the 16 it verifies, and the
// stated result for the two TypeScript-only extract files.
var v3SingleChecks = []v3SingleCheck{
	{file: "c-last.json", record: "decision-record-classic", goRun: true, description: "last classic decision record before the transition, with stated SHA-512 identity"},
	{file: "k-t.json", record: "checkpoint-sha512", goRun: true, description: "empty checkpoint at the transition, epoch 1"},
	{file: "k-t-full.json", record: "checkpoint-sha512", goRun: true, description: "checkpoint at the transition covering c-last, epoch 1"},
	{file: "k-t-epoch0.json", record: "checkpoint-sha512", goRun: true, description: "empty checkpoint at the transition, epoch 0"},
	{file: "k-t-epoch0-full.json", record: "checkpoint-sha512", goRun: true, description: "checkpoint at the transition covering c-0 and c-last, epoch 0"},
	{file: "t.json", record: "decision-record-sha512", goRun: true, description: "SHA-512 hybrid decision record of the transition linked to c-last"},
	{file: "t-genesis.json", record: "decision-record-sha512", goRun: true, description: "SHA-512 hybrid decision record of the transition with null prevRecordHash"},
	{file: "rotation.json", record: "decision-record-sha512", goRun: true, description: "SHA-512 hybrid key-rotation decision record linked to t"},
	{file: "recovery.json", record: "decision-record-sha512", goRun: true, description: "SHA-512 hybrid key-recovery decision record signed by the recovery pair"},
	{file: "x-t.json", record: "effect-extract-sha512", goRun: false, description: "SHA-512 effect extract carrying the effect row for t"},
	{file: "neg-x-64hex.json", record: "effect-extract-sha512", goRun: false, shapeRefusal: "malformed-effect-hash", description: "effect extract with a 64-hex effectHash signed below the API"},
	{file: "neg-mark-stripped.json", record: "checkpoint-sha512", goRun: true, code: "pq-suite-mismatch", detail: "claims", description: "k-t presented with its transition mark stripped"},
	{file: "neg-mark-grammar.json", record: "checkpoint-sha512", goRun: true, code: "pq-suite-mismatch", detail: "checkpoint-transition-invalid", description: "k-t with a 64-hex lastClassicSha512 signed below the API"},
	{file: "neg-pair-v1.json", record: "decision-record-sha512", goRun: true, code: "pq-suite-mismatch", detail: "pair-version", description: "decision record of the transition with a version 1 pair"},
	{file: "neg-pair-sha384.json", record: "decision-record-sha512", goRun: true, code: "pq-suite-mismatch", detail: "pair-value", description: "decision record of the transition with a version 2 pair carrying a 48-octet digest"},
	{file: "neg-t-64hex.json", record: "decision-record-sha512", goRun: true, code: "pq-suite-mismatch", detail: "malformed-prev-record-hash", description: "decision record of the transition with a 64-hex prevRecordHash signed below the API"},
	{file: "neg-stripped.json", record: "decision-record-sha512", goRun: true, code: "pq-signature-missing", detail: "pq-absent", description: "decision record wrapper with pqCoseHex omitted"},
	{file: "neg-bare.json", record: "decision-record-sha512", goRun: true, code: "pq-signature-missing", detail: "legacy-object", description: "classic half of t presented bare without a hybrid wrapper"},
}

func v3SingleCheckExpected(c v3SingleCheck) string {
	if c.code != "" {
		return fmt.Sprintf(`{"verdict":"refused","code":%q,"detail":%q}`, c.code, c.detail)
	}
	if c.shapeRefusal != "" {
		return fmt.Sprintf(`{"verdict":"refused","shapeRefusal":%q}`, c.shapeRefusal)
	}
	return `{"verdict":"accepted"}`
}

func v3PolicyRef(issuerID string, pins ...string) map[string]any {
	return map[string]any{"issuerId": issuerID, "pins": pins}
}

func writeV3SingleObjects(out string, keys *v3Keys) error {
	l, err := buildV3Ledger(keys)
	if err != nil {
		return err
	}
	issuer := keys.byName["issuer"]
	extract := keys.byName["extract"]
	issuerCaller := map[string]any{"policy": v3PolicyRef(v3IssuerID, "issuer")}
	recoveryCaller := map[string]any{"policy": v3PolicyRef(v3RecoveryID, "recovery")}

	// 1. c-last.json
	if err := writeVector(out, "c-last.json", "decision-record-classic", "verifyDecisionRecord",
		map[string]any{"record": l.cLast},
		map[string]any{"issuer": "classic", "sha512": l.cLastSha512}); err != nil {
		return err
	}
	// 2..5. k-t*.json
	for _, item := range []struct {
		file string
		cp   map[string]any
	}{
		{"k-t.json", l.kT},
		{"k-t-full.json", l.kTFull},
		{"k-t-epoch0.json", l.kTEpoch0},
		{"k-t-epoch0-full.json", l.kTEpoch0Full},
	} {
		if err := writeVector(out, item.file, "checkpoint-sha512", "verifyHybridCheckpointSha512",
			map[string]any{"checkpoint": item.cp}, issuerCaller); err != nil {
			return err
		}
	}
	// 6..9. t.json, t-genesis.json, rotation.json, recovery.json
	for _, item := range []struct {
		file   string
		rec    map[string]any
		caller map[string]any
	}{
		{"t.json", l.t, issuerCaller},
		{"t-genesis.json", l.tGenesis, issuerCaller},
		{"rotation.json", l.rotation, issuerCaller},
		{"recovery.json", l.recovery, recoveryCaller},
	} {
		if err := writeVector(out, item.file, "decision-record-sha512", "verifyHybridDecisionRecordSha512",
			map[string]any{"record": item.rec}, item.caller); err != nil {
			return err
		}
	}
	// 10. x-t.json
	if err := writeVector(out, "x-t.json", "effect-extract-sha512", "verifyEffectExtractSha512",
		map[string]any{"extract": l.xT},
		map[string]any{"signer": "extract"}); err != nil {
		return err
	}
	// 11. neg-x-64hex.json: x-t with effectHash cut to 64 hex, signed below the API.
	negXRow := copyMap(l.xTEffectRow)
	negXRow["effectHash"] = l.xTEffectRow["effectHash"].(string)[:64]
	negXBody := map[string]any{
		"deciderId":     thumbOf(issuer),
		"channelId":     "verax.transition",
		"windowStartMs": float64(v3TTimestampMs),
		"windowEndMs":   float64(v3ExtractEndMs),
		"effects":       []any{negXRow},
	}
	negX, err := signEffectExtractV3(negXBody, extract)
	if err != nil {
		return err
	}
	if err := writeVector(out, "neg-x-64hex.json", "effect-extract-sha512", "verifyEffectExtractSha512",
		map[string]any{"extract": negX},
		map[string]any{"signer": "extract"}); err != nil {
		return err
	}
	// 12. neg-mark-stripped.json: k-t presented without transition.
	strippedClaims := copyMap(l.kTClaims)
	delete(strippedClaims, "transition")
	strippedCp := copyMap(l.kT["checkpoint"].(map[string]any))
	strippedCp["claims"] = strippedClaims
	negMarkStripped := copyMap(l.kT)
	negMarkStripped["checkpoint"] = strippedCp
	if err := writeVector(out, "neg-mark-stripped.json", "checkpoint-sha512", "verifyHybridCheckpointSha512",
		map[string]any{"checkpoint": negMarkStripped}, issuerCaller); err != nil {
		return err
	}
	// 13. neg-mark-grammar.json: k-t with a 64-hex lastClassicSha512, signed below the API and presented.
	badMark := copyMap(l.kTClaims["transition"].(map[string]any))
	badMark["lastClassicSha512"] = l.cLastSha256
	badMarkClaims := copyMap(l.kTClaims)
	badMarkClaims["transition"] = badMark
	negMarkGrammar, _, err := signHybridCheckpointV3(badMarkClaims, issuer)
	if err != nil {
		return err
	}
	if err := writeVector(out, "neg-mark-grammar.json", "checkpoint-sha512", "verifyHybridCheckpointSha512",
		map[string]any{"checkpoint": negMarkGrammar}, issuerCaller); err != nil {
		return err
	}
	// 14. neg-pair-v1.json: T with a version 1 PQ half [1, [-19, -50], SHA-384(classic)].
	tPayload := decisionCbor(l.tClaims)
	pqV1, err := signPQCustomPair(issuer.mlPriv, issuer.mlSPKI, tPayload, ctyDecisionRecord, pairValue([2]int64{algEd25519, algMLDSA87}, sha384(l.tBytes)))
	if err != nil {
		return err
	}
	negPairV1 := copyMap(l.t)
	negPairV1["pqCoseHex"] = hex.EncodeToString(pqV1)
	if err := writeVector(out, "neg-pair-v1.json", "decision-record-sha512", "verifyHybridDecisionRecordSha512",
		map[string]any{"record": negPairV1}, issuerCaller); err != nil {
		return err
	}
	// 15. neg-pair-sha384.json: T with a version 2 PQ half whose digest is 48-octet SHA-384.
	pqV2Sha384, err := signPQCustomPair(issuer.mlPriv, issuer.mlSPKI, tPayload, ctyDecisionRecord, pairValueVersion2([2]int64{algEd25519, algMLDSA87}, sha384(l.tBytes)))
	if err != nil {
		return err
	}
	negPairSha384 := copyMap(l.t)
	negPairSha384["pqCoseHex"] = hex.EncodeToString(pqV2Sha384)
	if err := writeVector(out, "neg-pair-sha384.json", "decision-record-sha512", "verifyHybridDecisionRecordSha512",
		map[string]any{"record": negPairSha384}, issuerCaller); err != nil {
		return err
	}
	// 16. neg-t-64hex.json: T with a 64-hex prevRecordHash, signed below the API and presented.
	negTClaims := copyMap(l.tClaims)
	negTClaims["prevRecordHash"] = l.cLastSha256
	negT64Hex, _, err := signHybridDecisionV3(negTClaims, issuer)
	if err != nil {
		return err
	}
	if err := writeVector(out, "neg-t-64hex.json", "decision-record-sha512", "verifyHybridDecisionRecordSha512",
		map[string]any{"record": negT64Hex}, issuerCaller); err != nil {
		return err
	}
	// 17. neg-stripped.json: T wrapper without pqCoseHex member (absent, not empty).
	negStripped := copyMap(l.t)
	delete(negStripped, "pqCoseHex")
	if err := writeVector(out, "neg-stripped.json", "decision-record-sha512", "verifyHybridDecisionRecordSha512",
		map[string]any{"record": negStripped}, issuerCaller); err != nil {
		return err
	}
	// 18. neg-bare.json: T's classic half alone, no wrapper.
	if err := writeVector(out, "neg-bare.json", "decision-record-sha512", "verifyHybridDecisionRecordSha512",
		map[string]any{"record": l.t["receipt"]}, issuerCaller); err != nil {
		return err
	}
	return nil
}

// checkV3Files verifies the Go-verified files in dir against v3SingleChecks
// and checks that the directory holds exactly the union of the 18 single-object
// files and the nine audit files.
func checkV3Files(dir, pinsDir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, c := range v3SingleChecks {
		listed[c.file] = true
	}
	for _, c := range v3AuditChecks {
		listed[c.file] = true
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() && name == "pins" {
			continue
		}
		if name == "PROVENANCE.md" || name == "SHA256SUMS" {
			continue
		}
		if !listed[name] {
			return fmt.Errorf("v3/%s has no row in the v3 inventory", name)
		}
	}
	for _, c := range v3AuditChecks {
		path := filepath.Join(dir, c.file)
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("v3/%s: %w", c.file, err)
		}
	}
	for _, c := range v3SingleChecks {
		path := filepath.Join(dir, c.file)
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("v3/%s: %w", c.file, err)
		}
		if !c.goRun {
			continue
		}
		ref, err := verifyRecordFile(c.record, path, pinsDir)
		if err != nil {
			return fmt.Errorf("v3/%s: %w", c.file, err)
		}
		if c.code == "" {
			if ref != nil {
				return fmt.Errorf("v3/%s: Go gives %s (%s), want accepted", c.file, ref.code, ref.detail)
			}
		} else {
			if ref == nil {
				return fmt.Errorf("v3/%s: Go gives accepted, want %s (%s)", c.file, c.code, c.detail)
			}
			if ref.code != c.code || ref.detail != c.detail {
				return fmt.Errorf("v3/%s: Go gives %s (%s), want %s (%s)", c.file, ref.code, ref.detail, c.code, c.detail)
			}
		}
	}
	return nil
}

// generateV3 writes pins, the 18 single-object vector files, the nine audit
// files, PROVENANCE.md, and SHA256SUMS into out, then checks every Go-verified
// file and that the directory holds exactly those 27 vector files.
func generateV3(out string) error {
	keys, err := deriveV3Keys()
	if err != nil {
		return err
	}
	pinsDir := filepath.Join(out, "pins")
	if err := os.MkdirAll(pinsDir, 0o755); err != nil {
		return err
	}
	for _, s := range keys.signers {
		if err := writeJSON(filepath.Join(pinsDir, s.name+".json"), s.pins); err != nil {
			return err
		}
	}
	if err := writeV3SingleObjects(out, keys); err != nil {
		return fmt.Errorf("v3: %w", err)
	}
	if err := writeV3AuditObjects(out, keys); err != nil {
		return fmt.Errorf("v3: %w", err)
	}
	if err := checkV3Files(out, pinsDir); err != nil {
		return fmt.Errorf("v3 check: %w", err)
	}
	if err := os.WriteFile(filepath.Join(out, "PROVENANCE.md"), []byte(provenanceV3(keys)), 0o644); err != nil {
		return err
	}
	return writeChecksums(out)
}

func provenanceV3(keys *v3Keys) string {
	rows := append([]v3SingleCheck(nil), v3SingleChecks...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].file < rows[j].file })
	lines := []string{
		"# PQ interop v3",
		"",
		"Reference vectors for the Cedulon SHA-512 profile. Private keys are not",
		"stored: every key is derived from SHA-256 of a `cedulon-pq-v3` label below.",
		"Ed25519 and ML-DSA-87 signatures are deterministic, so regenerating writes",
		"the same octets for every file. These vectors check Cedulon's rules only.",
		"The files that carry x-t state windowStartMs, windowEndMs, accountId and",
		"railId as fixed values of the vectors; they do not show how an auditor",
		"chooses the scope.",
		"",
		"## Tool",
		"",
		"- " + goReleaseLine() + " (`go` line of `tools/pq-interop/go.mod`), standard library only",
		"- packages: crypto/mldsa, crypto/ed25519, crypto/x509, crypto/sha256, crypto/sha512",
		"",
		"From the repository root, in this order:",
		"",
		"1. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . generate -set v3 -out ../../interop/pq/v3`",
		"2. `node --experimental-strip-types tools/pq-interop/v3-expected.ts interop/pq/v3`",
		"3. `GOTOOLCHAIN=local GOPROXY=off go run -C tools/pq-interop . checksum -dir ../../interop/pq/v3`",
		"",
		"`generate -set v3` writes `pins/<signer>.json`, the 18 single-object vector",
		"files, the nine audit files, this file, and `SHA256SUMS`. `v3-expected.ts` writes each file's",
		"`expected` member from the TypeScript reference and refuses any mismatch",
		"with the table in `tests/pq-v3-vectors.ts`. `checksum` lists every other file under `v3`, by",
		"relative path with `/` separators, sorted, LF line ends.",
		"",
		"## File format",
		"",
		"Each vector file is one JSON object with four members: `record`, `verify`,",
		"`input`, and `expected`. A single-object file holds `evidence` and `caller`",
		"in `input`. An audit file holds the call's arguments under their names:",
		"`input` for `audit`, and `input`, `policy` and `records` for `auditHybrid`.",
		"",
		"| `record` | `verify` | `input.evidence` | `input.caller` | `expected` |",
		"| --- | --- | --- | --- | --- |",
		"| `decision-record-classic` | `verifyDecisionRecord` | `record` (classic `SignedDecisionRecord`) | `issuer` (v3 signer pin name for `ed25519SpkiPem`), `sha512` (128 lowercase hex stated `decisionRecordHashSha512(record)`) | `{ verdict }` (`accepted` or `refused`) |",
		"| `decision-record-sha512` | `verifyHybridDecisionRecordSha512` | `record` (hybrid wrapper or bare classic record) | `policy` (`{ issuerId, pins }` of v3 signer names) | `{ verdict }` or `{ verdict, code, detail }` |",
		"| `checkpoint-sha512` | `verifyHybridCheckpointSha512` | `checkpoint` (hybrid wrapper) | `policy` (`{ issuerId, pins }` of v3 signer names; no `checkpointSlh`) | `{ verdict }` or `{ verdict, code, detail }` |",
		"| `effect-extract-sha512` | `verifyEffectExtractSha512` | `extract` (Ed25519 SHA-512 `SignedEffectExtract`) | `signer` (v3 signer pin name for `ed25519SpkiPem`) | `{ verdict }`; for `neg-x-64hex.json`, `{ verdict, shapeRefusal }` (`verifyEffectExtractSha512` verdict and `effectExtractShapeRefusalSha512(extract.body)` as two separate members) |",
		"",
		"## Seeds",
		"",
		"Each seed is SHA-256 of the UTF-8 octets of its label.",
		"",
		"| Signer | Ed25519 seed label | ML-DSA-87 seed label |",
		"| --- | --- | --- |",
	}
	for _, s := range keys.signers {
		lines = append(lines, "| `"+s.name+"` | `"+v3EdLabel(s.name)+"` | `"+v3MLLabel(s.name)+"` |")
	}
	lines = append(lines,
		"",
		"## Pins",
		"",
		"`pins/<signer>.json` holds `ed25519SpkiPem` and `mlDsa87SpkiPem`.",
		"",
		"| Signer | Ed25519 SPKI DER SHA-256 | ML-DSA-87 SPKI DER SHA-256 |",
		"| --- | --- | --- |",
	)
	for _, s := range keys.signers {
		lines = append(lines, "| `"+s.name+"` | "+hex.EncodeToString(sha256Sum(s.edSPKI))+" | "+hex.EncodeToString(sha256Sum(s.mlSPKI))+" |")
	}
	lines = append(lines,
		"",
		"## Single objects",
		"",
		"| File | Object | Expected |",
		"| --- | --- | --- |",
	)
	for _, row := range rows {
		lines = append(lines, "| `"+row.file+"` | "+row.description+" | `"+v3SingleCheckExpected(row)+"` |")
	}
	auditRows := append([]v3AuditCheck(nil), v3AuditChecks...)
	sort.Slice(auditRows, func(i, j int) bool { return auditRows[i].file < auditRows[j].file })
	lines = append(lines,
		"",
		"## Audits",
		"",
		"| File | Audit | Result |",
		"| --- | --- | --- |",
	)
	for _, row := range auditRows {
		lines = append(lines, "| `"+row.file+"` | "+row.description+" | `"+row.result+"` |")
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}
